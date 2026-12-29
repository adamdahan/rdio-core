//! Signs a device in to a relay account, pairing it first when it lacks the workspace's key.

use rdio_crypto::{DeviceIdentity, DevicePublicIdentity, WorkspaceRootKey};
use rdio_protocol::{AuthResponse, DeviceKind, WorkspaceSummary};
use thiserror::Error;

use crate::{
    device_pairing::{PairingError, PairingOffer, PairingPeer, PairingRequester},
    sync::{RelayClient, SyncError},
    vault::{FileKeyVault, KeyVault, SavedSession, VaultError},
    workspace_key::{create_workspace_key, session_workspace_key, WorkspaceKeyError},
    workspaces::{own_workspace_id, workspace_title},
};

#[derive(Debug, Error)]
pub enum SignInError {
    #[error("none of your other devices can share this workspace's key")]
    NoApprovers,
    #[error("this account joins channels by invite; ask for a new invite to use on this device")]
    InviteRequired,
    #[error("no device has approved this one yet")]
    NotApprovedYet,
    #[error("the safety numbers do not match")]
    SafetyNumberMismatch,
    #[error(transparent)]
    Sync(#[from] SyncError),
    #[error(transparent)]
    Pairing(#[from] PairingError),
    #[error(transparent)]
    WorkspaceKey(#[from] WorkspaceKeyError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// A signed-in device, whose session is saved and registered on the relay.
#[derive(Debug)]
pub struct SignedIn {
    pub relay: RelayClient,
    pub session: SavedSession,
    pub key: WorkspaceRootKey,
    /// True when signing in made the workspace, so there is nothing in it yet.
    pub is_new_workspace: bool,
    /// The verified own device that approved this device during Safety Number pairing, if any.
    pub paired_approver: Option<(DevicePublicIdentity, String)>,
}

#[derive(Debug)]
pub enum SignIn {
    Ready(Box<SignedIn>),
    NeedsPairing(Box<PendingSignIn>),
}

/// Creates an account and its first workspace, whose key this device makes.
pub async fn sign_up(
    vault: &FileKeyVault,
    relay_url: &str,
    email: &str,
    password: &str,
    workspace_name: &str,
    device_label: &str,
) -> Result<SignedIn, SignInError> {
    let auth = RelayClient::new(relay_url, None)
        .signup(email, password)
        .await?;
    let relay = RelayClient::new(relay_url, Some(auth.access_token.clone()));
    let result = create_first_workspace(
        vault,
        relay_url,
        relay.clone(),
        auth,
        workspace_name,
        device_label,
    )
    .await;
    revoke_on_error(&relay, result).await
}

/// Signs in to an existing account. An account without a workspace gets one.
pub async fn sign_in(
    vault: &FileKeyVault,
    relay_url: &str,
    email: &str,
    password: &str,
    workspace_name: &str,
    device_label: &str,
) -> Result<SignIn, SignInError> {
    let auth = RelayClient::new(relay_url, None)
        .login(email, password)
        .await?;
    open_session(vault, relay_url, auth, workspace_name, device_label).await
}

/// Finishes signing in with a session that the relay just gave out, such as after signing in with
/// Google or Apple. An account without a workspace gets one.
pub async fn open_session(
    vault: &FileKeyVault,
    relay_url: &str,
    auth: AuthResponse,
    workspace_name: &str,
    device_label: &str,
) -> Result<SignIn, SignInError> {
    let relay = RelayClient::new(relay_url, Some(auth.access_token.clone()));
    let result = async {
        let Some(workspace) = own_workspace_first(relay.list_workspaces().await?) else {
            return create_first_workspace(
                vault,
                relay_url,
                relay.clone(),
                auth,
                workspace_name,
                device_label,
            )
            .await
            .map(|signed_in| SignIn::Ready(Box::new(signed_in)));
        };
        let is_guest = workspace.channel_scope.is_some();
        let session = new_session(relay_url, auth, workspace, device_label);
        match session_workspace_key(vault, &session.workspace_id) {
            Ok(_) => finish(vault, relay.clone(), session, DeviceKind::Mac)
                .await
                .map(|signed_in| SignIn::Ready(Box::new(signed_in))),
            Err(WorkspaceKeyError::PairingRequired) if is_guest => Err(SignInError::InviteRequired),
            Err(WorkspaceKeyError::PairingRequired) => {
                PendingSignIn::start(vault, relay.clone(), session)
                    .await
                    .map(|pending| SignIn::NeedsPairing(Box::new(pending)))
            }
            Err(e) => Err(e.into()),
        }
    }
    .await;
    revoke_on_error(&relay, result).await
}

/// A sign-in waiting for another device to share the workspace key. Nothing is saved until
/// [`PendingSignIn::confirm`] succeeds.
pub struct PendingSignIn {
    relay: RelayClient,
    session: SavedSession,
    identity: DeviceIdentity,
    approvers: Vec<PairingPeer>,
    offer: Option<PairingOffer>,
}

impl std::fmt::Debug for PendingSignIn {
    /// Leaves out the session, whose access token must not reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSignIn")
            .field("workspace_id", &self.session.workspace_id)
            .field("approvers", &self.approvers)
            .field("is_approved", &self.offer.is_some())
            .finish_non_exhaustive()
    }
}

impl PendingSignIn {
    async fn start(
        vault: &FileKeyVault,
        relay: RelayClient,
        session: SavedSession,
    ) -> Result<Self, SignInError> {
        let identity = vault.load_or_create_identity()?;
        let requester = PairingRequester::new(&relay, &identity, &session.workspace_id);
        // Agents have no approval UI. Older devices report Unknown and must stay selectable.
        let approvers = requester
            .approvers_matching(|kind| kind != DeviceKind::Agent)
            .await?;
        if approvers.is_empty() {
            return Err(SignInError::NoApprovers);
        }
        requester.request(&session.device_label).await?;
        Ok(Self {
            relay,
            session,
            identity,
            approvers,
            offer: None,
        })
    }

    /// The devices that can approve this one, each with the Safety Number it will show.
    pub fn approvers(&self) -> &[PairingPeer] {
        &self.approvers
    }

    /// Returns the device that approved this one, or `None` while waiting. Fails as
    /// [`PairingRequester::poll_offer`] does.
    pub async fn poll(&mut self) -> Result<Option<&PairingPeer>, SignInError> {
        if self.offer.is_none() {
            self.offer =
                PairingRequester::new(&self.relay, &self.identity, &self.session.workspace_id)
                    .poll_offer()
                    .await?;
        }
        Ok(self.offer.as_ref().map(PairingOffer::approver))
    }

    /// Stores the key and finishes signing in. `safety_number` is the one the user confirmed that
    /// the approving device shows too.
    pub async fn confirm(
        &mut self,
        vault: &FileKeyVault,
        safety_number: &str,
    ) -> Result<SignedIn, SignInError> {
        let offer = self.offer.take().ok_or(SignInError::NotApprovedYet)?;
        if offer.approver().safety_number != safety_number {
            self.offer = Some(offer);
            return Err(SignInError::SafetyNumberMismatch);
        }
        let approver = (
            offer.approver_public().clone(),
            offer.approver().label.clone(),
        );
        offer.accept_with_history(&self.relay, vault).await?;
        // The key is saved, so if this fails, signing in again finishes without pairing.
        let mut signed_in = finish(
            vault,
            self.relay.clone(),
            self.session.clone(),
            DeviceKind::Mac,
        )
        .await?;
        signed_in.paired_approver = Some(approver);
        Ok(signed_in)
    }

    /// Discards any key that was offered, withdraws the request and ends the session on the relay.
    pub async fn cancel(self) -> Result<(), SignInError> {
        let withdrawn =
            PairingRequester::new(&self.relay, &self.identity, &self.session.workspace_id)
                .cancel()
                .await;
        self.relay.logout().await?;
        Ok(withdrawn?)
    }
}

async fn create_first_workspace(
    vault: &FileKeyVault,
    relay_url: &str,
    relay: RelayClient,
    auth: AuthResponse,
    workspace_name: &str,
    device_label: &str,
) -> Result<SignedIn, SignInError> {
    let workspace = relay.create_workspace(workspace_name).await?;
    create_workspace_key(vault, &workspace.workspace_id)?;
    let session = new_session(relay_url, auth, workspace, device_label);
    Ok(SignedIn {
        is_new_workspace: true,
        ..finish(vault, relay, session, DeviceKind::Mac).await?
    })
}

/// Guests of somebody else's channel also see its workspace, which is never theirs to pair with.
fn own_workspace_first(workspaces: Vec<WorkspaceSummary>) -> Option<WorkspaceSummary> {
    workspaces
        .into_iter()
        .min_by_key(|workspace| workspace.channel_scope.is_some())
}

fn new_session(
    relay_url: &str,
    auth: AuthResponse,
    workspace: WorkspaceSummary,
    device_label: &str,
) -> SavedSession {
    SavedSession {
        relay_url: relay_url.to_owned(),
        email: auth.email,
        access_token: auth.access_token,
        workspace_name: workspace_title(&workspace),
        home_workspace_id: own_workspace_id(&workspace),
        workspace_id: workspace.workspace_id,
        device_label: device_label.to_owned(),
    }
}

/// Registers this device in the workspace and saves the session. Its key must be saved already.
pub(crate) async fn finish(
    vault: &FileKeyVault,
    relay: RelayClient,
    session: SavedSession,
    kind: DeviceKind,
) -> Result<SignedIn, SignInError> {
    let key = session_workspace_key(vault, &session.workspace_id)?;
    let identity = vault.load_or_create_identity()?;
    relay
        .register_own_device(
            &session.workspace_id,
            &identity,
            &session.device_label,
            kind,
        )
        .await?;
    vault.save_session(&session)?;
    Ok(SignedIn {
        relay,
        session,
        key,
        is_new_workspace: false,
        paired_approver: None,
    })
}

/// A failed sign-in must not leave a session behind. The original error matters more than whether
/// the relay could be told.
async fn revoke_on_error<T>(
    relay: &RelayClient,
    result: Result<T, SignInError>,
) -> Result<T, SignInError> {
    if result.is_err() {
        let _ = relay.logout().await;
    }
    result
}
