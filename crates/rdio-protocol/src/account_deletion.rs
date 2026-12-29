//! Deleting an account, which takes fresh proof that the person at the device owns it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::SocialProvider;

/// How the owner of the signed-in account can prove that it is theirs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeletionOptions {
    pub has_password: bool,
    /// The connected sign-ins that this relay offers.
    pub providers: Vec<SocialProvider>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteAccountRequest {
    pub proof: OwnershipProof,
}

/// A session alone is not enough, because whoever finds an unlocked device has one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OwnershipProof {
    Password {
        password: String,
    },
    /// What the browser brought back from a sign-in that was started for this deletion.
    SignIn {
        code: String,
        code_verifier: String,
    },
}

impl fmt::Debug for OwnershipProof {
    /// Leaves out the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password { .. } => "Password(..)",
            Self::SignIn { .. } => "SignIn(..)",
        })
    }
}

/// The account is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeleted {
    /// Apple still lists rdio among the apps the person signs in to. Only a fresh Apple sign-in
    /// lets the relay end that, so after another proof they can remove it themselves.
    pub apple_still_connected: bool,
}

/// The `code` in the error body when the password is wrong. Never a 401, which would mean that the
/// session has ended.
pub const WRONG_PASSWORD: &str = "wrong_password";
/// The account has no password, so only a connected sign-in proves whose it is.
pub const NO_PASSWORD_SET: &str = "no_password_set";
/// The sign-in took too long, was used already, or was started for something else.
pub const SIGN_IN_EXPIRED: &str = "sign_in_expired";
/// Somebody signed in who does not own this account.
pub const NOT_THE_OWNER: &str = "not_the_owner";
/// Apple did not confirm that it disconnected rdio, so nothing was deleted.
pub const APPLE_NOT_DISCONNECTED: &str = "apple_not_disconnected";
