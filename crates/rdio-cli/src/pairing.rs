//! Terminal flow for giving a new device an existing workspace's key.

use std::{
    io::{self, Write},
    time::Duration,
};

use anyhow::{bail, Context};
use rdio_core::{
    device_pairing::{
        approve, decline, find_pending_device, waiting_device_ids, DeclineOutcome, PairingOffer,
        PairingRequester,
    },
    join_request::JoinRequest,
    FileKeyVault, RdioEngine, RelayClient,
};
use rdio_crypto::DevicePublicIdentity;

pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const APPROVAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Requests the workspace key from another device, stores it once the user confirms, and returns
/// the verified approving device so this device can recognise it as an own device.
pub(crate) async fn pair_this_device(
    requester: &PairingRequester<'_>,
    vault: &FileKeyVault,
    device_id: &str,
    label: &str,
) -> anyhow::Result<(DevicePublicIdentity, String)> {
    let approvers = requester.approvers().await?;
    if approvers.is_empty() {
        bail!("no other device is registered in this workspace, so none can share its key");
    }
    requester.request(label).await?;

    println!("This device needs the workspace key from one that already has it.");
    println!("On one of these devices, run: rdio approve-device {device_id}");
    println!("Approve only if it shows the same Safety Number as below:");
    for peer in &approvers {
        println!("  {}  {}", peer.safety_number, peer.label);
    }
    println!("Waiting for approval (up to 5 minutes)...");

    let result = finish_pairing(requester, vault).await;
    if result.is_err() {
        // Why it failed matters more than whether the relay could be told.
        let _ = requester.cancel().await;
    }
    result
}

async fn finish_pairing(
    requester: &PairingRequester<'_>,
    vault: &FileKeyVault,
) -> anyhow::Result<(DevicePublicIdentity, String)> {
    let offer = tokio::time::timeout(APPROVAL_TIMEOUT, wait_for_offer(requester))
        .await
        .context("timed out waiting for approval; run `rdio login` again to retry")??;
    println!(
        "'{}' approved. Safety Number: {}",
        offer.approver().label,
        offer.approver().safety_number
    );
    if !confirm("Does that device show the same number?")? {
        bail!("pairing cancelled; no key was saved");
    }
    let approver = (
        offer.approver_public().clone(),
        offer.approver().label.clone(),
    );
    offer.accept_with_history(requester.relay(), vault).await?;
    println!("Paired. The workspace key is saved on this device.");
    Ok(approver)
}

/// The device to approve when no ID was given. Phones don't show theirs.
pub(crate) async fn only_waiting_device(
    relay: &RelayClient,
    engine: &RdioEngine,
) -> anyhow::Result<String> {
    let mut ids = waiting_device_ids(relay, engine).await?;
    if ids.len() > 1 {
        println!("Several devices are waiting:");
        for id in &ids {
            match find_pending_device(relay, engine, id).await {
                Ok(device) => println!("  {}  {}", device.peer().device_id, device.peer().label),
                Err(e) => println!("  one that can't be verified: {e}"),
            }
        }
        bail!("choose one with `rdio approve-device <DEVICE_ID>`");
    }
    ids.pop()
        .context("no device is waiting; start pairing on the new device first, then try again")
}

/// Shows a waiting device's Safety Number and sends it the workspace key once the user confirms.
pub(crate) async fn approve_device(
    relay: &RelayClient,
    engine: &RdioEngine,
    device_id: &str,
) -> anyhow::Result<()> {
    let pending = find_pending_device(relay, engine, device_id).await?;
    let peer = pending.peer();
    println!("'{}' ({}) wants to join.", peer.label, peer.device_id);
    println!("It will be able to read everything in this workspace.");
    println!("Safety Number: {}", peer.safety_number);
    if !confirm("Does the new device show the same number?")? {
        match decline(relay, engine.workspace_id(), &peer.device_id).await {
            Ok(DeclineOutcome::Declined) => bail!("declined; no key was sent"),
            Ok(DeclineOutcome::AlreadyApproved) => {
                bail!("no key was sent, but another of your devices already approved this one")
            }
            Err(e) => bail!("no key was sent, but the new device could not be told: {e}"),
        }
    }
    approve(relay, engine, &pending).await?;
    println!("Approved. Now confirm the number on '{}'.", peer.label);
    Ok(())
}

/// Shows a guest's Safety Number and sends them the channel's key once the user confirms.
pub(crate) async fn approve_guest(
    relay: &RelayClient,
    engine: &RdioEngine,
    invite_code: &str,
) -> anyhow::Result<()> {
    let invite = relay.get_channel_invite(invite_code).await?;
    let request = JoinRequest::verify(engine, &invite)?;
    let (guest, channel) = (request.peer(), request.channel_id());
    println!("'{}' wants to join #{channel}.", guest.label);
    println!("Safety Number: {}", guest.safety_number);
    if !confirm("Does their device show the same number?")? {
        bail!("not approved; no key was sent");
    }
    request.approve(relay, engine).await?;
    println!("Approved. '{}' can now read #{channel}.", guest.label);
    Ok(())
}

async fn wait_for_offer(requester: &PairingRequester<'_>) -> anyhow::Result<PairingOffer> {
    loop {
        if let Some(offer) = requester.poll_offer().await? {
            return Ok(offer);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn confirm(question: &str) -> io::Result<bool> {
    print!("{question} [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(is_yes(&answer))
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod tests {
    use super::is_yes;

    #[test]
    fn only_an_explicit_yes_confirms() {
        for answer in ["y\n", "Y", " yes \n"] {
            assert!(is_yes(answer), "{answer:?}");
        }
        for answer in ["", "\n", "n\n", "no", "yep", "1"] {
            assert!(!is_yes(answer), "{answer:?}");
        }
    }
}
