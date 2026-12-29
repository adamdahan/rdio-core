//! Terminal flow for deleting the signed-in account.

use std::{
    io::{self, Write},
    path::Path,
};

use anyhow::{bail, Context};
use rdio_core::{
    account_deletion::{delete_account, deletion_options},
    browser_sign_in::BrowserSignIn,
    FileKeyVault, RelayClient,
};
use rdio_protocol::{AccountDeletionOptions, OwnershipProof, SocialProvider};

/// Deletes the account once the person has typed its email and proved that it is theirs.
pub(crate) async fn delete(
    data_dir: &Path,
    vault: &FileKeyVault,
    password: Option<String>,
) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("not signed in; run `rdio login` first")?;
    let relay = RelayClient::new(&session.relay_url, Some(session.access_token.clone()));
    let options = deletion_options(&relay).await?;

    println!("This deletes the account {} for good:", session.email);
    println!("  - your workspaces with everything in them, also for the guests of their channels");
    println!("  - your access to channels that others shared with you; what you sent there stays");
    println!("  - all keys and messages of this account on this device, also of those channels");
    println!("Your other devices are signed out, but keep what they have saved.");
    println!("Stop `rdio up` on this device before you go on.");
    if !confirmed(&session.email)? {
        bail!("not confirmed; nothing was deleted");
    }

    let proof = match password {
        Some(password) => OwnershipProof::Password { password },
        None => prove_in_browser(&relay, &options).await?,
    };
    let gone = delete_account(&relay, proof).await?;
    println!("Your account is deleted.");
    if gone.apple_still_connected {
        println!("Apple still lists rdio under Sign in with Apple. Remove it in your Apple account settings.");
    }
    gone.forget(&session, vault, data_dir, None)
        .context("your account is deleted, but some of it is still on this device")
}

async fn prove_in_browser(
    relay: &RelayClient,
    options: &AccountDeletionOptions,
) -> anyhow::Result<OwnershipProof> {
    let Some(provider) = preferred(&options.providers) else {
        bail!("nothing was deleted; add --password, or set RDIO_PASSWORD");
    };
    let sign_in = BrowserSignIn::start_deletion(relay, provider).await?;
    println!("Sign in once more to show that this account is yours. Open this page:");
    println!("{}", sign_in.authorize_url());
    Ok(sign_in.wait().await?.into_ownership_proof())
}

/// Signing in with Apple also lets the relay disconnect rdio there.
fn preferred(providers: &[SocialProvider]) -> Option<SocialProvider> {
    providers
        .iter()
        .copied()
        .find(|provider| *provider == SocialProvider::Apple)
        .or_else(|| providers.first().copied())
}

fn confirmed(email: &str) -> io::Result<bool> {
    print!("Type {email} to delete it: ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(is_confirmation(&answer, email))
}

fn is_confirmation(answer: &str, email: &str) -> bool {
    answer.trim().eq_ignore_ascii_case(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_whole_email_confirms() {
        assert!(is_confirmation(" Sam@example.com\n", "sam@example.com"));
        for answer in ["", "\n", "y", "yes", "sam", "sam@example.co"] {
            assert!(!is_confirmation(answer, "sam@example.com"));
        }
    }

    #[test]
    fn apple_is_preferred_because_it_can_be_disconnected() {
        use SocialProvider::{Apple, Google};
        assert_eq!(preferred(&[Google, Apple]), Some(Apple));
        assert_eq!(preferred(&[Google]), Some(Google));
        assert_eq!(preferred(&[]), None);
    }
}
