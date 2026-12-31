//! Polkit: the desktop asks for the user's password, or the fingerprint if it is set up.
//!
//! Polkit only says yes or no. What locks the account is in the keyring, which any program of the
//! user can read: that is why the interface warns before leaving it on after a restart.

use std::{
    collections::HashMap,
    io::Write,
    process::{Command, Stdio},
};

use zbus::{Connection, zvariant::Value};
use zeroize::Zeroizing;

use super::{Hello, SystemHello, signature};
use crate::utils::wait_for;

/// The one in `packaging/linux/io.github.crazyro6.bitoxide.policy`.
const PERMISSION: &str = "io.github.crazyro6.bitoxide.unlock";
const SERVICE: &str = "org.freedesktop.PolicyKit1";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
/// Lets it ask the person.
const ASKING: u32 = 1;

/// The `.deb` installs it. For those using the AppImage it is installed the first time they turn it
/// on.
const POLICY: &str = include_str!("../../../packaging/linux/io.github.crazyro6.bitoxide.policy");
const POLICY_PATH: &str = "/usr/share/polkit-1/actions/io.github.crazyro6.bitoxide.policy";

impl Hello for SystemHello {
    /// Whether polkit is there.
    fn available(&self) -> bool {
        wait_for(installed()).is_ok()
    }

    /// Polkit shows its permission's text, not ours.
    fn confirm(&self, _: &str) -> bool {
        let confirm = async {
            if !installed().await? {
                install()?;
            }
            ask_user().await
        };
        wait_for(confirm).unwrap_or_else(|e| {
            eprintln!("cannot ask polkit: {e}");
            false
        })
    }

    fn sign(&self, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.confirm("").then(|| signature(challenge))?
    }
}

/// Whether polkit knows the permission.
async fn installed() -> anyhow::Result<bool> {
    type Action = (
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        u32,
        u32,
        HashMap<String, String>,
    );
    let bus = Connection::system().await?;
    let r = bus
        .call_method(
            Some(SERVICE),
            PATH,
            Some(INTERFACE),
            "EnumerateActions",
            &"",
        )
        .await?;
    let all: Vec<Action> = r.body().deserialize()?;
    Ok(all.iter().any(|a| a.0 == PERMISSION))
}

/// The desktop asks for the administrator password, like the official app in the same case.
fn install() -> anyhow::Result<()> {
    let mut p = Command::new("pkexec")
        .args(["tee", POLICY_PATH])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    // Releasing it closes it, and `tee` ends.
    if let Some(mut stdin) = p.stdin.take() {
        stdin.write_all(POLICY.as_bytes())?;
    }
    anyhow::ensure!(p.wait()?.success(), "the permission is not installed");
    Ok(())
}

async fn ask_user() -> anyhow::Result<bool> {
    let bus = Connection::system().await?;
    // By the name on the bus and not by the process number, which another could reuse.
    let who = bus.unique_name().map(|n| n.to_string()).unwrap_or_default();
    let who = (
        "system-bus-name",
        HashMap::from([("name", Value::from(who))]),
    );
    let nothing = HashMap::<&str, &str>::new();
    let r = bus
        .call_method(
            Some(SERVICE),
            PATH,
            Some(INTERFACE),
            "CheckAuthorization",
            &(who, PERMISSION, nothing, ASKING, ""),
        )
        .await?;
    let (yes, ..): (bool, bool, HashMap<String, String>) = r.body().deserialize()?;
    Ok(yes)
}
