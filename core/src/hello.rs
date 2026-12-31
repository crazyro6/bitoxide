//! The system confirms who the person is: Windows Hello, Touch ID or the user's password on Linux.
//! Here it is only asked; what is done with the answer is in `quick_unlock`.

use zeroize::Zeroizing;

/// Checks that the person is present. Calls block until the person answers: never call them from
/// worker threads.
pub trait Hello: Send + Sync {
    /// Whether this computer has it set up.
    fn available(&self) -> bool;
    /// Only yes or no. `false` also when cancelled.
    fn confirm(&self, text: &str) -> bool;
    /// Signs with a key kept by the system. The same challenge always gives the same signature.
    /// `None` if it is cancelled.
    fn sign(&self, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

/// The real one. It carries the window the question is attached to, only needed on Windows.
pub struct SystemHello(pub isize);

#[cfg(target_os = "linux")]
mod on_linux;
#[cfg(target_os = "macos")]
mod on_mac;
#[cfg(windows)]
mod on_windows;

/// What stands in for a signature where the system only says yes or no: the challenge with a secret
/// from the keyring.
#[cfg(unix)]
fn signature(challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let secret = crate::keyring::key("open", true)
        .inspect_err(|e| eprintln!("{e:#}"))
        .ok()?;
    let secret = Zeroizing::new(secret.to_base64().to_string());
    Some(Zeroizing::new([challenge, secret.as_bytes()].concat()))
}

/// Answers what it is told, without asking anyone.
#[cfg(any(test, feature = "tests"))]
#[derive(Default)]
pub struct TestHello {
    pub yes: std::sync::atomic::AtomicBool,
    /// How many times it was asked.
    pub times: std::sync::atomic::AtomicU32,
}

#[cfg(any(test, feature = "tests"))]
impl TestHello {
    fn ask_user(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.times.fetch_add(1, SeqCst);
        self.yes.load(SeqCst)
    }
}

#[cfg(any(test, feature = "tests"))]
impl Hello for TestHello {
    fn available(&self) -> bool {
        true
    }

    fn confirm(&self, _: &str) -> bool {
        self.ask_user()
    }

    fn sign(&self, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.ask_user()
            .then(|| Zeroizing::new([challenge, b"made-up key"].concat()))
    }
}

/// The Windows component is there and answers. It asks the person nothing.
#[cfg(all(test, windows))]
#[test]
fn windows_says_if_hello_is_there() {
    println!("Windows Hello: {}", SystemHello(0).available());
    let r = windows::Security::Credentials::UI::UserConsentVerifier::CheckAvailabilityAsync();
    r.unwrap().join().unwrap();
}

#[cfg(all(test, unix))]
#[test]
fn same_challenge_gives_same_signature() {
    let one = signature(b"challenge").unwrap();
    assert_eq!(one, signature(b"challenge").unwrap());
    assert_ne!(one, signature(b"other").unwrap());
    println!("can ask: {}", SystemHello(0).available());
}
