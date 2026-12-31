//! Windows Hello: the face, the fingerprint or the Windows PIN.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use windows::{
    Security::{
        Credentials::{
            KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
            UI::{
                UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
            },
        },
        Cryptography::CryptographicBuffer,
    },
    Win32::{
        Foundation::HWND,
        System::WinRT::IUserConsentVerifierInterop,
        UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow},
    },
    core::{Array, HSTRING, Result, factory, h, w},
};
use windows_future::IAsyncOperation;
use zeroize::Zeroizing;

use super::{Hello, SystemHello};

/// Different from the official app's, so as not to share its key. Do not change it: the envelopes
/// already saved depend on it.
const NAME: &HSTRING = h!("bitoxide");

impl Hello for SystemHello {
    fn available(&self) -> bool {
        let r = UserConsentVerifier::CheckAvailabilityAsync().and_then(|r| r.join());
        matches!(
            r,
            Ok(UserConsentVerifierAvailability::Available
                | UserConsentVerifierAvailability::DeviceBusy)
        )
    }

    fn confirm(&self, text: &str) -> bool {
        confirm(self.0, text).unwrap_or(false)
    }

    fn sign(&self, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        sign(challenge).ok().flatten()
    }
}

fn confirm(window: isize, text: &str) -> Result<bool> {
    let question = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
    // SAFETY: if the window no longer exists, Windows returns an error.
    let r: IAsyncOperation<UserConsentVerificationResult> = unsafe {
        question.RequestVerificationForWindowAsync(HWND(window as _), &HSTRING::from(text))?
    };
    Ok(r.join()? == UserConsentVerificationResult::Verified)
}

/// This Windows question does not come to the front by itself, and otherwise the face and the
/// fingerprint fail. The official app does the same.
struct InFront(Arc<AtomicBool>);

impl InFront {
    fn new() -> Self {
        let keep_going = Arc::new(AtomicBool::new(true));
        let theirs = keep_going.clone();
        std::thread::spawn(move || {
            while theirs.load(Ordering::Relaxed) {
                // SAFETY: the name is a fixed string; the window may not exist.
                unsafe {
                    if let Ok(v) = FindWindowW(w!("Credential Dialog Xaml Host"), None) {
                        let _ = SetForegroundWindow(v);
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        Self(keep_going)
    }
}

impl Drop for InFront {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

fn sign(challenge: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let _in_front = InFront::new();
    let create = KeyCredentialCreationOption::FailIfExists;
    let mut r = KeyCredentialManager::RequestCreateAsync(NAME, create)?.join()?;
    if r.Status()? == KeyCredentialStatus::CredentialAlreadyExists {
        r = KeyCredentialManager::OpenAsync(NAME)?.join()?;
    }
    if r.Status()? != KeyCredentialStatus::Success {
        return Ok(None);
    }
    let challenge = CryptographicBuffer::CreateFromByteArray(challenge)?;
    let r = r.Credential()?.RequestSignAsync(&challenge)?.join()?;
    if r.Status()? != KeyCredentialStatus::Success {
        return Ok(None);
    }
    let mut signature = Array::new();
    CryptographicBuffer::CopyToByteArray(&r.Result()?, &mut signature)?;
    Ok(Some(Zeroizing::new(signature.to_vec())))
}
