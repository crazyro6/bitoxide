//! Touch ID, or the Mac's password if it cannot be used.
//!
//! What locks the account is in the keyring. Having the Mac itself hold it back without the
//! fingerprint is only allowed to programs signed with a paid Apple account.

use std::sync::mpsc;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use zeroize::Zeroizing;

use super::{Hello, SystemHello, signature};

const HOW: LAPolicy = LAPolicy::DeviceOwnerAuthentication;

impl Hello for SystemHello {
    /// With a fingerprint: without it nothing is more convenient than the master password.
    fn available(&self) -> bool {
        // SAFETY: it is a new object, and only this thread uses it.
        unsafe {
            LAContext::new()
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    }

    fn confirm(&self, text: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        let replies = RcBlock::new(move |yes: Bool, _: *mut NSError| {
            let _ = tx.send(yes.as_bool());
        });
        // SAFETY: the object lives until the answer arrives, which the system always gives once.
        unsafe {
            let context = LAContext::new();
            context.evaluatePolicy_localizedReason_reply(HOW, &NSString::from_str(text), &replies);
            rx.recv().unwrap_or(false)
        }
    }

    fn sign(&self, challenge: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if !self.confirm("Bitoxide") {
            return None;
        }
        signature(challenge)
    }
}
