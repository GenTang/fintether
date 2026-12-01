//! Serialize A-17 tests that share process-global checkpoint environment variables.

use std::sync::{Mutex, MutexGuard};

pub(super) fn lock() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
