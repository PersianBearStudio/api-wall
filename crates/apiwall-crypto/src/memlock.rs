//! Best-effort memory locking.
//!
//! Honest scope (see ADR-0012): `mlock` is capped by `RLIMIT_MEMLOCK`, which can be as low as
//! 64 KiB for unprivileged processes, and `VirtualLock` is capped by the process working set.
//! Both can fail silently in practice. Neither excludes pages from a hibernation image. This
//! function therefore returns a bool and never promises more than "we tried".

/// Try to prevent the page containing `slice` from being paged out.
///
/// Returns `false` if the platform refused. Callers must not treat a `false` as fatal: the
/// vault remains fully functional, it is simply more exposed to a swap-file attacker.
pub fn try_lock(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    lock_ptr(slice.as_ptr(), slice.len())
}

pub fn try_unlock(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    unlock_ptr(slice.as_ptr(), slice.len())
}

#[cfg(unix)]
fn lock_ptr(ptr: *const u8, len: usize) -> bool {
    // SAFETY: `ptr` is valid for `len` bytes for the lifetime of the caller's borrow, and
    // mlock only registers the region with the kernel.
    unsafe { libc::mlock(ptr as *const libc::c_void, len) == 0 }
}

#[cfg(unix)]
fn unlock_ptr(ptr: *const u8, len: usize) -> bool {
    unsafe { libc::munlock(ptr as *const libc::c_void, len) == 0 }
}

#[cfg(windows)]
fn lock_ptr(ptr: *const u8, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::VirtualLock;
    unsafe { VirtualLock(ptr as *const core::ffi::c_void, len) != 0 }
}

#[cfg(windows)]
fn unlock_ptr(ptr: *const u8, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    unsafe { VirtualUnlock(ptr as *const core::ffi::c_void, len) != 0 }
}

#[cfg(not(any(unix, windows)))]
fn lock_ptr(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_ptr(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locking_is_best_effort_and_never_panics() {
        let buf = [7u8; 32];
        // Either outcome is acceptable; the point is that it does not panic on a low limit.
        let _ = try_lock(&buf);
        let _ = try_unlock(&buf);
    }
}
