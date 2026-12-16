#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Best-effort process hardening. Both calls are allowed to fail: a sandboxed or restricted
    // environment must not prevent the application from starting.
    #[cfg(unix)]
    unsafe {
        // Block core dumps and, on Linux, same-user ptrace of this process.
        libc::setrlimit(
            libc::RLIMIT_CORE,
            &libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            },
        );
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    apiwall_desktop::run();
}
