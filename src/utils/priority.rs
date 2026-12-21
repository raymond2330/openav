//! CPU scheduling hints for Boost-mode scan threads.
//!
//! Only the calling thread is changed, so real-time protection and the UI keep their
//! normal priority. Effects (measured reasoning, see docs/usage.md#boost-mode):
//! * **Above-normal priority** — scan threads win CPU time when other programs compete.
//!   On an idle PC this makes no difference.
//! * **No power throttling (EcoQoS)** — Windows 11 may run threads of background or
//!   minimised apps on efficiency settings; opting out keeps scans at full speed while
//!   the window is not in focus.
//!
//! On Linux and macOS raising priority needs administrator rights, so this is a no-op
//! there (Boost mode still uses all cores and the scan cache).

/// Applies the boost hints to the current thread. Failures are logged and ignored —
/// they only affect speed, never correctness.
pub fn boost_current_thread() {
    #[cfg(windows)]
    windows_impl::boost_current_thread();
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadInformation, SetThreadPriority, ThreadPowerThrottling,
        THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        THREAD_POWER_THROTTLING_STATE, THREAD_PRIORITY_ABOVE_NORMAL,
    };

    pub fn boost_current_thread() {
        // SAFETY: GetCurrentThread returns a pseudo-handle valid for the calling thread;
        // the structure passed to SetThreadInformation lives for the duration of the call
        // and its size is passed explicitly.
        unsafe {
            let thread = GetCurrentThread();
            if SetThreadPriority(thread, THREAD_PRIORITY_ABOVE_NORMAL) == 0 {
                tracing::debug!(
                    "SetThreadPriority failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            // ControlMask selects the policy we set; StateMask = 0 means "never throttle".
            let state = THREAD_POWER_THROTTLING_STATE {
                Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: 0,
            };
            let ok = SetThreadInformation(
                thread,
                ThreadPowerThrottling,
                &state as *const THREAD_POWER_THROTTLING_STATE as *const c_void,
                std::mem::size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
            );
            if ok == 0 {
                // Not supported before Windows 10 1709; harmless.
                tracing::debug!(
                    "SetThreadInformation failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}
