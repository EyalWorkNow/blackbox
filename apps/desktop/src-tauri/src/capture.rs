//! Screen-capture exclusion (VIEW-04, E15).
//!
//! Windows: `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`, then the
//! affinity is read back with `GetWindowDisplayAffinity` and only reported as
//! `Active` if the read-back matches. Microsoft documents this API as *not* a
//! security feature: it excludes the window from supported OS capture paths
//! on Windows 10 2004+ while DWM composes; it does not stop cameras, kernel or
//! driver capture, VMs, or every remote-desktop path.
//!
//! macOS: `NSWindow.sharingType = NSWindowSharingNone`, read back the same way.
//! Apple documents this as excluding the window from other apps' window
//! capture; newer ScreenCaptureKit-based capture paths are reported NOT to
//! honour it, and it never stops cameras or a second machine. Not verified in
//! CI (no interactive capture there).
//!
//! Elsewhere (Linux): a no-op implementation that reports `Unsupported` and
//! never claims protection.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureStatus {
    /// Applied and confirmed by read-back.
    Active,
    /// No capture-exclusion mechanism on this platform/build.
    Unsupported,
    /// Mechanism exists but applying or confirming it failed.
    Failed,
}

pub trait CaptureProtection {
    /// Short identifier of the mechanism, for logs and the verification matrix.
    fn mechanism(&self) -> &'static str;
    /// Applies the protection to the window and reports the observed state.
    fn apply(&self) -> CaptureStatus;
}

/// Platforms without a supported mechanism.
pub struct NoopCaptureProtection;

impl CaptureProtection for NoopCaptureProtection {
    fn mechanism(&self) -> &'static str {
        "none"
    }
    fn apply(&self) -> CaptureStatus {
        CaptureStatus::Unsupported
    }
}

#[cfg(windows)]
pub use win::WindowsCaptureProtection;

#[cfg(target_os = "macos")]
pub use mac::MacCaptureProtection;

#[cfg(target_os = "macos")]
mod mac {
    use super::{CaptureProtection, CaptureStatus};
    use objc2_app_kit::{NSWindow, NSWindowSharingType};

    pub struct MacCaptureProtection {
        ns_window: *mut std::ffi::c_void,
    }

    impl MacCaptureProtection {
        /// `ns_window`: the window's `NSWindow*` (tauri `WebviewWindow::ns_window`).
        /// Must be applied on the main thread (Tauri's setup hook runs there).
        pub fn new(ns_window: *mut std::ffi::c_void) -> Self {
            Self { ns_window }
        }
    }

    impl CaptureProtection for MacCaptureProtection {
        fn mechanism(&self) -> &'static str {
            "NSWindow.sharingType = NSWindowSharingNone"
        }
        fn apply(&self) -> CaptureStatus {
            if self.ns_window.is_null() {
                return CaptureStatus::Failed;
            }
            // SAFETY: a live NSWindow owned by this process, used on the main thread.
            unsafe {
                let w: &NSWindow = &*(self.ns_window as *const NSWindow);
                w.setSharingType(NSWindowSharingType::None);
                if w.sharingType() == NSWindowSharingType::None {
                    CaptureStatus::Active
                } else {
                    CaptureStatus::Failed
                }
            }
        }
    }
}

#[cfg(windows)]
mod win {
    use super::{CaptureProtection, CaptureStatus};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetWindowDisplayAffinity, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };

    pub struct WindowsCaptureProtection {
        hwnd: HWND,
    }

    impl WindowsCaptureProtection {
        pub fn new(hwnd: HWND) -> Self {
            Self { hwnd }
        }
    }

    impl CaptureProtection for WindowsCaptureProtection {
        fn mechanism(&self) -> &'static str {
            "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)"
        }
        fn apply(&self) -> CaptureStatus {
            // SAFETY: plain Win32 calls on a window handle owned by this process.
            unsafe {
                if SetWindowDisplayAffinity(self.hwnd, WDA_EXCLUDEFROMCAPTURE).is_err() {
                    return CaptureStatus::Failed;
                }
                let mut got = 0u32;
                if GetWindowDisplayAffinity(self.hwnd, &mut got).is_err() {
                    return CaptureStatus::Failed;
                }
                if got == WDA_EXCLUDEFROMCAPTURE.0 {
                    CaptureStatus::Active
                } else {
                    CaptureStatus::Failed
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_never_claims_protection() {
        let p = NoopCaptureProtection;
        assert_eq!(p.apply(), CaptureStatus::Unsupported);
        assert_eq!(p.mechanism(), "none");
        assert_eq!(
            serde_json::to_string(&p.apply()).unwrap(),
            "\"unsupported\""
        );
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&CaptureStatus::Active).unwrap(),
            "\"active\""
        );
        assert_eq!(
            serde_json::to_string(&CaptureStatus::Failed).unwrap(),
            "\"failed\""
        );
    }

    /// Windows-only: real top-level window, real API. Asserts the result is
    /// honest: `Active` only when the read-back confirms it. Prints the
    /// observed value so CI logs record what the runner actually supports.
    #[cfg(windows)]
    #[test]
    fn windows_affinity_on_real_window_is_honest() {
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::*;
        use windows::core::w;
        unsafe {
            let hinst = GetModuleHandleW(None).unwrap();
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("bb-capture-test"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                200,
                200,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("CreateWindowExW");
            let p = WindowsCaptureProtection::new(hwnd);
            let status = p.apply();
            let mut got = 0u32;
            let _ = GetWindowDisplayAffinity(hwnd, &mut got);
            println!(
                "capture-exclusion status on this host: {status:?} (affinity read-back = {got:#x})"
            );
            match status {
                CaptureStatus::Active => assert_eq!(got, WDA_EXCLUDEFROMCAPTURE.0),
                CaptureStatus::Failed => assert_ne!(got, WDA_EXCLUDEFROMCAPTURE.0),
                CaptureStatus::Unsupported => panic!("windows impl must not report unsupported"),
            }
            let _ = DestroyWindow(hwnd);
        }
    }
}
