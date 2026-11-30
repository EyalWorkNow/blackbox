//! View state shared between the native open pipeline and the WebView.
//!
//! Concurrency (DESKTOP-02): every open bumps a generation counter; a result
//! is only accepted if its generation is still current, so a slow earlier
//! open can never replace a newer one. Plaintext is held in a single one-shot
//! slot and handed out once, only for the matching random token.

use crate::capture::CaptureStatus;
use crate::helper::{Enrollment, Outcome};
use serde::Serialize;
use std::sync::Mutex;

pub const MAX_IN_FLIGHT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum View {
    Idle,
    Opening,
    Denied {
        reason_code: String,
    },
    /// Plaintext is waiting in the one-shot slot for `token`. `user`/`device` are the
    /// watermark labels (may be empty).
    Allowed {
        session_id: String,
        token: String,
        user: String,
        device: String,
    },
    /// Device enrollment result (`device_state`: the control plane's state, e.g. pending).
    Enrolled {
        device_state: String,
        device: String,
        device_id: String,
    },
    /// Rotation would replace a key enrolled in these tenants: ask before doing it.
    ConfirmRotate {
        tenants: Vec<String>,
    },
    /// Data Pool catalog: tenants the user administers and their active assets.
    Catalog {
        tenants: Vec<crate::helper::CatalogTenant>,
    },
    /// A protected document was uploaded as `version_seq` of `asset_id`.
    Uploaded {
        asset_id: String,
        version_seq: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewStateDto {
    pub generation: u64,
    pub capture: CaptureStatus,
    #[serde(flatten)]
    pub view: View,
}

struct Inner {
    generation: u64,
    in_flight: usize,
    view: View,
    doc: Option<(String, Vec<u8>)>,
    capture: CaptureStatus,
}

pub struct AppState {
    inner: Mutex<Inner>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                generation: 0,
                in_flight: 0,
                view: View::Idle,
                doc: None,
                capture: CaptureStatus::Unsupported,
            }),
        }
    }
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Token format accepted from the WebView: exactly 32 lowercase hex chars.
pub fn valid_token(t: &str) -> bool {
    t.len() == 32 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl AppState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_capture(&self, c: CaptureStatus) {
        self.lock().capture = c;
    }

    /// Starts an open. Returns `None` if too many opens are in flight.
    pub fn begin_open(&self) -> Option<u64> {
        let mut g = self.lock();
        g.generation += 1;
        g.doc = None; // previous plaintext is dropped as soon as a new open starts
        if g.in_flight >= MAX_IN_FLIGHT {
            g.view = View::Denied {
                reason_code: crate::helper::DEPENDENCY_UNAVAILABLE.into(),
            };
            return None;
        }
        g.in_flight += 1;
        g.view = View::Opening;
        Some(g.generation)
    }

    /// Completes an open. Returns false (and discards the outcome) if a newer
    /// open has started since.
    pub fn finish_open(&self, generation: u64, outcome: Outcome) -> bool {
        let mut g = self.lock();
        g.in_flight = g.in_flight.saturating_sub(1);
        if generation != g.generation {
            return false;
        }
        match outcome {
            Outcome::Deny { reason_code } => {
                g.doc = None;
                g.view = View::Denied { reason_code };
            }
            Outcome::Allow { content, label, .. } => {
                let token = random_hex(16);
                g.doc = Some((token.clone(), content));
                g.view = View::Allowed {
                    session_id: random_hex(16),
                    token,
                    user: label.user,
                    device: label.device,
                };
            }
        }
        true
    }

    /// Shows the rotation confirmation (bumps the generation; drops any document).
    pub fn confirm_rotate(&self, tenants: Vec<String>) {
        let mut g = self.lock();
        g.generation += 1;
        g.doc = None;
        g.view = View::ConfirmRotate { tenants };
    }

    /// Completes a Data Pool step (catalog or upload) started with [`AppState::begin_open`].
    pub fn finish_view(&self, generation: u64, view: View) -> bool {
        let mut g = self.lock();
        g.in_flight = g.in_flight.saturating_sub(1);
        if generation != g.generation {
            return false;
        }
        g.doc = None;
        g.view = view;
        true
    }

    /// Completes an enrollment started with [`AppState::begin_open`].
    pub fn finish_enroll(&self, generation: u64, e: Enrollment) -> bool {
        let mut g = self.lock();
        g.in_flight = g.in_flight.saturating_sub(1);
        if generation != g.generation {
            return false;
        }
        g.doc = None;
        g.view = match e {
            Enrollment::Enrolled {
                state,
                device,
                device_id,
                ..
            } => View::Enrolled {
                device_state: state,
                device,
                device_id,
            },
            Enrollment::Deny { reason_code } => View::Denied { reason_code },
        };
        true
    }

    pub fn snapshot(&self) -> ViewStateDto {
        let g = self.lock();
        ViewStateDto {
            generation: g.generation,
            capture: g.capture,
            view: g.view.clone(),
        }
    }

    /// One-shot hand-out of the plaintext for `token`.
    pub fn take_document(&self, token: &str) -> Option<Vec<u8>> {
        if !valid_token(token) {
            return None;
        }
        let mut g = self.lock();
        let matches = matches!(&g.doc, Some((t, _)) if ct_eq(t.as_bytes(), token.as_bytes()));
        if matches {
            g.doc.take().map(|(_, d)| d)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::deny;

    fn allow() -> Outcome {
        Outcome::Allow {
            mime: "application/pdf".into(),
            content: b"%PDF-1".to_vec(),
            label: crate::helper::Label {
                user: "alice".into(),
                device: "dev1".into(),
            },
        }
    }

    #[test]
    fn stale_result_is_discarded() {
        let s = AppState::default();
        let a = s.begin_open().unwrap();
        let b = s.begin_open().unwrap();
        assert!(!s.finish_open(a, allow()), "older open must not win");
        assert_eq!(s.snapshot().view, View::Opening);
        assert!(s.finish_open(b, deny("ACCESS_DENIED")));
        assert_eq!(
            s.snapshot().view,
            View::Denied {
                reason_code: "ACCESS_DENIED".into()
            }
        );
    }

    #[test]
    fn in_flight_is_bounded() {
        let s = AppState::default();
        for _ in 0..MAX_IN_FLIGHT {
            s.begin_open().unwrap();
        }
        assert!(s.begin_open().is_none());
        assert!(matches!(s.snapshot().view, View::Denied { .. }));
    }

    #[test]
    fn document_is_one_shot_and_token_bound() {
        let s = AppState::default();
        let g = s.begin_open().unwrap();
        assert!(s.finish_open(g, allow()));
        let View::Allowed {
            token, session_id, ..
        } = s.snapshot().view
        else {
            panic!()
        };
        assert!(valid_token(&token) && valid_token(&session_id));
        assert_ne!(token, session_id);
        assert!(s.take_document("0".repeat(32).as_str()).is_none());
        assert!(s.take_document("not-a-token").is_none());
        assert!(s.take_document(&token.to_uppercase()).is_none());
        assert_eq!(s.take_document(&token).unwrap(), b"%PDF-1");
        assert!(s.take_document(&token).is_none(), "second take must fail");
    }

    #[test]
    fn new_open_drops_previous_plaintext() {
        let s = AppState::default();
        let g = s.begin_open().unwrap();
        s.finish_open(g, allow());
        let View::Allowed { token, .. } = s.snapshot().view else {
            panic!()
        };
        s.begin_open().unwrap();
        assert!(s.take_document(&token).is_none());
    }

    #[test]
    fn dto_shape_matches_frontend() {
        let s = AppState::default();
        let g = s.begin_open().unwrap();
        s.finish_open(g, deny("POLICY_EXPIRED"));
        let j = serde_json::to_value(s.snapshot()).unwrap();
        assert_eq!(j["status"], "denied");
        assert_eq!(j["reason_code"], "POLICY_EXPIRED");
        assert_eq!(j["capture"], "unsupported");
        assert_eq!(j["generation"], 1);
    }

    #[test]
    fn allowed_carries_watermark_labels_and_enrollment_state() {
        let s = AppState::default();
        let g = s.begin_open().unwrap();
        s.finish_open(g, allow());
        let j = serde_json::to_value(s.snapshot()).unwrap();
        assert_eq!(j["user"], "alice");
        assert_eq!(j["device"], "dev1");
        let g = s.begin_open().unwrap();
        assert!(s.finish_enroll(
            g,
            Enrollment::Enrolled {
                state: "pending".into(),
                device: "dev1".into(),
                device_id: "d4d4d4d4-0000-4000-8000-00000000000d".into(),
                tenant: String::new(),
            }
        ));
        let j = serde_json::to_value(s.snapshot()).unwrap();
        assert_eq!(j["status"], "enrolled");
        assert_eq!(j["device_state"], "pending");
    }
}
