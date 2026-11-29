//! In-process stand-in for the cloud relay. It is **untrusted**: it routes opaque bytes by
//! device id, enforces size and queue limits, records everything it sees (a passive
//! attacker's transcript) and can run an attack hook that drops, edits, duplicates or
//! injects envelopes (an active attacker).

use std::collections::{HashMap, VecDeque};

use crate::{DeviceId, E2eeError, NOISE_MAX_MSG, Result};

/// Per-recipient queue limits (store-and-forward while a device is offline).
pub const MAX_QUEUE_FRAMES: usize = 1024;
pub const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub from: DeviceId,
    pub to: DeviceId,
    pub bytes: Vec<u8>,
}

type Hook = Box<dyn FnMut(Envelope) -> Vec<Envelope>>;

#[derive(Default)]
pub struct Relay {
    queues: HashMap<DeviceId, VecDeque<Vec<u8>>>,
    queued_bytes: HashMap<DeviceId, usize>,
    pub transcript: Vec<Envelope>,
    hook: Option<Hook>,
}

impl Relay {
    pub fn honest() -> Self {
        Relay::default()
    }

    pub fn with_attack(hook: impl FnMut(Envelope) -> Vec<Envelope> + 'static) -> Self {
        Relay {
            hook: Some(Box::new(hook)),
            ..Relay::default()
        }
    }

    pub fn send(&mut self, from: DeviceId, to: DeviceId, bytes: Vec<u8>) -> Result<()> {
        if bytes.len() > NOISE_MAX_MSG {
            return Err(E2eeError::FrameTooLarge {
                len: bytes.len(),
                max: NOISE_MAX_MSG,
            });
        }
        let env = Envelope { from, to, bytes };
        self.transcript.push(env.clone());
        let out = match self.hook.as_mut() {
            Some(h) => h(env),
            None => vec![env],
        };
        for e in out {
            let q = self.queues.entry(e.to).or_default();
            let used = self.queued_bytes.entry(e.to).or_default();
            if q.len() >= MAX_QUEUE_FRAMES || *used + e.bytes.len() > MAX_QUEUE_BYTES {
                return Err(E2eeError::QueueFull);
            }
            *used += e.bytes.len();
            q.push_back(e.bytes);
        }
        Ok(())
    }

    pub fn recv(&mut self, to: DeviceId) -> Option<Vec<u8>> {
        let b = self.queues.get_mut(&to)?.pop_front()?;
        *self.queued_bytes.get_mut(&to).unwrap() -= b.len();
        Some(b)
    }

    pub fn pending(&self, to: DeviceId) -> usize {
        self.queues.get(&to).map_or(0, |q| q.len())
    }
}
