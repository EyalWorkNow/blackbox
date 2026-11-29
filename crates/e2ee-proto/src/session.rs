//! Sessions after pairing: `Noise_KK_25519_ChaChaPoly_BLAKE2s`, one Noise session per purpose.
//!
//! Flow through the relay (mobile = initiator, desktop = responder):
//! 1. `ClientHello` (clear): session id, purpose, both device ids, offered versions.
//! 2. `ServerHello` (clear): selected version + fresh 32-byte responder nonce.
//! 3. Noise KK msg1 (initiator, empty payload), 4. Noise KK msg2 (responder, empty payload).
//!
//! Both hellos are hashed into the Noise prologue *exactly as each side sent or received
//! them*. A relay that edits the offer list, the selection, the purpose or the ids makes
//! the prologues differ, and msg1 fails to decrypt. The responder nonce makes a recorded
//! msg1 useless in any later handshake. Version policy (`MIN_VERSION`) refuses downgrades
//! even if both hellos are rewritten consistently.

use std::collections::{HashMap, HashSet};

use crate::frame::{self, Frame};
use crate::identity::{DeviceKeys, PinnedPeer};
use crate::{DeviceId, E2eeError, NOISE_MAX_MSG, Result, SESSION_NOISE_V1, random, sas_from_handshake_hash};

/// Versions this build implements. Only v1 exists; v0 is a placeholder for "anything
/// older/weaker" so downgrade attempts can be represented and refused.
pub const SUPPORTED_VERSIONS: &[u16] = &[1];
pub const MIN_VERSION: u16 = 1;
const MAX_OFFERED: usize = 8;
/// Rekey each direction at least this often (messages). Noise nonces are 64-bit, so this
/// is about limiting the data under one key, not nonce exhaustion.
pub const REKEY_AFTER_MESSAGES: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    Control = 1,
    Terminal = 2,
    Files = 3,
}

impl Purpose {
    fn from_u8(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Purpose::Control),
            2 => Ok(Purpose::Terminal),
            3 => Ok(Purpose::Files),
            _ => Err(E2eeError::Protocol("unknown purpose")),
        }
    }

    /// Per-purpose frame allow-list.
    pub fn allows(self, t: u8) -> bool {
        use frame::*;
        matches!(
            (self, t),
            (_, T_REKEY | T_CLOSE)
                | (Purpose::Control, T_CONTROL)
                | (Purpose::Terminal, T_TERMINAL)
                | (Purpose::Files, T_FILE_START | T_FILE_CHUNK | T_FILE_END)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub session_id: [u8; 16],
    pub purpose: Purpose,
    pub initiator: DeviceId,
    pub responder: DeviceId,
    pub offered: Vec<u16>,
}

impl ClientHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.session_id);
        v.push(self.purpose as u8);
        v.extend_from_slice(&self.initiator);
        v.extend_from_slice(&self.responder);
        v.push(self.offered.len() as u8);
        for x in &self.offered {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 50 {
            return Err(E2eeError::Protocol("client hello too short"));
        }
        let n = b[49] as usize;
        if n == 0 || n > MAX_OFFERED || b.len() != 50 + 2 * n {
            return Err(E2eeError::Protocol("client hello offer list"));
        }
        Ok(ClientHello {
            session_id: b[0..16].try_into().unwrap(),
            purpose: Purpose::from_u8(b[16])?,
            initiator: b[17..33].try_into().unwrap(),
            responder: b[33..49].try_into().unwrap(),
            offered: b[50..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub selected: u16,
    pub responder_nonce: [u8; 32],
}

impl ServerHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.selected.to_be_bytes().to_vec();
        v.extend_from_slice(&self.responder_nonce);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 34 {
            return Err(E2eeError::Protocol("server hello length"));
        }
        Ok(ServerHello {
            selected: u16::from_be_bytes([b[0], b[1]]),
            responder_nonce: b[2..].try_into().unwrap(),
        })
    }
}

fn prologue(client_hello: &[u8], server_hello: &[u8]) -> Vec<u8> {
    let mut p = b"BLACKBOX-E2EE session".to_vec();
    p.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    p.extend_from_slice(client_hello);
    p.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    p.extend_from_slice(server_hello);
    p
}

fn noise_pattern(version: u16) -> Result<&'static str> {
    if version < MIN_VERSION {
        return Err(E2eeError::DowngradeRefused {
            version,
            minimum: MIN_VERSION,
        });
    }
    match version {
        1 => Ok(SESSION_NOISE_V1),
        _ => Err(E2eeError::NoCommonVersion),
    }
}

// ---------------------------------------------------------------- initiator (mobile)

pub struct Initiator {
    hello: Vec<u8>,
    offered: Vec<u16>,
    peer: PinnedPeer,
    purpose: Purpose,
}

pub struct InitiatorAwaitingMsg2 {
    hs: snow::HandshakeState,
    purpose: Purpose,
}

impl Initiator {
    pub fn hello(keys: &DeviceKeys, peer: &PinnedPeer, purpose: Purpose) -> (Self, Vec<u8>) {
        let ch = ClientHello {
            session_id: random(),
            purpose,
            initiator: keys.device_id,
            responder: peer.device_id,
            offered: SUPPORTED_VERSIONS.to_vec(),
        };
        let bytes = ch.encode();
        (
            Initiator {
                hello: bytes.clone(),
                offered: ch.offered,
                peer: peer.clone(),
                purpose,
            },
            bytes,
        )
    }

    pub fn on_server_hello(self, keys: &DeviceKeys, sh_bytes: &[u8]) -> Result<(InitiatorAwaitingMsg2, Vec<u8>)> {
        let sh = ServerHello::decode(sh_bytes)?;
        let pattern = noise_pattern(sh.selected)?;
        if !self.offered.contains(&sh.selected) {
            return Err(E2eeError::Protocol("server selected a version we did not offer"));
        }
        let mut hs = snow::Builder::new(pattern.parse()?)
            .local_private_key(&keys.static_private)?
            .remote_public_key(&self.peer.static_public)?
            .prologue(&prologue(&self.hello, sh_bytes))?
            .build_initiator()?;
        let mut out = vec![0u8; NOISE_MAX_MSG];
        // Empty payload: KK msg1 has no forward secrecy and is replayable, so no 0-RTT data.
        let n = hs.write_message(&[], &mut out)?;
        out.truncate(n);
        Ok((
            InitiatorAwaitingMsg2 {
                hs,
                purpose: self.purpose,
            },
            out,
        ))
    }
}

impl InitiatorAwaitingMsg2 {
    pub fn finish(mut self, msg2: &[u8]) -> Result<Channel> {
        let mut buf = vec![0u8; NOISE_MAX_MSG];
        let n = self.hs.read_message(msg2, &mut buf)?;
        if n != 0 {
            return Err(E2eeError::Protocol("unexpected handshake payload"));
        }
        Channel::new(self.hs, self.purpose)
    }
}

// ---------------------------------------------------------------- responder (desktop)

/// The desktop's pinned peers and revocations. Revocation is permanent for a device id.
#[derive(Default)]
pub struct PeerStore {
    pins: HashMap<DeviceId, PinnedPeer>,
    revoked: HashSet<DeviceId>,
}

impl PeerStore {
    pub fn pin(&mut self, p: PinnedPeer) -> Result<()> {
        if self.revoked.contains(&p.device_id) {
            return Err(E2eeError::PeerRevoked);
        }
        self.pins.insert(p.device_id, p);
        Ok(())
    }

    pub fn revoke(&mut self, id: &DeviceId) {
        self.pins.remove(id);
        self.revoked.insert(*id);
    }

    fn lookup(&self, id: &DeviceId) -> Result<&PinnedPeer> {
        if self.revoked.contains(id) {
            return Err(E2eeError::PeerRevoked);
        }
        self.pins.get(id).ok_or(E2eeError::UnknownPeer)
    }
}

pub struct ResponderAwaitingMsg1 {
    hs: snow::HandshakeState,
    purpose: Purpose,
}

pub fn respond_hello(
    keys: &DeviceKeys,
    peers: &PeerStore,
    ch_bytes: &[u8],
) -> Result<(ResponderAwaitingMsg1, Vec<u8>)> {
    let ch = ClientHello::decode(ch_bytes)?;
    if ch.responder != keys.device_id {
        return Err(E2eeError::Protocol("hello addressed to another device"));
    }
    let peer = peers.lookup(&ch.initiator)?;
    let selected = match ch
        .offered
        .iter()
        .copied()
        .filter(|v| SUPPORTED_VERSIONS.contains(v))
        .max()
    {
        Some(v) => v,
        None => {
            let best = ch.offered.iter().copied().max().unwrap_or(0);
            return Err(if best < MIN_VERSION {
                E2eeError::DowngradeRefused {
                    version: best,
                    minimum: MIN_VERSION,
                }
            } else {
                E2eeError::NoCommonVersion
            });
        }
    };
    let pattern = noise_pattern(selected)?;
    let sh = ServerHello {
        selected,
        responder_nonce: random(),
    }
    .encode();
    let hs = snow::Builder::new(pattern.parse()?)
        .local_private_key(&keys.static_private)?
        .remote_public_key(&peer.static_public)?
        .prologue(&prologue(ch_bytes, &sh))?
        .build_responder()?;
    Ok((
        ResponderAwaitingMsg1 {
            hs,
            purpose: ch.purpose,
        },
        sh,
    ))
}

impl ResponderAwaitingMsg1 {
    pub fn finish(mut self, msg1: &[u8]) -> Result<(Channel, Vec<u8>)> {
        let mut buf = vec![0u8; NOISE_MAX_MSG];
        let n = self.hs.read_message(msg1, &mut buf)?;
        if n != 0 {
            return Err(E2eeError::Protocol("0-RTT payload not allowed"));
        }
        let mut out = vec![0u8; NOISE_MAX_MSG];
        let m = self.hs.write_message(&[], &mut out)?;
        out.truncate(m);
        Ok((Channel::new(self.hs, self.purpose)?, out))
    }
}

// ---------------------------------------------------------------- transport

/// An established, single-purpose, fail-closed channel.
pub struct Channel {
    ts: snow::TransportState,
    purpose: Purpose,
    handshake_hash: Vec<u8>,
    sent_since_rekey: u64,
    closed: bool,
}

impl Channel {
    fn new(hs: snow::HandshakeState, purpose: Purpose) -> Result<Self> {
        let handshake_hash = hs.get_handshake_hash().to_vec();
        Ok(Channel {
            ts: hs.into_transport_mode()?,
            purpose,
            handshake_hash,
            sent_since_rekey: 0,
            closed: false,
        })
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub fn sas(&self) -> String {
        sas_from_handshake_hash(&self.handshake_hash)
    }

    pub fn needs_rekey(&self) -> bool {
        self.sent_since_rekey >= REKEY_AFTER_MESSAGES
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn seal(&mut self, f: &Frame) -> Result<Vec<u8>> {
        if self.closed {
            return Err(E2eeError::Protocol("channel closed"));
        }
        if !self.purpose.allows(f.type_byte()) {
            return Err(E2eeError::FrameNotAllowed {
                purpose: self.purpose,
                frame_type: f.type_byte(),
            });
        }
        let pt = f.encode()?;
        let mut out = vec![0u8; pt.len() + crate::AEAD_TAG];
        let n = self.ts.write_message(&pt, &mut out)?;
        out.truncate(n);
        self.sent_since_rekey += 1;
        match f {
            Frame::Rekey => {
                self.ts.rekey_outgoing();
                self.sent_since_rekey = 0;
            }
            Frame::Close => self.closed = true,
            _ => {}
        }
        Ok(out)
    }

    /// Any failure closes the channel (fail closed). The caller re-handshakes.
    pub fn open(&mut self, ct: &[u8]) -> Result<Frame> {
        if self.closed {
            return Err(E2eeError::Protocol("channel closed"));
        }
        let r = self.open_inner(ct);
        if r.is_err() {
            self.closed = true;
        }
        r
    }

    fn open_inner(&mut self, ct: &[u8]) -> Result<Frame> {
        if ct.len() > NOISE_MAX_MSG {
            return Err(E2eeError::FrameTooLarge {
                len: ct.len(),
                max: NOISE_MAX_MSG,
            });
        }
        let mut buf = vec![0u8; ct.len()];
        let n = self.ts.read_message(ct, &mut buf)?;
        let f = Frame::decode(&buf[..n])?;
        if !self.purpose.allows(f.type_byte()) {
            return Err(E2eeError::FrameNotAllowed {
                purpose: self.purpose,
                frame_type: f.type_byte(),
            });
        }
        match f {
            Frame::Rekey => self.ts.rekey_incoming(),
            Frame::Close => self.closed = true,
            _ => {}
        }
        Ok(f)
    }
}
