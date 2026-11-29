//! QR-verified pairing: `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`.
//!
//! The desktop shows a QR code with its device id, Noise static public key, identity public
//! key, a one-time 256-bit PSK and an expiry. The mobile scans it (the out-of-band channel
//! the relay cannot touch) and runs IKpsk1 through the relay:
//! * IK: the mobile already knows the desktop static key from the QR, so a relay that
//!   answers with its own key cannot complete the handshake.
//! * psk1: only a party that saw the QR can produce a msg1 the desktop accepts (the PSK is
//!   mixed in before msg1's payload is encrypted), so a relay
//!   cannot pair its own key with the desktop.
//!
//! Each side then pins the other's static and identity keys.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::identity::{DeviceKeys, IDENTITY_PUB_LEN, PinnedPeer, StaticCert};
use crate::{DeviceId, E2eeError, NOISE_MAX_MSG, PAIRING_NOISE, Result, random, sas_from_handshake_hash};

const QR_PREFIX: &str = "BBX1.";
const QR_VERSION: u8 = 1;
const QR_RAW_LEN: usize = 1 + 16 + 32 + IDENTITY_PUB_LEN + 32 + 8;
/// Failed msg1 attempts before an open offer is invalidated.
pub const MAX_PAIRING_FAILURES: u8 = 3;

#[derive(Clone)]
pub struct PairingOffer {
    pub desktop_id: DeviceId,
    pub desktop_static: [u8; 32],
    pub desktop_identity: [u8; IDENTITY_PUB_LEN],
    psk: [u8; 32],
    pub expires_at: u64,
}

impl PairingOffer {
    /// The string encoded into the QR code. It contains the one-time secret.
    pub fn to_qr_string(&self) -> String {
        let mut raw = Vec::with_capacity(QR_RAW_LEN);
        raw.push(QR_VERSION);
        raw.extend_from_slice(&self.desktop_id);
        raw.extend_from_slice(&self.desktop_static);
        raw.extend_from_slice(&self.desktop_identity);
        raw.extend_from_slice(&self.psk);
        raw.extend_from_slice(&self.expires_at.to_be_bytes());
        format!("{QR_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn from_qr_string(s: &str, now: u64) -> Result<Self> {
        let body = s.strip_prefix(QR_PREFIX).ok_or(E2eeError::QrMalformed("prefix"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| E2eeError::QrMalformed("encoding"))?;
        if raw.len() != QR_RAW_LEN {
            return Err(E2eeError::QrMalformed("length"));
        }
        if raw[0] != QR_VERSION {
            return Err(E2eeError::QrMalformed("version"));
        }
        let o = PairingOffer {
            desktop_id: raw[1..17].try_into().unwrap(),
            desktop_static: raw[17..49].try_into().unwrap(),
            desktop_identity: raw[49..82].try_into().unwrap(),
            psk: raw[82..114].try_into().unwrap(),
            expires_at: u64::from_be_bytes(raw[114..122].try_into().unwrap()),
        };
        if now >= o.expires_at {
            return Err(E2eeError::QrExpired);
        }
        Ok(o)
    }

    fn prologue(&self) -> Vec<u8> {
        let mut p = b"BLACKBOX-E2EE pairing v1".to_vec();
        p.extend_from_slice(&self.desktop_id);
        p.extend_from_slice(&self.desktop_static);
        p.extend_from_slice(&self.desktop_identity);
        p.extend_from_slice(&self.expires_at.to_be_bytes());
        p
    }
}

pub struct PairingResult {
    pub peer: PinnedPeer,
    /// 6-digit code derived from the handshake hash; both screens show it.
    pub sas: String,
}

/// Desktop side: one open offer, single use, short-lived.
pub struct DesktopPairing {
    offer: PairingOffer,
    open: bool,
    failures: u8,
}

impl DesktopPairing {
    pub fn new(keys: &DeviceKeys, now: u64, ttl_secs: u64) -> Self {
        DesktopPairing {
            offer: PairingOffer {
                desktop_id: keys.device_id,
                desktop_static: keys.static_public.as_slice().try_into().unwrap(),
                desktop_identity: keys.identity_public(),
                psk: random(),
                expires_at: now + ttl_secs,
            },
            open: true,
            failures: 0,
        }
    }

    pub fn qr_string(&self) -> String {
        self.offer.to_qr_string()
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Process the mobile's msg1 and produce msg2.
    pub fn respond(&mut self, keys: &DeviceKeys, msg1: &[u8], now: u64) -> Result<(Vec<u8>, PairingResult)> {
        if !self.open {
            return Err(E2eeError::PairingClosed);
        }
        if now >= self.offer.expires_at {
            self.open = false;
            return Err(E2eeError::QrExpired);
        }
        match self.respond_inner(keys, msg1, now) {
            Ok(r) => {
                self.open = false; // single use
                Ok(r)
            }
            Err(e) => {
                self.failures += 1;
                if self.failures >= MAX_PAIRING_FAILURES {
                    self.open = false;
                }
                Err(e)
            }
        }
    }

    fn respond_inner(&self, keys: &DeviceKeys, msg1: &[u8], now: u64) -> Result<(Vec<u8>, PairingResult)> {
        let mut hs = snow::Builder::new(PAIRING_NOISE.parse()?)
            .local_private_key(&keys.static_private)?
            .psk(1, &self.offer.psk)?
            .prologue(&self.offer.prologue())?
            .build_responder()?;
        let mut buf = vec![0u8; NOISE_MAX_MSG];
        let n = hs.read_message(msg1, &mut buf)?;
        let cert = StaticCert::decode(&buf[..n])?;
        let rs = hs
            .get_remote_static()
            .ok_or(E2eeError::Protocol("no remote static"))?
            .to_vec();
        cert.verify(&rs)?;

        let mine = keys.static_cert(now).encode();
        let mut out = vec![0u8; NOISE_MAX_MSG];
        let m = hs.write_message(&mine, &mut out)?;
        out.truncate(m);
        if !hs.is_handshake_finished() {
            return Err(E2eeError::Protocol("pairing handshake not finished"));
        }
        let sas = sas_from_handshake_hash(hs.get_handshake_hash());
        Ok((
            out,
            PairingResult {
                peer: PinnedPeer {
                    device_id: cert.device_id,
                    static_public: cert.static_public,
                    identity_public: cert.identity_public,
                },
                sas,
            },
        ))
    }
}

/// Mobile side.
pub struct MobilePairing {
    hs: snow::HandshakeState,
    offer: PairingOffer,
}

impl MobilePairing {
    /// Scan the QR string and produce msg1.
    pub fn start(keys: &DeviceKeys, qr: &str, now: u64) -> Result<(Self, Vec<u8>)> {
        let offer = PairingOffer::from_qr_string(qr, now)?;
        let mut hs = snow::Builder::new(PAIRING_NOISE.parse()?)
            .local_private_key(&keys.static_private)?
            .remote_public_key(&offer.desktop_static)?
            .psk(1, &offer.psk)?
            .prologue(&offer.prologue())?
            .build_initiator()?;
        let mut out = vec![0u8; NOISE_MAX_MSG];
        let n = hs.write_message(&keys.static_cert(now).encode(), &mut out)?;
        out.truncate(n);
        Ok((MobilePairing { hs, offer }, out))
    }

    pub fn finish(mut self, msg2: &[u8]) -> Result<PairingResult> {
        let mut buf = vec![0u8; NOISE_MAX_MSG];
        let n = self.hs.read_message(msg2, &mut buf)?;
        let cert = StaticCert::decode(&buf[..n])?;
        cert.verify(&self.offer.desktop_static)?;
        if cert.identity_public != self.offer.desktop_identity {
            return Err(E2eeError::KeySubstitution("desktop identity key differs from QR"));
        }
        if cert.device_id != self.offer.desktop_id {
            return Err(E2eeError::KeySubstitution("desktop device id differs from QR"));
        }
        if !self.hs.is_handshake_finished() {
            return Err(E2eeError::Protocol("pairing handshake not finished"));
        }
        Ok(PairingResult {
            peer: PinnedPeer {
                device_id: cert.device_id,
                static_public: cert.static_public,
                identity_public: cert.identity_public,
            },
            sas: sas_from_handshake_hash(self.hs.get_handshake_hash()),
        })
    }
}
