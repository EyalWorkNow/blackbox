//! BLACKBOX E2EE transport prototype.
//!
//! Status: **PROPOSED / prototype**. Not SEC-approved, not production code. See
//! `docs/security/e2ee-protocol.md` and `docs/adr/0007-e2ee-protocol.md`.
//!
//! Rule: this crate invents no cryptography. All key exchange, AEAD and hashing is
//! done by `snow` (Noise Protocol Framework rev 34). Device-identity signatures use
//! P-256 ECDSA from RustCrypto `p256` as a software stand-in for the hardware keys
//! (Secure Enclave, StrongBox/Keystore, TPM) that only offer P-256.
//! This crate only composes those pieces: it builds prologues, encodes frames and
//! enforces policy (versions, sizes, pins, single use).

pub mod frame;
pub mod identity;
pub mod pairing;
pub mod relay;
pub mod session;

use std::fmt;

/// 16-byte random device identifier (not secret; visible to the relay for routing).
pub type DeviceId = [u8; 16];

/// Noise pattern used once, at pairing. The mobile learns the desktop static key and the
/// one-time PSK from the QR code, so it can run IK. The PSK is mixed in at the end of
/// msg1 (`psk1`), so the desktop authenticates knowledge of the QR before it pins anything.
/// (`psk2`, as in WireGuard, would let the desktop accept msg1 without PSK proof; the test
/// `relay_cannot_pair_its_own_key_without_the_qr_secret` caught exactly that.)
pub const PAIRING_NOISE: &str = "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s";
/// Noise pattern for every session after pairing: both static keys are pinned.
pub const SESSION_NOISE_V1: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";

/// Noise's hard limit on one message, including the 16-byte AEAD tag.
pub const NOISE_MAX_MSG: usize = 65_535;
pub const AEAD_TAG: usize = 16;

#[derive(Debug)]
pub enum E2eeError {
    /// Noise handshake or transport failure: bad MAC, wrong key, wrong prologue, replayed
    /// nonce. The relay tampering, splicing or replaying anything lands here.
    Crypto(snow::Error),
    QrMalformed(&'static str),
    QrExpired,
    /// The one-time pairing secret was already used or invalidated.
    PairingClosed,
    /// The peer presented a static or identity key different from the pinned one.
    KeySubstitution(&'static str),
    BadCertificate(&'static str),
    /// A version below the local minimum was offered or selected.
    DowngradeRefused {
        version: u16,
        minimum: u16,
    },
    NoCommonVersion,
    UnknownPeer,
    PeerRevoked,
    FrameTooLarge {
        len: usize,
        max: usize,
    },
    FrameMalformed(&'static str),
    FrameNotAllowed {
        purpose: session::Purpose,
        frame_type: u8,
    },
    QueueFull,
    Protocol(&'static str),
}

impl fmt::Display for E2eeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use E2eeError::*;
        match self {
            Crypto(e) => write!(
                f,
                "cryptographic check failed (tamper, replay, splice or wrong key): {e}"
            ),
            QrMalformed(why) => write!(f, "pairing QR payload malformed: {why}"),
            QrExpired => write!(f, "pairing QR payload expired"),
            PairingClosed => write!(f, "pairing secret already used or invalidated"),
            KeySubstitution(what) => write!(f, "key substitution detected: {what}"),
            BadCertificate(why) => write!(f, "static-key certificate rejected: {why}"),
            DowngradeRefused { version, minimum } => {
                write!(f, "downgrade refused: version {version} is below minimum {minimum}")
            }
            NoCommonVersion => write!(f, "no common protocol version"),
            UnknownPeer => write!(f, "peer device is not paired"),
            PeerRevoked => write!(f, "peer device is revoked"),
            FrameTooLarge { len, max } => write!(f, "frame too large: {len} > {max}"),
            FrameMalformed(why) => write!(f, "frame malformed: {why}"),
            FrameNotAllowed { purpose, frame_type } => {
                write!(f, "frame type 0x{frame_type:02x} not allowed on {purpose:?} channel")
            }
            QueueFull => write!(f, "relay queue full"),
            Protocol(why) => write!(f, "protocol violation: {why}"),
        }
    }
}

impl std::error::Error for E2eeError {}

impl From<snow::Error> for E2eeError {
    fn from(e: snow::Error) -> Self {
        E2eeError::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, E2eeError>;

/// Fill a buffer from the OS CSPRNG. Panics only if the OS RNG is unavailable,
/// which is a fail-closed condition for this prototype.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS CSPRNG unavailable");
    b
}

/// Short authentication string from the Noise handshake hash (channel binding, Noise
/// spec section 11.2). Shown on both screens after pairing as an optional extra check.
pub fn sas_from_handshake_hash(h: &[u8]) -> String {
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{n:06}")
}
