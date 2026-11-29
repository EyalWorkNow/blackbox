//! Device identity.
//!
//! Two keys per device:
//! * **Identity key** (P-256 ECDSA). In production this is non-exportable in the Secure
//!   Enclave (iOS/macOS), StrongBox/TEE Keystore (Android), TPM 2.0 (Windows/Linux).
//!   Here it is a software key so the prototype runs anywhere.
//! * **Noise static key** (X25519). Hardware stores above cannot hold X25519, so this key
//!   is a software key, wrapped at rest by a hardware-backed key (design doc section 3),
//!   and bound to the identity key by a signed certificate.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

use crate::{DeviceId, E2eeError, Result, random};

const CERT_CONTEXT: &[u8] = b"BLACKBOX-E2EE static-key-cert v1";
pub const IDENTITY_PUB_LEN: usize = 33; // SEC1 compressed P-256
pub const CERT_LEN: usize = 16 + 32 + IDENTITY_PUB_LEN + 8 + 64;

pub struct DeviceKeys {
    pub device_id: DeviceId,
    identity: SigningKey,
    /// X25519 static keypair for Noise.
    pub static_private: Vec<u8>,
    pub static_public: Vec<u8>,
}

impl DeviceKeys {
    /// Generate fresh keys at runtime (no fixed key material anywhere in the repo).
    pub fn generate() -> Self {
        let identity = loop {
            // Rejection-sample a valid scalar from the OS RNG.
            if let Ok(k) = SigningKey::from_bytes(&random::<32>().into()) {
                break k;
            }
        };
        let kp = snow::Builder::new(crate::SESSION_NOISE_V1.parse().expect("static pattern"))
            .generate_keypair()
            .expect("keypair generation");
        DeviceKeys {
            device_id: random(),
            identity,
            static_private: kp.private,
            static_public: kp.public,
        }
    }

    pub fn identity_public(&self) -> [u8; IDENTITY_PUB_LEN] {
        let ep = self.identity.verifying_key().to_encoded_point(true);
        ep.as_bytes().try_into().expect("compressed point is 33 bytes")
    }

    /// Sign (device_id, static_public, issued_at) with the identity key.
    pub fn static_cert(&self, issued_at: u64) -> StaticCert {
        let static_public: [u8; 32] = self.static_public.as_slice().try_into().expect("x25519");
        let msg = cert_message(&self.device_id, &static_public, issued_at);
        let sig: Signature = self.identity.sign(&msg);
        StaticCert {
            device_id: self.device_id,
            static_public,
            identity_public: self.identity_public(),
            issued_at,
            signature: sig.to_bytes().into(),
        }
    }
}

fn cert_message(device_id: &DeviceId, static_public: &[u8; 32], issued_at: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(CERT_CONTEXT.len() + 56);
    m.extend_from_slice(CERT_CONTEXT);
    m.extend_from_slice(device_id);
    m.extend_from_slice(static_public);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticCert {
    pub device_id: DeviceId,
    pub static_public: [u8; 32],
    pub identity_public: [u8; IDENTITY_PUB_LEN],
    pub issued_at: u64,
    pub signature: [u8; 64],
}

impl StaticCert {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CERT_LEN);
        v.extend_from_slice(&self.device_id);
        v.extend_from_slice(&self.static_public);
        v.extend_from_slice(&self.identity_public);
        v.extend_from_slice(&self.issued_at.to_be_bytes());
        v.extend_from_slice(&self.signature);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != CERT_LEN {
            return Err(E2eeError::BadCertificate("wrong length"));
        }
        Ok(StaticCert {
            device_id: b[0..16].try_into().unwrap(),
            static_public: b[16..48].try_into().unwrap(),
            identity_public: b[48..81].try_into().unwrap(),
            issued_at: u64::from_be_bytes(b[81..89].try_into().unwrap()),
            signature: b[89..153].try_into().unwrap(),
        })
    }

    /// Verify the signature, and that the certified static key is the one Noise actually
    /// authenticated in this handshake (`handshake_remote_static`).
    pub fn verify(&self, handshake_remote_static: &[u8]) -> Result<()> {
        if handshake_remote_static != self.static_public {
            return Err(E2eeError::KeySubstitution(
                "certified static key differs from the key authenticated by the handshake",
            ));
        }
        let vk = VerifyingKey::from_sec1_bytes(&self.identity_public)
            .map_err(|_| E2eeError::BadCertificate("identity key not a valid P-256 point"))?;
        let sig =
            Signature::from_slice(&self.signature).map_err(|_| E2eeError::BadCertificate("signature encoding"))?;
        vk.verify(
            &cert_message(&self.device_id, &self.static_public, self.issued_at),
            &sig,
        )
        .map_err(|_| E2eeError::BadCertificate("signature does not verify"))
    }
}

/// What a device remembers about a paired peer. Public data only; integrity-protected at
/// rest in production (design doc section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedPeer {
    pub device_id: DeviceId,
    pub static_public: [u8; 32],
    pub identity_public: [u8; IDENTITY_PUB_LEN],
}
