//! Positive and adversarial tests. All key material is generated at runtime.

use e2ee_proto::frame::{FileKind, FileReceiver, Frame, MAX_CHUNK_BYTES, file_frames};
use e2ee_proto::identity::DeviceKeys;
use e2ee_proto::pairing::{DesktopPairing, MobilePairing, PairingOffer};
use e2ee_proto::relay::{Envelope, MAX_QUEUE_FRAMES, Relay};
use e2ee_proto::session::{Channel, ClientHello, Initiator, PeerStore, Purpose, ServerHello, respond_hello};
use e2ee_proto::{E2eeError, NOISE_MAX_MSG, SESSION_NOISE_V1, random};

const NOW: u64 = 1_800_000_000;

fn is_crypto(e: &E2eeError) -> bool {
    matches!(e, E2eeError::Crypto(snow::Error::Decrypt))
}

struct Paired {
    mobile: DeviceKeys,
    desktop: DeviceKeys,
    mobile_pin_of_desktop: e2ee_proto::identity::PinnedPeer,
    desktop_peers: PeerStore,
}

/// Full pairing through an honest relay.
fn pair() -> Paired {
    let mobile = DeviceKeys::generate();
    let desktop = DeviceKeys::generate();
    let mut relay = Relay::honest();
    let mut offer = DesktopPairing::new(&desktop, NOW, 120);
    let qr = offer.qr_string(); // out-of-band: screen -> camera, never via relay

    let (mp, msg1) = MobilePairing::start(&mobile, &qr, NOW).unwrap();
    relay.send(mobile.device_id, desktop.device_id, msg1).unwrap();
    let (msg2, d_res) = offer
        .respond(&desktop, &relay.recv(desktop.device_id).unwrap(), NOW)
        .unwrap();
    relay.send(desktop.device_id, mobile.device_id, msg2).unwrap();
    let m_res = mp.finish(&relay.recv(mobile.device_id).unwrap()).unwrap();

    assert_eq!(d_res.sas, m_res.sas, "both screens show the same code");
    assert_eq!(m_res.peer.static_public.as_slice(), desktop.static_public.as_slice());
    assert_eq!(d_res.peer.static_public.as_slice(), mobile.static_public.as_slice());
    let mut peers = PeerStore::default();
    peers.pin(d_res.peer).unwrap();
    Paired {
        mobile,
        desktop,
        mobile_pin_of_desktop: m_res.peer,
        desktop_peers: peers,
    }
}

/// Run the 4-message session handshake through `relay`.
fn session(p: &Paired, relay: &mut Relay, purpose: Purpose) -> e2ee_proto::Result<(Channel, Channel)> {
    let (m, d) = (p.mobile.device_id, p.desktop.device_id);
    let (init, ch) = Initiator::hello(&p.mobile, &p.mobile_pin_of_desktop, purpose);
    relay.send(m, d, ch)?;
    let (resp, sh) = respond_hello(&p.desktop, &p.desktop_peers, &relay.recv(d).unwrap())?;
    relay.send(d, m, sh)?;
    let (init, msg1) = init.on_server_hello(&p.mobile, &relay.recv(m).unwrap())?;
    relay.send(m, d, msg1)?;
    let (dch, msg2) = resp.finish(&relay.recv(d).unwrap())?;
    relay.send(d, m, msg2)?;
    let mch = init.finish(&relay.recv(m).unwrap())?;
    Ok((mch, dch))
}

/// Attack hook: modify the n-th envelope (0-based) with `f`.
fn edit_nth(n: usize, f: impl Fn(&mut Vec<u8>) + 'static) -> Relay {
    let mut i = 0;
    Relay::with_attack(move |mut e: Envelope| {
        if i == n {
            f(&mut e.bytes);
        }
        i += 1;
        vec![e]
    })
}

#[allow(clippy::ptr_arg)] // used as an Fn(&mut Vec<u8>) hook
fn flip_last(b: &mut Vec<u8>) {
    let l = b.len() - 1;
    b[l] ^= 0x01;
}

// ------------------------------------------------------------------ pairing

#[test]
fn pairing_happy_path() {
    pair();
}

#[test]
fn qr_malformed_or_expired_is_rejected() {
    let d = DeviceKeys::generate();
    let qr = DesktopPairing::new(&d, NOW, 120).qr_string();
    assert!(matches!(
        PairingOffer::from_qr_string("BBX2.AAAA", NOW),
        Err(E2eeError::QrMalformed(_))
    ));
    assert!(matches!(
        PairingOffer::from_qr_string(&qr[..qr.len() - 4], NOW),
        Err(E2eeError::QrMalformed(_))
    ));
    assert!(matches!(
        PairingOffer::from_qr_string(&qr, NOW + 120),
        Err(E2eeError::QrExpired)
    ));
    assert!(PairingOffer::from_qr_string(&qr, NOW + 119).is_ok());
}

#[test]
fn relay_tampering_with_pairing_msg1_fails() {
    let (m, d) = (DeviceKeys::generate(), DeviceKeys::generate());
    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let mut relay = edit_nth(0, flip_last);
    let (_mp, msg1) = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap();
    relay.send(m.device_id, d.device_id, msg1).unwrap();
    let e = offer.respond(&d, &relay.recv(d.device_id).unwrap(), NOW).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn relay_tampering_with_pairing_msg2_fails() {
    let (m, d) = (DeviceKeys::generate(), DeviceKeys::generate());
    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let mut relay = edit_nth(1, flip_last);
    let (mp, msg1) = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap();
    relay.send(m.device_id, d.device_id, msg1).unwrap();
    let (msg2, _) = offer.respond(&d, &relay.recv(d.device_id).unwrap(), NOW).unwrap();
    relay.send(d.device_id, m.device_id, msg2).unwrap();
    let e = mp.finish(&relay.recv(m.device_id).unwrap()).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn relay_cannot_pair_its_own_key_without_the_qr_secret() {
    // The relay knows everything public about the desktop (static + identity key) but not the PSK.
    let d = DeviceKeys::generate();
    let attacker = DeviceKeys::generate();
    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let real = PairingOffer::from_qr_string(&offer.qr_string(), NOW).unwrap();
    let forged = DesktopPairing::new(&d, NOW, 120).qr_string(); // same public keys, different PSK
    let (_ap, msg1) = MobilePairing::start(&attacker, &forged, NOW).unwrap();
    assert_eq!(
        real.desktop_static,
        PairingOffer::from_qr_string(&forged, NOW).unwrap().desktop_static
    );
    let e = offer.respond(&d, &msg1, NOW).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn relay_substituting_its_own_desktop_key_fails_even_with_stolen_qr() {
    // Worst case: the relay operator photographed the QR (knows the PSK) and answers the
    // mobile with a msg2 from its own desktop key. IK binds the mobile to the QR static key.
    let (m, d, attacker_desktop) = (DeviceKeys::generate(), DeviceKeys::generate(), DeviceKeys::generate());
    let offer = DesktopPairing::new(&d, NOW, 120);
    let qr = offer.qr_string();
    let (mp, _msg1_to_real) = MobilePairing::start(&m, &qr, NOW).unwrap();

    // The attacker cannot even read msg1 with its own static key...
    let mut attacker_offer = DesktopPairing::new(&attacker_desktop, NOW, 120);
    let (_x, msg1_for_attacker) = MobilePairing::start(&m, &attacker_offer.qr_string(), NOW).unwrap();
    // ...so the best it can do is a valid msg2 from a different handshake under its own key.
    let (forged_msg2, _) = attacker_offer
        .respond(&attacker_desktop, &msg1_for_attacker, NOW)
        .unwrap();
    let e = mp.finish(&forged_msg2).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn pairing_secret_is_single_use_and_closes_after_failures() {
    let (m, d) = (DeviceKeys::generate(), DeviceKeys::generate());
    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let (_mp, msg1) = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap();
    offer.respond(&d, &msg1, NOW).unwrap();
    assert!(
        matches!(offer.respond(&d, &msg1, NOW), Err(E2eeError::PairingClosed)),
        "replayed msg1"
    );

    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let mut bad = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap().1;
    flip_last(&mut bad);
    for _ in 0..3 {
        assert!(is_crypto(&offer.respond(&d, &bad, NOW).err().unwrap()));
    }
    assert!(!offer.is_open());
    let (_mp, good) = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap();
    assert!(matches!(offer.respond(&d, &good, NOW), Err(E2eeError::PairingClosed)));
}

#[test]
fn expired_offer_is_refused_by_desktop() {
    let (m, d) = (DeviceKeys::generate(), DeviceKeys::generate());
    let mut offer = DesktopPairing::new(&d, NOW, 120);
    let (_mp, msg1) = MobilePairing::start(&m, &offer.qr_string(), NOW).unwrap();
    assert!(matches!(offer.respond(&d, &msg1, NOW + 121), Err(E2eeError::QrExpired)));
}

#[test]
fn static_cert_binds_identity_to_static_key() {
    let (a, b) = (DeviceKeys::generate(), DeviceKeys::generate());
    let cert = a.static_cert(NOW);
    cert.verify(&a.static_public).unwrap();
    assert!(matches!(
        cert.verify(&b.static_public),
        Err(E2eeError::KeySubstitution(_))
    ));
    // Swap in another static key and claim it: signature no longer verifies.
    let mut forged = cert.clone();
    forged.static_public = b.static_public.as_slice().try_into().unwrap();
    assert!(matches!(
        forged.verify(&b.static_public),
        Err(E2eeError::BadCertificate(_))
    ));
    // Swap in another identity key: signature no longer verifies.
    let mut forged = cert.clone();
    forged.identity_public = b.identity_public();
    assert!(matches!(
        forged.verify(&a.static_public),
        Err(E2eeError::BadCertificate(_))
    ));
}

// ------------------------------------------------------------------ session handshake

#[test]
fn session_happy_path_and_terminal_roundtrip() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, mut d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    assert_eq!(m.sas(), d.sas());
    let ct = m.seal(&Frame::Terminal(b"ls -la\n".to_vec())).unwrap();
    relay.send(p.mobile.device_id, p.desktop.device_id, ct).unwrap();
    assert_eq!(
        d.open(&relay.recv(p.desktop.device_id).unwrap()).unwrap(),
        Frame::Terminal(b"ls -la\n".to_vec())
    );
    let ct = d.seal(&Frame::Terminal(b"total 0\n".to_vec())).unwrap();
    assert_eq!(m.open(&ct).unwrap(), Frame::Terminal(b"total 0\n".to_vec()));
    // The relay never saw plaintext.
    assert!(
        !relay
            .transcript
            .iter()
            .any(|e| e.bytes.windows(6).any(|w| w == b"ls -la"))
    );
}

#[test]
fn relay_tampering_with_any_handshake_message_fails() {
    let p = pair();
    // 0 = ClientHello, 1 = ServerHello, 2 = msg1, 3 = msg2. Flip one byte that no
    // explicit policy check looks at (session id, responder nonce, ciphertext), so only
    // the Noise transcript binding can catch it.
    for (n, at) in [(0usize, 0usize), (1, 2), (2, usize::MAX), (3, usize::MAX)] {
        let mut relay = edit_nth(n, move |b| {
            let i = if at == usize::MAX { b.len() - 1 } else { at };
            b[i] ^= 0x01;
        });
        let e = session(&p, &mut relay, Purpose::Control)
            .err()
            .unwrap_or_else(|| panic!("msg {n} accepted"));
        assert!(is_crypto(&e), "msg {n}: {e}");
    }
}

#[test]
fn relay_downgrade_of_offer_is_refused() {
    let p = pair();
    let mut relay = Relay::with_attack(|mut e: Envelope| {
        if let Ok(mut ch) = ClientHello::decode(&e.bytes) {
            ch.offered = vec![0];
            e.bytes = ch.encode();
        }
        vec![e]
    });
    let e = session(&p, &mut relay, Purpose::Control).err().unwrap();
    assert!(
        matches!(e, E2eeError::DowngradeRefused { version: 0, minimum: 1 }),
        "{e}"
    );
}

#[test]
fn relay_downgrade_of_selection_is_refused() {
    let p = pair();
    let mut relay = edit_nth(1, |b| {
        let mut sh = ServerHello::decode(b).unwrap();
        sh.selected = 0;
        *b = sh.encode();
    });
    let e = session(&p, &mut relay, Purpose::Control).err().unwrap();
    assert!(
        matches!(e, E2eeError::DowngradeRefused { version: 0, minimum: 1 }),
        "{e}"
    );
}

#[test]
fn relay_editing_offer_list_is_detected_by_transcript_binding() {
    // The edit keeps a valid version, so negotiation "succeeds", but the prologues differ.
    let p = pair();
    let mut relay = edit_nth(0, |b| {
        let mut ch = ClientHello::decode(b).unwrap();
        ch.offered.push(9);
        *b = ch.encode();
    });
    let e = session(&p, &mut relay, Purpose::Control).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn relay_changing_purpose_is_detected() {
    let p = pair();
    let mut relay = edit_nth(0, |b| b[16] = Purpose::Files as u8);
    let e = session(&p, &mut relay, Purpose::Terminal).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn recorded_handshake_replayed_later_fails() {
    let p = pair();
    let mut relay = Relay::honest();
    session(&p, &mut relay, Purpose::Control).unwrap();
    let rec_ch = relay.transcript[0].bytes.clone();
    let rec_msg1 = relay.transcript[2].bytes.clone();
    // New desktop handshake, fresh responder nonce.
    let (resp, _sh) = respond_hello(&p.desktop, &p.desktop_peers, &rec_ch).unwrap();
    let e = resp.finish(&rec_msg1).err().unwrap();
    assert!(is_crypto(&e), "{e}");
}

#[test]
fn key_substitution_by_relay_fails_in_both_directions() {
    let p = pair();
    let attacker = DeviceKeys::generate();
    let (m, d) = (p.mobile.device_id, p.desktop.device_id);

    // (a) Relay claims to be the paired mobile using its own static key.
    let mut fake_mobile = DeviceKeys::generate();
    fake_mobile.device_id = m;
    let (init, ch) = Initiator::hello(&fake_mobile, &p.mobile_pin_of_desktop, Purpose::Control);
    let (resp, sh) = respond_hello(&p.desktop, &p.desktop_peers, &ch).unwrap();
    let (_i, msg1) = init.on_server_hello(&fake_mobile, &sh).unwrap();
    assert!(
        is_crypto(&resp.finish(&msg1).err().unwrap()),
        "desktop accepted a substituted mobile key"
    );

    // (b) Relay answers the real mobile as "the desktop" with its own static key. It can
    // run a complete KK handshake between two keys it owns over the exact public prologue
    // the mobile uses, and forward that msg2. The mobile must reject it.
    let (init, ch) = Initiator::hello(&p.mobile, &p.mobile_pin_of_desktop, Purpose::Control);
    let sh = ServerHello {
        selected: 1,
        responder_nonce: random(),
    }
    .encode();
    let (init, _msg1) = init.on_server_hello(&p.mobile, &sh).unwrap();
    let pro = prologue_of(&ch, &sh);
    let (fake_mobile, fake_desktop) = (DeviceKeys::generate(), attacker);
    let mut fi = noise(&fake_mobile, &fake_desktop.static_public, &pro, true);
    let mut fr = noise(&fake_desktop, &fake_mobile.static_public, &pro, false);
    let (mut a, mut b) = (vec![0u8; NOISE_MAX_MSG], vec![0u8; NOISE_MAX_MSG]);
    let n = fi.write_message(&[], &mut a).unwrap();
    fr.read_message(&a[..n], &mut b).unwrap();
    let n = fr.write_message(&[], &mut a).unwrap();
    let e = init.finish(&a[..n]).err().unwrap();
    assert!(is_crypto(&e), "mobile accepted a substituted desktop key: {e}");
    let _ = (m, d);
}

fn prologue_of(ch: &[u8], sh: &[u8]) -> Vec<u8> {
    let mut pro = b"BLACKBOX-E2EE session".to_vec();
    pro.extend_from_slice(&(ch.len() as u16).to_be_bytes());
    pro.extend_from_slice(ch);
    pro.extend_from_slice(&(sh.len() as u16).to_be_bytes());
    pro.extend_from_slice(sh);
    pro
}

fn noise(local: &DeviceKeys, remote_static: &[u8], prologue: &[u8], initiator: bool) -> snow::HandshakeState {
    let b = snow::Builder::new(SESSION_NOISE_V1.parse().unwrap())
        .local_private_key(&local.static_private)
        .unwrap()
        .remote_public_key(remote_static)
        .unwrap()
        .prologue(prologue)
        .unwrap();
    if initiator {
        b.build_initiator().unwrap()
    } else {
        b.build_responder().unwrap()
    }
}

#[test]
fn revoked_and_unknown_devices_are_refused() {
    let mut p = pair();
    let stranger = DeviceKeys::generate();
    let (_i, ch) = Initiator::hello(&stranger, &p.mobile_pin_of_desktop, Purpose::Control);
    assert!(matches!(
        respond_hello(&p.desktop, &p.desktop_peers, &ch).err().unwrap(),
        E2eeError::UnknownPeer
    ));

    p.desktop_peers.revoke(&p.mobile.device_id);
    let mut relay = Relay::honest();
    assert!(matches!(
        session(&p, &mut relay, Purpose::Control).err().unwrap(),
        E2eeError::PeerRevoked
    ));
    // A revoked id cannot be re-pinned, even by a fresh pairing.
    let again = e2ee_proto::identity::PinnedPeer {
        device_id: p.mobile.device_id,
        static_public: random(),
        identity_public: p.mobile.identity_public(),
    };
    assert!(matches!(p.desktop_peers.pin(again), Err(E2eeError::PeerRevoked)));
}

// ------------------------------------------------------------------ transport

#[test]
fn transport_replay_and_tamper_fail_and_close_the_channel() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, mut d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let ct = m.seal(&Frame::Terminal(b"one".to_vec())).unwrap();
    d.open(&ct).unwrap();
    assert!(is_crypto(&d.open(&ct).err().unwrap()), "replay accepted");
    assert!(d.is_closed(), "channel must fail closed");

    let (mut m, mut d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let mut ct = m.seal(&Frame::Terminal(b"two".to_vec())).unwrap();
    ct[0] ^= 0x80;
    assert!(is_crypto(&d.open(&ct).err().unwrap()), "tamper accepted");
}

#[test]
fn reordering_by_relay_fails() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, mut d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let c1 = m.seal(&Frame::Terminal(b"1".to_vec())).unwrap();
    let c2 = m.seal(&Frame::Terminal(b"2".to_vec())).unwrap();
    let _ = c1;
    assert!(is_crypto(&d.open(&c2).err().unwrap()));
}

#[test]
fn per_purpose_keys_are_separate() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut mt, _dt) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let (_mf, mut df) = session(&p, &mut relay, Purpose::Files).unwrap();
    let ct = mt.seal(&Frame::Terminal(b"cat secret".to_vec())).unwrap();
    assert!(
        is_crypto(&df.open(&ct).err().unwrap()),
        "terminal ciphertext accepted on file channel"
    );
    assert!(matches!(
        mt.seal(&Frame::FileEnd { file_id: random() }),
        Err(E2eeError::FrameNotAllowed {
            purpose: Purpose::Terminal,
            frame_type: 0x12
        })
    ));
}

#[test]
fn rekey_changes_keys_and_old_ciphertext_is_dead() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, mut d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let before = m.seal(&Frame::Terminal(b"before".to_vec())).unwrap();
    d.open(&before).unwrap();
    let rk = m.seal(&Frame::Rekey).unwrap();
    assert_eq!(d.open(&rk).unwrap(), Frame::Rekey);
    let after = m.seal(&Frame::Terminal(b"after".to_vec())).unwrap();
    assert_eq!(d.open(&after).unwrap(), Frame::Terminal(b"after".to_vec()));

    // A receiver that never saw the Rekey frame (relay dropped it) cannot read new traffic:
    // the key really changed.
    let (mut m2, mut d2) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let _dropped = m2.seal(&Frame::Rekey).unwrap();
    let x = m2.seal(&Frame::Terminal(b"x".to_vec())).unwrap();
    assert!(is_crypto(&d2.open(&x).err().unwrap()));
}

#[test]
fn forward_secrecy_static_key_theft_does_not_decrypt_recorded_traffic() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, _d) = session(&p, &mut relay, Purpose::Terminal).unwrap();
    let secret = m.seal(&Frame::Terminal(b"recorded secret".to_vec())).unwrap();
    let rec_ch = relay.transcript[0].bytes.clone();
    let rec_sh = relay.transcript[1].bytes.clone();
    let rec_msg1 = relay.transcript[2].bytes.clone();

    // Later, the attacker steals BOTH static private keys and has the full transcript,
    // so it can rebuild the exact prologue. It can process msg1 (no FS for msg1, which is
    // why msg1 carries no payload), but the transport keys also depend on the ephemeral
    // private keys, which were never stored.
    let mut hs = noise(
        &p.desktop,
        &p.mobile.static_public,
        &prologue_of(&rec_ch, &rec_sh),
        false,
    );
    let mut buf = vec![0u8; NOISE_MAX_MSG];
    hs.read_message(&rec_msg1, &mut buf)
        .expect("static keys suffice for msg1");
    hs.write_message(&[], &mut buf).unwrap();
    let mut t = hs.into_transport_mode().unwrap();
    assert!(
        t.read_message(&secret, &mut buf).is_err(),
        "recorded traffic decrypted with static keys"
    );
}

#[test]
fn file_and_screenshot_transfer_with_limits() {
    let p = pair();
    let mut relay = Relay::honest();
    let (mut m, mut d) = session(&p, &mut relay, Purpose::Files).unwrap();
    let data: Vec<u8> = (0..(3 * MAX_CHUNK_BYTES + 123)).map(|i| (i % 251) as u8).collect();
    let mut rx = FileReceiver::default();
    let mut done = None;
    for f in file_frames(FileKind::Screenshot, &data).unwrap() {
        relay
            .send(p.mobile.device_id, p.desktop.device_id, d_seal(&mut m, &f))
            .unwrap();
        let got = d.open(&relay.recv(p.desktop.device_id).unwrap()).unwrap();
        if let Some(x) = rx.accept(got).unwrap() {
            done = Some(x);
        }
    }
    assert_eq!(done, Some((FileKind::Screenshot, data)));

    let too_big = vec![0u8; (16 * 1024 * 1024) + 1];
    assert!(matches!(
        file_frames(FileKind::Screenshot, &too_big),
        Err(E2eeError::FrameTooLarge { .. })
    ));

    // Out-of-order chunk is refused by the receiver.
    let frames = file_frames(FileKind::File, &[1u8; 2 * MAX_CHUNK_BYTES]).unwrap();
    let mut rx = FileReceiver::default();
    rx.accept(frames[0].clone()).unwrap();
    assert!(matches!(rx.accept(frames[2].clone()), Err(E2eeError::Protocol(_))));
    // Declared length lie is refused at the end.
    let mut rx = FileReceiver::default();
    rx.accept(frames[0].clone()).unwrap();
    rx.accept(frames[1].clone()).unwrap();
    assert!(matches!(rx.accept(frames[3].clone()), Err(E2eeError::Protocol(_))));
}

fn d_seal(c: &mut Channel, f: &Frame) -> Vec<u8> {
    c.seal(f).unwrap()
}

#[test]
fn frame_size_limits() {
    assert!(matches!(
        Frame::Terminal(vec![0; 16 * 1024 + 1]).encode(),
        Err(E2eeError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        Frame::decode(&[0x01; NOISE_MAX_MSG]),
        Err(E2eeError::FrameTooLarge { .. })
    ));
    assert!(matches!(Frame::decode(&[0x7E, 0]), Err(E2eeError::FrameMalformed(_))));
    assert!(matches!(Frame::decode(&[]), Err(E2eeError::FrameMalformed(_))));
}

#[test]
fn relay_queue_limit() {
    let mut relay = Relay::honest();
    let (a, b) = (random(), random());
    for _ in 0..MAX_QUEUE_FRAMES {
        relay.send(a, b, vec![0; 8]).unwrap();
    }
    assert!(matches!(relay.send(a, b, vec![0; 8]), Err(E2eeError::QueueFull)));
    assert!(matches!(
        relay.send(a, b, vec![0; NOISE_MAX_MSG + 1]),
        Err(E2eeError::FrameTooLarge { .. })
    ));
    relay.recv(b).unwrap();
    relay.send(a, b, vec![0; 8]).unwrap();
}

#[test]
fn dependency_regression_rustsec_2024_0011() {
    // snow < 0.9.5 advanced the nonce on unauthenticated garbage (DoS). Check the pinned
    // version does not: garbage fails, then the genuine next message still decrypts.
    let p = pair();
    let mut i = noise(&p.mobile, &p.desktop.static_public, b"test", true);
    let mut r = noise(&p.desktop, &p.mobile.static_public, b"test", false);
    let (mut a, mut b) = (vec![0u8; NOISE_MAX_MSG], vec![0u8; NOISE_MAX_MSG]);
    let n = i.write_message(&[], &mut a).unwrap();
    r.read_message(&a[..n], &mut b).unwrap();
    let n = r.write_message(&[], &mut a).unwrap();
    i.read_message(&a[..n], &mut b).unwrap();
    let (mut ti, mut tr) = (i.into_transport_mode().unwrap(), r.into_transport_mode().unwrap());
    let n = ti.write_message(b"real", &mut a).unwrap();
    let garbage: [u8; 24] = random();
    assert!(tr.read_message(&garbage, &mut b).is_err());
    let m = tr.read_message(&a[..n], &mut b).unwrap();
    assert_eq!(&b[..m], b"real");
}
