use protocol::keys::backend::{KeyBackend, KeyUsage};
use std::sync::{Arc, Mutex};

use protocol::keys::soft::{MemoryStore, SecretStore, SoftBackend};
use protocol::{cms::kdf, key_id, keys::point, keys::random, Error, PointRejection};
use uapkic::dstu4145::{Curve257, ORDER_LE};
use uapkic::hash;
use zeroize::Zeroizing;

// ---- KDF (5.9) ----

#[test]
fn kdf_is_kupyna_over_zz_counter_sharedinfo() {
    let z: [u8; 33] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
    let si = b"\x30\x1b\x30\x0f\x06\x0b\x2a\x86\x24\x02\x01\x01\x01\x01\x01\x03\x0b\x05\x00\xa2\x06\x04\x04\x00\x00\x01\x00";
    // ZZ big-endian: the x-coordinate reversed (5.12.6)
    let mut input = Vec::new();
    input.extend(z.iter().rev());
    input.extend_from_slice(&[0, 0, 0, 1]);
    input.extend_from_slice(si);
    assert_eq!(kdf::kek(&z, si).unwrap(), hash::kupyna256(&input).unwrap());
    assert_ne!(kdf::kek(&z, b"other").unwrap(), kdf::kek(&z, si).unwrap());
}

// ---- Point validation (5.11) ----

#[test]
fn order_constant_matches_the_curve() {
    // (n − 1)·Q = −Q for every point of order n, so the constant and the negation rule are both
    // checked at once against the library's arithmetic.
    let curve = Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let q = curve.public_key(&d).unwrap();
    let mut n1 = ORDER_LE;
    n1[0] -= 1;
    assert_eq!(curve.multiply(&n1, &q).unwrap(), q.negate());
}

#[test]
fn multiplying_by_two_is_doubling() {
    let curve = Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let q = curve.public_key(&d).unwrap();
    let mut two = [0u8; 32];
    two[0] = 2;
    let dbl = curve.multiply(&two, &q).unwrap();
    assert_ne!(dbl, q);
    // 2Q + (n − 2)Q = nQ = O
    let mut n2 = ORDER_LE;
    n2[0] -= 2;
    let rest = curve.multiply(&n2, &q).unwrap();
    assert_eq!(rest, dbl.negate());
}

#[test]
fn valid_point_passes_validation() {
    let curve = Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let q = curve.public_key(&d).unwrap();
    let c = curve.compress(&q).unwrap();
    assert_eq!(point::validate(&curve, &c).unwrap(), q);
}

#[test]
fn validation_rejects_bits_above_the_field() {
    let curve = Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let mut c = curve.compress(&curve.public_key(&d).unwrap()).unwrap();
    c[32] |= 0x02;
    assert!(matches!(
        point::validate(&curve, &c),
        Err(Error::InvalidPoint(PointRejection::NotInField))
    ));
}

#[test]
fn validation_rejects_the_zero_encoding() {
    let curve = Curve257::new().unwrap();
    assert!(matches!(
        point::validate(&curve, &[0u8; 33]),
        Err(Error::InvalidPoint(PointRejection::Infinity))
    ));
}

#[test]
fn validation_rejects_off_curve_and_small_order_input() {
    // Encodings with the top byte 0 or 1 pass the field check, so they reach decompression and,
    // when they decompress, the order check. About half of random inputs decompress, and such a
    // point lies in the prime-order subgroup with probability near 1/2 on this curve.
    let curve = Curve257::new().unwrap();
    let (mut ok, mut off_curve, mut small) = (0, 0, 0);
    for i in 0..64u32 {
        let c: [u8; 33] = core::array::from_fn(|k| {
            let b = (k as u32 * 131 + i * 7919) % 251;
            if k == 32 {
                (b & 1) as u8
            } else {
                b as u8
            }
        });
        match point::validate(&curve, &c) {
            Ok(p) => {
                ok += 1;
                curve.check_public_key(&p).unwrap();
            }
            Err(Error::InvalidPoint(PointRejection::NotOnCurve)) => off_curve += 1,
            Err(Error::InvalidPoint(PointRejection::SmallSubgroup)) => {
                small += 1;
                // The library rejects the point too, so it would never reach ECDH or verification.
                let p = curve.decompress(&c).unwrap();
                assert_eq!(
                    curve.check_public_key(&p),
                    Err(uapkic::Error::InvalidPublicKey)
                );
            }
            Err(e) => panic!("unexpected error {e}"),
        }
    }
    assert!(
        ok > 0 && off_curve > 0 && small > 0,
        "ok={ok} off_curve={off_curve} small={small}"
    );
}

// ---- Software backend ----

fn backend() -> SoftBackend {
    SoftBackend::new(Box::new(MemoryStore::new())).unwrap()
}

#[test]
fn generated_key_is_stored_under_the_ski_of_its_point() {
    let mut b = backend();
    let (id, point) = b.generate(KeyUsage::Sign).unwrap();
    let mut input = vec![0x04, 0x21];
    input.extend_from_slice(&point);
    assert_eq!(id, hash::kupyna256(&input).unwrap());
    assert_eq!(key_id(&point).unwrap(), id);
    assert_eq!(b.public_point(&id).unwrap(), Some(point));
    assert_eq!(b.public_point(&[0u8; 32]).unwrap(), None);

    b.delete(&id).unwrap();
    assert_eq!(b.public_point(&id).unwrap(), None);
    assert!(matches!(b.sign(&id, &[1u8; 32]), Err(Error::UnknownKey)));
    b.delete(&id).unwrap();
}

#[test]
fn signature_from_backend_verifies_with_its_public_point() {
    let mut b = backend();
    let (id, point) = b.generate(KeyUsage::Sign).unwrap();
    let digest = hash::kupyna256(b"hello").unwrap();
    let sig = b.sign(&id, &digest).unwrap();
    let mut curve = Curve257::new().unwrap();
    let q = point::validate(&curve, &point).unwrap();
    curve.verify(&q, &digest, &sig).unwrap();
}

#[test]
fn cek_wrapped_for_several_recipients_unwraps_at_each() {
    // Sender A, recipients B and C, plus A itself: the key path of 5.7 and 5.8.
    let mut a = backend();
    let mut b = backend();
    let mut c = backend();
    let (a_id, a_pub) = a.generate(KeyUsage::Derive).unwrap();
    let (b_id, b_pub) = b.generate(KeyUsage::Derive).unwrap();
    let (c_id, c_pub) = c.generate(KeyUsage::Derive).unwrap();
    let ukm = [7u8; 64];
    let cek: [u8; 32] = random::combined_array(&mut a).unwrap();

    let (originator, wrapped) = a.wrap_cek(&[b_pub, c_pub, a_pub], &ukm, &cek).unwrap();
    assert_eq!(wrapped.len(), 3);
    assert_ne!(originator, a_pub);
    assert_ne!(wrapped[0], wrapped[1]);

    assert_eq!(
        b.unwrap_cek(&b_id, &originator, &ukm, &wrapped[0]).unwrap(),
        cek
    );
    assert_eq!(
        c.unwrap_cek(&c_id, &originator, &ukm, &wrapped[1]).unwrap(),
        cek
    );
    assert_eq!(
        a.unwrap_cek(&a_id, &originator, &ukm, &wrapped[2]).unwrap(),
        cek
    );

    // Wrong recipient, wrong UKM, wrong key: the CMAC check fails.
    assert!(b.unwrap_cek(&b_id, &originator, &ukm, &wrapped[1]).is_err());
    assert!(b
        .unwrap_cek(&b_id, &originator, &[8u8; 64], &wrapped[0])
        .is_err());
    assert!(matches!(
        b.unwrap_cek(&c_id, &originator, &ukm, &wrapped[0]),
        Err(Error::UnknownKey)
    ));

    // A fresh ephemeral key for every message.
    let (originator2, _) = a.wrap_cek(&[b_pub], &ukm, &cek).unwrap();
    assert_ne!(originator2, originator);
}

/// A store two backends can share, as an app would share its keychain between sessions.
#[derive(Clone, Default)]
struct SharedStore(Arc<Mutex<MemoryStore>>);

impl SharedStore {
    fn inner(&self) -> protocol::Result<std::sync::MutexGuard<'_, MemoryStore>> {
        self.0
            .lock()
            .map_err(|_| protocol::Error::Storage("shared store poisoned".into()))
    }
}

impl SecretStore for SharedStore {
    fn load(&self, id: &[u8]) -> protocol::Result<Option<Zeroizing<Vec<u8>>>> {
        self.inner()?.load(id)
    }
    fn save(&mut self, id: &[u8], secret: &[u8]) -> protocol::Result<()> {
        self.inner()?.save(id, secret)
    }
    fn delete(&mut self, id: &[u8]) -> protocol::Result<()> {
        self.inner()?.delete(id)
    }
}

#[test]
fn generated_key_is_used_from_the_store_by_a_later_session() {
    let store = SharedStore::default();
    let mut b = SoftBackend::new(Box::new(store.clone())).unwrap();
    let (id, point) = b.generate(KeyUsage::Sign).unwrap();
    assert_eq!(store.inner().map(|s| s.len()).unwrap_or(0), 1);

    let mut c = SoftBackend::new(Box::new(store.clone())).unwrap();
    assert_eq!(c.public_point(&id).unwrap(), Some(point));
    let digest = hash::kupyna256(b"later").unwrap();
    let sig = c.sign(&id, &digest).unwrap();
    let mut curve = Curve257::new().unwrap();
    curve
        .verify(&curve.decompress(&point).unwrap(), &digest, &sig)
        .unwrap();

    store.0.lock().unwrap().delete(&id).unwrap();
    assert!(matches!(c.sign(&id, &digest), Err(Error::UnknownKey)));
}

#[test]
fn combined_randomness_has_the_requested_length_and_varies() {
    let mut b = backend();
    let x = random::combined(&mut b, 40).unwrap();
    let y = random::combined(&mut b, 40).unwrap();
    assert_eq!(x.len(), 40);
    assert_ne!(x, y);
}

// ---- FileStore ----

fn temp_store_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("crypto-filestore-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn file_store_persists_keys_across_reopen_and_refuses_the_wrong_key() {
    use protocol::keys::soft::{FileStore, SecretStore};
    let path = temp_store_path("keys.bin");
    let _ = std::fs::remove_file(&path);
    let key = [0x42u8; 32];

    let mut b = SoftBackend::new(Box::new(FileStore::open(&path, &key).unwrap())).unwrap();
    let (id, point) = b.generate(KeyUsage::Sign).unwrap();
    let digest = hash::kupyna256(b"persisted").unwrap();
    let sig = b.sign(&id, &digest).unwrap();
    drop(b);
    assert!(path.exists());

    // a later session over the same file signs with the same key
    let reopened = FileStore::open(&path, &key).unwrap();
    assert_eq!(reopened.len(), 1);
    let mut c = SoftBackend::new(Box::new(reopened)).unwrap();
    assert_eq!(c.public_point(&id).unwrap(), Some(point));
    let mut curve = Curve257::new().unwrap();
    curve
        .verify(&curve.decompress(&point).unwrap(), &digest, &sig)
        .unwrap();
    curve
        .verify(
            &curve.decompress(&point).unwrap(),
            &digest,
            &c.sign(&id, &digest).unwrap(),
        )
        .unwrap();

    // a second store on the same file is refused while the first is open
    assert!(matches!(
        FileStore::open(&path, &key),
        Err(Error::Storage(m)) if m.contains("open elsewhere")
    ));
    drop(c);

    // the wrong wrapping key is refused before anything is decrypted
    assert!(matches!(
        FileStore::open(&path, &[0x43u8; 32]),
        Err(Error::Storage(_))
    ));

    // a flipped byte anywhere in the file is refused
    let bytes = std::fs::read(&path).unwrap();
    for pos in [8, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(
            FileStore::open(&path, &key),
            Err(Error::Storage(_))
        ));
    }
    std::fs::write(&path, &bytes).unwrap();

    // delete persists and an empty store still opens
    let mut s = FileStore::open(&path, &key).unwrap();
    s.delete(&id).unwrap();
    drop(s);
    assert!(FileStore::open(&path, &key).unwrap().is_empty());
    // the plaintext scalar never appears in the file
    let mut d = SoftBackend::new(Box::new(FileStore::open(&path, &key).unwrap())).unwrap();
    let (id2, _) = d.generate(KeyUsage::Derive).unwrap();
    drop(d);
    let file = std::fs::read(&path).unwrap();
    let store = FileStore::open(&path, &key).unwrap();
    let secret = store.load(&id2).unwrap().unwrap();
    assert!(!file.windows(secret.len()).any(|w| w == secret.as_slice()));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn file_store_opens_empty_when_the_file_is_missing_and_rejects_foreign_files() {
    use protocol::keys::soft::FileStore;
    let path = temp_store_path("missing.bin");
    let _ = std::fs::remove_file(&path);
    assert!(FileStore::open(&path, &[1u8; 32]).unwrap().is_empty());
    assert!(!path.exists());
    std::fs::write(&path, b"not a store").unwrap();
    assert!(matches!(
        FileStore::open(&path, &[1u8; 32]),
        Err(Error::Storage(_))
    ));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn application_secrets_live_beside_the_keys_in_their_own_namespace() {
    let mut b = SoftBackend::new(Box::new(MemoryStore::new())).unwrap();
    let (key, point) = b.generate(KeyUsage::Sign).unwrap();
    // a secret named like the key does not touch it
    b.put_secret(&key, &[1, 2, 3]).unwrap();
    assert_eq!(b.public_point(&key).unwrap(), Some(point));
    assert_eq!(
        b.secret(&key).unwrap().as_deref().map(|v| v.as_slice()),
        Some(&[1u8, 2, 3][..])
    );
    b.delete_secret(&key).unwrap();
    assert!(b.secret(&key).unwrap().is_none());
    assert_eq!(b.public_point(&key).unwrap(), Some(point));
    b.delete_secret(b"absent").unwrap();
}
