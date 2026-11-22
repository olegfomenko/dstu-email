//! Known-answer tests from DSTU 7564:2014, DSTU 7624:2014 and the Order No. 687 key wrap, plus
//! round-trip and layout checks for DSTU 4145 on the m = 257 curve.

use uapkic::{drbg, dstu4145, hash, kalyna, selftest, wrap, Error};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(v);
    a
}

/// 0x00, 0x01, … 0xFF: the message of the DSTU 7564 appendix vectors.
fn m2() -> Vec<u8> {
    (0u8..=255).collect()
}

#[test]
fn library_self_tests_pass() {
    selftest::all().unwrap();
}

// ---- Kupyna-256 (DSTU 7564:2014, appendix vectors) ----

#[test]
fn kupyna256_empty() {
    assert_eq!(
        hash::kupyna256(&[]).unwrap().to_vec(),
        h("CD5101D1CCDF0D1D1F4ADA56E888CD724CA1A0838A3521E7131D4FB78D0F5EB6")
    );
}

#[test]
fn kupyna256_8bit() {
    assert_eq!(
        hash::kupyna256(&[0xFF]).unwrap().to_vec(),
        h("EA7677CA4526555680441C117982EA14059EA6D0D7124D6ECDB3DEEC49E890F4")
    );
}

#[test]
fn kupyna256_512bit() {
    assert_eq!(
        hash::kupyna256(&m2()[..64]).unwrap().to_vec(),
        h("08F4EE6F1BE6903B324C4E27990CB24EF69DD58DBE84813EE0A52F6631239875")
    );
}

#[test]
fn kupyna256_760bit() {
    assert_eq!(
        hash::kupyna256(&m2()[..95]).unwrap().to_vec(),
        h("1075C8B0CB910F116BDA5FA1F19C29CF8ECC75CAFF7208BA2994B68FC56E8D16")
    );
}

#[test]
fn kupyna256_1024bit() {
    assert_eq!(
        hash::kupyna256(&m2()[..128]).unwrap().to_vec(),
        h("0A9474E645A7D25E255E9E89FFF42EC7EB31349007059284F0B182E452BDA882")
    );
}

#[test]
fn kupyna256_2048bit_streaming() {
    let expected = h("D305A32B963D149DC765F68594505D4077024F836C1BF03806E1624CE176C08F");
    assert_eq!(hash::kupyna256(&m2()).unwrap().to_vec(), expected);
    let mut st = hash::Kupyna256::new().unwrap();
    st.update(&m2()[..100]).unwrap();
    st.update(&m2()[100..]).unwrap();
    assert_eq!(st.finish().unwrap().to_vec(), expected);
}

#[test]
fn kmac256_is_deterministic_and_keyed() {
    let key = arr::<32>(&m2()[..32]);
    let t1 = hash::kmac256(&key, b"session").unwrap();
    let t2 = hash::kmac256(&key, b"session").unwrap();
    let t3 = hash::kmac256(&arr::<32>(&m2()[32..64]), b"session").unwrap();
    let t4 = hash::kmac256(&key, b"sessioN").unwrap();
    assert!(hash::tags_equal(&t1, &t2));
    assert!(!hash::tags_equal(&t1, &t3));
    assert!(!hash::tags_equal(&t1, &t4));
    assert_ne!(t1.to_vec(), hash::kupyna256(b"session").unwrap().to_vec());
}

// ---- Kalyna-256/256 CFB, q = 256 (DSTU 7624:2014 appendix, as carried in uapkic's self-test, which
// encrypts `data` into `exp`) ----

const CFB_KEY: &str = "1F1E1D1C1B1A191817161514131211100F0E0D0C0B0A09080706050403020100";
const CFB_IV: &str = "3F3E3D3C3B3A393837363534333231302F2E2D2C2B2A29282726252423222120";
const CFB_PT: &str = "7758A939DD6BD00CAF9153E5A5D5A66129105CA1EA54A97C06FA4A40960A068F61C3E424DE950151AC46879D84A3BCC2\
                      4EC8FB69008DAF016EF9832FFD3DB39D02185FDB782DC28EAC27B35179FCA40640";
const CFB_CT: &str = "9F9E9D9C9B9A999897969594939291908F8E8D8C8B8A898887868584838281807F7E7D7C7B7A79787776757473727170\
                      6F6E6D6C6B6A696867666564636261605F5E5D5C5B5A595857565554535251504F";

#[test]
fn kalyna_cfb256_vector_decrypt() {
    let key = arr::<32>(&h(CFB_KEY));
    let iv = arr::<32>(&h(CFB_IV));
    assert_eq!(
        kalyna::cfb_decrypt(&key, &iv, &h(CFB_CT)).unwrap(),
        h(CFB_PT)
    );
}

#[test]
fn kalyna_cfb256_vector_encrypt() {
    let key = arr::<32>(&h(CFB_KEY));
    let iv = arr::<32>(&h(CFB_IV));
    assert_eq!(
        kalyna::cfb_encrypt(&key, &iv, &h(CFB_PT)).unwrap(),
        h(CFB_CT)
    );
}

#[test]
fn kalyna_cfb_any_length_no_padding() {
    let key = arr::<32>(&m2()[..32]);
    let iv = arr::<32>(&m2()[32..64]);
    for len in [0usize, 1, 31, 32, 33, 64, 100, 1000] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let ct = kalyna::cfb_encrypt(&key, &iv, &pt).unwrap();
        assert_eq!(ct.len(), len);
        assert_eq!(kalyna::cfb_decrypt(&key, &iv, &ct).unwrap(), pt);
    }
}

#[test]
fn kalyna_cmac_is_keyed() {
    let k1 = arr::<32>(&m2()[..32]);
    let k2 = arr::<32>(&m2()[32..64]);
    let a = kalyna::cmac(&k1, b"abc").unwrap();
    let b = kalyna::cmac(&k1, b"abc").unwrap();
    let c = kalyna::cmac(&k2, b"abc").unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

// ---- Dstu7624Wrap (Order No. 687 item 15), vector from uapkic's key_wrap_self_test ----

const WRAP_KEK: &str = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
const WRAP_CEK: &str = "1F1E1D1C1B1A191817161514131211100F0E0D0C0B0A09080706050403020100";
const WRAP_OUT: &str = "7B74FCBF080464F81BF8EAF10621B624A4F053446128396CC2F529BD3E2078DAD6BC0B4C5AAF47711D1BE5CDC0D4849E\
                        C50DC4484F7CF393BC7F5F3E8A8728CA13DDAEE30C297D6C82C8751E533A3E7591E7D400B89AE64237F692EC892333CD";

#[test]
fn wrap_unwrap_known_vector() {
    let kek = arr::<32>(&h(WRAP_KEK));
    let wrapped = h(WRAP_OUT);
    assert_eq!(wrapped.len(), wrap::WRAPPED_LEN);
    assert_eq!(
        wrap::unwrap_cek(&kek, &wrapped).unwrap().to_vec(),
        h(WRAP_CEK)
    );
}

#[test]
fn wrap_round_trip_is_96_bytes_and_randomised() {
    let kek = arr::<32>(&h(WRAP_KEK));
    let cek = arr::<32>(&h(WRAP_CEK));
    let w1 = wrap::wrap_cek(&kek, &cek).unwrap();
    let w2 = wrap::wrap_cek(&kek, &cek).unwrap();
    assert_eq!(w1.len(), 96);
    assert_ne!(w1, w2, "fresh IV per wrap");
    assert_eq!(wrap::unwrap_cek(&kek, &w1).unwrap(), cek);
    assert_eq!(wrap::unwrap_cek(&kek, &w2).unwrap(), cek);
}

#[test]
fn unwrap_detects_tampering_and_wrong_key() {
    let kek = arr::<32>(&h(WRAP_KEK));
    let mut wrapped = h(WRAP_OUT);
    wrapped[50] ^= 0x01;
    assert!(wrap::unwrap_cek(&kek, &wrapped).is_err());
    let mut other = kek;
    other[0] ^= 0x80;
    assert!(wrap::unwrap_cek(&other, &h(WRAP_OUT)).is_err());
    assert!(matches!(
        wrap::unwrap_cek(&kek, &[0u8; 95]),
        Err(Error::BadLength { .. })
    ));
}

// ---- DSTU 4145 on the m = 257 curve ----

#[test]
fn dstu4145_key_point_signature_layouts() {
    let mut curve = dstu4145::Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    assert_eq!(d.len(), 32);
    let q = curve.public_key(&d).unwrap();
    let c = curve.compress(&q).unwrap();
    assert_eq!(c.len(), 33);
    assert!(
        c[32] <= 1,
        "bit 256 is the only bit in the last byte (little-endian)"
    );
    assert_eq!(curve.decompress(&c).unwrap(), q);

    let digest = hash::kupyna256(b"message").unwrap();
    let sig = curve.sign(&d, &digest).unwrap();
    assert_eq!(sig.len(), 64);
    curve.verify(&q, &digest, &sig).unwrap();
}

#[test]
fn dstu4145_rejects_bad_signature_wrong_key_and_wrong_digest() {
    let mut curve = dstu4145::Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let q = curve.public_key(&d).unwrap();
    let digest = hash::kupyna256(b"message").unwrap();
    let sig = curve.sign(&d, &digest).unwrap();

    let mut bad = sig;
    bad[3] ^= 0x01;
    assert_eq!(curve.verify(&q, &digest, &bad), Err(Error::VerifyFailed));

    let mut swapped = [0u8; 64];
    swapped[..32].copy_from_slice(&sig[32..]);
    swapped[32..].copy_from_slice(&sig[..32]);
    assert!(
        curve.verify(&q, &digest, &swapped).is_err(),
        "r and s are not interchangeable"
    );

    let other = curve
        .public_key(&curve.generate_private_key().unwrap())
        .unwrap();
    assert_eq!(
        curve.verify(&other, &digest, &sig),
        Err(Error::VerifyFailed)
    );

    let digest2 = hash::kupyna256(b"messagE").unwrap();
    assert_eq!(curve.verify(&q, &digest2, &sig), Err(Error::VerifyFailed));
}

#[test]
fn dstu4145_signatures_are_randomised() {
    let mut curve = dstu4145::Curve257::new().unwrap();
    let d = curve.generate_private_key().unwrap();
    let digest = hash::kupyna256(b"message").unwrap();
    assert_ne!(
        curve.sign(&d, &digest).unwrap(),
        curve.sign(&d, &digest).unwrap()
    );
}

#[test]
fn decompress_rejects_garbage() {
    let curve = dstu4145::Curve257::new().unwrap();
    let mut rejected = 0;
    for i in 0..16u8 {
        let mut c = [0u8; 33];
        for (k, b) in c.iter_mut().enumerate() {
            *b = (k as u8).wrapping_mul(37).wrapping_add(i);
        }
        c[32] = 0xFF; // bits above 256 set: never a valid field element
        if curve.decompress(&c).is_err() {
            rejected += 1;
        }
    }
    assert_eq!(rejected, 16);
}

#[test]
fn ecdh_cofactor_agrees_on_both_sides() {
    let curve = dstu4145::Curve257::new().unwrap();
    let da = curve.generate_private_key().unwrap();
    let db = curve.generate_private_key().unwrap();
    let qa = curve.public_key(&da).unwrap();
    let qb = curve.public_key(&db).unwrap();
    let za = curve.ecdh_cofactor(&da, &qb).unwrap();
    let zb = curve.ecdh_cofactor(&db, &qa).unwrap();
    assert_eq!(za, zb);
    assert_eq!(za.len(), 33);
    let dc = curve.generate_private_key().unwrap();
    assert_ne!(curve.ecdh_cofactor(&dc, &qb).unwrap(), za);
}

// ---- DRBG ----

#[test]
fn drbg_produces_distinct_output_and_reseeds() {
    let a = drbg::random(32).unwrap();
    let b = drbg::random(32).unwrap();
    assert_ne!(a, b);
    assert_eq!(drbg::random(0).unwrap().len(), 0);
    let big = drbg::random(70_000).unwrap();
    assert_eq!(big.len(), 70_000);
    drbg::reseed(b"extra entropy").unwrap();
    drbg::reseed(&[]).unwrap();
    let c: [u8; 16] = drbg::random_array().unwrap();
    assert_ne!(c, [0u8; 16]);
}

#[test]
fn pbkdf2_kupyna256_is_deterministic_and_input_bound() {
    use uapkic::pbkdf::pbkdf2_kupyna256;
    let a = pbkdf2_kupyna256("correct horse", b"salt-0123456789", 10).unwrap();
    assert_eq!(
        a,
        pbkdf2_kupyna256("correct horse", b"salt-0123456789", 10).unwrap()
    );
    assert_ne!(
        a,
        pbkdf2_kupyna256("correct horsf", b"salt-0123456789", 10).unwrap()
    );
    assert_ne!(
        a,
        pbkdf2_kupyna256("correct horse", b"salt-0123456788", 10).unwrap()
    );
    assert_ne!(
        a,
        pbkdf2_kupyna256("correct horse", b"salt-0123456789", 11).unwrap()
    );
    assert_eq!(
        pbkdf2_kupyna256("a\0b", b"salt", 1),
        Err(uapkic::Error::Passphrase)
    );
}
