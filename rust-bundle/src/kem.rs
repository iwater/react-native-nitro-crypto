//! Key Encapsulation Mechanisms (KEM) matching Node.js 24.7+ `crypto.encapsulate` / `crypto.decapsulate`.
//!
//! Supported algorithms:
//! - ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 (FIPS 203)
//! - DHKEM(X25519, HKDF-SHA256) (RFC 9180, kem_id = 0x0020)
//! - DHKEM(X448, HKDF-SHA512) (RFC 9180, kem_id = 0x0021)
//! - DHKEM(P-256, HKDF-SHA256) (RFC 9180, kem_id = 0x0010)
//! - DHKEM(P-384, HKDF-SHA384) (RFC 9180, kem_id = 0x0011)
//! - DHKEM(P-521, HKDF-SHA512) (RFC 9180, kem_id = 0x0012)
//! - RSASVE (RFC 5990 / NIST SP 800-56B)

use std::slice;

use const_oid::ObjectIdentifier;
use der::Decode;
use elliptic_curve::sec1::ToEncodedPoint;
use hmac::{Hmac, Mac};
use hybrid_array::Array;
use kem::{Decapsulate, Encapsulate};
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{EncodedSizeUser, MlKem1024Params, MlKem512Params, MlKem768Params};
use pkcs8::{DecodePrivateKey, PrivateKeyInfo};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use sha2::{Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoRef;

use crate::keys::{AsymmetricKeyType, KeyFormat, KeyObject, KeyType};

const OID_EC_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_EC_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_EC_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

// ==================== RFC 9180 HKDF Helpers ====================

enum KemHash {
    Sha256,
    Sha384,
    Sha512,
}

fn hkdf_extract(hash: KemHash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match hash {
        KemHash::Sha256 => {
            let zero = [0u8; 32];
            let s = if salt.is_empty() { &zero[..] } else { salt };
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(s).unwrap();
            mac.update(ikm);
            mac.finalize().into_bytes().to_vec()
        }
        KemHash::Sha384 => {
            let zero = [0u8; 48];
            let s = if salt.is_empty() { &zero[..] } else { salt };
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(s).unwrap();
            mac.update(ikm);
            mac.finalize().into_bytes().to_vec()
        }
        KemHash::Sha512 => {
            let zero = [0u8; 64];
            let s = if salt.is_empty() { &zero[..] } else { salt };
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(s).unwrap();
            mac.update(ikm);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn hkdf_expand(hash: KemHash, prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let hash_len = match hash {
        KemHash::Sha256 => 32,
        KemHash::Sha384 => 48,
        KemHash::Sha512 => 64,
    };
    let n = (length + hash_len - 1) / hash_len;
    let mut okm = Vec::with_capacity(n * hash_len);
    let mut prev: Vec<u8> = Vec::new();

    for i in 1..=n {
        let block = match hash {
            KemHash::Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk).unwrap();
                mac.update(&prev);
                mac.update(info);
                mac.update(&[i as u8]);
                mac.finalize().into_bytes().to_vec()
            }
            KemHash::Sha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(prk).unwrap();
                mac.update(&prev);
                mac.update(info);
                mac.update(&[i as u8]);
                mac.finalize().into_bytes().to_vec()
            }
            KemHash::Sha512 => {
                let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(prk).unwrap();
                mac.update(&prev);
                mac.update(info);
                mac.update(&[i as u8]);
                mac.finalize().into_bytes().to_vec()
            }
        };
        okm.extend_from_slice(&block);
        prev = block;
    }

    okm.truncate(length);
    okm
}

/// RFC 9180 Section 4.1 `ExtractAndExpand(dh, kem_context)`
fn dhkem_extract_and_expand(
    kem_id: u16,
    hash: KemHash,
    n_secret: usize,
    dh: &[u8],
    kem_context: &[u8],
) -> Vec<u8> {
    let mut suite_id = [0u8; 5];
    suite_id[0..3].copy_from_slice(b"KEM");
    suite_id[3..5].copy_from_slice(&kem_id.to_be_bytes());

    // LabeledExtract("", "eae_prk", dh)
    let mut labeled_ikm = Vec::with_capacity(7 + 5 + 7 + dh.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(&suite_id);
    labeled_ikm.extend_from_slice(b"eae_prk");
    labeled_ikm.extend_from_slice(dh);

    let hash_for_expand = match hash {
        KemHash::Sha256 => KemHash::Sha256,
        KemHash::Sha384 => KemHash::Sha384,
        KemHash::Sha512 => KemHash::Sha512,
    };
    let eae_prk = hkdf_extract(hash, &[], &labeled_ikm);

    // LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)
    let mut labeled_info = Vec::with_capacity(2 + 7 + 5 + 13 + kem_context.len());
    labeled_info.extend_from_slice(&(n_secret as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(&suite_id);
    labeled_info.extend_from_slice(b"shared_secret");
    labeled_info.extend_from_slice(kem_context);

    hkdf_expand(hash_for_expand, &eae_prk, &labeled_info, n_secret)
}

// ==================== Key Extraction Helpers ====================

fn ec_curve_oid(key: &KeyObject) -> Option<ObjectIdentifier> {
    match key.key_type {
        KeyType::Public => SubjectPublicKeyInfoRef::from_der(&key.data)
            .ok()
            .and_then(|s| s.algorithm.parameters)
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok()),
        KeyType::Private => PrivateKeyInfo::from_der(&key.data)
            .ok()
            .and_then(|p| p.algorithm.parameters)
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok()),
        _ => None,
    }
}

fn parse_rsa_public(key: &KeyObject) -> Result<RsaPublicKey, ()> {
    match key.key_type {
        KeyType::Public => {
            if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(&key.data) {
                if let Ok(pub_k) = RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()) {
                    return Ok(pub_k);
                }
            }
            RsaPublicKey::from_pkcs1_der(&key.data).map_err(|_| ())
        }
        KeyType::Private => {
            let priv_k = parse_rsa_private(key)?;
            Ok(RsaPublicKey::from(&priv_k))
        }
        _ => Err(()),
    }
}

fn parse_rsa_private(key: &KeyObject) -> Result<RsaPrivateKey, ()> {
    if key.key_type != KeyType::Private {
        return Err(());
    }
    RsaPrivateKey::from_pkcs8_der(&key.data)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(&key.data))
        .map_err(|_| ())
}

fn pad_biguint_be(val: &BigUint, len: usize) -> Result<Vec<u8>, ()> {
    let bytes = val.to_bytes_be();
    if bytes.len() > len {
        return Err(());
    }
    let mut out = vec![0u8; len];
    out[len - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

/// Extract raw ML-KEM encapsulation key bytes from either Public or Private KeyObject.
fn extract_mlkem_ek(key: &KeyObject) -> Result<(i32, Vec<u8>), ()> {
    let raw = if key.key_type == KeyType::Public {
        key.export(KeyFormat::Raw).map_err(|_| ())?
    } else if key.key_type == KeyType::Private {
        let spki_der = key.export(KeyFormat::Spki).map_err(|_| ())?;
        let spki = SubjectPublicKeyInfoRef::from_der(&spki_der).map_err(|_| ())?;
        spki.subject_public_key.as_bytes().ok_or(())?.to_vec()
    } else {
        return Err(());
    };

    let level = match raw.len() {
        800 => 512,
        1184 => 768,
        1568 => 1024,
        _ => return Err(()),
    };
    Ok((level, raw))
}

/// Extract raw ML-KEM decapsulation key bytes from Private KeyObject.
fn extract_mlkem_dk(key: &KeyObject) -> Result<(i32, Vec<u8>), ()> {
    if key.key_type != KeyType::Private {
        return Err(());
    }
    let raw = key.export(KeyFormat::Raw).map_err(|_| ())?;
    let level = match raw.len() {
        1632 => 512,
        2400 => 768,
        3168 => 1024,
        _ => return Err(()),
    };
    Ok((level, raw))
}

// ==================== Core Encapsulate / Decapsulate ====================

pub fn kem_encapsulate(key: &KeyObject) -> Result<(Vec<u8>, Vec<u8>), ()> {
    match key.asymmetric_key_type {
        AsymmetricKeyType::MlKem
        | AsymmetricKeyType::MlKem512
        | AsymmetricKeyType::MlKem768
        | AsymmetricKeyType::MlKem1024 => {
            let (level, ek_bytes) = extract_mlkem_ek(key)?;
            let mut rng = rand::thread_rng();
            match level {
                512 => {
                    let arr: [u8; 800] = ek_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ek: EncapsulationKey<MlKem512Params> =
                        EncodedSizeUser::from_bytes(&Array::from(arr));
                    let (ct, ss) = ek.encapsulate(&mut rng).map_err(|_| ())?;
                    Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
                }
                768 => {
                    let arr: [u8; 1184] = ek_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ek: EncapsulationKey<MlKem768Params> =
                        EncodedSizeUser::from_bytes(&Array::from(arr));
                    let (ct, ss) = ek.encapsulate(&mut rng).map_err(|_| ())?;
                    Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
                }
                1024 => {
                    let arr: [u8; 1568] = ek_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ek: EncapsulationKey<MlKem1024Params> =
                        EncodedSizeUser::from_bytes(&Array::from(arr));
                    let (ct, ss) = ek.encapsulate(&mut rng).map_err(|_| ())?;
                    Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
                }
                _ => Err(()),
            }
        }

        AsymmetricKeyType::X25519 => {
            let pk_r_bytes: [u8; 32] = if key.key_type == KeyType::Public {
                key.export(KeyFormat::Raw)
                    .map_err(|_| ())?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ())?
            } else if key.key_type == KeyType::Private {
                let sk_bytes: [u8; 32] = key
                    .export(KeyFormat::Raw)
                    .map_err(|_| ())?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ())?;
                let sk = x25519_dalek::StaticSecret::from(sk_bytes);
                *x25519_dalek::PublicKey::from(&sk).as_bytes()
            } else {
                return Err(());
            };
            let pk_r = x25519_dalek::PublicKey::from(pk_r_bytes);
            let sk_e = x25519_dalek::StaticSecret::random_from_rng(OsRng);
            let pk_e = x25519_dalek::PublicKey::from(&sk_e);
            let dh = sk_e.diffie_hellman(&pk_r);
            if !dh.was_contributory() {
                return Err(());
            }

            let enc = pk_e.as_bytes().to_vec();
            let mut kem_context = Vec::with_capacity(64);
            kem_context.extend_from_slice(&enc);
            kem_context.extend_from_slice(&pk_r_bytes);
            let ss = dhkem_extract_and_expand(0x0020, KemHash::Sha256, 32, dh.as_bytes(), &kem_context);
            Ok((enc, ss))
        }

        AsymmetricKeyType::X448 => {
            let pk_r_bytes: Vec<u8> = if key.key_type == KeyType::Public {
                key.export(KeyFormat::Raw).map_err(|_| ())?
            } else if key.key_type == KeyType::Private {
                let sk_raw = key.export(KeyFormat::Raw).map_err(|_| ())?;
                let sk = x448::Secret::from_bytes(&sk_raw).ok_or(())?;
                x448::PublicKey::from(&sk).as_bytes().to_vec()
            } else {
                return Err(());
            };
            let pk_r = x448::PublicKey::from_bytes(&pk_r_bytes).ok_or(())?;

            let mut eph_bytes = [0u8; 56];
            OsRng.fill_bytes(&mut eph_bytes);
            let sk_e = x448::Secret::from(eph_bytes);
            let pk_e = x448::PublicKey::from(&sk_e);
            let dh = sk_e.as_diffie_hellman(&pk_r).ok_or(())?;

            let enc = pk_e.as_bytes().to_vec();
            let mut kem_context = Vec::with_capacity(112);
            kem_context.extend_from_slice(&enc);
            kem_context.extend_from_slice(&pk_r_bytes);
            let ss = dhkem_extract_and_expand(0x0021, KemHash::Sha512, 64, dh.as_bytes(), &kem_context);
            Ok((enc, ss))
        }

        AsymmetricKeyType::Ec => {
            let curve = ec_curve_oid(key).ok_or(())?;
            let pk_raw = if key.key_type == KeyType::Public {
                key.export(KeyFormat::Raw).map_err(|_| ())?
            } else if key.key_type == KeyType::Private {
                let spki_der = key.export(KeyFormat::Spki).map_err(|_| ())?;
                let spki = SubjectPublicKeyInfoRef::from_der(&spki_der).map_err(|_| ())?;
                spki.subject_public_key.as_bytes().ok_or(())?.to_vec()
            } else {
                return Err(());
            };

            if curve == OID_EC_P256 {
                let pk_r = p256::PublicKey::from_sec1_bytes(&pk_raw).map_err(|_| ())?;
                let pk_r_uncompressed = pk_r.to_encoded_point(false);
                let sk_e = p256::SecretKey::random(&mut OsRng);
                let pk_e_uncompressed = sk_e.public_key().to_encoded_point(false);
                let dh = p256::ecdh::diffie_hellman(sk_e.to_nonzero_scalar(), pk_r.as_affine());

                let enc = pk_e_uncompressed.as_bytes().to_vec();
                let mut kem_context = Vec::with_capacity(enc.len() + pk_r_uncompressed.as_bytes().len());
                kem_context.extend_from_slice(&enc);
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                let ss = dhkem_extract_and_expand(
                    0x0010,
                    KemHash::Sha256,
                    32,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                );
                Ok((enc, ss))
            } else if curve == OID_EC_P384 {
                let pk_r = p384::PublicKey::from_sec1_bytes(&pk_raw).map_err(|_| ())?;
                let pk_r_uncompressed = pk_r.to_encoded_point(false);
                let sk_e = p384::SecretKey::random(&mut OsRng);
                let pk_e_uncompressed = sk_e.public_key().to_encoded_point(false);
                let dh = p384::ecdh::diffie_hellman(sk_e.to_nonzero_scalar(), pk_r.as_affine());

                let enc = pk_e_uncompressed.as_bytes().to_vec();
                let mut kem_context = Vec::with_capacity(enc.len() + pk_r_uncompressed.as_bytes().len());
                kem_context.extend_from_slice(&enc);
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                let ss = dhkem_extract_and_expand(
                    0x0011,
                    KemHash::Sha384,
                    48,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                );
                Ok((enc, ss))
            } else if curve == OID_EC_P521 {
                let pk_r = p521::PublicKey::from_sec1_bytes(&pk_raw).map_err(|_| ())?;
                let pk_r_uncompressed = pk_r.to_encoded_point(false);
                let sk_e = p521::SecretKey::random(&mut OsRng);
                let pk_e_uncompressed = sk_e.public_key().to_encoded_point(false);
                let dh = p521::ecdh::diffie_hellman(sk_e.to_nonzero_scalar(), pk_r.as_affine());

                let enc = pk_e_uncompressed.as_bytes().to_vec();
                let mut kem_context = Vec::with_capacity(enc.len() + pk_r_uncompressed.as_bytes().len());
                kem_context.extend_from_slice(&enc);
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                let ss = dhkem_extract_and_expand(
                    0x0012,
                    KemHash::Sha512,
                    64,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                );
                Ok((enc, ss))
            } else {
                // secp256k1 etc. are unsupported by Node.js DHKEM
                Err(())
            }
        }

        AsymmetricKeyType::Rsa => {
            // RSASVE (RFC 5990 / NIST SP 800-56B)
            let pub_k = parse_rsa_public(key)?;
            let n = pub_k.n();
            let e = pub_k.e();
            let k = (n.bits() + 7) / 8;
            if k < 2 {
                return Err(());
            }

            let one = BigUint::from(1u32);
            let n_minus_1 = n - &one;
            let mut z_bytes = vec![0u8; k];
            let z = loop {
                OsRng.fill_bytes(&mut z_bytes);
                let cand = BigUint::from_bytes_be(&z_bytes);
                if cand > one && cand < n_minus_1 {
                    break cand;
                }
            };
            let c = z.modpow(e, n);
            let ct = pad_biguint_be(&c, k)?;
            let ss = pad_biguint_be(&z, k)?;
            Ok((ct, ss))
        }

        _ => Err(()),
    }
}

pub fn kem_decapsulate(key: &KeyObject, ct: &[u8]) -> Result<Vec<u8>, ()> {
    if key.key_type != KeyType::Private {
        return Err(());
    }

    match key.asymmetric_key_type {
        AsymmetricKeyType::MlKem
        | AsymmetricKeyType::MlKem512
        | AsymmetricKeyType::MlKem768
        | AsymmetricKeyType::MlKem1024 => {
            let (level, dk_bytes) = extract_mlkem_dk(key)?;
            match level {
                512 => {
                    let dk_arr: [u8; 1632] = dk_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ct_arr: [u8; 768] = ct.try_into().map_err(|_| ())?;
                    let dk: DecapsulationKey<MlKem512Params> =
                        EncodedSizeUser::from_bytes(&Array::from(dk_arr));
                    let ss = dk.decapsulate(&Array::from(ct_arr)).map_err(|_| ())?;
                    Ok(ss.as_slice().to_vec())
                }
                768 => {
                    let dk_arr: [u8; 2400] = dk_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ct_arr: [u8; 1088] = ct.try_into().map_err(|_| ())?;
                    let dk: DecapsulationKey<MlKem768Params> =
                        EncodedSizeUser::from_bytes(&Array::from(dk_arr));
                    let ss = dk.decapsulate(&Array::from(ct_arr)).map_err(|_| ())?;
                    Ok(ss.as_slice().to_vec())
                }
                1024 => {
                    let dk_arr: [u8; 3168] = dk_bytes.as_slice().try_into().map_err(|_| ())?;
                    let ct_arr: [u8; 1568] = ct.try_into().map_err(|_| ())?;
                    let dk: DecapsulationKey<MlKem1024Params> =
                        EncodedSizeUser::from_bytes(&Array::from(dk_arr));
                    let ss = dk.decapsulate(&Array::from(ct_arr)).map_err(|_| ())?;
                    Ok(ss.as_slice().to_vec())
                }
                _ => Err(()),
            }
        }

        AsymmetricKeyType::X25519 => {
            let sk_bytes: [u8; 32] = key
                .export(KeyFormat::Raw)
                .map_err(|_| ())?
                .as_slice()
                .try_into()
                .map_err(|_| ())?;
            let pk_e_bytes: [u8; 32] = ct.try_into().map_err(|_| ())?;
            let sk_r = x25519_dalek::StaticSecret::from(sk_bytes);
            let pk_r = x25519_dalek::PublicKey::from(&sk_r);
            let pk_e = x25519_dalek::PublicKey::from(pk_e_bytes);
            let dh = sk_r.diffie_hellman(&pk_e);
            if !dh.was_contributory() {
                return Err(());
            }

            let mut kem_context = Vec::with_capacity(64);
            kem_context.extend_from_slice(&pk_e_bytes);
            kem_context.extend_from_slice(pk_r.as_bytes());
            Ok(dhkem_extract_and_expand(
                0x0020,
                KemHash::Sha256,
                32,
                dh.as_bytes(),
                &kem_context,
            ))
        }

        AsymmetricKeyType::X448 => {
            if ct.len() != 56 {
                return Err(());
            }
            let sk_raw = key.export(KeyFormat::Raw).map_err(|_| ())?;
            let sk_r = x448::Secret::from_bytes(&sk_raw).ok_or(())?;
            let pk_r = x448::PublicKey::from(&sk_r);
            let pk_e = x448::PublicKey::from_bytes(ct).ok_or(())?;
            let dh = sk_r.as_diffie_hellman(&pk_e).ok_or(())?;

            let mut kem_context = Vec::with_capacity(112);
            kem_context.extend_from_slice(ct);
            kem_context.extend_from_slice(pk_r.as_bytes());
            Ok(dhkem_extract_and_expand(
                0x0021,
                KemHash::Sha512,
                64,
                dh.as_bytes(),
                &kem_context,
            ))
        }

        AsymmetricKeyType::Ec => {
            let curve = ec_curve_oid(key).ok_or(())?;
            if curve == OID_EC_P256 {
                let sk_r = p256::SecretKey::from_pkcs8_der(&key.data)
                    .or_else(|_| p256::SecretKey::from_sec1_der(&key.data))
                    .map_err(|_| ())?;
                let pk_r_uncompressed = sk_r.public_key().to_encoded_point(false);
                let pk_e = p256::PublicKey::from_sec1_bytes(ct).map_err(|_| ())?;
                let pk_e_uncompressed = pk_e.to_encoded_point(false);
                let dh = p256::ecdh::diffie_hellman(sk_r.to_nonzero_scalar(), pk_e.as_affine());

                let mut kem_context = Vec::with_capacity(
                    pk_e_uncompressed.as_bytes().len() + pk_r_uncompressed.as_bytes().len(),
                );
                kem_context.extend_from_slice(pk_e_uncompressed.as_bytes());
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                Ok(dhkem_extract_and_expand(
                    0x0010,
                    KemHash::Sha256,
                    32,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                ))
            } else if curve == OID_EC_P384 {
                let sk_r = p384::SecretKey::from_pkcs8_der(&key.data)
                    .or_else(|_| p384::SecretKey::from_sec1_der(&key.data))
                    .map_err(|_| ())?;
                let pk_r_uncompressed = sk_r.public_key().to_encoded_point(false);
                let pk_e = p384::PublicKey::from_sec1_bytes(ct).map_err(|_| ())?;
                let pk_e_uncompressed = pk_e.to_encoded_point(false);
                let dh = p384::ecdh::diffie_hellman(sk_r.to_nonzero_scalar(), pk_e.as_affine());

                let mut kem_context = Vec::with_capacity(
                    pk_e_uncompressed.as_bytes().len() + pk_r_uncompressed.as_bytes().len(),
                );
                kem_context.extend_from_slice(pk_e_uncompressed.as_bytes());
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                Ok(dhkem_extract_and_expand(
                    0x0011,
                    KemHash::Sha384,
                    48,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                ))
            } else if curve == OID_EC_P521 {
                let sk_r = p521::SecretKey::from_pkcs8_der(&key.data)
                    .or_else(|_| p521::SecretKey::from_sec1_der(&key.data))
                    .map_err(|_| ())?;
                let pk_r_uncompressed = sk_r.public_key().to_encoded_point(false);
                let pk_e = p521::PublicKey::from_sec1_bytes(ct).map_err(|_| ())?;
                let pk_e_uncompressed = pk_e.to_encoded_point(false);
                let dh = p521::ecdh::diffie_hellman(sk_r.to_nonzero_scalar(), pk_e.as_affine());

                let mut kem_context = Vec::with_capacity(
                    pk_e_uncompressed.as_bytes().len() + pk_r_uncompressed.as_bytes().len(),
                );
                kem_context.extend_from_slice(pk_e_uncompressed.as_bytes());
                kem_context.extend_from_slice(pk_r_uncompressed.as_bytes());
                Ok(dhkem_extract_and_expand(
                    0x0012,
                    KemHash::Sha512,
                    64,
                    dh.raw_secret_bytes().as_slice(),
                    &kem_context,
                ))
            } else {
                Err(())
            }
        }

        AsymmetricKeyType::Rsa => {
            let priv_k = parse_rsa_private(key)?;
            let n = priv_k.n();
            let d = priv_k.d();
            let k = (n.bits() + 7) / 8;
            if ct.len() != k {
                return Err(());
            }
            let c = BigUint::from_bytes_be(ct);
            let one = BigUint::from(1u32);
            let n_minus_1 = n - &one;
            if c <= one || c >= n_minus_1 {
                return Err(());
            }
            let z = c.modpow(d, n);
            if z <= one || z >= n_minus_1 {
                return Err(());
            }
            pad_biguint_be(&z, k)
        }

        _ => Err(()),
    }
}

// ==================== C FFI ====================

/// Encapsulate a shared secret using a KeyObject (ML-KEM, X25519, X448, EC P-256/P-384/P-521, RSA).
///
/// Two-phase or sized buffer protocol:
/// - Pass `out_ct = NULL` or `out_ss = NULL`? Instead, caller passes buffers with capacities in
///   `*out_ct_len` / `*out_ss_len`, OR queries max lengths via `out_ct == NULL && out_ss == NULL`
///   Wait: since encapsulation is randomized, we also support direct output into caller-provided
///   buffers whose capacities are passed via `*out_ct_len` and `*out_ss_len` (updated to actual lengths).
///   Max ciphertext across all algorithms is 1568 bytes (ML-KEM-1024) or RSA modulus bytes (e.g. 512B for 4096-bit).
#[no_mangle]
pub extern "C" fn rn_crypto_kem_encapsulate(
    key: *mut KeyObject,
    out_ct: *mut u8,
    out_ct_len: *mut usize,
    out_ss: *mut u8,
    out_ss_len: *mut usize,
) -> i32 {
    if key.is_null() || out_ct.is_null() || out_ct_len.is_null() || out_ss.is_null() || out_ss_len.is_null() {
        return -1;
    }

    let key = unsafe { &*key };
    let (ct, ss) = match kem_encapsulate(key) {
        Ok(res) => res,
        Err(_) => return -2,
    };

    let ct_cap = unsafe { *out_ct_len };
    let ss_cap = unsafe { *out_ss_len };
    if ct_cap < ct.len() || ss_cap < ss.len() {
        unsafe {
            *out_ct_len = ct.len();
            *out_ss_len = ss.len();
        }
        return -3;
    }

    unsafe {
        slice::from_raw_parts_mut(out_ct, ct.len()).copy_from_slice(&ct);
        *out_ct_len = ct.len();
        slice::from_raw_parts_mut(out_ss, ss.len()).copy_from_slice(&ss);
        *out_ss_len = ss.len();
    }

    0
}

/// Decapsulate a shared secret using a private KeyObject and ciphertext.
/// Caller passes buffer capacity in `*out_ss_len` (updated to actual length on success).
#[no_mangle]
pub extern "C" fn rn_crypto_kem_decapsulate(
    key: *mut KeyObject,
    ct: *const u8,
    ct_len: usize,
    out_ss: *mut u8,
    out_ss_len: *mut usize,
) -> i32 {
    if key.is_null() || ct.is_null() || ct_len == 0 || out_ss.is_null() || out_ss_len.is_null() {
        return -1;
    }

    let key = unsafe { &*key };
    let ct_slice = unsafe { slice::from_raw_parts(ct, ct_len) };
    let ss = match kem_decapsulate(key, ct_slice) {
        Ok(s) => s,
        Err(_) => return -2,
    };

    let ss_cap = unsafe { *out_ss_len };
    if ss_cap < ss.len() {
        unsafe {
            *out_ss_len = ss.len();
        }
        return -3;
    }

    unsafe {
        slice::from_raw_parts_mut(out_ss, ss.len()).copy_from_slice(&ss);
        *out_ss_len = ss.len();
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::*;
    use crate::pqc::{rn_crypto_mlkem_keygen, rn_crypto_mlkem_keypair_free};
    use std::ffi::CString;
    use std::ptr;

    #[test]
    fn test_kem_mlkem_all_levels() {
        for (level, alg, exp_ct) in [
            (512, AsymmetricKeyType::MlKem512, 768usize),
            (768, AsymmetricKeyType::MlKem768, 1088usize),
            (1024, AsymmetricKeyType::MlKem1024, 1568usize),
        ] {
            let kp = rn_crypto_mlkem_keygen(level);
            assert!(!kp.is_null());
            let (ek, dk) = unsafe {
                (
                    slice::from_raw_parts((*kp).encapsulation_key, (*kp).encapsulation_key_len).to_vec(),
                    slice::from_raw_parts((*kp).decapsulation_key, (*kp).decapsulation_key_len).to_vec(),
                )
            };
            rn_crypto_mlkem_keypair_free(kp);

            let pub_k = KeyObject::new_from_raw(&ek, alg, true).unwrap();
            let priv_k = KeyObject::new_from_raw(&dk, alg, false).unwrap();

            assert_eq!(pub_k.asymmetric_key_type, alg);
            assert_eq!(priv_k.asymmetric_key_type, alg);

            let (ct, ss1) = kem_encapsulate(&pub_k).unwrap();
            assert_eq!(ct.len(), exp_ct);
            assert_eq!(ss1.len(), 32);

            let ss2 = kem_decapsulate(&priv_k, &ct).unwrap();
            assert_eq!(ss1, ss2);

            // Encapsulate directly with privateKey (Node.js 24 behavior)
            let (ct_priv, ss_priv) = kem_encapsulate(&priv_k).unwrap();
            let ss_priv_dec = kem_decapsulate(&priv_k, &ct_priv).unwrap();
            assert_eq!(ss_priv, ss_priv_dec);
        }
    }

    #[test]
    fn test_kem_x25519_and_x448() {
        let mut pub_p: *mut KeyObject = ptr::null_mut();
        let mut priv_p: *mut KeyObject = ptr::null_mut();
        assert_eq!(rn_crypto_keygen_x25519(&mut pub_p, &mut priv_p), 0);
        let pub_k = unsafe { Box::from_raw(pub_p) };
        let priv_k = unsafe { Box::from_raw(priv_p) };

        let (ct, ss1) = kem_encapsulate(&pub_k).unwrap();
        assert_eq!(ct.len(), 32);
        assert_eq!(ss1.len(), 32);
        let ss2 = kem_decapsulate(&priv_k, &ct).unwrap();
        assert_eq!(ss1, ss2);

        let mut pub_p448: *mut KeyObject = ptr::null_mut();
        let mut priv_p448: *mut KeyObject = ptr::null_mut();
        assert_eq!(rn_crypto_keygen_x448(&mut pub_p448, &mut priv_p448), 0);
        let pub_k448 = unsafe { Box::from_raw(pub_p448) };
        let priv_k448 = unsafe { Box::from_raw(priv_p448) };

        let (ct448, ss448_1) = kem_encapsulate(&pub_k448).unwrap();
        assert_eq!(ct448.len(), 56);
        assert_eq!(ss448_1.len(), 64);
        let ss448_2 = kem_decapsulate(&priv_k448, &ct448).unwrap();
        assert_eq!(ss448_1, ss448_2);
    }

    #[test]
    fn test_kem_ec_curves_and_reject_secp256k1() {
        for (curve, exp_ct, exp_ss) in [
            ("P-256", 65usize, 32usize),
            ("P-384", 97usize, 48usize),
            ("P-521", 133usize, 64usize),
        ] {
            let c_curve = CString::new(curve).unwrap();
            let mut pub_p: *mut KeyObject = ptr::null_mut();
            let mut priv_p: *mut KeyObject = ptr::null_mut();
            assert_eq!(rn_crypto_keygen_ec(c_curve.as_ptr(), &mut pub_p, &mut priv_p), 0);
            let pub_k = unsafe { Box::from_raw(pub_p) };
            let priv_k = unsafe { Box::from_raw(priv_p) };

            let (ct, ss1) = kem_encapsulate(&pub_k).unwrap();
            assert_eq!(ct.len(), exp_ct);
            assert_eq!(ss1.len(), exp_ss);
            let ss2 = kem_decapsulate(&priv_k, &ct).unwrap();
            assert_eq!(ss1, ss2);
        }

        let c_k256 = CString::new("secp256k1").unwrap();
        let mut pub_p: *mut KeyObject = ptr::null_mut();
        let mut priv_p: *mut KeyObject = ptr::null_mut();
        assert_eq!(rn_crypto_keygen_ec(c_k256.as_ptr(), &mut pub_p, &mut priv_p), 0);
        let pub_k = unsafe { Box::from_raw(pub_p) };
        let _priv_k = unsafe { Box::from_raw(priv_p) };
        assert!(kem_encapsulate(&pub_k).is_err());
    }

    #[test]
    fn test_kem_rsa_and_reject_ed25519() {
        let mut pub_p: *mut KeyObject = ptr::null_mut();
        let mut priv_p: *mut KeyObject = ptr::null_mut();
        assert_eq!(rn_crypto_keygen_rsa(1024, 65537, &mut pub_p, &mut priv_p), 0);
        let pub_k = unsafe { Box::from_raw(pub_p) };
        let priv_k = unsafe { Box::from_raw(priv_p) };

        let (ct, ss1) = kem_encapsulate(&pub_k).unwrap();
        assert_eq!(ct.len(), 128);
        assert_eq!(ss1.len(), 128);
        let ss2 = kem_decapsulate(&priv_k, &ct).unwrap();
        assert_eq!(ss1, ss2);

        let mut ed_pub: *mut KeyObject = ptr::null_mut();
        let mut ed_priv: *mut KeyObject = ptr::null_mut();
        assert_eq!(rn_crypto_keygen_ed25519(&mut ed_pub, &mut ed_priv), 0);
        let ed_pub_k = unsafe { Box::from_raw(ed_pub) };
        let _ed_priv_k = unsafe { Box::from_raw(ed_priv) };
        assert!(kem_encapsulate(&ed_pub_k).is_err());
    }

    #[test]
    fn test_dhkem_x25519_rfc9180_vector() {
        // RFC 9180 Appendix A.1.1 DHKEM(X25519, HKDF-SHA256) Base Mode vector
        let sk_r = hex::decode("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8").unwrap();
        let pk_r = hex::decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d").unwrap();
        let enc = hex::decode("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431").unwrap();
        let expected_ss = hex::decode("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc").unwrap();

        let priv_k = KeyObject::new_from_raw(&sk_r, AsymmetricKeyType::X25519, false).unwrap();
        let pub_k = KeyObject::new_from_raw(&pk_r, AsymmetricKeyType::X25519, true).unwrap();
        assert_eq!(pub_k.export(KeyFormat::Raw).unwrap(), pk_r);

        let ss = kem_decapsulate(&priv_k, &enc).unwrap();
        assert_eq!(ss, expected_ss);
    }
}
