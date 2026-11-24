//! Post-Quantum Cryptography Tests (ML-DSA, ML-KEM)
//!
//! These tests verify the PQC algorithms using round-trip verification
//! since Node.js doesn't natively support these algorithms yet.

use rn_node_crypto::pqc::{
    rn_crypto_mldsa_keygen,
    rn_crypto_mldsa_sign,
    rn_crypto_mldsa_verify,
    rn_crypto_mldsa_keypair_free,
    rn_crypto_mldsa_sig_len,
    rn_crypto_mldsa_pk_len,
    rn_crypto_mldsa_sk_len,
    rn_crypto_mlkem_keygen,
    rn_crypto_mlkem_encapsulate,
    rn_crypto_mlkem_decapsulate,
    rn_crypto_mlkem_keypair_free,
    rn_crypto_mlkem_ek_len,
    rn_crypto_mlkem_dk_len,
    rn_crypto_mlkem_ct_len,
    rn_crypto_mlkem_ss_len,
};

// ==========================================
// ML-DSA (Digital Signature)
// ==========================================

#[test]
fn test_mldsa44_roundtrip() {
    test_mldsa_level(44);
}

#[test]
fn test_mldsa65_roundtrip() {
    test_mldsa_level(65);
}

#[test]
fn test_mldsa87_roundtrip() {
    test_mldsa_level(87);
}

fn test_mldsa_level(level: i32) {
    // Generate key pair
    let kp = rn_crypto_mldsa_keygen(level);
    assert!(!kp.is_null(), "ML-DSA-{} keygen failed", level);

    // Get key data from the key pair (correct field names: public_key, secret_key)
    let (pk, sk) = unsafe {
        let kp_ref = &*kp;
        let pk_slice = std::slice::from_raw_parts(kp_ref.public_key, kp_ref.public_key_len);
        let sk_slice = std::slice::from_raw_parts(kp_ref.secret_key, kp_ref.secret_key_len);
        (pk_slice.to_vec(), sk_slice.to_vec())
    };

    // Verify key lengths
    let expected_pk_len = rn_crypto_mldsa_pk_len(level);
    let expected_sk_len = rn_crypto_mldsa_sk_len(level);
    assert_eq!(pk.len(), expected_pk_len, "PK length mismatch for ML-DSA-{}", level);
    assert_eq!(sk.len(), expected_sk_len, "SK length mismatch for ML-DSA-{}", level);

    // Sign a message
    let message = b"Test message for ML-DSA signing";
    let sig_len = rn_crypto_mldsa_sig_len(level);
    let mut signature = vec![0u8; sig_len];

    // sign takes 6 args: level, sk, sk_len, data, data_len, out - returns signature length
    let actual_sig_len = rn_crypto_mldsa_sign(
        level,
        sk.as_ptr(), sk.len(),
        message.as_ptr(), message.len(),
        signature.as_mut_ptr()
    );
    assert!(actual_sig_len > 0, "ML-DSA-{} signing failed", level);
    signature.truncate(actual_sig_len);

    // Verify the signature
    let is_valid = rn_crypto_mldsa_verify(
        level,
        pk.as_ptr(), pk.len(),
        message.as_ptr(), message.len(),
        signature.as_ptr(), signature.len()
    );
    assert!(is_valid, "ML-DSA-{} verification failed", level);

    // Verify with wrong message fails
    let wrong_message = b"Wrong message";
    let is_valid_wrong = rn_crypto_mldsa_verify(
        level,
        pk.as_ptr(), pk.len(),
        wrong_message.as_ptr(), wrong_message.len(),
        signature.as_ptr(), signature.len()
    );
    assert!(!is_valid_wrong, "ML-DSA-{} should reject wrong message", level);

    // Free resources
    rn_crypto_mldsa_keypair_free(kp);
}

// ==========================================
// ML-KEM (Key Encapsulation)
// ==========================================

#[test]
fn test_mlkem512_roundtrip() {
    test_mlkem_level(512);
}

#[test]
fn test_mlkem768_roundtrip() {
    test_mlkem_level(768);
}

#[test]
fn test_mlkem1024_roundtrip() {
    test_mlkem_level(1024);
}

fn test_mlkem_level(level: i32) {
    // Generate key pair
    let kp = rn_crypto_mlkem_keygen(level);
    assert!(!kp.is_null(), "ML-KEM-{} keygen failed", level);

    // Get key data from the key pair (correct field names: encapsulation_key, decapsulation_key)
    let (ek, dk) = unsafe {
        let kp_ref = &*kp;
        let ek_slice = std::slice::from_raw_parts(kp_ref.encapsulation_key, kp_ref.encapsulation_key_len);
        let dk_slice = std::slice::from_raw_parts(kp_ref.decapsulation_key, kp_ref.decapsulation_key_len);
        (ek_slice.to_vec(), dk_slice.to_vec())
    };

    // Verify key lengths
    let expected_ek_len = rn_crypto_mlkem_ek_len(level);
    let expected_dk_len = rn_crypto_mlkem_dk_len(level);
    assert_eq!(ek.len(), expected_ek_len, "EK length mismatch for ML-KEM-{}", level);
    assert_eq!(dk.len(), expected_dk_len, "DK length mismatch for ML-KEM-{}", level);

    // Encapsulate (create ciphertext + shared secret)
    let ct_len = rn_crypto_mlkem_ct_len(level);
    let ss_len = rn_crypto_mlkem_ss_len(level);
    let mut ciphertext = vec![0u8; ct_len];
    let mut shared_secret1 = vec![0u8; ss_len];
    let mut out_ct_len: usize = 0;
    let mut out_ss_len: usize = 0;

    // encapsulate takes: level, ek, ek_len, out_ct, out_ct_len*, out_ss, out_ss_len*
    let result = rn_crypto_mlkem_encapsulate(
        level,
        ek.as_ptr(), ek.len(),
        ciphertext.as_mut_ptr(), &mut out_ct_len,
        shared_secret1.as_mut_ptr(), &mut out_ss_len
    );
    assert_eq!(result, 0, "ML-KEM-{} encapsulation failed", level);
    ciphertext.truncate(out_ct_len);
    shared_secret1.truncate(out_ss_len);

    // Decapsulate (recover shared secret)
    let mut shared_secret2 = vec![0u8; ss_len];
    let mut out_ss_len2: usize = 0;

    // decapsulate takes: level, dk, dk_len, ct, ct_len, out_ss, out_ss_len*
    let result = rn_crypto_mlkem_decapsulate(
        level,
        dk.as_ptr(), dk.len(),
        ciphertext.as_ptr(), ciphertext.len(),
        shared_secret2.as_mut_ptr(), &mut out_ss_len2
    );
    assert_eq!(result, 0, "ML-KEM-{} decapsulation failed", level);
    shared_secret2.truncate(out_ss_len2);

    // Verify shared secrets match
    assert_eq!(shared_secret1, shared_secret2, 
        "ML-KEM-{} shared secrets don't match", level);

    // Free resources
    rn_crypto_mlkem_keypair_free(kp);
}
