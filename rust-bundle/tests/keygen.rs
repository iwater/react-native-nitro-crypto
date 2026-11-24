//! Key Generation Tests (Ed25519, Ed448, X25519, X448, AES-KW, Argon2)
//!
//! These tests verify key generation and crypto primitives that don't have
//! direct Node.js equivalents or require round-trip verification.

use rn_node_crypto::aes_kw::{
    rn_crypto_aes_kw_wrap,
    rn_crypto_aes_kw_unwrap,
};
use rn_node_crypto::argon2::rn_crypto_argon2;
use rn_node_crypto::keygen::{
    rn_crypto_keygen_ed25519,
    rn_crypto_keygen_ed448,
    rn_crypto_keygen_x25519,
    rn_crypto_keygen_x448,
};
use rn_node_crypto::keys::rn_crypto_key_object_free;

// ==========================================
// AES-KW (Key Wrapping)
// ==========================================

#[test]
fn test_aes128_kw_roundtrip() {
    // 128-bit KEK
    let kek = [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
               0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
    // 128-bit key to wrap
    let key = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    
    test_aes_kw(&kek, &key);
}

#[test]
fn test_aes256_kw_roundtrip() {
    // 256-bit KEK
    let kek: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    // 256-bit key to wrap
    let key: [u8; 32] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    
    test_aes_kw(&kek, &key);
}

fn test_aes_kw(kek: &[u8], key: &[u8]) {
    // Wrapped key is original key + 8 bytes (integrity check value)
    let mut wrapped = vec![0u8; key.len() + 8];
    
    let wrap_result = rn_crypto_aes_kw_wrap(
        kek.as_ptr(), kek.len(),
        key.as_ptr(), key.len(),
        wrapped.as_mut_ptr()
    );
    assert!(wrap_result > 0, "AES-KW wrap failed");
    wrapped.truncate(wrap_result as usize);
    
    // Unwrap
    let mut unwrapped = vec![0u8; key.len()];
    
    let unwrap_result = rn_crypto_aes_kw_unwrap(
        kek.as_ptr(), kek.len(),
        wrapped.as_ptr(), wrapped.len(),
        unwrapped.as_mut_ptr()
    );
    assert!(unwrap_result > 0, "AES-KW unwrap failed");
    unwrapped.truncate(unwrap_result as usize);
    
    assert_eq!(key, unwrapped.as_slice(), "AES-KW round-trip mismatch");
}


// ==========================================
// Argon2 (Key Derivation)
// ==========================================

#[test]
fn test_argon2i() {
    test_argon2(0); // Argon2i
}

#[test]
fn test_argon2d() {
    test_argon2(1); // Argon2d
}

#[test]
fn test_argon2id() {
    test_argon2(2); // Argon2id
}

fn test_argon2(type_arg: i32) {
    let password = b"password123";
    let salt = b"somesalt";
    let iterations = 3;
    let memory_cost = 4096; // 4 MB
    let parallelism = 1;
    let hash_length = 32;
    let version = 0x13; // Argon2 version 1.3
    
    let mut output1 = vec![0u8; hash_length as usize];
    let mut output2 = vec![0u8; hash_length as usize];
    
    // First derivation
    let result1 = rn_crypto_argon2(
        password.as_ptr(), password.len(),
        salt.as_ptr(), salt.len(),
        iterations, memory_cost, parallelism, hash_length,
        type_arg, version,
        output1.as_mut_ptr()
    );
    assert_eq!(result1, 0, "Argon2 (type {}) derivation failed", type_arg);
    
    // Second derivation with same params should produce same output
    let result2 = rn_crypto_argon2(
        password.as_ptr(), password.len(),
        salt.as_ptr(), salt.len(),
        iterations, memory_cost, parallelism, hash_length,
        type_arg, version,
        output2.as_mut_ptr()
    );
    assert_eq!(result2, 0, "Argon2 (type {}) second derivation failed", type_arg);
    
    assert_eq!(output1, output2, "Argon2 determinism check failed");
    
    // With different password should produce different output
    let password2 = b"different";
    let mut output3 = vec![0u8; hash_length as usize];
    
    rn_crypto_argon2(
        password2.as_ptr(), password2.len(),
        salt.as_ptr(), salt.len(),
        iterations, memory_cost, parallelism, hash_length,
        type_arg, version,
        output3.as_mut_ptr()
    );
    
    assert_ne!(output1, output3, "Argon2 should differ with different password");
}

// ==========================================
// Edwards/Montgomery Curve Key Generation (KeyObject API)
// ==========================================

#[test]
fn test_keygen_ed25519() {
    use rn_node_crypto::keys::KeyObject;
    
    let mut pub_key: *mut KeyObject = std::ptr::null_mut();
    let mut priv_key: *mut KeyObject = std::ptr::null_mut();
    
    let result = rn_crypto_keygen_ed25519(&mut pub_key, &mut priv_key);
    assert_eq!(result, 0, "Ed25519 keygen failed");
    assert!(!pub_key.is_null(), "Ed25519 public key is null");
    assert!(!priv_key.is_null(), "Ed25519 private key is null");
    
    // Cleanup
    rn_crypto_key_object_free(pub_key);
    rn_crypto_key_object_free(priv_key);
}

#[test]
fn test_keygen_ed448() {
    use rn_node_crypto::keys::KeyObject;
    
    let mut pub_key: *mut KeyObject = std::ptr::null_mut();
    let mut priv_key: *mut KeyObject = std::ptr::null_mut();
    
    let result = rn_crypto_keygen_ed448(&mut pub_key, &mut priv_key);
    assert_eq!(result, 0, "Ed448 keygen failed");
    assert!(!pub_key.is_null(), "Ed448 public key is null");
    assert!(!priv_key.is_null(), "Ed448 private key is null");
    
    // Cleanup
    rn_crypto_key_object_free(pub_key);
    rn_crypto_key_object_free(priv_key);
}

#[test]
fn test_keygen_x25519() {
    use rn_node_crypto::keys::KeyObject;
    
    let mut pub_key: *mut KeyObject = std::ptr::null_mut();
    let mut priv_key: *mut KeyObject = std::ptr::null_mut();
    
    let result = rn_crypto_keygen_x25519(&mut pub_key, &mut priv_key);
    assert_eq!(result, 0, "X25519 keygen failed");
    assert!(!pub_key.is_null(), "X25519 public key is null");
    assert!(!priv_key.is_null(), "X25519 private key is null");
    
    // Cleanup
    rn_crypto_key_object_free(pub_key);
    rn_crypto_key_object_free(priv_key);
}

#[test]
fn test_keygen_x448() {
    use rn_node_crypto::keys::KeyObject;
    
    let mut pub_key: *mut KeyObject = std::ptr::null_mut();
    let mut priv_key: *mut KeyObject = std::ptr::null_mut();
    
    let result = rn_crypto_keygen_x448(&mut pub_key, &mut priv_key);
    assert_eq!(result, 0, "X448 keygen failed");
    assert!(!pub_key.is_null(), "X448 public key is null");
    assert!(!priv_key.is_null(), "X448 private key is null");
    
    // Cleanup
    rn_crypto_key_object_free(pub_key);
    rn_crypto_key_object_free(priv_key);
}
