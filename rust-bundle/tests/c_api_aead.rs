//! Integration tests for the AEAD C API
//!
//! These tests verify AEAD encryption/decryption through the C FFI interface.

use rn_node_crypto::aead::{
    rn_crypto_aead_encrypt,
    rn_crypto_aead_decrypt,
};

/// Test AES-256-GCM encrypt/decrypt through C API
#[test]
fn test_c_api_aead_aes_gcm_lifecycle() {
    let algo = b"aes-256-gcm";
    let key = [0u8; 32];
    let nonce = [1u8; 12];
    let plaintext = b"Hello, AEAD via C API!";
    let aad = b"additional data";
    
    // Query output size first
    let required_size = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            aad.as_ptr(), aad.len(),
            std::ptr::null_mut(), 0
        )
    };
    
    assert!(required_size > 0, "Failed to get required size");
    assert_eq!(required_size as usize, plaintext.len() + 16); // plaintext + 16-byte tag
    
    // Encrypt
    let mut ciphertext = vec![0u8; required_size as usize];
    let enc_len = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            aad.as_ptr(), aad.len(),
            ciphertext.as_mut_ptr(), ciphertext.len()
        )
    };
    
    assert_eq!(enc_len, required_size);
    
    // Decrypt
    let mut decrypted = vec![0u8; plaintext.len()];
    let dec_len = unsafe {
        rn_crypto_aead_decrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            ciphertext.as_ptr(), ciphertext.len(),
            aad.as_ptr(), aad.len(),
            decrypted.as_mut_ptr(), decrypted.len()
        )
    };
    
    assert_eq!(dec_len as usize, plaintext.len());
    assert_eq!(&decrypted, plaintext);
}

/// Test ChaCha20-Poly1305 through C API
#[test]
fn test_c_api_aead_chacha20_lifecycle() {
    let algo = b"chacha20-poly1305";
    let key = [42u8; 32];
    let nonce = [7u8; 12];
    let plaintext = b"ChaCha20-Poly1305 AEAD test";
    let aad = b"";
    
    // Encrypt
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let enc_len = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            aad.as_ptr(), aad.len(),
            ciphertext.as_mut_ptr(), ciphertext.len()
        )
    };
    
    assert!(enc_len > 0);
    ciphertext.truncate(enc_len as usize);
    
    // Decrypt
    let mut decrypted = vec![0u8; plaintext.len()];
    let dec_len = unsafe {
        rn_crypto_aead_decrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            ciphertext.as_ptr(), ciphertext.len(),
            aad.as_ptr(), aad.len(),
            decrypted.as_mut_ptr(), decrypted.len()
        )
    };
    
    assert_eq!(dec_len as usize, plaintext.len());
    assert_eq!(&decrypted, plaintext);
}

/// Test AES-OCB through C API
#[test]
fn test_c_api_aead_aes_ocb_lifecycle() {
    let algo = b"aes-256-ocb";
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"OCB mode test";
    let aad = b"header";
    
    // Encrypt
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let enc_len = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            aad.as_ptr(), aad.len(),
            ciphertext.as_mut_ptr(), ciphertext.len()
        )
    };
    
    assert!(enc_len > 0);
    ciphertext.truncate(enc_len as usize);
    
    // Decrypt
    let mut decrypted = vec![0u8; plaintext.len()];
    let dec_len = unsafe {
        rn_crypto_aead_decrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            ciphertext.as_ptr(), ciphertext.len(),
            aad.as_ptr(), aad.len(),
            decrypted.as_mut_ptr(), decrypted.len()
        )
    };
    
    assert_eq!(dec_len as usize, plaintext.len());
    assert_eq!(&decrypted, plaintext);
}

/// Test authentication failure: corrupted tag
#[test]
fn test_c_api_aead_auth_failure() {
    let algo = b"aes-256-gcm";
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"Test data";
    
    // Encrypt
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let enc_len = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            std::ptr::null(), 0,
            ciphertext.as_mut_ptr(), ciphertext.len()
        )
    };
    
    ciphertext.truncate(enc_len as usize);
    
    // Corrupt the tag (last byte)
    let len = ciphertext.len();
    ciphertext[len - 1] ^= 0xFF;
    
    // Decrypt should fail
    let mut decrypted = vec![0u8; plaintext.len()];
    let dec_result = unsafe {
        rn_crypto_aead_decrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            ciphertext.as_ptr(), ciphertext.len(),
            std::ptr::null(), 0,
            decrypted.as_mut_ptr(), decrypted.len()
        )
    };
    
    assert!(dec_result < 0, "Decryption should fail with corrupted tag");
}

/// Test error handling: unsupported algorithm
#[test]
fn test_c_api_aead_unsupported_algo() {
    let algo = b"unsupported-aead";
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"test";
    
    let result = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            std::ptr::null(), 0,
            std::ptr::null_mut(), 0
        )
    };
    
    assert!(result < 0, "Should return error for unsupported algorithm");
}

/// Test error handling: invalid key length
#[test]
fn test_c_api_aead_invalid_key_length() {
    let algo = b"aes-256-gcm";
    let short_key = [0u8; 16]; // Should be 32 for AES-256
    let nonce = [0u8; 12];
    let plaintext = b"test";
    
    let result = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            short_key.as_ptr(), short_key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            std::ptr::null(), 0,
            std::ptr::null_mut(), 0
        )
    };
    
    assert!(result < 0, "Should return error for invalid key length");
}

/// Test buffer too small error
#[test]
fn test_c_api_aead_buffer_too_small() {
    let algo = b"aes-256-gcm";
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"Hello, World!";
    
    // Buffer smaller than needed
    let mut small_buffer = vec![0u8; 5];
    
    let result = unsafe {
        rn_crypto_aead_encrypt(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            plaintext.as_ptr(), plaintext.len(),
            std::ptr::null(), 0,
            small_buffer.as_mut_ptr(), small_buffer.len()
        )
    };
    
    assert_eq!(result, -1, "Should return -1 for buffer too small");
}
