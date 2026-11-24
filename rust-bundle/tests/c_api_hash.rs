//! Integration tests for the Hash C API
//!
//! These tests verify hash functions through the C FFI interface.

use rn_node_crypto::hash::{
    rn_crypto_sha1,
    rn_crypto_sha256,
    rn_crypto_sha384,
    rn_crypto_sha512,
    rn_crypto_md5,
    rn_crypto_sha3_256,
    rn_crypto_sha3_384,
    rn_crypto_sha3_512,
    rn_crypto_cshake128,
    rn_crypto_cshake256,
};

/// Test SHA-256 through C API
#[test]
fn test_c_api_sha256() {
    let data = b"hello";
    let mut hash = [0u8; 32];
    
    unsafe {
        rn_crypto_sha256(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    // Expected: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
    assert_eq!(
        hex::encode(hash),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

/// Test SHA-1 through C API
#[test]
fn test_c_api_sha1() {
    let data = b"hello";
    let mut hash = [0u8; 20];
    
    unsafe {
        rn_crypto_sha1(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert_eq!(hex::encode(hash), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
}

/// Test SHA-384 through C API
#[test]
fn test_c_api_sha384() {
    let data = b"hello";
    let mut hash = [0u8; 48];
    
    unsafe {
        rn_crypto_sha384(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    // Verify length and non-zero
    assert!(hash.iter().any(|&b| b != 0));
}

/// Test SHA-512 through C API
#[test]
fn test_c_api_sha512() {
    let data = b"hello";
    let mut hash = [0u8; 64];
    
    unsafe {
        rn_crypto_sha512(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert_eq!(
        hex::encode(hash),
        "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"
    );
}

/// Test MD5 through C API
#[test]
fn test_c_api_md5() {
    let data = b"hello";
    let mut hash = [0u8; 16];
    
    unsafe {
        rn_crypto_md5(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert_eq!(hex::encode(hash), "5d41402abc4b2a76b9719d911017c592");
}

/// Test SHA3-256 through C API
#[test]
fn test_c_api_sha3_256() {
    let data = b"hello";
    let mut hash = [0u8; 32];
    
    unsafe {
        rn_crypto_sha3_256(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert_eq!(
        hex::encode(hash),
        "3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392"
    );
}

/// Test SHA3-384 through C API
#[test]
fn test_c_api_sha3_384() {
    let data = b"hello";
    let mut hash = [0u8; 48];
    
    unsafe {
        rn_crypto_sha3_384(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert!(hash.iter().any(|&b| b != 0));
}

/// Test SHA3-512 through C API
#[test]
fn test_c_api_sha3_512() {
    let data = b"hello";
    let mut hash = [0u8; 64];
    
    unsafe {
        rn_crypto_sha3_512(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    assert!(hash.iter().any(|&b| b != 0));
}

/// Test cSHAKE128 through C API
#[test]
fn test_c_api_cshake128() {
    let data = b"hello";
    let customization = b"my custom";
    let mut hash = [0u8; 32];
    
    unsafe {
        rn_crypto_cshake128(
            data.as_ptr(), data.len(),
            customization.as_ptr(), customization.len(),
            hash.as_mut_ptr(), hash.len()
        );
    }
    
    assert!(hash.iter().any(|&b| b != 0));
}

/// Test cSHAKE256 through C API
#[test]
fn test_c_api_cshake256() {
    let data = b"hello";
    let customization = b"another custom";
    let mut hash = [0u8; 64];
    
    unsafe {
        rn_crypto_cshake256(
            data.as_ptr(), data.len(),
            customization.as_ptr(), customization.len(),
            hash.as_mut_ptr(), hash.len()
        );
    }
    
    assert!(hash.iter().any(|&b| b != 0));
}

/// Test empty input handling
#[test]
fn test_c_api_hash_empty_input() {
    let data = b"";
    let mut hash = [0u8; 32];
    
    unsafe {
        rn_crypto_sha256(data.as_ptr(), data.len(), hash.as_mut_ptr());
    }
    
    // SHA-256 of empty string
    assert_eq!(
        hex::encode(hash),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// Test null pointer handling (should not crash)
#[test]
fn test_c_api_hash_null_safety() {
    let mut hash = [0u8; 32];
    
    // Null data pointer - should return early without crash
    unsafe {
        rn_crypto_sha256(std::ptr::null(), 0, hash.as_mut_ptr());
    }
    
    // Hash should be SHA-256 of empty string (valid empty input)
    assert_eq!(
        hex::encode(hash),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    
    // Null output pointer - should return early without crash
    let data = b"test";
    unsafe {
        rn_crypto_sha256(data.as_ptr(), data.len(), std::ptr::null_mut());
    }
    // No crash = success
}
