//! Integration tests for the Sign/Verify C API
//!
//! These tests verify signing and verification through the C FFI interface.

use rn_node_crypto::sign::{
    rn_crypto_sign_create,
    rn_crypto_sign_update,
    rn_crypto_sign_sign,
    rn_crypto_sign_free,
    rn_crypto_verify_create,
    rn_crypto_verify_update,
    rn_crypto_verify_verify,
    rn_crypto_verify_free,
};
use std::ptr;

/// Test HMAC-SHA256 sign/verify lifecycle through C API
#[test]
fn test_c_api_hmac_sign_verify_lifecycle() {
    let algo = b"hmac-sha256";
    let key = b"my-secret-key";
    let data = b"Hello, HMAC via C API!";
    
    // Create sign context
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    assert!(!sign_ctx.is_null(), "Failed to create sign context");
    
    // Update with data
    rn_crypto_sign_update(sign_ctx, data.as_ptr(), data.len());
    
    // Sign (4 args: ctx, key, key_len, out)
    let mut signature = vec![0u8; 64];
    let sig_len = rn_crypto_sign_sign(
        sign_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_mut_ptr()
    );
    
    assert!(sig_len > 0, "Signing failed");
    assert_eq!(sig_len, 32, "HMAC-SHA256 should be 32 bytes");
    signature.truncate(sig_len);
    
    // Free sign context
    rn_crypto_sign_free(sign_ctx);
    
    // Create verify context
    let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
    assert!(!verify_ctx.is_null(), "Failed to create verify context");
    
    // Update with same data
    rn_crypto_verify_update(verify_ctx, data.as_ptr(), data.len());
    
    // Verify (5 args: ctx, key, key_len, sig, sig_len)
    let result = rn_crypto_verify_verify(
        verify_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_ptr(),
        signature.len()
    );
    
    assert!(result, "HMAC verification failed");
    
    // Free verify context
    rn_crypto_verify_free(verify_ctx);
}

/// Test HMAC verification with wrong key
#[test]
fn test_c_api_hmac_wrong_key() {
    let algo = b"hmac-sha256";
    let key = b"correct-key";
    let wrong_key = b"wrong-key";
    let data = b"Test data";
    
    // Sign with correct key
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    rn_crypto_sign_update(sign_ctx, data.as_ptr(), data.len());
    
    let mut signature = vec![0u8; 64];
    let sig_len = rn_crypto_sign_sign(
        sign_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_mut_ptr()
    );
    signature.truncate(sig_len);
    rn_crypto_sign_free(sign_ctx);
    
    // Verify with wrong key - should fail
    let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
    rn_crypto_verify_update(verify_ctx, data.as_ptr(), data.len());
    
    let result = rn_crypto_verify_verify(
        verify_ctx,
        wrong_key.as_ptr(),
        wrong_key.len(),
        signature.as_ptr(),
        signature.len()
    );
    
    assert!(!result, "Verification should fail with wrong key");
    
    rn_crypto_verify_free(verify_ctx);
}

/// Test HMAC verification with wrong data
#[test]
fn test_c_api_hmac_wrong_data() {
    let algo = b"hmac-sha256";
    let key = b"my-key";
    let data = b"Original data";
    let wrong_data = b"Modified data";
    
    // Sign original data
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    rn_crypto_sign_update(sign_ctx, data.as_ptr(), data.len());
    
    let mut signature = vec![0u8; 64];
    let sig_len = rn_crypto_sign_sign(
        sign_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_mut_ptr()
    );
    signature.truncate(sig_len);
    rn_crypto_sign_free(sign_ctx);
    
    // Verify with wrong data - should fail
    let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
    rn_crypto_verify_update(verify_ctx, wrong_data.as_ptr(), wrong_data.len());
    
    let result = rn_crypto_verify_verify(
        verify_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_ptr(),
        signature.len()
    );
    
    assert!(!result, "Verification should fail with wrong data");
    
    rn_crypto_verify_free(verify_ctx);
}

/// Test corrupted signature
#[test]
fn test_c_api_corrupted_signature() {
    let algo = b"hmac-sha256";
    let key = b"my-key";
    let data = b"Test data";
    
    // Sign
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    rn_crypto_sign_update(sign_ctx, data.as_ptr(), data.len());
    
    let mut signature = vec![0u8; 64];
    let sig_len = rn_crypto_sign_sign(
        sign_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_mut_ptr()
    );
    signature.truncate(sig_len);
    rn_crypto_sign_free(sign_ctx);
    
    // Corrupt signature
    signature[0] ^= 0xFF;
    
    // Verify - should fail
    let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
    rn_crypto_verify_update(verify_ctx, data.as_ptr(), data.len());
    
    let result = rn_crypto_verify_verify(
        verify_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_ptr(),
        signature.len()
    );
    
    assert!(!result, "Verification should fail with corrupted signature");
    
    rn_crypto_verify_free(verify_ctx);
}

/// Test incremental data updates
#[test]
fn test_c_api_sign_incremental_update() {
    let algo = b"hmac-sha256";
    let key = b"test-key";
    let data1 = b"Hello, ";
    let data2 = b"World!";
    let full_data = b"Hello, World!";
    
    // Sign with incremental updates
    let sign_ctx1 = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    rn_crypto_sign_update(sign_ctx1, data1.as_ptr(), data1.len());
    rn_crypto_sign_update(sign_ctx1, data2.as_ptr(), data2.len());
    
    let mut sig1 = vec![0u8; 64];
    let sig1_len = rn_crypto_sign_sign(
        sign_ctx1,
        key.as_ptr(),
        key.len(),
        sig1.as_mut_ptr()
    );
    sig1.truncate(sig1_len);
    rn_crypto_sign_free(sign_ctx1);
    
    // Sign with single update
    let sign_ctx2 = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    rn_crypto_sign_update(sign_ctx2, full_data.as_ptr(), full_data.len());
    
    let mut sig2 = vec![0u8; 64];
    let sig2_len = rn_crypto_sign_sign(
        sign_ctx2,
        key.as_ptr(),
        key.len(),
        sig2.as_mut_ptr()
    );
    sig2.truncate(sig2_len);
    rn_crypto_sign_free(sign_ctx2);
    
    // Both signatures should be identical
    assert_eq!(sig1, sig2, "Incremental update should produce same signature");
}

/// Test empty data signing
#[test]
fn test_c_api_sign_empty_data() {
    let algo = b"hmac-sha256";
    let key = b"test-key";
    
    // Sign empty data
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    // No update - empty data
    
    let mut signature = vec![0u8; 64];
    let sig_len = rn_crypto_sign_sign(
        sign_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_mut_ptr()
    );
    
    assert_eq!(sig_len, 32, "Should produce valid signature for empty data");
    signature.truncate(sig_len);
    
    rn_crypto_sign_free(sign_ctx);
    
    // Verify empty data signature
    let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
    // No update - empty data
    
    let result = rn_crypto_verify_verify(
        verify_ctx,
        key.as_ptr(),
        key.len(),
        signature.as_ptr(),
        signature.len()
    );
    
    assert!(result, "Empty data signature verification should pass");
    
    rn_crypto_verify_free(verify_ctx);
}

/// Test unsupported algorithm
#[test]
fn test_c_api_sign_unsupported_algorithm() {
    let algo = b"unsupported-algo";
    
    let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
    
    // Context should still be created (algorithm is checked on sign)
    // But sign should fail
    if !sign_ctx.is_null() {
        let key = b"key";
        let mut sig = vec![0u8; 64];
        
        let result = rn_crypto_sign_sign(
            sign_ctx,
            key.as_ptr(),
            key.len(),
            sig.as_mut_ptr()
        );
        
        assert_eq!(result, 0, "Should return 0 for unsupported algorithm");
        
        rn_crypto_sign_free(sign_ctx);
    }
}

/// Test null context handling (should not crash)
#[test]
fn test_c_api_sign_null_safety() {
    // Free null should be safe
    rn_crypto_sign_free(ptr::null_mut());
    rn_crypto_verify_free(ptr::null_mut());
    // If we reach here without crash, test passes
}

/// Test multiple sign/verify cycles (stress test)
#[test]
fn test_c_api_sign_stress() {
    let algo = b"hmac-sha256";
    let key = b"stress-test-key";
    
    for i in 0..10 {
        let data = format!("Stress test iteration {}", i);
        let data_bytes = data.as_bytes();
        
        // Sign
        let sign_ctx = rn_crypto_sign_create(algo.as_ptr(), algo.len());
        rn_crypto_sign_update(sign_ctx, data_bytes.as_ptr(), data_bytes.len());
        
        let mut signature = vec![0u8; 64];
        let sig_len = rn_crypto_sign_sign(
            sign_ctx,
            key.as_ptr(),
            key.len(),
            signature.as_mut_ptr()
        );
        signature.truncate(sig_len);
        rn_crypto_sign_free(sign_ctx);
        
        // Verify
        let verify_ctx = rn_crypto_verify_create(algo.as_ptr(), algo.len());
        rn_crypto_verify_update(verify_ctx, data_bytes.as_ptr(), data_bytes.len());
        
        let result = rn_crypto_verify_verify(
            verify_ctx,
            key.as_ptr(),
            key.len(),
            signature.as_ptr(),
            signature.len()
        );
        
        assert!(result, "Iteration {} failed", i);
        
        rn_crypto_verify_free(verify_ctx);
    }
}
