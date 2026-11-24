//! Integration tests for the Cipher C API
//!
//! These tests verify the complete cipher lifecycle through the C FFI interface.

mod common;

use rn_node_crypto::cipher::{
    rn_crypto_cipher_create,
    rn_crypto_cipher_update,
    rn_crypto_cipher_final,
    rn_crypto_cipher_set_auto_padding,
    rn_crypto_cipher_set_aad,
    rn_crypto_cipher_set_auth_tag,
    rn_crypto_cipher_get_auth_tag,
    rn_crypto_cipher_free,
};

/// Test complete AES-256-CBC encrypt/decrypt lifecycle through C API
#[test]
fn test_c_api_aes_cbc_lifecycle() {
    let key = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap();
    let iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let plaintext = b"Hello, AES-CBC via C API!";
    
    // Create cipher context for encryption
    let algo = b"aes-256-cbc";
    let enc_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(),
            algo.len(),
            key.as_ptr(),
            key.len(),
            iv.as_ptr(),
            iv.len(),
            false // is_decipher = false (encryption)
        )
    };
    assert!(!enc_ctx.is_null(), "Failed to create cipher context");
    
    // Update with plaintext
    let mut ciphertext = vec![0u8; plaintext.len() + 16]; // Extra space for padding
    let update_len = unsafe {
        rn_crypto_cipher_update(
            enc_ctx,
            plaintext.as_ptr(),
            plaintext.len(),
            ciphertext.as_mut_ptr()
        )
    };
    
    // Finalize encryption
    let final_cap = ciphertext.len() - update_len;
    let final_len = unsafe {
        rn_crypto_cipher_final(
            enc_ctx,
            ciphertext.as_mut_ptr().add(update_len),
            final_cap
        )
    };
    assert!(final_len >= 0, "Cipher finalization failed");
    
    let total_ciphertext_len = update_len + (final_len as usize);
    ciphertext.truncate(total_ciphertext_len);
    
    // Free encryption context
    unsafe { rn_crypto_cipher_free(enc_ctx); }
    
    // Verify we got some ciphertext
    assert!(total_ciphertext_len > 0, "No ciphertext produced");
    assert!(total_ciphertext_len >= plaintext.len(), "Ciphertext shorter than plaintext");
    
    // Create cipher context for decryption
    let dec_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(),
            algo.len(),
            key.as_ptr(),
            key.len(),
            iv.as_ptr(),
            iv.len(),
            true // is_decipher = true (decryption)
        )
    };
    assert!(!dec_ctx.is_null(), "Failed to create decipher context");
    
    // Update with ciphertext
    let mut decrypted = vec![0u8; total_ciphertext_len];
    let dec_update_len = unsafe {
        rn_crypto_cipher_update(
            dec_ctx,
            ciphertext.as_ptr(),
            total_ciphertext_len,
            decrypted.as_mut_ptr()
        )
    };
    
    // Finalize decryption
    let dec_final_cap = decrypted.len() - dec_update_len;
    let dec_final_len = unsafe {
        rn_crypto_cipher_final(
            dec_ctx,
            decrypted.as_mut_ptr().add(dec_update_len),
            dec_final_cap
        )
    };
    assert!(dec_final_len >= 0, "Decipher finalization failed");
    
    let total_decrypted_len = dec_update_len + (dec_final_len as usize);
    decrypted.truncate(total_decrypted_len);
    
    // Free decryption context
    unsafe { rn_crypto_cipher_free(dec_ctx); }
    
    // Verify round-trip
    assert_eq!(&decrypted, plaintext, "Round-trip decryption failed");
}

/// Test AES-256-CTR mode through C API
#[test]
fn test_c_api_aes_ctr_lifecycle() {
    let key = [0u8; 32];
    let iv = [0u8; 16];
    let plaintext = b"CTR mode is a stream cipher mode.";
    
    let algo = b"aes-256-ctr";
    
    // Encrypt
    let enc_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            iv.as_ptr(), iv.len(),
            false
        )
    };
    assert!(!enc_ctx.is_null());
    
    let mut ciphertext = vec![0u8; plaintext.len()];
    let enc_len = unsafe {
        rn_crypto_cipher_update(enc_ctx, plaintext.as_ptr(), plaintext.len(), ciphertext.as_mut_ptr())
    };
    assert_eq!(enc_len, plaintext.len()); // CTR mode: output same length as input
    
    unsafe { rn_crypto_cipher_free(enc_ctx); }
    
    // Decrypt
    let dec_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            iv.as_ptr(), iv.len(),
            true
        )
    };
    assert!(!dec_ctx.is_null());
    
    let mut decrypted = vec![0u8; ciphertext.len()];
    let dec_len = unsafe {
        rn_crypto_cipher_update(dec_ctx, ciphertext.as_ptr(), ciphertext.len(), decrypted.as_mut_ptr())
    };
    assert_eq!(dec_len, ciphertext.len());
    
    unsafe { rn_crypto_cipher_free(dec_ctx); }
    
    assert_eq!(&decrypted, plaintext);
}

/// Test AES-GCM with AAD and authentication tag through C API
#[test]
fn test_c_api_aes_gcm_lifecycle() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"Authenticated encryption test";
    let aad = b"additional authenticated data";
    
    let algo = b"aes-256-gcm";
    
    // Encrypt
    let enc_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            false
        )
    };
    assert!(!enc_ctx.is_null());
    
    // Set AAD
    unsafe {
        rn_crypto_cipher_set_aad(enc_ctx, aad.as_ptr(), aad.len());
    }
    
    // Update (GCM buffers until finalize)
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    unsafe {
        rn_crypto_cipher_update(enc_ctx, plaintext.as_ptr(), plaintext.len(), ciphertext.as_mut_ptr());
    }
    
    // Finalize - this is where encryption actually happens for GCM
    let final_len = unsafe {
        rn_crypto_cipher_final(enc_ctx, ciphertext.as_mut_ptr(), ciphertext.len())
    };
    assert!(final_len >= 0, "GCM cipher finalization failed");
    ciphertext.truncate(final_len as usize);
    
    // Get auth tag
    let mut tag = vec![0u8; 16];
    let tag_len = unsafe {
        rn_crypto_cipher_get_auth_tag(enc_ctx, tag.as_mut_ptr(), 16)
    };
    assert_eq!(tag_len, 16, "Failed to get auth tag");
    
    unsafe { rn_crypto_cipher_free(enc_ctx); }
    
    // Decrypt
    let dec_ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            nonce.as_ptr(), nonce.len(),
            true
        )
    };
    assert!(!dec_ctx.is_null());
    
    // Set AAD and auth tag for decryption
    unsafe {
        rn_crypto_cipher_set_aad(dec_ctx, aad.as_ptr(), aad.len());
        rn_crypto_cipher_set_auth_tag(dec_ctx, tag.as_ptr(), tag.len());
    }
    
    // Update
    let mut decrypted = vec![0u8; ciphertext.len() + 16];
    unsafe {
        rn_crypto_cipher_update(dec_ctx, ciphertext.as_ptr(), ciphertext.len(), decrypted.as_mut_ptr());
    }
    
    // Finalize
    let dec_final_len = unsafe {
        rn_crypto_cipher_final(dec_ctx, decrypted.as_mut_ptr(), decrypted.len())
    };
    assert!(dec_final_len >= 0, "GCM decipher finalization failed");
    decrypted.truncate(dec_final_len as usize);
    
    unsafe { rn_crypto_cipher_free(dec_ctx); }
    
    assert_eq!(&decrypted, plaintext);
}

/// Test error handling: invalid algorithm
#[test]
fn test_c_api_cipher_invalid_algorithm() {
    let key = [0u8; 32];
    let iv = [0u8; 16];
    let algo = b"invalid-algo";
    
    let ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            iv.as_ptr(), iv.len(),
            false
        )
    };
    
    assert!(ctx.is_null(), "Should return null for invalid algorithm");
}

/// Test auto-padding toggle
#[test]
fn test_c_api_cipher_auto_padding() {
    let key = [0u8; 32];
    let iv = [0u8; 16];
    // Exactly 16 bytes - one block, no padding needed
    let plaintext = b"Exactly16bytes!!";
    
    let algo = b"aes-256-cbc";
    
    let ctx = unsafe {
        rn_crypto_cipher_create(
            algo.as_ptr(), algo.len(),
            key.as_ptr(), key.len(),
            iv.as_ptr(), iv.len(),
            false
        )
    };
    assert!(!ctx.is_null());
    
    // Disable auto padding
    unsafe {
        rn_crypto_cipher_set_auto_padding(ctx, false);
    }
    
    let mut ciphertext = vec![0u8; 32];
    let update_len = unsafe {
        rn_crypto_cipher_update(ctx, plaintext.as_ptr(), plaintext.len(), ciphertext.as_mut_ptr())
    };
    
    let final_cap = ciphertext.len() - update_len;
    let final_len = unsafe {
        rn_crypto_cipher_final(ctx, ciphertext.as_mut_ptr().add(update_len), final_cap)
    };
    assert!(final_len >= 0, "Cipher finalization failed");
    
    // With no padding, output should equal input length (one block)
    assert_eq!(update_len + (final_len as usize), 16);
    
    unsafe { rn_crypto_cipher_free(ctx); }
}
