//! Integration tests for the Key Generation C API
//!
//! These tests verify key generation and memory management through the C FFI interface.

use rn_node_crypto::keys::KeyObject;
use rn_node_crypto::keygen::{
    rn_crypto_keygen_rsa,
    rn_crypto_keygen_ec,
    rn_crypto_keygen_ed25519,
    rn_crypto_keygen_x25519,
    rn_crypto_keygen_ed448,
    rn_crypto_keygen_x448,
    rn_crypto_keygen_secret,
    rn_crypto_keygen_dsa,
};
use rn_node_crypto::keys::rn_crypto_key_object_free;
use std::ffi::CString;
use std::ptr;

/// Test RSA key generation lifecycle: generate -> use -> free
#[test]
fn test_c_api_keygen_rsa_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    // Generate RSA-2048 key pair
    let result = unsafe {
        rn_crypto_keygen_rsa(2048, 65537, &mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0, "RSA key generation failed");
    assert!(!pub_ptr.is_null(), "Public key is null");
    assert!(!priv_ptr.is_null(), "Private key is null");
    
    // Verify keys have data
    let pub_key = unsafe { &*pub_ptr };
    let priv_key = unsafe { &*priv_ptr };
    
    assert!(!pub_key.data.is_empty(), "Public key data is empty");
    assert!(!priv_key.data.is_empty(), "Private key data is empty");
    
    // Free the keys
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test EC key generation for multiple curves
#[test]
fn test_c_api_keygen_ec_curves() {
    let curves = ["P-256", "P-384", "P-521", "secp256k1"];
    
    for curve_name in curves.iter() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = CString::new(*curve_name).unwrap();
        
        let result = unsafe {
            rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr)
        };
        
        assert_eq!(result, 0, "EC {} key generation failed", curve_name);
        assert!(!pub_ptr.is_null());
        assert!(!priv_ptr.is_null());
        
        unsafe {
            rn_crypto_key_object_free(pub_ptr);
            rn_crypto_key_object_free(priv_ptr);
        }
    }
}

/// Test Ed25519 key generation
#[test]
fn test_c_api_keygen_ed25519_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_ed25519(&mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0);
    assert!(!pub_ptr.is_null());
    assert!(!priv_ptr.is_null());
    
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test X25519 key generation
#[test]
fn test_c_api_keygen_x25519_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_x25519(&mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0);
    
    let pub_key = unsafe { &*pub_ptr };
    let priv_key = unsafe { &*priv_ptr };
    assert_eq!(pub_key.data.len(), 44, "X25519 public key SPKI DER should be 44 bytes");
    assert_eq!(priv_key.data.len(), 48, "X25519 private key PKCS#8 DER should be 48 bytes");
    
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test Ed448 key generation
#[test]
fn test_c_api_keygen_ed448_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_ed448(&mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0);
    
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test X448 key generation
#[test]
fn test_c_api_keygen_x448_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_x448(&mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0);
    
    let pub_key = unsafe { &*pub_ptr };
    let priv_key = unsafe { &*priv_ptr };
    assert_eq!(pub_key.data.len(), 68, "X448 public key SPKI DER should be 68 bytes");
    assert_eq!(priv_key.data.len(), 72, "X448 private key PKCS#8 DER should be 72 bytes");
    
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test secret key generation
#[test]
fn test_c_api_keygen_secret_lifecycle() {
    let mut key_ptr: *mut KeyObject = ptr::null_mut();
    
    // Generate 32-byte secret key
    let result = unsafe {
        rn_crypto_keygen_secret(32, &mut key_ptr)
    };
    
    assert_eq!(result, 0);
    assert!(!key_ptr.is_null());
    
    let key = unsafe { &*key_ptr };
    assert_eq!(key.data.len(), 32);
    
    // Verify randomness (not all zeros)
    assert!(!key.data.iter().all(|&b| b == 0), "Secret should not be all zeros");
    
    unsafe {
        rn_crypto_key_object_free(key_ptr);
    }
}

/// Test DSA key generation
#[test]
fn test_c_api_keygen_dsa_lifecycle() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_dsa(2048, 256, &mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, 0);
    assert!(!pub_ptr.is_null());
    assert!(!priv_ptr.is_null());
    
    unsafe {
        rn_crypto_key_object_free(pub_ptr);
        rn_crypto_key_object_free(priv_ptr);
    }
}

/// Test error handling: unsupported EC curve
#[test]
fn test_c_api_keygen_ec_invalid_curve() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let curve = CString::new("invalid-curve").unwrap();
    
    let result = unsafe {
        rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, -3, "Should return error for invalid curve");
    assert!(pub_ptr.is_null());
    assert!(priv_ptr.is_null());
}

/// Test error handling: invalid DSA parameters
#[test]
fn test_c_api_keygen_dsa_invalid_params() {
    let mut pub_ptr: *mut KeyObject = ptr::null_mut();
    let mut priv_ptr: *mut KeyObject = ptr::null_mut();
    
    let result = unsafe {
        rn_crypto_keygen_dsa(1234, 567, &mut pub_ptr, &mut priv_ptr)
    };
    
    assert_eq!(result, -1, "Should return error for invalid DSA parameters");
}

/// Test that freeing null pointer is safe (no crash)
#[test]
fn test_c_api_key_free_null_safe() {
    // This should not crash
    unsafe {
        rn_crypto_key_object_free(ptr::null_mut());
    }
    // If we get here without crash, test passes
}

/// Test multiple sequential key generations (stress test for memory)
#[test]
fn test_c_api_keygen_stress() {
    for i in 0..10 {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = unsafe {
            rn_crypto_keygen_ed25519(&mut pub_ptr, &mut priv_ptr)
        };
        
        assert_eq!(result, 0, "Iteration {} failed", i);
        
        unsafe {
            rn_crypto_key_object_free(pub_ptr);
            rn_crypto_key_object_free(priv_ptr);
        }
    }
}
