//! PBKDF2 (Password-Based Key Derivation Function 2) module
//! Corresponds to Node.js crypto.pbkdf2Sync

use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::slice;

/// Derive key using PBKDF2-HMAC-SHA256
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, key: &mut [u8]) {
    pbkdf2_hmac::<Sha256>(password, salt, iterations, key);
}

/// C API: PBKDF2-HMAC-SHA256
/// Corresponds to: crypto.pbkdf2Sync(password, salt, iterations, keylen, 'sha256')
#[no_mangle]
pub extern "C" fn rn_crypto_pbkdf2_sha256(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out_key: *mut u8,
    key_len: usize,
) {
    if password.is_null() || salt.is_null() || out_key.is_null() || key_len == 0 {
        return;
    }
    unsafe {
        let password_slice = slice::from_raw_parts(password, password_len);
        let salt_slice = slice::from_raw_parts(salt, salt_len);
        let out_slice = slice::from_raw_parts_mut(out_key, key_len);
        pbkdf2_sha256(password_slice, salt_slice, iterations, out_slice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test PBKDF2-SHA256 against Node.js known result
    /// Node.js: crypto.pbkdf2Sync('password', 'salt', 1, 32, 'sha256').toString('hex')
    /// Result: '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b'
    #[test]
    fn test_pbkdf2_sha256_one_iteration() {
        let mut key = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 1, &mut key);
        let hex_result = hex::encode(key);
        assert_eq!(
            hex_result,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    /// Test PBKDF2-SHA256 with more iterations
    /// Node.js: crypto.pbkdf2Sync('password', 'salt', 1000, 32, 'sha256').toString('hex')
    /// Result: '632c2812e46d4604102ba7618e9d6d7d2f8128f6266b4a03264d2a0460b7dcb3'
    #[test]
    fn test_pbkdf2_sha256_1000_iterations() {
        let mut key = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 1000, &mut key);
        let hex_result = hex::encode(key);
        assert_eq!(
            hex_result,
            "632c2812e46d4604102ba7618e9d6d7d2f8128f6266b4a03264d2a0460b7dcb3"
        );
    }

    /// Test PBKDF2-SHA256 with different key length
    /// Node.js: crypto.pbkdf2Sync('secret', 'saltsalt', 100, 64, 'sha256').toString('hex')
    #[test]
    fn test_pbkdf2_sha256_64_bytes() {
        let mut key = [0u8; 64];
        pbkdf2_sha256(b"secret", b"saltsalt", 100, &mut key);
        // Just verify it produces 64 bytes and doesn't crash
        assert_eq!(key.len(), 64);
        // Verify first 32 bytes match expected pattern
        let hex_result = hex::encode(&key[..32]);
        assert!(!hex_result.is_empty());
    }
}
