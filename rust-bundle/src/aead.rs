//! AEAD cipher module (AES-GCM, AES-OCB, ChaCha20-Poly1305)
//! AEAD ciphers encrypt data and produce an authentication tag.
//! Unlike streaming ciphers, AEAD works on complete messages.

use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, AeadInPlace, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use ocb3::{Ocb3, aead::generic_array::GenericArray};
use aes::{Aes128, Aes192, Aes256};
use std::slice;

const TAG_SIZE: usize = 16;

/// AEAD encryption: returns ciphertext || tag
pub fn aead_encrypt(algo: &str, key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    match algo {
        "aes-128-gcm" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let cipher = Aes128Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-256-gcm" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = Aes256Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "chacha20-poly1305" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
            let nonce = chacha20poly1305::Nonce::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use chacha20poly1305::AeadInPlace as _;
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-128-ocb" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes128>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ocb3::aead::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce_arr, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-192-ocb" => {
            if key.len() != 24 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes192>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ocb3::aead::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce_arr, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-256-ocb" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes256>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ocb3::aead::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce_arr, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        // ===== 第 6 条：CCM（node 的 `aes-*-ccm` / `id-aes*-CCM`）=====
        // ⚠️ `Ccm<C, M, N>`：M = tag 字节数、N = nonce 字节数（实测 node：iv 12、tag 16）
        "aes-128-ccm" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes128, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ccm::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-192-ccm" => {
            if key.len() != 24 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes192, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ccm::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        "aes-256-ccm" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes256, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = plaintext.to_vec();
            use ccm::AeadInPlace;
            let tag = cipher.encrypt_in_place_detached(nonce, aad, &mut buffer).ok()?;
            buffer.extend_from_slice(&tag);
            Some(buffer)
        }
        _ => None,
    }
}

/// AEAD decryption: expects ciphertext || tag format
pub fn aead_decrypt(algo: &str, key: &[u8], nonce: &[u8], ciphertext_with_tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_with_tag.len() < TAG_SIZE { return None; }
    
    let tag_start = ciphertext_with_tag.len() - TAG_SIZE;
    let ciphertext = &ciphertext_with_tag[..tag_start];
    let tag = &ciphertext_with_tag[tag_start..];
    
    match algo {
        "aes-128-gcm" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let cipher = Aes128Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = aes_gcm::Tag::from_slice(tag);
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-256-gcm" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = Aes256Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = aes_gcm::Tag::from_slice(tag);
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "chacha20-poly1305" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
            let nonce = chacha20poly1305::Nonce::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = chacha20poly1305::Tag::from_slice(tag);
            use chacha20poly1305::AeadInPlace as _;
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-128-ocb" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes128>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = GenericArray::from_slice(tag);
            use ocb3::aead::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce_arr, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-192-ocb" => {
            if key.len() != 24 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes192>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = GenericArray::from_slice(tag);
            use ocb3::aead::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce_arr, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-256-ocb" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let key_arr = GenericArray::from_slice(key);
            let cipher = Ocb3::<Aes256>::new(key_arr);
            let nonce_arr = GenericArray::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = GenericArray::from_slice(tag);
            use ocb3::aead::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce_arr, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        // ===== 第 6 条：CCM 解密 =====
        "aes-128-ccm" => {
            if key.len() != 16 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes128, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = ccm::Tag::<ccm::consts::U16>::from_slice(tag);
            use ccm::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-192-ccm" => {
            if key.len() != 24 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes192, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = ccm::Tag::<ccm::consts::U16>::from_slice(tag);
            use ccm::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        "aes-256-ccm" => {
            if key.len() != 32 || nonce.len() != 12 { return None; }
            let cipher = ccm::Ccm::<Aes256, ccm::consts::U16, ccm::consts::U12>::new_from_slice(key).ok()?;
            let nonce = ccm::Nonce::<ccm::consts::U12>::from_slice(nonce);
            let mut buffer = ciphertext.to_vec();
            let tag_arr = ccm::Tag::<ccm::consts::U16>::from_slice(tag);
            use ccm::AeadInPlace;
            cipher.decrypt_in_place_detached(nonce, aad, &mut buffer, tag_arr).ok()?;
            Some(buffer)
        }
        _ => None,
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_aead_encrypt(
    algo: *const u8, algo_len: usize,
    key: *const u8, key_len: usize,
    nonce: *const u8, nonce_len: usize,
    plaintext: *const u8, plaintext_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut u8, out_cap: usize
) -> i32 {
    let algo_str = unsafe {
        let s = slice::from_raw_parts(algo, algo_len);
        std::str::from_utf8(s).unwrap_or("")
    };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    let nonce_slice = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let plaintext_slice = unsafe { slice::from_raw_parts(plaintext, plaintext_len) };
    let aad_slice = if aad.is_null() || aad_len == 0 { &[] } else { unsafe { slice::from_raw_parts(aad, aad_len) } };
    
    match aead_encrypt(algo_str, key_slice, nonce_slice, plaintext_slice, aad_slice) {
        Some(result) => {
            if out.is_null() {
                return result.len() as i32;
            }
            if out_cap < result.len() {
                return -1; // Buffer too small
            }
            unsafe {
                let out_slice = slice::from_raw_parts_mut(out, result.len());
                out_slice.copy_from_slice(&result);
            }
            result.len() as i32
        }
        None => -2, // Encryption failed
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_aead_decrypt(
    algo: *const u8, algo_len: usize,
    key: *const u8, key_len: usize,
    nonce: *const u8, nonce_len: usize,
    ciphertext: *const u8, ciphertext_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut u8, out_cap: usize
) -> i32 {
    let algo_str = unsafe {
        let s = slice::from_raw_parts(algo, algo_len);
        std::str::from_utf8(s).unwrap_or("")
    };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    let nonce_slice = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let ciphertext_slice = unsafe { slice::from_raw_parts(ciphertext, ciphertext_len) };
    let aad_slice = if aad.is_null() || aad_len == 0 { &[] } else { unsafe { slice::from_raw_parts(aad, aad_len) } };
    
    match aead_decrypt(algo_str, key_slice, nonce_slice, ciphertext_slice, aad_slice) {
        Some(result) => {
            if out.is_null() {
                return result.len() as i32;
            }
            if out_cap < result.len() {
                return -1; // Buffer too small
            }
            unsafe {
                let out_slice = slice::from_raw_parts_mut(out, result.len());
                out_slice.copy_from_slice(&result);
            }
            result.len() as i32
        }
        None => -2, // Decryption failed (authentication failed)
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_256_gcm_round_trip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"additional data";
        
        let encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, aad).unwrap();
        let decrypted = aead_decrypt("aes-256-gcm", &key, &nonce, &encrypted, aad).unwrap();
        
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_aes_128_gcm_round_trip() {
        let key = [0u8; 16];
        let nonce = [1u8; 12];
        let plaintext = b"Test AES-128-GCM";
        let aad = b"header";
        
        let encrypted = aead_encrypt("aes-128-gcm", &key, &nonce, plaintext, aad).unwrap();
        assert_eq!(encrypted.len(), plaintext.len() + TAG_SIZE);
        
        let decrypted = aead_decrypt("aes-128-gcm", &key, &nonce, &encrypted, aad).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_chacha20_poly1305_round_trip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, ChaCha20!";
        let aad = b"";
        
        let encrypted = aead_encrypt("chacha20-poly1305", &key, &nonce, plaintext, aad).unwrap();
        let decrypted = aead_decrypt("chacha20-poly1305", &key, &nonce, &encrypted, aad).unwrap();
        
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_chacha20_poly1305_with_aad() {
        let key = [42u8; 32];
        let nonce = [7u8; 12];
        let plaintext = b"Sensitive data";
        let aad = b"context info";
        
        let encrypted = aead_encrypt("chacha20-poly1305", &key, &nonce, plaintext, aad).unwrap();
        let decrypted = aead_decrypt("chacha20-poly1305", &key, &nonce, &encrypted, aad).unwrap();
        
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_aes_256_ocb_round_trip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, OCB mode!";
        let aad = b"";
        
        let encrypted = aead_encrypt("aes-256-ocb", &key, &nonce, plaintext, aad).unwrap();
        let decrypted = aead_decrypt("aes-256-ocb", &key, &nonce, &encrypted, aad).unwrap();
        
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_aes_128_ocb_round_trip() {
        let key = [1u8; 16];
        let nonce = [2u8; 12];
        let plaintext = b"OCB AES-128";
        let aad = b"extra";
        
        let encrypted = aead_encrypt("aes-128-ocb", &key, &nonce, plaintext, aad).unwrap();
        let decrypted = aead_decrypt("aes-128-ocb", &key, &nonce, &encrypted, aad).unwrap();
        
        assert_eq!(&decrypted, plaintext);
    }

    // ============== Error Case Tests ==============

    #[test]
    fn test_aes_gcm_wrong_tag() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Test data";
        
        let mut encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, b"").unwrap();
        // Corrupt the tag (last 16 bytes)
        let len = encrypted.len();
        encrypted[len - 1] ^= 0xFF;
        
        let result = aead_decrypt("aes-256-gcm", &key, &nonce, &encrypted, b"");
        assert!(result.is_none(), "Decryption should fail with corrupted tag");
    }

    #[test]
    fn test_aes_gcm_wrong_aad() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Test data";
        let aad = b"correct aad";
        
        let encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, aad).unwrap();
        
        // Try decrypting with wrong AAD
        let result = aead_decrypt("aes-256-gcm", &key, &nonce, &encrypted, b"wrong aad");
        assert!(result.is_none(), "Decryption should fail with wrong AAD");
    }

    #[test]
    fn test_aes_gcm_wrong_key() {
        let key = [0u8; 32];
        let wrong_key = [1u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Secret message";
        
        let encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, b"").unwrap();
        
        let result = aead_decrypt("aes-256-gcm", &wrong_key, &nonce, &encrypted, b"");
        assert!(result.is_none(), "Decryption should fail with wrong key");
    }

    #[test]
    fn test_aes_gcm_wrong_nonce() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let wrong_nonce = [1u8; 12];
        let plaintext = b"Secret message";
        
        let encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, b"").unwrap();
        
        let result = aead_decrypt("aes-256-gcm", &key, &wrong_nonce, &encrypted, b"");
        assert!(result.is_none(), "Decryption should fail with wrong nonce");
    }

    #[test]
    fn test_chacha20_wrong_tag() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Test data";
        
        let mut encrypted = aead_encrypt("chacha20-poly1305", &key, &nonce, plaintext, b"").unwrap();
        // Corrupt the tag
        let len = encrypted.len();
        encrypted[len - 1] ^= 0xFF;
        
        let result = aead_decrypt("chacha20-poly1305", &key, &nonce, &encrypted, b"");
        assert!(result.is_none(), "ChaCha20 decryption should fail with corrupted tag");
    }

    #[test]
    fn test_invalid_key_length() {
        let short_key = [0u8; 15]; // Invalid: should be 16 for AES-128
        let nonce = [0u8; 12];
        
        let result = aead_encrypt("aes-128-gcm", &short_key, &nonce, b"test", b"");
        assert!(result.is_none(), "Should reject invalid key length");
    }

    #[test]
    fn test_invalid_nonce_length() {
        let key = [0u8; 32];
        let short_nonce = [0u8; 8]; // Invalid: should be 12
        
        let result = aead_encrypt("aes-256-gcm", &key, &short_nonce, b"test", b"");
        assert!(result.is_none(), "Should reject invalid nonce length");
    }

    #[test]
    fn test_ciphertext_too_short() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let short_ciphertext = [0u8; 10]; // Less than TAG_SIZE
        
        let result = aead_decrypt("aes-256-gcm", &key, &nonce, &short_ciphertext, b"");
        assert!(result.is_none(), "Should reject ciphertext shorter than tag");
    }

    #[test]
    fn test_unsupported_algorithm() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        
        let result = aead_encrypt("aes-256-unknown", &key, &nonce, b"test", b"");
        assert!(result.is_none(), "Should reject unsupported algorithm");
    }

    #[test]
    fn test_empty_plaintext() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"";
        let aad = b"some aad";
        
        let encrypted = aead_encrypt("aes-256-gcm", &key, &nonce, plaintext, aad).unwrap();
        assert_eq!(encrypted.len(), TAG_SIZE); // Only tag, no ciphertext
        
        let decrypted = aead_decrypt("aes-256-gcm", &key, &nonce, &encrypted, aad).unwrap();
        assert_eq!(&decrypted, plaintext);
    }
}
