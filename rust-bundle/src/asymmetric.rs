use crate::keys::{KeyObject, KeyType, AsymmetricKeyType};
use rsa::{Pkcs1v15Encrypt, Oaep, RsaPublicKey, RsaPrivateKey};
use rsa::pkcs1::{DecodeRsaPublicKey, DecodeRsaPrivateKey};
use rsa::pkcs8::{DecodePublicKey, DecodePrivateKey};
use rsa::traits::{PublicKeyParts, PrivateKeyParts};
use sha1::Sha1;
// use sha2::{Sha256, Sha512};
use std::slice;
use rand::rngs::OsRng;
use std::ptr;
use rsa::BigUint;

// Padding constants (Node.js/OpenSSL compatible)
pub const RSA_PKCS1_PADDING: i32 = 1;
pub const RSA_SSLV23_PADDING: i32 = 2; // Not supported usually
pub const RSA_NO_PADDING: i32 = 3;
pub const RSA_PKCS1_OAEP_PADDING: i32 = 4;

#[no_mangle]
pub extern "C" fn rn_crypto_public_encrypt(
    key: *mut KeyObject,
    data: *const u8,
    data_len: usize,
    padding: i32,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() || data.is_null() { return -1; }
    let key_obj = unsafe { &*key };
    if key_obj.asymmetric_key_type != AsymmetricKeyType::Rsa || key_obj.key_type != KeyType::Public {
        // Technically can encrypt with private key? no, that's signing.
        // Node allow public encrypt with private key object (using public part).
        // Let's assume passed object has public key data.
    }
    
    // Parse Public Key
    // Try SPKI then PKCS#1
    let pub_key = if let Ok(k) = RsaPublicKey::from_public_key_der(&key_obj.data) {
        k
    } else if let Ok(k) = RsaPublicKey::from_pkcs1_der(&key_obj.data) {
        k
    } else {
        // As a fallback, try parsing as private key and extract public
        if let Ok(priv_k) = RsaPrivateKey::from_pkcs8_der(&key_obj.data) {
             priv_k.to_public_key()
        } else if let Ok(priv_k) = RsaPrivateKey::from_pkcs1_der(&key_obj.data) {
             priv_k.to_public_key()
        } else {
             return -2; // bad key
        }
    };

    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    let mut rng = OsRng;
    let encrypted = match padding {
        RSA_PKCS1_PADDING => {
            pub_key.encrypt(&mut rng, Pkcs1v15Encrypt, data_slice)
        },
        RSA_PKCS1_OAEP_PADDING => {
            // Node defaults to SHA1 for OAEP usually unless specified.
            // We'll stick to SHA1 for now to match default OAEP.
            pub_key.encrypt(&mut rng, Oaep::new::<Sha1>(), data_slice)
        },
        _ => return -3 // Unsupported padding
    };

    match encrypted {
        Ok(enc_bytes) => {
            if out.is_null() {
                 return enc_bytes.len() as i32;
            }
            if out_len < enc_bytes.len() {
                return -4; // buffer too small
            }
            unsafe {
                ptr::copy_nonoverlapping(enc_bytes.as_ptr(), out, enc_bytes.len());
            }
            enc_bytes.len() as i32
        },
        Err(_) => -5 // Encryption failed
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_private_decrypt(
    key: *mut KeyObject,
    data: *const u8,
    data_len: usize,
    padding: i32,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() || data.is_null() { return -1; }
    let key_obj = unsafe { &*key };
    
    // Parse Private Key
    let priv_key = if let Ok(k) = RsaPrivateKey::from_pkcs8_der(&key_obj.data) {
        k
    } else if let Ok(k) = RsaPrivateKey::from_pkcs1_der(&key_obj.data) {
        k
    } else {
        return -2;
    };

    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    let decrypted = match padding {
        RSA_PKCS1_PADDING => {
            priv_key.decrypt(Pkcs1v15Encrypt, data_slice)
        },
        RSA_PKCS1_OAEP_PADDING => {
            priv_key.decrypt(Oaep::new::<Sha1>(), data_slice)
        },
        _ => return -3
    };

    match decrypted {
        Ok(dec_bytes) => {
            if out.is_null() {
                 return dec_bytes.len() as i32;
            }
            if out_len < dec_bytes.len() {
                return -4;
            }
            unsafe {
                ptr::copy_nonoverlapping(dec_bytes.as_ptr(), out, dec_bytes.len());
            }
            dec_bytes.len() as i32
        },
        Err(_) => -5
    }
}

// Public Decrypt (Verify-like but recovering data) and Private Encrypt (Sign-like) 
// are less common but part of Node API. 
// "privateEncrypt" -> Sign with RSA_PKCS1_PADDING type (low level)
// "publicDecrypt" -> Recover signed data
// The 'rsa' crate supports encryption with public, decryption with private.
// For privateEncrypt (signing as encryption), we treat it as raw RSA operation?
// Actually, private encrypt is signature generation without hashing.
// public decrypt is signature verification/recovery.
// For now, let's implement if 'rsa' crate supports low-level primitives easily.
// 'rsa' crate has 'encrypt' on Reference Private Key? 
// No, usually sign. But in OpenSSL, private_encrypt does low-level RSA op.
// We might skip these for now or implement if strictly required. 
// The user asked for "publicEncrypt/Decrypt" and "privateEncrypt/Decrypt".
// I will implement stub or low level if possible.
// RsaPrivateKey::encrypt is not standard.
// But RsaPrivateKey implements `PublicKey` trait? No.
// Let's leave them as stubs or return error "Not Implemented" for uncommon ops if hard
// or implement using raw internals if accessible.
// Since `rsa` crate v0.9 `hazmat` module exposes raw primitives.
// Let's focus on `publicEncrypt` and `privateDecrypt` first as they are the primary usage.
// I will stub the others for now returning -10 (Not Implemented).

#[no_mangle]
pub extern "C" fn rn_crypto_private_encrypt(
    key: *mut KeyObject,
    data: *const u8,
    data_len: usize,
    padding: i32,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() || data.is_null() { return -1; }
    let key_obj = unsafe { &*key };
    
    // Parse Private Key to get n and d
    let (n, d, key_size) = if let Ok(priv_k) = RsaPrivateKey::from_pkcs8_der(&key_obj.data) {
        (priv_k.n().clone(), priv_k.d().clone(), priv_k.size())
    } else if let Ok(priv_k) = RsaPrivateKey::from_pkcs1_der(&key_obj.data) {
        (priv_k.n().clone(), priv_k.d().clone(), priv_k.size())
    } else {
        return -2;
    };

    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    
    // Prepare padded data
    let padded = match padding {
        RSA_PKCS1_PADDING => {
            // PKCS#1 v1.5 padding for signatures: 00 01 FF ... FF 00 data
            if data_len > key_size - 11 { return -5; } // Too long
            let pad_len = key_size - data_len - 3;
            let mut buf = Vec::with_capacity(key_size);
            buf.push(0x00);
            buf.push(0x01);
            for _ in 0..pad_len {
                buf.push(0xFF);
            }
            buf.push(0x00);
            buf.extend_from_slice(data_slice);
            buf
        },
        RSA_NO_PADDING => {
            if data_len > key_size { return -5; }
            // Pad with leading zeros if smaller? Node.js says "data must be equal to key size" implies no auto padding?
            // Usually raw RSA treats input as integer. 
            // If data_len < key_size, we treat it as big endian integer.
            let mut buf = vec![0u8; key_size - data_len];
            buf.extend_from_slice(data_slice);
            buf
        },
        _ => return -3 // Unsupported padding for private_encrypt (Sign)
    };

    // Perform Raw RSA: c = m^d mod n
    let m = BigUint::from_bytes_be(&padded);
    if m >= n { return -6; } // Data too large for modulus
    let c = m.modpow(&d, &n);
    let out_bytes = c.to_bytes_be();
    
    // Output must be exactly key_size bytes (left padded with 0 if needed)
    if out.is_null() {
        return key_size as i32;
    }
    if out_len < key_size {
        return -4;
    }
    
    // Write output
    let offset = key_size - out_bytes.len();
    unsafe {
        ptr::write_bytes(out, 0, offset); // Zero pad start
        ptr::copy_nonoverlapping(out_bytes.as_ptr(), out.add(offset), out_bytes.len());
    }
    
    key_size as i32
}

#[no_mangle]
pub extern "C" fn rn_crypto_public_decrypt(
    key: *mut KeyObject,
    data: *const u8,
    data_len: usize,
    padding: i32,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() || data.is_null() { return -1; }
    let key_obj = unsafe { &*key };

    // Parse Public Key to get e and n
    let (n, e, key_size) = if let Ok(k) = RsaPublicKey::from_public_key_der(&key_obj.data) {
        (k.n().clone(), k.e().clone(), k.size())
    } else if let Ok(k) = RsaPublicKey::from_pkcs1_der(&key_obj.data) {
        (k.n().clone(), k.e().clone(), k.size())
    } else {
        // Fallback: try private key and extract public components
        if let Ok(priv_k) = RsaPrivateKey::from_pkcs8_der(&key_obj.data) {
             (priv_k.n().clone(), priv_k.e().clone(), priv_k.size())
        } else if let Ok(priv_k) = RsaPrivateKey::from_pkcs1_der(&key_obj.data) {
             (priv_k.n().clone(), priv_k.e().clone(), priv_k.size())
        } else {
             return -2;
        }
    };

    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    if data_len != key_size { return -5; } // Input signature must match key size

    // Perform Raw RSA: m = s^e mod n
    let s = BigUint::from_bytes_be(data_slice);
    if s >= n { return -6; }
    let m = s.modpow(&e, &n);
    let padded = m.to_bytes_be();
    
    // Left pad with zeros to key_size to handle padding format checks correctly?
    // Actually we just need to parse the padded structure.
    // If output is smaller than key_size, it means leading zeros were stripped by BigUint.
    // We should reconstruct full width buffer to check padding.
    let mut full_padded = vec![0u8; key_size];
    let offset = key_size - padded.len();
    full_padded[offset..].copy_from_slice(&padded);
    
    let decrypted = match padding {
        RSA_PKCS1_PADDING => {
            // Check headers: 00 01 ... 00 data
            if full_padded[0] != 0x00 || full_padded[1] != 0x01 { return -7; } // Bad padding
            // Find 00 separator
            let mut sep_idx = 0;
            for i in 2..full_padded.len() {
                if full_padded[i] == 0x00 {
                    sep_idx = i;
                    break;
                }
                if full_padded[i] != 0xFF { return -7; } // Bad padding byte
            }
            if sep_idx == 0 { return -7; } // Separator not found
            &full_padded[sep_idx+1..]
        },
        RSA_NO_PADDING => {
            &full_padded[..]
        },
        _ => return -3
    };

    if out.is_null() {
        return decrypted.len() as i32;
    }
    if out_len < decrypted.len() {
        return -4;
    }
    
    unsafe {
        ptr::copy_nonoverlapping(decrypted.as_ptr(), out, decrypted.len());
    }
    decrypted.len() as i32
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::rn_crypto_keygen_rsa;
    use std::ptr;

    fn generate_rsa_keypair() -> (*mut KeyObject, *mut KeyObject) {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_rsa(2048, 65537, &mut pub_ptr, &mut priv_ptr);
        assert_eq!(result, 0, "Failed to generate RSA key pair");
        
        (pub_ptr, priv_ptr)
    }

    #[test]
    fn test_public_encrypt_private_decrypt_pkcs1() {
        let (pub_ptr, priv_ptr) = generate_rsa_keypair();
        
        let plaintext = b"Hello, RSA PKCS#1!";
        let mut ciphertext = vec![0u8; 256];
        
        // Encrypt with public key
        let enc_len = rn_crypto_public_encrypt(
            pub_ptr,
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_PKCS1_PADDING,
            ciphertext.as_mut_ptr(),
            ciphertext.len()
        );
        
        assert!(enc_len > 0, "Encryption failed");
        assert_eq!(enc_len as usize, 256, "RSA-2048 ciphertext should be 256 bytes");
        
        // Decrypt with private key
        let mut decrypted = vec![0u8; 256];
        let dec_len = rn_crypto_private_decrypt(
            priv_ptr,
            ciphertext.as_ptr(),
            enc_len as usize,
            RSA_PKCS1_PADDING,
            decrypted.as_mut_ptr(),
            decrypted.len()
        );
        
        assert!(dec_len > 0, "Decryption failed");
        assert_eq!(&decrypted[..dec_len as usize], plaintext);
        
        // Clean up
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_public_encrypt_private_decrypt_oaep() {
        let (pub_ptr, priv_ptr) = generate_rsa_keypair();
        
        let plaintext = b"Hello, RSA OAEP!";
        let mut ciphertext = vec![0u8; 256];
        
        // Encrypt with OAEP padding
        let enc_len = rn_crypto_public_encrypt(
            pub_ptr,
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_PKCS1_OAEP_PADDING,
            ciphertext.as_mut_ptr(),
            ciphertext.len()
        );
        
        assert!(enc_len > 0, "OAEP encryption failed");
        
        // Decrypt
        let mut decrypted = vec![0u8; 256];
        let dec_len = rn_crypto_private_decrypt(
            priv_ptr,
            ciphertext.as_ptr(),
            enc_len as usize,
            RSA_PKCS1_OAEP_PADDING,
            decrypted.as_mut_ptr(),
            decrypted.len()
        );
        
        assert!(dec_len > 0, "OAEP decryption failed");
        assert_eq!(&decrypted[..dec_len as usize], plaintext);
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    // ============== Error Case Tests ==============

    #[test]
    fn test_decrypt_wrong_key() {
        let (pub_ptr1, priv_ptr1) = generate_rsa_keypair();
        let (_pub_ptr2, priv_ptr2) = generate_rsa_keypair();
        
        let plaintext = b"Secret message";
        let mut ciphertext = vec![0u8; 256];
        
        // Encrypt with first public key
        let enc_len = rn_crypto_public_encrypt(
            pub_ptr1,
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_PKCS1_PADDING,
            ciphertext.as_mut_ptr(),
            ciphertext.len()
        );
        
        assert!(enc_len > 0);
        
        // Try to decrypt with second private key (should fail)
        let mut decrypted = vec![0u8; 256];
        let dec_len = rn_crypto_private_decrypt(
            priv_ptr2,
            ciphertext.as_ptr(),
            enc_len as usize,
            RSA_PKCS1_PADDING,
            decrypted.as_mut_ptr(),
            decrypted.len()
        );
        
        assert!(dec_len < 0, "Decryption with wrong key should fail");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr1);
            let _ = Box::from_raw(priv_ptr1);
            let _ = Box::from_raw(_pub_ptr2);
            let _ = Box::from_raw(priv_ptr2);
        }
    }

    #[test]
    fn test_unsupported_padding() {
        let (pub_ptr, priv_ptr) = generate_rsa_keypair();
        
        let plaintext = b"Test";
        let mut ciphertext = vec![0u8; 256];
        
        // Use unsupported padding (SSLV23)
        let result = rn_crypto_public_encrypt(
            pub_ptr,
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_SSLV23_PADDING,
            ciphertext.as_mut_ptr(),
            ciphertext.len()
        );
        
        assert_eq!(result, -3, "Should return error for unsupported padding");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_null_key() {
        let plaintext = b"Test";
        let mut ciphertext = vec![0u8; 256];
        
        let result = rn_crypto_public_encrypt(
            ptr::null_mut(),
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_PKCS1_PADDING,
            ciphertext.as_mut_ptr(),
            ciphertext.len()
        );
        
        assert_eq!(result, -1, "Should return error for null key");
    }

    #[test]
    fn test_buffer_size_query() {
        let (pub_ptr, priv_ptr) = generate_rsa_keypair();
        
        let plaintext = b"Query buffer size";
        
        // Query required buffer size by passing null output
        let required_size = rn_crypto_public_encrypt(
            pub_ptr,
            plaintext.as_ptr(),
            plaintext.len(),
            RSA_PKCS1_PADDING,
            ptr::null_mut(),
            0
        );
        
        assert_eq!(required_size as usize, 256, "Should return required buffer size");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }
}
