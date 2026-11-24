use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use rsa::pss::{BlindedSigningKey, VerifyingKey as PssVerifyingKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding as RsaSignatureEncoding};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha1::Sha1;
use sha2::{Sha256, Digest};
use std::slice;

// ECDSA imports
use p256::ecdsa::{SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey, Signature as EcdsaSignature};
use ecdsa::signature::{Signer as EcdsaSigner, Verifier as EcdsaVerifier};

// Ed25519 imports
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey, Signature as Ed25519Signature};
// use ed25519_dalek::pkcs8::DecodePrivateKey as Ed25519DecodePrivateKey;

// Ed448 imports
use ed448_goldilocks_plus::{SigningKey as Ed448SigningKey, VerifyingKey as Ed448VerifyingKey, Signature as Ed448Signature};
// use ed448_goldilocks_plus::pkcs8::DecodePrivateKey as Ed448DecodePrivateKey;
use ed448_goldilocks_plus::crypto_signature::Signer as Ed448Signer;
use ed448_goldilocks_plus::crypto_signature::Verifier as Ed448Verifier;

// HMAC imports
use hmac::{Hmac, Mac};
type HmacSha256 = Hmac<Sha256>;

/// Sign Context - accumulates data and signs with private key
pub struct SignContext {
    algorithm: String,
    data: Vec<u8>,
}

/// Verify Context - accumulates data and verifies signature with public key
pub struct VerifyContext {
    algorithm: String,
    data: Vec<u8>,
}

impl SignContext {
    pub fn new(algorithm: &str) -> Self {
        SignContext {
            algorithm: algorithm.to_lowercase(),
            data: Vec::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    pub fn sign(&self, pem_key: &[u8]) -> Option<Vec<u8>> {
        let pem_str = std::str::from_utf8(pem_key).ok()?;

        match self.algorithm.as_str() {
            // RSA PKCS#1 v1.5
            "rsa-sha256" | "sha256" => {
                let private_key = RsaPrivateKey::from_pkcs8_pem(pem_str).ok()?;
                let mut hasher = Sha256::new();
                hasher.update(&self.data);
                let hash = hasher.finalize();
                private_key.sign(Pkcs1v15Sign::new::<Sha256>(), &hash).ok()
            }
            "rsa-sha1" | "sha1" => {
                let private_key = RsaPrivateKey::from_pkcs8_pem(pem_str).ok()?;
                let mut hasher = Sha1::new();
                hasher.update(&self.data);
                let hash = hasher.finalize();
                private_key.sign(Pkcs1v15Sign::new::<Sha1>(), &hash).ok()
            }
            // RSA-PSS
            "rsa-pss-sha256" | "rsa-pss" => {
                let private_key = RsaPrivateKey::from_pkcs8_pem(pem_str).ok()?;
                let signing_key = BlindedSigningKey::<Sha256>::new(private_key);
                let mut rng = rand::thread_rng();
                let signature = signing_key.sign_with_rng(&mut rng, &self.data);
                Some(signature.to_bytes().to_vec())
            }
            "ecdsa-sha256" | "ecdsa" | "ec" => {
                let signing_key = EcdsaSigningKey::from_pkcs8_pem(pem_str).ok()?;
                let signature: EcdsaSignature = EcdsaSigner::sign(&signing_key, &self.data);
                Some(signature.to_der().as_bytes().to_vec())
            }
            // Ed25519
            "ed25519" => {
                let signing_key = Ed25519SigningKey::from_pkcs8_pem(pem_str).ok()?;
                use ed25519_dalek::Signer;
                let signature = signing_key.sign(&self.data);
                Some(signature.to_bytes().to_vec())
            }
            // Ed448
            "ed448" => {
                let signing_key = Ed448SigningKey::from_pkcs8_pem(pem_str).ok()?;
                let signature = Ed448Signer::sign(&signing_key, &self.data);
                Some(signature.to_bytes().to_vec())
            }
            // HMAC-SHA256 (key is raw bytes, not PEM)
            "hmac-sha256" | "hmac" => {
                // For HMAC, pem_key is actually the raw secret key
                let mut mac = HmacSha256::new_from_slice(pem_key).ok()?;
                mac.update(&self.data);
                Some(mac.finalize().into_bytes().to_vec())
            }
            _ => None,
        }
    }
}

impl VerifyContext {
    pub fn new(algorithm: &str) -> Self {
        VerifyContext {
            algorithm: algorithm.to_lowercase(),
            data: Vec::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    pub fn verify(&self, pem_key: &[u8], signature: &[u8]) -> bool {
        let pem_str = match std::str::from_utf8(pem_key) {
            Ok(s) => s,
            Err(_) => return false,
        };

        match self.algorithm.as_str() {
            // RSA PKCS#1 v1.5
            "rsa-sha256" | "sha256" => {
                let public_key = match RsaPublicKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                let mut hasher = Sha256::new();
                hasher.update(&self.data);
                let hash = hasher.finalize();
                public_key.verify(Pkcs1v15Sign::new::<Sha256>(), &hash, signature).is_ok()
            }
            "rsa-sha1" | "sha1" => {
                let public_key = match RsaPublicKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                let mut hasher = Sha1::new();
                hasher.update(&self.data);
                let hash = hasher.finalize();
                public_key.verify(Pkcs1v15Sign::new::<Sha1>(), &hash, signature).is_ok()
            }
            // RSA-PSS
            "rsa-pss-sha256" | "rsa-pss" => {
                let public_key = match RsaPublicKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                let verifying_key = PssVerifyingKey::<Sha256>::new(public_key);
                let sig = match rsa::pss::Signature::try_from(signature) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                rsa::signature::Verifier::verify(&verifying_key, &self.data, &sig).is_ok()
            }
            // ECDSA P-256
            "ecdsa-sha256" | "ecdsa" | "ec" => {
                let verifying_key = match EcdsaVerifyingKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                // Try DER format first, then fixed format
                let sig = EcdsaSignature::from_der(signature)
                    .or_else(|_| EcdsaSignature::try_from(signature));
                match sig {
                    Ok(s) => EcdsaVerifier::verify(&verifying_key, &self.data, &s).is_ok(),
                    Err(_) => false,
                }
            }
            // Ed25519
            "ed25519" => {
                let verifying_key = match Ed25519VerifyingKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                if signature.len() != 64 {
                    return false;
                }
                let mut sig_bytes = [0u8; 64];
                sig_bytes.copy_from_slice(signature);
                let sig = Ed25519Signature::from_bytes(&sig_bytes);
                use ed25519_dalek::Verifier;
                verifying_key.verify(&self.data, &sig).is_ok()
            }
            // Ed448
            "ed448" => {
                let verifying_key = match Ed448VerifyingKey::from_public_key_pem(pem_str) {
                    Ok(k) => k,
                    Err(_) => return false,
                };
                // Ed448 signature is 114 bytes
                if signature.len() != 114 {
                    return false;
                }
                let sig = match Ed448Signature::try_from(signature) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                Ed448Verifier::verify(&verifying_key, &self.data, &sig).is_ok()
            }
            // HMAC-SHA256
            "hmac-sha256" | "hmac" => {
                // For HMAC, pem_key is actually the raw secret key
                let mut mac = match HmacSha256::new_from_slice(pem_key) {
                    Ok(m) => m,
                    Err(_) => return false,
                };
                mac.update(&self.data);
                mac.verify_slice(signature).is_ok()
            }
            _ => false,
        }
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_sign_create(
    algorithm: *const u8,
    algorithm_len: usize
) -> *mut SignContext {
    let algo_slice = unsafe { slice::from_raw_parts(algorithm, algorithm_len) };
    let algo_str = match std::str::from_utf8(algo_slice) {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    
    let ctx = SignContext::new(algo_str);
    Box::into_raw(Box::new(ctx))
}

#[no_mangle]
pub extern "C" fn rn_crypto_sign_update(
    ctx: *mut SignContext,
    data: *const u8,
    data_len: usize
) {
    if ctx.is_null() { return; }
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    unsafe { (*ctx).update(data_slice); }
}

#[no_mangle]
pub extern "C" fn rn_crypto_sign_sign(
    ctx: *mut SignContext,
    pem_key: *const u8,
    pem_len: usize,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let pem_slice = unsafe { slice::from_raw_parts(pem_key, pem_len) };
    let result = unsafe { (*ctx).sign(pem_slice) };
    
    match result {
        Some(sig) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, sig.len());
                    out_slice.copy_from_slice(&sig);
                }
            }
            sig.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_sign_free(ctx: *mut SignContext) {
    if !ctx.is_null() {
        unsafe { drop(Box::from_raw(ctx)); }
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_verify_create(
    algorithm: *const u8,
    algorithm_len: usize
) -> *mut VerifyContext {
    let algo_slice = unsafe { slice::from_raw_parts(algorithm, algorithm_len) };
    let algo_str = match std::str::from_utf8(algo_slice) {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    
    let ctx = VerifyContext::new(algo_str);
    Box::into_raw(Box::new(ctx))
}

#[no_mangle]
pub extern "C" fn rn_crypto_verify_update(
    ctx: *mut VerifyContext,
    data: *const u8,
    data_len: usize
) {
    if ctx.is_null() { return; }
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    unsafe { (*ctx).update(data_slice); }
}

#[no_mangle]
pub extern "C" fn rn_crypto_verify_verify(
    ctx: *mut VerifyContext,
    pem_key: *const u8,
    pem_len: usize,
    signature: *const u8,
    sig_len: usize
) -> bool {
    if ctx.is_null() { return false; }
    
    let pem_slice = unsafe { slice::from_raw_parts(pem_key, pem_len) };
    let sig_slice = unsafe { slice::from_raw_parts(signature, sig_len) };
    
    unsafe { (*ctx).verify(pem_slice, sig_slice) }
}

#[no_mangle]
pub extern "C" fn rn_crypto_verify_free(ctx: *mut VerifyContext) {
    if !ctx.is_null() {
        unsafe { drop(Box::from_raw(ctx)); }
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sign_verify() {
        let key = b"my-secret-key";
        let data = b"Hello, HMAC!";
        
        // Sign (compute MAC)
        let mut sign_ctx = SignContext::new("hmac-sha256");
        sign_ctx.update(data);
        let mac = sign_ctx.sign(key).expect("HMAC computation failed");
        
        assert_eq!(mac.len(), 32, "HMAC-SHA256 should be 32 bytes");
        
        // Verify
        let mut verify_ctx = VerifyContext::new("hmac-sha256");
        verify_ctx.update(data);
        assert!(verify_ctx.verify(key, &mac), "HMAC verification failed");
    }

    #[test]
    fn test_hmac_wrong_key() {
        let key = b"correct-key";
        let wrong_key = b"wrong-key";
        let data = b"Hello, HMAC!";
        
        // Sign with correct key
        let mut sign_ctx = SignContext::new("hmac-sha256");
        sign_ctx.update(data);
        let mac = sign_ctx.sign(key).unwrap();
        
        // Verify with wrong key should fail
        let mut verify_ctx = VerifyContext::new("hmac-sha256");
        verify_ctx.update(data);
        assert!(!verify_ctx.verify(wrong_key, &mac), "Should reject HMAC with wrong key");
    }

    #[test]
    fn test_hmac_wrong_data() {
        let key = b"my-key";
        let data = b"Original data";
        let wrong_data = b"Wrong data";
        
        // Sign original data
        let mut sign_ctx = SignContext::new("hmac-sha256");
        sign_ctx.update(data);
        let mac = sign_ctx.sign(key).unwrap();
        
        // Verify with wrong data should fail
        let mut verify_ctx = VerifyContext::new("hmac-sha256");
        verify_ctx.update(wrong_data);
        assert!(!verify_ctx.verify(key, &mac), "Should reject HMAC with wrong data");
    }

    #[test]
    fn test_hmac_corrupted_mac() {
        let key = b"my-key";
        let data = b"Test data";
        
        let mut sign_ctx = SignContext::new("hmac-sha256");
        sign_ctx.update(data);
        let mut mac = sign_ctx.sign(key).unwrap();
        
        // Corrupt the MAC
        mac[0] ^= 0xFF;
        
        let mut verify_ctx = VerifyContext::new("hmac-sha256");
        verify_ctx.update(data);
        assert!(!verify_ctx.verify(key, &mac), "Should reject corrupted HMAC");
    }

    #[test]
    fn test_unsupported_algorithm() {
        let mut sign_ctx = SignContext::new("unsupported-algo");
        sign_ctx.update(b"data");
        let result = sign_ctx.sign(b"key");
        assert!(result.is_none(), "Should return None for unsupported algorithm");
    }

    #[test]
    fn test_incremental_update() {
        let data1 = b"Hello, ";
        let data2 = b"World!";
        let full_data = b"Hello, World!";
        
        // Sign with incremental updates
        let mut sign_ctx1 = SignContext::new("hmac-sha256");
        sign_ctx1.update(data1);
        sign_ctx1.update(data2);
        let mac1 = sign_ctx1.sign(b"key").unwrap();
        
        // Sign with full data
        let mut sign_ctx2 = SignContext::new("hmac-sha256");
        sign_ctx2.update(full_data);
        let mac2 = sign_ctx2.sign(b"key").unwrap();
        
        assert_eq!(mac1, mac2, "Incremental update should produce same result");
    }

    #[test]
    fn test_rsa_sha256_sign_verify() {
        // RSA-2048 Private Key (PKCS#8 PEM)
        let private_key_pem = b"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCwu2WUWmJpYqeD
iyphu4UGCz1V1/rZ8HwKhtNFXGWTYEjBs9qQPI2GXxampO5nibWZroHNAPkgaJZu
8IvxzJowpBoapMfgUHEtZ/S5yRja63wUEZqE7ddSauJfD8bAdoM9MSkbLLIodWle
lO+Ypl62XOyfqvnyo6mIuFgV2pFbJqSQbOZ9dHAeUXHiMySlnzncLro1eDrIpyb3
NiZe6Rs/umVOmBeWO+6lKiKJXMqwGfcbdlcClzVEBF2ivDi0MwY0AaUIKaWIRKWu
Y0bVXSoKpo31MojD+MqIMnRR6kcEuZa57D9Fu2UrhQ5J7ekv/vJLSaidGtBVJfiB
cL52kZuvAgMBAAECggEAfNLe2/k6qNRVHEOem4imW650k70IIAYKliTD86le1Mic
mrM9G8Ko8s8WYHz9JYPOD82BQBn/2zQDjDe5n/6yqMg+57KauYQXa8qQvueZ9oV8
DXChgmG6Qyva1ul9p1INP5sJPXhEHO9QjM0ErPxUyNi5B8zq3MVbaIVLMaQ+JfHn
HxlnvxIc4Zn2gN9pMh8J+qF/J8KQaQSiR/EU+kmqMc9JJOybtIRfozu7FamCDU0q
tS5pxfbFEw5HuMrGtlJ/cngpw2KrT3A29mchg1+s15F/bza0oSxkj8puxN4bKo9D
tqB0SoCAH4v+cRH4ZjHY98DmfXGGTPQ/xtt73Y55gQKBgQDrnbtFcgAMmiLK/PRO
DhZA/Cwrhiyxs3YKyFs7IWFeLNhToFWV+yyspLBwS293hUByFpjT9idSG26nDkK/
oImvIkEkG3oM1VK/QtJYycfY5LUd6rH9YgNl/uChPz6oC5Q7SvbqcIV0LBC4or5f
eOrpLvRgGW7TDjgIjXLiQOq0qwKBgQDABYoJU7ItQHMvuo+SzO/oL3+gmM8poIjq
6dCVKmyMKgPPu5cCnfq0jbrsGza6fEOppAHjCRJK/aYc1a1rRDD2aVB/LewhZ0+p
21a/nmF2Ah0zgqMIuofmSHZg7OcV8ZEO8ipGs9Lc6RaMAHgiqxNVEezgGx8X67oZ
v0cz8O1NDQKBgDqFpPwswqJeroGorq2shg6CFB6DZxqELq+i8DYRpnOTw++RhXCJ
QKFpDoH12qvfJxCvWCpdm4qjUaqguieKomgjo/Zp9Li3S6RB3qk7BS50MCBMKQV8
kMeGtRiX8uIebiUEC6xTYnJmd4jEs3BXQlHE3eH4rzQw9e355C0aXrGdAoGBAJXs
fT8VAvvD42tzjR/ANNwjIdHhHXZR6jUIA5xDeGbjcwBhZeFcOV95fWVVRiDKXwX3
kKWT8p1sd6Lxzqn+nv/1cC0sTL4z7IYhRBTucwfxVJ1gNSzefrb1AsBgl3iRmIGD
4DA9vLhQoRMEVsgyrDByg3DinB9QJIhvyQcr6AuNAoGAJ5+kzt8MhO8PIdRiK5GT
R1vYNDP8ehcD6Tawx0S8aiC0GYZiUH6uRd2tIVzXOieZkJaj2O8yy30OMgyHyv80
wxseltL/mLMo6Dw3MOkYSx5LOxLm86Ey9Y28HSPz33BicG4fG5cLi4CoS6DTAr07
VDRFoucA6ygpvf9VQSz0VTY=
-----END PRIVATE KEY-----";

        // Corresponding Public Key
        let public_key_pem = b"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsLtllFpiaWKng4sqYbuF
Bgs9Vdf62fB8CobTRVxlk2BIwbPakDyNhl8WpqTuZ4m1ma6BzQD5IGiWbvCL8cya
MKQaGqTH4FBxLWf0uckY2ut8FBGahO3XUmriXw/GwHaDPTEpGyyyKHVpXpTvmKZe
tlzsn6r58qOpiLhYFdqRWyakkGzmfXRwHlFx4jMkpZ853C66NXg6yKcm9zYmXukb
P7plTpgXljvupSoiiVzKsBn3G3ZXApc1RARdorw4tDMGNAGlCCmliESlrmNG1V0q
CqaN9TKIw/jKiDJ0UepHBLmWuew/RbtlK4UOSe3pL/7yS0monRrQVSX4gXC+dpGb
rwIDAQAB
-----END PUBLIC KEY-----";

        let data = b"Hello, RSA SHA256!";
        
        // Sign
        let mut sign_ctx = SignContext::new("rsa-sha256");
        sign_ctx.update(data);
        let sig = sign_ctx.sign(private_key_pem).expect("RSA-SHA256 signing failed");
        
        // Verify
        let mut verify_ctx = VerifyContext::new("rsa-sha256");
        verify_ctx.update(data);
        assert!(verify_ctx.verify(public_key_pem, &sig), "RSA-SHA256 verification failed");
    }

    #[test]
    fn test_rsa_sha1_sign_verify() {
        // Same keys
        let private_key_pem = b"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCwu2WUWmJpYqeD
iyphu4UGCz1V1/rZ8HwKhtNFXGWTYEjBs9qQPI2GXxampO5nibWZroHNAPkgaJZu
8IvxzJowpBoapMfgUHEtZ/S5yRja63wUEZqE7ddSauJfD8bAdoM9MSkbLLIodWle
lO+Ypl62XOyfqvnyo6mIuFgV2pFbJqSQbOZ9dHAeUXHiMySlnzncLro1eDrIpyb3
NiZe6Rs/umVOmBeWO+6lKiKJXMqwGfcbdlcClzVEBF2ivDi0MwY0AaUIKaWIRKWu
Y0bVXSoKpo31MojD+MqIMnRR6kcEuZa57D9Fu2UrhQ5J7ekv/vJLSaidGtBVJfiB
cL52kZuvAgMBAAECggEAfNLe2/k6qNRVHEOem4imW650k70IIAYKliTD86le1Mic
mrM9G8Ko8s8WYHz9JYPOD82BQBn/2zQDjDe5n/6yqMg+57KauYQXa8qQvueZ9oV8
DXChgmG6Qyva1ul9p1INP5sJPXhEHO9QjM0ErPxUyNi5B8zq3MVbaIVLMaQ+JfHn
HxlnvxIc4Zn2gN9pMh8J+qF/J8KQaQSiR/EU+kmqMc9JJOybtIRfozu7FamCDU0q
tS5pxfbFEw5HuMrGtlJ/cngpw2KrT3A29mchg1+s15F/bza0oSxkj8puxN4bKo9D
tqB0SoCAH4v+cRH4ZjHY98DmfXGGTPQ/xtt73Y55gQKBgQDrnbtFcgAMmiLK/PRO
DhZA/Cwrhiyxs3YKyFs7IWFeLNhToFWV+yyspLBwS293hUByFpjT9idSG26nDkK/
oImvIkEkG3oM1VK/QtJYycfY5LUd6rH9YgNl/uChPz6oC5Q7SvbqcIV0LBC4or5f
eOrpLvRgGW7TDjgIjXLiQOq0qwKBgQDABYoJU7ItQHMvuo+SzO/oL3+gmM8poIjq
6dCVKmyMKgPPu5cCnfq0jbrsGza6fEOppAHjCRJK/aYc1a1rRDD2aVB/LewhZ0+p
21a/nmF2Ah0zgqMIuofmSHZg7OcV8ZEO8ipGs9Lc6RaMAHgiqxNVEezgGx8X67oZ
v0cz8O1NDQKBgDqFpPwswqJeroGorq2shg6CFB6DZxqELq+i8DYRpnOTw++RhXCJ
QKFpDoH12qvfJxCvWCpdm4qjUaqguieKomgjo/Zp9Li3S6RB3qk7BS50MCBMKQV8
kMeGtRiX8uIebiUEC6xTYnJmd4jEs3BXQlHE3eH4rzQw9e355C0aXrGdAoGBAJXs
fT8VAvvD42tzjR/ANNwjIdHhHXZR6jUIA5xDeGbjcwBhZeFcOV95fWVVRiDKXwX3
kKWT8p1sd6Lxzqn+nv/1cC0sTL4z7IYhRBTucwfxVJ1gNSzefrb1AsBgl3iRmIGD
4DA9vLhQoRMEVsgyrDByg3DinB9QJIhvyQcr6AuNAoGAJ5+kzt8MhO8PIdRiK5GT
R1vYNDP8ehcD6Tawx0S8aiC0GYZiUH6uRd2tIVzXOieZkJaj2O8yy30OMgyHyv80
wxseltL/mLMo6Dw3MOkYSx5LOxLm86Ey9Y28HSPz33BicG4fG5cLi4CoS6DTAr07
VDRFoucA6ygpvf9VQSz0VTY=
-----END PRIVATE KEY-----";

        let public_key_pem = b"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsLtllFpiaWKng4sqYbuF
Bgs9Vdf62fB8CobTRVxlk2BIwbPakDyNhl8WpqTuZ4m1ma6BzQD5IGiWbvCL8cya
MKQaGqTH4FBxLWf0uckY2ut8FBGahO3XUmriXw/GwHaDPTEpGyyyKHVpXpTvmKZe
tlzsn6r58qOpiLhYFdqRWyakkGzmfXRwHlFx4jMkpZ853C66NXg6yKcm9zYmXukb
P7plTpgXljvupSoiiVzKsBn3G3ZXApc1RARdorw4tDMGNAGlCCmliESlrmNG1V0q
CqaN9TKIw/jKiDJ0UepHBLmWuew/RbtlK4UOSe3pL/7yS0monRrQVSX4gXC+dpGb
rwIDAQAB
-----END PUBLIC KEY-----";

        let data = b"Hello, RSA SHA1!";
        
        // Sign
        let mut sign_ctx = SignContext::new("rsa-sha1");
        sign_ctx.update(data);
        let sig = sign_ctx.sign(private_key_pem).expect("RSA-SHA1 signing failed");
        
        // Verify
        let mut verify_ctx = VerifyContext::new("rsa-sha1");
        verify_ctx.update(data);
        assert!(verify_ctx.verify(public_key_pem, &sig), "RSA-SHA1 verification failed");
    }
}
