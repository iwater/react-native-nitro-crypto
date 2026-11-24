//! HMAC (Hash-based Message Authentication Code) module
//! Corresponds to Node.js crypto.createHmac

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use md5::Md5;
use std::slice;

type HmacSha256 = Hmac<Sha256>;

/// Compute HMAC-SHA256 (one-shot)
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    let result = mac.finalize();
    result.into_bytes().into()
}

/// C API: Compute HMAC-SHA256 (one-shot, backward compatible)
/// Corresponds to: crypto.createHmac('sha256', key).update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_sha256(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    out_hash: *mut u8,
) {
    if out_hash.is_null() {
        return;
    }
    if key.is_null() && key_len > 0 { return; }
    if data.is_null() && data_len > 0 { return; }
    unsafe {
        let key_slice = if key.is_null() && key_len == 0 { &[] } else { slice::from_raw_parts(key, key_len) };
        let data_slice = if data.is_null() && data_len == 0 { &[] } else { slice::from_raw_parts(data, data_len) };
        let result = hmac_sha256(key_slice, data_slice);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

// ============== Generic HMAC Context API ==============

/// HMAC Context supporting multiple algorithms
pub enum HmacContext {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
    Md5(Hmac<Md5>),
    Sha3_256(Hmac<Sha3_256>),
    Sha3_384(Hmac<Sha3_384>),
    Sha3_512(Hmac<Sha3_512>),
}

impl HmacContext {
    /// Create a new HMAC context for the given algorithm
    pub fn new(algorithm: &str, key: &[u8]) -> Option<Self> {
        let algo_lower = algorithm.to_lowercase();
        match algo_lower.as_str() {
            "sha1" => {
                Hmac::<Sha1>::new_from_slice(key).ok().map(HmacContext::Sha1)
            }
            "sha256" => {
                Hmac::<Sha256>::new_from_slice(key).ok().map(HmacContext::Sha256)
            }
            "sha384" => {
                Hmac::<Sha384>::new_from_slice(key).ok().map(HmacContext::Sha384)
            }
            "sha512" => {
                Hmac::<Sha512>::new_from_slice(key).ok().map(HmacContext::Sha512)
            }
            "md5" => {
                Hmac::<Md5>::new_from_slice(key).ok().map(HmacContext::Md5)
            }
            "sha3-256" => {
                Hmac::<Sha3_256>::new_from_slice(key).ok().map(HmacContext::Sha3_256)
            }
            "sha3-384" => {
                Hmac::<Sha3_384>::new_from_slice(key).ok().map(HmacContext::Sha3_384)
            }
            "sha3-512" => {
                Hmac::<Sha3_512>::new_from_slice(key).ok().map(HmacContext::Sha3_512)
            }
            _ => None,
        }
    }

    /// Update the HMAC with additional data
    pub fn update(&mut self, data: &[u8]) {
        match self {
            HmacContext::Sha1(h) => h.update(data),
            HmacContext::Sha256(h) => h.update(data),
            HmacContext::Sha384(h) => h.update(data),
            HmacContext::Sha512(h) => h.update(data),
            HmacContext::Md5(h) => h.update(data),
            HmacContext::Sha3_256(h) => h.update(data),
            HmacContext::Sha3_384(h) => h.update(data),
            HmacContext::Sha3_512(h) => h.update(data),
        }
    }

    /// Finalize and return the HMAC digest
    pub fn finalize(self) -> Vec<u8> {
        match self {
            HmacContext::Sha1(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha256(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha384(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha512(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Md5(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha3_256(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha3_384(h) => h.finalize().into_bytes().to_vec(),
            HmacContext::Sha3_512(h) => h.finalize().into_bytes().to_vec(),
        }
    }

    /// Get the output length for this HMAC algorithm
    pub fn output_len(&self) -> usize {
        match self {
            HmacContext::Sha1(_) => 20,
            HmacContext::Sha256(_) => 32,
            HmacContext::Sha384(_) => 48,
            HmacContext::Sha512(_) => 64,
            HmacContext::Md5(_) => 16,
            HmacContext::Sha3_256(_) => 32,
            HmacContext::Sha3_384(_) => 48,
            HmacContext::Sha3_512(_) => 64,
        }
    }
}

// ============== C API for Generic HMAC ==============

/// C API: Create HMAC context
/// Corresponds to: crypto.createHmac(algorithm, key)
/// @param algo Algorithm name (e.g. "sha256", "sha1", "md5", "sha3-256")
/// @param algo_len Length of algorithm name
/// @param key Secret key
/// @param key_len Length of key
/// @return Pointer to HmacContext, or NULL if unsupported algorithm
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_create(
    algo: *const u8,
    algo_len: usize,
    key: *const u8,
    key_len: usize,
) -> *mut HmacContext {
    if algo.is_null() {
        return std::ptr::null_mut();
    }
    if key.is_null() && key_len > 0 {
        return std::ptr::null_mut();
    }
    
    unsafe {
        let algo_slice = slice::from_raw_parts(algo, algo_len);
        let algo_str = match std::str::from_utf8(algo_slice) {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };
        let key_slice = if key.is_null() && key_len == 0 {
             &[]
        } else {
             slice::from_raw_parts(key, key_len) 
        };
        
        match HmacContext::new(algo_str, key_slice) {
            Some(ctx) => Box::into_raw(Box::new(ctx)),
            None => std::ptr::null_mut(),
        }
    }
}

/// C API: Update HMAC with data
/// Corresponds to: hmac.update(data)
/// @param ctx HMAC context
/// @param data Input data
/// @param data_len Length of data
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_update(
    ctx: *mut HmacContext,
    data: *const u8,
    data_len: usize,
) {
    if ctx.is_null() { return; }
    if data.is_null() && data_len > 0 { return; }
    
    unsafe {
        let hmac_ctx = &mut *ctx;
        let data_slice = if data.is_null() && data_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        hmac_ctx.update(data_slice);
    }
}

/// C API: Finalize HMAC and get digest
/// Corresponds to: hmac.digest()
/// @param ctx HMAC context (consumed after this call)
/// @param out Output buffer (must be large enough for the algorithm's output)
/// @return Length of digest written, or 0 on error
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_digest(
    ctx: *mut HmacContext,
    out: *mut u8,
) -> usize {
    if ctx.is_null() || out.is_null() {
        return 0;
    }
    
    unsafe {
        let hmac_ctx = Box::from_raw(ctx);
        let result = hmac_ctx.finalize();
        let out_slice = slice::from_raw_parts_mut(out, result.len());
        out_slice.copy_from_slice(&result);
        result.len()
    }
}

/// C API: Free HMAC context (use if not calling digest)
/// @param ctx HMAC context to free
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_free(ctx: *mut HmacContext) {
    if !ctx.is_null() {
        unsafe {
            let _ = Box::from_raw(ctx);
        }
    }
}

/// C API: Get output length for an HMAC algorithm
/// @param algo Algorithm name
/// @param algo_len Length of algorithm name
/// @return Output length in bytes, or 0 if unsupported
#[no_mangle]
pub extern "C" fn rn_crypto_hmac_output_len(
    algo: *const u8,
    algo_len: usize,
) -> usize {
    if algo.is_null() {
        return 0;
    }
    
    unsafe {
        let algo_slice = slice::from_raw_parts(algo, algo_len);
        let algo_str = match std::str::from_utf8(algo_slice) {
            Ok(s) => s.to_lowercase(),
            Err(_) => return 0,
        };
        
        match algo_str.as_str() {
            "sha1" => 20,
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            "md5" => 16,
            "sha3-256" => 32,
            "sha3-384" => 48,
            "sha3-512" => 64,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test HMAC-SHA256 against Node.js known result
    #[test]
    fn test_hmac_sha256_key_message() {
        let result = hmac_sha256(b"key", b"message");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "6e9ef29b75fffc5b7abae527d58fdadb2fe42e7219011976917343065f58ed4a"
        );
    }

    /// Test generic HMAC context API with SHA256
    #[test]
    fn test_hmac_context_sha256() {
        let mut ctx = HmacContext::new("sha256", b"key").unwrap();
        ctx.update(b"message");
        let result = ctx.finalize();
        assert_eq!(
            hex::encode(&result),
            "6e9ef29b75fffc5b7abae527d58fdadb2fe42e7219011976917343065f58ed4a"
        );
    }

    /// Test generic HMAC context API with SHA1
    #[test]
    fn test_hmac_context_sha1() {
        // Node.js: crypto.createHmac('sha1', 'key').update('message').digest('hex')
        // Result: '2088df74d5f2146b48146caf4965377e9d0be3a4'
        let mut ctx = HmacContext::new("sha1", b"key").unwrap();
        ctx.update(b"message");
        let result = ctx.finalize();
        assert_eq!(
            hex::encode(&result),
            "2088df74d5f2146b48146caf4965377e9d0be3a4"
        );
    }

    /// Test generic HMAC context API with MD5
    #[test]
    fn test_hmac_context_md5() {
        // Node.js: crypto.createHmac('md5', 'key').update('message').digest('hex')
        // Result: '4e4748e62b463521f6775fbf921234b5'
        let mut ctx = HmacContext::new("md5", b"key").unwrap();
        ctx.update(b"message");
        let result = ctx.finalize();
        assert_eq!(
            hex::encode(&result),
            "4e4748e62b463521f6775fbf921234b5"
        );
    }

    /// Test generic HMAC context API with SHA512
    #[test]
    fn test_hmac_context_sha512() {
        let mut ctx = HmacContext::new("sha512", b"key").unwrap();
        ctx.update(b"message");
        let result = ctx.finalize();
        assert_eq!(result.len(), 64);
    }

    /// Test generic HMAC context API with SHA3-256
    #[test]
    fn test_hmac_context_sha3_256() {
        let mut ctx = HmacContext::new("sha3-256", b"key").unwrap();
        ctx.update(b"message");
        let result = ctx.finalize();
        assert_eq!(result.len(), 32);
    }

    /// Test case insensitivity
    #[test]
    fn test_hmac_case_insensitive() {
        let ctx1 = HmacContext::new("SHA256", b"key").unwrap();
        let ctx2 = HmacContext::new("Sha256", b"key").unwrap();
        let ctx3 = HmacContext::new("sha256", b"key").unwrap();
        assert_eq!(ctx1.output_len(), ctx2.output_len());
        assert_eq!(ctx2.output_len(), ctx3.output_len());
    }

    /// Test unsupported algorithm returns None
    #[test]
    fn test_hmac_unsupported_algo() {
        let ctx = HmacContext::new("unsupported", b"key");
        assert!(ctx.is_none());
    }

    // RFC 4231 Test Cases preserved
    #[test]
    fn test_rfc4231_case1() {
        let key = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let data = b"Hi There";
        let result = hmac_sha256(&key, data);
        assert_eq!(
            hex::encode(result),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn test_rfc4231_case2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let result = hmac_sha256(key, data);
        assert_eq!(
            hex::encode(result),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
