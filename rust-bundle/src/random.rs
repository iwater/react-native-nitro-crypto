//! Random bytes generation module
//! Corresponds to Node.js crypto.randomBytes

use rand::RngCore;
use std::slice;

/// Generate cryptographically secure random bytes
/// 
/// # Safety
/// Caller must ensure buf points to valid memory of at least `len` bytes
pub fn random_bytes(buf: &mut [u8]) {
    rand::thread_rng().fill_bytes(buf);
}

/// C API: Fill buffer with random bytes
/// 
/// Corresponds to Node.js: `crypto.randomBytes(size)`
#[no_mangle]
pub extern "C" fn rn_crypto_random_bytes(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    unsafe {
        let slice = slice::from_raw_parts_mut(buf, len);
        random_bytes(slice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_bytes_length() {
        let mut buf = [0u8; 32];
        random_bytes(&mut buf);
        // Random bytes should not all be zero (extremely unlikely)
        assert!(buf.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_random_bytes_different_each_call() {
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        random_bytes(&mut buf1);
        random_bytes(&mut buf2);
        // Two random buffers should be different
        assert_ne!(buf1, buf2);
    }
}
