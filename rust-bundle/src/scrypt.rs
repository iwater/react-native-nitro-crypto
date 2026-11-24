use scrypt::{scrypt, Params};
use std::slice;
use std::ptr;

#[no_mangle]
pub extern "C" fn rn_crypto_scrypt(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    n_val: u32,
    r_val: u32,
    p_val: u32,
    key_len: usize,
    out: *mut u8
) -> i32 {
    let password_slice = unsafe { slice::from_raw_parts(password, password_len) };
    let salt_slice = unsafe { slice::from_raw_parts(salt, salt_len) };
    
    // N must be power of 2, r * p < 2^30
    // log_n = log2(n)
    let log_n = (n_val as f64).log2().ceil() as u8;
    
    let params = match Params::new(log_n, r_val, p_val, key_len) {
        Ok(p) => p,
        Err(_) => return -1 // Invalid params
    };

    let mut output = vec![0u8; key_len];
    match scrypt(password_slice, salt_slice, &params, &mut output) {
        Ok(_) => {
            unsafe {
                ptr::copy_nonoverlapping(output.as_ptr(), out, key_len);
            }
            0 // Success
        },
        Err(_) => -2 // Scrypt error
    }
}
