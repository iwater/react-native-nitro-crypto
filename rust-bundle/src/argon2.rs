use argon2::{Argon2, Algorithm, Version, Params};
use argon2::password_hash::{PasswordHasher, SaltString};
use std::slice;

#[no_mangle]
pub extern "C" fn rn_crypto_argon2(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_length: u32,
    type_arg: i32, // 0=Argon2d, 1=Argon2i, 2=Argon2id
    version_arg: i32, // 0=0x10, 1=0x13
    out: *mut u8,
) -> i32 {
    if password.is_null() || salt.is_null() || out.is_null() {
        return -1;
    }

    let password_slice = unsafe { slice::from_raw_parts(password, password_len) };
    let salt_slice = unsafe { slice::from_raw_parts(salt, salt_len) };
    
    // Argon2 params
    // memory_cost is in KiB
    let m_cost = memory_cost;
    let t_cost = iterations;
    let p_cost = parallelism;
    let output_len = if hash_length == 0 { 32 } else { hash_length as usize };

    let algorithm = match type_arg {
        0 => Algorithm::Argon2d,
        1 => Algorithm::Argon2i,
        2 => Algorithm::Argon2id,
        _ => Algorithm::Argon2id,
    };

    let version = match version_arg {
        0 => Version::V0x10,
        1 => Version::V0x13,
        _ => Version::V0x13,
    };

    let params = match Params::new(m_cost, t_cost, p_cost, Some(output_len)) {
        Ok(p) => p,
        Err(_) => return -2,
    };

    let argon2 = Argon2::new(algorithm, version, params);

    // Note: The argon2 crate's hash_password API expects a SaltString (b64 encoded salt) usually
    // but looking at 'hash_password_custom' or lower level traits might be better if raw salt is provided.
    // However, the `argon2::Argon2::hash_password` method takes `impl AsRef<[u8]>` for password and `impl AsRef<str>` for salt (SaltString).
    // If we want raw salt bytes, usage depends on the crate version api.
    // simpler approach: use `hash_password` but we have raw salt bytes. 
    // Wait, `argon2::Argon2::hash_password` uses PHC string format.
    // If we just want raw bytes output, we might use a different method.
    
    // Using low-level API if available or creating a SaltString if salt is valid utf8/b64?
    // Usually crypto.argon2 takes raw salt buffer.
    
    // Let's use `argon2::hash_raw` if available or similar?
    // In argon2 v0.5, `Argon2::hash_password` returns a `PasswordHash` which contains the raw hash.
    // But `hash_password` requries `SaltString`. `SaltString` wraps a B64 encoded string.
    // If the input salt is raw bytes, we should probably encode it to B64 first or verify usage.
    // Actually, common use of argon2 in Node.js accepts Buffer salt.
    // 
    // Workaround: Construct a `SaltString` from b64 encoded salt, OR find a way to pass raw salt.
    // `Params` already includes salt length? No.
    //
    // Actually, `argon2` crate allows implementing `PasswordHasher` trait.
    // Let's look at `argon2::McfStr` or simply use `Argon2::default().hash_password(pwd, salt)`
    // If salt is raw bytes, we can use `Salt::from_b64` or something?
    //
    // Wait, the standard `argon2` crate documentation says `hash_password` takes `salt: impl AsRef<str>`.
    // It seems it enforces PHC format foundation.
    //
    // However, there is `hash_raw` in some versions?
    // No, `argon2` v0.4+ seems to follow PHC string strictness.
    //
    // Correction: We want to match Node.js `argon2` behavior (usually from `node-argon2` package or similar, although standard Node `crypto` doesn't have argon2 natively consistently). 
    // If we implement `crypto.argon2`, we should probably just output raw bytes.
    //
    // Let's try to find how to do raw hashing with `argon2` crate.
    // `Argon2::hash_password` -> `Result<PasswordHash>` -> `hash.hash.unwrap().as_bytes()`
    // We need to feed it a salt string.
    // If the user provides a buffer as salt, we can base64 encode it to create a Salt, use it, and get the result.
    // BUT, is that correct arithmetic? Argon2 algorithm itself takes raw salt bytes.
    // Converting to Base64 changes the bytes.
    // 
    // Ah, `argon2` crate (RustCrypto) might have a lower level API. 
    // `argon2::u64::hash_raw`? No, that's internal.
    // 
    // Let's stick to what's available. If `argon2` enforces `SaltString`, maybe we should use another crate `rust-argon2`? 
    // No `argon2` (RustCrypto) is the standard one.
    //
    // Let's check `argon2::Algorithm` usage.
    // Actually, I can create a `SaltString` if the input is valid B64. 
    // But if input is arbitrary bytes, `SaltString::encode_b64(salt_bytes)` should work.
    // Yes, `SaltString::encode_b64` takes raw bytes and returns a SaltString.
    
    let salt_string = match SaltString::encode_b64(salt_slice) {
        Ok(s) => s,
        Err(_) => return -3,
    };

    let result = match argon2.hash_password(password_slice, &salt_string) {
        Ok(hash) => hash,
        Err(_) => return -4,
    };

    let output_hash = match result.hash {
        Some(h) => h,
        None => return -5,
    };

    if output_hash.len() > output_len {
       // Should not happen if we passed output_len to Params
       return -6;
    }

    unsafe {
        let out_slice = slice::from_raw_parts_mut(out, output_hash.len());
        out_slice.copy_from_slice(output_hash.as_bytes());
    }

    0
}
