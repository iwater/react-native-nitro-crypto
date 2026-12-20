use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use std::slice;

/// Extended Argon2 KDF matching Node.js 24.7+ `crypto.argon2` / `crypto.argon2Sync`.
/// Uses raw byte inputs/outputs (`hash_password_into`) and supports optional `secret` and `associated_data`.
#[no_mangle]
pub extern "C" fn rn_crypto_argon2_ex(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    secret: *const u8,
    secret_len: usize,
    associated_data: *const u8,
    associated_data_len: usize,
    iterations: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_length: u32,
    type_arg: i32,    // 0=Argon2d, 1=Argon2i, 2=Argon2id
    version_arg: i32, // 0=0x10, 1=0x13
    out: *mut u8,
) -> i32 {
    if out.is_null()
        || (password_len > 0 && password.is_null())
        || (salt_len > 0 && salt.is_null())
        || (secret_len > 0 && secret.is_null())
        || (associated_data_len > 0 && associated_data.is_null())
    {
        return -1;
    }

    let password_slice: &[u8] = if password_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(password, password_len) }
    };
    let salt_slice: &[u8] = if salt_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(salt, salt_len) }
    };
    let secret_slice: &[u8] = if secret_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(secret, secret_len) }
    };
    let ad_slice: &[u8] = if associated_data_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(associated_data, associated_data_len) }
    };

    let output_len = if hash_length == 0 {
        32
    } else {
        hash_length as usize
    };

    let algorithm = match type_arg {
        0 => Algorithm::Argon2d,
        1 => Algorithm::Argon2i,
        2 => Algorithm::Argon2id,
        _ => return -2,
    };

    let version = match version_arg {
        0 | 0x10 => Version::V0x10,
        1 | 0x13 => Version::V0x13,
        _ => return -2,
    };

    let mut builder = ParamsBuilder::new();
    builder.m_cost(memory_cost);
    builder.t_cost(iterations);
    builder.p_cost(parallelism);
    builder.output_len(output_len);
    if !ad_slice.is_empty() {
        let ad = match AssociatedData::new(ad_slice) {
            Ok(d) => d,
            Err(_) => return -7,
        };
        builder.data(ad);
    }

    let params = match builder.build() {
        Ok(p) => p,
        Err(_) => return -2,
    };

    let argon2 = if !secret_slice.is_empty() {
        match Argon2::new_with_secret(secret_slice, algorithm, version, params) {
            Ok(a) => a,
            Err(_) => return -8,
        }
    } else {
        Argon2::new(algorithm, version, params)
    };

    let out_slice = unsafe { slice::from_raw_parts_mut(out, output_len) };
    if argon2
        .hash_password_into(password_slice, salt_slice, out_slice)
        .is_err()
    {
        return -4;
    }

    0
}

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
    type_arg: i32,    // 0=Argon2d, 1=Argon2i, 2=Argon2id
    version_arg: i32, // 0=0x10, 1=0x13
    out: *mut u8,
) -> i32 {
    rn_crypto_argon2_ex(
        password,
        password_len,
        salt,
        salt_len,
        std::ptr::null(),
        0,
        std::ptr::null(),
        0,
        iterations,
        memory_cost,
        parallelism,
        hash_length,
        type_arg,
        version_arg,
        out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_matches_node24() {
        // Node.js v24.19.0 reference vector:
        // crypto.argon2Sync("argon2id", { message: "password", nonce: Buffer.from("saltsalt"), parallelism: 4, tagLength: 32, memory: 65536, passes: 3 })
        let pwd = b"password";
        let salt = b"saltsalt";
        let mut out = [0u8; 32];
        let rc = rn_crypto_argon2(
            pwd.as_ptr(),
            pwd.len(),
            salt.as_ptr(),
            salt.len(),
            3,
            65536,
            4,
            32,
            2,
            1,
            out.as_mut_ptr(),
        );
        assert_eq!(rc, 0);
        assert_eq!(
            hex::encode(out),
            "b630eb3285483625a6804908c61b60f924ff132097c69920cf43d7fdf8faa18b"
        );
    }

    #[test]
    fn test_argon2id_secret_and_ad_matches_node24() {
        // Node.js v24.19.0 reference vector with secret="mysecret", associatedData="mydata"
        let pwd = b"password";
        let salt = b"saltsalt";
        let secret = b"mysecret";
        let ad = b"mydata";
        let mut out = [0u8; 32];
        let rc = rn_crypto_argon2_ex(
            pwd.as_ptr(),
            pwd.len(),
            salt.as_ptr(),
            salt.len(),
            secret.as_ptr(),
            secret.len(),
            ad.as_ptr(),
            ad.len(),
            2,
            1024,
            2,
            32,
            2,
            1,
            out.as_mut_ptr(),
        );
        assert_eq!(rc, 0);
        assert_eq!(
            hex::encode(out),
            "e5f343c20809c31b817914b0c7d14231034b16b42315ab1f286da1a974bf1187"
        );
    }

    #[test]
    fn test_argon2i_and_argon2d_match_node24() {
        let pwd = b"password";
        let salt = b"saltsalt";
        let mut out_i = [0u8; 16];
        assert_eq!(
            rn_crypto_argon2(
                pwd.as_ptr(),
                pwd.len(),
                salt.as_ptr(),
                salt.len(),
                1,
                1024,
                1,
                16,
                1,
                1,
                out_i.as_mut_ptr(),
            ),
            0
        );
        assert_eq!(hex::encode(out_i), "53820fc7b071dc495337d38093e8b940");

        let mut out_d = [0u8; 16];
        assert_eq!(
            rn_crypto_argon2(
                pwd.as_ptr(),
                pwd.len(),
                salt.as_ptr(),
                salt.len(),
                1,
                1024,
                1,
                16,
                0,
                1,
                out_d.as_mut_ptr(),
            ),
            0
        );
        assert_eq!(hex::encode(out_d), "a723797d6dfc18e17bee5a5fb2cd6d3c");
    }
}
