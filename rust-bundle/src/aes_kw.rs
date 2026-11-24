use aes::{Aes128, Aes192, Aes256};
use aes_kw::Kek;
use generic_array::GenericArray;
use std::slice;

/// AES Key Wrap (RFC 3394)
///
/// Wraps a key using a key encryption key (KEK).
///
/// # Arguments
///
/// * `kek`: Key Encryption Key (must be 16, 24, or 32 bytes)
/// * `key_to_wrap`: The key data to wrap (must be a multiple of 8 bytes)
///
/// # Returns
///
/// * `Option<Vec<u8>>`: The wrapped key, or None if error
pub fn aes_kw_wrap(kek: &[u8], key_to_wrap: &[u8]) -> Option<Vec<u8>> {
    let kek_len = kek.len();
    if kek_len == 16 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes128>::new(key);
        return kek_struct.wrap_vec(key_to_wrap).ok();
    } else if kek_len == 24 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes192>::new(key);
        return kek_struct.wrap_vec(key_to_wrap).ok();
    } else if kek_len == 32 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes256>::new(key);
        return kek_struct.wrap_vec(key_to_wrap).ok();
    }
    None
}

/// AES Key Unwrap (RFC 3394)
///
/// Unwraps a key using a key encryption key (KEK).
///
/// # Arguments
///
/// * `kek`: Key Encryption Key
/// * `wrapped_key`: The wrapped key data
///
/// # Returns
///
/// * `Option<Vec<u8>>`: The unwrapped key, or None if integrity check fails
pub fn aes_kw_unwrap(kek: &[u8], wrapped_key: &[u8]) -> Option<Vec<u8>> {
    let kek_len = kek.len();
    if kek_len == 16 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes128>::new(key);
        return kek_struct.unwrap_vec(wrapped_key).ok();
    } else if kek_len == 24 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes192>::new(key);
        return kek_struct.unwrap_vec(wrapped_key).ok();
    } else if kek_len == 32 {
        let key = GenericArray::from_slice(kek);
        let kek_struct = Kek::<Aes256>::new(key);
        return kek_struct.unwrap_vec(wrapped_key).ok();
    }
    None
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kw_wrap(
    kek: *const u8,
    kek_len: usize,
    key: *const u8,
    key_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };

    match aes_kw_wrap(kek_slice, key_slice) {
        Some(wrapped) => {
            if !out.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(wrapped.as_ptr(), out, wrapped.len());
                }
            }
            wrapped.len() as i32
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kw_unwrap(
    kek: *const u8,
    kek_len: usize,
    wrapped: *const u8,
    wrapped_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let wrapped_slice = unsafe { slice::from_raw_parts(wrapped, wrapped_len) };

    match aes_kw_unwrap(kek_slice, wrapped_slice) {
        Some(unwrapped) => {
            if !out.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(unwrapped.as_ptr(), out, unwrapped.len());
                }
            }
            unwrapped.len() as i32
        }
        None => -1,
    }
}

// ==================== IV 感知的 RFC 3394 / RFC 5649 ====================
//
// ⚠️ 为什么不用上面的 `aes_kw::Kek`：node 的 `createCipheriv('aes128-wrap', key, iv)` 把 `iv`
//    **当作 RFC 3394 的初始 A 值**用 —— 换 IV 就换输出（实测 `iv=0…0` / `a6a6…` / `02…02`
//    三个输出互不相同）。而 crate 的 `Kek` 固定用 `A6A6A6A6A6A6A6A6`。
//    ⇒ **自定义 IV 只能自己实现**。默认 IV 下两者**逐字节相同**（实测同为
//      `1f50920545654cfffc245be0f074d4f6d9da6246f533b46f`）。
//    RFC 3394 §2.2.1 / RFC 5649 §4 的算法本身很短，判据见本文件单测（RFC 官方向量 + node 对照）。

/// AES 单块加密 —— KEK 长度决定用哪个 AES 变体（只有 3 种，逐块分发开销可忽略）。
fn kw_encrypt_block(kek: &[u8], block: &mut [u8; 16]) -> bool {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let b = GenericArray::from_mut_slice(block);
    match kek.len() {
        16 => { Aes128::new(GenericArray::from_slice(kek)).encrypt_block(b); true }
        24 => { Aes192::new(GenericArray::from_slice(kek)).encrypt_block(b); true }
        32 => { Aes256::new(GenericArray::from_slice(kek)).encrypt_block(b); true }
        _ => false,
    }
}

fn kw_decrypt_block(kek: &[u8], block: &mut [u8; 16]) -> bool {
    use aes::cipher::{BlockDecrypt, KeyInit};
    let b = GenericArray::from_mut_slice(block);
    match kek.len() {
        16 => { Aes128::new(GenericArray::from_slice(kek)).decrypt_block(b); true }
        24 => { Aes192::new(GenericArray::from_slice(kek)).decrypt_block(b); true }
        32 => { Aes256::new(GenericArray::from_slice(kek)).decrypt_block(b); true }
        _ => false,
    }
}

/// RFC 3394 的核心：把 `data`（8 的倍数、非空）用 `kek` 包装，**初始 A = `iv`**。
/// `n == 1` 在这里合法（RFC 5649 的 KWP 会用到）；RFC 3394 的 `n >= 2` 由调用方把关。
fn kw_wrap_with_iv(kek: &[u8], iv: &[u8; 8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 8 != 0 {
        return None;
    }
    let n = data.len() / 8;
    let mut a = *iv;
    let mut r = data.to_vec();
    for j in 0..6u64 {
        for i in 1..=n as u64 {
            let off = (i as usize - 1) * 8;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(&r[off..off + 8]);
            if !kw_encrypt_block(kek, &mut block) {
                return None;
            }
            a.copy_from_slice(&block[..8]);
            let t = (n as u64) * j + i;
            for (k, byte) in a.iter_mut().enumerate() {
                *byte ^= ((t >> (8 * (7 - k))) & 0xff) as u8;
            }
            r[off..off + 8].copy_from_slice(&block[8..]);
        }
    }
    let mut out = Vec::with_capacity(8 + r.len());
    out.extend_from_slice(&a);
    out.extend_from_slice(&r);
    Some(out)
}

/// RFC 3394 的反向核心。返回**还原出的 A** 与 `R`（**不校验 A**，由调用方按 3394 / 5649 各自核对）。
fn kw_unwrap_raw(kek: &[u8], wrapped: &[u8]) -> Option<([u8; 8], Vec<u8>)> {
    if wrapped.len() < 16 || wrapped.len() % 8 != 0 {
        return None;
    }
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r = wrapped[8..].to_vec();
    for j in (0..6u64).rev() {
        for i in (1..=n as u64).rev() {
            let t = (n as u64) * j + i;
            let mut a_x = a;
            for (k, byte) in a_x.iter_mut().enumerate() {
                *byte ^= ((t >> (8 * (7 - k))) & 0xff) as u8;
            }
            let off = (i as usize - 1) * 8;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a_x);
            block[8..].copy_from_slice(&r[off..off + 8]);
            if !kw_decrypt_block(kek, &mut block) {
                return None;
            }
            a.copy_from_slice(&block[..8]);
            r[off..off + 8].copy_from_slice(&block[8..]);
        }
    }
    Some((a, r))
}

/// RFC 3394（node 的 `aes*-wrap`）：**输入必须 ≥ 16 字节且是 8 的倍数**（`n >= 2`）。
pub fn aes_kw_wrap_iv(kek: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 16 || data.len() % 8 != 0 {
        return None;
    }
    let iv: [u8; 8] = iv.try_into().ok()?;
    kw_wrap_with_iv(kek, &iv, data)
}

/// RFC 3394 解包：还原出的 A 必须**等于 `iv`**（完整性检查）。
pub fn aes_kw_unwrap_iv(kek: &[u8], iv: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let iv: [u8; 8] = iv.try_into().ok()?;
    let (a, r) = kw_unwrap_raw(kek, wrapped)?;
    if a != iv {
        return None;
    }
    Some(r)
}

/// RFC 5649（node 的 `aes*-wrap-pad`）：`AIV = iv(4) || MLI(4)`，输入**任意非空长度**
/// （补零到 8 的倍数；`MLI` 是**补零前**的字节数）。
pub fn aes_kwp_wrap(kek: &[u8], iv4: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    let iv4: [u8; 4] = iv4.try_into().ok()?;
    let mut aiv = [0u8; 8];
    aiv[..4].copy_from_slice(&iv4);
    aiv[4..].copy_from_slice(&(data.len() as u32).to_be_bytes());
    let mut padded = data.to_vec();
    while padded.len() % 8 != 0 {
        padded.push(0);
    }
    kw_wrap_with_iv(kek, &aiv, &padded)
}

/// RFC 5649 解包：核对 `AIV` 前缀 == `iv`、`MLI` 合法、且**填充位全为 0**，再按 `MLI` 截断。
pub fn aes_kwp_unwrap(kek: &[u8], iv4: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let iv4: [u8; 4] = iv4.try_into().ok()?;
    let (a, r) = kw_unwrap_raw(kek, wrapped)?;
    if a[..4] != iv4 {
        return None;
    }
    let mli = u32::from_be_bytes([a[4], a[5], a[6], a[7]]) as usize;
    // RFC 5649 §3：MLI 必须落在 (8*(n-1), 8*n] 且 n >= 1
    if mli == 0 || mli > r.len() || r.len().saturating_sub(mli) >= 8 {
        return None;
    }
    if r[mli..].iter().any(|b| *b != 0) {
        return None; // 填充必须是 0
    }
    Some(r[..mli].to_vec())
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kw_wrap_iv(
    kek: *const u8,
    kek_len: usize,
    iv: *const u8,
    iv_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let iv_slice = unsafe { slice::from_raw_parts(iv, iv_len) };
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    match aes_kw_wrap_iv(kek_slice, iv_slice, data_slice) {
        Some(v) => {
            if !out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()); }
            }
            v.len() as i32
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kw_unwrap_iv(
    kek: *const u8,
    kek_len: usize,
    iv: *const u8,
    iv_len: usize,
    wrapped: *const u8,
    wrapped_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let iv_slice = unsafe { slice::from_raw_parts(iv, iv_len) };
    let wrapped_slice = unsafe { slice::from_raw_parts(wrapped, wrapped_len) };
    match aes_kw_unwrap_iv(kek_slice, iv_slice, wrapped_slice) {
        Some(v) => {
            if !out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()); }
            }
            v.len() as i32
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kwp_wrap(
    kek: *const u8,
    kek_len: usize,
    iv: *const u8,
    iv_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let iv_slice = unsafe { slice::from_raw_parts(iv, iv_len) };
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    match aes_kwp_wrap(kek_slice, iv_slice, data_slice) {
        Some(v) => {
            if !out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()); }
            }
            v.len() as i32
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_aes_kwp_unwrap(
    kek: *const u8,
    kek_len: usize,
    iv: *const u8,
    iv_len: usize,
    wrapped: *const u8,
    wrapped_len: usize,
    out: *mut u8,
) -> i32 {
    let kek_slice = unsafe { slice::from_raw_parts(kek, kek_len) };
    let iv_slice = unsafe { slice::from_raw_parts(iv, iv_len) };
    let wrapped_slice = unsafe { slice::from_raw_parts(wrapped, wrapped_len) };
    match aes_kwp_unwrap(kek_slice, iv_slice, wrapped_slice) {
        Some(v) => {
            if !out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()); }
            }
            v.len() as i32
        }
        None => -1,
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 3394 Test Vectors
    // https://www.rfc-editor.org/rfc/rfc3394

    /// RFC 3394 4.1 Wrap 128 bits of Key Data with a 128-bit KEK
    #[test]
    fn test_rfc3394_128_128() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let expected = hex::decode("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    /// RFC 3394 4.2 Wrap 128 bits of Key Data with a 192-bit KEK
    #[test]
    fn test_rfc3394_128_192() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F1011121314151617").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let expected = hex::decode("96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    /// RFC 3394 4.3 Wrap 128 bits of Key Data with a 256-bit KEK
    #[test]
    fn test_rfc3394_128_256() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let expected = hex::decode("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    /// RFC 3394 4.4 Wrap 192 bits of Key Data with a 192-bit KEK
    #[test]
    fn test_rfc3394_192_192() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F1011121314151617").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF0001020304050607").unwrap();
        let expected = hex::decode("031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    /// RFC 3394 4.5 Wrap 192 bits of Key Data with a 256-bit KEK
    #[test]
    fn test_rfc3394_192_256() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF0001020304050607").unwrap();
        let expected = hex::decode("A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    /// RFC 3394 4.6 Wrap 256 bits of Key Data with a 256-bit KEK
    #[test]
    fn test_rfc3394_256_256() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F").unwrap();
        let expected = hex::decode("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        
        let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);
    }

    // ============== Error Case Tests ==============

    #[test]
    fn test_unwrap_integrity_failure() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        
        let mut wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        // Corrupt the wrapped data
        wrapped[0] ^= 0xFF;
        
        let result = aes_kw_unwrap(&kek, &wrapped);
        assert!(result.is_none(), "Unwrap should fail with corrupted data");
    }

    #[test]
    fn test_unwrap_wrong_kek() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let wrong_kek = hex::decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        
        let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
        
        let result = aes_kw_unwrap(&wrong_kek, &wrapped);
        assert!(result.is_none(), "Unwrap should fail with wrong KEK");
    }

    #[test]
    fn test_invalid_kek_length() {
        let invalid_kek = vec![0u8; 15]; // Invalid: not 16, 24, or 32
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        
        let result = aes_kw_wrap(&invalid_kek, &key_data);
        assert!(result.is_none(), "Should reject invalid KEK length");
    }

    #[test]
    fn test_round_trip_various_sizes() {
        let kek = [0u8; 32];
        
        // Test various key sizes (must be multiple of 8 bytes)
        for size in [16, 24, 32, 40, 48, 64] {
            let key_data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let wrapped = aes_kw_wrap(&kek, &key_data).unwrap();
            assert_eq!(wrapped.len(), key_data.len() + 8); // Wrapped is 8 bytes longer
            
            let unwrapped = aes_kw_unwrap(&kek, &wrapped).unwrap();
            assert_eq!(unwrapped, key_data);
        }
    }

    // ============== IV 感知（RFC 3394 / RFC 5649）—— 本轮新增 ==============
    //
    // ⚠️ 判据是 **RFC 官方向量**，不是「自洽往返」—— 往返对「IV 根本没参与运算」也成立。

    /// RFC 3394 §4.1 的向量，走 **IV 感知**那条路径（默认 IV = A6A6A6A6A6A6A6A6）。
    #[test]
    fn kw_wrap_iv_matches_rfc3394_vector_and_uses_the_iv() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let iv = [0xA6u8; 8];

        let out = aes_kw_wrap_iv(&kek, &iv, &data).expect("wrap");
        assert_eq!(
            hex::encode_upper(&out),
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
            "IV 感知路径与 RFC 3394 向量不符"
        );
        assert_eq!(aes_kw_unwrap_iv(&kek, &iv, &out).unwrap(), data);

        // 换 IV ⇒ 输出必须变（node 就是把 iv 当初始 A 用）
        let other = aes_kw_wrap_iv(&kek, &[0u8; 8], &data).unwrap();
        assert_ne!(out, other, "换 IV 后输出没变 ⇒ IV 没参与运算");
        // 用错的 IV 解 ⇒ 必须失败（完整性检查）
        assert!(
            aes_kw_unwrap_iv(&kek, &[0u8; 8], &out).is_none(),
            "错的 IV 竟然解开了"
        );
    }

    /// 与既有 `aes_kw_wrap`（crate 的固定 IV）**逐字节一致** —— 保证新增路径没改默认行为。
    #[test]
    fn kw_wrap_iv_default_iv_equals_existing_impl() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let data =
            hex::decode("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF").unwrap();
        let iv = [0xA6u8; 8];
        assert_eq!(
            aes_kw_wrap_iv(&kek, &iv, &data).unwrap(),
            aes_kw_wrap(&kek, &data).unwrap()
        );
    }

    /// RFC 3394 要求 `n >= 2` ⇒ 输入 < 16 字节或不是 8 的倍数必须被拒。
    #[test]
    fn kw_wrap_iv_rejects_short_or_unaligned() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let iv = [0xA6u8; 8];
        for len in [0usize, 8, 15, 17, 23] {
            assert!(
                aes_kw_wrap_iv(&kek, &iv, &vec![7u8; len]).is_none(),
                "len={} 该被拒",
                len
            );
        }
        for len in [16usize, 24, 32] {
            assert!(
                aes_kw_wrap_iv(&kek, &iv, &vec![7u8; len]).is_some(),
                "len={} 该通过",
                len
            );
        }
    }

    /// RFC 5649 §6 的官方向量。
    #[test]
    fn kwp_matches_rfc5649_vector() {
        let kek = hex::decode("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8").unwrap();
        let data = hex::decode("c37b7e6492584340bed12207808941155068f738").unwrap();
        let iv4 = hex::decode("a65959a6").unwrap();

        let out = aes_kwp_wrap(&kek, &iv4, &data).expect("kwp wrap");
        assert_eq!(
            hex::encode(&out),
            "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"
        );
        assert_eq!(aes_kwp_unwrap(&kek, &iv4, &out).unwrap(), data);
    }

    /// RFC 5649 接受**任意非空长度**（补零），且往返要能还原原长。
    #[test]
    fn kwp_handles_arbitrary_lengths() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let iv4 = hex::decode("a65959a6").unwrap();
        for len in 1..=40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let wrapped = aes_kwp_wrap(&kek, &iv4, &data)
                .unwrap_or_else(|| panic!("len={} wrap 失败", len));
            assert_eq!(wrapped.len() % 8, 0, "len={} 的密文不是 8 的倍数", len);
            assert!(wrapped.len() >= 16, "len={} 的密文太短", len);
            assert_eq!(
                aes_kwp_unwrap(&kek, &iv4, &wrapped).unwrap(),
                data,
                "len={} 往返不一致",
                len
            );
        }
        assert!(aes_kwp_wrap(&kek, &iv4, &[]).is_none(), "空输入该被拒");
    }

    /// KWP 的完整性：换 IV / 篡改一个字节都必须解不开。
    #[test]
    fn kwp_rejects_wrong_iv_and_tampering() {
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let iv4 = hex::decode("a65959a6").unwrap();
        let data = hex::decode("c37b7e6492584340bed12207808941155068f738").unwrap();
        let wrapped = aes_kwp_wrap(&kek, &iv4, &data).unwrap();

        assert!(
            aes_kwp_unwrap(&kek, &hex::decode("00000000").unwrap(), &wrapped).is_none(),
            "错的 IV 竟然解开了"
        );
        let mut t = wrapped.clone();
        t[3] ^= 0xFF;
        assert!(aes_kwp_unwrap(&kek, &iv4, &t).is_none(), "篡改后竟然解开了");
    }
}
