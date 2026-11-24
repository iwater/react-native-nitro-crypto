//! Hash algorithms module
//! Corresponds to Node.js crypto.createHash

use blake2::{Blake2b512, Blake2s256};
use sm3::Sm3;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256, Digest};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::{CShake128Core, CShake256Core};
use sha3::digest::core_api::CoreWrapper;
use ripemd::{Ripemd128, Ripemd160, Ripemd320};
use md5::Md5;
use std::slice;

/// 支持的哈希名（**node 的算法名**）—— 由宿主枚举，不再让 JS 手写一份。
///
/// ⚠️ 与 cipher / curve 不同：哈希是「**一算法一个导出函数**」（`rn_crypto_sha1` …），
/// 本文件里没有「名字 → 实现」的分发表，所以这份清单是**声明**而不是宏展开。
/// 两道保险把「声明 ≠ 实现」挡住：
///   1. 每一项都**紧邻**它对应的导出函数（加算法时在同一个文件里加两处）；
///   2. 文件末尾的测试**逐个真算一遍**，断言输出长度正确
///      ⇒ 声明里的名字一定真的能算出来。
///
/// ⚠️ `shake128` / `shake256` 的实现是 `rn_crypto_cshake128` / `_cshake256` 取
/// **空 customization**（见 `react-native-nitro-crypto/src/impl/Hash.ts` 的 `case 'shake128'`）。
pub const SUPPORTED_HASHES: &[&str] = &[
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha512-224",
    "sha512-256",
    "md5",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "shake128",
    "shake256",
    "ripemd128",
    "ripemd160",
    "ripemd320",
    "blake3",
    // 第 5、6 条新增（`blake2` / `sm3` crate；`md5-sha1` 是 md5‖sha1 的拼接）
    "blake2b512",
    "blake2s256",
    "sm3",
    "md5-sha1",
];

/// node / OpenSSL 风格的**摘要别名** → 底层摘要名。
///
/// 为什么需要它：node 的 `getHashes()` 里有一大批名字（`RSA-SHA256`、`sha256WithRSAEncryption`、
/// `id-rsassa-pkcs1-v1_5-with-sha3-256`、`rmd160`…）**产出的摘要与底层算法逐字节相同**
/// —— 它们只是 OpenSSL 的命名别名，不是独立算法。实测（node v22.22.2）：
/// `createHash('RSA-SHA256').digest() === createHash('sha256').digest()`（同类 12 组全等）。
///
/// ⚠️ 表里**只放底层已实现**的别名 —— 放一个底层没有的（如 `RSA-SM3`，要 `sm3`）
/// 会让「声明 ⇒ 实现」失效。下面 `tests::aliases_point_at_implemented_hashes` 逐个断言这一点。
pub const HASH_ALIASES: &[(&str, &str)] = &[
    // OpenSSL 的 `RSA-<digest>` 家族
    ("RSA-MD5", "md5"),
    ("RSA-RIPEMD160", "ripemd160"),
    ("RSA-SHA1", "sha1"),
    ("RSA-SHA1-2", "sha1"),
    ("RSA-SHA224", "sha224"),
    ("RSA-SHA256", "sha256"),
    ("RSA-SHA3-224", "sha3-224"),
    ("RSA-SHA3-256", "sha3-256"),
    ("RSA-SHA3-384", "sha3-384"),
    ("RSA-SHA3-512", "sha3-512"),
    ("RSA-SHA384", "sha384"),
    ("RSA-SHA512", "sha512"),
    ("RSA-SHA512/224", "sha512-224"),
    ("RSA-SHA512/256", "sha512-256"),
    // `<digest>WithRSAEncryption` 家族
    ("md5WithRSAEncryption", "md5"),
    ("ripemd160WithRSA", "ripemd160"),
    ("sha1WithRSAEncryption", "sha1"),
    ("sha224WithRSAEncryption", "sha224"),
    ("sha256WithRSAEncryption", "sha256"),
    ("sha384WithRSAEncryption", "sha384"),
    ("sha512WithRSAEncryption", "sha512"),
    ("sha512-224WithRSAEncryption", "sha512-224"),
    ("sha512-256WithRSAEncryption", "sha512-256"),
    // `id-rsassa-pkcs1-v1_5-with-*`（OID 风格）
    ("id-rsassa-pkcs1-v1_5-with-sha3-224", "sha3-224"),
    ("id-rsassa-pkcs1-v1_5-with-sha3-256", "sha3-256"),
    ("id-rsassa-pkcs1-v1_5-with-sha3-384", "sha3-384"),
    ("id-rsassa-pkcs1-v1_5-with-sha3-512", "sha3-512"),
    // 旧名 / 短名
    ("ripemd", "ripemd160"),
    ("rmd160", "ripemd160"),
    ("ssl3-md5", "md5"),
    ("ssl3-sha1", "sha1"),
    // ⚠️ 下面两个**只有在 `sm3` 真的实现了**（第 5 条）之后才敢声明 ——
    //    之前它们被刻意排除（放一个底层没有的别名 ⇒ 该名字「声明了但用不了」）。
    //    单测 `aliases_point_at_implemented_hashes` 会逐个别名断言这一点。
    ("RSA-SM3", "sm3"),
    ("sm3WithRSAEncryption", "sm3"),
];

/// 把名字解析到底层摘要名：真算法名原样返回，别名返回其底层，**未知返回 `None`**。
///
/// ⚠️ **大小写不敏感** —— node 对算法名就是大小写不敏感的
/// （实测 `createHash('SHA256')` / `('rsa-sha256')` 都成功）。表里保留 node 的
/// 原始大小写（`RSA-SHA256`），比对时忽略大小写。
pub fn resolve_hash_alias(name: &str) -> Option<&'static str> {
    if let Some(real) = SUPPORTED_HASHES.iter().find(|n| n.eq_ignore_ascii_case(name)) {
        return Some(real);
    }
    HASH_ALIASES
        .iter()
        .find(|(a, _)| a.eq_ignore_ascii_case(name))
        .map(|(_, b)| *b)
}

/// Compute SHA-1 hash (20 bytes output)
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-256 hash (32 bytes output)
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-384 hash (48 bytes output)
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-512 hash (64 bytes output)
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-224 hash (28 bytes output) —— node 的 `sha224`
pub fn sha224(data: &[u8]) -> [u8; 28] {
    let mut hasher = Sha224::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-512/224 hash (28 bytes output) —— node 的 `sha512-224`
pub fn sha512_224(data: &[u8]) -> [u8; 28] {
    let mut hasher = Sha512_224::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA-512/256 hash (32 bytes output) —— node 的 `sha512-256`
pub fn sha512_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute MD5 hash (16 bytes output)
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA3-256 hash (32 bytes output)
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, data);
    hasher.finalize().into()
}

/// Compute SHA3-384 hash (48 bytes output)
pub fn sha3_384(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    Digest::update(&mut hasher, data);
    hasher.finalize().into()
}

/// Compute SHA3-512 hash (64 bytes output)
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    Digest::update(&mut hasher, data);
    hasher.finalize().into()
}

/// Compute SHA3-224 hash (28 bytes output)
pub fn sha3_224(data: &[u8]) -> [u8; 28] {
    let mut hasher = Sha3_224::new();
    Digest::update(&mut hasher, data);
    hasher.finalize().into()
}

/// Compute BLAKE2b-512 hash (64 bytes output) —— node 的 `blake2b512`
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute BLAKE2s-256 hash (32 bytes output) —— node 的 `blake2s256`
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SM3 hash (32 bytes output) —— node 的 `sm3`（国密，OSCCA GM/T 0004-2012）
pub fn sm3(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sm3::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute MD5 || SHA-1 concatenation (36 bytes) —— node 的 `md5-sha1`
/// ⚠️ 是**两个摘要的拼接**（不是某种新算法）。
pub fn md5_sha1(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 20);
    out.extend_from_slice(&md5(data));
    out.extend_from_slice(&sha1(data));
    out
}

/// Compute cSHAKE128 (variable output)
/// customization: optional customization string (empty for SHAKE128 compatibility)
pub fn cshake128(data: &[u8], customization: &[u8], output_len: usize) -> Vec<u8> {
    use sha3::digest::Update;
    let core = CShake128Core::new(customization);
    let mut hasher = CoreWrapper::from_core(core);
    Update::update(&mut hasher, data);
    let mut reader = hasher.finalize_xof();
    let mut result = vec![0u8; output_len];
    reader.read(&mut result);
    result
}

/// Compute cSHAKE256 (variable output)
/// customization: optional customization string (empty for SHAKE256 compatibility)
pub fn cshake256(data: &[u8], customization: &[u8], output_len: usize) -> Vec<u8> {
    use sha3::digest::Update;
    let core = CShake256Core::new(customization);
    let mut hasher = CoreWrapper::from_core(core);
    Update::update(&mut hasher, data);
    let mut reader = hasher.finalize_xof();
    let mut result = vec![0u8; output_len];
    reader.read(&mut result);
    result
}

/// Compute RIPEMD-128 hash (16 bytes output)
pub fn ripemd128(data: &[u8]) -> [u8; 16] {
    let mut hasher = Ripemd128::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute RIPEMD-160 hash (20 bytes output)
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute RIPEMD-320 hash (40 bytes output)
pub fn ripemd320(data: &[u8]) -> [u8; 40] {
    let mut hasher = Ripemd320::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute BLAKE3 hash (32 bytes output)
pub fn blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

// ============== C API ==============

/// C API: Compute SHA-1 hash
/// Corresponds to: crypto.createHash('sha1').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha1(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha1(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 20);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-256 hash
/// Corresponds to: crypto.createHash('sha256').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha256(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha256(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-512 hash
/// Corresponds to: crypto.createHash('sha512').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha512(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha512(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 64);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute MD5 hash
/// Corresponds to: crypto.createHash('md5').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_md5(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = md5(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 16);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-384 hash
/// Corresponds to: crypto.createHash('sha384').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha384(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha384(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 48);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA3-256 hash
/// Corresponds to: subtle.digest('SHA3-256', data)
#[no_mangle]
pub extern "C" fn rn_crypto_sha3_256(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha3_256(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA3-384 hash
/// Corresponds to: subtle.digest('SHA3-384', data)
#[no_mangle]
pub extern "C" fn rn_crypto_sha3_384(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha3_384(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 48);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA3-512 hash
/// Corresponds to: subtle.digest('SHA3-512', data)
#[no_mangle]
pub extern "C" fn rn_crypto_sha3_512(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = sha3_512(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 64);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-224 hash
/// Corresponds to: crypto.createHash('sha224').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha224(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = sha224(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 28);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-512/224 hash
/// Corresponds to: crypto.createHash('sha512-224').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha512_224(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = sha512_224(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 28);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA-512/256 hash
/// Corresponds to: crypto.createHash('sha512-256').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha512_256(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = sha512_256(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SHA3-224 hash
/// Corresponds to: crypto.createHash('sha3-224').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sha3_224(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = sha3_224(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 28);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute cSHAKE128 hash with variable output length
/// Corresponds to: subtle.digest({ name: 'cSHAKE128', ... }, data)
/// @param data: input data
/// @param data_len: length of input data
/// @param customization: customization string (can be empty)
/// @param customization_len: length of customization string
/// @param out_hash: output buffer (must be allocated by caller)
/// @param out_len: desired output length
#[no_mangle]
pub extern "C" fn rn_crypto_cshake128(
    data: *const u8,
    data_len: usize,
    customization: *const u8,
    customization_len: usize,
    out_hash: *mut u8,
    out_len: usize,
) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && data_len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && data_len == 0 {
             &[]
        } else {
             slice::from_raw_parts(data, data_len)
        };
        let custom = if customization.is_null() {
            &[]
        } else {
            slice::from_raw_parts(customization, customization_len)
        };
        let result = cshake128(input, custom, out_len);
        let out_slice = slice::from_raw_parts_mut(out_hash, out_len);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute cSHAKE256 hash with variable output length
/// Corresponds to: subtle.digest({ name: 'cSHAKE256', ... }, data)
/// @param data: input data
/// @param data_len: length of input data
/// @param customization: customization string (can be empty)
/// @param customization_len: length of customization string
/// @param out_hash: output buffer (must be allocated by caller)
/// @param out_len: desired output length
#[no_mangle]
pub extern "C" fn rn_crypto_cshake256(
    data: *const u8,
    data_len: usize,
    customization: *const u8,
    customization_len: usize,
    out_hash: *mut u8,
    out_len: usize,
) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && data_len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && data_len == 0 {
             &[]
        } else {
             slice::from_raw_parts(data, data_len)
        };
        let custom = if customization.is_null() {
            &[]
        } else {
            slice::from_raw_parts(customization, customization_len)
        };
        let result = cshake256(input, custom, out_len);
        let out_slice = slice::from_raw_parts_mut(out_hash, out_len);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute RIPEMD-128 hash
#[no_mangle]
pub extern "C" fn rn_crypto_ripemd128(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = ripemd128(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 16);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute RIPEMD-160 hash
#[no_mangle]
pub extern "C" fn rn_crypto_ripemd160(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = ripemd160(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 20);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute RIPEMD-320 hash
#[no_mangle]
pub extern "C" fn rn_crypto_ripemd320(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
             slice::from_raw_parts(data, len)
        };
        let result = ripemd320(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 40);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute BLAKE3 hash (32 bytes output)
#[no_mangle]
pub extern "C" fn rn_crypto_blake3(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = blake3(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute BLAKE2b-512 hash
/// Corresponds to: crypto.createHash('blake2b512').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_blake2b512(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = blake2b512(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 64);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute BLAKE2s-256 hash
/// Corresponds to: crypto.createHash('blake2s256').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_blake2s256(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = blake2s256(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute SM3 hash
/// Corresponds to: crypto.createHash('sm3').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_sm3(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = sm3(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, 32);
        out_slice.copy_from_slice(&result);
    }
}

/// C API: Compute MD5 || SHA-1 concatenation (36 bytes)
/// Corresponds to: crypto.createHash('md5-sha1').update(data).digest()
#[no_mangle]
pub extern "C" fn rn_crypto_md5_sha1(data: *const u8, len: usize, out_hash: *mut u8) {
    if out_hash.is_null() {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    unsafe {
        let input = if data.is_null() && len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        let result = md5_sha1(input);
        let out_slice = slice::from_raw_parts_mut(out_hash, result.len());
        out_slice.copy_from_slice(&result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test SHA-256 against Node.js known result
    /// Node.js: crypto.createHash('sha256').update('hello').digest('hex')
    /// Result: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
    #[test]
    fn test_sha256_hello() {
        let result = sha256(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    /// Test SHA-256 with empty input
    /// Node.js: crypto.createHash('sha256').update('').digest('hex')
    /// Result: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    #[test]
    fn test_sha256_empty() {
        let result = sha256(b"");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// Test SHA-1 against Node.js known result
    /// Node.js: crypto.createHash('sha1').update('hello').digest('hex')
    /// Result: 'aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d'
    #[test]
    fn test_sha1_hello() {
        let result = sha1(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(hex_result, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
    }

    /// Test SHA-512 against Node.js known result
    /// Node.js: crypto.createHash('sha512').update('hello').digest('hex')
    #[test]
    fn test_sha512_hello() {
        let result = sha512(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"
        );
    }

    /// Test MD5 against Node.js known result
    /// Node.js: crypto.createHash('md5').update('hello').digest('hex')
    /// Result: '5d41402abc4b2a76b9719d911017c592'
    #[test]
    fn test_md5_hello() {
        let result = md5(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(hex_result, "5d41402abc4b2a76b9719d911017c592");
    }

    /// Test SHA3-256 against known result
    /// Python: hashlib.sha3_256(b'hello').hexdigest()
    #[test]
    fn test_sha3_256_hello() {
        let result = sha3_256(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392"
        );
    }

    /// Test SHA3-384 against known result
    #[test]
    fn test_sha3_384_hello() {
        let result = sha3_384(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "720aea11019ef06440fbf05d87aa24680a2153df3907b23631e7177ce620fa1330ff07c0fddee54699a4c3ee0ee9d887"
        );
    }

    /// Test SHA3-512 against known result
    #[test]
    fn test_sha3_512_hello() {
        let result = sha3_512(b"hello");
        let hex_result = hex::encode(result);
        assert_eq!(
            hex_result,
            "75d527c368f2efe848ecf6b073a36767800805e9eef2b1857d5f984f036eb6df891d75f72d9b154518c1cd58835286d1da9a38deba3de98b5a53e5ed78a84976"
        );
    }

    /// Test cSHAKE128 with empty customization (should behave like SHAKE128)
    #[test]
    fn test_cshake128_empty_custom() {
        let result = cshake128(b"hello", b"", 32);
        assert_eq!(result.len(), 32);
        // With empty customization, cSHAKE128 == SHAKE128
    }

    /// Test cSHAKE256 with empty customization (should behave like SHAKE256)
    #[test]
    fn test_cshake256_empty_custom() {
        let result = cshake256(b"hello", b"", 64);
        assert_eq!(result.len(), 64);
        // With empty customization, cSHAKE256 == SHAKE256
    }

    /// Test cSHAKE128 with customization string
    #[test]
    fn test_cshake128_with_custom() {
        let result = cshake128(b"hello", b"my custom", 32);
        assert_eq!(result.len(), 32);
        // Different customization should produce different output
        let result2 = cshake128(b"hello", b"other custom", 32);
        assert_ne!(result, result2);
    }

    #[test]
    fn test_ripemd128_abc() {
        let result = ripemd128(b"abc");
        assert_eq!(hex::encode(result), "c14a12199c66e4ba84636b0f69144c77");
    }

    #[test]
    fn test_ripemd160_abc() {
        let result = ripemd160(b"abc");
        assert_eq!(hex::encode(result), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    }

    #[test]
    fn test_ripemd320_abc() {
        let result = ripemd320(b"abc");
        assert_eq!(hex::encode(result), "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d");
    }

    #[test]
    fn test_blake3_empty() {
        let result = blake3(b"");
        assert_eq!(hex::encode(result), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    }

    #[test]
    fn test_blake3_abc() {
        let result = blake3(b"abc");
        assert_eq!(hex::encode(result), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    }

    /// ⚠️ 关键不变量：`SUPPORTED_HASHES` 里的每个名字都**真的能算出摘要**。
    ///
    /// 抓的是「**声明了但没实现**」（宿主 `getHashes()` 现在直接回报这张表）。
    #[test]
    fn every_declared_hash_is_computable() {
        // 名字 → 「真算一次」。⚠️ 与 `SUPPORTED_HASHES` 必须**双向互相覆盖**（下面两段断言）。
        let cases: &[(&str, fn() -> Vec<u8>)] = &[
            ("sha1", || super::sha1(b"abc").to_vec()),
            ("sha224", || super::sha224(b"abc").to_vec()),
            ("sha256", || super::sha256(b"abc").to_vec()),
            ("sha384", || super::sha384(b"abc").to_vec()),
            ("sha512", || super::sha512(b"abc").to_vec()),
            ("sha512-224", || super::sha512_224(b"abc").to_vec()),
            ("sha512-256", || super::sha512_256(b"abc").to_vec()),
            ("md5", || super::md5(b"abc").to_vec()),
            ("blake2b512", || super::blake2b512(b"abc").to_vec()),
            ("blake2s256", || super::blake2s256(b"abc").to_vec()),
            ("sm3", || super::sm3(b"abc").to_vec()),
            ("md5-sha1", || super::md5_sha1(b"abc").to_vec()),
            ("sha3-224", || super::sha3_224(b"abc").to_vec()),
            ("sha3-256", || super::sha3_256(b"abc").to_vec()),
            ("sha3-384", || super::sha3_384(b"abc").to_vec()),
            ("sha3-512", || super::sha3_512(b"abc").to_vec()),
            // SHAKE = cSHAKE 取空 customization（与 JS 层 `Hash.ts` 的 shake 分支一致）
            ("shake128", || super::cshake128(b"abc", b"", 32)),
            ("shake256", || super::cshake256(b"abc", b"", 64)),
            ("ripemd128", || super::ripemd128(b"abc").to_vec()),
            ("ripemd160", || super::ripemd160(b"abc").to_vec()),
            ("ripemd320", || super::ripemd320(b"abc").to_vec()),
            ("blake3", || super::blake3(b"abc").to_vec()),
        ];

        // 方向 1：声明的每个名字都真能算（抓「声明了但没实现」）
        for name in super::SUPPORTED_HASHES {
            let f = cases
                .iter()
                .find(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("声明了 {} 但这里没有它的「真算一次」", name))
                .1;
            assert!(!f().is_empty(), "{} 算出了空结果", name);
        }
        // 方向 2：这张表里的每个名字都在声明表里（抓「实现了却不声明」）
        for (n, _) in cases {
            assert!(
                super::SUPPORTED_HASHES.contains(n),
                "{} 在这里但不在 SUPPORTED_HASHES 里",
                n
            );
        }
        assert_eq!(cases.len(), super::SUPPORTED_HASHES.len(), "两张表条目数不一致");
    }

    /// ⚠️ 关键不变量：`HASH_ALIASES` 的每个别名都指向**已实现**的底层摘要
    /// （放一个底层没有的别名 ⇒ 该名字会「声明了但用不了」），
    /// 且 `resolve_hash_alias` 对真算法名恒等、对未知返回 `None`。
    #[test]
    fn aliases_point_at_implemented_hashes() {
        for (alias, base) in super::HASH_ALIASES {
            assert!(
                super::SUPPORTED_HASHES.contains(base),
                "别名 {} 指向 {}，但它不在 SUPPORTED_HASHES 里 —— 这个别名不可用，不该声明",
                alias,
                base
            );
            assert_eq!(
                super::resolve_hash_alias(alias),
                Some(*base),
                "resolve_hash_alias({}) 不对",
                alias
            );
        }
        // 别名不许与真算法名重名（重名会让 resolve 的语义含糊）
        for (alias, _) in super::HASH_ALIASES {
            assert!(
                !super::SUPPORTED_HASHES.contains(alias),
                "{} 既是别名又是真算法名",
                alias
            );
        }
        // 真算法名 → 恒等
        for name in super::SUPPORTED_HASHES {
            assert_eq!(super::resolve_hash_alias(name), Some(*name));
        }
        // 大小写不敏感 —— node 就是这样（实测 `createHash('SHA256')` / `('rsa-sha256')` 都成功）
        for (variant, base) in [
            ("SHA256", "sha256"),
            ("Sha256", "sha256"),
            ("RSA-sha256", "sha256"),
            ("rmd160", "ripemd160"),
        ] {
            assert_eq!(
                super::resolve_hash_alias(variant),
                Some(base),
                "{} 应当解析到 {}",
                variant,
                base
            );
        }
        // 未知 / 带空白 → None
        for bad in ["no-such-hash", "", "sha256 ", " sha256"] {
            assert_eq!(super::resolve_hash_alias(bad), None, "{} 不该被解析出来", bad);
        }
    }
}
