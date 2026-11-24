//! 能力枚举 FFI —— 把「本库支持哪些哈希 / cipher / 曲线」**从原生侧交给宿主**。
//!
//! 为什么需要它：这三张表原先由 JS 层**手写**（`react-native-nitro-crypto/src/index.ts`
//! 的 `getHashes()` / `getCiphers()` / `getCurves()`），于是与实现**两个方向都不一致**
//! —— 声明了没实现的（`aes-*-ecb`）、漏掉实现了的（`sha3-*` / `shake*` / `aes-*-ctr`）。
//!
//! 现在声明表与分发**同源**：
//!   · `cipher::SUPPORTED_CIPHERS` —— 与 `mode_from_name` 的 match 由**同一个宏**展开
//!   · `keygen::SUPPORTED_CURVES`  —— 与 `ec_keypair_der` 的 match 由**同一个宏**展开
//!   · `hash::SUPPORTED_HASHES`    —— 哈希是「一算法一个导出函数」，没有名字分发，
//!     所以它是一份**声明**；由 `hash.rs` 末尾的测试逐个真算一遍来保证「声明即可用」
//!
//! 约定与其它 FFI 一致：**调用方给缓冲区，返回写入长度**（`-1` = 越界 / 参数错）。

use std::slice;

/// 把名字写进调用方的缓冲区，返回写入的字节数（不含 NUL）；`-1` = 缓冲区不够或指针为空。
fn write_name(name: &str, out: *mut u8, out_len: usize) -> i32 {
    let bytes = name.as_bytes();
    if out.is_null() || bytes.len() > out_len {
        return -1;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len() as i32
}

/// 为一个静态名字表生成 `..._count()` 与 `..._name(index, out, out_len)` 两个导出。
macro_rules! list_ffi {
    ($count:ident, $name:ident, $list:expr, $doc:literal) => {
        #[doc = concat!($doc, " —— 个数。")]
        #[no_mangle]
        pub extern "C" fn $count() -> i32 {
            $list.len() as i32
        }

        #[doc = concat!($doc, " —— 第 `index` 个名字写进 `out`，返回字节数；-1 = 越界/缓冲区不够。")]
        #[no_mangle]
        pub extern "C" fn $name(index: i32, out: *mut u8, out_len: usize) -> i32 {
            if index < 0 {
                return -1;
            }
            match $list.get(index as usize) {
                Some(n) => write_name(n, out, out_len),
                None => -1,
            }
        }
    };
}

// ⚠️ 哈希这一支**不用 `list_ffi!`** —— 它要报「真算法 + 别名」两张表（node 的
//    `getHashes()` 里两者都在），再加一个「别名 → 底层」的解析入口。

/// 支持的哈希名个数 = **真算法 + 别名**。
#[no_mangle]
pub extern "C" fn rn_crypto_hash_count() -> i32 {
    (crate::hash::SUPPORTED_HASHES.len() + crate::hash::HASH_ALIASES.len()) as i32
}

/// 第 `index` 个哈希名：先真算法、后别名。返回字节数；`-1` = 越界 / 缓冲区不够。
#[no_mangle]
pub extern "C" fn rn_crypto_hash_name(index: i32, out: *mut u8, out_len: usize) -> i32 {
    if index < 0 {
        return -1;
    }
    let i = index as usize;
    let real = crate::hash::SUPPORTED_HASHES;
    if i < real.len() {
        return write_name(real[i], out, out_len);
    }
    match crate::hash::HASH_ALIASES.get(i - real.len()) {
        Some((alias, _)) => write_name(alias, out, out_len),
        None => -1,
    }
}

/// 把名字解析到**底层摘要名**：真算法名恒等，别名返回其底层，未知返回 `-1`。
/// 宿主 JS 的 `Hash.ts` 用它把 node 风格的别名折到底层再分发。
#[no_mangle]
pub extern "C" fn rn_crypto_hash_base(
    name: *const u8,
    name_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if name.is_null() {
        return -1;
    }
    let raw = unsafe { slice::from_raw_parts(name, name_len) };
    let s = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    match crate::hash::resolve_hash_alias(s) {
        Some(base) => write_name(base, out, out_len),
        None => -1,
    }
}

list_ffi!(
    rn_crypto_cipher_count,
    rn_crypto_cipher_name,
    crate::cipher::SUPPORTED_CIPHERS,
    "支持的 cipher 名（node 的算法名）"
);

list_ffi!(
    rn_crypto_curve_count,
    rn_crypto_curve_name,
    crate::keygen::SUPPORTED_CURVES,
    "支持的 EC 曲线名（node 的规范名，即 crypto.getCurves() 的返回值）"
);

#[cfg(test)]
mod tests {
    /// 三张表都要**非空、无重复、无空串** —— 这三条是「同源展开」之外的兜底。
    fn assert_sane(name: &str, list: &[&str]) {
        assert!(!list.is_empty(), "{} 表为空", name);
        for s in list {
            assert!(!s.is_empty(), "{} 表里有空串", name);
        }
        let mut sorted = list.to_vec();
        sorted.sort_unstable();
        let before = sorted.len();
        sorted.dedup();
        assert_eq!(before, sorted.len(), "{} 表里有重复项: {:?}", name, list);
    }

    #[test]
    fn tables_are_sane() {
        assert_sane("hashes", crate::hash::SUPPORTED_HASHES);
        assert_sane("ciphers", crate::cipher::SUPPORTED_CIPHERS);
        assert_sane("curves", crate::keygen::SUPPORTED_CURVES);
    }

    /// 从 **canonical** 名字里取位数（`aes-128-*` → 128）；别名返回 `None`。
    fn canonical_bits(name: &str) -> Option<usize> {
        for b in [128usize, 192, 256] {
            if name.starts_with(&format!("aes-{}", b)) {
                return Some(b);
            }
        }
        None
    }

    /// ⚠️ 关键不变量：**声明的每个 cipher 都必须真的能建出上下文**（enc 与 dec 都要）。
    /// 抓的是「声明了但没实现」——正是原来 `aes-*-ecb` 那个 bug。
    ///
    /// 长度从 `kind_from_name` 取（表自己给的，别名也能拿到正确长度）；
    /// 另对 **canonical** 名字断言它与名字里编码的位数一致 —— 这是**独立锚点**，
    /// 防止「表里把 128 写成 32 且自洽」。
    #[test]
    fn every_declared_cipher_is_constructible() {
        for name in crate::cipher::SUPPORTED_CIPHERS {
            let (_, klen, ivlen) = crate::cipher::kind_from_name(name)
                .unwrap_or_else(|| panic!("声明了 {} 但 kind_from_name 不认", name));

            if let Some(bits) = canonical_bits(name) {
                // ⚠️ XTS 的 key 是 **2×**（两个 AES key 拼在一起）⇒ 名字里的位数 ×2
                let expected = if name.ends_with("-xts") { bits / 8 * 2 } else { bits / 8 };
                assert_eq!(klen, expected, "{} 的 key 长度与名字里的位数不符", name);
            }

            let key = vec![0u8; klen];
            let iv = vec![0u8; ivlen];
            assert!(
                crate::cipher::CipherContext::new(name, &key, &iv, false).is_some(),
                "声明了 {} 但**建不出加密上下文**",
                name
            );
            assert!(
                crate::cipher::CipherContext::new(name, &key, &iv, true).is_some(),
                "声明了 {} 但**建不出解密上下文**",
                name
            );
        }
    }

    /// 别名必须与它的 canonical **行为一致**（同一 kind、同一 key/iv 长度）——
    /// 与哈希侧的 `aliases_point_at_implemented_hashes` 是同一族。
    #[test]
    fn cipher_aliases_match_their_canonical() {
        let pairs = [
            ("aes128", "aes-128-cbc"),
            ("aes192", "aes-192-cbc"),
            ("aes256", "aes-256-cbc"),
            ("id-aes128-GCM", "aes-128-gcm"),
            ("id-aes256-GCM", "aes-256-gcm"),
        ];
        for (alias, canon) in pairs {
            assert!(
                crate::cipher::SUPPORTED_CIPHERS.contains(&alias),
                "别名 {} 不在声明表里",
                alias
            );
            assert!(
                crate::cipher::SUPPORTED_CIPHERS.contains(&canon),
                "canonical {} 不在声明表里",
                canon
            );
            assert_eq!(
                crate::cipher::kind_from_name(alias),
                crate::cipher::kind_from_name(canon),
                "{} 与 {} 的 kind / 长度不一致",
                alias,
                canon
            );
        }
    }

    /// 反向：**没声明的名字必须被拒**。用几个「看起来像但不是」的名字钉住。
    /// ⚠️ 第 5、6 条实施后 `aes-*-ecb` / `aes-*-ccm` / `chacha20-poly1305` 已支持 ⇒ 换成仍未支持的。
    /// （`aes-*-cfb1` 是 RustCrypto **没有** CFB1 而**刻意不声明**的，`chacha20` 本轮未接。）
    #[test]
    fn undeclared_ciphers_are_rejected() {
        for name in ["aes-128-cfb1", "aes-256-cfb1", "chacha20", "aes-128-ccm-x", "aes-128-cbc "] {
            assert!(
                crate::cipher::CipherContext::new(name, &vec![0u8; 32], &vec![0u8; 16], false).is_none(),
                "{} 没在声明表里，却被接受了",
                name
            );
            assert!(
                !crate::cipher::SUPPORTED_CIPHERS.contains(&name),
                "{} 不该在声明表里",
                name
            );
        }
    }

    /// ⚠️ 关键不变量：**声明的每条曲线都必须真的能生成密钥对**。
    /// 这条抓的是「声明了但 keygen 不认」——正是原来小写 `p-256` 那个 bug。
    #[test]
    fn every_declared_curve_is_generatable() {
        for name in crate::keygen::SUPPORTED_CURVES {
            assert!(
                crate::keygen::ec_keypair_der(name).is_ok(),
                "声明了曲线 {} 但**生成不出密钥对**",
                name
            );
        }
    }

    /// 反向 + 别名：没声明的曲线名被拒；node 的别名（大写/`secp256r1`）仍被接受。
    #[test]
    fn curve_aliases_accepted_and_unknown_rejected() {
        for alias in ["P-256", "p-256", "p256", "secp256r1", "P-384", "p-384", "P-521", "p-521"] {
            assert!(
                crate::keygen::ec_keypair_der(alias).is_ok(),
                "别名 {} 应当被接受",
                alias
            );
            assert!(
                !crate::keygen::SUPPORTED_CURVES.contains(&alias),
                "别名 {} 不该出现在声明表里（声明表只用 node 的规范名）",
                alias
            );
        }
        for bad in ["p-224", "brainpoolP256r1", "secp112r1", ""] {
            assert!(
                crate::keygen::ec_keypair_der(bad).is_err(),
                "{} 没实现，却被接受了",
                bad
            );
        }
    }

    /// ⚠️ 关键不变量：**上报的每个哈希名（含别名）都必须能解析到底层，且底层已实现**。
    /// 这条抓的是「报了一个用不了的名字」—— 与 cipher / curve 的
    /// `every_declared_*` 是同一族（哈希的名字分发在 JS 层，所以这里只能靠解析表兜住）。
    #[test]
    fn every_reported_hash_resolves_to_an_implemented_base() {
        let n = super::rn_crypto_hash_count();
        assert!(n > 0, "哈希表为空");

        let mut names: Vec<String> = Vec::new();
        for i in 0..n {
            let mut buf = [0u8; 128];
            let written = super::rn_crypto_hash_name(i, buf.as_mut_ptr(), buf.len());
            assert!(written > 0, "第 {} 个哈希名取不到", i);
            names.push(String::from_utf8(buf[..written as usize].to_vec()).unwrap());
        }
        assert_eq!(
            names.len(),
            crate::hash::SUPPORTED_HASHES.len() + crate::hash::HASH_ALIASES.len(),
            "上报个数与两张表之和对不上"
        );

        for name in &names {
            let mut buf = [0u8; 128];
            let written =
                super::rn_crypto_hash_base(name.as_ptr(), name.len(), buf.as_mut_ptr(), buf.len());
            assert!(written > 0, "上报了 {} 但解析不出底层", name);
            let base = String::from_utf8(buf[..written as usize].to_vec()).unwrap();
            assert!(
                crate::hash::SUPPORTED_HASHES.contains(&base.as_str()),
                "{} 解析到 {}，但它不是已实现的摘要",
                name,
                base
            );
        }

        // 上报的名字不许重复
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "上报的哈希名里有重复");

        // 未知名字 → -1（JS 侧据此走「不支持」分支）
        let bad = b"no-such-hash";
        let mut buf = [0u8; 128];
        assert_eq!(
            super::rn_crypto_hash_base(bad.as_ptr(), bad.len(), buf.as_mut_ptr(), buf.len()),
            -1
        );
    }
}
