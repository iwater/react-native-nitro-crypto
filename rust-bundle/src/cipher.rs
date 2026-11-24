//! Cipher module (AES-CBC, AES-CTR, AES-GCM)
//! Corresponds to crypto.Cipheriv and crypto.Decipheriv

use aes::{Aes128, Aes192, Aes256};
use aes::cipher::consts::U12;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, AeadCore, KeyInit, AeadInPlace, Nonce};
use cbc::{Encryptor, Decryptor};
use ctr::Ctr128BE;
use cipher::{
    BlockEncryptMut, BlockDecryptMut, KeyIvInit, StreamCipher,
    BlockSizeUser,
    generic_array::GenericArray,
};
use std::slice;

// Type aliases for CBC
type Aes128CbcEnc = Encryptor<Aes128>;
type Aes192CbcEnc = Encryptor<Aes192>;
type Aes256CbcEnc = Encryptor<Aes256>;

type Aes128CbcDec = Decryptor<Aes128>;
type Aes192CbcDec = Decryptor<Aes192>;
type Aes256CbcDec = Decryptor<Aes256>;

// Type aliases for CTR
type Aes128Ctr = Ctr128BE<Aes128>;
type Aes192Ctr = Ctr128BE<Aes192>;
type Aes256Ctr = Ctr128BE<Aes256>;

// AES-192-GCM 没有现成的类型别名（`aes-gcm` 只导出了 128/256 两个），自己拼一个
type Aes192Gcm = AesGcm<Aes192, U12>;

// ===== 第 5、6 条：ECB / CFB / OFB / XTS 的类型别名 =====
// ECB（无 IV；与 CBC 共用「块 + padding」助手 —— 那些助手是泛型的）
type Aes128EcbEnc = ecb::Encryptor<Aes128>;
type Aes192EcbEnc = ecb::Encryptor<Aes192>;
type Aes256EcbEnc = ecb::Encryptor<Aes256>;
type Aes128EcbDec = ecb::Decryptor<Aes128>;
type Aes192EcbDec = ecb::Decryptor<Aes192>;
type Aes256EcbDec = ecb::Decryptor<Aes256>;
// CFB128 —— `BufEncryptor` 是**增量**实现（内部带 `pos`），与 node「update 即出」一致
type Aes128Cfb = cfb_mode::BufEncryptor<Aes128>;
type Aes192Cfb = cfb_mode::BufEncryptor<Aes192>;
type Aes256Cfb = cfb_mode::BufEncryptor<Aes256>;
type Aes128CfbDec = cfb_mode::BufDecryptor<Aes128>;
type Aes192CfbDec = cfb_mode::BufDecryptor<Aes192>;
type Aes256CfbDec = cfb_mode::BufDecryptor<Aes256>;
// OFB —— `Ofb<C>` 是 `StreamCipherCoreWrapper`，与 CTR 同形
type Aes128Ofb = ofb::Ofb<Aes128>;
type Aes192Ofb = ofb::Ofb<Aes192>;
type Aes256Ofb = ofb::Ofb<Aes256>;
// XTS —— 按「扇区」处理，tweak 就是 node 的 16 字节 iv
type Aes128Xts = xts_mode::Xts128<Aes128>;
type Aes256Xts = xts_mode::Xts128<Aes256>;

const AES_BLOCK_SIZE: usize = 16;
const GCM_TAG_SIZE: usize = 16;
const GCM_NONCE_SIZE: usize = 12;
/// CCM 的 nonce 尺寸（node 的 `aes-*-ccm` 实测 iv 12；tag 16 在 `aead.rs` 里用 `U16` 表达）
const CCM_NONCE_SIZE: usize = 12;

pub enum CipherMode {
    // Encryptors
    Aes128CbcEnc(Aes128CbcEnc),
    Aes192CbcEnc(Aes192CbcEnc),
    Aes256CbcEnc(Aes256CbcEnc),
    
    // Decryptors
    Aes128CbcDec(Aes128CbcDec),
    Aes192CbcDec(Aes192CbcDec),
    Aes256CbcDec(Aes256CbcDec),
    
    // CTR (Symmetric)
    Aes128Ctr(Aes128Ctr),
    Aes192Ctr(Aes192Ctr),
    Aes256Ctr(Aes256Ctr),
    
    // GCM (AEAD) - stores key and nonce for finalize
    Aes128GcmEnc { key: Vec<u8>, nonce: Vec<u8> },
    Aes192GcmEnc { key: Vec<u8>, nonce: Vec<u8> },
    Aes256GcmEnc { key: Vec<u8>, nonce: Vec<u8> },
    Aes128GcmDec { key: Vec<u8>, nonce: Vec<u8> },
    Aes192GcmDec { key: Vec<u8>, nonce: Vec<u8> },
    Aes256GcmDec { key: Vec<u8>, nonce: Vec<u8> },

    /// AEAD（OCB / ChaCha20-Poly1305）—— 与 GCM **同形**：缓冲到 final 一次性出，tag 单独取。
    /// `algo` 是 `aead.rs` 认的算法名（复用那边的现成实现，不再写第二份）。
    Aead { algo: &'static str, key: Vec<u8>, nonce: Vec<u8>, decipher: bool },

    /// AES key-wrap —— **逐 `update` 独立包装**（与 node 一致：wrap 是无状态的整块变换，
    /// 实测 node 上 `update(16B)+update(16B)` 出 24+24 字节，而 `update(32B)` 出 40 字节）。
    /// `padded` 区分 RFC 3394（`aes*-wrap`，输入须 ≥16 且是 8 的倍数）
    /// 与 RFC 5649（`aes*-wrap-pad`，任意非空长度）。
    /// `iv` 是**参与运算**的（node 把它当 RFC 3394 的初始 A 值用）。
    KeyWrap { kek: Vec<u8>, iv: Vec<u8>, padded: bool, decipher: bool },

    // ===== 第 5、6 条：ECB / CFB128 / OFB / XTS =====
    // ECB：无 IV，按块处理（复用与 CBC 相同的助手 —— 那些助手是**泛型**的）
    Aes128EcbEnc(Aes128EcbEnc), Aes192EcbEnc(Aes192EcbEnc), Aes256EcbEnc(Aes256EcbEnc),
    Aes128EcbDec(Aes128EcbDec), Aes192EcbDec(Aes192EcbDec), Aes256EcbDec(Aes256EcbDec),
    // CFB128：增量流（与 node 一致 —— update 即出）
    Aes128Cfb(Aes128Cfb), Aes192Cfb(Aes192Cfb), Aes256Cfb(Aes256Cfb),
    Aes128CfbDec(Aes128CfbDec), Aes192CfbDec(Aes192CfbDec), Aes256CfbDec(Aes256CfbDec),
    // OFB：流（加解密同一个类型，对称）
    Aes128Ofb(Aes128Ofb), Aes192Ofb(Aes192Ofb), Aes256Ofb(Aes256Ofb),
    // XTS：**逐 update 一个扇区**，tweak = 16 字节 iv（`encrypt_sector` 要显式传 tweak）
    Aes128Xts { cipher: Aes128Xts, tweak: [u8; 16], decipher: bool },
    Aes256Xts { cipher: Aes256Xts, tweak: [u8; 16], decipher: bool },
}

pub struct CipherContext {
    mode: CipherMode,
    padding: bool,
    buffer: Vec<u8>,
    // AEAD fields
    aad: Vec<u8>,
    auth_tag: Option<Vec<u8>>,  // For encrypt: set after finalize; For decrypt: set before finalize
    /// `update` 没有错误通道（C API 只回 `usize`）⇒ 出错记在这里，由 `finalize` 报出。
    /// ⚠️ 不这样做就会**静默**（key-wrap 的长度非法会看起来像「没有输出」）。
    error: Option<&'static str>,
}

/// cipher 的「种类」。由 `cipher_table!` 从**同一份数据**生成，与 `SUPPORTED_CIPHERS` 同源。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CipherKind {
    Cbc128, Cbc192, Cbc256,
    Ctr128, Ctr192, Ctr256,
    Gcm128, Gcm192, Gcm256,
    // 本轮新增（排修序第 4 条）：把「实现已有、只是没暴露」的 16 个名字接进来
    Ocb128, Ocb192, Ocb256,
    ChaCha20Poly1305,
    Kw128, Kw192, Kw256,      // RFC 3394：aes{128,192,256}-wrap（+ id- 别名）
    Kwp128, Kwp192, Kwp256,   // RFC 5649：aes{128,192,256}-wrap-pad（+ id- 别名）
    // 第 5、6 条
    Ecb128, Ecb192, Ecb256,
    Ccm128, Ccm192, Ccm256,
    Cfb128, Cfb192, Cfb256,
    Ofb128, Ofb192, Ofb256,
    Xts128, Xts256,
}

/// 支持的 cipher 表 —— **名字表与「名字 → 种类」映射由同一份数据展开**，
/// 所以「声明」与「实现」不可能漂移。加/删算法只改下面 `cipher_table!` 的一行。
///
/// 为什么这么做：原先这份清单只在 JS 侧手写（`getCiphers()` 的字面量），
/// 结果它与本文件的 `match` **两个方向都不一致** —— 声明了没实现的 `aes-*-ecb`、
/// 漏掉实现了的 `aes-192-cbc` / `aes-*-ctr`。
macro_rules! cipher_table {
    ($($name:literal => $kind:ident ($klen:expr, $ivlen:expr);)*) => {
        /// 支持的 cipher 名（**node 的原始大小写**，供 `getCiphers()` 上报），
        /// 与 `kind_from_name` 同源展开。
        pub const SUPPORTED_CIPHERS: &[&str] = &[$($name),*];

        /// 算法名 → (种类, 期望 key 字节数, 期望 iv 字节数)。**唯一的名字分发点**。
        ///
        /// ⚠️ **大小写不敏感** —— node 对算法名就是大小写不敏感的
        /// （实测 `createCipheriv('AES-128-CBC')` / `('aes128')` 都成功）。
        /// 用 `eq_ignore_ascii_case` 逐行比对（而不是 `match`），
        /// 这样表里可以保留 node 的**原始大小写**（`id-aes128-GCM` 的 `GCM` 是大写）
        /// 同时又能接受调用方传来的小写形式（宿主 JS 会先 `toLowerCase()`）。
        pub(crate) fn kind_from_name(algo: &str) -> Option<(CipherKind, usize, usize)> {
            $(
                if algo.eq_ignore_ascii_case($name) {
                    return Some((CipherKind::$kind, $klen, $ivlen));
                }
            )*
            None
        }
    };
}

cipher_table! {
    "aes-128-cbc" => Cbc128(16, AES_BLOCK_SIZE);
    "aes-192-cbc" => Cbc192(24, AES_BLOCK_SIZE);
    "aes-256-cbc" => Cbc256(32, AES_BLOCK_SIZE);
    "aes-128-ctr" => Ctr128(16, AES_BLOCK_SIZE);
    "aes-192-ctr" => Ctr192(24, AES_BLOCK_SIZE);
    "aes-256-ctr" => Ctr256(32, AES_BLOCK_SIZE);
    "aes-128-gcm" => Gcm128(16, GCM_NONCE_SIZE);
    "aes-192-gcm" => Gcm192(24, GCM_NONCE_SIZE);
    "aes-256-gcm" => Gcm256(32, GCM_NONCE_SIZE);

    // node / OpenSSL 风格的**别名** —— canonical 就是上面某一行。
    // 因为「名字表（`SUPPORTED_CIPHERS`）与分发（`kind_from_name`）由同一个宏展开」，
    // 加一行即**同时**进 `getCiphers()` 与分发，不可能漂移。
    // 实测（node v22.22.2）：`getCipherInfo(n).name` 指向 canonical，
    // 且 `aes128` 的 key/iv 长度与 `aes-128-cbc` 一致。
    "aes128" => Cbc128(16, AES_BLOCK_SIZE);
    "aes192" => Cbc192(24, AES_BLOCK_SIZE);
    "aes256" => Cbc256(32, AES_BLOCK_SIZE);
    "id-aes128-GCM" => Gcm128(16, GCM_NONCE_SIZE);
    "id-aes192-GCM" => Gcm192(24, GCM_NONCE_SIZE);
    "id-aes256-GCM" => Gcm256(32, GCM_NONCE_SIZE);

    // ===== 排修序第 4 条：OCB / ChaCha20-Poly1305 / AES key-wrap（16 个名字）=====
    // key / iv 长度实测自 node 的 `getCipherInfo`（`-wrap` iv=8、`-wrap-pad` iv=4）。
    "aes-128-ocb" => Ocb128(16, GCM_NONCE_SIZE);
    "aes-192-ocb" => Ocb192(24, GCM_NONCE_SIZE);
    "aes-256-ocb" => Ocb256(32, GCM_NONCE_SIZE);
    "chacha20-poly1305" => ChaCha20Poly1305(32, GCM_NONCE_SIZE);

    "aes128-wrap" => Kw128(16, 8);
    "aes192-wrap" => Kw192(24, 8);
    "aes256-wrap" => Kw256(32, 8);
    "aes128-wrap-pad" => Kwp128(16, 4);
    "aes192-wrap-pad" => Kwp192(24, 4);
    "aes256-wrap-pad" => Kwp256(32, 4);
    // OID 风格别名（canonical 就是上面六行）
    "id-aes128-wrap" => Kw128(16, 8);
    "id-aes192-wrap" => Kw192(24, 8);
    "id-aes256-wrap" => Kw256(32, 8);
    "id-aes128-wrap-pad" => Kwp128(16, 4);
    "id-aes192-wrap-pad" => Kwp192(24, 4);
    "id-aes256-wrap-pad" => Kwp256(32, 4);

    // ===== 第 5、6 条：ECB / CCM / CFB128 / OFB / XTS =====
    // key / iv 长度**实测自 node 的 `getCipherInfo`**（见 docs §6.9）：
    //   ECB **无 iv**（0）；CCM iv 12；CFB/OFB iv 16；XTS 的 key 是 **2×**（32 / 64）、iv 16。
    "aes-128-ecb" => Ecb128(16, 0);
    "aes-192-ecb" => Ecb192(24, 0);
    "aes-256-ecb" => Ecb256(32, 0);

    "aes-128-ccm" => Ccm128(16, CCM_NONCE_SIZE);
    "aes-192-ccm" => Ccm192(24, CCM_NONCE_SIZE);
    "aes-256-ccm" => Ccm256(32, CCM_NONCE_SIZE);
    "id-aes128-CCM" => Ccm128(16, CCM_NONCE_SIZE);
    "id-aes192-CCM" => Ccm192(24, CCM_NONCE_SIZE);
    "id-aes256-CCM" => Ccm256(32, CCM_NONCE_SIZE);

    "aes-128-cfb" => Cfb128(16, AES_BLOCK_SIZE);
    "aes-192-cfb" => Cfb192(24, AES_BLOCK_SIZE);
    "aes-256-cfb" => Cfb256(32, AES_BLOCK_SIZE);

    "aes-128-ofb" => Ofb128(16, AES_BLOCK_SIZE);
    "aes-192-ofb" => Ofb192(24, AES_BLOCK_SIZE);
    "aes-256-ofb" => Ofb256(32, AES_BLOCK_SIZE);

    "aes-128-xts" => Xts128(32, AES_BLOCK_SIZE);
    "aes-256-xts" => Xts256(64, AES_BLOCK_SIZE);
}

impl CipherContext {
    pub fn new(algo: &str, key: &[u8], iv: &[u8], is_decipher: bool) -> Option<Self> {
        let (kind, klen, ivlen) = kind_from_name(algo)?;
        // ⚠️ 长度在这里**统一**校验。原先 CBC/CTR 没有校验 —— 长度不对时
        // `key.into()`（`&[u8]` → `&GenericArray`）会 **panic**，而 release 档是
        // `panic = "abort"` ⇒ 直接终止进程。现在统一返回 `None`（走 FFI 的 -1 路径）。
        if key.len() != klen || iv.len() != ivlen {
            return None;
        }

        let mode = match kind {
            CipherKind::Cbc128 => if is_decipher {
                CipherMode::Aes128CbcDec(Aes128CbcDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes128CbcEnc(Aes128CbcEnc::new(key.into(), iv.into()))
            },
            CipherKind::Cbc192 => if is_decipher {
                CipherMode::Aes192CbcDec(Aes192CbcDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes192CbcEnc(Aes192CbcEnc::new(key.into(), iv.into()))
            },
            CipherKind::Cbc256 => if is_decipher {
                CipherMode::Aes256CbcDec(Aes256CbcDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes256CbcEnc(Aes256CbcEnc::new(key.into(), iv.into()))
            },
            CipherKind::Ctr128 => CipherMode::Aes128Ctr(Aes128Ctr::new(key.into(), iv.into())),
            CipherKind::Ctr192 => CipherMode::Aes192Ctr(Aes192Ctr::new(key.into(), iv.into())),
            CipherKind::Ctr256 => CipherMode::Aes256Ctr(Aes256Ctr::new(key.into(), iv.into())),
            CipherKind::Gcm128 => if is_decipher {
                CipherMode::Aes128GcmDec { key: key.to_vec(), nonce: iv.to_vec() }
            } else {
                CipherMode::Aes128GcmEnc { key: key.to_vec(), nonce: iv.to_vec() }
            },
            CipherKind::Gcm192 => if is_decipher {
                CipherMode::Aes192GcmDec { key: key.to_vec(), nonce: iv.to_vec() }
            } else {
                CipherMode::Aes192GcmEnc { key: key.to_vec(), nonce: iv.to_vec() }
            },
            CipherKind::Gcm256 => if is_decipher {
                CipherMode::Aes256GcmDec { key: key.to_vec(), nonce: iv.to_vec() }
            } else {
                CipherMode::Aes256GcmEnc { key: key.to_vec(), nonce: iv.to_vec() }
            },
            // ===== 第 4 条：OCB / ChaCha20-Poly1305 / AES key-wrap =====
            // AEAD 三档只有 `algo` 不同 ⇒ 复用 `aead.rs`；加解密用 `decipher` 区分。
            CipherKind::Ocb128 => CipherMode::Aead {
                algo: "aes-128-ocb", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Ocb192 => CipherMode::Aead {
                algo: "aes-192-ocb", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Ocb256 => CipherMode::Aead {
                algo: "aes-256-ocb", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::ChaCha20Poly1305 => CipherMode::Aead {
                algo: "chacha20-poly1305", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Kw128 | CipherKind::Kw192 | CipherKind::Kw256 => CipherMode::KeyWrap {
                kek: key.to_vec(), iv: iv.to_vec(), padded: false, decipher: is_decipher,
            },
            CipherKind::Kwp128 | CipherKind::Kwp192 | CipherKind::Kwp256 => CipherMode::KeyWrap {
                kek: key.to_vec(), iv: iv.to_vec(), padded: true, decipher: is_decipher,
            },

            // ===== 第 5、6 条 =====
            CipherKind::Ecb128 => if is_decipher {
                CipherMode::Aes128EcbDec(Aes128EcbDec::new(key.into()))
            } else {
                CipherMode::Aes128EcbEnc(Aes128EcbEnc::new(key.into()))
            },
            CipherKind::Ecb192 => if is_decipher {
                CipherMode::Aes192EcbDec(Aes192EcbDec::new(key.into()))
            } else {
                CipherMode::Aes192EcbEnc(Aes192EcbEnc::new(key.into()))
            },
            CipherKind::Ecb256 => if is_decipher {
                CipherMode::Aes256EcbDec(Aes256EcbDec::new(key.into()))
            } else {
                CipherMode::Aes256EcbEnc(Aes256EcbEnc::new(key.into()))
            },
            // CCM 走 `Aead`（与 OCB / chacha20-poly1305 同形），实现放在 `aead.rs`
            CipherKind::Ccm128 => CipherMode::Aead {
                algo: "aes-128-ccm", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Ccm192 => CipherMode::Aead {
                algo: "aes-192-ccm", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Ccm256 => CipherMode::Aead {
                algo: "aes-256-ccm", key: key.to_vec(), nonce: iv.to_vec(), decipher: is_decipher,
            },
            CipherKind::Cfb128 => if is_decipher {
                CipherMode::Aes128CfbDec(Aes128CfbDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes128Cfb(Aes128Cfb::new(key.into(), iv.into()))
            },
            CipherKind::Cfb192 => if is_decipher {
                CipherMode::Aes192CfbDec(Aes192CfbDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes192Cfb(Aes192Cfb::new(key.into(), iv.into()))
            },
            CipherKind::Cfb256 => if is_decipher {
                CipherMode::Aes256CfbDec(Aes256CfbDec::new(key.into(), iv.into()))
            } else {
                CipherMode::Aes256Cfb(Aes256Cfb::new(key.into(), iv.into()))
            },
            CipherKind::Ofb128 => CipherMode::Aes128Ofb(Aes128Ofb::new(key.into(), iv.into())),
            CipherKind::Ofb192 => CipherMode::Aes192Ofb(Aes192Ofb::new(key.into(), iv.into())),
            CipherKind::Ofb256 => CipherMode::Aes256Ofb(Aes256Ofb::new(key.into(), iv.into())),
            CipherKind::Xts128 => {
                // XTS 的 key 是 **2×**（两个 AES key 拼在一起）⇒ 拆成两半，
                // `Xts128::new` 收的是**两个 cipher 实例**（不是 key 切片）
                let (k1, k2) = key.split_at(16);
                CipherMode::Aes128Xts {
                    cipher: Aes128Xts::new(
                        Aes128::new_from_slice(k1).ok()?,
                        Aes128::new_from_slice(k2).ok()?,
                    ),
                    tweak: iv.try_into().ok()?,
                    decipher: is_decipher,
                }
            }
            CipherKind::Xts256 => {
                let (k1, k2) = key.split_at(32);
                CipherMode::Aes256Xts {
                    cipher: Aes256Xts::new(
                        Aes256::new_from_slice(k1).ok()?,
                        Aes256::new_from_slice(k2).ok()?,
                    ),
                    tweak: iv.try_into().ok()?,
                    decipher: is_decipher,
                }
            }
        };

        Some(Self {
            mode,
            padding: true,
            buffer: Vec::new(),
            aad: Vec::new(),
            auth_tag: None,
            error: None,
        })
    }

    pub fn set_auto_padding(&mut self, auto_padding: bool) {
        self.padding = auto_padding;
    }

    pub fn set_aad(&mut self, aad: &[u8]) {
        self.aad.extend_from_slice(aad);
    }

    pub fn set_auth_tag(&mut self, tag: &[u8]) {
        self.auth_tag = Some(tag.to_vec());
    }

    pub fn get_auth_tag(&self) -> Option<&[u8]> {
        self.auth_tag.as_deref()
    }

    pub fn update(&mut self, input: &[u8]) -> Vec<u8> {
        match &mut self.mode {
            CipherMode::Aes128Ctr(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }
            CipherMode::Aes192Ctr(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }
            CipherMode::Aes256Ctr(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }
            
            CipherMode::Aes128CbcEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            CipherMode::Aes192CbcEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            CipherMode::Aes256CbcEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            
            CipherMode::Aes128CbcDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),
            CipherMode::Aes192CbcDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),
            CipherMode::Aes256CbcDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),
            
            // GCM modes: buffer everything for finalize (one-shot AEAD)
            CipherMode::Aes128GcmEnc { .. } | CipherMode::Aes192GcmEnc { .. } |
            CipherMode::Aes256GcmEnc { .. } |
            CipherMode::Aes128GcmDec { .. } | CipherMode::Aes192GcmDec { .. } |
            CipherMode::Aes256GcmDec { .. } => {
                self.buffer.extend_from_slice(input);
                Vec::new() // No output until finalize
            }

            // 第 4 条新增：AEAD（OCB / ChaCha20-Poly1305）与 GCM **同形** —— 缓冲到 final。
            // （与 node 的切分不同：node 在 update 就出密文。差异只影响**切分**，
            //   `update()+final()` 的拼接两侧一致。见 docs §6 排修序第 4 条。）
            CipherMode::Aead { .. } => {
                self.buffer.extend_from_slice(input);
                Vec::new()
            }

            // 第 4 条新增：AES key-wrap —— **逐 update 独立包装**（与 node 一致）。
            // wrap 是无状态的整块变换：node 上 `update(16B)+update(16B)` 出 24+24，
            // 而 `update(32B)` 出 40 ⇒ 每次 update 各自成一次 wrap。
            CipherMode::KeyWrap { kek, iv, padded, decipher } => {
                let result = match (*padded, *decipher) {
                    (false, false) => crate::aes_kw::aes_kw_wrap_iv(kek, iv, input),
                    (false, true) => crate::aes_kw::aes_kw_unwrap_iv(kek, iv, input),
                    (true, false) => crate::aes_kw::aes_kwp_wrap(kek, iv, input),
                    (true, true) => crate::aes_kw::aes_kwp_unwrap(kek, iv, input),
                };
                match result {
                    Some(v) => v,
                    None => {
                        // ⚠️ `update` 没有错误通道（C API 只回 `usize`）⇒ 记下来由 `finalize` 报出。
                        // 不这样做就是**静默**：非法长度看起来像「没有输出」。
                        self.error = Some("invalid data length for key-wrap");
                        Vec::new()
                    }
                }
            }

            // ===== 第 5、6 条 =====
            // ECB：与 CBC **同形**（块 + padding）—— 助手是泛型的，直接复用
            CipherMode::Aes128EcbEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            CipherMode::Aes192EcbEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            CipherMode::Aes256EcbEnc(c) => Self::process_cbc_enc(c, &mut self.buffer, input),
            CipherMode::Aes128EcbDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),
            CipherMode::Aes192EcbDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),
            CipherMode::Aes256EcbDec(c) => Self::process_cbc_dec(c, &mut self.buffer, self.padding, input),

            // CFB128：**增量**流（与 node 一致 —— update 即出）
            CipherMode::Aes128Cfb(c) => { let mut buf = input.to_vec(); c.encrypt(&mut buf); buf }
            CipherMode::Aes192Cfb(c) => { let mut buf = input.to_vec(); c.encrypt(&mut buf); buf }
            CipherMode::Aes256Cfb(c) => { let mut buf = input.to_vec(); c.encrypt(&mut buf); buf }
            CipherMode::Aes128CfbDec(c) => { let mut buf = input.to_vec(); c.decrypt(&mut buf); buf }
            CipherMode::Aes192CfbDec(c) => { let mut buf = input.to_vec(); c.decrypt(&mut buf); buf }
            CipherMode::Aes256CfbDec(c) => { let mut buf = input.to_vec(); c.decrypt(&mut buf); buf }

            // OFB：流（加解密对称）
            CipherMode::Aes128Ofb(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }
            CipherMode::Aes192Ofb(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }
            CipherMode::Aes256Ofb(c) => { let mut buf = input.to_vec(); c.apply_keystream(&mut buf); buf }

            // XTS：**逐 update 一个扇区**，tweak 固定为构造时的 iv。
            // node 同样要求长度非空且是 16 的倍数（否则报错）⇒ 这里记错由 finalize 报出。
            CipherMode::Aes128Xts { cipher, tweak, decipher } => {
                if input.is_empty() || input.len() % AES_BLOCK_SIZE != 0 {
                    self.error = Some("XTS: input must be a non-empty multiple of 16 bytes");
                    Vec::new()
                } else {
                    let mut buf = input.to_vec();
                    if *decipher { cipher.decrypt_sector(&mut buf, *tweak); }
                    else { cipher.encrypt_sector(&mut buf, *tweak); }
                    buf
                }
            }
            CipherMode::Aes256Xts { cipher, tweak, decipher } => {
                if input.is_empty() || input.len() % AES_BLOCK_SIZE != 0 {
                    self.error = Some("XTS: input must be a non-empty multiple of 16 bytes");
                    Vec::new()
                } else {
                    let mut buf = input.to_vec();
                    if *decipher { cipher.decrypt_sector(&mut buf, *tweak); }
                    else { cipher.encrypt_sector(&mut buf, *tweak); }
                    buf
                }
            }
        }
    }

    pub fn finalize(&mut self) -> Result<Vec<u8>, &'static str> {
        // `update` 期间记下的错误先报出来（例如 key-wrap 的非法长度）
        if let Some(e) = self.error.take() {
            return Err(e);
        }
        let mut output = Vec::new();
        match &self.mode {
            CipherMode::Aes128Ctr(_) | CipherMode::Aes192Ctr(_) | CipherMode::Aes256Ctr(_) => {
                if !self.buffer.is_empty() { return Err("internal error: CTR should not buffer"); }
            }
            CipherMode::Aes128CbcEnc(_) | CipherMode::Aes192CbcEnc(_) | CipherMode::Aes256CbcEnc(_) => {
                // Need to match again to get mutable ref
            }
            CipherMode::Aes128CbcDec(_) | CipherMode::Aes192CbcDec(_) | CipherMode::Aes256CbcDec(_) => {
                // Need to match again to get mutable ref
            }
            // ⚠️ GCM 的三档只有 `C` 不同 ⇒ 共用 `gcm_enc` / `gcm_dec`，
            //    避免「改了 128 忘了 192/256」这类漂移。
            CipherMode::Aes128GcmEnc { key, nonce } => {
                let (out, tag) = Self::gcm_enc::<Aes128Gcm>(key, nonce, &self.aad, &mut self.buffer)?;
                self.auth_tag = Some(tag);
                return Ok(out);
            }
            CipherMode::Aes192GcmEnc { key, nonce } => {
                let (out, tag) = Self::gcm_enc::<Aes192Gcm>(key, nonce, &self.aad, &mut self.buffer)?;
                self.auth_tag = Some(tag);
                return Ok(out);
            }
            CipherMode::Aes256GcmEnc { key, nonce } => {
                let (out, tag) = Self::gcm_enc::<Aes256Gcm>(key, nonce, &self.aad, &mut self.buffer)?;
                self.auth_tag = Some(tag);
                return Ok(out);
            }
            CipherMode::Aes128GcmDec { key, nonce } => {
                let tag = self.auth_tag.as_ref().ok_or("Auth tag not set for GCM decryption")?;
                return Self::gcm_dec::<Aes128Gcm>(key, nonce, &self.aad, tag, &mut self.buffer);
            }
            CipherMode::Aes192GcmDec { key, nonce } => {
                let tag = self.auth_tag.as_ref().ok_or("Auth tag not set for GCM decryption")?;
                return Self::gcm_dec::<Aes192Gcm>(key, nonce, &self.aad, tag, &mut self.buffer);
            }
            CipherMode::Aes256GcmDec { key, nonce } => {
                let tag = self.auth_tag.as_ref().ok_or("Auth tag not set for GCM decryption")?;
                return Self::gcm_dec::<Aes256Gcm>(key, nonce, &self.aad, tag, &mut self.buffer);
            }

            // ===== 第 4 条新增：AEAD（OCB / ChaCha20-Poly1305）=====
            // 复用 `aead.rs` 的现成实现（它返回 `ciphertext || tag`），不再写第二份。
            CipherMode::Aead { algo, key, nonce, decipher } => {
                if *decipher {
                    let tag = self
                        .auth_tag
                        .as_ref()
                        .ok_or("Auth tag not set for AEAD decryption")?;
                    let mut ct_with_tag = std::mem::take(&mut self.buffer);
                    ct_with_tag.extend_from_slice(tag);
                    return crate::aead::aead_decrypt(algo, key, nonce, &ct_with_tag, &self.aad)
                        .ok_or("AEAD decryption failed (authentication failed)");
                }
                let ct_with_tag =
                    crate::aead::aead_encrypt(algo, key, nonce, &self.buffer, &self.aad)
                        .ok_or("AEAD encryption failed")?;
                let split = ct_with_tag.len() - GCM_TAG_SIZE;
                self.auth_tag = Some(ct_with_tag[split..].to_vec());
                return Ok(ct_with_tag[..split].to_vec());
            }

            // ===== 第 4 条新增：key-wrap =====
            // 输出已经在 `update` 里逐块出完了（与 node 一致），`final` 没有剩余输出。
            CipherMode::KeyWrap { .. } => {}

            // ===== 第 5、6 条：CFB128 / OFB / XTS 的输出也已经在 update 出完 =====
            CipherMode::Aes128Cfb(_) | CipherMode::Aes192Cfb(_) | CipherMode::Aes256Cfb(_) |
            CipherMode::Aes128CfbDec(_) | CipherMode::Aes192CfbDec(_) | CipherMode::Aes256CfbDec(_) |
            CipherMode::Aes128Ofb(_) | CipherMode::Aes192Ofb(_) | CipherMode::Aes256Ofb(_) |
            CipherMode::Aes128Xts { .. } | CipherMode::Aes256Xts { .. } => {}

            // ECB 的 padding 在下面那个 match 里处理（与 CBC 同路）
            CipherMode::Aes128EcbEnc(_) | CipherMode::Aes192EcbEnc(_) | CipherMode::Aes256EcbEnc(_) |
            CipherMode::Aes128EcbDec(_) | CipherMode::Aes192EcbDec(_) | CipherMode::Aes256EcbDec(_) => {}
        }
        
        // Handle CBC modes with mutable borrow
        match &mut self.mode {
            CipherMode::Aes128CbcEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes192CbcEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes256CbcEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes128CbcDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes192CbcDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes256CbcDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            // 第 5、6 条：ECB 与 CBC **同路**（同一批泛型助手）
            CipherMode::Aes128EcbEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes192EcbEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes256EcbEnc(c) => Self::finalize_cbc_enc(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes128EcbDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes192EcbDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            CipherMode::Aes256EcbDec(c) => Self::finalize_cbc_dec(c, &mut self.buffer, self.padding, &mut output)?,
            _ => {} // CTR / GCM / 流模式 / XTS 都已经在 update 出完
        }
        Ok(output)
    }

    /// GCM 加密（三档 128/192/256 共用）。返回 `(密文, auth tag)`。
    /// ⚠️ 抽出来是为了让「改了 128 忘了 192/256」不可能发生 —— 三档走同一条路径。
    fn gcm_enc<C>(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str>
    where
        C: KeyInit + AeadInPlace,
    {
        let cipher = C::new_from_slice(key).map_err(|_| "Invalid key")?;
        // ⚠️ `aes_gcm::Nonce` 是按**长度**参数化的（不是按 cipher）
        let nonce = Nonce::<<C as AeadCore>::NonceSize>::from_slice(nonce);
        let mut data = std::mem::take(buf);
        let tag = cipher
            .encrypt_in_place_detached(nonce, aad, &mut data)
            .map_err(|_| "GCM encryption failed")?;
        Ok((data, tag.to_vec()))
    }

    /// GCM 解密（三档共用）。`tag` 长度不对或认证失败都返回 `Err`。
    fn gcm_dec<C>(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        tag: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<Vec<u8>, &'static str>
    where
        C: KeyInit + AeadInPlace,
    {
        if tag.len() != GCM_TAG_SIZE {
            return Err("Invalid auth tag length");
        }
        let cipher = C::new_from_slice(key).map_err(|_| "Invalid key")?;
        let nonce = Nonce::<<C as AeadCore>::NonceSize>::from_slice(nonce);
        let tag = aes_gcm::Tag::from_slice(tag);
        let mut data = std::mem::take(buf);
        cipher
            .decrypt_in_place_detached(nonce, aad, &mut data, tag)
            .map_err(|_| "GCM decryption failed (authentication failed)")?;
        Ok(data)
    }

    fn process_cbc_enc<C: BlockEncryptMut + BlockSizeUser>(
        cipher: &mut C,
        buffer: &mut Vec<u8>,
        input: &[u8]
    ) -> Vec<u8> {
        buffer.extend_from_slice(input);
        let bs = AES_BLOCK_SIZE;
        let mut output = Vec::new();
        
        while buffer.len() >= bs {
            let block_bytes: Vec<u8> = buffer.drain(..bs).collect();
            let mut block = GenericArray::clone_from_slice(&block_bytes);
            cipher.encrypt_block_mut(&mut block);
            output.extend_from_slice(block.as_slice());
        }
        output
    }

    fn process_cbc_dec<C: BlockDecryptMut + BlockSizeUser>(
        cipher: &mut C,
        buffer: &mut Vec<u8>,
        padding: bool,
        input: &[u8]
    ) -> Vec<u8> {
        buffer.extend_from_slice(input);
        let bs = AES_BLOCK_SIZE;
        let mut output = Vec::new();
        
        // If padding is enabled, keep at least one block buffered for unpadding
        let threshold = if padding { bs } else { 0 };

        while buffer.len() > threshold && buffer.len() >= bs {
            if padding && buffer.len() <= bs { break; }
            
            let block_bytes: Vec<u8> = buffer.drain(..bs).collect();
            let mut block = GenericArray::clone_from_slice(&block_bytes);
            cipher.decrypt_block_mut(&mut block);
            output.extend_from_slice(block.as_slice());
        }
        output
    }

    fn finalize_cbc_enc<C: BlockEncryptMut + BlockSizeUser>(
        cipher: &mut C,
        buffer: &mut Vec<u8>,
        padding: bool,
        output: &mut Vec<u8>
    ) -> Result<(), &'static str> {
        if !padding {
            if !buffer.is_empty() {
                return Err("Data not block aligned and no auto padding");
            }
            return Ok(());
        }

        let bs = AES_BLOCK_SIZE;
        let pos = buffer.len();
        buffer.resize(bs, 0); 
        
        // PKCS7 Padding
        let pad_len = bs - pos;
        for i in pos..bs {
            buffer[i] = pad_len as u8;
        }
        
        let mut block = GenericArray::clone_from_slice(buffer);
        cipher.encrypt_block_mut(&mut block);
        output.extend_from_slice(block.as_slice());
        
        buffer.clear();
        Ok(())
    }

    fn finalize_cbc_dec<C: BlockDecryptMut + BlockSizeUser>(
        cipher: &mut C,
        buffer: &mut Vec<u8>,
        padding: bool,
        output: &mut Vec<u8>
    ) -> Result<(), &'static str> {
        let bs = AES_BLOCK_SIZE;
        
        if buffer.is_empty() {
             if padding { return Err("Invalid ciphertext length (empty)"); }
             else { return Ok(()); }
        }
        
        if buffer.len() != bs {
             return Err("Invalid ciphertext length (partial block)");
        }
        
        let mut block = GenericArray::clone_from_slice(buffer);
        cipher.decrypt_block_mut(&mut block);
        let plaintext_block = block.as_slice();
        
        if !padding {
             output.extend_from_slice(plaintext_block);
             buffer.clear();
             return Ok(());
        }
        
        // PKCS7 Unpadding
        let pad_len = plaintext_block[bs - 1] as usize;
        if pad_len == 0 || pad_len > bs {
            return Err("Bad padding");
        }
        
        for i in 0..pad_len {
            if plaintext_block[bs - 1 - i] != pad_len as u8 {
                return Err("Bad padding");
            }
        }
        
        output.extend_from_slice(&plaintext_block[..bs - pad_len]);
        buffer.clear();
        Ok(())
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_create(
    algo: *const u8, algo_len: usize,
    key: *const u8, key_len: usize,
    iv: *const u8, iv_len: usize,
    is_decipher: bool
) -> *mut CipherContext {
    let algo_str = unsafe {
        let s = slice::from_raw_parts(algo, algo_len);
        std::str::from_utf8(s).unwrap_or("")
    };
    let key_slice = if key.is_null() && key_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(key, key_len) }
    };
    let iv_slice = if iv.is_null() && iv_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(iv, iv_len) }
    };
    
    match CipherContext::new(algo_str, key_slice, iv_slice, is_decipher) {
        Some(ctx) => Box::into_raw(Box::new(ctx)),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_update(
    ctx: *mut CipherContext,
    input: *const u8, input_len: usize,
    out: *mut u8
) -> usize {
    let ctx = unsafe { &mut *ctx };
    let input_slice = if input.is_null() && input_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input, input_len) }
    };
    
    let result = ctx.update(input_slice);
    if !out.is_null() && !result.is_empty() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, result.len());
            out_slice.copy_from_slice(&result);
        }
    }
    result.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_final(
    ctx: *mut CipherContext,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if ctx.is_null() {
        return -1;
    }
    let ctx = unsafe { &mut *ctx };
    match ctx.finalize() {
        Ok(result) => {
            // ⚠️ **必须**校验容量：`finalize` 的输出长度取决于模式（AEAD 会一次吐完整个明文）。
            //    不校验的话，调用方给小了缓冲区就是**堆越界**——而它在 Release 下表现为
            //    「进程退出时分配器报 bad free」，极难定位（本项目实测过一次）。
            if !out.is_null() && result.len() > out_cap {
                return -1;
            }
            if !out.is_null() && !result.is_empty() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, result.len());
                    out_slice.copy_from_slice(&result);
                }
            }
            result.len() as i32
        }
        // ⚠️ 出错返回 **-1**（原先返回 0）。0 与「输出为空」不可区分 ⇒ 调用方会把
        //    「解密失败」看成「没有输出」，这是静默错误。C++ 侧据此抛异常。
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_set_auto_padding(
    ctx: *mut CipherContext,
    auto_padding: bool
) {
     let ctx = unsafe { &mut *ctx };
     ctx.set_auto_padding(auto_padding);
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_set_aad(
    ctx: *mut CipherContext,
    aad: *const u8, aad_len: usize
) {
    if ctx.is_null() { return; }
    let ctx = unsafe { &mut *ctx };
    let aad_slice = if aad.is_null() || aad_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(aad, aad_len) }
    };
    ctx.set_aad(aad_slice);
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_get_auth_tag(
    ctx: *mut CipherContext,
    out: *mut u8, out_cap: usize
) -> i32 {
    if ctx.is_null() { return -1; }
    let ctx = unsafe { &*ctx };
    match ctx.get_auth_tag() {
        Some(tag) => {
            if out.is_null() {
                return tag.len() as i32;
            }
            if out_cap < tag.len() {
                return -1; // Buffer too small
            }
            unsafe {
                let out_slice = slice::from_raw_parts_mut(out, tag.len());
                out_slice.copy_from_slice(tag);
            }
            tag.len() as i32
        }
        None => -2, // No auth tag available
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_set_auth_tag(
    ctx: *mut CipherContext,
    tag: *const u8, tag_len: usize
) {
    if ctx.is_null() { return; }
    if tag.is_null() && tag_len > 0 { return; }
    let ctx = unsafe { &mut *ctx };
    let tag_slice = if tag.is_null() && tag_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(tag, tag_len) }
    };
    ctx.set_auth_tag(tag_slice);
}

#[no_mangle]
pub extern "C" fn rn_crypto_cipher_free(ctx: *mut CipherContext) {
    if !ctx.is_null() {
        unsafe { let _ = Box::from_raw(ctx); }
    }
}

// AES-KW implementation moved to src/aes_kw.rs

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_256_cbc_encrypt_decrypt() {
        // Test vector: 32-byte key, 16-byte IV
        let key = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap();
        let iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plaintext = b"Hello, World!!!"; // 15 bytes, will be padded
        
        // Encrypt
        let mut enc = CipherContext::new("aes-256-cbc", &key, &iv, false).unwrap();
        let mut ciphertext = enc.update(plaintext);
        ciphertext.extend(enc.finalize().unwrap());
        
        // Decrypt
        let mut dec = CipherContext::new("aes-256-cbc", &key, &iv, true).unwrap();
        let mut decrypted = dec.update(&ciphertext);
        decrypted.extend(dec.finalize().unwrap());
        
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_256_ctr_encrypt_decrypt() {
        let key = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap();
        let iv = hex::decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").unwrap();
        let plaintext = b"Hello, World! This is a test of CTR mode.";
        
        // Encrypt
        let mut enc = CipherContext::new("aes-256-ctr", &key, &iv, false).unwrap();
        let ciphertext = enc.update(plaintext);
        
        // Decrypt (CTR is symmetric)
        let mut dec = CipherContext::new("aes-256-ctr", &key, &iv, true).unwrap();
        let decrypted = dec.update(&ciphertext);
        
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_256_gcm_encrypt_decrypt() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, GCM World!";
        let aad = b"additional authenticated data";
        
        // Encrypt
        let mut enc = CipherContext::new("aes-256-gcm", &key, &nonce, false).unwrap();
        enc.set_aad(aad);
        enc.update(plaintext);
        let ciphertext = enc.finalize().unwrap();
        let tag = enc.get_auth_tag().unwrap().to_vec();
        
        assert_eq!(tag.len(), 16);
        
        // Decrypt
        let mut dec = CipherContext::new("aes-256-gcm", &key, &nonce, true).unwrap();
        dec.set_aad(aad);
        dec.set_auth_tag(&tag);
        dec.update(&ciphertext);
        let decrypted = dec.finalize().unwrap();
        
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_256_gcm_auth_failure() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, GCM World!";
        let aad = b"additional authenticated data";
        
        // Encrypt
        let mut enc = CipherContext::new("aes-256-gcm", &key, &nonce, false).unwrap();
        enc.set_aad(aad);
        enc.update(plaintext);
        let ciphertext = enc.finalize().unwrap();
        let mut tag = enc.get_auth_tag().unwrap().to_vec();
        
        // Corrupt the tag
        tag[0] ^= 0xFF;
        
        // Decrypt should fail
        let mut dec = CipherContext::new("aes-256-gcm", &key, &nonce, true).unwrap();
        dec.set_aad(aad);
        dec.set_auth_tag(&tag);
        dec.update(&ciphertext);
        let result = dec.finalize();
        
        assert!(result.is_err());
    }

    /// ⚠️ 第 4 条的关键不变量：**新接进来的 16 个名字都要能真的跑通**（往返），
    /// 而不是「构造函数没抛」。与 node 的逐字节对照在 parity 用例与探针里。
    #[test]
    fn newly_wired_ciphers_round_trip() {
        // AEAD（OCB / ChaCha20-Poly1305）：加密 → 取 tag → 解密 → 必须还原
        for (algo, klen) in [
            ("aes-128-ocb", 16usize),
            ("aes-192-ocb", 24),
            ("aes-256-ocb", 32),
            ("chacha20-poly1305", 32),
        ] {
            let key = vec![1u8; klen];
            let iv = vec![2u8; 12];
            let pt = b"the quick brown fox".to_vec();

            let mut enc = CipherContext::new(algo, &key, &iv, false).expect("enc ctx");
            let mut ct = enc.update(&pt);
            ct.extend(enc.finalize().expect("enc final"));
            let tag = enc.get_auth_tag().expect("tag").to_vec();
            assert_eq!(ct.len(), pt.len(), "{} 密文长度不对", algo);
            assert_eq!(tag.len(), 16, "{} tag 长度不对", algo);

            let mut dec = CipherContext::new(algo, &key, &iv, true).expect("dec ctx");
            dec.set_auth_tag(&tag);
            dec.update(&ct);
            assert_eq!(dec.finalize().expect("dec final"), pt, "{} 往返不一致", algo);
        }

        // key-wrap：wrap → unwrap 必须还原；长度关系是「+8」
        for (algo, klen, ptlen) in [
            ("aes128-wrap", 16usize, 16usize),
            ("aes192-wrap", 24, 32),
            ("aes256-wrap", 32, 24),
            ("aes128-wrap-pad", 16, 20),
            ("aes192-wrap-pad", 24, 7),
            ("aes256-wrap-pad", 32, 33),
        ] {
            let kek = vec![3u8; klen];
            let iv_len = if algo.ends_with("-pad") { 4 } else { 8 };
            let iv = vec![4u8; iv_len];
            let pt: Vec<u8> = (0..ptlen).map(|i| (i * 7 + 1) as u8).collect();

            let mut enc = CipherContext::new(algo, &kek, &iv, false).expect("kw enc");
            let wrapped = enc.update(&pt);
            assert!(enc.finalize().is_ok(), "{} final 失败", algo);
            // ⚠️ `-pad`（RFC 5649）会先把明文补零到 8 的倍数 ⇒ 长度是 ceil(n/8)*8 + 8；
            //    `aes*-wrap`（RFC 3394）要求 n 已是 8 的倍数 ⇒ n + 8。
            let expected = if algo.ends_with("-pad") {
                pt.len().div_ceil(8) * 8 + 8
            } else {
                pt.len() + 8
            };
            assert_eq!(wrapped.len(), expected, "{} 包装后长度不对", algo);

            let mut dec = CipherContext::new(algo, &kek, &iv, true).expect("kw dec");
            let out = dec.update(&wrapped);
            assert!(dec.finalize().is_ok(), "{} 解包 final 失败", algo);
            assert_eq!(out, pt, "{} 解包往返不一致", algo);
        }
    }

    /// RFC 3394 的长度约束（≥16 且 8 的倍数）：非法长度必须**在 finalize 响亮报错**，
    /// 不能静默出空 —— 这是本仓口径「可观测的缺失 > 静默错误」。
    #[test]
    fn key_wrap_rejects_invalid_length_loudly() {
        let kek = vec![3u8; 16];
        let iv = vec![4u8; 8];
        for len in [8usize, 15, 17] {
            let mut enc = CipherContext::new("aes128-wrap", &kek, &iv, false).unwrap();
            let out = enc.update(&vec![7u8; len]);
            assert!(out.is_empty());
            assert!(enc.finalize().is_err(), "len={} 该报错，不能静默", len);
        }
    }

    /// wrap 的 **IV 参与运算**：同输入换 IV ⇒ 输出必须不同（node 就是这样）。
    #[test]
    fn key_wrap_iv_affects_output() {
        let kek = vec![3u8; 16];
        let pt = vec![7u8; 16];
        let mut a = CipherContext::new("aes128-wrap", &kek, &[0u8; 8], false).unwrap();
        let mut b = CipherContext::new("aes128-wrap", &kek, &[0xA6u8; 8], false).unwrap();
        assert_ne!(a.update(&pt), b.update(&pt), "换 IV 后 wrap 输出没变 ⇒ IV 没参与运算");
    }

    /// ⚠️ 第 5、6 条（cipher 部分）的关键不变量：**每个新名字都要能真的跑通**。
    /// 与 node 的逐字节对照在探针里做（这里只验本侧自洽往返 + 长度关系）。
    #[test]
    fn item56_ciphers_round_trip() {
        // ECB（无 IV，PKCS#7 padding）：enc → dec 必须还原；密文是 16 的倍数
        for (algo, klen) in [("aes-128-ecb", 16usize), ("aes-192-ecb", 24), ("aes-256-ecb", 32)] {
            let key = vec![1u8; klen];
            for ptlen in [16usize, 17, 32] {
                let pt: Vec<u8> = (0..ptlen).map(|i| (i * 7 + 1) as u8).collect();
                let mut enc = CipherContext::new(algo, &key, &[], false).expect("ecb enc");
                let mut ct = enc.update(&pt);
                ct.extend(enc.finalize().expect("ecb final"));
                assert_eq!(ct.len() % 16, 0, "{} 密文不是 16 的倍数", algo);
                assert!(ct.len() > pt.len(), "{} 应当有 padding", algo);

                let mut dec = CipherContext::new(algo, &key, &[], true).expect("ecb dec");
                let mut out = dec.update(&ct);
                out.extend(dec.finalize().expect("ecb dec final"));
                assert_eq!(out, pt, "{} 往返不一致（ptlen={}）", algo, ptlen);
            }
        }

        // CCM（AEAD）：enc → tag → dec 必须还原
        for (algo, klen) in [("aes-128-ccm", 16usize), ("aes-192-ccm", 24), ("aes-256-ccm", 32)] {
            let key = vec![1u8; klen];
            let iv = vec![2u8; 12];
            let pt = b"the quick brown fox".to_vec();
            let mut enc = CipherContext::new(algo, &key, &iv, false).expect("ccm enc");
            let mut ct = enc.update(&pt);
            ct.extend(enc.finalize().expect("ccm final"));
            let tag = enc.get_auth_tag().expect("ccm tag").to_vec();
            assert_eq!(ct.len(), pt.len(), "{} 密文长度不对", algo);
            assert_eq!(tag.len(), 16, "{} tag 长度不对", algo);

            let mut dec = CipherContext::new(algo, &key, &iv, true).expect("ccm dec");
            dec.set_auth_tag(&tag);
            dec.update(&ct);
            assert_eq!(dec.finalize().expect("ccm dec final"), pt, "{} 往返不一致", algo);
        }

        // CFB128 / OFB（流，增量）：enc → dec 必须还原；密文长度 == 明文长度
        for (algo, klen) in [
            ("aes-128-cfb", 16usize), ("aes-192-cfb", 24), ("aes-256-cfb", 32),
            ("aes-128-ofb", 16), ("aes-192-ofb", 24), ("aes-256-ofb", 32),
        ] {
            let key = vec![1u8; klen];
            let iv = vec![2u8; 16];
            let pt: Vec<u8> = (0..40).map(|i| (i * 3 + 1) as u8).collect();

            let mut enc = CipherContext::new(algo, &key, &iv, false).expect("stream enc");
            let ct = enc.update(&pt);
            assert!(enc.finalize().is_ok(), "{} final 失败", algo);
            assert_eq!(ct.len(), pt.len(), "{} 密文长度不对", algo);

            let mut dec = CipherContext::new(algo, &key, &iv, true).expect("stream dec");
            let out = dec.update(&ct);
            assert!(dec.finalize().is_ok(), "{} dec final 失败", algo);
            assert_eq!(out, pt, "{} 往返不一致", algo);
        }

        // XTS：按扇区（16 的倍数）；enc → dec 必须还原
        for (algo, klen) in [("aes-128-xts", 32usize), ("aes-256-xts", 64)] {
            let key = vec![1u8; klen];
            let iv = vec![2u8; 16];
            let pt: Vec<u8> = (0..64).map(|i| (i * 5 + 1) as u8).collect();

            let mut enc = CipherContext::new(algo, &key, &iv, false).expect("xts enc");
            let ct = enc.update(&pt);
            assert!(enc.finalize().is_ok(), "{} final 失败", algo);
            assert_eq!(ct.len(), pt.len(), "{} 密文长度不对", algo);
            assert_ne!(ct, pt, "{} 没加密？", algo);

            let mut dec = CipherContext::new(algo, &key, &iv, true).expect("xts dec");
            let out = dec.update(&ct);
            assert!(dec.finalize().is_ok(), "{} dec final 失败", algo);
            assert_eq!(out, pt, "{} 往返不一致", algo);
        }
    }

    /// XTS 的长度约束（非空且 16 的倍数）必须**响亮报错**，不能静默出空。
    #[test]
    fn xts_rejects_invalid_length_loudly() {
        let key = vec![1u8; 32];
        let iv = vec![2u8; 16];
        for len in [0usize, 15, 17] {
            let mut enc = CipherContext::new("aes-128-xts", &key, &iv, false).unwrap();
            let out = enc.update(&vec![7u8; len]);
            assert!(out.is_empty());
            assert!(enc.finalize().is_err(), "len={} 该报错，不能静默", len);
        }
    }

    /// ⚠️⚠️ **回归判据**（本轮实测的堆越界）：`rn_crypto_cipher_final` **必须**校验容量。
    ///
    /// 背景：AEAD 是「缓冲到 final 一次性输出」⇒ `final` 会一次吐出整个明文。
    /// 调用方（C++）若按「32 字节够用」的旧假设给小了缓冲区，就是**堆越界**——
    /// 实测在 Release 下表现为「进程退出时 `libsystem_malloc` 报 bad free」，
    /// 且**间歇性**（10 次里崩 6 次），极难定位。
    /// ⇒ 现在 `out_cap` 不足时返回 **-1**，把「静默越界」变成**确定性失败**。
    #[test]
    fn cipher_final_rejects_undersized_buffer() {
        let key = vec![1u8; 32];
        let iv = vec![2u8; 12];
        let pt = vec![0x33u8; 128];

        // 用原始指针走一遍 FFI（与 C++ 调用方式一致）
        let enc = Box::into_raw(Box::new(
            CipherContext::new("aes-256-gcm", &key, &iv, false).unwrap(),
        ));
        let mut buf = [0u8; 256];
        let n = rn_crypto_cipher_update(enc, pt.as_ptr(), pt.len(), buf.as_mut_ptr());
        assert_eq!(n, 0, "AEAD 的 update 应当只缓冲");

        // 容量足够 ⇒ 正常
        let full = rn_crypto_cipher_final(enc, buf.as_mut_ptr(), buf.len());
        assert_eq!(full, pt.len() as i32, "容量足够时应当返回明文长度");

        // 换一个新 ctx：容量不足 ⇒ **必须返回 -1**，而不是越界写
        let enc2 = Box::into_raw(Box::new(
            CipherContext::new("aes-256-gcm", &key, &iv, false).unwrap(),
        ));
        let n2 = rn_crypto_cipher_update(enc2, pt.as_ptr(), pt.len(), buf.as_mut_ptr());
        assert_eq!(n2, 0);
        let too_small = rn_crypto_cipher_final(enc2, buf.as_mut_ptr(), 32);
        assert_eq!(too_small, -1, "容量不足必须返回 -1（不能越界写）");

        // 出错时也必须是 -1（不能是 0 —— 0 与「输出为空」不可区分）
        let bad_tag = vec![0u8; 16];
        let dec = Box::into_raw(Box::new(
            CipherContext::new("aes-256-gcm", &key, &iv, true).unwrap(),
        ));
        rn_crypto_cipher_set_auth_tag(dec, bad_tag.as_ptr(), bad_tag.len());
        let ct = vec![0u8; 128];
        rn_crypto_cipher_update(dec, ct.as_ptr(), ct.len(), buf.as_mut_ptr());
        assert_eq!(
            rn_crypto_cipher_final(dec, buf.as_mut_ptr(), buf.len()),
            -1,
            "认证失败必须返回 -1（不能静默返回 0）"
        );

        unsafe {
            drop(Box::from_raw(enc));
            drop(Box::from_raw(enc2));
            drop(Box::from_raw(dec));
        }
    }
}
