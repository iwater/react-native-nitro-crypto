//! ECDH module with multi-curve support
//! Supports: P-256, P-384, P-521, secp256k1, X25519, X448
//! Corresponds to Node.js crypto.ECDH and crypto.diffieHellman

use elliptic_curve::{
    ecdh::diffie_hellman,
    sec1::{EncodedPoint, FromEncodedPoint, ToEncodedPoint},
    CurveArithmetic, PublicKey as EcPublicKey, SecretKey as EcSecretKey,
};
use k256::Secp256k1;
use p256::NistP256;
use p384::NistP384;
use p521::NistP521;
use x25519_dalek::{StaticSecret as X25519Secret, PublicKey as X25519PublicKey};
use x448::{Secret as X448Secret, PublicKey as X448PublicKey};
use rand::{rngs::OsRng, RngCore};
use std::slice;

/// Supported ECDH curves
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EcdhCurve {
    P256,
    P384,
    P521,
    K256,
    X25519,
    X448,
}

impl EcdhCurve {
    pub fn from_name(name: &str) -> Option<Self> {
        // ⚠️ 大小写不敏感 —— node 对曲线名也是大小写不敏感的。
        // 声明表（`keygen::SUPPORTED_CURVES`）用的是 **node 的规范名**，
        // 这里的别名只用于**接受输入**。
        match name.to_lowercase().as_str() {
            "prime256v1" | "secp256r1" | "p-256" | "p256" => Some(EcdhCurve::P256),
            "secp384r1" | "p-384" | "p384" => Some(EcdhCurve::P384),
            "secp521r1" | "p-521" | "p521" => Some(EcdhCurve::P521),
            "secp256k1" => Some(EcdhCurve::K256),
            "x25519" | "curve25519" => Some(EcdhCurve::X25519),
            "x448" | "curve448" => Some(EcdhCurve::X448),
            _ => None,
        }
    }
}

/// 素数域曲线（P-256 / P-384 / P-521 / secp256k1）的**通用**持有者。
///
/// 这四条的 API 形状**完全一样**（都是 `elliptic_curve` 的泛型），所以**一份实现覆盖四条**
/// —— 避免「改了 P-256 忘了 secp256k1」这类漂移（与 `cipher.rs` 的 GCM 三档同一个思路）。
struct EcKeys<C: CurveArithmetic> {
    private: Option<EcSecretKey<C>>,
    public: Option<EcPublicKey<C>>,
}

impl<C> EcKeys<C>
where
    C: CurveArithmetic,
    // ⚠️ `CurveArithmetic` 单独不够，SEC1 的编解码还要两条：
    //    · 字段长度得是 `ModulusSize`（决定点编码长度）；
    //    · 仿射点本身要能 SEC1 编解码。
    //    `elliptic-curve` 0.13 没把这两条放进 `CurveArithmetic` 的可见 supertrait 里。
    C::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    C::AffinePoint: FromEncodedPoint<C> + ToEncodedPoint<C>,
{
    fn new() -> Self {
        Self { private: None, public: None }
    }

    fn generate(&mut self) -> Vec<u8> {
        let secret = EcSecretKey::<C>::random(&mut OsRng);
        let public = secret.public_key();
        // 未压缩 SEC1 点（与 node 的 `getPublicKey()` 默认一致）
        let out = public.to_encoded_point(false).as_bytes().to_vec();
        self.private = Some(secret);
        self.public = Some(public);
        out
    }

    fn compute_secret(&self, other_public_key: &[u8]) -> Option<Vec<u8>> {
        let private = self.private.as_ref()?;
        let encoded = EncodedPoint::<C>::from_bytes(other_public_key).ok()?;
        let other_public = EcPublicKey::<C>::from_encoded_point(&encoded);
        if other_public.is_none().into() {
            return None;
        }
        let shared = diffie_hellman(
            private.to_nonzero_scalar(),
            other_public.unwrap().as_affine(),
        );
        Some(shared.raw_secret_bytes().to_vec())
    }

    fn private_bytes(&self) -> Option<Vec<u8>> {
        self.private.as_ref().map(|k| k.to_bytes().to_vec())
    }

    fn public_bytes(&self, compressed: bool) -> Option<Vec<u8>> {
        self.public
            .as_ref()
            .map(|k| k.to_encoded_point(compressed).as_bytes().to_vec())
    }

    fn set_private(&mut self, key_bytes: &[u8]) -> bool {
        match EcSecretKey::<C>::from_slice(key_bytes) {
            Ok(secret) => {
                self.public = Some(secret.public_key());
                self.private = Some(secret);
                true
            }
            Err(_) => false,
        }
    }

    fn set_public(&mut self, key_bytes: &[u8]) -> bool {
        let encoded = match EncodedPoint::<C>::from_bytes(key_bytes) {
            Ok(e) => e,
            Err(_) => return false,
        };
        let public = EcPublicKey::<C>::from_encoded_point(&encoded);
        if public.is_none().into() {
            return false;
        }
        self.public = Some(public.unwrap());
        true
    }
}

/// Unified key storage for different curves
enum KeyPair {
    P256(EcKeys<NistP256>),
    P384(EcKeys<NistP384>),
    P521(EcKeys<NistP521>),
    K256(EcKeys<Secp256k1>),
    X25519 {
        private: Option<X25519Secret>,
        public: Option<X25519PublicKey>,
    },
    X448 {
        private: Option<X448Secret>,
        public: Option<X448PublicKey>,
    },
}

pub struct ECDH {
    curve: EcdhCurve,
    keys: KeyPair,
}

impl ECDH {
    pub fn new(curve: EcdhCurve) -> Self {
        let keys = match curve {
            EcdhCurve::P256 => KeyPair::P256(EcKeys::new()),
            EcdhCurve::P384 => KeyPair::P384(EcKeys::new()),
            EcdhCurve::P521 => KeyPair::P521(EcKeys::new()),
            EcdhCurve::K256 => KeyPair::K256(EcKeys::new()),
            EcdhCurve::X25519 => KeyPair::X25519 { private: None, public: None },
            EcdhCurve::X448 => KeyPair::X448 { private: None, public: None },
        };
        Self { curve, keys }
    }

    pub fn generate_keys(&mut self) -> Vec<u8> {
        match &mut self.keys {
            KeyPair::P256(k) => k.generate(),
            KeyPair::P384(k) => k.generate(),
            KeyPair::P521(k) => k.generate(),
            KeyPair::K256(k) => k.generate(),
            KeyPair::X25519 { private, public } => {
                let secret = X25519Secret::random_from_rng(OsRng);
                let pub_key = X25519PublicKey::from(&secret);
                let result = pub_key.as_bytes().to_vec();
                *private = Some(secret);
                *public = Some(pub_key);
                result
            }
            KeyPair::X448 { private, public } => {
                // Generate random 56 bytes for private key
                let mut priv_bytes = [0u8; 56];
                OsRng.fill_bytes(&mut priv_bytes);
                let secret = X448Secret::from(priv_bytes);
                let pub_key = X448PublicKey::from(&secret);
                let result = pub_key.as_bytes().to_vec();
                *private = Some(secret);
                *public = Some(pub_key);
                result
            }
        }
    }

    pub fn compute_secret(&self, other_public_key: &[u8]) -> Option<Vec<u8>> {
        match &self.keys {
            KeyPair::P256(k) => k.compute_secret(other_public_key),
            KeyPair::P384(k) => k.compute_secret(other_public_key),
            KeyPair::P521(k) => k.compute_secret(other_public_key),
            KeyPair::K256(k) => k.compute_secret(other_public_key),
            KeyPair::X25519 { private, .. } => {
                let priv_key = private.as_ref()?;
                if other_public_key.len() != 32 {
                    return None;
                }
                let mut other_bytes = [0u8; 32];
                other_bytes.copy_from_slice(other_public_key);
                let other_pub = X25519PublicKey::from(other_bytes);
                let shared = priv_key.diffie_hellman(&other_pub);
                Some(shared.as_bytes().to_vec())
            }
            KeyPair::X448 { private, .. } => {
                let priv_key = private.as_ref()?;
                if other_public_key.len() != 56 {
                    return None;
                }
                let other_pub = X448PublicKey::from_bytes(other_public_key)?;
                let shared = priv_key.as_diffie_hellman(&other_pub)?;
                Some(shared.as_bytes().to_vec())
            }
        }
    }

    pub fn get_private_key(&self) -> Option<Vec<u8>> {
        match &self.keys {
            KeyPair::P256(k) => k.private_bytes(),
            KeyPair::P384(k) => k.private_bytes(),
            KeyPair::P521(k) => k.private_bytes(),
            KeyPair::K256(k) => k.private_bytes(),
            KeyPair::X25519 { private, .. } => {
                private.as_ref().map(|k| k.as_bytes().to_vec())
            }
            KeyPair::X448 { private, .. } => {
                private.as_ref().map(|k| k.as_bytes().to_vec())
            }
        }
    }

    pub fn get_public_key(&self, compressed: bool) -> Option<Vec<u8>> {
        match &self.keys {
            KeyPair::P256(k) => k.public_bytes(compressed),
            KeyPair::P384(k) => k.public_bytes(compressed),
            KeyPair::P521(k) => k.public_bytes(compressed),
            KeyPair::K256(k) => k.public_bytes(compressed),
            KeyPair::X25519 { public, .. } => {
                // X25519 doesn't have compression concept
                public.as_ref().map(|k| k.as_bytes().to_vec())
            }
            KeyPair::X448 { public, .. } => {
                // X448 doesn't have compression concept
                public.as_ref().map(|k| k.as_bytes().to_vec())
            }
        }
    }

    pub fn set_private_key(&mut self, key_bytes: &[u8]) -> bool {
        match &mut self.keys {
            KeyPair::P256(k) => k.set_private(key_bytes),
            KeyPair::P384(k) => k.set_private(key_bytes),
            KeyPair::P521(k) => k.set_private(key_bytes),
            KeyPair::K256(k) => k.set_private(key_bytes),
            KeyPair::X25519 { private, public } => {
                if key_bytes.len() != 32 {
                    return false;
                }
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(key_bytes);
                let secret = X25519Secret::from(bytes);
                let pub_key = X25519PublicKey::from(&secret);
                *private = Some(secret);
                *public = Some(pub_key);
                true
            }
            KeyPair::X448 { private, public } => {
                if key_bytes.len() != 56 {
                    return false;
                }
                let mut bytes = [0u8; 56];
                bytes.copy_from_slice(key_bytes);
                let secret = match X448Secret::from_bytes(&bytes) {
                    Some(s) => s,
                    None => return false,
                };
                let pub_key = X448PublicKey::from(&secret);
                *private = Some(secret);
                *public = Some(pub_key);
                true
            }
        }
    }

    pub fn set_public_key(&mut self, key_bytes: &[u8]) -> bool {
        match &mut self.keys {
            KeyPair::P256(k) => k.set_public(key_bytes),
            KeyPair::P384(k) => k.set_public(key_bytes),
            KeyPair::P521(k) => k.set_public(key_bytes),
            KeyPair::K256(k) => k.set_public(key_bytes),
            KeyPair::X25519 { public, .. } => {
                if key_bytes.len() != 32 {
                    return false;
                }
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(key_bytes);
                *public = Some(X25519PublicKey::from(bytes));
                true
            }
            KeyPair::X448 { public, .. } => {
                if key_bytes.len() != 56 {
                    return false;
                }
                let pub_key = match X448PublicKey::from_bytes(key_bytes) {
                    Some(pk) => pk,
                    None => return false,
                };
                *public = Some(pub_key);
                true
            }
        }
    }

    pub fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        // ⚠️ 这里**刻意不用泛型**：`ecdsa::SigningKey<C>` 的 bound 很深
        //    （`C::Scalar: SignPrimitive<C>`、`<C::FieldBytesSize as Add>::Output: ArrayLength<u8>` …），
        //    写泛型会随 crate 版本漂；具体类型天然满足。
        //    `sign` 是**非 node 的**扩展（node 的 `ECDH` 没有 `sign`），这点重复可以接受。
        // ⚠️ **P-521 没有 ECDSA**：`p521` 0.13 没实现 `DigestPrimitive`
        //    （P-521 的标准摘要应是 SHA-512），所以拿不到签名路径 ⇒ 返回 `None`。
        //    **登记，不假装支持**（node 的 ECDH 本来也没有 sign，无兼容影响）。
        match &self.keys {
            KeyPair::P256(k) => k.private.as_ref().map(|p| {
                let sig: p256::ecdsa::Signature =
                    ecdsa::signature::Signer::sign(&p256::ecdsa::SigningKey::from(p), data);
                sig.to_der().as_bytes().to_vec()
            }),
            KeyPair::P384(k) => k.private.as_ref().map(|p| {
                let sig: p384::ecdsa::Signature =
                    ecdsa::signature::Signer::sign(&p384::ecdsa::SigningKey::from(p), data);
                sig.to_der().as_bytes().to_vec()
            }),
            KeyPair::K256(k) => k.private.as_ref().map(|p| {
                let sig: k256::ecdsa::Signature =
                    ecdsa::signature::Signer::sign(&k256::ecdsa::SigningKey::from(p), data);
                sig.to_der().as_bytes().to_vec()
            }),
            // P-521（无 ECDSA，见上）/ X25519 / X448
            _ => None,
        }
    }

    pub fn get_curve(&self) -> EcdhCurve {
        self.curve
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_new(
    curve: *const u8,
    curve_len: usize
) -> *mut ECDH {
    if curve.is_null() || curve_len == 0 {
        return std::ptr::null_mut();
    }
    
    let curve_slice = unsafe { slice::from_raw_parts(curve, curve_len) };
    let curve_str = match std::str::from_utf8(curve_slice) {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut()
    };
    
    let curve = match EcdhCurve::from_name(curve_str) {
        Some(c) => c,
        None => return std::ptr::null_mut()
    };
    
    Box::into_raw(Box::new(ECDH::new(curve)))
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_free(ecdh: *mut ECDH) {
    if !ecdh.is_null() {
        unsafe { drop(Box::from_raw(ecdh)); }
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_generate_keys(
    ecdh: *mut ECDH,
    out: *mut u8
) -> usize {
    if ecdh.is_null() { return 0; }
    
    let ecdh = unsafe { &mut *ecdh };
    let pub_key = ecdh.generate_keys();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, pub_key.len());
            out_slice.copy_from_slice(&pub_key);
        }
    }
    
    pub_key.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_compute_secret(
    ecdh: *const ECDH,
    other_pub: *const u8,
    other_len: usize,
    out: *mut u8
) -> usize {
    if ecdh.is_null() || other_pub.is_null() { return 0; }
    
    let ecdh = unsafe { &*ecdh };
    let other_slice = unsafe { slice::from_raw_parts(other_pub, other_len) };
    
    match ecdh.compute_secret(other_slice) {
        Some(secret) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, secret.len());
                    out_slice.copy_from_slice(&secret);
                }
            }
            secret.len()
        }
        None => 0
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_get_private_key(
    ecdh: *const ECDH,
    out: *mut u8
) -> usize {
    if ecdh.is_null() { return 0; }
    
    let ecdh = unsafe { &*ecdh };
    match ecdh.get_private_key() {
        Some(key) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, key.len());
                    out_slice.copy_from_slice(&key);
                }
            }
            key.len()
        }
        None => 0
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_get_public_key(
    ecdh: *const ECDH,
    compressed: bool,
    out: *mut u8
) -> usize {
    if ecdh.is_null() { return 0; }
    
    let ecdh = unsafe { &*ecdh };
    match ecdh.get_public_key(compressed) {
        Some(key) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, key.len());
                    out_slice.copy_from_slice(&key);
                }
            }
            key.len()
        }
        None => 0
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_set_private_key(
    ecdh: *mut ECDH,
    key: *const u8,
    key_len: usize
) -> bool {
    if ecdh.is_null() || key.is_null() { return false; }
    
    let ecdh = unsafe { &mut *ecdh };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    ecdh.set_private_key(key_slice)
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_set_public_key(
    ecdh: *mut ECDH,
    key: *const u8,
    key_len: usize
) -> bool {
    if ecdh.is_null() || key.is_null() { return false; }
    
    let ecdh = unsafe { &mut *ecdh };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    ecdh.set_public_key(key_slice)
}

#[no_mangle]
pub extern "C" fn rn_crypto_ecdh_sign(
    ecdh: *const ECDH,
    data: *const u8,
    data_len: usize,
    out: *mut u8
) -> usize {
    if ecdh.is_null() || data.is_null() { return 0; }
    
    let ecdh = unsafe { &*ecdh };
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    
    match ecdh.sign(data_slice) {
        Some(sig) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, sig.len());
                    out_slice.copy_from_slice(&sig);
                }
            }
            sig.len()
        }
        None => 0
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_key_exchange() {
        // Alice generates keys
        let mut alice = ECDH::new(EcdhCurve::X25519);
        let alice_pub = alice.generate_keys();
        
        // Bob generates keys
        let mut bob = ECDH::new(EcdhCurve::X25519);
        let bob_pub = bob.generate_keys();
        
        // Compute shared secrets
        let alice_secret = alice.compute_secret(&bob_pub).unwrap();
        let bob_secret = bob.compute_secret(&alice_pub).unwrap();
        
        // Should be equal
        assert_eq!(alice_secret, bob_secret);
        assert_eq!(alice_secret.len(), 32);
    }

    #[test]
    fn test_p256_key_exchange() {
        let mut alice = ECDH::new(EcdhCurve::P256);
        let alice_pub = alice.generate_keys();
        
        let mut bob = ECDH::new(EcdhCurve::P256);
        let bob_pub = bob.generate_keys();
        
        let alice_secret = alice.compute_secret(&bob_pub).unwrap();
        let bob_secret = bob.compute_secret(&alice_pub).unwrap();
        
        assert_eq!(alice_secret, bob_secret);
        assert_eq!(alice_secret.len(), 32); // P-256 shared secret is 32 bytes
    }

    #[test]
    fn test_p256_ecdsa_sign() {
        let mut ecdh = ECDH::new(EcdhCurve::P256);
        ecdh.generate_keys();
        
        let data = b"Hello, ECDSA!";
        let signature = ecdh.sign(data).expect("Signing failed");
        
        assert!(!signature.is_empty());
        // ECDSA DER signature is variable length but roughly 70-72 bytes for P-256
        assert!(signature.len() >= 64);
    }

    /// ⚠️ 关键不变量（排修序第 3 条）：**`getCurves()` 报的每条曲线都必须真的能用 `createECDH`**
    /// —— node 里两者是同一集合，这里不能自相矛盾。
    ///
    /// 判据是**双方密钥协商往返**（两侧算出的共享密钥必须相等）—— 这才证明曲线真的在算，
    /// 而不是「构造函数没抛」。
    #[test]
    fn every_reported_curve_supports_key_exchange() {
        for name in crate::keygen::SUPPORTED_CURVES {
            let curve = EcdhCurve::from_name(name).unwrap_or_else(|| {
                panic!("{} 在 SUPPORTED_CURVES 里，但 EcdhCurve::from_name 不认", name)
            });

            let mut alice = ECDH::new(curve);
            let alice_pub = alice.generate_keys();
            let mut bob = ECDH::new(curve);
            let bob_pub = bob.generate_keys();

            assert!(!alice_pub.is_empty(), "{} 的 generate_keys 返回空", name);
            assert_ne!(alice_pub, bob_pub, "{} 两次生成的公钥相同（不可能）", name);

            let a = alice
                .compute_secret(&bob_pub)
                .unwrap_or_else(|| panic!("{} 的 compute_secret 失败", name));
            let b = bob
                .compute_secret(&alice_pub)
                .unwrap_or_else(|| panic!("{} 的 compute_secret 失败（对侧）", name));
            assert_eq!(a, b, "{} 两侧共享密钥不一致", name);
            assert!(!a.is_empty(), "{} 共享密钥为空", name);

            // 私钥写出再读回 ⇒ 公钥必须一致（get/set 往返）
            let priv_bytes = alice.get_private_key().expect("get_private_key");
            let pub_bytes = alice.get_public_key(false).expect("get_public_key");
            let mut restored = ECDH::new(curve);
            assert!(restored.set_private_key(&priv_bytes), "{} set_private_key 失败", name);
            assert_eq!(
                restored.get_public_key(false).expect("restored public"),
                pub_bytes,
                "{} set_private_key 后公钥不一致",
                name
            );

            // 压缩点必须比未压缩短（EC 曲线才有这个概念）
            let compressed = alice.get_public_key(true).expect("get_public_key(true)");
            assert!(
                compressed.len() < pub_bytes.len(),
                "{} 的压缩公钥（{} B）应当比未压缩（{} B）短",
                name,
                compressed.len(),
                pub_bytes.len()
            );

            // 对端公钥能被 set_public_key 接受
            let mut peer = ECDH::new(curve);
            assert!(peer.set_public_key(&bob_pub), "{} set_public_key 失败", name);
        }
    }

    /// `getCurves()` 报的**每条**都必须被 `EcdhCurve::from_name` 认出来；
    /// 且 ECDH 认的 4 条 **EC 规范名**都必须在声明表里。
    /// （`x25519` / `x448` 不在 `getCurves()` 里 —— node 也不列它们，属**刻意**。）
    #[test]
    fn reported_curves_and_ecdh_names_agree() {
        for name in crate::keygen::SUPPORTED_CURVES {
            assert!(EcdhCurve::from_name(name).is_some(), "{} 不被 ECDH 认", name);
        }
        for name in ["prime256v1", "secp384r1", "secp521r1", "secp256k1"] {
            assert!(
                crate::keygen::SUPPORTED_CURVES.contains(&name),
                "{} 不在声明表里",
                name
            );
            assert!(EcdhCurve::from_name(name).is_some(), "{} 不被 ECDH 认", name);
        }
    }

    /// 别名（node 之外的拼法）必须被接受，但**不进声明表**。
    #[test]
    fn ecdh_accepts_aliases_but_declares_canonical_names() {
        for (alias, canonical) in [
            ("p-256", "prime256v1"),
            ("P-256", "prime256v1"),
            ("secp256r1", "prime256v1"),
            ("p-384", "secp384r1"),
            ("P-384", "secp384r1"),
            ("p-521", "secp521r1"),
            ("P-521", "secp521r1"),
            ("curve25519", "x25519"),
            ("curve448", "x448"),
        ] {
            assert_eq!(
                EcdhCurve::from_name(alias),
                EcdhCurve::from_name(canonical),
                "{} 应当与 {} 同曲线",
                alias,
                canonical
            );
            assert!(
                !crate::keygen::SUPPORTED_CURVES.contains(&alias),
                "别名 {} 不该出现在声明表里",
                alias
            );
        }
        for bad in ["p-224", "brainpoolP256r1", "secp112r1", ""] {
            assert!(EcdhCurve::from_name(bad).is_none(), "{} 没实现，却被接受了", bad);
        }
    }
}
