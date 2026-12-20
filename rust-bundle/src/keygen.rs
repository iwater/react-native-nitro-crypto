use crate::keys::{KeyObject, KeyType, AsymmetricKeyType};
use rsa::{RsaPrivateKey, RsaPublicKey};
// use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use p256::elliptic_curve::rand_core::OsRng;
// use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng as RsaOsRng;
use std::ffi::CStr;
use std::os::raw::c_char;

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_rsa(
    modulus_bits: u32,
    _public_exponent: u32, // RSA crate assumes 65537 usually, custom exponent support varies
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    let mut rng = RsaOsRng;
    // RSA Key Gen
    let private_key = match RsaPrivateKey::new(&mut rng, modulus_bits as usize) {
         Ok(k) => k,
         Err(_) => return -1,
    };
    let public_key = RsaPublicKey::from(&private_key);

    // Export to DER
    // Private: PKCS#8 or PKCS#1? logical to use PKCS#1 for RSA usually or PKCS#8 generic. 
    // keys.rs supports both. Let's use PKCS#1 for RSA specific or PKCS#8. 
    // Node.js often defaults to PKCS#8 for private. 
    let priv_der = match private_key.to_pkcs8_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };
    // Public: SPKI (X.509)
    let pub_der = match public_key.to_public_key_der() {
         Ok(doc) => doc.as_bytes().to_vec(),
         Err(_) => return -2,
    };

    let key_obj_priv = Box::new(KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Rsa,
        data: priv_der,
        dh_prime: None,
        dh_generator: None,
    });
    let key_obj_pub = Box::new(KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Rsa,
        data: pub_der,
        dh_prime: None,
        dh_generator: None,
    });

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

/// 支持的 EC 曲线表 —— **名字表与分发由同一份数据展开**。
///
/// `SUPPORTED_CURVES` 用 **node 的规范名**（即 `crypto.getCurves()` 的返回值），
/// 别名（含大写 `P-256` 与小写 `p-256`）只用于**接受输入**，不进声明表。
///
/// 为什么这么做：原先 `getCurves()` 在 JS 侧手写，返回的是小写 `p-256`/`p-384`/`p-521`，
/// 而本文件的 match **只认大写 `P-256` 或 `prime256v1`** ⇒ node 上成立的
/// `for (const c of getCurves()) generateKeyPairSync('ec', {namedCurve: c})`
/// 7 个里炸 4 个。
macro_rules! ec_curve_table {
    ($($canon:literal => [$($alias:literal),*] => $gen:expr;)*) => {
        /// 支持的 EC 曲线名（**node 的规范名**），由 `ec_curve_table!` 与下面的分发同源展开。
        pub const SUPPORTED_CURVES: &[&str] = &[$($canon),*];

        /// 曲线名 → (私钥 DER, 公钥 DER)。**唯一的名字分发点**。
        /// `Err(-2)` = DER 编码失败；`Err(-3)` = 不支持的曲线（与原来的 FFI 错误码一致）。
        pub(crate) fn ec_keypair_der(curve: &str) -> Result<(Vec<u8>, Vec<u8>), i32> {
            match curve {
                $($canon $(| $alias)* => $gen,)*
                _ => Err(-3), // Unsupported curve
            }
        }
    };
}

ec_curve_table! {
    "prime256v1" => ["P-256", "secp256r1", "p-256", "p256"] => {
        let secret_key = p256::SecretKey::random(&mut OsRng);
        let public_key = secret_key.public_key();
        let priv_der = match secret_key.to_pkcs8_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        let pub_der = match public_key.to_public_key_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        Ok((priv_der, pub_der))
    };
    "secp384r1" => ["P-384", "p-384"] => {
        let secret_key = p384::SecretKey::random(&mut OsRng);
        let public_key = secret_key.public_key();
        let priv_der = match secret_key.to_pkcs8_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        let pub_der = match public_key.to_public_key_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        Ok((priv_der, pub_der))
    };
    "secp521r1" => ["P-521", "p-521"] => {
        let secret_key = p521::SecretKey::random(&mut OsRng);
        let public_key = secret_key.public_key();
        let priv_der = match secret_key.to_pkcs8_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        let pub_der = match public_key.to_public_key_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        Ok((priv_der, pub_der))
    };
    "secp256k1" => [] => {
        let secret_key = k256::SecretKey::random(&mut OsRng);
        let public_key = secret_key.public_key();
        let priv_der = match secret_key.to_pkcs8_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        let pub_der = match public_key.to_public_key_der() {
            Ok(doc) => doc.as_bytes().to_vec(),
            Err(_) => return Err(-2),
        };
        Ok((priv_der, pub_der))
    };
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_ec(
    curve_name: *const c_char,
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    if curve_name.is_null() { return -1; }
    let curve = unsafe { CStr::from_ptr(curve_name).to_string_lossy() };

    let (priv_der, pub_der): (Vec<u8>, Vec<u8>) = match ec_keypair_der(curve.as_ref()) {
        Ok(v) => v,
        Err(code) => return code,
    };

    let key_obj_priv = Box::new(KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Ec,
        data: priv_der,
        dh_prime: None,
        dh_generator: None,
    });
    let key_obj_pub = Box::new(KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Ec,
        data: pub_der,
        dh_prime: None,
        dh_generator: None,
    });

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }
    
    0
}


#[no_mangle]
pub extern "C" fn rn_crypto_keygen_secret(
    length: usize,
    out_key: *mut *mut KeyObject
) -> i32 {
    let mut data = vec![0u8; length];
    use rand::RngCore;
    RsaOsRng.fill_bytes(&mut data);

    let key_obj = Box::new(KeyObject::new_secret(&data));
    unsafe {
        *out_key = Box::into_raw(key_obj);
    }
    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_ed25519(
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::pkcs8::EncodePublicKey;
    use rand::RngCore;

    let mut csprng = rand::rngs::OsRng;
    let mut secret_bytes = [0u8; 32];
    csprng.fill_bytes(&mut secret_bytes);
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let verifying_key = signing_key.verifying_key();

    // Export Private PKCS#8
    let priv_der = match signing_key.to_pkcs8_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    // Export Public SPKI
    let pub_der = match verifying_key.to_public_key_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    let key_obj_priv = Box::new(KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Ed25519,
        data: priv_der,
        dh_prime: None,
        dh_generator: None,
    });
    let key_obj_pub = Box::new(KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Ed25519,
        data: pub_der,
        dh_prime: None,
        dh_generator: None,
    });

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_x25519(
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    use x25519_dalek::{StaticSecret, PublicKey as X25519PublicKey};
    use rand::rngs::OsRng;

    let secret = StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);

    let priv_bytes = secret.as_bytes();
    let pub_bytes = public.as_bytes();

    let key_obj_priv = match KeyObject::new_from_raw(priv_bytes, AsymmetricKeyType::X25519, false) {
        Ok(k) => Box::new(k),
        Err(_) => return -2,
    };
    let key_obj_pub = match KeyObject::new_from_raw(pub_bytes, AsymmetricKeyType::X25519, true) {
        Ok(k) => Box::new(k),
        Err(_) => return -2,
    };

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_ed448(
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    use ed448_goldilocks_plus::SigningKey as Ed448SigningKey;
    use ed448_goldilocks_plus::pkcs8::EncodePrivateKey;
    use ed448_goldilocks_plus::pkcs8::EncodePublicKey;
    use rand::RngCore;

    let mut csprng = rand::rngs::OsRng;
    let mut secret_bytes = [0u8; 57]; // Ed448 secret key is 57 bytes
    csprng.fill_bytes(&mut secret_bytes);
    
    let signing_key = match Ed448SigningKey::try_from(&secret_bytes[..]) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let verifying_key = signing_key.verifying_key();

    // Export Private PKCS#8
    let priv_der = match signing_key.to_pkcs8_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    // Export Public SPKI
    let pub_der = match verifying_key.to_public_key_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    let key_obj_priv = Box::new(KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Ed448,
        data: priv_der,
        dh_prime: None,
        dh_generator: None,
    });
    let key_obj_pub = Box::new(KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Ed448,
        data: pub_der,
        dh_prime: None,
        dh_generator: None,
    });

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_x448(
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    use x448::{Secret as X448Secret, PublicKey as X448PublicKey};
    use rand::RngCore;

    let mut csprng = rand::rngs::OsRng;
    let mut secret_bytes = [0u8; 56]; // X448 key is 56 bytes
    csprng.fill_bytes(&mut secret_bytes);
    
    let secret = X448Secret::from(secret_bytes);
    let public = X448PublicKey::from(&secret);

    let priv_bytes = secret.as_bytes();
    let pub_bytes = public.as_bytes();

    let key_obj_priv = match KeyObject::new_from_raw(priv_bytes, AsymmetricKeyType::X448, false) {
        Ok(k) => Box::new(k),
        Err(_) => return -2,
    };
    let key_obj_pub = match KeyObject::new_from_raw(pub_bytes, AsymmetricKeyType::X448, true) {
        Ok(k) => Box::new(k),
        Err(_) => return -2,
    };

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_keygen_dsa(
    size_l: u32,
    size_n: u32,
    out_pub: *mut *mut KeyObject,
    out_priv: *mut *mut KeyObject
) -> i32 {
    use dsa::{Components, SigningKey, KeySize};
    use dsa::pkcs8::{EncodePublicKey, EncodePrivateKey};
    use rand::rngs::OsRng;

    let mut rng = OsRng;
    
    // Map sizes to KeySize enum
    let key_size = match (size_l, size_n) {
        (1024, 160) => {
             #[allow(deprecated)]
             KeySize::DSA_1024_160
        },
        (2048, 224) => KeySize::DSA_2048_224,
        (2048, 256) => KeySize::DSA_2048_256,
        (3072, 256) => KeySize::DSA_3072_256,
        _ => return -1,
    };

    // Generate KeyPair
    // In dsa 0.6, generating components and key:
    let components = Components::generate(&mut rng, key_size);
    let signing_key = SigningKey::generate(&mut rng, components);
    let verifying_key = signing_key.verifying_key();

    // Export Private PKCS#8
    let priv_der = match signing_key.to_pkcs8_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    // Export Public SPKI
    let pub_der = match verifying_key.to_public_key_der() {
        Ok(doc) => doc.as_bytes().to_vec(),
        Err(_) => return -2,
    };

    let key_obj_priv = Box::new(KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Dsa,
        data: priv_der,
        dh_prime: None,
        dh_generator: None,
    });
    let key_obj_pub = Box::new(KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Dsa,
        data: pub_der,
        dh_prime: None,
        dh_generator: None,
    });

    unsafe {
        *out_priv = Box::into_raw(key_obj_priv);
        *out_pub = Box::into_raw(key_obj_pub);
    }

    0
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn test_keygen_rsa_2048() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_rsa(2048, 65537, &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "RSA key generation should succeed");
        assert!(!pub_ptr.is_null(), "Public key pointer should not be null");
        assert!(!priv_ptr.is_null(), "Private key pointer should not be null");
        
        // Validate key objects
        let pub_key = unsafe { &*pub_ptr };
        let priv_key = unsafe { &*priv_ptr };
        
        assert_eq!(pub_key.key_type, KeyType::Public);
        assert_eq!(priv_key.key_type, KeyType::Private);
        assert_eq!(pub_key.asymmetric_key_type, AsymmetricKeyType::Rsa);
        assert_eq!(priv_key.asymmetric_key_type, AsymmetricKeyType::Rsa);
        
        // Public key should be SPKI format (starts with 0x30)
        assert!(!pub_key.data.is_empty());
        assert_eq!(pub_key.data[0], 0x30, "SPKI should start with SEQUENCE tag");
        
        // Private key should be PKCS#8 format (starts with 0x30)
        assert!(!priv_key.data.is_empty());
        assert_eq!(priv_key.data[0], 0x30, "PKCS#8 should start with SEQUENCE tag");
        
        // Clean up
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_ec_p256() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = std::ffi::CString::new("P-256").unwrap();
        let result = rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "EC P-256 key generation should succeed");
        assert!(!pub_ptr.is_null());
        assert!(!priv_ptr.is_null());
        
        let pub_key = unsafe { &*pub_ptr };
        let priv_key = unsafe { &*priv_ptr };
        
        assert_eq!(pub_key.asymmetric_key_type, AsymmetricKeyType::Ec);
        assert_eq!(priv_key.asymmetric_key_type, AsymmetricKeyType::Ec);
        
        // Clean up
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_ec_p384() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = std::ffi::CString::new("P-384").unwrap();
        let result = rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "EC P-384 key generation should succeed");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_ec_p521() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = std::ffi::CString::new("P-521").unwrap();
        let result = rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "EC P-521 key generation should succeed");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_ec_secp256k1() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = std::ffi::CString::new("secp256k1").unwrap();
        let result = rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "EC secp256k1 key generation should succeed");
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_ec_unsupported_curve() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let curve = std::ffi::CString::new("unsupported-curve").unwrap();
        let result = rn_crypto_keygen_ec(curve.as_ptr(), &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, -3, "Should return error for unsupported curve");
        assert!(pub_ptr.is_null());
        assert!(priv_ptr.is_null());
    }

    #[test]
    fn test_keygen_ed25519() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_ed25519(&mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "Ed25519 key generation should succeed");
        assert!(!pub_ptr.is_null());
        assert!(!priv_ptr.is_null());
        
        let pub_key = unsafe { &*pub_ptr };
        let priv_key = unsafe { &*priv_ptr };
        
        assert_eq!(pub_key.asymmetric_key_type, AsymmetricKeyType::Ed25519);
        assert_eq!(priv_key.asymmetric_key_type, AsymmetricKeyType::Ed25519);
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_x25519() {
        let mut pub_a: *mut KeyObject = ptr::null_mut();
        let mut priv_a: *mut KeyObject = ptr::null_mut();
        let mut pub_b: *mut KeyObject = ptr::null_mut();
        let mut priv_b: *mut KeyObject = ptr::null_mut();
        
        assert_eq!(rn_crypto_keygen_x25519(&mut pub_a, &mut priv_a), 0, "X25519 key generation A should succeed");
        assert_eq!(rn_crypto_keygen_x25519(&mut pub_b, &mut priv_b), 0, "X25519 key generation B should succeed");
        
        let pub_key_a = unsafe { &*pub_a };
        let priv_key_a = unsafe { &*priv_a };
        
        // X25519 keys are stored as standard SPKI (44B) / PKCS#8 (48B) DER
        assert_eq!(pub_key_a.data.len(), 44, "X25519 public key SPKI DER should be 44 bytes");
        assert_eq!(priv_key_a.data.len(), 48, "X25519 private key PKCS#8 DER should be 48 bytes");
        assert_eq!(pub_key_a.asymmetric_key_type, AsymmetricKeyType::X25519);

        // Export formats via rn_crypto_key_object_export: Spki=0, Pkcs8=1, Raw=4
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_a, 0, ptr::null_mut()), 44);
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_a, 4, ptr::null_mut()), 32);
        assert_eq!(crate::keys::rn_crypto_key_object_export(priv_a, 1, ptr::null_mut()), 48);
        assert_eq!(crate::keys::rn_crypto_key_object_export(priv_a, 4, ptr::null_mut()), 32);

        // Private key exporting SPKI (0) must succeed and match generated public key SPKI
        let mut derived_spki = [0u8; 44];
        assert_eq!(crate::keys::rn_crypto_key_object_export(priv_a, 0, derived_spki.as_mut_ptr()), 44);
        assert_eq!(&derived_spki[..], pub_key_a.data.as_slice());

        // DH roundtrip: DH(A.priv, B.pub) == DH(B.priv, A.pub)
        let mut secret_ab = [0u8; 32];
        let mut secret_ba = [0u8; 32];
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_a, pub_b, secret_ab.as_mut_ptr()), 32);
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_b, pub_a, secret_ba.as_mut_ptr()), 32);
        assert_eq!(secret_ab, secret_ba);

        // Roundtrip through SPKI export -> new_public -> DH
        let mut pub_b_spki = [0u8; 44];
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_b, 0, pub_b_spki.as_mut_ptr()), 44);
        let pub_b_reloaded = crate::keys::rn_crypto_key_object_new_public(pub_b_spki.as_ptr(), pub_b_spki.len());
        assert!(!pub_b_reloaded.is_null());
        let mut secret_ab_reloaded = [0u8; 32];
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_a, pub_b_reloaded, secret_ab_reloaded.as_mut_ptr()), 32);
        assert_eq!(secret_ab, secret_ab_reloaded);
        
        unsafe {
            let _ = Box::from_raw(pub_a);
            let _ = Box::from_raw(priv_a);
            let _ = Box::from_raw(pub_b);
            let _ = Box::from_raw(priv_b);
            let _ = Box::from_raw(pub_b_reloaded);
        }
    }

    #[test]
    fn test_keygen_ed448() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_ed448(&mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "Ed448 key generation should succeed");
        
        let pub_key = unsafe { &*pub_ptr };
        assert_eq!(pub_key.asymmetric_key_type, AsymmetricKeyType::Ed448);
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_x448() {
        let mut pub_a: *mut KeyObject = ptr::null_mut();
        let mut priv_a: *mut KeyObject = ptr::null_mut();
        let mut pub_b: *mut KeyObject = ptr::null_mut();
        let mut priv_b: *mut KeyObject = ptr::null_mut();
        
        assert_eq!(rn_crypto_keygen_x448(&mut pub_a, &mut priv_a), 0, "X448 key generation A should succeed");
        assert_eq!(rn_crypto_keygen_x448(&mut pub_b, &mut priv_b), 0, "X448 key generation B should succeed");
        
        let pub_key_a = unsafe { &*pub_a };
        let priv_key_a = unsafe { &*priv_a };
        
        // X448 keys are stored as standard SPKI (68B) / PKCS#8 (72B) DER
        assert_eq!(pub_key_a.data.len(), 68, "X448 public key SPKI DER should be 68 bytes");
        assert_eq!(priv_key_a.data.len(), 72, "X448 private key PKCS#8 DER should be 72 bytes");

        // Export formats via rn_crypto_key_object_export: Spki=0, Pkcs8=1, Raw=4
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_a, 0, ptr::null_mut()), 68);
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_a, 4, ptr::null_mut()), 56);
        assert_eq!(crate::keys::rn_crypto_key_object_export(priv_a, 1, ptr::null_mut()), 72);
        assert_eq!(crate::keys::rn_crypto_key_object_export(priv_a, 4, ptr::null_mut()), 56);

        // DH roundtrip: DH(A.priv, B.pub) == DH(B.priv, A.pub)
        let mut secret_ab = [0u8; 56];
        let mut secret_ba = [0u8; 56];
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_a, pub_b, secret_ab.as_mut_ptr()), 56);
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_b, pub_a, secret_ba.as_mut_ptr()), 56);
        assert_eq!(secret_ab, secret_ba);

        // Roundtrip through SPKI export -> new_public -> DH
        let mut pub_b_spki = [0u8; 68];
        assert_eq!(crate::keys::rn_crypto_key_object_export(pub_b, 0, pub_b_spki.as_mut_ptr()), 68);
        let pub_b_reloaded = crate::keys::rn_crypto_key_object_new_public(pub_b_spki.as_ptr(), pub_b_spki.len());
        assert!(!pub_b_reloaded.is_null());
        let mut secret_ab_reloaded = [0u8; 56];
        assert_eq!(crate::keys::rn_crypto_dh_compute_secret_from_keys(priv_a, pub_b_reloaded, secret_ab_reloaded.as_mut_ptr()), 56);
        assert_eq!(secret_ab, secret_ab_reloaded);
        
        unsafe {
            let _ = Box::from_raw(pub_a);
            let _ = Box::from_raw(priv_a);
            let _ = Box::from_raw(pub_b);
            let _ = Box::from_raw(priv_b);
            let _ = Box::from_raw(pub_b_reloaded);
        }
    }

    #[test]
    fn test_keygen_secret() {
        let mut key_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_secret(32, &mut key_ptr);
        
        assert_eq!(result, 0, "Secret key generation should succeed");
        assert!(!key_ptr.is_null());
        
        let key = unsafe { &*key_ptr };
        
        assert_eq!(key.key_type, KeyType::Secret);
        assert_eq!(key.data.len(), 32, "Secret key should be 32 bytes");
        
        // Verify it's not all zeros (very unlikely with random)
        assert!(!key.data.iter().all(|&b| b == 0), "Secret key should not be all zeros");
        
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_keygen_dsa_2048_256() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_dsa(2048, 256, &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, 0, "DSA 2048-256 key generation should succeed");
        assert!(!pub_ptr.is_null());
        assert!(!priv_ptr.is_null());
        
        let pub_key = unsafe { &*pub_ptr };
        assert_eq!(pub_key.asymmetric_key_type, AsymmetricKeyType::Dsa);
        
        unsafe {
            let _ = Box::from_raw(pub_ptr);
            let _ = Box::from_raw(priv_ptr);
        }
    }

    #[test]
    fn test_keygen_dsa_invalid_size() {
        let mut pub_ptr: *mut KeyObject = ptr::null_mut();
        let mut priv_ptr: *mut KeyObject = ptr::null_mut();
        
        let result = rn_crypto_keygen_dsa(1234, 567, &mut pub_ptr, &mut priv_ptr);
        
        assert_eq!(result, -1, "Should return error for invalid DSA sizes");
    }
}
