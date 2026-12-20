//! Key management module
//! Corresponds to Node.js KeyObject functionality

use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;

use spki::{SubjectPublicKeyInfoRef, EncodePublicKey};
use pkcs8::PrivateKeyInfo;
use const_oid::ObjectIdentifier;
use std::slice;
// use std::ffi::CStr;
// use std::os::raw::c_char;
use der::Encode;

// Well-known OIDs
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_EC_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_EC_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_EC_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const OID_X448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.111");

// Post-Quantum OIDs (Subject to change as standards finalize, using current NIST/Draft values)
// ML-KEM (Kyber) - FIPS 203
const OID_ML_KEM_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.1");
const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

// ML-DSA (Dilithium) - FIPS 204
const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.1");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.2");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.3");

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub enum KeyFormat {
    Spki = 0,
    Pkcs8 = 1,
    Pkcs1 = 2,
    Sec1 = 3,
    Raw = 4,
}


#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub enum KeyType {
    Secret = 0,
    Public = 1,
    Private = 2,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub enum AsymmetricKeyType {
    Rsa = 0,
    Ec = 1,
    Ed25519 = 2,
    X25519 = 3,
    Ed448 = 4,
    X448 = 5,
    Dsa = 6,
    MlKem = 7,      // Generic ML-KEM (deprecated, use specific variants)
    MlDsa = 8,      // Generic ML-DSA (deprecated, use specific variants)
    Hmac = 9,
    Hkdf = 10,
    Pbkdf2 = 11,
    Dh = 12,
    // ML-KEM specific variants
    MlKem512 = 13,
    MlKem768 = 14,
    MlKem1024 = 15,
    // ML-DSA specific variants
    MlDsa44 = 16,
    MlDsa65 = 17,
    MlDsa87 = 18,
    Unknown = 99,
}


pub struct KeyObject {
    pub key_type: KeyType,
    pub asymmetric_key_type: AsymmetricKeyType,
    pub data: Vec<u8>, // Internal representation (usually DER: SPKI for public, PKCS#8 for private)
    // Optional DH parameters (only used when asymmetric_key_type == Dh)
    pub dh_prime: Option<Vec<u8>>,
    pub dh_generator: Option<Vec<u8>>,
}


impl KeyObject {
    pub fn new_secret(data: &[u8]) -> Self {
        Self {
            key_type: KeyType::Secret,
            asymmetric_key_type: AsymmetricKeyType::Unknown,
            data: data.to_vec(),
            dh_prime: None,
            dh_generator: None,
        }
    }

    pub fn new_secret_with_type(data: &[u8], alg: AsymmetricKeyType) -> Self {
         Self {
            key_type: KeyType::Secret,
            asymmetric_key_type: alg,
            data: data.to_vec(),
            dh_prime: None,
            dh_generator: None,
        }
    }

    pub fn new_public(data: &[u8]) -> Result<Self, String> {
        use der::Decode;
        // Try parsing as SPKI (SubjectPublicKeyInfo)
        if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(data) {
             let alg_oid = spki.algorithm.oid;
             
             let asymmetric_type = if alg_oid == OID_RSA_ENCRYPTION {
                 AsymmetricKeyType::Rsa
             } else if alg_oid == OID_EC_PUBLIC_KEY {
                 AsymmetricKeyType::Ec
             } else if alg_oid == OID_ED25519 {
                 AsymmetricKeyType::Ed25519
             } else if alg_oid == OID_X25519 {
                 AsymmetricKeyType::X25519
             } else if alg_oid == OID_ED448 {
                 AsymmetricKeyType::Ed448
             } else if alg_oid == OID_X448 {
                 AsymmetricKeyType::X448
             } else if alg_oid == OID_ML_KEM_512 {
                 AsymmetricKeyType::MlKem512
             } else if alg_oid == OID_ML_KEM_768 {
                 AsymmetricKeyType::MlKem768
             } else if alg_oid == OID_ML_KEM_1024 {
                 AsymmetricKeyType::MlKem1024
             } else if alg_oid == OID_ML_DSA_44 {
                 AsymmetricKeyType::MlDsa44
             } else if alg_oid == OID_ML_DSA_65 {
                 AsymmetricKeyType::MlDsa65
             } else if alg_oid == OID_ML_DSA_87 {
                 AsymmetricKeyType::MlDsa87
             } else {
                 AsymmetricKeyType::Unknown
             };

             return Ok(Self {
                key_type: KeyType::Public,
                asymmetric_key_type: asymmetric_type,
                data: data.to_vec(),
                dh_prime: None,
                dh_generator: None,
            });
        }
        
        // If not SPKI DER, maybe it's PKCS#1 RSA Public Key?
        if rsa::RsaPublicKey::from_pkcs1_der(data).is_ok() {
             return Ok(Self {
                key_type: KeyType::Public,
                asymmetric_key_type: AsymmetricKeyType::Rsa,
                data: data.to_vec(), // Ideally convert to SPKI for consistency, but keeping original for now
                dh_prime: None,
                dh_generator: None,
            });
        }
        
        // Try Raw Ed25519/X25519 - Length based heuristic (Dangerous if ambiguous, but acceptable for explicit 'raw' import paths)
        // However, 'new_public' is generic. Raw import usually happens via specific function or we wrap raw in SPKI before calling this.
        // For now, fail if not standard DER.

        Err("Failed to parse public key".to_string())
    }
    
    pub fn new_private(data: &[u8]) -> Result<Self, String> {
        use der::Decode;
        // Try parsing as PKCS#8
        if let Ok(pki) = PrivateKeyInfo::from_der(data) {
             let alg_oid = pki.algorithm.oid;
             
             let asymmetric_type = if alg_oid == OID_RSA_ENCRYPTION {
                 AsymmetricKeyType::Rsa
             } else if alg_oid == OID_EC_PUBLIC_KEY {
                 AsymmetricKeyType::Ec
             } else if alg_oid == OID_ED25519 {
                 AsymmetricKeyType::Ed25519
             } else if alg_oid == OID_X25519 {
                 AsymmetricKeyType::X25519
             } else if alg_oid == OID_ED448 {
                 AsymmetricKeyType::Ed448
             } else if alg_oid == OID_X448 {
                 AsymmetricKeyType::X448
             } else if alg_oid == OID_ML_KEM_512 {
                 AsymmetricKeyType::MlKem512
             } else if alg_oid == OID_ML_KEM_768 {
                 AsymmetricKeyType::MlKem768
             } else if alg_oid == OID_ML_KEM_1024 {
                 AsymmetricKeyType::MlKem1024
             } else if alg_oid == OID_ML_DSA_44 {
                 AsymmetricKeyType::MlDsa44
             } else if alg_oid == OID_ML_DSA_65 {
                 AsymmetricKeyType::MlDsa65
             } else if alg_oid == OID_ML_DSA_87 {
                 AsymmetricKeyType::MlDsa87
             } else {
                 AsymmetricKeyType::Unknown
             };

             return Ok(Self {
                key_type: KeyType::Private,
                asymmetric_key_type: asymmetric_type,
                data: data.to_vec(),
                dh_prime: None,
                dh_generator: None,
            });
        }
        
        // Try RSA PKCS#1
        if rsa::RsaPrivateKey::from_pkcs1_der(data).is_ok() {
             return Ok(Self {
                key_type: KeyType::Private,
                asymmetric_key_type: AsymmetricKeyType::Rsa,
                data: data.to_vec(),
                dh_prime: None,
                dh_generator: None,
            });
        }
        
        // Try Ec private key (SEC1) structure? 
        // We'll stick to PKCS#8 as primary storage.

        Err("Failed to parse private key".to_string())
    }

    pub fn new_from_raw(data: &[u8], alg_type: AsymmetricKeyType, is_public: bool) -> Result<Self, String> {
        // Construct SPKI or PKCS#8 from raw data based on algorithm
        use spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};
        use pkcs8::PrivateKeyInfo;
        use der::Encode;

        let (oid, params, resolved_alg_type) = match alg_type {
            AsymmetricKeyType::Ed25519 => (OID_ED25519, None, AsymmetricKeyType::Ed25519),
            AsymmetricKeyType::X25519 => (OID_X25519, None, AsymmetricKeyType::X25519),
            AsymmetricKeyType::Ed448 => (OID_ED448, None, AsymmetricKeyType::Ed448),
            AsymmetricKeyType::X448 => (OID_X448, None, AsymmetricKeyType::X448),
            AsymmetricKeyType::MlKem | AsymmetricKeyType::MlKem512 | AsymmetricKeyType::MlKem768 | AsymmetricKeyType::MlKem1024 => {
                match data.len() {
                    800 | 1632 if alg_type == AsymmetricKeyType::MlKem || alg_type == AsymmetricKeyType::MlKem512 => (OID_ML_KEM_512, None, AsymmetricKeyType::MlKem512),
                    1184 | 2400 if alg_type == AsymmetricKeyType::MlKem || alg_type == AsymmetricKeyType::MlKem768 => (OID_ML_KEM_768, None, AsymmetricKeyType::MlKem768),
                    1568 | 3168 if alg_type == AsymmetricKeyType::MlKem || alg_type == AsymmetricKeyType::MlKem1024 => (OID_ML_KEM_1024, None, AsymmetricKeyType::MlKem1024),
                    _ => return Err("Invalid ML-KEM key length".to_string()),
                }
            },
            AsymmetricKeyType::MlDsa | AsymmetricKeyType::MlDsa44 | AsymmetricKeyType::MlDsa65 | AsymmetricKeyType::MlDsa87 => {
                match data.len() {
                    1312 | 2528 | 2560 if alg_type == AsymmetricKeyType::MlDsa || alg_type == AsymmetricKeyType::MlDsa44 => (OID_ML_DSA_44, None, AsymmetricKeyType::MlDsa44),
                    1952 | 4000 | 4032 if alg_type == AsymmetricKeyType::MlDsa || alg_type == AsymmetricKeyType::MlDsa65 => (OID_ML_DSA_65, None, AsymmetricKeyType::MlDsa65),
                    2592 | 4864 | 4896 if alg_type == AsymmetricKeyType::MlDsa || alg_type == AsymmetricKeyType::MlDsa87 => (OID_ML_DSA_87, None, AsymmetricKeyType::MlDsa87),
                    _ => return Err("Invalid ML-DSA key length".to_string()),
                }
            },
            AsymmetricKeyType::Ec => {
                match data.len() {
                    65 => (OID_EC_PUBLIC_KEY, Some(OID_EC_P256), AsymmetricKeyType::Ec),
                    97 => (OID_EC_PUBLIC_KEY, Some(OID_EC_P384), AsymmetricKeyType::Ec),
                    133 => (OID_EC_PUBLIC_KEY, Some(OID_EC_P521), AsymmetricKeyType::Ec),
                    _ => return Err("Invalid EC raw key length".to_string()),
                }
            },
            AsymmetricKeyType::Hmac | AsymmetricKeyType::Hkdf | AsymmetricKeyType::Pbkdf2 => {
                return Err("Use new_secret for symmetric keys or handle specialized logic".to_string());
            },
            _ => return Err("Unsupported raw import algorithm".to_string()),
        };

        let alg_id = AlgorithmIdentifier {
            oid,
            parameters: params.as_ref().map(|p| der::AnyRef::new(der::Tag::ObjectIdentifier, p.as_bytes()).unwrap()),
        };

        if is_public {
            let spki = SubjectPublicKeyInfo {
                algorithm: alg_id,
                subject_public_key: der::asn1::BitStringRef::from_bytes(data).map_err(|_| "Invalid bitstring".to_string())?,
            };
            match spki.to_der() {
                Ok(der) => Ok(Self {
                    key_type: KeyType::Public,
                    asymmetric_key_type: resolved_alg_type,
                    data: der,
                    dh_prime: None,
                    dh_generator: None,
                }),
                Err(_) => Err("Failed to encode SPKI".to_string()),
            }
        } else {
            let os = der::asn1::OctetString::new(data).map_err(|_| "Invalid key data")?;
            let der_key = os.to_der().map_err(|_| "Failed to encode OctetString")?;
            
            let pki = PrivateKeyInfo {
                algorithm: alg_id,
                private_key: &der_key,
                public_key: None,
            };
            
             match pki.to_der() {
                Ok(der) => Ok(Self {
                    key_type: KeyType::Private,
                    asymmetric_key_type: resolved_alg_type,
                    data: der,
                    dh_prime: None,
                    dh_generator: None,
                }),
                Err(_) => Err("Failed to encode PKCS#8".to_string()),
            }
        }
    }

    pub fn export(&self, format: KeyFormat) -> Result<Vec<u8>, String> {
        use der::Decode;
        match format {
            KeyFormat::Spki => {
                if self.key_type == KeyType::Public {
                    Ok(self.data.clone())
                } else if self.key_type == KeyType::Private {
                    // Extract public key and wrap in SPKI
                    let pki = PrivateKeyInfo::from_der(&self.data).map_err(|e| e.to_string())?;
                    let alg_oid = pki.algorithm.oid;

                    if alg_oid == OID_ED25519 {
                        // Ed25519
                        let os = der::asn1::OctetString::from_der(pki.private_key).map_err(|e| e.to_string())?;
                        let seed = os.as_bytes();
                        if seed.len() != 32 { return Err("Invalid Ed25519 private key length".to_string()); }
                        
                        let signing_key = ed25519_dalek::SigningKey::from_bytes(seed.try_into().unwrap());
                        let verifying_key = signing_key.verifying_key();
                        let pub_bytes = verifying_key.as_bytes(); // 32 bytes

                        let alg_id: spki::AlgorithmIdentifier<der::Any> = spki::AlgorithmIdentifier { oid: OID_ED25519, parameters: None };
                        let bit_string = der::asn1::BitStringRef::from_bytes(pub_bytes).map_err(|e| e.to_string())?;
                        let spki = spki::SubjectPublicKeyInfo { algorithm: alg_id, subject_public_key: bit_string };
                        return spki.to_der().map_err(|e| e.to_string());
                    } else if alg_oid == OID_X25519 {
                        // X25519
                        let os = der::asn1::OctetString::from_der(pki.private_key).map_err(|e| e.to_string())?;
                        let seed = os.as_bytes();
                        if seed.len() != 32 { return Err("Invalid X25519 private key length".to_string()); }

                        // x25519-dalek StaticSecret
                        let secret = x25519_dalek::StaticSecret::from(*<&[u8; 32]>::try_from(seed).unwrap());
                        let public = x25519_dalek::PublicKey::from(&secret);
                        let pub_bytes = public.as_bytes();

                        let alg_id: spki::AlgorithmIdentifier<der::Any> = spki::AlgorithmIdentifier { oid: OID_X25519, parameters: None };
                        let bit_string = der::asn1::BitStringRef::from_bytes(pub_bytes).map_err(|e| e.to_string())?;
                        let spki = spki::SubjectPublicKeyInfo { algorithm: alg_id, subject_public_key: bit_string };
                        return spki.to_der().map_err(|e| e.to_string());
                    } else if alg_oid == OID_X448 {
                        let os = der::asn1::OctetString::from_der(pki.private_key).map_err(|e| e.to_string())?;
                        let seed = os.as_bytes();
                        if seed.len() != 56 { return Err("Invalid X448 private key length".to_string()); }
                        let secret = x448::Secret::from_bytes(seed).ok_or_else(|| "Invalid X448 private key".to_string())?;
                        let public = x448::PublicKey::from(&secret);
                        let alg_id: spki::AlgorithmIdentifier<der::Any> = spki::AlgorithmIdentifier { oid: OID_X448, parameters: None };
                        let bit_string = der::asn1::BitStringRef::from_bytes(public.as_bytes()).map_err(|e| e.to_string())?;
                        let spki = spki::SubjectPublicKeyInfo { algorithm: alg_id, subject_public_key: bit_string };
                        return spki.to_der().map_err(|e| e.to_string());
                    } else if alg_oid == OID_EC_PUBLIC_KEY {
                        if let Ok(sk) = p256::SecretKey::from_pkcs8_der(&self.data) {
                            return sk.public_key().to_public_key_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
                        }
                        if let Ok(sk) = p384::SecretKey::from_pkcs8_der(&self.data) {
                            return sk.public_key().to_public_key_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
                        }
                        if let Ok(sk) = p521::SecretKey::from_pkcs8_der(&self.data) {
                            return sk.public_key().to_public_key_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
                        }
                        if let Ok(sk) = k256::SecretKey::from_pkcs8_der(&self.data) {
                            return sk.public_key().to_public_key_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
                        }
                    } else if alg_oid == OID_ML_KEM_512 || alg_oid == OID_ML_KEM_768 || alg_oid == OID_ML_KEM_1024 {
                        // FIPS 203 Section 7.2: dk = dk_PKE (384*k) || ek (384*k + 32) || H(ek) (32) || z (32)
                        let dk_raw = self.export(KeyFormat::Raw)?;
                        let ek_bytes: Vec<u8> = if alg_oid == OID_ML_KEM_512 {
                            if dk_raw.len() != 1632 { return Err("Invalid ML-KEM-512 dk length".to_string()); }
                            dk_raw[768..1568].to_vec()
                        } else if alg_oid == OID_ML_KEM_768 {
                            if dk_raw.len() != 2400 { return Err("Invalid ML-KEM-768 dk length".to_string()); }
                            dk_raw[1152..2336].to_vec()
                        } else {
                            if dk_raw.len() != 3168 { return Err("Invalid ML-KEM-1024 dk length".to_string()); }
                            dk_raw[1536..3104].to_vec()
                        };
                        let alg_id: spki::AlgorithmIdentifier<der::Any> = spki::AlgorithmIdentifier { oid: alg_oid, parameters: None };
                        let bit_string = der::asn1::BitStringRef::from_bytes(&ek_bytes).map_err(|e| e.to_string())?;
                        let spki = spki::SubjectPublicKeyInfo { algorithm: alg_id, subject_public_key: bit_string };
                        return spki.to_der().map_err(|e| e.to_string());
                    } else if alg_oid == OID_RSA_ENCRYPTION {
                        if let Ok(priv_k) = rsa::RsaPrivateKey::from_pkcs8_der(&self.data) {
                             // Wait, from_pkcs8_der returns RsaPrivateKey.
                             let pub_k = priv_k.to_public_key();
                             return pub_k.to_public_key_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
                        }
                    }

                    Err("Exporting SPKI from this Private Key type not implemented".to_string())
                } else {
                    Err("Not a public or private key".to_string())
                }
            },
            KeyFormat::Pkcs8 => {
                 if self.key_type == KeyType::Private {
                    Ok(self.data.clone())
                } else {
                    Err("Not a private key".to_string())
                }
            },
            KeyFormat::Raw => {
                // Extract raw bits
                match self.asymmetric_key_type {
                     AsymmetricKeyType::Ed25519
                     | AsymmetricKeyType::X25519
                     | AsymmetricKeyType::Ed448
                     | AsymmetricKeyType::X448
                     | AsymmetricKeyType::MlKem
                     | AsymmetricKeyType::MlKem512
                     | AsymmetricKeyType::MlKem768
                     | AsymmetricKeyType::MlKem1024
                     | AsymmetricKeyType::MlDsa
                     | AsymmetricKeyType::MlDsa44
                     | AsymmetricKeyType::MlDsa65
                     | AsymmetricKeyType::MlDsa87 => {
                         if self.key_type == KeyType::Public {
                             // Extract from SPKI
                             let spki = SubjectPublicKeyInfoRef::from_der(&self.data).map_err(|e| e.to_string())?;
                             // Identify if BIT STRING content is the raw key or if it needs decoding.
                             // For Ed/X/PQC, the `subject_public_key` BIT STRING content IS the raw key (no ASN.1 wrapping usually).
                             if let Some(bytes) = spki.subject_public_key.as_bytes() {
                                 Ok(bytes.to_vec())
                             } else {
                                 Err("Invalid bit string (unused bits != 0)".to_string())
                             }
                         } else if self.key_type == KeyType::Private {
                             // Extract from PKCS#8
                             let pki = PrivateKeyInfo::from_der(&self.data).map_err(|e| e.to_string())?;
                             // pki.private_key is bytes of the inner structure.
                             // For Ed/X, inner structure is OCTET STRING (DER).
                             // We need to decode that OCTET STRING to get raw bytes.
                             let os = der::asn1::OctetString::from_der(pki.private_key).map_err(|e| e.to_string())?;
                             Ok(os.as_bytes().to_vec())
                         } else {
                             Ok(self.data.clone()) // Secret key is already raw
                         }
                     },
                     AsymmetricKeyType::Hmac | AsymmetricKeyType::Hkdf | AsymmetricKeyType::Pbkdf2 => {
                         // Secret keys are stored as raw bytes in `data` field when created via `new_secret` or `new_secret_with_type`
                         if self.key_type == KeyType::Secret {
                             Ok(self.data.clone())
                         } else {
                             Err("Not a secret key".to_string())
                         }
                     },
                     AsymmetricKeyType::Ec => {
                         // ECDSA raw? "raw" format for ECDH/ECDSA usually means X9.62 uncompressed point.
                         if self.key_type == KeyType::Public {
                             // SPKI subject_public_key is usually the X9.62 point.
                             let spki = SubjectPublicKeyInfoRef::from_der(&self.data).map_err(|e| e.to_string())?;
                             spki.subject_public_key.as_bytes().map(|b| b.to_vec()).ok_or("Invalid public key bits".to_string())
                         } else {
                             Err("Raw export for EC private key not supported".to_string())
                         }
                     },
                     _ => Err("Raw export not supported for this key type".to_string())
                }
            },
            _ => Err("Unsupported export format".to_string())
        }
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_secret(data: *const u8, len: usize) -> *mut KeyObject {
    if data.is_null() || len == 0 {
        return std::ptr::null_mut();
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    Box::into_raw(Box::new(KeyObject::new_secret(slice)))
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_public(data: *const u8, len: usize) -> *mut KeyObject {
    if data.is_null() || len == 0 {
        return std::ptr::null_mut();
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    match KeyObject::new_public(slice) {
        Ok(key) => Box::into_raw(Box::new(key)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_private(data: *const u8, len: usize) -> *mut KeyObject {
    if data.is_null() || len == 0 {
        return std::ptr::null_mut();
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    match KeyObject::new_private(slice) {
        Ok(key) => Box::into_raw(Box::new(key)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_free(key: *mut KeyObject) {
    if !key.is_null() {
        unsafe { drop(Box::from_raw(key)) };
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_type(key: *mut KeyObject) -> i32 {
    if key.is_null() {
        return -1;
    }
    let key = unsafe { &*key };
    key.key_type as i32
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_asymmetric_key_type(key: *mut KeyObject) -> i32 {
    if key.is_null() {
        return -1;
    }
    let key = unsafe { &*key };
    key.asymmetric_key_type as i32
}


#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_data(key: *mut KeyObject, out: *mut u8) -> usize {
    if key.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, key.data.len());
            out_slice.copy_from_slice(&key.data);
        }
    }
    key.data.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_export(key: *mut KeyObject, format: i32, out: *mut u8) -> i32 {
    if key.is_null() { return -1; }
    let key = unsafe { &*key };
    
    let target_fmt = match format {
        0 => KeyFormat::Spki,
        1 => KeyFormat::Pkcs8,
        2 => KeyFormat::Pkcs1,
        3 => KeyFormat::Sec1,
        4 => KeyFormat::Raw,
        _ => return -1,
    };

    match key.export(target_fmt) {
        Ok(bytes) => {
            if out.is_null() {
                return bytes.len() as i32;
            }
            // Check buffer size? We don't have out_len here?
            // Oops, existing pattern `get_data` returns size if out is null, then caller allocates and calls again.
            // But strict safe C API usually requests len check.
            // My other APIs in this file `rn_crypto_key_object_get_data` don't take len check (unsafe).
            // I should follow pattern or fix it.
            // `rn_crypto_key_object_get_data(key, out)` -> implies caller knows size from previous call.
            // I will use same pattern: return size.
            unsafe {
                let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                out_slice.copy_from_slice(&bytes);
            }
            bytes.len() as i32
        },
        Err(_) => -1
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_from_raw(data: *const u8, len: usize, alg_type: i32, is_public: bool) -> *mut KeyObject {
    if data.is_null() || len == 0 { return std::ptr::null_mut(); }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    
    let asymmetric_type = match alg_type {
        2 => AsymmetricKeyType::Ed25519,
        3 => AsymmetricKeyType::X25519,
        4 => AsymmetricKeyType::Ed448,
        5 => AsymmetricKeyType::X448,
        7 => AsymmetricKeyType::MlKem,
        8 => AsymmetricKeyType::MlDsa,
        9 => AsymmetricKeyType::Hmac,
        10 => AsymmetricKeyType::Hkdf,
        11 => AsymmetricKeyType::Pbkdf2,
        13 => AsymmetricKeyType::MlKem512,
        14 => AsymmetricKeyType::MlKem768,
        15 => AsymmetricKeyType::MlKem1024,
        16 => AsymmetricKeyType::MlDsa44,
        17 => AsymmetricKeyType::MlDsa65,
        18 => AsymmetricKeyType::MlDsa87,
        _ => return std::ptr::null_mut(),
    };

    // If Secret type (Hmac, Hkdf, Pbkdf2), just store raw bytes
    if asymmetric_type == AsymmetricKeyType::Hmac || asymmetric_type == AsymmetricKeyType::Hkdf || asymmetric_type == AsymmetricKeyType::Pbkdf2 {
         let key = KeyObject::new_secret_with_type(slice, asymmetric_type);
         return Box::into_raw(Box::new(key));
    }
    
    match KeyObject::new_from_raw(slice, asymmetric_type, is_public) {
        Ok(key) => Box::into_raw(Box::new(key)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Compute DH shared secret from KeyObject pointers.
/// Supports X25519, X448, and EC (ECDH) key types.
/// Returns the length of the secret written to `out`, or -1 on error.
#[no_mangle]
pub extern "C" fn rn_crypto_dh_compute_secret_from_keys(
    priv_key: *mut KeyObject,
    pub_key: *mut KeyObject,
    out: *mut u8,
) -> i32 {
    if priv_key.is_null() || pub_key.is_null() {
        return -1;
    }
    
    let priv_key = unsafe { &*priv_key };
    let pub_key = unsafe { &*pub_key };
    
    // Both keys must have same asymmetric type
    if priv_key.asymmetric_key_type != pub_key.asymmetric_key_type {
        return -1;
    }
    
    let secret = match priv_key.asymmetric_key_type {
        AsymmetricKeyType::X25519 => {
            // Extract raw private and public keys
            let priv_raw = match priv_key.export(KeyFormat::Raw) {
                Ok(d) => d,
                Err(_) => return -1,
            };
            let pub_raw = match pub_key.export(KeyFormat::Raw) {
                Ok(d) => d,
                Err(_) => return -1,
            };
            
            if priv_raw.len() != 32 || pub_raw.len() != 32 {
                return -1;
            }
            
            let secret_key = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(priv_raw.as_slice()).unwrap());
            let public_key = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(pub_raw.as_slice()).unwrap());
            let shared = secret_key.diffie_hellman(&public_key);
            shared.as_bytes().to_vec()
        },
        AsymmetricKeyType::X448 => {
            // X448 using x448 crate
            let priv_raw = match priv_key.export(KeyFormat::Raw) {
                Ok(d) => d,
                Err(_) => return -1,
            };
            let pub_raw = match pub_key.export(KeyFormat::Raw) {
                Ok(d) => d,
                Err(_) => return -1,
            };
            
            if priv_raw.len() != 56 || pub_raw.len() != 56 {
                return -1;
            }
            
            let secret_key = x448::Secret::from_bytes(&priv_raw);
            let public_key = x448::PublicKey::from_bytes(&pub_raw);
            
            match (secret_key, public_key) {
                (Some(sk), Some(pk)) => {
                    let shared = sk.as_diffie_hellman(&pk);
                    match shared {
                        Some(s) => s.as_bytes().to_vec(),
                        None => return -1,
                    }
                },
                _ => return -1,
            }
        },
        AsymmetricKeyType::Ec => {
            // EC (P-256) ECDH
            
            // Parse private key from internal data (PKCS#8 or PKCS#1)
            let priv_key_p256 = if let Ok(pk) = p256::SecretKey::from_pkcs8_der(&priv_key.data) {
                pk
            } else if let Ok(pk) = p256::SecretKey::from_sec1_der(&priv_key.data) {
                pk
            } else {
                 return -1;
            };

            // Parse public key from internal data (SPKI or PKCS#1) or Raw export
            // Public key export(Raw) is supported (X9.62 point), so we can use that or parse DER directly.
            // Using export(Raw) normalizes it to bytes which P256EncodedPoint accepts.
            let pub_raw = match pub_key.export(KeyFormat::Raw) {
                Ok(d) => d,
                Err(_) => return -1,
            };
            
            // Parse public key (SEC1 encoded point)
            let pub_key_p256 = match p256::PublicKey::from_sec1_bytes(&pub_raw) {
                Ok(k) => k,
                Err(_) => return -1,
            };

            // Compute shared secret
            let shared = p256::ecdh::diffie_hellman(
                priv_key_p256.to_nonzero_scalar(),
                pub_key_p256.as_affine()
            );
            shared.raw_secret_bytes().to_vec()
        },

        AsymmetricKeyType::Dh => {
            // Traditional finite-field DH
            // Get DH parameters from the private key
            let prime = match &priv_key.dh_prime {
                Some(p) => p,
                None => return -1, // No prime stored
            };
            
            // Private value is stored in data field
            let priv_val = &priv_key.data;
            // Public value is stored in other key's data field
            let pub_val = &pub_key.data;
            
            // Compute shared secret: pub_val^priv_val mod prime
            use num_bigint::BigUint;
            
            let p = BigUint::from_bytes_be(prime);
            let x = BigUint::from_bytes_be(priv_val);
            let y = BigUint::from_bytes_be(pub_val);
            
            let secret = y.modpow(&x, &p);
            
            // Convert to big-endian bytes, padded to prime length
            let mut secret_bytes = secret.to_bytes_be();
            let prime_len = prime.len();
            if secret_bytes.len() < prime_len {
                // Pad with leading zeros
                let mut padded = vec![0u8; prime_len - secret_bytes.len()];
                padded.extend_from_slice(&secret_bytes);
                secret_bytes = padded;
            }
            secret_bytes
        },


        _ => return -1,
    };
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, secret.len());
            out_slice.copy_from_slice(&secret);
        }
    }
    
    secret.len() as i32
}

/// Create a DH private key KeyObject with prime and generator
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_dh_private(
    prime: *const u8, prime_len: usize,
    generator: *const u8, generator_len: usize,
    private_value: *const u8, private_len: usize,
) -> *mut KeyObject {
    if prime.is_null() || generator.is_null() || private_value.is_null() {
        return std::ptr::null_mut();
    }
    
    let prime_slice = unsafe { slice::from_raw_parts(prime, prime_len) };
    let gen_slice = unsafe { slice::from_raw_parts(generator, generator_len) };
    let priv_slice = unsafe { slice::from_raw_parts(private_value, private_len) };
    
    let key = KeyObject {
        key_type: KeyType::Private,
        asymmetric_key_type: AsymmetricKeyType::Dh,
        data: priv_slice.to_vec(),
        dh_prime: Some(prime_slice.to_vec()),
        dh_generator: Some(gen_slice.to_vec()),
    };
    
    Box::into_raw(Box::new(key))
}

/// Create a DH public key KeyObject with prime and generator
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_new_dh_public(
    prime: *const u8, prime_len: usize,
    generator: *const u8, generator_len: usize,
    public_value: *const u8, public_len: usize,
) -> *mut KeyObject {
    if prime.is_null() || generator.is_null() || public_value.is_null() {
        return std::ptr::null_mut();
    }
    
    let prime_slice = unsafe { slice::from_raw_parts(prime, prime_len) };
    let gen_slice = unsafe { slice::from_raw_parts(generator, generator_len) };
    let pub_slice = unsafe { slice::from_raw_parts(public_value, public_len) };
    
    let key = KeyObject {
        key_type: KeyType::Public,
        asymmetric_key_type: AsymmetricKeyType::Dh,
        data: pub_slice.to_vec(),
        dh_prime: Some(prime_slice.to_vec()),
        dh_generator: Some(gen_slice.to_vec()),
    };
    
    Box::into_raw(Box::new(key))
}

/// Get DH prime from KeyObject (returns length, writes to out if not null)
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_dh_prime(key: *mut KeyObject, out: *mut u8) -> i32 {
    if key.is_null() {
        return -1;
    }
    
    let key = unsafe { &*key };
    match &key.dh_prime {
        Some(p) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, p.len());
                    out_slice.copy_from_slice(p);
                }
            }
            p.len() as i32
        },
        None => -1,
    }
}

/// Get DH generator from KeyObject (returns length, writes to out if not null)
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_dh_generator(key: *mut KeyObject, out: *mut u8) -> i32 {
    if key.is_null() {
        return -1;
    }
    
    let key = unsafe { &*key };
    match &key.dh_generator {
        Some(g) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, g.len());
                    out_slice.copy_from_slice(g);
                }
            }
            g.len() as i32
        },
        None => -1,
    }
}

/// Check if KeyObject is a DH key
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_is_dh(key: *mut KeyObject) -> bool {
    if key.is_null() {
        return false;
    }
    let key = unsafe { &*key };
    key.asymmetric_key_type == AsymmetricKeyType::Dh
}

/// Get RSA modulus length in bits from KeyObject
/// Returns -1 on error or if not RSA key
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_rsa_modulus_bits(key: *mut KeyObject) -> i32 {
    if key.is_null() {
        return -1;
    }
    
    let key = unsafe { &*key };
    if key.asymmetric_key_type != AsymmetricKeyType::Rsa {
        return -1;
    }
    
    use rsa::pkcs1::DecodeRsaPublicKey;
    use der::Decode;
    
    // Try to parse the key data
    match key.key_type {
        KeyType::Public => {
            // Try SPKI first
            if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(&key.data) {
                if let Ok(rsa_pub) = rsa::RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()) {
                    return (rsa_pub.n().bits()) as i32;
                }
            }
            // Try PKCS#1 directly
            if let Ok(rsa_pub) = rsa::RsaPublicKey::from_pkcs1_der(&key.data) {
                return (rsa_pub.n().bits()) as i32;
            }
        }
        KeyType::Private => {
            // Try PKCS#8
            if let Ok(rsa_priv) = rsa::RsaPrivateKey::from_pkcs8_der(&key.data) {
                return (rsa_priv.n().bits()) as i32;
            }
            // Try PKCS#1
            if let Ok(rsa_priv) = rsa::RsaPrivateKey::from_pkcs1_der(&key.data) {
                return (rsa_priv.n().bits()) as i32;
            }
        }
        _ => {}
    }
    
    -1
}

/// Get RSA public exponent as big-endian bytes
/// Returns the length written, or -1 on error
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_rsa_public_exponent(
    key: *mut KeyObject,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() {
        return -1;
    }
    
    let key = unsafe { &*key };
    if key.asymmetric_key_type != AsymmetricKeyType::Rsa {
        return -1;
    }
    
    use rsa::pkcs1::DecodeRsaPublicKey;
    use der::Decode;
    
    let exponent_bytes: Vec<u8> = match key.key_type {
        KeyType::Public => {
            if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(&key.data) {
                if let Ok(rsa_pub) = rsa::RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()) {
                    rsa_pub.e().to_bytes_be()
                } else {
                    return -1;
                }
            } else if let Ok(rsa_pub) = rsa::RsaPublicKey::from_pkcs1_der(&key.data) {
                rsa_pub.e().to_bytes_be()
            } else {
                return -1;
            }
        }
        KeyType::Private => {
            if let Ok(rsa_priv) = rsa::RsaPrivateKey::from_pkcs8_der(&key.data) {
                rsa_priv.e().to_bytes_be()
            } else if let Ok(rsa_priv) = rsa::RsaPrivateKey::from_pkcs1_der(&key.data) {
                rsa_priv.e().to_bytes_be()
            } else {
                return -1;
            }
        }
        _ => return -1,
    };
    
    if !out.is_null() && out_len >= exponent_bytes.len() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, exponent_bytes.len());
            out_slice.copy_from_slice(&exponent_bytes);
        }
    }
    
    exponent_bytes.len() as i32
}

/// Get EC curve name from KeyObject
/// Returns the length written, or -1 on error
/// Curve names: "P-256", "P-384", "P-521", "secp256k1"
#[no_mangle]
pub extern "C" fn rn_crypto_key_object_get_ec_curve_name(
    key: *mut KeyObject,
    out: *mut u8,
    out_len: usize
) -> i32 {
    if key.is_null() {
        return -1;
    }
    
    let key = unsafe { &*key };
    if key.asymmetric_key_type != AsymmetricKeyType::Ec {
        return -1;
    }
    
    use der::Decode;
    
    // Parse SPKI/PKCS#8 to get algorithm parameters (curve OID)
    let curve_oid: Option<ObjectIdentifier> = match key.key_type {
        KeyType::Public => {
            if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(&key.data) {
                if let Some(params) = spki.algorithm.parameters {
                    params.decode_as::<ObjectIdentifier>().ok()
                } else {
                    None
                }
            } else {
                None
            }
        }
        KeyType::Private => {
            if let Ok(pki) = PrivateKeyInfo::from_der(&key.data) {
                if let Some(params) = pki.algorithm.parameters {
                    params.decode_as::<ObjectIdentifier>().ok()
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };
    
    let curve_name: &str = match curve_oid {
        Some(oid) if oid == OID_EC_P256 => "P-256",
        Some(oid) if oid == OID_EC_P384 => "P-384",
        Some(oid) if oid == OID_EC_P521 => "P-521",
        Some(oid) if oid == ObjectIdentifier::new_unwrap("1.3.132.0.10") => "secp256k1",
        _ => return -1,
    };
    
    let name_bytes = curve_name.as_bytes();
    if !out.is_null() && out_len >= name_bytes.len() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, name_bytes.len());
            out_slice.copy_from_slice(name_bytes);
        }
    }
    
    name_bytes.len() as i32
}
