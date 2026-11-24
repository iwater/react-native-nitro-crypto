// Post-Quantum Cryptography module (FIPS 203/204)
// ML-DSA (Module-Lattice Digital Signature Algorithm) - FIPS 204
// ML-KEM (Module-Lattice Key Encapsulation Mechanism) - FIPS 203

use std::slice;

// ML-DSA imports
use fips204::ml_dsa_44;
use fips204::ml_dsa_65;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer, Verifier};

// ML-KEM imports
use ml_kem::{MlKem512, MlKem768, MlKem1024, KemCore, EncodedSizeUser};
use ml_kem::kem::{EncapsulationKey, DecapsulationKey};
use kem::{Encapsulate, Decapsulate};
use hybrid_array::Array;

// ==================== ML-DSA Key Pair ====================

#[repr(C)]
pub struct MLDSAKeyPair {
    pub public_key: *mut u8,
    pub public_key_len: usize,
    pub secret_key: *mut u8,
    pub secret_key_len: usize,
}

impl Drop for MLDSAKeyPair {
    fn drop(&mut self) {
        if !self.public_key.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.public_key, self.public_key_len, self.public_key_len);
            }
        }
        if !self.secret_key.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.secret_key, self.secret_key_len, self.secret_key_len);
            }
        }
    }
}

// ==================== ML-KEM Key Pair ====================

#[repr(C)]
pub struct MLKEMKeyPair {
    pub encapsulation_key: *mut u8,
    pub encapsulation_key_len: usize,
    pub decapsulation_key: *mut u8,
    pub decapsulation_key_len: usize,
}

impl Drop for MLKEMKeyPair {
    fn drop(&mut self) {
        if !self.encapsulation_key.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.encapsulation_key, self.encapsulation_key_len, self.encapsulation_key_len);
            }
        }
        if !self.decapsulation_key.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.decapsulation_key, self.decapsulation_key_len, self.decapsulation_key_len);
            }
        }
    }
}

// ==================== ML-KEM Encapsulation Result ====================

#[repr(C)]
pub struct MLKEMEncapsulationResult {
    pub ciphertext: *mut u8,
    pub ciphertext_len: usize,
    pub shared_secret: *mut u8,
    pub shared_secret_len: usize,
}

impl Drop for MLKEMEncapsulationResult {
    fn drop(&mut self) {
        if !self.ciphertext.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.ciphertext, self.ciphertext_len, self.ciphertext_len);
            }
        }
        if !self.shared_secret.is_null() {
            unsafe {
                let _ = Vec::from_raw_parts(self.shared_secret, self.shared_secret_len, self.shared_secret_len);
            }
        }
    }
}

// ==================== ML-DSA Implementation ====================

/// Generate ML-DSA key pair
/// level: 44, 65, or 87
#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_keygen(level: i32) -> *mut MLDSAKeyPair {
    let result = match level {
        44 => {
            ml_dsa_44::try_keygen().map(|(pk, sk)| {
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_bytes = sk.into_bytes().to_vec();
                (pk_bytes, sk_bytes)
            })
        }
        65 => {
            ml_dsa_65::try_keygen().map(|(pk, sk)| {
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_bytes = sk.into_bytes().to_vec();
                (pk_bytes, sk_bytes)
            })
        }
        87 => {
            ml_dsa_87::try_keygen().map(|(pk, sk)| {
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_bytes = sk.into_bytes().to_vec();
                (pk_bytes, sk_bytes)
            })
        }
        _ => return std::ptr::null_mut(),
    };

    match result {
        Ok((mut pk_bytes, mut sk_bytes)) => {
            let pk_ptr = pk_bytes.as_mut_ptr();
            let pk_len = pk_bytes.len();
            std::mem::forget(pk_bytes);

            let sk_ptr = sk_bytes.as_mut_ptr();
            let sk_len = sk_bytes.len();
            std::mem::forget(sk_bytes);

            Box::into_raw(Box::new(MLDSAKeyPair {
                public_key: pk_ptr,
                public_key_len: pk_len,
                secret_key: sk_ptr,
                secret_key_len: sk_len,
            }))
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// Sign data with ML-DSA secret key
/// Returns signature length, writes to out buffer if not null
#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_sign(
    level: i32,
    sk: *const u8,
    sk_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> usize {
    if sk.is_null() || data.is_null() {
        return 0;
    }

    let sk_slice = unsafe { slice::from_raw_parts(sk, sk_len) };
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };

    let sig_result: Option<Vec<u8>> = match level {
        44 => {
            let sk_array: [u8; ml_dsa_44::SK_LEN] = match sk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return 0,
            };
            ml_dsa_44::PrivateKey::try_from_bytes(sk_array)
                .ok()
                .and_then(|secret_key| secret_key.try_sign(data_slice, &[]).ok())
                .map(|sig| sig.to_vec())
        }
        65 => {
            let sk_array: [u8; ml_dsa_65::SK_LEN] = match sk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return 0,
            };
            ml_dsa_65::PrivateKey::try_from_bytes(sk_array)
                .ok()
                .and_then(|secret_key| secret_key.try_sign(data_slice, &[]).ok())
                .map(|sig| sig.to_vec())
        }
        87 => {
            let sk_array: [u8; ml_dsa_87::SK_LEN] = match sk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return 0,
            };
            ml_dsa_87::PrivateKey::try_from_bytes(sk_array)
                .ok()
                .and_then(|secret_key| secret_key.try_sign(data_slice, &[]).ok())
                .map(|sig| sig.to_vec())
        }
        _ => None,
    };

    match sig_result {
        Some(sig) => {
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, sig.len());
                    out_slice.copy_from_slice(&sig);
                }
            }
            sig.len()
        }
        None => 0,
    }
}

/// Verify signature with ML-DSA public key
#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_verify(
    level: i32,
    pk: *const u8,
    pk_len: usize,
    data: *const u8,
    data_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> bool {
    if pk.is_null() || data.is_null() || sig.is_null() {
        return false;
    }

    let pk_slice = unsafe { slice::from_raw_parts(pk, pk_len) };
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    let sig_slice = unsafe { slice::from_raw_parts(sig, sig_len) };

    match level {
        44 => {
            let pk_array: [u8; ml_dsa_44::PK_LEN] = match pk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            let sig_array: [u8; ml_dsa_44::SIG_LEN] = match sig_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            ml_dsa_44::PublicKey::try_from_bytes(pk_array)
                .map(|public_key| public_key.verify(data_slice, &sig_array, &[]))
                .unwrap_or(false)
        }
        65 => {
            let pk_array: [u8; ml_dsa_65::PK_LEN] = match pk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            let sig_array: [u8; ml_dsa_65::SIG_LEN] = match sig_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            ml_dsa_65::PublicKey::try_from_bytes(pk_array)
                .map(|public_key| public_key.verify(data_slice, &sig_array, &[]))
                .unwrap_or(false)
        }
        87 => {
            let pk_array: [u8; ml_dsa_87::PK_LEN] = match pk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            let sig_array: [u8; ml_dsa_87::SIG_LEN] = match sig_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return false,
            };
            ml_dsa_87::PublicKey::try_from_bytes(pk_array)
                .map(|public_key| public_key.verify(data_slice, &sig_array, &[]))
                .unwrap_or(false)
        }
        _ => false,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_keypair_free(kp: *mut MLDSAKeyPair) {
    if !kp.is_null() {
        unsafe {
            drop(Box::from_raw(kp));
        }
    }
}

// ==================== ML-KEM Implementation ====================
// Note: ML-KEM requires keeping keys in memory rather than serialized form
// for encapsulation/decapsulation. We'll implement a simpler one-shot API.

/// ML-KEM One-Shot KeyGen + Encapsulation + Decapsulation
/// This performs a full round-trip: generates keys, encapsulates, then decapsulates.
/// Useful for testing, but for real use you'd want persistent keys.

/// Generate ML-KEM key pair and immediately perform encapsulation
/// Returns both the ciphertext and shared secret
/// level: 512, 768, or 1024
#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_oneshot(
    level: i32,
    out_ct: *mut u8,
    out_ct_len: *mut usize,
    out_ss: *mut u8,
    out_ss_len: *mut usize,
) -> i32 {
    let mut rng = rand::thread_rng();

    match level {
        512 => {
            let (dk, ek) = MlKem512::generate(&mut rng);
            let (ct, ss_enc) = match ek.encapsulate(&mut rng) {
                Ok(result) => result,
                Err(_) => return -1,
            };
            let ss_dec = match dk.decapsulate(&ct) {
                Ok(result) => result,
                Err(_) => return -2,
            };
            
            // Verify round-trip
            if ss_enc != ss_dec {
                return -3;
            }

            if !out_ct.is_null() && !out_ct_len.is_null() {
                let ct_bytes = ct.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ct, ct_bytes.len()).copy_from_slice(ct_bytes);
                    *out_ct_len = ct_bytes.len();
                }
            }
            if !out_ss.is_null() && !out_ss_len.is_null() {
                let ss_bytes = ss_enc.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ss, ss_bytes.len()).copy_from_slice(ss_bytes);
                    *out_ss_len = ss_bytes.len();
                }
            }
            0
        }
        768 => {
            let (dk, ek) = MlKem768::generate(&mut rng);
            let (ct, ss_enc) = match ek.encapsulate(&mut rng) {
                Ok(result) => result,
                Err(_) => return -1,
            };
            let ss_dec = match dk.decapsulate(&ct) {
                Ok(result) => result,
                Err(_) => return -2,
            };
            
            if ss_enc != ss_dec {
                return -3;
            }

            if !out_ct.is_null() && !out_ct_len.is_null() {
                let ct_bytes = ct.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ct, ct_bytes.len()).copy_from_slice(ct_bytes);
                    *out_ct_len = ct_bytes.len();
                }
            }
            if !out_ss.is_null() && !out_ss_len.is_null() {
                let ss_bytes = ss_enc.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ss, ss_bytes.len()).copy_from_slice(ss_bytes);
                    *out_ss_len = ss_bytes.len();
                }
            }
            0
        }
        1024 => {
            let (dk, ek) = MlKem1024::generate(&mut rng);
            let (ct, ss_enc) = match ek.encapsulate(&mut rng) {
                Ok(result) => result,
                Err(_) => return -1,
            };
            let ss_dec = match dk.decapsulate(&ct) {
                Ok(result) => result,
                Err(_) => return -2,
            };
            
            if ss_enc != ss_dec {
                return -3;
            }

            if !out_ct.is_null() && !out_ct_len.is_null() {
                let ct_bytes = ct.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ct, ct_bytes.len()).copy_from_slice(ct_bytes);
                    *out_ct_len = ct_bytes.len();
                }
            }
            if !out_ss.is_null() && !out_ss_len.is_null() {
                let ss_bytes = ss_enc.as_slice();
                unsafe {
                    slice::from_raw_parts_mut(out_ss, ss_bytes.len()).copy_from_slice(ss_bytes);
                    *out_ss_len = ss_bytes.len();
                }
            }
            0
        }
        _ => -99,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_keypair_free(kp: *mut MLKEMKeyPair) {
    if !kp.is_null() {
        unsafe {
            drop(Box::from_raw(kp));
        }
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_encapsulation_result_free(result: *mut MLKEMEncapsulationResult) {
    if !result.is_null() {
        unsafe {
            drop(Box::from_raw(result));
        }
    }
}

// ==================== Get Signature/Key Lengths ====================

#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_sig_len(level: i32) -> usize {
    match level {
        44 => ml_dsa_44::SIG_LEN,
        65 => ml_dsa_65::SIG_LEN,
        87 => ml_dsa_87::SIG_LEN,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_pk_len(level: i32) -> usize {
    match level {
        44 => ml_dsa_44::PK_LEN,
        65 => ml_dsa_65::PK_LEN,
        87 => ml_dsa_87::PK_LEN,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mldsa_sk_len(level: i32) -> usize {
    match level {
        44 => ml_dsa_44::SK_LEN,
        65 => ml_dsa_65::SK_LEN,
        87 => ml_dsa_87::SK_LEN,
        _ => 0,
    }
}

// ==================== ML-KEM Complete API ====================

/// Generate ML-KEM key pair
/// level: 512, 768, or 1024
/// Returns pointer to MLKEMKeyPair or null on error
#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_keygen(level: i32) -> *mut MLKEMKeyPair {
    let mut rng = rand::thread_rng();

    let result: Option<(Vec<u8>, Vec<u8>)> = match level {
        512 => {
            let (dk, ek) = MlKem512::generate(&mut rng);
            Some((ek.as_bytes().to_vec(), dk.as_bytes().to_vec()))
        }
        768 => {
            let (dk, ek) = MlKem768::generate(&mut rng);
            Some((ek.as_bytes().to_vec(), dk.as_bytes().to_vec()))
        }
        1024 => {
            let (dk, ek) = MlKem1024::generate(&mut rng);
            Some((ek.as_bytes().to_vec(), dk.as_bytes().to_vec()))
        }
        _ => None,
    };

    match result {
        Some((mut ek_bytes, mut dk_bytes)) => {
            let ek_ptr = ek_bytes.as_mut_ptr();
            let ek_len = ek_bytes.len();
            std::mem::forget(ek_bytes);

            let dk_ptr = dk_bytes.as_mut_ptr();
            let dk_len = dk_bytes.len();
            std::mem::forget(dk_bytes);

            Box::into_raw(Box::new(MLKEMKeyPair {
                encapsulation_key: ek_ptr,
                encapsulation_key_len: ek_len,
                decapsulation_key: dk_ptr,
                decapsulation_key_len: dk_len,
            }))
        }
        None => std::ptr::null_mut(),
    }
}

/// Encapsulate using ML-KEM encapsulation key
/// Returns ciphertext and shared secret
#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_encapsulate(
    level: i32,
    ek: *const u8,
    ek_len: usize,
    out_ct: *mut u8,
    out_ct_len: *mut usize,
    out_ss: *mut u8,
    out_ss_len: *mut usize,
) -> i32 {
    if ek.is_null() {
        return -1;
    }

    let ek_slice = unsafe { slice::from_raw_parts(ek, ek_len) };
    let mut rng = rand::thread_rng();

    let result: Option<(Vec<u8>, Vec<u8>)> = match level {
        512 => {
            use ml_kem::MlKem512Params;
            let ek_arr: [u8; 800] = match ek_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let enc_key: EncapsulationKey<MlKem512Params> = EncodedSizeUser::from_bytes(&Array::from(ek_arr));
            match enc_key.encapsulate(&mut rng) {
                Ok((ct, ss)) => Some((ct.as_slice().to_vec(), ss.as_slice().to_vec())),
                Err(_) => None,
            }
        }
        768 => {
            use ml_kem::MlKem768Params;
            let ek_arr: [u8; 1184] = match ek_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let enc_key: EncapsulationKey<MlKem768Params> = EncodedSizeUser::from_bytes(&Array::from(ek_arr));
            match enc_key.encapsulate(&mut rng) {
                Ok((ct, ss)) => Some((ct.as_slice().to_vec(), ss.as_slice().to_vec())),
                Err(_) => None,
            }
        }
        1024 => {
            use ml_kem::MlKem1024Params;
            let ek_arr: [u8; 1568] = match ek_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let enc_key: EncapsulationKey<MlKem1024Params> = EncodedSizeUser::from_bytes(&Array::from(ek_arr));
            match enc_key.encapsulate(&mut rng) {
                Ok((ct, ss)) => Some((ct.as_slice().to_vec(), ss.as_slice().to_vec())),
                Err(_) => None,
            }
        }
        _ => return -99,
    };

    match result {
        Some((ct_bytes, ss_bytes)) => {
            if !out_ct.is_null() && !out_ct_len.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(out_ct, ct_bytes.len()).copy_from_slice(&ct_bytes);
                    *out_ct_len = ct_bytes.len();
                }
            }
            if !out_ss.is_null() && !out_ss_len.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(out_ss, ss_bytes.len()).copy_from_slice(&ss_bytes);
                    *out_ss_len = ss_bytes.len();
                }
            }
            0
        }
        None => -3,
    }
}

/// Decapsulate using ML-KEM decapsulation key
/// Returns shared secret
#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_decapsulate(
    level: i32,
    dk: *const u8,
    dk_len: usize,
    ct: *const u8,
    ct_len: usize,
    out_ss: *mut u8,
    out_ss_len: *mut usize,
) -> i32 {
    if dk.is_null() || ct.is_null() {
        return -1;
    }

    let dk_slice = unsafe { slice::from_raw_parts(dk, dk_len) };
    let ct_slice = unsafe { slice::from_raw_parts(ct, ct_len) };

    let result: Option<Vec<u8>> = match level {
        512 => {
            use ml_kem::MlKem512Params;
            let dk_arr: [u8; 1632] = match dk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let ct_arr: [u8; 768] = match ct_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -3,
            };
            let dec_key: DecapsulationKey<MlKem512Params> = EncodedSizeUser::from_bytes(&Array::from(dk_arr));
            let ciphertext = Array::from(ct_arr);
            match dec_key.decapsulate(&ciphertext) {
                Ok(ss) => Some(ss.as_slice().to_vec()),
                Err(_) => None,
            }
        }
        768 => {
            use ml_kem::MlKem768Params;
            let dk_arr: [u8; 2400] = match dk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let ct_arr: [u8; 1088] = match ct_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -3,
            };
            let dec_key: DecapsulationKey<MlKem768Params> = EncodedSizeUser::from_bytes(&Array::from(dk_arr));
            let ciphertext = Array::from(ct_arr);
            match dec_key.decapsulate(&ciphertext) {
                Ok(ss) => Some(ss.as_slice().to_vec()),
                Err(_) => None,
            }
        }
        1024 => {
            use ml_kem::MlKem1024Params;
            let dk_arr: [u8; 3168] = match dk_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -2,
            };
            let ct_arr: [u8; 1568] = match ct_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => return -3,
            };
            let dec_key: DecapsulationKey<MlKem1024Params> = EncodedSizeUser::from_bytes(&Array::from(dk_arr));
            let ciphertext = Array::from(ct_arr);
            match dec_key.decapsulate(&ciphertext) {
                Ok(ss) => Some(ss.as_slice().to_vec()),
                Err(_) => None,
            }
        }
        _ => return -99,
    };

    match result {
        Some(ss_bytes) => {
            if !out_ss.is_null() && !out_ss_len.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(out_ss, ss_bytes.len()).copy_from_slice(&ss_bytes);
                    *out_ss_len = ss_bytes.len();
                }
            }
            0
        }
        None => -4,
    }
}

// ==================== ML-KEM Key/Ciphertext Lengths ====================

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_ek_len(level: i32) -> usize {
    match level {
        512 => 800,
        768 => 1184,
        1024 => 1568,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_dk_len(level: i32) -> usize {
    match level {
        512 => 1632,
        768 => 2400,
        1024 => 3168,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_ct_len(level: i32) -> usize {
    match level {
        512 => 768,
        768 => 1088,
        1024 => 1568,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_mlkem_ss_len(_level: i32) -> usize {
    32 // Shared secret is always 32 bytes for ML-KEM
}
