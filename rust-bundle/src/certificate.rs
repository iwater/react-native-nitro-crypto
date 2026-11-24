use rsa::{Pkcs1v15Sign, RsaPublicKey};
use spki::{SubjectPublicKeyInfo, AlgorithmIdentifierRef, DecodePublicKey}; 
use der::{Decode, Sequence, Encode};
use std::slice;
use spki::der::asn1::{ObjectIdentifier, BitStringRef};
use digest::{OutputSizeUser, FixedOutput, HashMarker, Update, Reset};
use generic_array::GenericArray;
use const_oid::AssociatedOid;

// Wrapper structs to implement AssociatedOid (orphan rule workaround)
#[derive(Clone, Default)]
struct Md5Wrapper(md5::Md5);

#[derive(Clone, Default)]
struct Sha1Wrapper(sha1::Sha1);

// Delegate Digest traits with fully qualified calls to avoid ambiguity
impl OutputSizeUser for Md5Wrapper {
    type OutputSize = <md5::Md5 as OutputSizeUser>::OutputSize;
}
impl FixedOutput for Md5Wrapper {
    fn finalize_into(self, out: &mut GenericArray<u8, Self::OutputSize>) {
        <md5::Md5 as FixedOutput>::finalize_into(self.0, out)
    }
}
impl HashMarker for Md5Wrapper {}
impl Update for Md5Wrapper {
    fn update(&mut self, data: &[u8]) {
        <md5::Md5 as Update>::update(&mut self.0, data)
    }
}
impl Reset for Md5Wrapper {
    fn reset(&mut self) {
        <md5::Md5 as Reset>::reset(&mut self.0)
    }
}

impl OutputSizeUser for Sha1Wrapper {
    type OutputSize = <sha1::Sha1 as OutputSizeUser>::OutputSize;
}
impl FixedOutput for Sha1Wrapper {
    fn finalize_into(self, out: &mut GenericArray<u8, Self::OutputSize>) {
         <sha1::Sha1 as FixedOutput>::finalize_into(self.0, out)
    }
}
impl HashMarker for Sha1Wrapper {}
impl Update for Sha1Wrapper {
    fn update(&mut self, data: &[u8]) {
        <sha1::Sha1 as Update>::update(&mut self.0, data)
    }
}
impl Reset for Sha1Wrapper {
    fn reset(&mut self) {
        <sha1::Sha1 as Reset>::reset(&mut self.0)
    }
}

impl AssociatedOid for Md5Wrapper {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.5");
}

impl AssociatedOid for Sha1Wrapper {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
}


// ASN.1 Definition for SPKAC
#[derive(Clone, Debug, Sequence)]
pub struct PublicKeyAndChallengeRef<'a> {
    pub spki: SubjectPublicKeyInfo<AlgorithmIdentifierRef<'a>, BitStringRef<'a>>,
    pub challenge: der::asn1::Ia5StringRef<'a>,
}

#[derive(Clone, Debug, Sequence)]
pub struct SignedPublicKeyAndChallengeRef<'a> {
    pub pub_key_and_challenge: PublicKeyAndChallengeRef<'a>,
    pub signature_algorithm: spki::AlgorithmIdentifierOwned,
    pub signature: der::asn1::BitStringRef<'a>,
}

// C API

#[no_mangle]
pub extern "C" fn rn_crypto_cert_export_challenge(
    spkac: *const u8, spkac_len: usize,
    out: *mut u8
) -> usize {
    let input = unsafe { slice::from_raw_parts(spkac, spkac_len) };
    
    // Attempt parsing
    if let Ok(spkac_struct) = SignedPublicKeyAndChallengeRef::from_der(input) {
         let challenge = spkac_struct.pub_key_and_challenge.challenge;
         let challenge_bytes = challenge.as_bytes();
         
         if !out.is_null() {
             unsafe {
                 let out_slice = slice::from_raw_parts_mut(out, challenge_bytes.len());
                 out_slice.copy_from_slice(challenge_bytes);
             }
         }
         return challenge_bytes.len();
    }
    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_cert_export_public_key(
    spkac: *const u8, spkac_len: usize,
    out: *mut u8
) -> usize {
    let input = unsafe { slice::from_raw_parts(spkac, spkac_len) };
    
    if let Ok(spkac_struct) = SignedPublicKeyAndChallengeRef::from_der(input) {
         let spki = spkac_struct.pub_key_and_challenge.spki;
         
         // Export as DER
         if let Ok(der_bytes) = spki.to_der() {
             if !out.is_null() {
                 unsafe {
                     let out_slice = slice::from_raw_parts_mut(out, der_bytes.len());
                     out_slice.copy_from_slice(&der_bytes);
                 }
             }
             return der_bytes.len();
         }
    }
    0
}

#[no_mangle]
pub extern "C" fn rn_crypto_cert_verify_spkac(
    spkac: *const u8, spkac_len: usize
) -> bool {
    let input = unsafe { slice::from_raw_parts(spkac, spkac_len) };
    
    if let Ok(spkac_struct) = SignedPublicKeyAndChallengeRef::from_der(input) {
         let spki = spkac_struct.pub_key_and_challenge.spki.clone();
         
         // Convert to DER then use standard parsing to avoid Generic mismatch
         if let Ok(der) = spki.to_der() {
             if let Ok(public_key) = RsaPublicKey::from_public_key_der(&der) {
                 if let Ok(data_verified) = spkac_struct.pub_key_and_challenge.to_der() {
                     let signature_bytes = spkac_struct.signature.raw_bytes();
                     let algo_oid = spkac_struct.signature_algorithm.oid;
                     
                     // OIDs for Signature Algorithm
                     const MD5_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4");
                     const SHA1_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
                     const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
                     
                     if algo_oid == SHA256_WITH_RSA {
                          return public_key.verify(
                              Pkcs1v15Sign::new::<sha2::Sha256>(),
                              &data_verified,
                              signature_bytes
                          ).is_ok();
                     } else if algo_oid == MD5_WITH_RSA {
                          return public_key.verify(
                              Pkcs1v15Sign::new::<Md5Wrapper>(),
                              &data_verified,
                              signature_bytes
                          ).is_ok();
                     } else if algo_oid == SHA1_WITH_RSA {
                          return public_key.verify(
                              Pkcs1v15Sign::new::<Sha1Wrapper>(),
                              &data_verified,
                              signature_bytes
                          ).is_ok();
                     }
                     
                     return false;
                 }
             }
         }
    }
    false
}
