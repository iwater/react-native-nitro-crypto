//! React Native Node Crypto - Rust Implementation
//! 
//! A Node.js crypto-compatible cryptographic library for React Native.
//! This crate provides C-compatible FFI functions that can be called from
//! React Native Nitro modules.

pub mod random;
pub mod hash;
pub mod hmac;
pub mod pbkdf2;
pub mod diffie_hellman;
pub mod dh_groups;
pub mod cipher;
pub mod certificate;
pub mod sign;
pub mod x509;
pub mod ecdh;
pub mod keys;
pub mod keygen;
pub mod asymmetric;
pub mod scrypt;
pub mod pqc;
pub mod kem;
pub mod aead;
pub mod aes_kw;
pub mod argon2;
pub mod registry;

// Re-export C API functions for convenience
pub use random::rn_crypto_random_bytes;
pub use hash::{rn_crypto_sha1, rn_crypto_sha256, rn_crypto_sha512, rn_crypto_md5};
pub use hmac::rn_crypto_hmac_sha256;
pub use pbkdf2::rn_crypto_pbkdf2_sha256;
pub use argon2::{rn_crypto_argon2, rn_crypto_argon2_ex};
// diffie_hellman and cipher functions are exported directly via #[no_mangle]

