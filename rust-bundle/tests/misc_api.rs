//! Integration tests for miscellaneous C APIs (Random, Prime, KeyObject Utils)

use rn_node_crypto::random::rn_crypto_random_bytes;
use rn_node_crypto::diffie_hellman::{rn_crypto_generate_prime, rn_crypto_check_prime};
use rn_node_crypto::keys::{
    rn_crypto_key_object_new_secret,
    rn_crypto_key_object_free,
    rn_crypto_key_object_get_type,
    rn_crypto_key_object_get_data,
};

#[test]
fn test_random() {
    let mut buf = [0u8; 32];
    rn_crypto_random_bytes(buf.as_mut_ptr(), buf.len());
    // Probability of all zeros is negligible
    assert!(buf.iter().any(|&x| x != 0), "Random bytes should not be all zeros");
}

#[test]
fn test_prime() {
    // Generate a small prime (e.g. 512 bits) to be fast
    let bits = 512;
    let len = rn_crypto_generate_prime(bits, std::ptr::null_mut());
    assert!(len > 0);
    
    let mut prime = vec![0u8; len];
    rn_crypto_generate_prime(bits, prime.as_mut_ptr());
    
    assert!(rn_crypto_check_prime(prime.as_ptr(), prime.len()), "Generated number should be prime");
    
    // Check known composite
    let composite = vec![0x06]; // 6
    assert!(!rn_crypto_check_prime(composite.as_ptr(), composite.len()), "6 is not prime");
}

#[test]
fn test_key_object_lifecycle() {
    let secret_data = b"secret";
    let key = rn_crypto_key_object_new_secret(secret_data.as_ptr(), secret_data.len());
    assert!(!key.is_null());
    
    // Check type: 0 = Secret, 1 = Public, 2 = Private (based on implementation convention)
    let ktype = rn_crypto_key_object_get_type(key);
    assert_eq!(ktype, 0, "Expected Secret Key Type (0)");
    
    // Check data retrieval
    let len = rn_crypto_key_object_get_data(key, std::ptr::null_mut());
    assert_eq!(len, secret_data.len());
    
    let mut buf = vec![0u8; len];
    rn_crypto_key_object_get_data(key, buf.as_mut_ptr());
    assert_eq!(buf, secret_data);
    
    rn_crypto_key_object_free(key);
}
