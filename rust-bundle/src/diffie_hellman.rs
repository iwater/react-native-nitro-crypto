//! Diffie-Hellman module
//! Corresponds to Node.js crypto.DiffieHellman

use num_bigint::{BigUint, RandomBits};
use num_traits::One;
use rand::Rng;
use std::slice;

// ==================== Prime Generation ====================

/// Generate a random prime of the specified bit length using Miller-Rabin test
pub fn generate_prime(bits: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    
    loop {
        // Generate random odd number of the required bit length
        let mut candidate: BigUint = rng.sample(RandomBits::new(bits as u64));
        
        // Ensure the number is odd
        candidate = candidate | BigUint::one();
        
        // Ensure the number has the correct bit length (set MSB)
        let msb = BigUint::one() << (bits - 1);
        candidate = candidate | msb;
        
        if is_probably_prime(&candidate, 40) {
            return candidate.to_bytes_be();
        }
    }
}

/// Miller-Rabin primality test
pub fn is_probably_prime(n: &BigUint, iterations: u32) -> bool {
    if n <= &BigUint::one() {
        return false;
    }
    
    let two = BigUint::from(2u32);
    let three = BigUint::from(3u32);
    
    if n == &two || n == &three {
        return true;
    }
    
    // Check if even
    if n.bit(0) == false {
        return false;
    }
    
    // Write n-1 as 2^r * d
    let n_minus_1 = n - BigUint::one();
    let mut d = n_minus_1.clone();
    let mut r = 0u32;
    
    while d.bit(0) == false {
        d = d >> 1;
        r += 1;
    }
    
    let mut rng = rand::thread_rng();
    
    'witness_loop: for _ in 0..iterations {
        // Pick random a in [2, n-2]
        let range = n - BigUint::from(4u32);
        let a_offset: BigUint = rng.sample(RandomBits::new(range.bits()));
        let a = (a_offset % &range) + BigUint::from(2u32);
        
        let mut x = a.modpow(&d, n);
        
        if x == BigUint::one() || x == n_minus_1 {
            continue 'witness_loop;
        }
        
        for _ in 0..(r - 1) {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'witness_loop;
            }
        }
        
        return false;
    }
    
    true
}

/// Check if a candidate is prime
pub fn check_prime(candidate: &[u8]) -> bool {
    let n = BigUint::from_bytes_be(candidate);
    is_probably_prime(&n, 40)
}

pub struct DiffieHellman {
    prime: BigUint,
    generator: BigUint,
    private_key: Option<BigUint>,
    public_key: Option<BigUint>,
}

impl DiffieHellman {
    pub fn new(prime: &[u8], generator: &[u8]) -> Self {
        Self {
            prime: BigUint::from_bytes_be(prime),
            generator: BigUint::from_bytes_be(generator),
            private_key: None,
            public_key: None,
        }
    }

    pub fn generate_keys(&mut self) -> Vec<u8> {
        // Generate private key: 1 < private_key < prime - 1
        // For simplicity and performance in this context, we generate random bits
        // roughly equal to the prime size, ensuring it's valid. 
        // A robust implementation would be more rigorous about range.
        let bit_len = self.prime.bits();
        let mut rng = rand::thread_rng();
        let private_key: BigUint = rng.sample(RandomBits::new(bit_len));

        // Ensure private key is within valid range (1, p-1)
        // If it's too large or too small, we just clamp/adjust it for this implementation
        // or regenerate. Here we simply mod (p-1) and ensure > 1.
        let p_minus_1 = &self.prime - BigUint::one();
        let mut private = private_key % &p_minus_1;
        if private <= BigUint::one() {
            private = BigUint::from(2u32);
        }

        self.private_key = Some(private.clone());

        // Calculate public key: g^private % p
        let public = self.generator.modpow(&private, &self.prime);
        self.public_key = Some(public.clone());

        public.to_bytes_be()
    }

    pub fn compute_secret(&self, other_public_key: &[u8]) -> Vec<u8> {
        let other_pub = BigUint::from_bytes_be(other_public_key);
        
        if let Some(private) = &self.private_key {
            // secret = other_public^private % p
            let secret = other_pub.modpow(private, &self.prime);
            secret.to_bytes_be()
        } else {
            Vec::new()
        }
    }

    pub fn get_prime(&self) -> Vec<u8> {
        self.prime.to_bytes_be()
    }

    pub fn get_generator(&self) -> Vec<u8> {
        self.generator.to_bytes_be()
    }

    pub fn get_private_key(&self) -> Option<Vec<u8>> {
        self.private_key.as_ref().map(|k| k.to_bytes_be())
    }

    pub fn get_public_key(&self) -> Option<Vec<u8>> {
        self.public_key.as_ref().map(|k| k.to_bytes_be())
    }

    pub fn set_private_key(&mut self, key: &[u8]) {
        self.private_key = Some(BigUint::from_bytes_be(key));
    }

    pub fn set_public_key(&mut self, key: &[u8]) {
        self.public_key = Some(BigUint::from_bytes_be(key));
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_dh_new(
    prime: *const u8, prime_len: usize,
    generator: *const u8, generator_len: usize
) -> *mut DiffieHellman {
    let prime_slice = unsafe { slice::from_raw_parts(prime, prime_len) };
    let generator_slice = unsafe { slice::from_raw_parts(generator, generator_len) };
    
    let dh = Box::new(DiffieHellman::new(prime_slice, generator_slice));
    Box::into_raw(dh)
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_free(dh: *mut DiffieHellman) {
    if !dh.is_null() {
        unsafe { let _ = Box::from_raw(dh); }
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_generate_keys(
    dh: *mut DiffieHellman,
    out_pub: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    let pub_key = dh.generate_keys();
    
    if !out_pub.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out_pub, pub_key.len());
            out_slice.copy_from_slice(&pub_key);
        }
    }
    
    pub_key.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_compute_secret(
    dh: *mut DiffieHellman,
    other_pub: *const u8, other_len: usize,
    out_secret: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    let other_slice = unsafe { slice::from_raw_parts(other_pub, other_len) };
    let secret = dh.compute_secret(other_slice);
    
    if !out_secret.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out_secret, secret.len());
            out_slice.copy_from_slice(&secret);
        }
    }
    
    secret.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_get_prime(
    dh: *mut DiffieHellman,
    out: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    let prime = dh.get_prime();
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, prime.len());
            out_slice.copy_from_slice(&prime);
        }
    }
    prime.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_get_generator(
    dh: *mut DiffieHellman,
    out: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    let gen = dh.get_generator();
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, gen.len());
            out_slice.copy_from_slice(&gen);
        }
    }
    gen.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_get_private_key(
    dh: *mut DiffieHellman,
    out: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    match dh.get_private_key() {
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
pub extern "C" fn rn_crypto_dh_get_public_key(
    dh: *mut DiffieHellman,
    out: *mut u8
) -> usize {
    let dh = unsafe { &mut *dh };
    match dh.get_public_key() {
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
pub extern "C" fn rn_crypto_dh_set_private_key(
    dh: *mut DiffieHellman,
    key: *const u8, key_len: usize
) {
    let dh = unsafe { &mut *dh };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    dh.set_private_key(key_slice);
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_set_public_key(
    dh: *mut DiffieHellman,
    key: *const u8, key_len: usize
) {
    let dh = unsafe { &mut *dh };
    let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
    dh.set_public_key(key_slice);
}

// ==================== Prime Generation C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_generate_prime(
    bits: usize,
    out: *mut u8
) -> usize {
    let prime = generate_prime(bits);
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, prime.len());
            out_slice.copy_from_slice(&prime);
        }
    }
    
    prime.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_check_prime(
    candidate: *const u8,
    candidate_len: usize
) -> bool {
    if candidate.is_null() || candidate_len == 0 {
        return false;
    }
    
    let candidate_slice = unsafe { slice::from_raw_parts(candidate, candidate_len) };
    check_prime(candidate_slice)
}

#[no_mangle]
pub extern "C" fn rn_crypto_dh_new_with_prime_length(
    prime_bits: usize,
    generator: usize
) -> *mut DiffieHellman {
    let prime = generate_prime(prime_bits);
    let generator_bytes = BigUint::from(generator).to_bytes_be();
    
    let dh = Box::new(DiffieHellman::new(&prime, &generator_bytes));
    Box::into_raw(dh)
}

/// Create a DiffieHellman from a named group (modp1-18)
#[no_mangle]
pub extern "C" fn rn_crypto_dh_new_from_group(
    group_name: *const u8,
    group_name_len: usize
) -> *mut DiffieHellman {
    if group_name.is_null() || group_name_len == 0 {
        return std::ptr::null_mut();
    }
    
    let name_slice = unsafe { slice::from_raw_parts(group_name, group_name_len) };
    let name = match std::str::from_utf8(name_slice) {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    
    match crate::dh_groups::get_dh_group(name) {
        Some((prime, generator)) => {
            let dh = Box::new(DiffieHellman::new(prime, generator));
            Box::into_raw(dh)
        }
        None => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dh_exchange() {
        // Simple test with small prime (Example from RFC 2409, or just a small number)
        // p = 23, g = 5
        let p = [23u8];
        let g = [5u8];

        let mut alice = DiffieHellman::new(&p, &g);
        let mut bob = DiffieHellman::new(&p, &g);

        let alice_pub = alice.generate_keys();
        let bob_pub = bob.generate_keys();

        let alice_secret = alice.compute_secret(&bob_pub);
        let bob_secret = bob.compute_secret(&alice_pub);

        assert_eq!(alice_secret, bob_secret);
        assert!(!alice_secret.is_empty());
    }
}
