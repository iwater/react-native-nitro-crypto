//! Common utilities for integration tests
//!
//! This module provides helper functions for C API testing.

use std::ffi::CString;

/// Helper to create a C string from a Rust string
pub fn to_c_string(s: &str) -> CString {
    CString::new(s).expect("Failed to create CString")
}

/// Helper to allocate a buffer of specified size
pub fn alloc_buffer(size: usize) -> Vec<u8> {
    vec![0u8; size]
}

/// Helper to check if buffer contains non-zero data
pub fn has_data(buffer: &[u8]) -> bool {
    buffer.iter().any(|&b| b != 0)
}
