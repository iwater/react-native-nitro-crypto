use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use sha2::{Sha256, Digest};
use sha1::Sha1;
use std::slice;
// use std::ffi::CString;

/// X509 Context - holds parsed certificate
pub struct X509Context {
    cert: Certificate,
    raw_der: Vec<u8>,
}

impl X509Context {
    pub fn parse(data: &[u8]) -> Option<Self> {
        // Try DER first
        if let Ok(cert) = Certificate::from_der(data) {
            return Some(X509Context {
                cert,
                raw_der: data.to_vec(),
            });
        }
        
        // Try PEM
        let pem_str = std::str::from_utf8(data).ok()?;
        if let Ok((_, doc)) = x509_cert::der::pem::decode_vec(pem_str.as_bytes()) {
            if let Ok(cert) = Certificate::from_der(&doc) {
                return Some(X509Context {
                    cert,
                    raw_der: doc,
                });
            }
        }
        
        None
    }

    pub fn fingerprint(&self, algorithm: &str) -> String {
        let hash = match algorithm.to_lowercase().as_str() {
            "sha1" => {
                let mut hasher = Sha1::new();
                hasher.update(&self.raw_der);
                hasher.finalize().to_vec()
            }
            "sha256" | _ => {
                let mut hasher = Sha256::new();
                hasher.update(&self.raw_der);
                hasher.finalize().to_vec()
            }
        };
        
        // Format as colon-separated hex (e.g., "AB:CD:EF:...")
        hash.iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn issuer(&self) -> String {
        self.cert.tbs_certificate.issuer.to_string()
    }

    pub fn subject(&self) -> String {
        self.cert.tbs_certificate.subject.to_string()
    }

    pub fn serial_number(&self) -> String {
        // Convert serial number bytes to hex
        let bytes = self.cert.tbs_certificate.serial_number.as_bytes();
        bytes.iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join("")
    }

    /// Format a DER UTC timestamp like Node.js / OpenSSL `X509Certificate.validFrom`:
    /// `"Mon DD HH:MM:SS YYYY GMT"` (day is space-padded to width 2).
    fn format_node_time(dt: x509_cert::der::DateTime) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month = MONTHS
            .get((dt.month().saturating_sub(1)) as usize)
            .copied()
            .unwrap_or("Jan");
        format!(
            "{} {:>2} {:02}:{:02}:{:02} {} GMT",
            month,
            dt.day(),
            dt.hour(),
            dt.minutes(),
            dt.seconds(),
            dt.year()
        )
    }

    pub fn valid_from(&self) -> String {
        // Node.js format: "Mon DD HH:MM:SS YYYY GMT"
        match &self.cert.tbs_certificate.validity.not_before {
            x509_cert::time::Time::UtcTime(t) => Self::format_node_time(t.to_date_time()),
            x509_cert::time::Time::GeneralTime(t) => Self::format_node_time(t.to_date_time()),
        }
    }

    pub fn valid_to(&self) -> String {
        match &self.cert.tbs_certificate.validity.not_after {
            x509_cert::time::Time::UtcTime(t) => Self::format_node_time(t.to_date_time()),
            x509_cert::time::Time::GeneralTime(t) => Self::format_node_time(t.to_date_time()),
        }
    }

    pub fn signature_algorithm_oid(&self) -> String {
        self.cert.signature_algorithm.oid.to_string()
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw_der
    }

    pub fn to_pem(&self) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.raw_der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    /// Check if the certificate is a CA certificate (Basic Constraints extension)
    pub fn is_ca(&self) -> bool {
        use x509_cert::ext::pkix::BasicConstraints;
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                // OID for Basic Constraints: 2.5.29.19
                if ext.extn_id.to_string() == "2.5.29.19" {
                    if let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) {
                        return bc.ca;
                    }
                }
            }
        }
        false
    }

    /// Get Subject Alternative Name extension as formatted string
    /// Format: "DNS:example.com, DNS:*.example.com, IP Address:192.168.1.1"
    pub fn subject_alt_name(&self) -> Option<String> {
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                // OID for Subject Alternative Name: 2.5.29.17
                if ext.extn_id.to_string() == "2.5.29.17" {
                    if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                        let names: Vec<String> = san.0.iter().filter_map(|name| {
                            match name {
                                GeneralName::DnsName(dns) => Some(format!("DNS:{}", dns.as_str())),
                                GeneralName::Rfc822Name(email) => Some(format!("email:{}", email.as_str())),
                                GeneralName::IpAddress(ip) => {
                                    // IP address is stored as octets
                                    if ip.as_bytes().len() == 4 {
                                        Some(format!("IP Address:{}.{}.{}.{}", 
                                            ip.as_bytes()[0], ip.as_bytes()[1], 
                                            ip.as_bytes()[2], ip.as_bytes()[3]))
                                    } else if ip.as_bytes().len() == 16 {
                                        // IPv6
                                        let bytes = ip.as_bytes();
                                        let parts: Vec<String> = (0..8)
                                            .map(|i| format!("{:02x}{:02x}", bytes[i*2], bytes[i*2+1]))
                                            .collect();
                                        Some(format!("IP Address:{}", parts.join(":")))
                                    } else {
                                        None
                                    }
                                },
                                GeneralName::UniformResourceIdentifier(uri) => Some(format!("URI:{}", uri.as_str())),
                                _ => None,
                            }
                        }).collect();
                        
                        if !names.is_empty() {
                            return Some(names.join(", "));
                        }
                    }
                }
            }
        }
        None
    }

    /// Extract the public key as DER-encoded SubjectPublicKeyInfo
    pub fn public_key_der(&self) -> Vec<u8> {
        self.cert.tbs_certificate.subject_public_key_info.to_der().unwrap_or_default()
    }

    /// Get Key Usage extension as formatted string
    pub fn key_usage(&self) -> Option<String> {
        use x509_cert::ext::pkix::KeyUsage;
        
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                // OID for Key Usage: 2.5.29.15
                if ext.extn_id.to_string() == "2.5.29.15" {
                    if let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes()) {
                        let mut usages = Vec::new();
                        if ku.digital_signature() { usages.push("digitalSignature"); }
                        if ku.non_repudiation() { usages.push("nonRepudiation"); }
                        if ku.key_encipherment() { usages.push("keyEncipherment"); }
                        if ku.data_encipherment() { usages.push("dataEncipherment"); }
                        if ku.key_agreement() { usages.push("keyAgreement"); }
                        if ku.key_cert_sign() { usages.push("keyCertSign"); }
                        if ku.crl_sign() { usages.push("cRLSign"); }
                        if ku.encipher_only() { usages.push("encipherOnly"); }
                        if ku.decipher_only() { usages.push("decipherOnly"); }
                        return Some(usages.join(", "));
                    }
                }
            }
        }
        None
    }

    /// Get Extended Key Usage extension as an array of OIDs
    pub fn extended_key_usage(&self) -> Option<Vec<String>> {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                // OID for Extended Key Usage: 2.5.29.37
                if ext.extn_id.to_string() == "2.5.29.37" {
                    if let Ok(eku) = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()) {
                        let oids: Vec<String> = eku.0.iter()
                            .map(|oid| oid.to_string())
                            .collect();
                        if !oids.is_empty() {
                            return Some(oids);
                        }
                    }
                }
            }
        }
        None
    }

    /// Get Authority Info Access extension
    /// Returns multiline string: "Method: <OID>\nLocation: <URI>\n..."
    pub fn info_access(&self) -> Option<String> {
        // OID for Authority Info Access: 1.3.6.1.5.5.7.1.1
        // We might need to manually parse if AuthorityInfoAccessSyntax is not easily available or strictly typed in the version used
        // But let's try assuming standard structure sequence of AccessDescription
        
        use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
        use x509_cert::ext::pkix::name::GeneralName;
        
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                if ext.extn_id.to_string() == "1.3.6.1.5.5.7.1.1" {
                    if let Ok(aia) = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes()) {
                        let mut entries = Vec::new();
                        for desc in aia.0.iter() {
                            let method = desc.access_method.to_string();
                            let location = match &desc.access_location {
                                GeneralName::UniformResourceIdentifier(uri) => format!("URI:{}", uri.as_str()),
                                GeneralName::DnsName(dns) => format!("DNS:{}", dns.as_str()),
                                _ => "Unknown".to_string(),
                            };
                            entries.push(format!("Method: {}\nLocation: {}", method, location));
                        }
                        return Some(entries.join("\n"));
                    }
                }
            }
        }
        None
    }

    /// Check if email matches Subject Alternative Name (rfc822Name) or subject emailAddress
    /// Returns the matching email if found, None otherwise
    pub fn check_email(&self, email: &str, check_subject: bool) -> Option<String> {
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        
        let email_lower = email.to_lowercase();
        
        // Check SAN first
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                if ext.extn_id.to_string() == "2.5.29.17" {
                    if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                        for name in san.0.iter() {
                            if let GeneralName::Rfc822Name(san_email) = name {
                                if san_email.as_str().to_lowercase() == email_lower {
                                    return Some(email.to_string());
                                }
                            }
                        }
                        // If SAN exists but no email match, don't check subject unless always
                        if !check_subject {
                            return None;
                        }
                    }
                }
            }
        }
        
        // Check subject emailAddress attribute (OID 1.2.840.113549.1.9.1)
        if check_subject {
            for rdn in self.cert.tbs_certificate.subject.0.iter() {
                for atv in rdn.0.iter() {
                    if atv.oid.to_string() == "1.2.840.113549.1.9.1" {
                        if let Ok(val) = std::str::from_utf8(atv.value.value()) {
                            if val.to_lowercase() == email_lower {
                                return Some(email.to_string());
                            }
                        }
                    }
                }
            }
        }
        
        None
    }

    /// Check if hostname matches Subject Alternative Name (dNSName) with wildcard support
    /// Returns the matching name if found, None otherwise
    pub fn check_host(&self, host: &str, wildcards: bool) -> Option<String> {
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        
        let host_lower = host.to_lowercase();
        
        // Check SAN dNSName entries
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                if ext.extn_id.to_string() == "2.5.29.17" {
                    if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                        for name in san.0.iter() {
                            if let GeneralName::DnsName(dns) = name {
                                let dns_lower = dns.as_str().to_lowercase();
                                
                                // Exact match
                                if dns_lower == host_lower {
                                    return Some(dns.as_str().to_string());
                                }
                                
                                // Wildcard match (*.example.com)
                                if wildcards && dns_lower.starts_with("*.") {
                                    let suffix = &dns_lower[1..]; // ".example.com"
                                    if host_lower.ends_with(suffix) {
                                        // Check it's not matching too deep (no dots in the wildcard part)
                                        let prefix = &host_lower[..host_lower.len() - suffix.len()];
                                        if !prefix.contains('.') && !prefix.is_empty() {
                                            return Some(dns.as_str().to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        
        None
    }

    /// Check if IP address matches Subject Alternative Name (iPAddress)
    /// Returns the IP if found, None otherwise
    pub fn check_ip(&self, ip: &str) -> Option<String> {
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        use std::net::IpAddr;
        
        let parsed_ip: IpAddr = match ip.parse() {
            Ok(addr) => addr,
            Err(_) => return None,
        };
        
        if let Some(extensions) = &self.cert.tbs_certificate.extensions {
            for ext in extensions.iter() {
                if ext.extn_id.to_string() == "2.5.29.17" {
                    if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                        for name in san.0.iter() {
                            if let GeneralName::IpAddress(cert_ip) = name {
                                let bytes = cert_ip.as_bytes();
                                match &parsed_ip {
                                    IpAddr::V4(v4) if bytes.len() == 4 => {
                                        if bytes == v4.octets() {
                                            return Some(ip.to_string());
                                        }
                                    }
                                    IpAddr::V6(v6) if bytes.len() == 16 => {
                                        if bytes == v6.octets() {
                                            return Some(ip.to_string());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        
        None
    }

    /// Verify certificate signature using the provided public key (DER-encoded SPKI)
    pub fn verify(&self, issuer_public_key_der: &[u8]) -> bool {
        use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
        use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaPkcs1VerifyingKey};
        use rsa::signature::Verifier;
        use sha2::Sha256;
        use p256::ecdsa::{VerifyingKey as EcdsaVerifyingKey, Signature as EcdsaSignature};
        use spki::SubjectPublicKeyInfoRef;
        
        // Get the signature algorithm
        let sig_alg = self.cert.signature_algorithm.oid.to_string();
        let signature = self.cert.signature.as_bytes().unwrap_or(&[]);
        
        // Get TBS (to-be-signed) certificate bytes
        let tbs_der = match self.cert.tbs_certificate.to_der() {
            Ok(der) => der,
            Err(_) => return false,
        };
        
        // Parse the public key
        let spki = match SubjectPublicKeyInfoRef::try_from(issuer_public_key_der) {
            Ok(s) => s,
            Err(_) => return false,
        };
        
        let _key_alg = spki.algorithm.oid.to_string();
        
        // RSA with SHA-256 (1.2.840.113549.1.1.11)
        if sig_alg == "1.2.840.113549.1.1.11" {
            if let Ok(rsa_key) = RsaPublicKey::from_public_key_der(issuer_public_key_der) {
                let verifying_key = RsaPkcs1VerifyingKey::<Sha256>::new(rsa_key);
                if let Ok(sig) = RsaSignature::try_from(signature) {
                    return verifying_key.verify(&tbs_der, &sig).is_ok();
                }
            }
        }
        
        // ECDSA with SHA-256 (1.2.840.10045.4.3.2)
        if sig_alg == "1.2.840.10045.4.3.2" {
            if let Ok(ecdsa_key) = EcdsaVerifyingKey::from_public_key_der(issuer_public_key_der) {
                if let Ok(sig) = EcdsaSignature::from_der(signature) {
                    return p256::ecdsa::signature::Verifier::verify(&ecdsa_key, &tbs_der, &sig).is_ok();
                }
            }
        }
        
        // Unsupported algorithm
        false
    }

    /// Check if this certificate was issued by the given issuer certificate
    pub fn check_issued(&self, issuer: &X509Context) -> bool {
        // First check: issuer name matches
        let issuer_name = self.cert.tbs_certificate.issuer.to_string();
        let expected_subject = issuer.cert.tbs_certificate.subject.to_string();
        
        if issuer_name != expected_subject {
            return false;
        }
        
        // Second check: verify signature
        self.verify(&issuer.public_key_der())
    }

    /// Check if the private key matches this certificate's public key
    /// Takes DER-encoded PKCS#8 private key
    pub fn check_private_key(&self, private_key_der: &[u8]) -> bool {
        use rsa::{RsaPrivateKey, RsaPublicKey};
        use pkcs8::DecodePrivateKey;
        use spki::DecodePublicKey;
        use p256::SecretKey as EcSecretKey;
        
        let cert_pubkey_der = self.public_key_der();
        
        // Try RSA
        if let Ok(rsa_priv) = RsaPrivateKey::from_pkcs8_der(private_key_der) {
            let rsa_pub = RsaPublicKey::from(&rsa_priv);
            if let Ok(cert_rsa_pub) = RsaPublicKey::from_public_key_der(&cert_pubkey_der) {
                return rsa_pub == cert_rsa_pub;
            }
        }
        
        // Try EC (P-256)
        if let Ok(ec_priv) = EcSecretKey::from_pkcs8_der(private_key_der) {
            let ec_pub = ec_priv.public_key();
            if let Ok(cert_ec_pub) = p256::PublicKey::from_public_key_der(&cert_pubkey_der) {
                return ec_pub == cert_ec_pub;
            }
        }
        
        false
    }
}

// ==================== C API ====================

#[no_mangle]
pub extern "C" fn rn_crypto_x509_parse(
    data: *const u8,
    data_len: usize
) -> *mut X509Context {
    if data.is_null() || data_len == 0 {
        return std::ptr::null_mut();
    }
    
    let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
    match X509Context::parse(data_slice) {
        Some(ctx) => Box::into_raw(Box::new(ctx)),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_fingerprint(
    ctx: *const X509Context,
    algo: *const u8,
    algo_len: usize,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let algo_str = if algo.is_null() || algo_len == 0 {
        "sha256"
    } else {
        let algo_slice = unsafe { slice::from_raw_parts(algo, algo_len) };
        std::str::from_utf8(algo_slice).unwrap_or("sha256")
    };
    
    let fingerprint = unsafe { (*ctx).fingerprint(algo_str) };
    let bytes = fingerprint.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_issuer(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let issuer = unsafe { (*ctx).issuer() };
    let bytes = issuer.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_subject(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let subject = unsafe { (*ctx).subject() };
    let bytes = subject.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_serial(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let serial = unsafe { (*ctx).serial_number() };
    let bytes = serial.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_valid_from(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let valid_from = unsafe { (*ctx).valid_from() };
    let bytes = valid_from.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_valid_to(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let valid_to = unsafe { (*ctx).valid_to() };
    let bytes = valid_to.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_signature_algorithm_oid(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }

    let oid = unsafe { (*ctx).signature_algorithm_oid() };
    let bytes = oid.as_bytes();

    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_raw(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let raw = unsafe { (*ctx).raw() };
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, raw.len());
            out_slice.copy_from_slice(raw);
        }
    }
    raw.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_to_pem(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let pem = unsafe { (*ctx).to_pem() };
    let bytes = pem.as_bytes();
    
    if !out.is_null() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, bytes.len());
            out_slice.copy_from_slice(bytes);
        }
    }
    bytes.len()
}

// ==================== New X509 API Functions ====================

#[no_mangle]
pub extern "C" fn rn_crypto_x509_is_ca(ctx: *const X509Context) -> bool {
    if ctx.is_null() { return false; }
    unsafe { (*ctx).is_ca() }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_subject_alt_name(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let san = unsafe { (*ctx).subject_alt_name() };
    match san {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_public_key(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let pubkey = unsafe { (*ctx).public_key_der() };
    
    if !out.is_null() && !pubkey.is_empty() {
        unsafe {
            let out_slice = slice::from_raw_parts_mut(out, pubkey.len());
            out_slice.copy_from_slice(&pubkey);
        }
    }
    pubkey.len()
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_key_usage(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let ku = unsafe { (*ctx).key_usage() };
    match ku {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_ext_key_usage(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let eku = unsafe { (*ctx).extended_key_usage() };
    match eku {
        Some(oids) => {
            let joined = oids.join("\n");
            let bytes = joined.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_info_access(
    ctx: *const X509Context,
    out: *mut u8
) -> usize {
    if ctx.is_null() { return 0; }
    
    let info = unsafe { (*ctx).info_access() };
    match info {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_check_email(
    ctx: *const X509Context,
    email: *const u8,
    email_len: usize,
    check_subject: bool,
    out: *mut u8
) -> usize {
    if ctx.is_null() || email.is_null() || email_len == 0 { return 0; }
    
    let email_str = unsafe {
        let slice = slice::from_raw_parts(email, email_len);
        match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(_) => return 0,
        }
    };
    
    let result = unsafe { (*ctx).check_email(email_str, check_subject) };
    match result {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_check_host(
    ctx: *const X509Context,
    host: *const u8,
    host_len: usize,
    wildcards: bool,
    out: *mut u8
) -> usize {
    if ctx.is_null() || host.is_null() || host_len == 0 { return 0; }
    
    let host_str = unsafe {
        let slice = slice::from_raw_parts(host, host_len);
        match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(_) => return 0,
        }
    };
    
    let result = unsafe { (*ctx).check_host(host_str, wildcards) };
    match result {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_check_ip(
    ctx: *const X509Context,
    ip: *const u8,
    ip_len: usize,
    out: *mut u8
) -> usize {
    if ctx.is_null() || ip.is_null() || ip_len == 0 { return 0; }
    
    let ip_str = unsafe {
        let slice = slice::from_raw_parts(ip, ip_len);
        match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(_) => return 0,
        }
    };
    
    let result = unsafe { (*ctx).check_ip(ip_str) };
    match result {
        Some(s) => {
            let bytes = s.as_bytes();
            if !out.is_null() {
                unsafe {
                    let out_slice = slice::from_raw_parts_mut(out, bytes.len());
                    out_slice.copy_from_slice(bytes);
                }
            }
            bytes.len()
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_verify(
    ctx: *const X509Context,
    pubkey: *const u8,
    pubkey_len: usize
) -> bool {
    if ctx.is_null() || pubkey.is_null() || pubkey_len == 0 { return false; }
    
    let pubkey_slice = unsafe { slice::from_raw_parts(pubkey, pubkey_len) };
    unsafe { (*ctx).verify(pubkey_slice) }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_check_issued(
    ctx: *const X509Context,
    issuer_ctx: *const X509Context
) -> bool {
    if ctx.is_null() || issuer_ctx.is_null() { return false; }
    unsafe { (*ctx).check_issued(&*issuer_ctx) }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_check_private_key(
    ctx: *const X509Context,
    privkey: *const u8,
    privkey_len: usize
) -> bool {
    if ctx.is_null() || privkey.is_null() || privkey_len == 0 { return false; }
    
    let privkey_slice = unsafe { slice::from_raw_parts(privkey, privkey_len) };
    unsafe { (*ctx).check_private_key(privkey_slice) }
}

#[no_mangle]
pub extern "C" fn rn_crypto_x509_free(ctx: *mut X509Context) {
    if !ctx.is_null() {
        unsafe { drop(Box::from_raw(ctx)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::DateTime;

    #[test]
    fn formats_node_compatible_validity_dates() {
        let dt = DateTime::new(2024, 6, 15, 12, 30, 0).unwrap();
        assert_eq!(
            X509Context::format_node_time(dt),
            "Jun 15 12:30:00 2024 GMT"
        );

        let dt_single_digit = DateTime::new(2024, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            X509Context::format_node_time(dt_single_digit),
            "Jan  1 00:00:00 2024 GMT"
        );
    }
}

