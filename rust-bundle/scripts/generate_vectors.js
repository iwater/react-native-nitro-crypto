const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const vectors = {
    hash: [],
    hmac: [],
    cipher: [],
    sign: [],
    kdf: [],
    asymmetric_enc: [],
    key_agreement: [],
    aes_kw: [],
    x509: [],
    spkac: [],
    dh_details: [],
    aead_enc: []
};



// ==========================================
// 1. Hash Vectors
// ==========================================
const hashAlgos = [
    'sha1', 'sha256', 'sha512', 'md5',
    'sha384',
    'sha3-256', 'sha3-384', 'sha3-512',
    'shake128', 'shake256'
];
const hashInputs = ['', 'hello', 'The quick brown fox jumps over the lazy dog'];

hashAlgos.forEach(algo => {
    if (!crypto.getHashes().includes(algo)) {
        console.warn(`Skipping unsupported hash algorithm: ${algo}`);
        return;
    }

    hashInputs.forEach(input => {
        if (algo.startsWith('shake')) {
            const len = algo === 'shake128' ? 32 : 64;
            const hash = crypto.createHash(algo, { outputLength: len }).update(input).digest('hex');
            vectors.hash.push({
                algorithm: algo,
                input: input,
                expected: hash,
                outputLen: len
            });
        } else {
            const hash = crypto.createHash(algo).update(input).digest('hex');
            vectors.hash.push({
                algorithm: algo,
                input: input,
                expected: hash
            });
        }
    });
});

// ==========================================
// 2. HMAC Vectors
// ==========================================
const hmacKeys = ['secret', 'longer-secret-key-for-hmac-testing'];
const hmacInputs = ['data', 'more data to sign'];

// Use same hash algos for HMAC
const hmacAlgos = [
    'sha1', 'sha256', 'sha512', 'md5',
    'sha384',
    'sha3-256', 'sha3-384', 'sha3-512'
];

hmacAlgos.forEach(algo => {
    if (!crypto.getHashes().includes(algo)) return;

    hmacKeys.forEach(key => {
        hmacInputs.forEach(input => {
            const hmac = crypto.createHmac(algo, key).update(input).digest('hex');
            vectors.hmac.push({
                algorithm: algo,
                key: key,
                input: input,
                expected: hmac
            });
        });
    });
});

// ==========================================
// 3. Cipher Vectors
// ==========================================
function addCipherVector(algo, keyLen, ivLen, mode = 'cbc') {
    if (!crypto.getCiphers().includes(algo)) {
        console.warn(`Skipping unsupported cipher algorithm: ${algo}`);
        return;
    }

    try {
        const key = crypto.randomBytes(keyLen);
        const iv = crypto.randomBytes(ivLen);
        const plaintext = 'Secret message for ' + algo + ' generated at ' + Date.now();
        const aad = (mode === 'gcm' || mode === 'cc20') ? 'authenticated data' : undefined;

        const options = { authTagLength: 16 };
        const cipher = crypto.createCipheriv(algo, key, iv, options);

        if (aad) {
            cipher.setAAD(Buffer.from(aad));
        }

        let encrypted = cipher.update(plaintext, 'utf8', 'hex');
        encrypted += cipher.final('hex');

        let tag = undefined;
        if (mode === 'gcm' || mode === 'cc20') {
            tag = cipher.getAuthTag().toString('hex');
        }

        vectors.cipher.push({
            algorithm: algo,
            key: key.toString('hex'),
            iv: iv.toString('hex'),
            input: plaintext, // Keep plain string
            aad: aad,
            ciphertext: encrypted,
            tag: tag
        });
    } catch (e) {
        console.warn(`Error generating vector for ${algo}: ${e.message}`);
    }
}

addCipherVector('aes-128-cbc', 16, 16);
addCipherVector('aes-192-cbc', 24, 16);
addCipherVector('aes-256-cbc', 32, 16);
addCipherVector('aes-128-ctr', 16, 16, 'ctr');
addCipherVector('aes-192-ctr', 24, 16, 'ctr');
addCipherVector('aes-256-ctr', 32, 16, 'ctr');
addCipherVector('aes-128-gcm', 16, 12, 'gcm');
addCipherVector('aes-256-gcm', 32, 12, 'gcm');
addCipherVector('chacha20-poly1305', 32, 12, 'cc20');

// ==========================================
// 4. Sign/Verify Vectors
// ==========================================
const signInputs = ['Data to be signed', 'Short'];

function addSignVector(keyType, options, algoName, hashName, rustAlgoName) {
    try {
        const { privateKey, publicKey } = crypto.generateKeyPairSync(keyType, {
            ...options,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });

        const input = signInputs[0];
        let signature;

        if (keyType === 'ed25519' || keyType === 'ed448') {
            signature = crypto.sign(null, Buffer.from(input), privateKey).toString('hex');
        } else if (algoName === 'rsa-pss') {
            signature = crypto.sign("sha256", Buffer.from(input), {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
                saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
            }).toString('hex');
        } else {
            signature = crypto.sign(hashName, Buffer.from(input), privateKey).toString('hex');
        }

        vectors.sign.push({
            algorithm: rustAlgoName,
            hash: hashName,
            publicKey: publicKey, // PEM output for tests/node_compatibility.rs existing logic
            input: input,
            signature: signature
        });
    } catch (e) {
        console.warn(`Error generating sign vector: ${e.message}`);
    }
}

addSignVector('rsa', { modulusLength: 2048 }, 'rsa-pkcs1', 'sha256', 'sha256');
addSignVector('rsa', { modulusLength: 2048 }, 'rsa-pss', 'sha256', 'rsa-pss-sha256');
addSignVector('ec', { namedCurve: 'P-256' }, 'ecdsa', 'sha256', 'ecdsa-sha256');
addSignVector('ed25519', {}, 'ed25519', null, 'ed25519');
addSignVector('ed448', {}, 'ed448', null, 'ed448');


// ==========================================
// 5. KDF Vectors
// ==========================================

// PBKDF2
try {
    const salt = 'salt';
    const key = crypto.pbkdf2Sync('password', salt, 1000, 32, 'sha256');
    vectors.kdf.push({
        algorithm: 'pbkdf2',
        params: {
            password: 'password', // string
            salt: salt,
            iterations: 1000,
            keylen: 32,
            digest: 'sha256'
        },
        expected: key.toString('hex')
    });
} catch (e) { console.warn("PBKDF2 generation failed", e); }

// Scrypt
try {
    const scryptKey = crypto.scryptSync('password', 'salt', 32, { N: 16384, r: 8, p: 1 });
    vectors.kdf.push({
        algorithm: 'scrypt',
        params: {
            password: 'password',
            salt: 'salt',
            N: 16384,
            r: 8,
            p: 1,
            keylen: 32
        },
        expected: scryptKey.toString('hex')
    });
} catch (e) { console.warn("Scrypt generation failed", e); }


// ==========================================
// 6. Asymmetric Encrypt Vectors
// ==========================================

// RSA-OAEP
try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs8', format: 'der' }
    });

    const plaintext = "Hello, RSA-OAEP World!";
    // Encrypt
    const ciphertext = crypto.publicEncrypt({
        key: crypto.createPublicKey({ key: publicKey, format: 'der', type: 'spki' }),
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha1' // Node default is sha1
    }, Buffer.from(plaintext));

    vectors.asymmetric_enc.push({
        algorithm: 'rsa-oaep',
        publicKey: publicKey.toString('hex'), // DER Hex
        privateKey: privateKey.toString('hex'), // DER Hex
        plaintext: plaintext,
        ciphertext: ciphertext.toString('hex'),
        padding: 4 // RSA_PKCS1_OAEP_PADDING const in Rust
    });

} catch (e) {
    console.warn("RSA-OAEP generation failed", e);
}

// ==========================================
// 6b. AES-KW (Key Wrapping) Vectors
// ==========================================

// AES-KW uses WebCrypto API in Node.js
async function generateAesKwVectors() {
    const webcrypto = require('crypto').webcrypto;

    // AES-128-KW
    try {
        const kek128 = await webcrypto.subtle.generateKey(
            { name: 'AES-KW', length: 128 },
            true,
            ['wrapKey', 'unwrapKey']
        );
        const keyToWrap128 = await webcrypto.subtle.generateKey(
            { name: 'AES-CBC', length: 128 },
            true,
            ['encrypt', 'decrypt']
        );

        const kekRaw128 = await webcrypto.subtle.exportKey('raw', kek128);
        const keyRaw128 = await webcrypto.subtle.exportKey('raw', keyToWrap128);
        const wrapped128 = await webcrypto.subtle.wrapKey('raw', keyToWrap128, kek128, 'AES-KW');

        vectors.aes_kw.push({
            algorithm: 'aes-128-kw',
            kek: Buffer.from(kekRaw128).toString('hex'),
            key: Buffer.from(keyRaw128).toString('hex'),
            wrapped: Buffer.from(wrapped128).toString('hex')
        });
    } catch (e) {
        console.warn("AES-128-KW generation failed", e);
    }

    // AES-256-KW
    try {
        const kek256 = await webcrypto.subtle.generateKey(
            { name: 'AES-KW', length: 256 },
            true,
            ['wrapKey', 'unwrapKey']
        );
        const keyToWrap256 = await webcrypto.subtle.generateKey(
            { name: 'AES-CBC', length: 256 },
            true,
            ['encrypt', 'decrypt']
        );

        const kekRaw256 = await webcrypto.subtle.exportKey('raw', kek256);
        const keyRaw256 = await webcrypto.subtle.exportKey('raw', keyToWrap256);
        const wrapped256 = await webcrypto.subtle.wrapKey('raw', keyToWrap256, kek256, 'AES-KW');

        vectors.aes_kw.push({
            algorithm: 'aes-256-kw',
            kek: Buffer.from(kekRaw256).toString('hex'),
            key: Buffer.from(keyRaw256).toString('hex'),
            wrapped: Buffer.from(wrapped256).toString('hex')
        });
    } catch (e) {
        console.warn("AES-256-KW generation failed", e);
    }
}

// ==========================================
// 7. Key Agreement Vectors
// ==========================================

function addDhVector(algo, keyType, options) {
    try {
        const alice = crypto.generateKeyPairSync(keyType, {
            ...options,
            publicKeyEncoding: { type: 'spki', format: 'der' },
            privateKeyEncoding: { type: 'pkcs8', format: 'der' }
        });
        const bob = crypto.generateKeyPairSync(keyType, {
            ...options,
            publicKeyEncoding: { type: 'spki', format: 'der' },
            privateKeyEncoding: { type: 'pkcs8', format: 'der' }
        });

        // Compute Secret (Alice uses Bob's Public)
        // Note: crypto.diffieHellman(options) is available in Node 11.6.0+
        const sharedSecretAlice = crypto.diffieHellman({
            privateKey: crypto.createPrivateKey({ key: Buffer.from(alice.privateKey, 'hex'), format: 'der', type: 'pkcs8' }),
            publicKey: crypto.createPublicKey({ key: Buffer.from(bob.publicKey, 'hex'), format: 'der', type: 'spki' })
        });

        const sharedSecretBob = crypto.diffieHellman({
            privateKey: crypto.createPrivateKey({ key: Buffer.from(bob.privateKey, 'hex'), format: 'der', type: 'pkcs8' }),
            publicKey: crypto.createPublicKey({ key: Buffer.from(alice.publicKey, 'hex'), format: 'der', type: 'spki' })
        });

        if (!sharedSecretAlice.equals(sharedSecretBob)) {
            console.warn("Shared secret mismatch in generation!");
            return;
        }

        vectors.key_agreement.push({
            algorithm: algo,
            alicePriv: alice.privateKey.toString('hex'),
            alicePub: alice.publicKey.toString('hex'),
            bobPriv: bob.privateKey.toString('hex'),
            bobPub: bob.publicKey.toString('hex'),
            sharedSecret: sharedSecretAlice.toString('hex')
        });

    } catch (e) {
        console.warn(`Key Agreement ${algo} generation failed`, e);
    }
}

addDhVector('p-256', 'ec', { namedCurve: 'P-256' });
addDhVector('x25519', 'x25519', {});
addDhVector('x448', 'x448', {});


// ==========================================
// 8. X509 Vectors
// ==========================================
const { execSync } = require('child_process');

try {
    const { X509Certificate } = crypto;
    if (X509Certificate) {
        // Generate a fresh self-signed certificate using OpenSSL
        // This ensures the format is always correct and valid
        const certPath = path.join(__dirname, 'temp_cert.pem');
        const keyPath = path.join(__dirname, 'temp_key.pem');

        // Generate cert and key (suppress output)
        execSync(`openssl req -x509 -newkey rsa:2048 -keyout "${keyPath}" -out "${certPath}" -days 365 -nodes -subj "/CN=TestCert"`, { stdio: 'ignore' });

        const certPem = fs.readFileSync(certPath, 'utf8');
        const cert = new X509Certificate(certPem);

        vectors.x509.push({
            pem: certPem,
            subject: cert.subject,
            issuer: cert.issuer,
            fingerprint: cert.fingerprint, // SHA-1 default
            fingerprint256: cert.fingerprint256,
            serialNumber: cert.serialNumber,
            validFrom: cert.validFrom,
            validTo: cert.validTo,
            checkHost: 'example.com',
            checkEmail: 'test@example.com',
            checkIp: '127.0.0.1'
        });

        // Cleanup
        if (fs.existsSync(certPath)) fs.unlinkSync(certPath);
        if (fs.existsSync(keyPath)) fs.unlinkSync(keyPath);

    } else {
        console.warn("crypto.X509Certificate not available, skipping X509 vectors");
    }
} catch (e) {
    console.warn("X509 vector generation failed", e);
    // Cleanup on error
    try {
        if (fs.existsSync(path.join(__dirname, 'temp_cert.pem'))) fs.unlinkSync(path.join(__dirname, 'temp_cert.pem'));
        if (fs.existsSync(path.join(__dirname, 'temp_key.pem'))) fs.unlinkSync(path.join(__dirname, 'temp_key.pem'));
    } catch (cleanupErr) { }
}


// ==========================================
// 9. DH Details Vectors
// ==========================================
try {
    const dh = crypto.createDiffieHellman(512);
    dh.generateKeys();
    vectors.dh_details.push({
        prime: dh.getPrime('hex'),
        generator: dh.getGenerator('hex'),
        privateKey: dh.getPrivateKey('hex'),
        publicKey: dh.getPublicKey('hex')
    });
} catch (e) {
    console.warn("DH Details vector generation failed", e);
}

// ==========================================
// 10. AEAD Encrypt Vectors
// ==========================================
try {
    const algo = 'aes-256-gcm';
    const key = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const aad = Buffer.from('authenticated data');
    const plaintext = 'Secret AEAD message';

    const cipher = crypto.createCipheriv(algo, key, iv, { authTagLength: 16 });
    cipher.setAAD(aad);
    let ciphertext = cipher.update(plaintext, 'utf8');
    const final = cipher.final();
    const tag = cipher.getAuthTag();
    const combined = Buffer.concat([ciphertext, final, tag]);

    vectors.aead_enc.push({
        algorithm: algo,
        key: key.toString('hex'),
        nonce: iv.toString('hex'),
        aad: aad.toString('hex'),
        plaintext: plaintext,
        ciphertext_with_tag: combined.toString('hex'),
        tag_len: 16
    });
} catch (e) {
    console.warn("AEAD Encrypt vector generation failed", e);
}


// Output - wrap in async to wait for AES-KW generation
(async () => {
    await generateAesKwVectors();

    const outputPath = path.join(__dirname, '../tests/fixtures/vectors.json');
    fs.writeFileSync(outputPath, JSON.stringify(vectors, null, 2));

    console.log(`Generated extended test vectors at ${outputPath}`);
    console.log(`Counts: Hash=${vectors.hash.length}, HMAC=${vectors.hmac.length}, Cipher=${vectors.cipher.length}, Sign=${vectors.sign.length}, KDF=${vectors.kdf.length}, AsymEnc=${vectors.asymmetric_enc.length}, KA=${vectors.key_agreement.length}, AES-KW=${vectors.aes_kw.length}, X509=${vectors.x509.length}, DH=${vectors.dh_details.length}, AEAD_ENC=${vectors.aead_enc.length}`);

})();
