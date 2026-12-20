# react-native-nitro-crypto

High-performance Node.js `crypto` & Web Crypto for React Native, powered by [Nitro Modules](https://github.com/mrousavy/react-native-nitro) and Rust.

This library provides a high-performance, cross-platform implementation of both the Node.js `crypto` API and the standard Web Crypto API, powered by a native Rust backend. It targets **Node.js 22 API compatibility** for the Node.js `crypto` module, with most interfaces implemented using Node.js-compatible parameters. APIs from newer Node.js releases (such as Node.js 24.7+ Argon2 / KEM and Node.js 24.9+ X509 properties) and custom helpers are also available as Nitro extensions.

## 🚀 Why Nitro Crypto?

In the React Native ecosystem, `react-native-nitro-crypto` stands out by merging modern performance with future-proof security:

| Feature | Nitro Crypto | Quick Crypto | Expo Crypto |
| :--- | :---: | :---: | :---: |
| **Engine** | **Nitro + Rust** | JSI + C++ | Native (Java/Swift) |
| **Node.js 22 API Compat** | ✅ Near-complete | ✅ Partial | ❌ Minimal |
| **Web Crypto API** | ✅ Full | ❌ Partial | ❌ Partial |
| **Post-Quantum (PQC)** | ✅ **Yes** (extension) | ❌ No | ❌ No |
| **Performance** | Ultra-High | High | Moderate |

## Features

*   **⚡️ Nitro-Fast Performance**: Leverages Nitro Modules' ultra-low overhead for near-native execution speeds.
*   **🔄 Node.js 22 API Compatibility**: Covers most of the Node.js 22 `crypto` API surface (Hash, HMAC, Cipher, Sign, DiffieHellman, KeyObject, X509, etc.) with matching parameters. See [Implementation Coverage](./docs/implementation-coverage.md) for the exact status and known gaps.
*   **🌐 Web Crypto API**: Support for the standard Web Crypto API (`crypto.subtle`), compatible with modern browsers.
*   **🔐 Post-Quantum Cryptography (PQC)**: Native extensions for next-gen algorithms like **ML-DSA (Dilithium)** and **ML-KEM (Kyber)**.
*   **🦀 Modern Rust Backend**: Built on a memory-safe, high-performance Rust core bundled in `rust-bundle/`.
*   **📱 Cross-Platform**: Support for both iOS and Android.

## Installation

```bash
npm install react-native-nitro-crypto
# or
yarn add react-native-nitro-crypto
```

### Requirements

- `react-native-nitro-modules` `>=0.35.0 <0.38` (peer dependency) must be installed and properly configured in your project.
- `react-native-nitro-buffer` `>=0.0.14` is installed automatically as a runtime dependency.
- iOS deployment target: iOS 15.1 minimum (or `min_ios_version_supported` when available) on iOS; Android supported as well.

## Usage

### Node.js Crypto API

You can import `react-native-nitro-crypto` as a polyfill or use it directly.

```typescript
import crypto from 'react-native-nitro-crypto';

// Hashing (SHA-256, BLAKE3, RIPEMD, etc.)
const hash = crypto.createHash('sha256');
hash.update('Hello World');
console.log(hash.digest('hex'));

const blake3Hash = crypto.createHash('blake3');
blake3Hash.update('Hello BLAKE3');
console.log(blake3Hash.digest('hex'));

// HMAC
const hmac = crypto.createHmac('sha256', 'secret-key');
hmac.update('data to sign');
console.log(hmac.digest('hex'));

// Random Bytes
const random = crypto.randomBytes(16);
console.log(random.toString('hex'));

// ECDH with Ephemeral Signing (Nitro extension)
const ecdh = crypto.createECDH('secp256r1');
ecdh.generateKeys();
const data = new TextEncoder().encode('handshake data');
const signature = ecdh.sign(data.buffer);
console.log(new Uint8Array(signature));
```

### Web Crypto API

The Web Crypto API is available under `crypto.subtle` or `crypto.webcrypto.subtle`.

```typescript
import { webcrypto } from 'react-native-nitro-crypto';

async function signMessage() {
  const keyPair = await webcrypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    true,
    ["sign", "verify"]
  );

  const data = new TextEncoder().encode("Hello World");
  const signature = await webcrypto.subtle.sign(
    {
      name: "ECDSA",
      hash: { name: "SHA-256" },
    },
    keyPair.privateKey,
    data
  );

  console.log(new Uint8Array(signature));
}
```

## Supported Algorithms

This library supports a wide range of algorithms, including:

*   **Hashes**: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, MD5, MD5-SHA1, SHA3-224/256/384/512, SHAKE128/256, cSHAKE128/256, RIPEMD-128/160/320, BLAKE2b-512, BLAKE2s-256, SM3.
*   **HMAC**: All supported hash algorithms.
*   **Symmetric**: AES (CBC, CTR, GCM, ECB, CCM, CFB, OFB, XTS, KW, OCB), ChaCha20-Poly1305.
*   **Asymmetric**: RSA (OAEP, PSS, PKCS#1 v1.5), ECDSA, ECDH.
*   **Curves**: P-256, P-384, P-521, secp256k1; Ed25519, Ed448, X25519, X448.
*   **KDF**: PBKDF2, HKDF, Scrypt, Argon2 (supports Node.js 24.7+ signature while keeping legacy extension signature compatibility).
*   **KEM**: `crypto.encapsulate()` / `crypto.decapsulate()` (Node.js 24.7+, supporting ML-KEM-512/768/1024, DHKEM X25519/X448/P-256/P-384/P-521, and RSA RSASVE).
*   **Additional Nitro extensions (beyond Node.js 22)**: BLAKE3 hashing, ML-DSA (44/65/87), ML-KEM (512/768/1024), `ECDH.sign()`, `crypto.aesKwWrap()`/`aesKwUnwrap()`, and `crypto.aeadEncrypt()`/`aeadDecrypt()`.

For a detailed list of implemented APIs, algorithm matrices, and known gaps, please refer to [Implementation Coverage](./docs/implementation-coverage.md).

## Known Gaps

The following OpenSSL-specific Node.js APIs cannot be implemented on a pure Rust + React Native backend (see [Implementation Coverage](./docs/implementation-coverage.md) for details):

- `crypto.secureHeapUsed()` is a stub returning zeroes (Node.js relies on OpenSSL's `--secure-heap` pool and also returns zeroes when disabled).
- `crypto.setEngine()` only accepts `'dynamic'` (validating `flags` type); other engines throw `ERR_CRYPTO_ENGINE_UNKNOWN` (OpenSSL 3 deprecated the `ENGINE` API and mobile sandboxes cannot load OpenSSL engine shared libraries).
- `x509.issuerCertificate` returns `undefined` for standalone `new X509Certificate(buf)` instances (matching Node.js); TLS chain layers can attach the issuer via the internal `kSetIssuerCertificate` symbol.

## Development

The native Rust core lives in `rust-bundle/`.

```bash
npm run build          # regenerate Nitrogen bindings and compile TypeScript
npm run test:rust      # run Rust unit and integration tests
npm run gen-constants  # regenerate src/impl/constants.ts using the Node.js 22 reference runtime
```

Prebuilt native binaries can be rebuilt with `rust-bundle/build_all.sh` and copied into the package with `npm run copy-clib`.

## License

ISC
