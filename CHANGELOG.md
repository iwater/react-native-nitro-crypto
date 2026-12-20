# Changelog

All notable changes to **react-native-nitro-crypto** are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.3.6] — 2026-12-20

A compatibility and maintenance release that embeds the Rust crypto core directly in the package and aligns many Node.js crypto behaviors and edge cases.

### Highlights

- **Embedded Rust core**: moved the native Rust implementation into `rust-bundle/` and updated build/copy scripts to use it instead of an external `rust_c_crypto` directory.
- **Stream interoperability**: `Hash`, `Hmac`, `Cipheriv`, `Decipheriv`, `Sign`, and `Verify` now inherit from `Transform` / `Writable`, matching Node.js stream semantics.
- **WebCrypto improvements**:
  - added the `Crypto` class (`crypto.Crypto` / `crypto.webcrypto`) with illegal-constructor guards and receiver checks;
  - normalized `CryptoKey.algorithm` (uppercase hash names, HMAC length);
  - added `CryptoKey` custom inspection output.
- **Key handling**: X25519 / X448 keys are now stored as DER; export formats and ECDH Montgomery curve support were aligned with Node.js.
- **API compatibility fixes**: aligned SPKAC handling, `privateEncrypt` / `publicDecrypt`, `KeyObject` details, X509 behavior, callable constructors, cipher/decipher/hash/HMAC/sign/verify state checks, and argument validation with Node.js.
- **Output encoding**: `Hash`, `Hmac`, and `Sign` now support `base64url` output encoding.
- **Node.js 24.7+ compatibility extensions**:
  - `crypto.argon2` / `argon2Sync` support the Node.js 24.7+ signature (including `secret` and `associatedData`) while keeping the legacy extension signature;
  - added `crypto.encapsulate()` / `crypto.decapsulate()` supporting ML-KEM-512/768/1024, DHKEM X25519/X448/P-256/P-384/P-521, and RSA RSASVE;
  - ML-KEM key pairs now use standard public/private `KeyObject` types with algorithm-specific `asymmetricKeyType` names.
- **X509Certificate additions**: added `validFromDate` / `validToDate`, Node-formatted `validFrom` / `validTo`, `signatureAlgorithm` / `signatureAlgorithmOid`, and the internal `kSetIssuerCertificate` chain hook.
- **Argument validation**: `crypto.setEngine()` now validates the `flags` argument type.
- **Native binaries**: rebuilt prebuilt Android (`.so`), iOS (`.xcframework`), and macOS (`.a`) libraries with the new native symbols.
- **Documentation**: README / README_zh and `docs/implementation-coverage.md` now use the **Node.js 22 API compatibility** wording and document known gaps.

### Requirements

- Node.js 22 `crypto` API compatibility target.
- `react-native-nitro-modules` peer dependency range: `>=0.35.0 <0.38`
- `react-native-nitro-buffer` `>=0.0.14`
- iOS minimum deployment target: `min_ios_version_supported`, falling back to `15.1`; Android supported.

### Full changelog (since 0.3.5)

- feat: embed Rust crypto core as internal `rust-bundle`
- chore(native): untrack prebuilt native libraries from git
- chore(build): update Nitro `ignorePaths`, iOS deployment target, and peerDependencies
- feat(crypto): inherit Transform/Writable for Hash, Hmac, Cipheriv, Decipheriv, Sign, Verify
- fix(crypto): align boundary validations, state errors, key handling, X509, SPKAC, and callable constructors
- feat(webcrypto): add Crypto class, illegal constructor guards, receiver checks, and CryptoKey inspect
- fix(webcrypto): normalize CryptoKey.algorithm hash object and HMAC length
- fix(crypto): support base64url output encoding in Hmac, Hash, and Sign
- fix(crypto): store X25519/X448 keys as DER, align export formats, and allow ECDH Montgomery curves
- feat(crypto): support Node.js 24.7+ Argon2 signature with `secret` / `associatedData` and keep legacy signature
- feat(crypto): add `crypto.encapsulate()` / `crypto.decapsulate()` for ML-KEM, DHKEM, and RSA RSASVE
- fix(keys): represent ML-KEM key pairs as standard public/private KeyObjects with algorithm-specific key types
- feat(x509): add `validFromDate` / `validToDate`, Node-formatted validity strings, `signatureAlgorithm` / `signatureAlgorithmOid`, and `kSetIssuerCertificate`
- fix(crypto): validate `setEngine` flags argument type
- chore(native): rebuild prebuilt Android, iOS, and macOS libraries

## [0.3.5] — 2026-09-26

> Aggregates the work released as `0.3.3` and `0.3.4` (no code changes beyond those;
> `0.3.5` is the version-bump / publish cut). All notes below describe what changed
> since `0.3.2`.

A substantial maintenance release that widens algorithm coverage, locks
`crypto.constants` to Node.js, and hardens WebCrypto compliance and native safety.

### Highlights

#### 🚀 New: BLAKE3 high-performance hashing
`crypto.createHash('blake3')` is now available, backed by the native Rust core.
It is exposed through `crypto.createHash`, returned from `crypto.getHashes()`,
and covered by test vectors (empty-string and `"abc"`).

#### 🔓 Expanded algorithm surface (now aligned with Node.js)
The native layer gained a large set of previously missing algorithms:

- **Hashes**: BLAKE2b-512, BLAKE2s-256, SM3, MD5-SHA1, plus the full set of
  OpenSSL-style digest aliases (`RSA-SHA256`, `sha256WithRSAEncryption`,
  `rmd160`, `ssl3-sha1`, …).
- **Ciphers**: AES-ECB, AES-CCM, AES-CFB, AES-OFB, AES-XTS, AES key-wrap
  (RFC 3394 / RFC 5649), AES-OCB, and ChaCha20-Poly1305, plus Node.js algorithm
  aliases (`aes128`, `id-aes128-GCM`, …).
- **ECDH curves**: P-384, P-521, and secp256k1 are now supported.

#### 📋 `crypto.constants` is now generated from Node.js
The OpenSSL constant table is produced by `scripts/gen-constants.mjs` instead of
being hand-maintained, so it can no longer silently drift from Node.js.
`npm run check-constants` re-verifies it and fails the build on any mismatch.

#### 🔍 Discovery APIs report the real native surface
`getHashes()`, `getCiphers()`, and `getCurves()` now return exactly what the native
backend implements rather than a hand-written list, so the declared surface can no
longer disagree with the implementation.

#### 🔏 ECDH ephemeral signing
`ECDH` instances now expose `ecdh.sign(data[, encoding])`, enabling ephemeral-signing
handshakes directly on the native key material.

#### 🛡️ WebCrypto `getRandomValues` spec compliance
`getRandomValues` now matches the W3C WebCrypto spec:

- Throws `DOMException` with `TypeMismatchError` (non-integer TypedArray) and
  `QuotaExceededError` (> 65,536 bytes) names.
- Uses robust cross-realm integer-TypedArray validation.
- Correctly honors `byteOffset` / `byteLength` for sliced views, and supports
  optional `offset` / `size` in `randomFillSync` / `randomFill`.

### Bug fixes

- **Native heap safety**: AEAD decryption previously wrote past a fixed 32-byte
  output buffer; the buffer is now sized from the actual input and the native call
  validates capacity, so an undersized buffer fails loudly instead of corrupting
  the heap.
- **`getAuthTag()`**: now throws for non-AEAD ciphers (was returning an empty
  buffer), matching Node.js behavior.
- **`ECDH.sign()`**: now throws for curves without ECDSA support (was returning an
  empty buffer), and distinguishes "no private key" from "unsupported curve".
- **`getRandomValues` bounds**: fixed an out-of-bounds write for TypedArrays with a
  non-zero `byteOffset`.

### Chore / Build

- Rebuilt and shipped updated prebuilt native binaries for iOS (`.xcframework`) and
  Android (`.so`).
- Excluded native build artifacts and caches from the npm package and git tracking
  to keep the published tarball lean.

### Requirements

- `react-native-nitro-modules` peer dependency range at release: `0.35.0 – 0.37.1`
- `react-native-nitro-buffer` `>=0.0.14`
- iOS & Android supported; targets Node.js 22 `crypto` API compatibility.

### Full changelog (since 0.3.2)

- feat(hash): support BLAKE3 high-performance hash algorithm
- feat(constants): generate crypto.constants from Node.js
- feat(crypto): align hash, cipher and ECDH support with Node.js
- feat(ecdh): support ephemeral signing in ECDH
- fix(random): align getRandomValues exceptions and type checking with WebCrypto W3C spec
- fix(random): resolve offset out of bounds in getRandomValues for TypedArrays
- chore: exclude native build artifacts and caches from npm package and git
- chore(native): rebuild prebuilt libraries for iOS and Android

## [0.3.2] — earlier

- feat(crypto): implement RIPEMD-128, 160, and 320 hash algorithms
