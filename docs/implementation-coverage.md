# Implementation Coverage - Node.js 22
This document attempts to describe the implementation status of Crypto APIs/Interfaces from **Node.js 22** in the `react-native-nitro-crypto` library. APIs from newer Node.js versions or custom additions are listed separately under [Nitro Extensions / APIs beyond Node.js 22](#nitro-extensions--apis-beyond-nodejs-22).

* ` ` - not implemented in Node
* ❌ - implemented in Node 22, not react-native-nitro-crypto
* ✅ - implemented in Node 22 and react-native-nitro-crypto
* 🚧 - partially implemented / work in progress

## Post-Quantum Cryptography (PQC) — Nitro extensions

The following algorithms are provided by `react-native-nitro-crypto` as extensions beyond the Node.js 22 API:

- **ML-DSA** (Module Lattice Digital Signature Algorithm, FIPS 204) - ML-DSA-44, ML-DSA-65, ML-DSA-87
- **ML-KEM** (Module Lattice Key Encapsulation Mechanism, FIPS 203) - ML-KEM-512, ML-KEM-768, ML-KEM-1024

These algorithms provide quantum-resistant cryptography.


# `Crypto`

* ✅ Class: `Certificate`
   * ✅ Static method: `Certificate.exportChallenge(spkac[, encoding])`
   * ✅ Static method: `Certificate.exportPublicKey(spkac[, encoding])`
   * ✅ Static method: `Certificate.verifySpkac(spkac[, encoding])`
* ✅ Class: `Cipheriv`
  * ✅ `cipher.final([outputEncoding])`
  * ✅ `cipher.getAuthTag()`
  * ✅ `cipher.setAAD(buffer[, options])`
  * ✅ `cipher.setAutoPadding([autoPadding])`
  * ✅ `cipher.update(data[, inputEncoding][, outputEncoding])`
* ✅ Class: `Decipheriv`
  * ✅ `decipher.final([outputEncoding])`
  * ✅ `decipher.setAAD(buffer[, options])`
  * ✅ `decipher.setAuthTag(buffer[, encoding])`
  * ✅ `decipher.setAutoPadding([autoPadding])`
  * ✅ `decipher.update(data[, inputEncoding][, outputEncoding])`
* ✅ Class: `DiffieHellman`
  * ✅ `diffieHellman.computeSecret(otherPublicKey[, inputEncoding][, outputEncoding])`
  * ✅ `diffieHellman.generateKeys([encoding])`
  * ✅ `diffieHellman.getGenerator([encoding])`
  * ✅ `diffieHellman.getPrime([encoding])`
  * ✅ `diffieHellman.getPrivateKey([encoding])`
  * ✅ `diffieHellman.getPublicKey([encoding])`
  * ✅ `diffieHellman.setPrivateKey(privateKey[, encoding])`
  * ✅ `diffieHellman.setPublicKey(publicKey[, encoding])`
  * ✅ `diffieHellman.verifyError`
* ✅ Class: `DiffieHellmanGroup`
* ✅ Class: `ECDH`
  * ✅ static `ECDH.convertKey(key, curve[, inputEncoding[, outputEncoding[, format]]])`
  * ✅ `ecdh.computeSecret(otherPublicKey[, inputEncoding][, outputEncoding])`
  * ✅ `ecdh.generateKeys([encoding[, format]])`
  * ✅ `ecdh.getPrivateKey([encoding])`
  * ✅ `ecdh.getPublicKey([encoding][, format])`
  * ✅ `ecdh.setPrivateKey(privateKey[, encoding])`
  * ✅ `ecdh.setPublicKey(publicKey[, encoding])`
  * ✅ `ecdh.sign(data[, encoding])` (Nitro Extension: Ephemeral Signing)
* ✅ Class: `Hash`
  * ✅ `hash.copy([options])`
  * ✅ `hash.digest([encoding])`
  * ✅ `hash.update(data[, inputEncoding])`
* ✅ Class: `Hmac`
  * ✅ `hmac.digest([encoding])`
  * ✅ `hmac.update(data[, inputEncoding])`
* ✅ Class: `KeyObject`
  * ✅ `KeyObject.from(key)` (Supports KeyObject and CryptoKey)
  * ✅ `keyObject.asymmetricKeyDetails` (RSA: modulusLength/publicExponent, EC: namedCurve)

  * ✅ `keyObject.asymmetricKeyType`
  * ✅ `keyObject.export([options])`
  * ✅ `keyObject.equals(otherKeyObject)`
  * ✅ `keyObject.symmetricKeySize`
  * ✅ `keyObject.toCryptoKey(algorithm, extractable, keyUsages)`
  * ✅ `keyObject.type`
* ✅ Class: `Sign`
  * ✅ `sign.sign(privateKey[, outputEncoding])`
  * ✅ `sign.update(data[, inputEncoding])`
* ✅ Class: `Verify`
  * ✅ `verify.update(data[, inputEncoding])`
  * ✅ `verify.verify(object, signature[, signatureEncoding])`
* ✅ Class: `X509Certificate`
  * ✅ `new X509Certificate(buffer)`
  * ✅ `x509.ca`
  * ✅ `x509.checkEmail(email[, options])`
  * ✅ `x509.checkHost(name[, options])`
  * ✅ `x509.checkIP(ip)`
  * ✅ `x509.checkIssued(otherCert)`
  * ✅ `x509.checkPrivateKey(privateKey)`
  * ✅ `x509.fingerprint`
  * ✅ `x509.fingerprint256`
  * ✅ `x509.fingerprint512`
  * ✅ `x509.infoAccess`
  * ✅ `x509.issuer`
  * ✅ `x509.issuerCertificate` (`undefined` for standalone certs matching Node.js; linkable via internal `kSetIssuerCertificate` for TLS chains)
  * ✅ `x509.validFromDate`
  * ✅ `x509.validToDate`
  * ✅ `x509.extKeyUsage`
  * ✅ `x509.publicKey`
  * ✅ `x509.keyUsage`
  * ✅ `x509.raw`
  * ✅ `x509.serialNumber`
  * ✅ `x509.subject`
  * ✅ `x509.subjectAltName`
  * ✅ `x509.toJSON()`
  * ✅ `x509.toLegacyObject()`
  * ✅ `x509.toString()`
  * ✅ `x509.validFrom`
  * ✅ `x509.validTo`
  * ✅ `x509.verify(publicKey)`
* ✅ node:crypto module methods and properties
  * ✅ `crypto.checkPrime(candidate[, options], callback)`
  * ✅ `crypto.checkPrimeSync(candidate[, options])`
  * ✅ `crypto.constants`
  * ✅ `crypto.createCipheriv(algorithm, key, iv[, options])`
  * ✅ `crypto.createDecipheriv(algorithm, key, iv[, options])`
  * ✅ `crypto.createDiffieHellman(prime[, primeEncoding][, generator][, generatorEncoding])`
  * ✅ `crypto.createDiffieHellman(primeLength[, generator])`
  * ✅ `crypto.createDiffieHellmanGroup(name)`
  * ✅ `crypto.createECDH(curveName)`
  * ✅ `crypto.createHash(algorithm[, options])`
  * ✅ `crypto.createHmac(algorithm, key[, options])`
  * ✅ `crypto.createPrivateKey(key)`
  * ✅ `crypto.createPublicKey(key)`
  * ✅ `crypto.createSecretKey(key[, encoding])`
  * ✅ `crypto.createSign(algorithm[, options])`
  * ✅ `crypto.createVerify(algorithm[, options])`
  * ✅ `crypto.diffieHellman(options[, callback])`
  * ✅ `crypto.fips`
  * ✅ `crypto.generateKey(type, options, callback)`
  * ✅ `crypto.generateKeyPair(type, options, callback)`
  * ✅ `crypto.generateKeyPairSync(type, options)`
  * ✅ `crypto.generateKeySync(type, options)`

  * ✅ `crypto.generatePrime(size[, options[, callback]])`
  * ✅ `crypto.generatePrimeSync(size[, options])`
  * ✅ `crypto.getCipherInfo(nameOrNid[, options])`
  * ✅ `crypto.getCiphers()`
  * ✅ `crypto.getCurves()`
  * ✅ `crypto.getDiffieHellman(groupName)`
  * ✅ `crypto.getFips()`
  * ✅ `crypto.getHashes()`
  * ✅ `crypto.getRandomValues(typedArray)`
  * ✅ `crypto.hash(algorithm, data[, options])`
  * ✅ `crypto.hkdf(digest, ikm, salt, info, keylen, callback)`
  * ✅ `crypto.hkdfSync(digest, ikm, salt, info, keylen)`
  * ✅ `crypto.pbkdf2(password, salt, iterations, keylen, digest, callback)`
  * ✅ `crypto.pbkdf2Sync(password, salt, iterations, keylen, digest)`
  * ✅ `crypto.privateDecrypt(privateKey, buffer)`
  * ✅ `crypto.privateEncrypt(privateKey, buffer)`
  * ✅ `crypto.publicDecrypt(key, buffer)`
  * ✅ `crypto.publicEncrypt(key, buffer)`
  * ✅ `crypto.randomBytes(size[, callback])`
  * ✅ `crypto.randomFill(buffer[, offset][, size], callback)`
  * ✅ `crypto.randomFillSync(buffer[, offset][, size])`
  * ✅ `crypto.randomInt([min, ]max[, callback])`
  * ✅ `crypto.randomUUID([options])`
  * ✅ `crypto.scrypt(password, salt, keylen[, options], callback)`
  * ✅ `crypto.scryptSync(password, salt, keylen[, options])`
  * 🚧 `crypto.secureHeapUsed()` (stub - returns zeros)
  * 🚧 `crypto.setEngine(engine[, flags])` (only accepts `'dynamic'`; other engines throw `ERR_CRYPTO_ENGINE_UNKNOWN`)
  * ✅ `crypto.setFips(bool)`
  * ✅ `crypto.sign(algorithm, data, key[, callback])`
  * ✅ `crypto.subtle` (see below)
  * ✅ `crypto.timingSafeEqual(a, b)`
  * ✅ `crypto.verify(algorithm, data, key, signature[, callback])`
  * ✅ `crypto.webcrypto` (see below)

## `crypto.diffieHellman`
| type       | Status |
| ---------  | :----: |
| `dh`       | ✅ (FFDH via native) |
| `ec`       | ✅ (P-256, P-384, P-521, secp256k1) |

| `x448`     | ✅ |
| `x25519`   | ✅ |

## `crypto.generateKey`
| type       | Status |
| ---------  | :----: |
| `aes`      | ✅ |
| `hmac`     | ✅ |

## `crypto.generateKeyPair`
| type      | Status |
| --------- | :----: |
| `rsa`     | ✅ |
| `rsa-pss` | ✅ |
| `dsa`     | ✅ |
| `ec`      | ✅ |
| `ed25519` | ✅ |
| `ed448`   | ✅ |
| `x25519`  | ✅ |
| `x448`        | ✅ |
| `dh`          | ✅ |
| `ml-kem-512`  | ✅ |
| `ml-kem-768`  | ✅ |
| `ml-kem-1024` | ✅ |
| `ml-dsa-44`   | ✅ |
| `ml-dsa-65`   | ✅ |
| `ml-dsa-87`   | ✅ |

## `crypto.generateKeyPairSync`
| type      | Status |
| --------- | :----: |
| `rsa`     | ✅ |
| `rsa-pss` | ✅ |
| `dsa`     | ✅ |
| `ec`      | ✅ |
| `ed25519` | ✅ |
| `ed448`   | ✅ |
| `x25519`  | ✅ |
| `x448`        | ✅ |
| `dh`          | ✅ |
| `ml-kem-512`  | ✅ |
| `ml-kem-768`  | ✅ |
| `ml-kem-1024` | ✅ |
| `ml-dsa-44`   | ✅ |
| `ml-dsa-65`   | ✅ |
| `ml-dsa-87`   | ✅ |

## `crypto.generateKeySync`
| type       | Status |
| ---------  | :----: |
| `aes`      | ✅ |
| `hmac`     | ✅ |

## `crypto.sign`
| Algorithm           | Status |
| ---------           | :----: |
| `RSASSA-PKCS1-v1_5` | ✅ |
| `RSA-PSS`           | ✅ |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `HMAC`              | ✅ |

## `crypto.verify`
| Algorithm           | Status |
| ---------           | :----: |
| `RSASSA-PKCS1-v1_5` | ✅ |
| `RSA-PSS`           | ✅ |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `HMAC`              | ✅ |

# `WebCrypto`

* ✅ Class: `Crypto`
  * ✅ `crypto.subtle`
  * ✅ `crypto.getRandomValues(typedArray)`
  * ✅ `crypto.randomUUID()`
* ✅ Class: `CryptoKey`
  * ✅ `cryptoKey.algorithm`
  * ✅ `cryptoKey.extractable`
  * ✅ `cryptoKey.type`
  * ✅ `cryptoKey.usages`
* ✅ Interface: `CryptoKeyPair`
  * ✅ `cryptoKeyPair.privateKey`
  * ✅ `cryptoKeyPair.publicKey`
* ✅ Class: `CryptoSubtle`
  * (see below)

# `SubtleCrypto`

> Note: ML-DSA and ML-KEM entries in the tables below, as well as the ML-KEM `encapsulate*` / `decapsulate*` helpers and `getPublicKey`, are Nitro extensions beyond Node.js 22.

* ✅ Class: `SubtleCrypto`
  * ✅ static `supports(operation, algorithm[, lengthOrAdditionalAlgorithm])`
  * ✅ `subtle.decapsulateBits(decapsulationAlgorithm, decapsulationKey, ciphertext)` (Nitro extension, ML-KEM-512/768/1024)
  * ✅ `subtle.decapsulateKey(decapsulationAlgorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable, usages)` (Nitro extension, ML-KEM-512/768/1024)
  * ✅ `subtle.decrypt(algorithm, key, data)`
  * ✅ `subtle.deriveBits(algorithm, baseKey, length)`
  * ✅ `subtle.deriveKey(algorithm, baseKey, derivedKeyAlgorithm, extractable, keyUsages)`
  * ✅ `subtle.digest(algorithm, data)`
  * ✅ `subtle.encapsulateBits(encapsulationAlgorithm, encapsulationKey)` (Nitro extension, ML-KEM-512/768/1024)
  * ✅ `subtle.encapsulateKey(encapsulationAlgorithm, encapsulationKey, sharedKeyAlgorithm, extractable, usages)` (Nitro extension, ML-KEM-512/768/1024)
  * ✅ `subtle.encrypt(algorithm, key, data)`
  * ✅ `subtle.exportKey(format, key)`
  * ✅ `subtle.generateKey(algorithm, extractable, keyUsages)`
  * ✅ `subtle.getPublicKey(key, keyUsages)` (Nitro extension)
  * ✅ `subtle.importKey(format, keyData, algorithm, extractable, keyUsages)`
  * ✅ `subtle.sign(algorithm, key, data)`
  * ✅ `subtle.unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgo, unwrappedKeyAlgo, extractable, keyUsages)`
  * ✅ `subtle.verify(algorithm, key, signature, data)`
  * ✅ `subtle.wrapKey(format, key, wrappingKey, wrapAlgo)`

## `subtle.decrypt`
| Algorithm  | Status |
| ---------  | :----: |
| `RSA-OAEP` | ✅ |
| `AES-CTR`  | ✅ |
| `AES-CBC`  | ✅ |
| `AES-GCM`  | ✅ |
| `ChaCha20-Poly1305` | ✅ |

## `subtle.deriveBits`
| Algorithm  | Status |
| ---------  | :----: |
| `ECDH`     | ✅ |
| `X25519`   | ✅ |
| `X448`     | ✅ |
| `HKDF`     | ✅ |
| `PBKDF2`   | ✅ |

## `subtle.deriveKey`
| Algorithm  | Status |
| ---------  | :----: |
| `ECDH`     | ✅ |
| `HKDF`     | ✅ |
| `PBKDF2`   | ✅ |
| `X25519`   | ✅ |
| `X448`     | ✅ |

## `subtle.digest`
| Algorithm   | Status |
| ---------   | :----: |
| `SHA-1`     | ✅ |
| `SHA-256`   | ✅ |
| `SHA-384`   | ✅ |
| `SHA-512`   | ✅ |
| `SHA3-256`  | ✅ |
| `SHA3-384`  | ✅ |
| `SHA3-512`  | ✅ |
| `SHAKE128`  | ✅ (XOF, via cSHAKE128 with empty customization) |
| `SHAKE256`  | ✅ (XOF, via cSHAKE256 with empty customization) |
| `cSHAKE128` | ✅ (custom XOF with customization string) |
| `cSHAKE256` | ✅ (custom XOF with customization string) |

## `subtle.encrypt`
| Algorithm           | Status |
| ------------------- | :----: |
| `AES-CTR`           | ✅ |
| `AES-CBC`           | ✅ |
| `AES-GCM`           | ✅ |
| `AES-OCB`           | ✅ |
| `ChaCha20-Poly1305` | ✅ |
| `RSA-OAEP`          | ✅ |

## `subtle.exportKey`
| Key Type            | `spki` | `pkcs8` | `jwk` | `raw` | `raw-secret` | `raw-public` | `raw-seed` |
| ------------------- | :----: | :-----: | :---: | :---: | :----------: | :----------: | :--------: |
| `AES-CBC`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-CTR`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-GCM`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-KW`            |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-OCB`           |        |         | ✅    | ✅    | ✅           |              |            |
| `ChaCha20-Poly1305` |        |         | ✅    | ✅    | ✅           |              |            |
| `ECDH`              | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `ECDSA`             | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `Ed25519`           | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `Ed448`             | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `HMAC`              |        |         | ✅    | ✅    | ✅           |              |            |
| `ML-DSA-44`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-DSA-65`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-DSA-87`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-512`        | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-768`        | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-1024`       | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `RSA-OAEP`          | ✅     | ✅      | ✅    |       |              |              |            |
| `RSA-PSS`           | ✅     | ✅      | ✅    |       |              |              |            |
| `RSASSA-PKCS1-v1_5` | ✅     | ✅      | ✅    |       |              |              |            |
| `X25519`            | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `X448`              | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |

* ` ` - not implemented in Node
* ❌ - implemented in Node, not react-native-nitro-crypto
* ✅ - implemented in Node and react-native-nitro-crypto

## `subtle.generateKey`

### `CryptoKeyPair` algorithms
| Algorithm           | Status |
| ---------           | :----: |
| `ECDH`              | ✅ |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `ML-DSA-44`         | ✅ |
| `ML-DSA-65`         | ✅ |
| `ML-DSA-87`         | ✅ |
| `ML-KEM-512`        | ✅ |
| `ML-KEM-768`        | ✅ |
| `ML-KEM-1024`       | ✅ |
| `RSA-OAEP`          | ✅ |
| `RSA-PSS`           | ✅ |
| `RSASSA-PKCS1-v1_5` | ✅ |
| `X25519`            | ✅ |
| `X448`              | ✅ |

### `CryptoKey` algorithms
| Algorithm           | Status |
| ---------           | :----: |
| `AES-CTR`           | ✅ |
| `AES-CBC`           | ✅ |
| `AES-GCM`           | ✅ |
| `AES-KW`            | ✅ |
| `AES-OCB`           | ✅ |
| `ChaCha20-Poly1305` | ✅ |
| `HMAC`              | ✅ |

## `subtle.importKey`
| Key Type            | `spki` | `pkcs8` | `jwk` | `raw` | `raw-secret` | `raw-public` | `raw-seed` |
| ------------------- | :----: | :-----: | :---: | :---: | :----------: | :----------: | :--------: |
| `AES-CBC`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-CTR`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-GCM`           |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-KW`            |        |         | ✅    | ✅    | ✅           |              |            |
| `AES-OCB`           |        |         | ✅    | ✅    | ✅           |              |            |
| `ChaCha20-Poly1305` |        |         | ✅    | ✅    | ✅           |              |            |
| `ECDH`              | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `ECDSA`             | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `Ed25519`           | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `Ed448`             | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `HKDF`              |        |         |       | ✅    | ✅           |              |            |
| `HMAC`              |        |         | ✅    | ✅    | ✅           |              |            |
| `ML-DSA-44`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-DSA-65`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-DSA-87`         | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-512`        | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-768`        | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `ML-KEM-1024`       | ✅     | ✅      | ✅    | ✅    |              | ✅           | ✅         |
| `PBKDF2`            |        |         |       | ✅    | ✅           |              |            |
| `RSA-OAEP`          | ✅     | ✅      | ✅    |       |              |              |            |
| `RSA-PSS`           | ✅     | ✅      | ✅    |       |              |              |            |
| `RSASSA-PKCS1-v1_5` | ✅     | ✅      | ✅    |       |              |              |            |
| `X25519`            | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |
| `X448`              | ✅     | ✅      | ✅    | ✅    |              | ✅           |            |

## `subtle.sign`
| Algorithm           | Status |
| ---------           | :----: |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `HMAC`              | ✅ |
| `ML-DSA-44`         | ✅ |
| `ML-DSA-65`         | ✅ |
| `ML-DSA-87`         | ✅ |
| `RSA-PSS`           | ✅ |
| `RSASSA-PKCS1-v1_5` | ✅ |

## `subtle.unwrapKey`

### wrapping algorithms
| Algorithm           | Status |
| ------------------- | :----: |
| `AES-CBC`           | ✅ |
| `AES-CTR`           | ✅ |
| `AES-GCM`           | ✅ |
| `AES-KW`            | ✅ |
| `AES-OCB`           | ✅ |
| `ChaCha20-Poly1305` | ✅ |
| `RSA-OAEP`          | ✅ |

### unwrapped key algorithms
| Algorithm           | Status |
| ---------           | :----: |
| `AES-CBC`           | ✅ |
| `AES-CTR`           | ✅ |
| `AES-GCM`           | ✅ |
| `AES-KW`            | ✅ |
| `AES-OCB`           | ✅ |
| `ChaCha20-Poly1305` | ✅ |
| `ECDH`              | ✅ |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `HMAC`              | ✅ |
| `ML-DSA-44`         | ✅ |
| `ML-DSA-65`         | ✅ |
| `ML-DSA-87`         | ✅ |
| `ML-KEM-512`        | ✅ |
| `ML-KEM-768`        | ✅ |
| `ML-KEM-1024`       | ✅ |
| `RSA-OAEP`          | ✅ |
| `RSA-PSS`           | ✅ |
| `RSASSA-PKCS1-v1_5` | ✅ |
| `X25519`            | ✅ |
| `X448`              | ✅ |

## `subtle.verify`
| Algorithm           | Status |
| ---------           | :----: |
| `ECDSA`             | ✅ |
| `Ed25519`           | ✅ |
| `Ed448`             | ✅ |
| `HMAC`              | ✅ |
| `ML-DSA-44`         | ✅ |
| `ML-DSA-65`         | ✅ |
| `ML-DSA-87`         | ✅ |
| `RSA-PSS`           | ✅ |
| `RSASSA-PKCS1-v1_5` | ✅ |

## `subtle.wrapKey`

### wrapping algorithms
| Algorithm           | Status |
| ------------------- | :----: |
| `AES-CBC`           | ✅ |
| `AES-CTR`           | ✅ |
| `AES-GCM`           | ✅ |
| `AES-KW`            | ✅ |
| `AES-OCB`           | ✅ |
| `ChaCha20-Poly1305` | ✅ |
| `RSA-OAEP`          | ✅ |

# Nitro Extensions / APIs beyond Node.js 22

The following exports are custom additions or APIs introduced after Node.js 22.

## Post-Quantum Cryptography (PQC)

- ✅ **ML-DSA** (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87 — key generation, sign/verify, WebCrypto import/export.
- ✅ **ML-KEM** (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024 — key generation, `subtle.encapsulateBits`/`encapsulateKey`/`decapsulateBits`/`decapsulateKey`.

## Node.js 24+ APIs

- ✅ `crypto.argon2(algorithm, parameters, callback)` / `crypto.argon2Sync(algorithm, parameters)` (Node.js 24.7+, supports `secret` & `associatedData`; also keeps legacy `(password, salt[, options][, callback])` signature compatibility).
- ✅ `crypto.encapsulate(key[, callback])` / `crypto.decapsulate(key, ciphertext[, callback])` (Node.js 24.7+, supports ML-KEM-512/768/1024, DHKEM X25519/X448/P-256/P-384/P-521, and RSA RSASVE).
- ✅ `x509.signatureAlgorithm` / `x509.signatureAlgorithmOid` (Node.js 24.9+).

## Custom helpers and aliases

- ✅ `crypto.aeadEncrypt(algorithm, key, nonce, plaintext, aad)` / `crypto.aeadDecrypt(algorithm, key, nonce, ciphertext, aad)`
- ✅ `crypto.aesKwWrap(kek, key)` / `crypto.aesKwUnwrap(kek, wrapped)`
- ✅ `crypto.pseudoRandomBytes(size[, callback])` (deprecated Node.js alias)
- ✅ `ECDH.sign(data[, encoding])` (ephemeral signing)
- ✅ `createHash('blake3')` / `getHashes()` includes BLAKE3
