import { Buffer } from 'react-native-nitro-buffer'
import {
    Hash,
    HashAlgorithm
} from './impl/Hash'
import {
    Hmac,
    HmacAlgorithm,
    hkdfPolyfill
} from './impl/Hmac'
import {
    DiffieHellman,
    DH_GROUPS
} from './impl/DiffieHellman'
import {
    Cipheriv,
    Decipheriv,
    CipherAlgorithm
} from './impl/Cipheriv'
import {
    Sign,
    Verify,
    SignAlgorithm
} from './impl/Sign'
import {
    ECDH
} from './impl/ECDH'
import {
    Certificate
} from './impl/Certificate'
import {
    X509Certificate,
    kSetIssuerCertificate
} from './impl/X509Certificate'
import {
    KeyObject,
    KeyType,
    KeyObjectType,
    createSecretKey,
    createPublicKey,
    createPrivateKey,
    generateKeyPairSync
} from './impl/KeyObject'
import {
    CryptoKey,
    BufferSource
} from './impl/CryptoKey'
import {
    SubtleCrypto,
    createSubtleCrypto
} from './impl/SubtleCrypto'
import {
    randomBytes,
    randomFillSync,
    randomFill,
    randomInt,
    randomUUID,
    getRandomValues,
    scrypt,
    scryptSync,
    argon2,
    argon2Sync,
    type Argon2Algorithm,
    type Argon2Parameters,
    type LegacyArgon2Options,
    generatePrime,
    generatePrimeSync,
    checkPrime,
    checkPrimeSync,
    secureHeapUsed
} from './impl/random'
import {
    pbkdf2,
    pbkdf2Sync
} from './impl/pbkdf2'
import {
    createCipher,
    createDecipher
} from './impl/legacy'
import {
    constants
} from './impl/constants'
import {
    prepareBuffer,
    toArrayBuffer,
    formatReceived,
    JsonWebKey,
    BinaryLike,
} from './impl/utils'
import { native } from './native'

// Re-export types
export type {
    HashAlgorithm,
    HmacAlgorithm,
    CipherAlgorithm,
    SignAlgorithm,
    KeyType,
    KeyObjectType,
    JsonWebKey,
    BufferSource,
    Argon2Algorithm,
    Argon2Parameters,
    LegacyArgon2Options
}
export interface EncapsulateResult {
    sharedKey: Buffer;
    ciphertext: Buffer;
}
export interface CryptoKeyPair {
    publicKey: CryptoKey;
    privateKey: CryptoKey;
}

export type PublicKeyInput = string | Buffer | KeyObject | {
    key: string | Buffer | KeyObject;
    format?: 'pem' | 'der' | 'jwk';
    type?: 'pkcs1' | 'spki' | 'pkcs8' | 'sec1';
}

export type PrivateKeyInput = string | Buffer | KeyObject | {
    key: string | Buffer | KeyObject;
    format?: 'pem' | 'der' | 'jwk';
    type?: 'pkcs1' | 'spki' | 'pkcs8' | 'sec1';
    passphrase?: string | Buffer;
}

const _cryptoToken = Symbol('cryptoToken')
const _sharedSubtle = createSubtleCrypto()

class Crypto {
    constructor(token?: symbol) {
        if (token !== _cryptoToken) {
            throw new TypeError('Illegal constructor')
        }
    }

    get subtle(): SubtleCrypto {
        if (!(this instanceof Crypto)) {
            const err = new TypeError('Illegal invocation') as TypeError & { code: string }
            err.code = 'ERR_INVALID_THIS'
            throw err
        }
        return _sharedSubtle
    }

    getRandomValues<T extends ArrayBufferView>(array: T): T {
        if (!(this instanceof Crypto)) {
            const err = new TypeError('Illegal invocation') as TypeError & { code: string }
            err.code = 'ERR_INVALID_THIS'
            throw err
        }
        return getRandomValues(array)
    }

    randomUUID(): string {
        if (!(this instanceof Crypto)) {
            const err = new TypeError('Illegal invocation') as TypeError & { code: string }
            err.code = 'ERR_INVALID_THIS'
            throw err
        }
        return randomUUID()
    }
}

const _sharedWebCrypto = new Crypto(_cryptoToken)

// Re-export classes
export {
    Hash,
    Hmac,
    DiffieHellman,
    Cipheriv,
    Decipheriv,
    Sign,
    Verify,
    ECDH,
    Certificate,
    X509Certificate,
    kSetIssuerCertificate,
    KeyObject,
    CryptoKey,
    SubtleCrypto,
    Crypto
}

// Re-export random functions
export {
    randomBytes,
    randomFillSync,
    randomFill,
    randomInt,
    randomUUID,
    getRandomValues,
    scrypt,
    scryptSync,
    argon2,
    argon2Sync,
    pbkdf2,
    pbkdf2Sync,
    createCipher,
    createDecipher,
    generatePrime,
    generatePrimeSync,
    checkPrime,
    checkPrimeSync,
    secureHeapUsed
}

// Re-export constants
export { constants }

function fmtReceived(val: any): string {
    if (val === null) return 'null'
    if (val === undefined) return 'undefined'
    if (typeof val === 'string') return `type string ('${val}')`
    if (typeof val === 'number') return `type number (${val})`
    if (typeof val === 'boolean') return `type boolean (${val})`
    return `type ${typeof val}`
}

// Helper factory functions for crypto object
export function createHash(algorithm: string, options?: { outputLength?: number }): Hash & any {
    if (typeof algorithm !== 'string') {
        const err = new TypeError(`The "algorithm" argument must be of type string. Received ${fmtReceived(algorithm)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const base = native.hashBase(algorithm.toLowerCase())
    if (!algorithm || !native.listHashes().includes(base)) {
        throw new Error('Digest method not supported')
    }
    return new Hash(algorithm.toLowerCase() as HashAlgorithm, options)
}

export function createHmac(algorithm: string, key: BinaryLike | Buffer | ArrayBuffer | KeyObject, options?: any): Hmac & any {
    if (typeof algorithm !== 'string') {
        const err = new TypeError(`The "hmac" argument must be of type string. Received ${fmtReceived(algorithm)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const base = native.hashBase(algorithm.toLowerCase())
    if (!algorithm || !native.listHashes().includes(base)) {
        const err = new TypeError(`Invalid digest: ${algorithm}`) as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_DIGEST'
        throw err
    }
    if (
        typeof key !== 'string' &&
        !Buffer.isBuffer(key) &&
        !(key instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(key) &&
        !(key instanceof KeyObject)
    ) {
        const err = new TypeError(`The "key" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, DataView, KeyObject, or CryptoKey. Received ${fmtReceived(key)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    return new Hmac(algorithm.toLowerCase() as HmacAlgorithm, key)
}

export function createDiffieHellman(prime: string | Buffer | ArrayBuffer | number, generator: string | Buffer | ArrayBuffer | number = 2): DiffieHellman {
    if (typeof prime === 'number') {
        return new DiffieHellman(prime, generator)
    }
    return new DiffieHellman(prime, generator)
}

export function createDiffieHellmanGroup(name: string): DiffieHellmanGroup {
    return new DiffieHellmanGroup(name)
}

export function getDiffieHellman(groupName: string): DiffieHellmanGroup {
    return createDiffieHellmanGroup(groupName)
}

/**
 * Modern diffieHellman function (Node.js 13.9.0+).
 * Computes a shared secret using the given privateKey and publicKey.
 * Both keys must have the same asymmetricKeyType.
 */
export function diffieHellman(options: { privateKey: KeyObject; publicKey: KeyObject }, callback?: (err: Error | null, secret: Buffer) => void): Buffer | void {
    if (!options || typeof options !== 'object') {
        const err = new TypeError('The "options" argument must be of type object') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const { privateKey, publicKey } = options

    if (!(privateKey instanceof KeyObject)) {
        const err = new TypeError(`The property 'options.privateKey' is invalid. Received ${fmtReceived(privateKey)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    if (!(publicKey instanceof KeyObject)) {
        const err = new TypeError(`The property 'options.publicKey' is invalid. Received ${fmtReceived(publicKey)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }

    if (privateKey.type !== 'private') {
        const err = new TypeError('The property \'options.privateKey\' must be a private key') as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_KEYTYPE'
        throw err
    }
    if (publicKey.type !== 'public') {
        const err = new TypeError('The property \'options.publicKey\' must be a public key') as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_KEYTYPE'
        throw err
    }

    const privKeyType = privateKey.asymmetricKeyType
    const pubKeyType = publicKey.asymmetricKeyType

    if (privKeyType !== pubKeyType) {
        const err = new Error(`Incompatible key types for Diffie-Hellman: ${privKeyType} and ${pubKeyType}`) as Error & { code: string }
        err.code = 'ERR_CRYPTO_INCOMPATIBLE_KEY'
        throw err
    }

    let secret: Buffer

    if (privKeyType === 'x25519' || privKeyType === 'x448' || privKeyType === 'ec' || privKeyType === 'dh') {
        // Use native dhComputeSecretFromKeys for X25519/X448/EC/DH
        const secretAb = native.dhComputeSecretFromKeys(privateKey.hybridKey, publicKey.hybridKey)
        secret = Buffer.from(secretAb)
    } else {
        const err = new Error(`Incompatible key types for Diffie-Hellman: ${privKeyType} and ${pubKeyType}`) as Error & { code: string }
        err.code = 'ERR_CRYPTO_INCOMPATIBLE_KEY'
        throw err
    }


    if (callback) {
        setTimeout(() => callback(null, secret), 0)
        return
    }
    return secret
}


export function createECDH(curveName: string): ECDH {
    return new ECDH(curveName)
}

export function createCipheriv(algorithm: string, key: Buffer | ArrayBuffer, iv: Buffer | ArrayBuffer, options?: any): Cipheriv & any {
    if (typeof algorithm !== 'string') {
        const err = new TypeError(`The "cipher" argument must be of type string. Received ${algorithm === null ? 'null' : typeof algorithm}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    return new Cipheriv(algorithm.toLowerCase() as CipherAlgorithm, key, iv, options)
}

export function createDecipheriv(algorithm: string, key: Buffer | ArrayBuffer, iv: Buffer | ArrayBuffer, options?: any): Decipheriv & any {
    if (typeof algorithm !== 'string') {
        const err = new TypeError(`The "cipher" argument must be of type string. Received ${algorithm === null ? 'null' : typeof algorithm}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    return new Decipheriv(algorithm.toLowerCase() as CipherAlgorithm, key, iv, options)
}

export function generateKeySync(type: 'hmac' | 'aes', options: { length: number }): KeyObject {
    if (type !== 'hmac' && type !== 'aes') {
        const err = new TypeError(`The argument 'type' must be a supported key type. Received '${type}'`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    if (!options || typeof options !== 'object') {
        const err = new TypeError(`The "options" argument must be of type object. Received ${fmtReceived(options)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (type === 'hmac') {
        const length = options.length ?? 256
        if (typeof length !== 'number' || !Number.isInteger(length) || length < 8) {
            const err = new RangeError(`The value of "options.length" is out of range. It must be >= 8. Received ${length}`) as RangeError & { code: string }
            err.code = 'ERR_OUT_OF_RANGE'
            throw err
        }
        const key = randomBytes(length / 8)
        return createSecretKey(key)
    }
    const length = options.length
    if (length !== 128 && length !== 192 && length !== 256) {
        const err = new TypeError(`The property 'options.length' must be one of: 128, 192, 256. Received ${length}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    const key = randomBytes(length / 8)
    return createSecretKey(key)
}

// Re-export generateKeyPairSync
export { generateKeyPairSync }

// Async wrappers (simplified, as mostly sync in native currently)
export function generateKey(type: 'hmac' | 'aes', options: { length: number }, callback: (err: Error | null, key: KeyObject) => void): void {
    if (typeof callback !== 'function') {
        const err = new TypeError('The "callback" argument must be of type function') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (type !== 'hmac' && type !== 'aes') {
        const err = new TypeError(`The argument 'type' must be a supported key type. Received '${type}'`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    if (!options || typeof options !== 'object') {
        const err = new TypeError(`The "options" argument must be of type object. Received ${fmtReceived(options)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (type === 'aes' && options.length !== 128 && options.length !== 192 && options.length !== 256) {
        const err = new TypeError(`The property 'options.length' must be one of: 128, 192, 256. Received ${options.length}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    setTimeout(() => {
        try {
            const key = generateKeySync(type, options)
            callback(null, key)
        } catch (e) {
            callback(e as Error, null as any)
        }
    }, 0)
}

export function generateKeyPair(type: 'rsa' | 'ec' | 'ed25519' | 'ed448' | 'x25519' | 'x448' | 'dsa' | 'rsa-pss', options: any, callback: (err: Error | null, publicKey: any, privateKey: any) => void): void {
    if (typeof type !== 'string') {
        const err = new TypeError(`The "type" argument must be of type string. Received ${formatReceived(type)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const supported = ['rsa', 'rsa-pss', 'ec', 'ed25519', 'ed448', 'x25519', 'x448', 'dsa', 'dh', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']
    if (!supported.includes(type)) {
        const err = new TypeError(`The argument 'type' must be a supported key type. Received '${type}'`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    setTimeout(() => {
        try {
            const res = generateKeyPairSync(type, options)
            callback(null, res.publicKey, res.privateKey)
        } catch (e) {
            callback(e as Error, null as any, null as any)
        }
    }, 0)
}

// Add promisify custom symbol for Node.js compatibility
export namespace generateKeyPair {
    export const __promisify__: any = (type: any, options: any) => {
        return new Promise((resolve, reject) => {
            generateKeyPair(type, options, (err, publicKey, privateKey) => {
                if (err) reject(err)
                else resolve({ publicKey, privateKey })
            })
        })
    }
}
;(generateKeyPair as any)[Symbol.for('nodejs.util.promisify.custom')] = generateKeyPair.__promisify__

export function createSign(algorithm: string): Sign & any {
    return new Sign(algorithm.toLowerCase() as SignAlgorithm)
}

export function createVerify(algorithm: string): Verify & any {
    return new Verify(algorithm.toLowerCase() as SignAlgorithm)
}

export function sign(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject): Buffer
export function sign(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject, callback: (err: Error | null, signature: Buffer) => void): void
export function sign(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject, callback?: (err: Error | null, signature: Buffer) => void): Buffer | void {
    if (algorithm !== null && algorithm !== undefined && typeof algorithm !== 'string') {
        const err = new TypeError(`The "algorithm" argument must be of type string. Received ${typeof algorithm}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (typeof algorithm === 'string') {
        const base = native.hashBase(algorithm.toLowerCase())
        if (!native.listHashes().includes(base) && !['rsa-sha256', 'rsa-sha1', 'rsa-pss-sha256', 'rsa-pss', 'ecdsa-sha256', 'ecdsa', 'ec', 'ed25519', 'ed448'].includes(algorithm.toLowerCase())) {
            const err = new TypeError(`Invalid digest: ${algorithm}`) as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
    }
    if (key === undefined || key === null) {
        const err = new Error('No key provided to sign') as Error & { code: string }
        err.code = 'ERR_CRYPTO_SIGN_KEY_REQUIRED'
        throw err
    }

    const signer = new Sign(algorithm as SignAlgorithm)
    signer.update(data as any)
    const sig = signer.sign(key as any) as Buffer

    if (callback) {
        setTimeout(() => callback(null, sig), 0)
        return
    }
    return sig
}

export function verify(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject, signature: Buffer | ArrayBuffer): boolean
export function verify(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject, signature: Buffer | ArrayBuffer, callback: (err: Error | null, result: boolean) => void): void
export function verify(algorithm: string | null | undefined, data: string | Buffer | ArrayBuffer, key: string | Buffer | ArrayBuffer | KeyObject, signature: Buffer | ArrayBuffer, callback?: (err: Error | null, result: boolean) => void): boolean | void {
    if (algorithm !== null && algorithm !== undefined && typeof algorithm !== 'string') {
        const err = new TypeError(`The "algorithm" argument must be of type string. Received ${typeof algorithm}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Buffer.isBuffer(signature) && !(signature instanceof ArrayBuffer) && !ArrayBuffer.isView(signature)) {
        const err = new TypeError(`The "signature" argument must be an instance of Buffer, TypedArray, or DataView. Received ${formatReceived(signature)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (key === null || key === undefined) {
        throw new TypeError("Cannot read properties of null (reading 'padding')")
    }
    const verifier = new Verify(algorithm as SignAlgorithm)
    verifier.update(data as any)
    const res = verifier.verify(key as any, signature)

    if (callback) {
        setTimeout(() => callback(null, res), 0)
        return
    }
    return res
}

export function publicEncrypt(key: PublicKeyInput, buffer: Buffer | ArrayBuffer | Uint8Array): Buffer {
    if (key === undefined || key === null) {
        const err = new Error('error:1E08010C:DECODER routines::unsupported') as Error & { code: string }
        err.code = 'ERR_OSSL_UNSUPPORTED'
        throw err
    }
    let keyObj: KeyObject
    let padding = constants.RSA_PKCS1_OAEP_PADDING

    try {
        if (key instanceof KeyObject) {
            keyObj = key
        } else if (typeof key === 'object' && !Buffer.isBuffer(key) && !ArrayBuffer.isView(key) && !(key instanceof ArrayBuffer)) {
            if (!('key' in key) || key.key === undefined || key.key === null) {
                const err = new Error('error:1E08010C:DECODER routines::unsupported') as Error & { code: string }
                err.code = 'ERR_OSSL_UNSUPPORTED'
                throw err
            }
            if (key.key instanceof KeyObject) keyObj = key.key
            else keyObj = createPublicKey(key.key)
            if ('padding' in key && key.padding !== undefined) {
                const p = key.padding
                if (p !== constants.RSA_PKCS1_PADDING && p !== constants.RSA_NO_PADDING && p !== constants.RSA_PKCS1_OAEP_PADDING) {
                    const err = new Error('error:02000076:rsa routines::unknown padding type') as Error & { code: string }
                    err.code = 'ERR_OSSL_RSA_UNKNOWN_PADDING_TYPE'
                    throw err
                }
                padding = p
            }
        } else {
            keyObj = createPublicKey(key as any)
        }
    } catch (e: any) {
        if (e?.code === 'ERR_OSSL_RSA_UNKNOWN_PADDING_TYPE' || e?.code === 'ERR_OSSL_UNSUPPORTED') throw e
        const err = new Error('error:1E08010C:DECODER routines::unsupported') as Error & { code: string }
        err.code = 'ERR_OSSL_UNSUPPORTED'
        throw err
    }

    if (!keyObj || !keyObj.hybridKey) {
        const err = new Error('error:1E08010C:DECODER routines::unsupported') as Error & { code: string }
        err.code = 'ERR_OSSL_UNSUPPORTED'
        throw err
    }

    const buf = prepareBuffer(buffer)
    const res = native.publicEncrypt(keyObj.hybridKey, buf, padding)
    return Buffer.from(res)
}

export function privateDecrypt(key: PrivateKeyInput, buffer: Buffer | ArrayBuffer | Uint8Array): Buffer {
    if (key === undefined || key === null) {
        const err = new Error('error:0308010C:digital envelope routines::unsupported') as Error & { code: string }
        err.code = 'ERR_OSSL_UNSUPPORTED'
        throw err
    }
    let keyObj: KeyObject
    let padding = constants.RSA_PKCS1_OAEP_PADDING

    if (key instanceof KeyObject) {
        keyObj = key
    } else if (typeof key === 'object' && 'key' in key) {
        if (key.key instanceof KeyObject) keyObj = key.key
        else keyObj = createPrivateKey(key.key)
        if ('padding' in key && key.padding !== undefined) {
            const p = key.padding
            if (p !== constants.RSA_PKCS1_PADDING && p !== constants.RSA_NO_PADDING && p !== constants.RSA_PKCS1_OAEP_PADDING) {
                const err = new Error('error:02000090:rsa routines::unknown padding type') as Error & { code: string }
                err.code = 'ERR_OSSL_RSA_UNKNOWN_PADDING_TYPE'
                throw err
            }
            padding = p
        }
    } else {
        keyObj = createPrivateKey(key)
    }

    if (keyObj.type !== 'private') {
        const err = new TypeError(`Invalid key object type ${keyObj.type}, expected private.`) as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE'
        throw err
    }

    const buf = prepareBuffer(buffer)
    try {
        const res = native.privateDecrypt(keyObj.hybridKey, buf, padding)
        return Buffer.from(res)
    } catch {
        const err = new Error('error:02000079:rsa routines::oaep decoding error') as Error & { code: string }
        err.code = 'ERR_OSSL_RSA_OAEP_DECODING_ERROR'
        throw err
    }
}

export function privateEncrypt(key: PrivateKeyInput, buffer: Buffer | ArrayBuffer | Uint8Array): Buffer {
    let keyObj: KeyObject
    let padding = constants.RSA_PKCS1_PADDING // private encrypt usually defaults to pkcs1 (signing)
    if (key && typeof key === 'object' && !(key instanceof KeyObject) && !Buffer.isBuffer(key) && !(key instanceof ArrayBuffer) && !ArrayBuffer.isView(key)) {
        if ((key as any).padding !== undefined) {
            padding = (key as any).padding
        }
    }
    if (padding !== constants.RSA_PKCS1_PADDING && padding !== constants.RSA_NO_PADDING) {
        const err = new Error('error:1C8000A5:Provider routines::illegal or unsupported padding mode') as Error & { code: string }
        err.code = 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE'
        throw err
    }

    if (key instanceof KeyObject) {
        keyObj = key
    } else {
        keyObj = createPrivateKey(key as any) // simplified
    }

    const buf = prepareBuffer(buffer)
    const res = native.privateEncrypt(keyObj.hybridKey, buf, padding)
    return Buffer.from(res)
}

export function publicDecrypt(key: PublicKeyInput, buffer: Buffer | ArrayBuffer | Uint8Array): Buffer {
    let keyObj: KeyObject
    let padding = constants.RSA_PKCS1_PADDING
    if (key && typeof key === 'object' && !(key instanceof KeyObject) && !Buffer.isBuffer(key) && !(key instanceof ArrayBuffer) && !ArrayBuffer.isView(key)) {
        if ((key as any).padding !== undefined) {
            padding = (key as any).padding
        }
    }
    if (padding !== constants.RSA_PKCS1_PADDING && padding !== constants.RSA_NO_PADDING) {
        const err = new Error('error:1C8000A5:Provider routines::illegal or unsupported padding mode') as Error & { code: string }
        err.code = 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE'
        throw err
    }

    if (key instanceof KeyObject) {
        keyObj = key
    } else {
        keyObj = createPublicKey(key as any)
    }

    const buf = prepareBuffer(buffer)
    try {
        const res = native.publicDecrypt(keyObj.hybridKey, buf, padding)
        return Buffer.from(res)
    } catch {
        const err = new Error('error:0200006A:rsa routines::block type is not 01') as Error & { code: string }
        err.code = 'ERR_OSSL_RSA_BLOCK_TYPE_IS_NOT_01'
        throw err
    }
}

function assertBufferSource(val: any, name: string): void {
    if (!Buffer.isBuffer(val) && !(val instanceof ArrayBuffer) && !ArrayBuffer.isView(val)) {
        const err = new TypeError(`The "${name}" argument must be an instance of ArrayBuffer, Buffer, TypedArray, or DataView.`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
}

export function timingSafeEqual(a: Buffer | ArrayBuffer | Uint8Array, b: Buffer | ArrayBuffer | Uint8Array): boolean {
    assertBufferSource(a, 'buf1')
    assertBufferSource(b, 'buf2')
    const bufA = prepareBuffer(a)
    const bufB = prepareBuffer(b)
    if (bufA.byteLength !== bufB.byteLength) {
        const err = new RangeError('Input buffers must have the same byte length') as RangeError & { code: string }
        err.code = 'ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH'
        throw err
    }

    const viewA = new Uint8Array(bufA)
    const viewB = new Uint8Array(bufB)
    let result = 0
    for (let i = 0; i < viewA.length; i++) {
        result |= viewA[i] ^ viewB[i]
    }
    return result === 0
}

function validateHkdfParams(digest: any, keylen: any): void {
    if (typeof digest !== 'string') {
        const err = new TypeError(`The "digest" argument must be of type string. Received ${digest}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const base = native.hashBase(digest.toLowerCase())
    if (!native.listHashes().includes(base)) {
        const err = new TypeError(`Invalid digest: ${digest}`) as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_DIGEST'
        throw err
    }
    if (typeof keylen !== 'number' || !Number.isInteger(keylen) || keylen < 0) {
        const err = new RangeError(`The value of "keylen" is out of range. It must be >= 0. Received ${keylen}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
}

function hkdfSync(digest: string, ikm: string | Buffer | ArrayBuffer, salt: string | Buffer | ArrayBuffer, info: string | Buffer | ArrayBuffer, keylen: number): ArrayBuffer {
    validateHkdfParams(digest, keylen)
    if (keylen === 0) {
        throw new Error('Deriving bits failed')
    }
    // Wrapper for polyfill
    const bufIkm = Buffer.from(prepareBuffer(ikm))
    const bufSalt = Buffer.from(prepareBuffer(salt))
    const bufInfo = Buffer.from(prepareBuffer(info))
    const out = hkdfPolyfill(digest, bufIkm, bufSalt, bufInfo, keylen)
    return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer
}

export class DiffieHellmanGroupImpl {
    private _dh: DiffieHellman

    constructor(name: string) {
        if (typeof name !== 'string') {
            const err = new TypeError('Group name must be a string') as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const group = DH_GROUPS[name]
        if (!group) {
            const err = new Error('Unknown DH group') as Error & { code: string }
            err.code = 'ERR_CRYPTO_UNKNOWN_DH_GROUP'
            throw err
        }
        this._dh = new DiffieHellman(Buffer.from(group.prime, 'hex'), group.generator)
    }

    generateKeys(encoding?: any): any { return this._dh.generateKeys(encoding) }
    computeSecret(otherPublicKey: any, inputEncoding?: any, outputEncoding?: any): any { return this._dh.computeSecret(otherPublicKey, inputEncoding, outputEncoding) }
    getPrime(encoding?: any): any { return this._dh.getPrime(encoding) }
    getGenerator(encoding?: any): any { return this._dh.getGenerator(encoding) }
    getPublicKey(encoding?: any): any { return this._dh.getPublicKey(encoding) }
    getPrivateKey(encoding?: any): any { return this._dh.getPrivateKey(encoding) }
}

Object.defineProperty(DiffieHellmanGroupImpl, 'name', { value: 'DiffieHellmanGroup' })
export type DiffieHellmanGroup = DiffieHellmanGroupImpl
export const DiffieHellmanGroup: typeof DiffieHellmanGroupImpl = new Proxy(DiffieHellmanGroupImpl, {
    apply(target, _thisArg, args) {
        return new (target as any)(...args)
    },
})
DiffieHellmanGroup.prototype.constructor = DiffieHellmanGroup

export function aesKwWrap(kek: BinaryLike | Buffer | ArrayBuffer, key: BinaryLike | Buffer | ArrayBuffer): Buffer {
    const res = native.aesKwWrap(prepareBuffer(kek), prepareBuffer(key))
    return Buffer.from(res)
}

export function aesKwUnwrap(kek: BinaryLike | Buffer | ArrayBuffer, wrapped: BinaryLike | Buffer | ArrayBuffer): Buffer {
    const res = native.aesKwUnwrap(prepareBuffer(kek), prepareBuffer(wrapped))
    return Buffer.from(res)
}

export function aeadEncrypt(algorithm: string, key: BinaryLike | Buffer | ArrayBuffer, nonce: BinaryLike | Buffer | ArrayBuffer, plaintext: BinaryLike | Buffer | ArrayBuffer, aad: BinaryLike | Buffer | ArrayBuffer): Buffer {
    const res = native.aeadEncrypt(algorithm.toLowerCase(), prepareBuffer(key), prepareBuffer(nonce), prepareBuffer(plaintext), prepareBuffer(aad))
    return Buffer.from(res)
}

export function aeadDecrypt(algorithm: string, key: BinaryLike | Buffer | ArrayBuffer, nonce: BinaryLike | Buffer | ArrayBuffer, ciphertext: BinaryLike | Buffer | ArrayBuffer, aad: BinaryLike | Buffer | ArrayBuffer): Buffer {
    const res = native.aeadDecrypt(algorithm.toLowerCase(), prepareBuffer(key), prepareBuffer(nonce), prepareBuffer(ciphertext), prepareBuffer(aad))
    return Buffer.from(res)
}

function resolveEncapsulateKey(key: PublicKeyInput | PrivateKeyInput): KeyObject {
    if (key instanceof KeyObject) {
        return key
    }
    try {
        return createPublicKey(key as any)
    } catch {
        return createPrivateKey(key as any)
    }
}

function resolveDecapsulateKey(key: PrivateKeyInput): KeyObject {
    if (key instanceof KeyObject) {
        if (key.type !== 'private') {
            const err = new TypeError(`Invalid key object type ${key.type}, expected private.`) as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE'
            throw err
        }
        return key
    }
    return createPrivateKey(key as any)
}

/**
 * Key Encapsulation Mechanism (KEM) encapsulation (Node.js 24.7+).
 * Supports ML-KEM-512/768/1024, X25519, X448, EC (P-256/P-384/P-521), and RSA.
 */
export function encapsulate(key: PublicKeyInput | PrivateKeyInput): EncapsulateResult
export function encapsulate(key: PublicKeyInput | PrivateKeyInput, callback: (err: Error | null, result: EncapsulateResult) => void): void
export function encapsulate(
    key: PublicKeyInput | PrivateKeyInput,
    callback?: (err: Error | null, result: EncapsulateResult) => void
): EncapsulateResult | void {
    if (callback !== undefined && typeof callback !== 'function') {
        const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(callback)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }

    const keyObj = resolveEncapsulateKey(key)

    const run = (): EncapsulateResult => {
        try {
            const res = native.kemEncapsulate(keyObj.hybridKey)
            return {
                sharedKey: Buffer.from(res.sharedSecret),
                ciphertext: Buffer.from(res.ciphertext),
            }
        } catch {
            const err = new Error('Failed to perform encapsulation') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
    }

    if (callback) {
        setTimeout(() => {
            try {
                callback(null, run())
            } catch (err: any) {
                callback(err, null as any)
            }
        }, 0)
        return
    }
    return run()
}

/**
 * Key Encapsulation Mechanism (KEM) decapsulation (Node.js 24.7+).
 * Supports ML-KEM-512/768/1024, X25519, X448, EC (P-256/P-384/P-521), and RSA.
 */
export function decapsulate(key: PrivateKeyInput, ciphertext: BinaryLike | Buffer | ArrayBuffer | ArrayBufferView): Buffer
export function decapsulate(key: PrivateKeyInput, ciphertext: BinaryLike | Buffer | ArrayBuffer | ArrayBufferView, callback: (err: Error | null, sharedKey: Buffer) => void): void
export function decapsulate(
    key: PrivateKeyInput,
    ciphertext: BinaryLike | Buffer | ArrayBuffer | ArrayBufferView,
    callback?: (err: Error | null, sharedKey: Buffer) => void
): Buffer | void {
    if (callback !== undefined && typeof callback !== 'function') {
        const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(callback)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (
        typeof ciphertext !== 'string' &&
        !Buffer.isBuffer(ciphertext) &&
        !(ciphertext instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(ciphertext)
    ) {
        const err = new TypeError(`The "ciphertext" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(ciphertext)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }

    const keyObj = resolveDecapsulateKey(key)
    const ctAb = prepareBuffer(ciphertext as any)

    const run = (): Buffer => {
        try {
            const res = native.kemDecapsulate(keyObj.hybridKey, ctAb)
            return Buffer.from(res)
        } catch {
            const err = new Error('Failed to perform decapsulation') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
    }

    if (callback) {
        setTimeout(() => {
            try {
                callback(null, run())
            } catch (err: any) {
                callback(err, null as any)
            }
        }, 0)
        return
    }
    return run()
}

// Main crypto object
export const crypto = {
    randomBytes,
    randomFillSync,
    randomFill,
    randomInt,
    randomUUID,
    getRandomValues,
    scrypt,
    scryptSync,
    argon2,
    argon2Sync,
    createHash,
    createHmac,
    createDiffieHellman,
    createDiffieHellmanGroup,
    getDiffieHellman,
    diffieHellman,
    createECDH,
    createCipher,
    createCipheriv,
    createDecipher,
    createDecipheriv,
    createSecretKey,
    createPublicKey,
    createPrivateKey,
    generateKey,
    generateKeySync,
    generateKeyPair,
    generateKeyPairSync,
    generatePrime,
    generatePrimeSync,
    checkPrime,
    checkPrimeSync,
    createSign,
    createVerify,
    sign,
    verify,
    publicEncrypt,
    privateDecrypt,
    privateEncrypt,
    publicDecrypt,
    encapsulate,
    decapsulate,
    timingSafeEqual,
    pseudoRandomBytes: randomBytes,
    hkdfSync,
    pbkdf2,
    pbkdf2Sync,
    secureHeapUsed,
    constants,
    aesKwWrap,
    aesKwUnwrap,
    aeadEncrypt,
    aeadDecrypt,
    webcrypto: _sharedWebCrypto,
    subtle: _sharedSubtle, // Alias for webcrypto.subtle
    Crypto,
    CryptoKey,
    SubtleCrypto,
    fips: 0,
    setFips: (bool: boolean) => {
        if (bool) {
            throw new Error('ERR_CRYPTO_FIPS_UNAVAILABLE: FIPS mode is not available')
        }
        // If false, silent success as we are already not in FIPS mode (default)
    },
    getFips: (): 0 | 1 => 0,
    setEngine: (engine: string, flags?: number) => {
        if (typeof engine !== 'string') {
            const err = new TypeError(`The "id" argument must be of type string. Received ${formatReceived(engine)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        if (flags !== undefined && flags !== null && typeof flags !== 'number') {
            const err = new TypeError(`The "flags" argument must be of type number. Received ${formatReceived(flags)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        if (engine === 'dynamic') {
            return
        }
        const err = new Error(`Engine "${engine}" was not found`) as Error & { code: string }
        err.code = 'ERR_CRYPTO_ENGINE_UNKNOWN'
        throw err
    },
    // ⚠️ 下面三张「能力表」**不再手写** —— 直接问原生侧。
    // 原生侧是唯一真值，且它的「名字表」与「名字分发」**由同一个宏展开**
    // （cipher / curve），hash 由 Rust 单测保证「声明即可算」⇒ 声明与实现不可能漂移。
    // 原先这三份手写表与实现**两个方向都不一致**：
    //   声明了没实现的 `aes-128-ecb` / `aes-256-ecb`、漏掉实现了的
    //   `sha3-256/384/512`、`shake128/256`、`aes-192-cbc`、`aes-*-ctr`。
    getCiphers: () => native.listCiphers().slice().sort(),
    getHashes: () => native.listHashes().slice().sort(),
    getCurves: () => native.listCurves().slice().sort(),
    hash: (algorithm: string, data: string | Buffer | ArrayBuffer | DataView, ...rest: any[]) => {
        if (typeof algorithm !== 'string') {
            const err = new TypeError(`The "algorithm" argument must be of type string. Received ${fmtReceived(algorithm)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        if (typeof data !== 'string' && !Buffer.isBuffer(data) && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
            const err = new TypeError(`The "input" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${fmtReceived(data)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const opts = rest[0];
        const outputEncoding = typeof opts === 'string' ? opts : (opts?.outputEncoding ?? 'hex');
        if (outputEncoding !== 'buffer' && !Buffer.isEncoding(outputEncoding)) {
            const err = new TypeError(`The argument 'outputEncoding' is invalid. Received '${outputEncoding}'`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_VALUE'
            throw err
        }
        const base = native.hashBase(algorithm.toLowerCase())
        if (!algorithm || !native.listHashes().includes(base)) {
            throw new Error(`Digest method ${algorithm} is not supported`)
        }
        const h = createHash(algorithm);
        h.update(data as any);
        if (outputEncoding === 'buffer') return h.digest();
        return h.digest(outputEncoding);
    },
    getCipherInfo: (nameOrNid: string | number, options?: any) => {
        if (typeof nameOrNid !== 'string' && typeof nameOrNid !== 'number') {
            const err = new TypeError(`The "nameOrNid" argument must be one of type string or number. Received ${nameOrNid === null ? 'null' : typeof nameOrNid}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const key = String(nameOrNid).toLowerCase();
        if (key === 'aes-128-cbc' || nameOrNid === 419) {
            return { name: 'aes-128-cbc', nid: 419, blockSize: 16, ivLength: 16, keyLength: 16, mode: 'cbc' };
        }
        if (key === 'aes-192-cbc' || nameOrNid === 423) {
            return { name: 'aes-192-cbc', nid: 423, blockSize: 16, ivLength: 16, keyLength: 24, mode: 'cbc' };
        }
        if (key === 'aes-256-cbc' || nameOrNid === 427) {
            return { name: 'aes-256-cbc', nid: 427, blockSize: 16, ivLength: 16, keyLength: 32, mode: 'cbc' };
        }
        if (key === 'aes-128-gcm' || key === 'id-aes128-gcm' || nameOrNid === 895) {
            return { name: 'id-aes128-gcm', nid: 895, blockSize: 1, ivLength: 12, keyLength: 16, mode: 'gcm' };
        }
        if (key === 'aes-192-gcm' || key === 'id-aes192-gcm' || nameOrNid === 898) {
            return { name: 'id-aes192-gcm', nid: 898, blockSize: 1, ivLength: 12, keyLength: 24, mode: 'gcm' };
        }
        if (key === 'aes-256-gcm' || key === 'id-aes256-gcm' || nameOrNid === 901) {
            return { name: 'id-aes256-gcm', nid: 901, blockSize: 1, ivLength: 12, keyLength: 32, mode: 'gcm' };
        }
        return undefined;
    },
    hkdf: (digest: string, ikm: string | Buffer | ArrayBuffer | DataView, salt: string | Buffer | ArrayBuffer | DataView, info: string | Buffer | ArrayBuffer | DataView, keylen: number, callback: (err: Error | null, derivedKey: ArrayBuffer) => void) => {
        if (typeof callback !== 'function') {
            const err = new TypeError('The "callback" argument must be of type function') as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        validateHkdfParams(digest, keylen)
        setTimeout(() => {
            try {
                const res = hkdfSync(digest, ikm as any, salt as any, info as any, keylen)
                callback(null, res)
            } catch (e) {
                callback(e as Error, null as any)
            }
        }, 0)
    },
    // Classes
    Hash,
    Hmac,
    Cipher: Cipheriv,
    Decipher: Decipheriv,
    Cipheriv,
    Decipheriv,
    Sign,
    Verify,
    ECDH,
    DiffieHellman,
    DiffieHellmanGroup,
    Certificate,
    X509Certificate,
    KeyObject
}

export const webcrypto = crypto.webcrypto

// Named exports for KeyObject creators and generators (that are NOT already exported as functions)
export {
    createSecretKey,
    createPublicKey,
    createPrivateKey
}

// Named exports for aliases and missing named functions
export const pseudoRandomBytes = randomBytes
export const getFips = crypto.getFips
export const setFips = crypto.setFips
export const getCiphers = crypto.getCiphers
export const getHashes = crypto.getHashes
export const getCurves = crypto.getCurves
export const hash = crypto.hash
export const getCipherInfo = crypto.getCipherInfo
export const hkdf = crypto.hkdf
export { hkdfSync }

// Class aliases
export const fips = 0 // Mock
export const setEngine = crypto.setEngine
export const subtle = crypto.subtle
export const Cipher = Cipheriv
export const Decipher = Decipheriv

// Default export
export default crypto

export { runCompatibilityTests, type TestReport } from './CompatibilityRunner'
