import { Writable, type WritableOptions } from 'stream'
import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import type { HybridSign, HybridVerify } from '../specs/NitroNodeCrypto.nitro'
import { toArrayBuffer, formatReceived } from './utils'
import { KeyObject } from './KeyObject'

export type SignAlgorithm = 'rsa-sha256' | 'sha256' | 'rsa-sha1' | 'sha1' | 'rsa-pss-sha256' | 'rsa-pss' | 'ecdsa-sha256' | 'ecdsa' | 'ec' | 'ed25519' | 'ed448'

export class SignImpl extends Writable {
    private nativeSign: HybridSign

    constructor(algorithm: SignAlgorithm, options?: WritableOptions) {
        super(options)
        if (typeof algorithm !== 'string') {
            const err = new TypeError(`The "algorithm" argument must be of type string. Received ${formatReceived(algorithm)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const baseAlg = native.hashBase(algorithm)
        const baseLower = native.hashBase(algorithm.toLowerCase())
        const hashes = native.listHashes()
        if (!hashes.includes(baseAlg) && !hashes.includes(baseLower) && !['rsa-pss', 'ecdsa', 'ec', 'ed25519', 'ed448'].includes(algorithm.toLowerCase())) {
            const err = new TypeError('Invalid digest') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
        try {
            this.nativeSign = native.createSign(algorithm)
        } catch {
            const err = new TypeError('Invalid digest') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
    }

    _write(chunk: any, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
        try {
            this.update(chunk, encoding)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    update(data: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding): this {
        if (typeof data !== 'string' && !Buffer.isBuffer(data) && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
            const err = new TypeError(`The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${data === null ? 'null' : typeof data}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const dataAb = toArrayBuffer(data, inputEncoding)
        this.nativeSign.update(dataAb)
        return this
    }

    sign(privateKey: string | Buffer | ArrayBuffer | KeyObject, outputEncoding?: 'hex' | 'base64' | 'base64url'): Buffer | string {
        if (privateKey === undefined || privateKey === null) {
            const err = new Error('No key provided to sign') as Error & { code: string }
            err.code = 'ERR_CRYPTO_SIGN_KEY_REQUIRED'
            throw err
        }
        let key: string | Buffer | ArrayBuffer
        if (privateKey instanceof KeyObject) {
            // Export as PKCS#8 PEM for compatibility with current native implementation (Rust/OpenSSL)
            key = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string
        } else {
            key = privateKey
        }
        const keyAb = toArrayBuffer(key)
        const resultAb = this.nativeSign.sign(keyAb)
        const resultBuf = Buffer.from(resultAb)

        if (outputEncoding === 'hex') return resultBuf.toString('hex')
        if (outputEncoding === 'base64') return resultBuf.toString('base64')
        if (outputEncoding === 'base64url') return resultBuf.toString('base64url')
        return resultBuf
    }
}

export class VerifyImpl extends Writable {
    private nativeVerify: HybridVerify

    constructor(algorithm: SignAlgorithm, options?: WritableOptions) {
        super(options)
        if (typeof algorithm !== 'string') {
            const err = new TypeError(`The "algorithm" argument must be of type string. Received ${formatReceived(algorithm)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const baseAlg = native.hashBase(algorithm)
        const baseLower = native.hashBase(algorithm.toLowerCase())
        const hashes = native.listHashes()
        if (!hashes.includes(baseAlg) && !hashes.includes(baseLower) && !['rsa-pss', 'ecdsa', 'ec', 'ed25519', 'ed448'].includes(algorithm.toLowerCase())) {
            const err = new TypeError('Invalid digest') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
        try {
            this.nativeVerify = native.createVerify(algorithm)
        } catch {
            const err = new TypeError('Invalid digest') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
    }

    _write(chunk: any, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
        try {
            this.update(chunk, encoding)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    update(data: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding): this {
        if (typeof data !== 'string' && !Buffer.isBuffer(data) && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
            const err = new TypeError(`The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${data === null ? 'null' : typeof data}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const dataAb = toArrayBuffer(data, inputEncoding)
        this.nativeVerify.update(dataAb)
        return this
    }

    verify(publicKey: string | Buffer | ArrayBuffer | KeyObject, signature: string | Buffer | ArrayBuffer, signatureEncoding?: BufferEncoding): boolean {
        if (publicKey === null || publicKey === undefined) {
            throw new TypeError("Cannot read properties of null (reading 'padding')")
        }
        if (typeof signature !== 'string' && !Buffer.isBuffer(signature) && !(signature instanceof ArrayBuffer) && !ArrayBuffer.isView(signature)) {
            const err = new TypeError(`The "signature" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(signature)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        let key: string | Buffer | ArrayBuffer
        if (publicKey instanceof KeyObject) {
            // Export as SPKI PEM
            key = publicKey.export({ format: 'pem', type: 'spki' }) as string
        } else {
            key = publicKey
        }
        const keyAb = toArrayBuffer(key)
        const sigAb = toArrayBuffer(signature, signatureEncoding)
        return this.nativeVerify.verify(keyAb, sigAb)
    }
}

Object.defineProperty(SignImpl, 'name', { value: 'Sign' })
export type Sign = SignImpl
export const Sign: typeof SignImpl = new Proxy(SignImpl, {
    apply(target, _thisArg, args) {
        return new (target as any)(...args)
    },
})
Sign.prototype.constructor = Sign

Object.defineProperty(VerifyImpl, 'name', { value: 'Verify' })
export type Verify = VerifyImpl
export const Verify: typeof VerifyImpl = new Proxy(VerifyImpl, {
    apply(target, _thisArg, args) {
        return new (target as any)(...args)
    },
})
Verify.prototype.constructor = Verify
