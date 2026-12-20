import { Transform, type TransformOptions } from 'stream'
import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { binaryLikeToArrayBuffer, formatReceived, type BinaryLike } from './utils'
import type { KeyObject } from './KeyObject'

export type HmacAlgorithm = string // 'sha256' | 'sha1' | ...

export class Hmac extends Transform {
    private nativeHmac: any // HybridHmac
    private isFinalized = false

    constructor(private algorithm: HmacAlgorithm, key: BinaryLike | Buffer | ArrayBuffer | KeyObject, options?: TransformOptions) {
        super(options)
        if (typeof algorithm !== 'string') {
            const err = new TypeError(`The "hmac" argument must be of type string. Received ${formatReceived(algorithm)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const baseAlg = native.hashBase(algorithm.toLowerCase())
        if (!native.listHashes().includes(baseAlg)) {
            const err = new TypeError(`Invalid digest: ${algorithm}`) as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_DIGEST'
            throw err
        }
        if (typeof key !== 'string' && !Buffer.isBuffer(key) && !(key instanceof ArrayBuffer) && !ArrayBuffer.isView(key) && !(key && typeof key === 'object' && 'type' in key)) {
            const err = new TypeError(`The "key" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, DataView, KeyObject, or CryptoKey. Received ${formatReceived(key)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        let keyBuffer: ArrayBuffer
        if (key && typeof key === 'object' && 'type' in key && (key.type === 'secret' || key.type === 'private' || key.type === 'public')) {
            // KeyObject - export to get the raw key
            const keyObj = key as KeyObject
            const exported = keyObj.export()
            if (typeof exported === 'string') {
                const buf = Buffer.from(exported)
                keyBuffer = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer
            } else if (Buffer.isBuffer(exported)) {
                keyBuffer = exported.buffer.slice(exported.byteOffset, exported.byteOffset + exported.byteLength) as ArrayBuffer
            } else {
                throw new Error('KeyObject cannot be exported for HMAC')
            }
        } else {
            keyBuffer = binaryLikeToArrayBuffer(key as BinaryLike | Buffer | ArrayBuffer)
        }

        // Initialize native HMAC
        this.nativeHmac = native.createHmac(algorithm, keyBuffer)
    }

    _transform(chunk: any, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
        try {
            this.update(chunk, encoding)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    _flush(callback: (error?: Error | null) => void): void {
        try {
            this.push(this.digest())
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }


    update(data: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding): this {
        if (this.isFinalized) {
            const err = new Error('Digest already called') as Error & { code: string }
            err.code = 'ERR_CRYPTO_HASH_FINALIZED'
            throw err
        }

        let ab: ArrayBuffer
        if (typeof data === 'string') {
            const buf = Buffer.from(data, inputEncoding || 'utf8')
            ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
        } else if (Buffer.isBuffer(data)) {
            ab = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
        } else if (data instanceof ArrayBuffer) {
            ab = data
        } else if (ArrayBuffer.isView(data)) {
            const view = data as ArrayBufferView
            ab = view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer
        } else {
            const err = new TypeError(`The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${formatReceived(data)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }

        this.nativeHmac.update(ab)
        return this
    }

    digest(): Buffer
    digest(encoding: 'hex' | 'base64' | 'base64url'): string
    digest(encoding?: 'hex' | 'base64' | 'base64url'): Buffer | string {
        if (this.isFinalized) {
            const empty = Buffer.alloc(0)
            if (encoding && encoding !== ('buffer' as any)) return empty.toString(encoding)
            return empty
        }

        const hashAb = this.nativeHmac.digest()
        this.isFinalized = true // Native object is consumed/invalidated

        const hashBuf = Buffer.from(hashAb)
        if (encoding === 'hex') return hashBuf.toString('hex')
        if (encoding === 'base64') return hashBuf.toString('base64')
        if (encoding === 'base64url') return hashBuf.toString('base64url')
        return hashBuf
    }
}

// HKDF Polyfill (RFC 5869)
// Moves here because it relies on Hmac class and we want to avoid circular dependency with index/crypto.
export function hkdfPolyfill(hash: string, ikm: Buffer, salt: Buffer, info: Buffer, length: number): Buffer {
    const hashLen = hash === 'sha256' ? 32 : hash === 'sha384' ? 48 : hash === 'sha512' ? 64 : 20 // sha1 = 20

    // Extract
    const prkKey = salt.length === 0 ? Buffer.alloc(hashLen, 0) : salt
    const hmacExtract = new Hmac(hash, prkKey)
    hmacExtract.update(ikm)
    const prk = hmacExtract.digest()

    // Expand
    const n = Math.ceil(length / hashLen)
    const okm: Buffer[] = []
    let prev = Buffer.alloc(0)
    for (let i = 1; i <= n; i++) {
        const hmacExpand = new Hmac(hash, prk)
        hmacExpand.update(prev)
        hmacExpand.update(info)
        hmacExpand.update(Buffer.from([i]))
        prev = hmacExpand.digest() as Buffer
        okm.push(prev)
    }
    return Buffer.concat(okm).slice(0, length)
}
