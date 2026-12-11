import { Transform, type TransformOptions } from 'stream'
import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import type { HybridCipher, HybridDecipher } from '../specs/NitroNodeCrypto.nitro'
import { toArrayBuffer, formatReceived } from './utils'

/**
 * Safely convert a Buffer, TypedArray, or ArrayBuffer to a pure ArrayBuffer.
 * This handles cross-module Buffer instances where Buffer.isBuffer() may fail.
 */
function ensureArrayBuffer(input: Buffer | ArrayBuffer | ArrayBufferView | null | undefined): ArrayBuffer {
    // ⚠️ `null` / `undefined` ⇒ **空 ArrayBuffer**：ECB 这类模式本来就没有 IV
    //（node 的 `createCipheriv('aes-128-ecb', key, null)` 是合法的）。
    // 其它模式会被原生的长度校验挡下（与 node 的 ERR_CRYPTO_INVALID_IV 同类）。
    if (input === null || input === undefined) return new ArrayBuffer(0)
    if (input instanceof ArrayBuffer) return input
    if (ArrayBuffer.isView(input)) {
        return input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength) as ArrayBuffer
    }
    return input as ArrayBuffer
}

// ⚠️ 这个类型是**编译期便利**，不是运行时真值 —— 运行时的 `getCiphers()` 直接问原生侧
// （原生层 的 `SUPPORTED_CIPHERS`，与 `kind_from_name` 同源展开）。
// 改算法时以原生侧那张表为准，这里跟着改（当前 25 个 = 9 + 16）。
export type CipherAlgorithm = 'aes-128-cbc' | 'aes-192-cbc' | 'aes-256-cbc' | 'aes-128-ctr' | 'aes-192-ctr' | 'aes-256-ctr' | 'aes-128-gcm' | 'aes-192-gcm' | 'aes-256-gcm'
    // 第 4 条（2026-09-26）：把「实现已有、只是没暴露」的 16 个名字接进来
    | 'aes-128-ocb' | 'aes-192-ocb' | 'aes-256-ocb' | 'chacha20-poly1305'
    | 'aes128-wrap' | 'aes192-wrap' | 'aes256-wrap'
    | 'aes128-wrap-pad' | 'aes192-wrap-pad' | 'aes256-wrap-pad'
    | 'id-aes128-wrap' | 'id-aes192-wrap' | 'id-aes256-wrap'
    | 'id-aes128-wrap-pad' | 'id-aes192-wrap-pad' | 'id-aes256-wrap-pad'
    // 第 5、6 条（2026-09-26）
    | 'aes-128-ecb' | 'aes-192-ecb' | 'aes-256-ecb'
    | 'aes-128-ccm' | 'aes-192-ccm' | 'aes-256-ccm'
    | 'id-aes128-CCM' | 'id-aes192-CCM' | 'id-aes256-CCM'
    | 'aes-128-cfb' | 'aes-192-cfb' | 'aes-256-cfb'
    | 'aes-128-ofb' | 'aes-192-ofb' | 'aes-256-ofb'
    | 'aes-128-xts' | 'aes-256-xts'

function expectedAesKeyLength(algorithm: string): number | null {
    // ⚠️ XTS 的 key 是 **2×**（两个 AES key 拼在一起）—— 实测 node：
    //    `aes-128-xts` keyLength 32、`aes-256-xts` keyLength 64。
    //    按名字里的位数直接推会**误拒**合法的 XTS 调用（本轮踩过）。
    const xts = algorithm.endsWith('-xts')
    if (algorithm.startsWith('aes-128-')) return xts ? 32 : 16
    if (algorithm.startsWith('aes-192-')) return xts ? 48 : 24
    if (algorithm.startsWith('aes-256-')) return xts ? 64 : 32
    return null
}

function validateCipherParams(algorithm: string, keyAb: ArrayBuffer, ivAb: ArrayBuffer): void {
    if (typeof algorithm !== 'string') {
        const err = new TypeError(`The "cipher" argument must be of type string. Received ${formatReceived(algorithm)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!native.listCiphers().includes(algorithm)) {
        const err = new Error('Unknown cipher') as Error & { code: string }
        err.code = 'ERR_CRYPTO_UNKNOWN_CIPHER'
        throw err
    }
    const keyLen = keyAb.byteLength
    const ivLen = ivAb.byteLength
    const expectedKeyLen = expectedAesKeyLength(algorithm)

    if (expectedKeyLen !== null && keyLen !== expectedKeyLen) {
        const err = new RangeError('Invalid key length') as RangeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_KEYLEN'
        throw err
    }

    if (algorithm.endsWith('-cbc') || algorithm.endsWith('-ctr')) {
        if (ivLen !== 16) {
            const err = new TypeError('Invalid initialization vector') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_IV'
            throw err
        }
    } else if (algorithm.endsWith('-gcm')) {
        if (ivLen <= 0) {
            const err = new TypeError('Invalid initialization vector') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_IV'
            throw err
        }
    }
}

function isAeadAlgorithm(algorithm: string): boolean {
    return (
        algorithm.endsWith('-gcm') ||
        algorithm.endsWith('-ccm') ||
        algorithm.endsWith('-ocb') ||
        algorithm === 'chacha20-poly1305'
    )
}

export class Cipheriv extends Transform {
    private nativeCipher: HybridCipher
    private isFinalized = false
    private hasUpdated = false
    private algorithmName: string

    constructor(algorithm: CipherAlgorithm, key: Buffer | ArrayBuffer, iv: Buffer | ArrayBuffer, options?: TransformOptions) {
        super(options)
        const keyAb = ensureArrayBuffer(key)
        const ivAb = ensureArrayBuffer(iv)
        validateCipherParams(algorithm, keyAb, ivAb)
        this.algorithmName = algorithm
        this.nativeCipher = native.createCipheriv(algorithm, keyAb, ivAb)
    }

    _transform(chunk: any, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
        try {
            const out = this.update(chunk, encoding) as Buffer
            if (out && out.length > 0) this.push(out)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    _flush(callback: (error?: Error | null) => void): void {
        try {
            const out = this.final() as Buffer
            if (out && out.length > 0) this.push(out)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    update(data: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding, outputEncoding?: 'hex' | 'base64' | 'utf8' | 'utf-8'): Buffer | string {
        if (this.isFinalized) {
            throw new Error('Trying to add data in unsupported state')
        }
        if (typeof data !== 'string' && !Buffer.isBuffer(data) && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
            const err = new TypeError(`The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${formatReceived(data)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        this.hasUpdated = true
        const dataAb = toArrayBuffer(data, inputEncoding)
        const resultAb = this.nativeCipher.update(dataAb)
        const resultBuf = Buffer.from(resultAb)

        if (outputEncoding === 'hex') return resultBuf.toString('hex')
        if (outputEncoding === 'base64') return resultBuf.toString('base64')
        if (outputEncoding === 'utf8' || outputEncoding === 'utf-8') return resultBuf.toString('utf8')
        return resultBuf
    }

    final(outputEncoding?: 'hex' | 'base64' | 'utf8' | 'utf-8'): Buffer | string {
        if (this.isFinalized) {
            const err = new Error('Invalid state') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        if (outputEncoding !== undefined && (typeof outputEncoding !== 'string' || (outputEncoding !== ('buffer' as any) && !Buffer.isEncoding(outputEncoding)))) {
            const err = new TypeError(`Unknown encoding: ${outputEncoding}`) as TypeError & { code: string }
            err.code = 'ERR_UNKNOWN_ENCODING'
            throw err
        }
        this.isFinalized = true
        let resultAb: ArrayBuffer
        try {
            resultAb = this.nativeCipher.final()
        } catch {
            const err = new Error('error:1C80006B:Provider routines::wrong final block length') as Error & { code: string }
            err.code = 'ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH'
            throw err
        }
        const resultBuf = Buffer.from(resultAb)

        if (outputEncoding && outputEncoding !== ('buffer' as any)) return resultBuf.toString(outputEncoding)
        return resultBuf
    }

    setAutoPadding(autoPadding: boolean = true): this {
        this.nativeCipher.setAutoPadding(Boolean(autoPadding))
        return this
    }

    /**
     * Sets the Additional Authenticated Data (AAD) for AEAD ciphers (GCM, CCM, OCB).
     * Must be called before update().
     */
    setAAD(buffer: Buffer | ArrayBuffer, options?: { plaintextLength?: number }): this {
        if (!isAeadAlgorithm(this.algorithmName) || this.hasUpdated || this.isFinalized) {
            const err = new Error('Invalid state for operation setAAD') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        if (typeof buffer !== 'string' && !Buffer.isBuffer(buffer) && !(buffer instanceof ArrayBuffer) && !ArrayBuffer.isView(buffer)) {
            const err = new TypeError(`The "aadbuf" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(buffer)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const ab = toArrayBuffer(buffer)
        this.nativeCipher.setAAD(ab)
        return this
    }

    /**
     * Returns the authentication tag for AEAD ciphers.
     * Must be called after final() has been called.
     */
    getAuthTag(): Buffer {
        if (!isAeadAlgorithm(this.algorithmName) || !this.isFinalized) {
            const err = new Error('Invalid state for operation getAuthTag') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        const tagAb = this.nativeCipher.getAuthTag()
        return Buffer.from(tagAb)
    }
}

export class Decipheriv extends Transform {
    private nativeDecipher: HybridDecipher
    private algorithmName: string
    private isFinalized = false
    private hasUpdated = false
    private totalBytesUpdated = 0

    constructor(algorithm: CipherAlgorithm, key: Buffer | ArrayBuffer, iv: Buffer | ArrayBuffer, options?: TransformOptions) {
        super(options)
        this.algorithmName = algorithm
        const keyAb = ensureArrayBuffer(key)
        const ivAb = ensureArrayBuffer(iv)
        validateCipherParams(algorithm, keyAb, ivAb)
        this.nativeDecipher = native.createDecipheriv(algorithm, keyAb, ivAb)
    }

    _transform(chunk: any, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
        try {
            const out = this.update(chunk, encoding) as Buffer
            if (out && out.length > 0) this.push(out)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    _flush(callback: (error?: Error | null) => void): void {
        try {
            const out = this.final() as Buffer
            if (out && out.length > 0) this.push(out)
            callback()
        } catch (err) {
            callback(err as Error)
        }
    }

    update(data: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding, outputEncoding?: 'hex' | 'base64' | 'utf8' | 'utf-8'): Buffer | string {
        if (this.isFinalized) {
            throw new Error('Trying to add data in unsupported state')
        }
        if (typeof data !== 'string' && !Buffer.isBuffer(data) && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
            const err = new TypeError(`The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received ${formatReceived(data)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        this.hasUpdated = true
        const dataAb = toArrayBuffer(data, inputEncoding)
        this.totalBytesUpdated += dataAb.byteLength
        const resultAb = this.nativeDecipher.update(dataAb)
        const resultBuf = Buffer.from(resultAb)

        if (outputEncoding === 'hex') return resultBuf.toString('hex')
        if (outputEncoding === 'base64') return resultBuf.toString('base64')
        if (outputEncoding === 'utf8' || outputEncoding === 'utf-8') return resultBuf.toString('utf8')
        return resultBuf
    }

    final(outputEncoding?: 'hex' | 'base64' | 'utf8' | 'utf-8'): Buffer | string {
        if (this.isFinalized) {
            const err = new Error('Invalid state') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        if (outputEncoding !== undefined && (typeof outputEncoding !== 'string' || (outputEncoding !== ('buffer' as any) && !Buffer.isEncoding(outputEncoding)))) {
            const err = new TypeError(`Unknown encoding: ${outputEncoding}`) as TypeError & { code: string }
            err.code = 'ERR_UNKNOWN_ENCODING'
            throw err
        }
        this.isFinalized = true
        let resultAb: ArrayBuffer
        try {
            resultAb = this.nativeDecipher.final()
        } catch {
            if (isAeadAlgorithm(this.algorithmName)) {
                throw new Error('Unsupported state or unable to authenticate data')
            }
            const lower = this.algorithmName.toLowerCase()
            const isStreamMode = lower.includes('-ctr') || lower.includes('-cfb') || lower.includes('-ofb') || lower.includes('chacha20') || lower.includes('rc4')
            if (!isStreamMode && this.totalBytesUpdated % 16 !== 0) {
                const err = new Error('error:1C80006B:Provider routines::wrong final block length') as Error & { code: string }
                err.code = 'ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH'
                throw err
            }
            const err = new Error('error:1C800064:Provider routines::bad decrypt') as Error & { code: string }
            err.code = 'ERR_OSSL_BAD_DECRYPT'
            throw err
        }
        const resultBuf = Buffer.from(resultAb)

        if (outputEncoding && outputEncoding !== ('buffer' as any)) return resultBuf.toString(outputEncoding)
        return resultBuf
    }

    setAutoPadding(autoPadding: boolean = true): this {
        if (this.isFinalized) {
            const err = new Error('Invalid state for operation setAutoPadding') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        this.nativeDecipher.setAutoPadding(Boolean(autoPadding))
        return this
    }

    /**
     * Sets the Additional Authenticated Data (AAD) for AEAD ciphers (GCM, CCM, OCB).
     * Must be called before update().
     */
    setAAD(buffer: Buffer | ArrayBuffer, options?: { plaintextLength?: number }): this {
        if (!isAeadAlgorithm(this.algorithmName) || this.hasUpdated || this.isFinalized) {
            const err = new Error('Invalid state for operation setAAD') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        if (typeof buffer !== 'string' && !Buffer.isBuffer(buffer) && !(buffer instanceof ArrayBuffer) && !ArrayBuffer.isView(buffer)) {
            const err = new TypeError(`The "aadbuf" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(buffer)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const ab = toArrayBuffer(buffer)
        this.nativeDecipher.setAAD(ab)
        return this
    }

    /**
     * Sets the authentication tag for AEAD decryption.
     * Must be called before final() for GCM mode.
     */
    setAuthTag(buffer: Buffer | ArrayBuffer, encoding?: BufferEncoding): this {
        if (!isAeadAlgorithm(this.algorithmName) || this.isFinalized) {
            const err = new Error('Invalid state for operation setAuthTag') as Error & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_STATE'
            throw err
        }
        if (typeof buffer !== 'string' && !Buffer.isBuffer(buffer) && !(buffer instanceof ArrayBuffer) && !ArrayBuffer.isView(buffer)) {
            const err = new TypeError(`The "buffer" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(buffer)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const ab = toArrayBuffer(buffer)
        this.nativeDecipher.setAuthTag(ab)
        return this
    }
}
