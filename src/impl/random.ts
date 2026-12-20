import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { prepareBuffer, toArrayBuffer, formatReceived } from './utils'

export function randomBytes(size: number): Buffer
export function randomBytes(size: number, callback: (err: Error | null, buf: Buffer) => void): void
export function randomBytes(size: number, callback?: (err: Error | null, buf: Buffer) => void): Buffer | void {
    if (callback !== undefined && typeof callback !== 'function') {
        const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(callback)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (typeof size !== 'number' || Number.isNaN(size)) {
        const err = new TypeError(`The "size" argument must be of type number. Received ${formatReceived(size)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(size) || size < 0 || size > 2147483647) {
        const err = new RangeError(`The value of "size" is out of range. It must be >= 0 && <= 2147483647. Received ${size}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    const ab = native.randomBytes(size)
    const buf = Buffer.from(ab)
    if (callback) {
        setTimeout(() => callback(null, buf), 0)
        return
    }
    return buf
}

const INTEGER_TYPED_ARRAY_TAGS = new Set([
    'Int8Array',
    'Uint8Array',
    'Uint8ClampedArray',
    'Int16Array',
    'Uint16Array',
    'Int32Array',
    'Uint32Array',
    'BigInt64Array',
    'BigUint64Array'
])

function isIntegerTypedArray(arr: any): arr is ArrayBufferView {
    if (!arr || !ArrayBuffer.isView(arr)) {
        return false
    }
    const tag = Object.prototype.toString.call(arr).slice(8, -1)
    return INTEGER_TYPED_ARRAY_TAGS.has(tag)
}

function createDOMException(message: string, name: string): Error {
    const code = name === 'TypeMismatchError' ? 17 : name === 'QuotaExceededError' ? 22 : 0
    if (typeof globalThis.DOMException === 'function') {
        try {
            const ex = new globalThis.DOMException(message, name) as Error & { code: number }
            if (!ex.code && code) {
                try {
                    Object.defineProperty(ex, 'code', { value: code, configurable: true })
                } catch {
                    // ignore
                }
            }
            return ex
        } catch {
            // fallback
        }
    }
    const err = new Error(message) as Error & { code: number }
    err.name = name
    err.code = code
    return err
}

function validateRandomFillArgs(buffer: unknown, offset: unknown, size?: unknown): { totalByteLength: number; off: number; sz: number } {
    if (!Buffer.isBuffer(buffer) && !(buffer instanceof ArrayBuffer) && !ArrayBuffer.isView(buffer)) {
        const err = new TypeError(`The "buf" argument must be an instance of ArrayBuffer or ArrayBufferView. Received ${formatReceived(buffer)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const totalByteLength = buffer.byteLength
    if (typeof offset !== 'number' || Number.isNaN(offset)) {
        const err = new TypeError(`The "offset" argument must be of type number. Received ${formatReceived(offset)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(offset) || offset < 0 || offset > totalByteLength) {
        const err = new RangeError(`The value of "offset" is out of range. It must be >= 0 && <= ${totalByteLength}. Received ${offset}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    const sz = size === undefined ? (totalByteLength - offset) : size
    if (typeof sz !== 'number' || Number.isNaN(sz)) {
        const err = new TypeError(`The "size" argument must be of type number. Received ${formatReceived(sz)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(sz) || sz < 0) {
        const err = new RangeError(`The value of "size" is out of range. It must be >= 0 && <= ${totalByteLength}. Received ${sz}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    if (offset + sz > totalByteLength) {
        const err = new RangeError(`The value of "size + offset" is out of range. It must be <= ${totalByteLength}. Received ${offset + sz}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    return { totalByteLength, off: offset, sz }
}

export function randomFillSync<T extends Buffer | ArrayBuffer | ArrayBufferView>(
    buffer: T,
    offset = 0,
    size?: number
): T {
    const { sz } = validateRandomFillArgs(buffer, offset, size)
    if (sz === 0) {
        return buffer
    }

    const rand = native.randomBytes(sz)
    const randBytes = new Uint8Array(rand)

    if (Buffer.isBuffer(buffer)) {
        const buf = Buffer.from(rand)
        buf.copy(buffer, offset)
        return buffer
    } else if (ArrayBuffer.isView(buffer)) {
        new Uint8Array(buffer.buffer, buffer.byteOffset + offset, sz).set(randBytes)
        return buffer
    } else {
        new Uint8Array(buffer, offset, sz).set(randBytes)
        return buffer
    }
}

export function randomFill<T extends Buffer | ArrayBuffer | ArrayBufferView>(
    buffer: T,
    offsetOrCallback?: number | ((err: Error | null, buf: T) => void),
    sizeOrCallback?: number | ((err: Error | null, buf: T) => void),
    callback?: (err: Error | null, buf: T) => void
): void {
    let off = 0
    let sz: number | undefined
    let cb: ((err: Error | null, buf: T) => void) | undefined

    if (typeof offsetOrCallback === 'function') {
        cb = offsetOrCallback
    } else {
        off = offsetOrCallback ?? 0
        if (typeof sizeOrCallback === 'function') {
            cb = sizeOrCallback
        } else {
            sz = sizeOrCallback
            cb = callback
        }
    }

    if (typeof cb !== 'function') {
        const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(cb)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }

    validateRandomFillArgs(buffer, off, sz)

    setTimeout(() => {
        try {
            randomFillSync(buffer, off, sz)
            cb!(null, buffer)
        } catch (err: any) {
            cb!(err, buffer)
        }
    }, 0)
}

export function randomInt(max: number): number
export function randomInt(min: number, max: number): number
export function randomInt(max: number, callback: (err: Error | null, value: number) => void): void
export function randomInt(min: number, max: number, callback: (err: Error | null, value: number) => void): void
export function randomInt(minOrMax: number, maxOrCallback?: number | ((err: Error | null, value: number) => void), callback?: (err: Error | null, value: number) => void): void | number {
    let min = 0
    let max = minOrMax
    let cb: ((err: Error | null, value: number) => void) | undefined

    if (typeof maxOrCallback === 'function') {
        cb = maxOrCallback
        min = 0
        max = minOrMax
    } else if (maxOrCallback !== undefined) {
        min = minOrMax
        max = maxOrCallback as number
        cb = callback
    }

    if (!Number.isSafeInteger(min)) {
        const err = new TypeError(`The "min" argument must be a safe integer. Received ${formatReceived(min)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isSafeInteger(max)) {
        const err = new TypeError(`The "max" argument must be a safe integer. Received ${formatReceived(max)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }

    const range = max - min
    if (range <= 0) {
        const err = new RangeError(`The value of "max" is out of range. It must be greater than the value of "min" (${min}). Received ${max}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    // Sync implementation:
    const randBuf = native.randomBytes(4) // 32-bit int
    const randVal = new Uint32Array(randBuf)[0]
    const val = min + (randVal % range)

    if (cb) {
        setTimeout(() => cb!(null, val), 0)
        return
    }
    return val
}

export function getRandomValues<T extends ArrayBufferView>(array: T): T {
    if (!isIntegerTypedArray(array)) {
        throw createDOMException('The data argument must be an integer-type TypedArray', 'TypeMismatchError')
    }
    if (array.byteLength > 65536) {
        throw createDOMException('The requested length exceeds 65,536 bytes', 'QuotaExceededError')
    }
    return randomFillSync(array)
}

export function randomUUID(options?: { disableEntropyCache?: boolean }): string {
    if (options !== undefined) {
        if (options === null || typeof options !== 'object') {
            const err = new TypeError(`The "options" argument must be of type object. Received ${formatReceived(options)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        if (options.disableEntropyCache !== undefined && typeof options.disableEntropyCache !== 'boolean') {
            const err = new TypeError(`The "options.disableEntropyCache" property must be of type boolean. Received type ${typeof options.disableEntropyCache} ('${options.disableEntropyCache}')`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
    }
    const buf = native.randomBytes(16)
    const bytes = new Uint8Array(buf)

    // Set version to 4 (0100xxxx)
    bytes[6] = (bytes[6] & 0x0f) | 0x40
    // Set variant to 10xxxxxx
    bytes[8] = (bytes[8] & 0x3f) | 0x80

    const hex = Buffer.from(bytes).toString('hex')
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

export function secureHeapUsed(): { total: number; min: number; used: number; utilization: number } {
    return { total: 0, min: 0, used: 0, utilization: 0 }
}

export function pbkdf2Sync(password: string | Buffer | ArrayBuffer, salt: string | Buffer | ArrayBuffer, iterations: number, keylen: number, digest: string): Buffer {
    if (digest !== 'sha256') {
        // Native only supports sha256 for now as per specs `pbkdf2Sha256`
        // Wait, spec only has `pbkdf2Sha256`.
        // If user wants other digests, we might fail or polyfill?
        // Node defaults to sha1 if not specified but standard now suggests sha256.
        // For now, only support sha256 via native, throw otherwise?
        // Or implement generic pbkdf2 in JS using Hmac?
        // Let's assume sha256 for now or throw.
        throw new Error(`pbkdf2Sync: only sha256 is supported natively. Requested: ${digest}`)
    }
    const passAb = toArrayBuffer(password)
    const saltAb = toArrayBuffer(salt)
    const res = native.pbkdf2Sha256(passAb, saltAb, iterations, keylen)
    return Buffer.from(res)
}

function validateScryptParams(keylen: number, options?: { N?: number, r?: number, p?: number, cost?: number, blockSize?: number, parallelization?: number, maxmem?: number }): { N: number, r: number, p: number } {
    if (typeof keylen !== 'number' || Number.isNaN(keylen)) {
        const err = new TypeError(`The "keylen" argument must be of type number. Received ${formatReceived(keylen)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(keylen) || keylen < 0) {
        const err = new RangeError(`The value of "keylen" is out of range. It must be >= 0 && <= 2147483647. Received ${keylen}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    const N = options?.N ?? options?.cost ?? 16384
    const r = options?.r ?? options?.blockSize ?? 8
    const p = options?.p ?? options?.parallelization ?? 1
    const maxmem = options?.maxmem ?? 32 * 1024 * 1024
    if (
        typeof N !== 'number' || N <= 1 || (N & (N - 1)) !== 0 ||
        typeof r !== 'number' || r <= 0 ||
        typeof p !== 'number' || p <= 0 ||
        128 * N * r > maxmem
    ) {
        const err = new RangeError('Invalid scrypt params') as RangeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_SCRYPT_PARAMS'
        throw err
    }
    return { N, r, p }
}

export function scryptSync(password: string | Buffer | ArrayBuffer, salt: string | Buffer | ArrayBuffer, keylen: number, options?: { N?: number, r?: number, p?: number, maxmem?: number }): Buffer {
    const { N, r, p } = validateScryptParams(keylen, options)
    if (keylen === 0) return Buffer.alloc(0)
    const passBuf = prepareBuffer(password)
    const saltBuf = prepareBuffer(salt)

    return Buffer.from(native.scrypt(passBuf, saltBuf, N, r, p, keylen))
}

export function scrypt(password: string | Buffer | ArrayBuffer, salt: string | Buffer | ArrayBuffer, keylen: number, options?: any, callback?: (err: Error | null, key: Buffer) => void): void {
    let opts = options
    let cb = callback
    if (typeof options === 'function') {
        cb = options
        opts = {}
    }
    if (typeof cb !== 'function') {
        const err = new TypeError('The "callback" argument must be of type function') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    validateScryptParams(keylen, opts)

    setTimeout(() => {
        try {
            const res = scryptSync(password, salt, keylen, opts)
            cb!(null, res)
        } catch (err: any) {
            cb!(err, null as any)
        }
    }, 0)
}

export type Argon2Algorithm = 'argon2d' | 'argon2i' | 'argon2id'

export interface Argon2Parameters {
    message: string | Buffer | ArrayBuffer | ArrayBufferView
    nonce: string | Buffer | ArrayBuffer | ArrayBufferView
    parallelism: number
    tagLength: number
    memory: number
    passes: number
    secret?: string | Buffer | ArrayBuffer | ArrayBufferView
    associatedData?: string | Buffer | ArrayBuffer | ArrayBufferView
}

export interface LegacyArgon2Options {
    type?: number // 0=Argon2d, 1=Argon2i, 2=Argon2id (default)
    version?: number // 0=0x10, 1=0x13 (default)
    hashLength?: number // default 32
    timeCost?: number // iterations, default 3
    memoryCost?: number // memory in KiB, default 65536
    parallelism?: number // default 4
}

function isBinaryInput(val: unknown): val is string | Buffer | ArrayBuffer | ArrayBufferView {
    return (
        typeof val === 'string' ||
        Buffer.isBuffer(val) ||
        val instanceof ArrayBuffer ||
        ArrayBuffer.isView(val)
    )
}

function isNodeArgon2Signature(arg1: unknown, arg2: unknown): boolean {
    return typeof arg1 === 'string' && arg2 !== null && typeof arg2 === 'object' && !isBinaryInput(arg2)
}

function validateNodeArgon2(algorithm: unknown, parameters: any): {
    type: number
    messageAb: ArrayBuffer
    nonceAb: ArrayBuffer
    secretAb: ArrayBuffer | null
    adAb: ArrayBuffer | null
    passes: number
    memory: number
    parallelism: number
    tagLength: number
} {
    if (algorithm !== 'argon2d' && algorithm !== 'argon2i' && algorithm !== 'argon2id') {
        const err = new TypeError(`The argument 'algorithm' must be one of: 'argon2d', 'argon2i', 'argon2id'. Received ${formatReceived(algorithm)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_VALUE'
        throw err
    }
    if (!parameters || typeof parameters !== 'object') {
        const err = new TypeError(`The "parameters" argument must be of type object. Received ${formatReceived(parameters)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!isBinaryInput(parameters.message)) {
        const err = new TypeError(`The "parameters.message" property must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(parameters.message)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!isBinaryInput(parameters.nonce)) {
        const err = new TypeError(`The "parameters.nonce" property must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(parameters.nonce)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }

    const messageAb = prepareBuffer(parameters.message)
    const nonceAb = prepareBuffer(parameters.nonce)
    if (nonceAb.byteLength < 8 || nonceAb.byteLength > 0xffffffff) {
        const err = new RangeError(`The value of "parameters.nonce.byteLength" is out of range. It must be >= 8 && <= 4294967295. Received ${nonceAb.byteLength}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    const { parallelism, tagLength, memory, passes, secret, associatedData } = parameters
    if (typeof parallelism !== 'number' || Number.isNaN(parallelism)) {
        const err = new TypeError(`The "parameters.parallelism" property must be of type number. Received ${formatReceived(parallelism)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(parallelism) || parallelism < 1 || parallelism > 0xffffff) {
        const err = new RangeError(`The value of "parameters.parallelism" is out of range. It must be >= 1 && <= 16777215. Received ${parallelism}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    if (typeof tagLength !== 'number' || Number.isNaN(tagLength)) {
        const err = new TypeError(`The "parameters.tagLength" property must be of type number. Received ${formatReceived(tagLength)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(tagLength) || tagLength < 4 || tagLength > 0xffffffff) {
        const err = new RangeError(`The value of "parameters.tagLength" is out of range. It must be >= 4 && <= 4294967295. Received ${tagLength}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    if (typeof memory !== 'number' || Number.isNaN(memory)) {
        const err = new TypeError(`The "parameters.memory" property must be of type number. Received ${formatReceived(memory)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(memory) || memory < 8 * parallelism || memory > 0xffffffff) {
        const err = new RangeError(`The value of "parameters.memory" is out of range. It must be >= ${8 * parallelism} && <= 4294967295. Received ${memory}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    if (typeof passes !== 'number' || Number.isNaN(passes)) {
        const err = new TypeError(`The "parameters.passes" property must be of type number. Received ${formatReceived(passes)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(passes) || passes < 1 || passes > 0xffffffff) {
        const err = new RangeError(`The value of "parameters.passes" is out of range. It must be >= 1 && <= 4294967295. Received ${passes}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }

    let secretAb: ArrayBuffer | null = null
    if (secret !== undefined) {
        if (!isBinaryInput(secret)) {
            const err = new TypeError(`The "parameters.secret" property must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(secret)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        secretAb = prepareBuffer(secret)
    }

    let adAb: ArrayBuffer | null = null
    if (associatedData !== undefined) {
        if (!isBinaryInput(associatedData)) {
            const err = new TypeError(`The "parameters.associatedData" property must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(associatedData)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        adAb = prepareBuffer(associatedData)
    }

    const type = algorithm === 'argon2d' ? 0 : algorithm === 'argon2i' ? 1 : 2
    return { type, messageAb, nonceAb, secretAb, adAb, passes, memory, parallelism, tagLength }
}

export function argon2Sync(algorithm: Argon2Algorithm, parameters: Argon2Parameters): Buffer
export function argon2Sync(password: string | Buffer | ArrayBuffer | ArrayBufferView, salt: string | Buffer | ArrayBuffer | ArrayBufferView, options?: LegacyArgon2Options): Buffer
export function argon2Sync(
    arg1: Argon2Algorithm | string | Buffer | ArrayBuffer | ArrayBufferView,
    arg2: Argon2Parameters | string | Buffer | ArrayBuffer | ArrayBufferView,
    options?: LegacyArgon2Options
): Buffer {
    if (isNodeArgon2Signature(arg1, arg2)) {
        const { type, messageAb, nonceAb, secretAb, adAb, passes, memory, parallelism, tagLength } = validateNodeArgon2(arg1, arg2)
        const hasExt = (secretAb !== null && secretAb.byteLength > 0) || (adAb !== null && adAb.byteLength > 0)
        const resultAb = hasExt
            ? native.argon2Ex(
                messageAb,
                nonceAb,
                secretAb ?? new ArrayBuffer(0),
                adAb ?? new ArrayBuffer(0),
                passes,
                memory,
                parallelism,
                tagLength,
                type,
                1
            )
            : native.argon2(messageAb, nonceAb, passes, memory, parallelism, tagLength, type, 1)
        return Buffer.from(resultAb)
    }

    // Legacy Nitro extension signature: (password, salt, options?)
    const passAb = toArrayBuffer(arg1 as any)
    const saltAb = toArrayBuffer(arg2 as any)
    const type = options?.type ?? 2
    const version = options?.version ?? 1
    const hashLength = options?.hashLength ?? 32
    const iterations = options?.timeCost ?? 3
    const memoryCost = options?.memoryCost ?? 65536
    const parallelism = options?.parallelism ?? 4

    const resultAb = native.argon2(passAb, saltAb, iterations, memoryCost, parallelism, hashLength, type, version)
    return Buffer.from(resultAb)
}

export function argon2(algorithm: Argon2Algorithm, parameters: Argon2Parameters, callback: (err: Error | null, derivedKey: Buffer) => void): void
export function argon2(password: string | Buffer | ArrayBuffer | ArrayBufferView, salt: string | Buffer | ArrayBuffer | ArrayBufferView, options: LegacyArgon2Options | ((err: Error | null, key: Buffer) => void), callback?: (err: Error | null, key: Buffer) => void): void
export function argon2(
    arg1: Argon2Algorithm | string | Buffer | ArrayBuffer | ArrayBufferView,
    arg2: Argon2Parameters | string | Buffer | ArrayBuffer | ArrayBufferView,
    arg3?: any,
    arg4?: (err: Error | null, key: Buffer) => void
): void {
    if (isNodeArgon2Signature(arg1, arg2)) {
        if (typeof arg3 !== 'function') {
            const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(arg3)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        // Validate synchronously like Node.js
        validateNodeArgon2(arg1, arg2)
        setTimeout(() => {
            try {
                const res = argon2Sync(arg1 as Argon2Algorithm, arg2 as Argon2Parameters)
                arg3(null, res)
            } catch (err: any) {
                arg3(err, null as any)
            }
        }, 0)
        return
    }

    // Legacy Nitro extension signature: (password, salt, options?, callback?)
    let opts = arg3
    let cb = arg4
    if (typeof arg3 === 'function') {
        cb = arg3
        opts = {}
    }

    setTimeout(() => {
        try {
            const res = argon2Sync(arg1 as any, arg2 as any, opts)
            if (cb) cb(null, res)
        } catch (err: any) {
            if (cb) cb(err, null as any)
        }
    }, 0)
}

function validatePrimeSize(size: any): number {
    if (typeof size !== 'number' || Number.isNaN(size)) {
        const err = new TypeError(`The "size" argument must be of type number. Received ${typeof size === 'string' ? `type string ('${size}')` : size}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (!Number.isInteger(size) || size <= 0) {
        const err = new RangeError(`The value of "size" is out of range. It must be > 0. Received ${size}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    return size
}

export function generatePrimeSync(size: number, options?: { bigint?: boolean }): ArrayBuffer | bigint {
    validatePrimeSize(size)
    const ab = native.generatePrimeSync(size)
    if (options?.bigint) {
        const buf = Buffer.from(ab)
        return BigInt('0x' + buf.toString('hex'))
    }
    return ab
}

export function checkPrimeSync(candidate: Buffer | ArrayBuffer | bigint): boolean {
    let ab: ArrayBuffer
    if (typeof candidate === 'bigint') {
        if (candidate < 0n) {
            const err = new RangeError(`The value of "candidate" is out of range. It must be >= 0. Received ${candidate}`) as RangeError & { code: string }
            err.code = 'ERR_OUT_OF_RANGE'
            throw err
        }
        const hex = candidate.toString(16)
        ab = Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex').buffer as ArrayBuffer
    } else if (Buffer.isBuffer(candidate) || candidate instanceof ArrayBuffer || ArrayBuffer.isView(candidate)) {
        ab = toArrayBuffer(candidate)
    } else {
        const err = new TypeError(`The "candidate" argument must be of type bigint or an instance of ArrayBuffer, TypedArray, Buffer, or DataView. Received ${formatReceived(candidate)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    return native.checkPrimeSync(ab)
}

export function generatePrime(size: number, options: { bigint?: boolean } | ((err: Error | null, prime: ArrayBuffer | bigint) => void) | undefined, callback?: (err: Error | null, prime: ArrayBuffer | bigint) => void): void {
    let opts: { bigint?: boolean } | undefined
    let cb: ((err: Error | null, prime: ArrayBuffer | bigint) => void) | undefined
    if (typeof options === 'function') {
        cb = options
        opts = undefined
    } else {
        opts = options
        cb = callback
    }
    if (typeof cb !== 'function') {
        const err = new TypeError('The "callback" argument must be of type function') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    validatePrimeSize(size)
    try {
        const result = generatePrimeSync(size, opts)
        setTimeout(() => cb!(null, result), 0)
    } catch (err) {
        setTimeout(() => cb!(err as Error, new ArrayBuffer(0)), 0)
    }
}

export function checkPrime(candidate: Buffer | ArrayBuffer | bigint, options: object | ((err: Error | null, result: boolean) => void) | undefined, callback?: (err: Error | null, result: boolean) => void): void {
    const cb = typeof options === 'function' ? options : callback
    if (typeof cb !== 'function') {
        const err = new TypeError(`The "callback" argument must be of type function. Received ${formatReceived(cb)}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const result = checkPrimeSync(candidate)
    setTimeout(() => cb(null, result), 0)
}
