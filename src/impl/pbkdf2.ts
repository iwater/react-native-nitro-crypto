import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { Hmac } from './Hmac'

function validatePbkdf2Params(
    password: any,
    salt: any,
    iterations: number,
    keylen: number,
    digest: string
): void {
    if (typeof digest !== 'string' || !digest) {
        const err = new TypeError(`The "digest" argument must be of type string. Received ${digest}`) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const dig = digest.toLowerCase()
    if (!['sha1', 'sha256', 'sha384', 'sha512', 'md5'].includes(dig)) {
        const err = new TypeError(`Invalid digest: ${digest}`) as TypeError & { code: string }
        err.code = 'ERR_CRYPTO_INVALID_DIGEST'
        throw err
    }
    if (typeof iterations !== 'number' || !Number.isInteger(iterations) || iterations < 1) {
        const err = new RangeError(`The value of "iterations" is out of range. It must be >= 1 && <= 2147483647. Received ${iterations}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    if (typeof keylen !== 'number' || !Number.isInteger(keylen) || keylen < 0) {
        const err = new RangeError(`The value of "keylen" is out of range. It must be >= 0 && <= 2147483647. Received ${keylen}`) as RangeError & { code: string }
        err.code = 'ERR_OUT_OF_RANGE'
        throw err
    }
    if (
        typeof password !== 'string' &&
        !Buffer.isBuffer(password) &&
        !(password instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(password)
    ) {
        const err = new TypeError('The "password" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    if (
        typeof salt !== 'string' &&
        !Buffer.isBuffer(salt) &&
        !(salt instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(salt)
    ) {
        const err = new TypeError('The "salt" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
}

export function pbkdf2Sync(
    password: string | Buffer | ArrayBuffer,
    salt: string | Buffer | ArrayBuffer,
    iterations: number,
    keylen: number,
    digest: string = 'sha1'
): Buffer {
    validatePbkdf2Params(password, salt, iterations, keylen, digest)
    if (keylen === 0) return Buffer.alloc(0)

    // Prepare buffers
    const pwdBuf = prepareBuffer(password)
    const saltBuf = prepareBuffer(salt)
    const dig = digest.toLowerCase()

    // Optimization: Use native implementation for supported algorithms
    if (dig === 'sha256') {
        const res = native.pbkdf2Sha256(pwdBuf, saltBuf, iterations, keylen)
        return Buffer.from(res)
    }

    // Polyfill using HMAC-based implementation (RFC 2898)
    // DK = T1 || T2 || ... || T(dklen/hlen)
    // Ti = F(P, S, c, i)
    // F(P, S, c, i) = U1 \xor U2 \xor ... \xor Uc
    // U1 = PRF(P, S || INT_32_BE(i))
    // U2 = PRF(P, U1)
    // ...
    // Uc = PRF(P, Uc-1)

    // Hash length map
    const hashLens: { [key: string]: number } = {
        'sha1': 20,
        'sha256': 32,
        'sha384': 48,
        'sha512': 64,
        'md5': 16
    }

    const hLen = hashLens[dig]
    if (!hLen) throw new Error(`Digest method not supported: ${digest}`)

    const numBlocks = Math.ceil(keylen / hLen)
    const dest = Buffer.alloc(keylen)

    const block = Buffer.alloc(4)
    for (let i = 1; i <= numBlocks; i++) {
        // U1
        block.writeUInt32BE(i, 0)

        const hmac = new Hmac(dig, pwdBuf)
        hmac.update(saltBuf)
        hmac.update(block)
        let U = hmac.digest() // this returns Buffer

        let T = U // Copy? buffer is new instance from digest()

        for (let j = 1; j < iterations; j++) {
            const hmacInner = new Hmac(dig, pwdBuf)
            hmacInner.update(U)
            U = hmacInner.digest()

            // T ^= U
            for (let k = 0; k < hLen; k++) {
                T[k] ^= U[k]
            }
        }

        // Copy T to dest
        const start = (i - 1) * hLen
        const end = Math.min(start + hLen, keylen)
        T.copy(dest, start, 0, end - start)
    }

    return dest
}

export function pbkdf2(
    password: string | Buffer | ArrayBuffer,
    salt: string | Buffer | ArrayBuffer,
    iterations: number,
    keylen: number,
    digest: string,
    callback: (err: Error | null, derivedKey: Buffer) => void
): void {
    if (typeof callback !== 'function') {
        const err = new TypeError('The "callback" argument must be of type function') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    validatePbkdf2Params(password, salt, iterations, keylen, digest)
    setTimeout(() => {
        try {
            const res = pbkdf2Sync(password, salt, iterations, keylen, digest)
            callback(null, res)
        } catch (e) {
            callback(e as Error, null as any)
        }
    }, 0)
}

function prepareBuffer(data: string | Buffer | ArrayBuffer): ArrayBuffer {
    if (typeof data === 'string') {
        const buf = Buffer.from(data, 'utf8')
        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    }
    if (Buffer.isBuffer(data)) {
        return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
    }
    return data
}
