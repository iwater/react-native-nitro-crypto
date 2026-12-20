import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import type { HybridECDH } from '../specs/NitroNodeCrypto.nitro'
import { toArrayBuffer, formatReceived } from './utils'
import { KeyObject } from './KeyObject'

export class ECDHImpl {
    private nativeECDH: HybridECDH
    /** 构造时传入的曲线名 —— 只用于**报错信息**（让「这条曲线不支持某操作」可指名）。 */
    private curveName: string

    constructor(curveName: string) {
        if (typeof curveName !== 'string') {
            const err = new TypeError(`The "curve" argument must be of type string. Received ${curveName === null ? 'null' : typeof curveName}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const normalizedCurve = curveName.toLowerCase()
        const isMontgomeryCurve = normalizedCurve === 'x25519' || normalizedCurve === 'curve25519' || normalizedCurve === 'x448' || normalizedCurve === 'curve448'
        if (!isMontgomeryCurve && !native.listCurves().includes(curveName)) {
            const err = new TypeError('Invalid EC curve name') as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_INVALID_CURVE'
            throw err
        }
        this.curveName = curveName
        this.nativeECDH = native.createECDH(curveName)
    }

    generateKeys(encoding?: BufferEncoding, format?: 'compressed' | 'uncompressed'): Buffer | string {
        if (encoding !== undefined && encoding !== null && (encoding as any) !== 'buffer' && (typeof encoding !== 'string' || !Buffer.isEncoding(encoding))) {
            const err = new TypeError(`Unknown encoding: ${encoding}`) as TypeError & { code: string }
            err.code = 'ERR_UNKNOWN_ENCODING'
            throw err
        }
        this.nativeECDH.generateKeys()
        return this.getPublicKey(encoding, format)
    }

    computeSecret(otherPublicKey: string | Buffer | ArrayBuffer, inputEncoding?: BufferEncoding, outputEncoding?: BufferEncoding): Buffer | string {
        if (typeof otherPublicKey !== 'string' && !Buffer.isBuffer(otherPublicKey) && !(otherPublicKey instanceof ArrayBuffer) && !ArrayBuffer.isView(otherPublicKey)) {
            const err = new TypeError(`The "key" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(otherPublicKey)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const ab = toArrayBuffer(otherPublicKey, inputEncoding)
        const secretAb = this.nativeECDH.computeSecret(ab)
        const buf = Buffer.from(secretAb)
        return outputEncoding ? buf.toString(outputEncoding) : buf
    }

    getPrivateKey(encoding?: BufferEncoding): Buffer | string {
        if (encoding !== undefined && encoding !== null && (encoding as any) !== 'buffer' && (typeof encoding !== 'string' || !Buffer.isEncoding(encoding))) {
            const err = new Error('Failed to get ECDH private key') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
        try {
            const ab = this.nativeECDH.getPrivateKey()
            const buf = Buffer.from(ab)
            return encoding && (encoding as any) !== 'buffer' ? buf.toString(encoding) : buf
        } catch {
            const err = new Error('Failed to get ECDH private key') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
    }

    getPublicKey(encoding?: BufferEncoding, format?: 'compressed' | 'uncompressed'): Buffer | string {
        if (encoding !== undefined && encoding !== null && (encoding as any) !== 'buffer' && (typeof encoding !== 'string' || !Buffer.isEncoding(encoding))) {
            const err = new Error('Failed to get ECDH public key') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
        try {
            const compressed = format === 'compressed'
            const ab = this.nativeECDH.getPublicKey(compressed)
            const buf = Buffer.from(ab)
            return encoding && (encoding as any) !== 'buffer' ? buf.toString(encoding) : buf
        } catch {
            const err = new Error('Failed to get ECDH public key') as Error & { code: string }
            err.code = 'ERR_CRYPTO_OPERATION_FAILED'
            throw err
        }
    }

    setPrivateKey(privateKey: string | Buffer | ArrayBuffer, encoding?: BufferEncoding): this {
        if (typeof privateKey !== 'string' && !Buffer.isBuffer(privateKey) && !(privateKey instanceof ArrayBuffer) && !ArrayBuffer.isView(privateKey)) {
            const err = new TypeError(`The "key" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(privateKey)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        this.nativeECDH.setPrivateKey(toArrayBuffer(privateKey, encoding))
        return this
    }

    setPublicKey(publicKey: string | Buffer | ArrayBuffer, encoding?: BufferEncoding): this {
        if (typeof publicKey !== 'string' && !Buffer.isBuffer(publicKey) && !(publicKey instanceof ArrayBuffer) && !ArrayBuffer.isView(publicKey)) {
            const err = new TypeError(`The "key" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(publicKey)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const ab = toArrayBuffer(publicKey, encoding)
        if (!this.nativeECDH.setPublicKey(ab)) {
            throw new Error('Invalid public key')
        }
        return this
    }

    static convertKey(key: string | Buffer | KeyObject | ArrayBuffer, curve: string, inputEncoding?: BufferEncoding | 'compressed' | 'uncompressed', outputEncoding?: BufferEncoding, format?: 'compressed' | 'uncompressed' | 'hybrid'): Buffer | string {
        if (format !== undefined && format !== 'compressed' && format !== 'uncompressed' && format !== 'hybrid') {
            const err = new TypeError(`Invalid ECDH format: ${format}`) as TypeError & { code: string }
            err.code = 'ERR_CRYPTO_ECDH_INVALID_FORMAT'
            throw err
        }

        let keyBuf: Buffer
        if (typeof key === 'string') {
            keyBuf = Buffer.from(key, (inputEncoding === 'compressed' || inputEncoding === 'uncompressed') ? undefined : inputEncoding as BufferEncoding)
        } else if (Buffer.isBuffer(key) || key instanceof ArrayBuffer) {
            keyBuf = Buffer.from(key as any)
        } else {
            // KeyObject
            throw new Error('KeyObject not supported in convertKey yet')
        }

        const ecdh = new ECDH(curve)
        try {
            ecdh.setPublicKey(keyBuf)
            return ecdh.getPublicKey(outputEncoding, format as any) as Buffer | string
        } catch (e) {
            throw new Error('Failed to convert key: ' + e)
        }
    }
}

Object.defineProperty(ECDHImpl, 'name', { value: 'ECDH' })
export type ECDH = ECDHImpl
export const ECDH: typeof ECDHImpl = new Proxy(ECDHImpl, {
    apply(target, _thisArg, args) {
        return new (target as any)(...args)
    },
})
ECDH.prototype.constructor = ECDH
