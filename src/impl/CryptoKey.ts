import { Buffer } from 'react-native-nitro-buffer'
import { KeyObject } from './KeyObject'

export type BufferSource = ArrayBuffer | ArrayBufferView

function normalizeKeyAlgorithm(algorithm: any, raw?: Buffer): any {
    if (typeof algorithm === 'string') {
        return { name: algorithm }
    }
    if (!algorithm || typeof algorithm !== 'object') {
        return algorithm
    }
    const normalized: any = { ...algorithm }
    if (typeof normalized.hash === 'string') {
        normalized.hash = { name: normalized.hash.toUpperCase() }
    } else if (normalized.hash && typeof normalized.hash === 'object' && typeof normalized.hash.name === 'string') {
        normalized.hash = { ...normalized.hash, name: normalized.hash.name.toUpperCase() }
    }
    if (typeof normalized.name === 'string' && normalized.name.toUpperCase() === 'HMAC') {
        normalized.name = 'HMAC'
        if (normalized.length === undefined && raw) {
            normalized.length = raw.byteLength * 8
        }
    }
    return normalized
}

export class CryptoKey {
    type: 'secret' | 'private' | 'public'
    extractable: boolean
    algorithm: any
    usages: string[]
    _keyObject: KeyObject
    _raw?: Buffer

    constructor(keyObject: KeyObject, algorithm: any, extractable: boolean, usages: string[], raw?: Buffer) {
        if (!(keyObject instanceof KeyObject)) {
            throw new TypeError('Illegal constructor')
        }
        this.type = keyObject.type
        this.extractable = extractable
        this.algorithm = normalizeKeyAlgorithm(algorithm, raw)
        this.usages = usages
        this._keyObject = keyObject
        this._raw = raw
    }

    [Symbol.for('nodejs.util.inspect.custom')](_depth: any, _options: any) {
        if (this === null || typeof this !== 'object') {
            throw new TypeError('Invalid receiver')
        }
        const t = (this as CryptoKey).type
        const e = (this as CryptoKey).extractable
        const a = (this as CryptoKey).algorithm
        const u = (this as CryptoKey).usages
        return `CryptoKey {\n  type: ${t},\n  extractable: ${e},\n  algorithm: ${a},\n  usages: ${u}\n}`
    }
}
