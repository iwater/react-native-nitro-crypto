import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { toArrayBuffer, formatReceived } from './utils'
import { KeyObject, createPublicKey } from './KeyObject'
import type { HybridX509Certificate } from '../specs/NitroNodeCrypto.nitro'

const MONTH_INDEX: Record<string, number> = {
    Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
    Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
}

/**
 * Parse the Node.js / OpenSSL X509 validity format (`"Mon DD HH:MM:SS YYYY GMT"`),
 * also accepting ISO-8601 strings for backward compatibility.
 */
function parseNodeDate(value: string): Date {
    const nodeFormat = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$/.exec(value.trim())
    if (nodeFormat) {
        const month = MONTH_INDEX[nodeFormat[1]]
        if (month !== undefined) {
            return new Date(Date.UTC(
                Number(nodeFormat[6]),
                month,
                Number(nodeFormat[2]),
                Number(nodeFormat[3]),
                Number(nodeFormat[4]),
                Number(nodeFormat[5])
            ))
        }
    }
    return new Date(value)
}

/**
 * Internal symbol used by TLS/chain layers to attach the issuer X509Certificate.
 * Standalone `new X509Certificate(buf)` leaves `issuerCertificate` as `undefined`, matching Node.js.
 */
export const kSetIssuerCertificate = Symbol.for('nitro.crypto.x509.setIssuerCertificate')

/**
 * Standard X.509 signature algorithm OID -> OpenSSL/Node.js name mapping
 * (aligned with Node.js 24.9+ `x509.signatureAlgorithm`).
 */
const SIGNATURE_ALGORITHM_OID_MAP: Record<string, string> = {
    '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.113549.1.1.10': 'rsassaPss',
    '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
    '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
    '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.3.101.112': 'ED25519',
    '1.3.101.113': 'ED448',
    '1.2.840.10040.4.3': 'dsa-with-sha1',
    '2.16.840.1.101.3.4.3.1': 'dsa_with_SHA224',
    '2.16.840.1.101.3.4.3.2': 'dsa_with_SHA256',
    '2.16.840.1.101.3.4.3.3': 'dsa_with_SHA384',
    '2.16.840.1.101.3.4.3.4': 'dsa_with_SHA512',
    '2.16.840.1.101.3.4.3.9': 'ecdsa_with_SHA3-224',
    '2.16.840.1.101.3.4.3.10': 'ecdsa_with_SHA3-256',
    '2.16.840.1.101.3.4.3.11': 'ecdsa_with_SHA3-384',
    '2.16.840.1.101.3.4.3.12': 'ecdsa_with_SHA3-512',
    '2.16.840.1.101.3.4.3.13': 'RSA-SHA3-224',
    '2.16.840.1.101.3.4.3.14': 'RSA-SHA3-256',
    '2.16.840.1.101.3.4.3.15': 'RSA-SHA3-384',
    '2.16.840.1.101.3.4.3.16': 'RSA-SHA3-512',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
    '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
    '1.2.156.10197.1.501': 'SM2-SM3',
}

export class X509Certificate {
    private nativeX509: HybridX509Certificate
    private _issuerCertificate?: X509Certificate

    constructor(buffer: string | Buffer | ArrayBuffer) {
        let ab: ArrayBuffer
        if (typeof buffer === 'string' && buffer.includes('-----BEGIN CERTIFICATE-----')) {
            const body = buffer
                .replace(/\r/g, '')
                .replace(/-----BEGIN CERTIFICATE-----/g, '')
                .replace(/-----END CERTIFICATE-----/g, '')
                .replace(/\s+/g, '')
            ab = toArrayBuffer(Buffer.from(body, 'base64'))
        } else {
            ab = toArrayBuffer(buffer)
        }
        let parsed: HybridX509Certificate | null = null
        try {
            parsed = native.x509Parse(ab)
        } catch {
            const err = new Error('error:0480006C:PEM routines::no start line') as Error & { code: string }
            err.code = 'ERR_OSSL_PEM_NO_START_LINE'
            throw err
        }
        if (!parsed) {
            const err = new Error('error:0480006C:PEM routines::no start line') as Error & { code: string }
            err.code = 'ERR_OSSL_PEM_NO_START_LINE'
            throw err
        }
        this.nativeX509 = parsed
    }

    get fingerprint(): string {
        return this.nativeX509.getFingerprint('sha1')
    }

    get fingerprint256(): string {
        return this.nativeX509.getFingerprint('sha256')
    }

    get fingerprint512(): string {
        return this.nativeX509.getFingerprint('sha512')
    }

    get issuer(): string {
        return this.nativeX509.getIssuer()
    }

    /**
     * Returns the issuer certificate if linked (e.g. from a TLS certificate chain),
     * or `undefined` for standalone certificates (matching Node.js behavior).
     */
    get issuerCertificate(): X509Certificate | undefined {
        return this._issuerCertificate
    }

    /**
     * Internal hook for TLS/chain layers to link the issuer certificate.
     */
    [kSetIssuerCertificate](issuer?: X509Certificate): void {
        this._issuerCertificate = issuer
    }

    get subject(): string {
        return this.nativeX509.getSubject()
    }

    get serialNumber(): string {
        return this.nativeX509.getSerialNumber()
    }

    get validFrom(): string {
        return this.nativeX509.getValidFrom()
    }

    get validFromDate(): Date {
        return parseNodeDate(this.validFrom)
    }

    get validTo(): string {
        return this.nativeX509.getValidTo()
    }

    get validToDate(): Date {
        return parseNodeDate(this.validTo)
    }

    get signatureAlgorithmOid(): string {
        return this.nativeX509.getSignatureAlgorithmOid()
    }

    get signatureAlgorithm(): string | undefined {
        const oid = this.signatureAlgorithmOid
        if (!oid) return undefined
        return SIGNATURE_ALGORITHM_OID_MAP[oid]
    }

    get raw(): Buffer {
        return Buffer.from(this.nativeX509.getRaw())
    }

    toString(): string {
        return this.nativeX509.toPem()
    }

    toJSON(): string {
        return this.toString()
    }

    [Symbol.for('nodejs.util.inspect.custom')](depth: number, options: any): any {
        if (options.depth === null ? false : depth < 0) return this
        return `X509Certificate {\n  subject: '${this.subject}',\n  issuer: '${this.issuer}',\n  serialNumber: '${this.serialNumber}'\n}`
    }

    // ==================== New Properties ====================

    /**
     * Returns true if this is a CA certificate.
     */
    get ca(): boolean {
        return this.nativeX509.isCa()
    }

    /**
     * Returns the Subject Alternative Name extension as a comma-separated string.
     * Format: "DNS:example.com, DNS:*.example.com, IP Address:192.168.1.1"
     */
    get subjectAltName(): string | undefined {
        const san = this.nativeX509.getSubjectAltName()
        return san || undefined
    }

    /**
     * Returns the public key of this certificate as a KeyObject.
     */
    get publicKey(): KeyObject {
        const derData = this.nativeX509.getPublicKey()
        return createPublicKey({ key: Buffer.from(derData), format: 'der', type: 'spki' })
    }

    /**
     * Returns the key usage extension as an array of usage strings.
     */
    get keyUsage(): string[] {
        const usage = this.nativeX509.getKeyUsage()
        if (!usage) return []
        return usage.split(', ')
    }

    /**
     * Returns the Extended Key Usage extension as an array of OIDs.
     */
    get extKeyUsage(): string[] {
        const eku = this.nativeX509.getExtKeyUsage()
        if (!eku) return []
        return eku.split('\n')
    }

    /**
     * Returns the Authority Info Access extension info.
     * Returns multiline string currently from native.
     * Node.js returns multiline string.
     */
    get infoAccess(): string | undefined {
        const ia = this.nativeX509.getInfoAccess()
        return ia || undefined
    }

    /**
     * Returns a legacy object representation of the certificate.
     */
    toLegacyObject(): any {
        if (!(this instanceof X509Certificate)) {
            throw new TypeError("Cannot read properties of undefined (reading 'toLegacy')")
        }
        const pub = this.publicKey
        const pubkey = pub.export({ format: 'der', type: 'spki' }) as Buffer
        const details = pub.asymmetricKeyDetails as any
        const extra: Record<string, any> = {}
        if (details && typeof details.modulusLength === 'number') {
            extra.bits = details.modulusLength
            if (typeof details.publicExponent === 'bigint') {
                extra.exponent = '0x' + details.publicExponent.toString(16)
            }
            try {
                const jwk = pub.export({ format: 'jwk' }) as any
                if (jwk && jwk.n) {
                    extra.modulus = Buffer.from(jwk.n, 'base64url').toString('hex').toUpperCase()
                }
            } catch {}
        }
        return {
            subject: parseCertString(this.subject),
            issuer: parseCertString(this.issuer),
            subjectaltname: this.subjectAltName,
            infoAccess: parseInfoAccess(this.infoAccess),
            ca: this.ca,
            ...extra,
            pubkey,
            valid_from: this.validFrom,
            valid_to: this.validTo,
            fingerprint: this.fingerprint,
            fingerprint256: this.fingerprint256,
            fingerprint512: this.fingerprint512,
            ext_key_usage: this.extKeyUsage,
            serialNumber: this.serialNumber,
            raw: this.raw
        }
    }

    // ==================== Verification Methods ====================

    /**
     * Checks whether the certificate matches the given email address.
     * @param email The email address to check
     * @param options Optional options object with 'subject' property
     * @returns The email if it matches, undefined otherwise
     */
    checkEmail(email: string, options?: { subject?: 'default' | 'always' | 'never' }): string | undefined {
        if (typeof email !== 'string') {
            const err = new TypeError(`The "email" argument must be of type string. Received ${email === null ? 'null' : typeof email}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const checkSubject = options?.subject === 'always' || options?.subject === undefined || options?.subject === 'default'
        const result = this.nativeX509.checkEmail(email, checkSubject)
        return result || undefined
    }

    /**
     * Checks whether the certificate matches the given host name.
     * @param name The host name to check
     * @param options Optional options object
     * @returns The matching name if found, undefined otherwise
     */
    checkHost(name: string, options?: { subject?: 'default' | 'always' | 'never', wildcards?: boolean, partialWildcards?: boolean, multiLabelWildcards?: boolean, singleLabelSubdomains?: boolean }): string | undefined {
        if (typeof name !== 'string') {
            const err = new TypeError(`The "name" argument must be of type string. Received ${name === null ? 'null' : typeof name}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const wildcards = options?.wildcards !== false // default true
        const result = this.nativeX509.checkHost(name, wildcards)
        return result || undefined
    }

    /**
     * Checks whether the certificate matches the given IP address.
     * @param ip The IP address to check (IPv4 or IPv6)
     * @returns The IP if it matches, undefined otherwise
     */
    checkIP(ip: string): string | undefined {
        if (typeof ip !== 'string') {
            const err = new TypeError(`The "ip" argument must be of type string. Received ${ip === null ? 'null' : typeof ip}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const result = this.nativeX509.checkIP(ip)
        return result || undefined
    }

    /**
     * Verifies that this certificate was signed by the given public key.
     * @param publicKey The public key to verify against
     * @returns true if verification succeeds, false otherwise
     */
    verify(publicKey: KeyObject): boolean {
        if (!(publicKey instanceof KeyObject)) {
            const err = new TypeError(`The "pkey" argument must be an instance of KeyObject. Received ${formatReceived(publicKey)}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const keyDer = publicKey.export({ format: 'der', type: 'spki' }) as Buffer
        return this.nativeX509.verify(keyDer.buffer.slice(keyDer.byteOffset, keyDer.byteOffset + keyDer.byteLength))
    }

    /**
     * Checks whether this certificate was issued by the given certificate.
     * @param otherCert The potential issuer certificate
     * @returns true if this certificate was issued by otherCert
     */
    checkIssued(otherCert: X509Certificate): boolean {
        return this.nativeX509.checkIssued(otherCert.nativeX509)
    }

    /**
     * Checks whether the private key is consistent with this certificate's public key.
     * @param privateKey The private key to check
     * @returns true if the private key matches
     */
    checkPrivateKey(privateKey: KeyObject): boolean {
        if (!(privateKey instanceof KeyObject)) {
            const err = new TypeError(`The "pkey" argument must be an instance of KeyObject. Received ${privateKey === null ? 'null' : typeof privateKey}`) as TypeError & { code: string }
            err.code = 'ERR_INVALID_ARG_TYPE'
            throw err
        }
        const keyDer = privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer
        return this.nativeX509.checkPrivateKey(keyDer.buffer.slice(keyDer.byteOffset, keyDer.byteOffset + keyDer.byteLength))
    }
}

// ==================== X.509 Helpers ====================

function parseCertString(certString: string): Record<string, string> {
    const res: Record<string, string> = {}
    if (!certString) return res
    const parts = certString.split(/[,+\n]/).map(s => s.trim()).filter(s => s.length > 0)
    for (const part of parts) {
        const eq = part.indexOf('=')
        if (eq !== -1) {
            const key = part.substring(0, eq).trim()
            const val = part.substring(eq + 1).trim()
            res[key] = val
        }
    }
    return res
}

function parseInfoAccess(info?: string): Record<string, string[]> | undefined {
    if (!info) return undefined
    const lines = info.split('\n')
    const res: Record<string, string[]> = {}
    let currentMethod = ''

    for (const line of lines) {
        if (line.startsWith('Method: ')) {
            currentMethod = line.substring(8).trim()
        } else if (line.startsWith('Location: ')) {
            const location = line.substring(10).trim()
            let url = location
            if (url.startsWith('URI:')) url = url.substring(4)

            if (currentMethod) {
                if (!res[currentMethod]) res[currentMethod] = []
                res[currentMethod].push(url)
            }
        }
    }
    return Object.keys(res).length > 0 ? res : undefined
}
