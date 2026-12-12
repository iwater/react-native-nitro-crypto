import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { toArrayBuffer, formatReceived } from './utils'
import { KeyObject, createPublicKey } from './KeyObject'
import type { HybridX509Certificate } from '../specs/NitroNodeCrypto.nitro'

export class X509Certificate {
    private nativeX509: HybridX509Certificate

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
     * Returns the issuer certificate if available.
     * Currently returns undefined as we don't have a certificate store or chain validation in place to retrieve it.
     */
    get issuerCertificate(): X509Certificate | undefined {
        // TODO: Implement certificate store / chain resolution / AIA fetching
        return undefined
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

    get validTo(): string {
        return this.nativeX509.getValidTo()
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
