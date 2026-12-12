import { Buffer } from 'react-native-nitro-buffer'
import { formatReceived } from './utils'
import { Verify } from './Sign'

function spkacToDerBuffer(spkac: any): Buffer {
    if (
        typeof spkac !== 'string' &&
        !Buffer.isBuffer(spkac) &&
        !(spkac instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(spkac)
    ) {
        const err = new TypeError(
            `The "spkac" argument must be of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received ${formatReceived(spkac)}`
        ) as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
    const b64 = typeof spkac === 'string'
        ? spkac
        : Buffer.isBuffer(spkac)
            ? spkac.toString('utf8')
            : Buffer.from(
                spkac instanceof ArrayBuffer ? spkac : spkac.buffer,
                spkac instanceof ArrayBuffer ? 0 : spkac.byteOffset,
                spkac.byteLength
            ).toString('utf8')
    return Buffer.from(b64, 'base64')
}

interface Tlv {
    tag: number
    start: number
    headerLen: number
    len: number
    end: number
}

function readTlv(buf: Buffer, offset: number): Tlv | null {
    if (offset >= buf.length) return null
    const tag = buf[offset]
    if (offset + 1 >= buf.length) return null
    const lenByte = buf[offset + 1]
    let len = 0
    let headerLen = 2
    if ((lenByte & 0x80) === 0) {
        len = lenByte
    } else {
        const numBytes = lenByte & 0x7f
        if (numBytes === 0 || offset + 2 + numBytes > buf.length) return null
        headerLen = 2 + numBytes
        for (let i = 0; i < numBytes; i++) {
            len = (len << 8) | buf[offset + 2 + i]
        }
    }
    const end = offset + headerLen + len
    if (end > buf.length) return null
    return { tag, start: offset, headerLen, len, end }
}

function parseSpkac(der: Buffer): {
    pkacDer: Buffer
    spkiDer: Buffer
    challenge: Buffer
    algOidHex: string
    signature: Buffer
} | null {
    const outer = readTlv(der, 0)
    if (!outer || outer.tag !== 0x30) return null
    const pkac = readTlv(der, outer.start + outer.headerLen)
    if (!pkac || pkac.tag !== 0x30) return null
    const spki = readTlv(der, pkac.start + pkac.headerLen)
    if (!spki || spki.tag !== 0x30) return null
    const challenge = readTlv(der, spki.end)
    if (!challenge || challenge.tag !== 0x16) return null
    const sigAlg = readTlv(der, pkac.end)
    if (!sigAlg || sigAlg.tag !== 0x30) return null
    const oidTlv = readTlv(der, sigAlg.start + sigAlg.headerLen)
    if (!oidTlv || oidTlv.tag !== 0x06) return null
    const sigBit = readTlv(der, sigAlg.end)
    if (!sigBit || sigBit.tag !== 0x03 || sigBit.len < 1) return null

    return {
        pkacDer: der.subarray(pkac.start, pkac.end),
        spkiDer: der.subarray(spki.start, spki.end),
        challenge: Buffer.from(der.subarray(challenge.start + challenge.headerLen, challenge.end)),
        algOidHex: der.subarray(oidTlv.start + oidTlv.headerLen, oidTlv.end).toString('hex'),
        signature: der.subarray(sigBit.start + sigBit.headerLen + 1, sigBit.end),
    }
}

const OID_TO_HASH: Record<string, string> = {
    '2a864886f70d010104': 'md5',
    '2a864886f70d010105': 'sha1',
    '2a864886f70d01010b': 'sha256',
    '2a864886f70d01010c': 'sha384',
    '2a864886f70d01010d': 'sha512',
}

function spkiDerToPem(spkiDer: Buffer): string {
    const b64 = spkiDer.toString('base64')
    const lines = b64.match(/.{1,64}/g)?.join('\n') ?? b64
    return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n`
}

export class CertificateImpl {
    static exportChallenge(spkac: string | Buffer | ArrayBuffer): Buffer {
        const der = spkacToDerBuffer(spkac)
        const parsed = parseSpkac(der)
        return parsed ? parsed.challenge : Buffer.alloc(0)
    }

    static exportPublicKey(spkac: string | Buffer | ArrayBuffer): Buffer {
        const der = spkacToDerBuffer(spkac)
        const parsed = parseSpkac(der)
        if (!parsed) return Buffer.alloc(0)
        return Buffer.from(spkiDerToPem(parsed.spkiDer))
    }

    static verifySpkac(spkac: string | Buffer | ArrayBuffer): boolean {
        const der = spkacToDerBuffer(spkac)
        const parsed = parseSpkac(der)
        if (!parsed) return false
        const hashAlg = OID_TO_HASH[parsed.algOidHex]
        if (!hashAlg) return false
        try {
            const verifier = new Verify(hashAlg as any)
            verifier.update(parsed.pkacDer)
            return verifier.verify(spkiDerToPem(parsed.spkiDer), parsed.signature)
        } catch {
            return false
        }
    }

    exportChallenge(spkac: string | Buffer | ArrayBuffer): Buffer {
        return CertificateImpl.exportChallenge(spkac)
    }

    exportPublicKey(spkac: string | Buffer | ArrayBuffer): Buffer {
        return CertificateImpl.exportPublicKey(spkac)
    }

    verifySpkac(spkac: string | Buffer | ArrayBuffer): boolean {
        return CertificateImpl.verifySpkac(spkac)
    }
}

Object.defineProperty(CertificateImpl, 'name', { value: 'Certificate' })
export type Certificate = CertificateImpl
export const Certificate: typeof CertificateImpl = new Proxy(CertificateImpl, {
    apply(target, _thisArg, args) {
        return new (target as any)(...args)
    },
})
Certificate.prototype.constructor = Certificate
