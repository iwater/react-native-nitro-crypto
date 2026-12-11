import { Buffer } from 'react-native-nitro-buffer'
import { native } from '../native'
import { toArrayBuffer } from './utils'

function assertSpkacInput(spkac: any): void {
    if (
        typeof spkac !== 'string' &&
        !Buffer.isBuffer(spkac) &&
        !(spkac instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(spkac)
    ) {
        const err = new TypeError('The "spkac" argument must be of type string or an instance of Buffer, TypedArray, or DataView') as TypeError & { code: string }
        err.code = 'ERR_INVALID_ARG_TYPE'
        throw err
    }
}

export class Certificate {
    static exportChallenge(spkac: string | Buffer | ArrayBuffer): Buffer {
        assertSpkacInput(spkac)
        const ab = toArrayBuffer(spkac)
        const resultAb = native.certExportChallenge(ab)
        return Buffer.from(resultAb)
    }

    static exportPublicKey(spkac: string | Buffer | ArrayBuffer): Buffer {
        assertSpkacInput(spkac)
        const ab = toArrayBuffer(spkac)
        const resultAb = native.certExportPublicKey(ab)
        return Buffer.from(resultAb)
    }

    static verifySpkac(spkac: string | Buffer | ArrayBuffer): boolean {
        assertSpkacInput(spkac)
        const ab = toArrayBuffer(spkac)
        return native.certVerifySpkac(ab)
    }

    exportChallenge(spkac: string | Buffer | ArrayBuffer): Buffer {
        return Certificate.exportChallenge(spkac)
    }

    exportPublicKey(spkac: string | Buffer | ArrayBuffer): Buffer {
        return Certificate.exportPublicKey(spkac)
    }

    verifySpkac(spkac: string | Buffer | ArrayBuffer): boolean {
        return Certificate.verifySpkac(spkac)
    }
}
