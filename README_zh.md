# react-native-nitro-crypto

使用 [Nitro Modules](https://github.com/mrousavy/react-native-nitro) 和 Rust 为 React Native 实现的高性能 Node.js `crypto` & Web Crypto 库。

本库提供了一个高性能、跨平台的解决方案，包含了 Node.js `crypto` API 和标准 Web Crypto API 的实现，底层由原生 Rust 驱动。Node.js `crypto` 侧以 **Node.js 22 API 兼容** 为目标，绝大多数接口的参数与 Node.js 保持一致；同时额外提供来自更新 Node.js 版本的能力（如 Node.js 24.7+ 的 Argon2 / KEM、Node.js 24.9+ 的 X509 属性）以及自定义扩展。

## 🚀 为什么选择 Nitro Crypto?

在 React Native 生态系统中，`react-native-nitro-crypto` 通过结合现代架构与极致兼容性脱颖而出：

| 特性 | Nitro Crypto | Quick Crypto | Expo Crypto |
| :--- | :---: | :---: | :---: |
| **底层引擎** | **Nitro + Rust** | JSI + C++ | 原生 (Java/Swift) |
| **Node.js 22 API 兼容** | ✅ **接近完整** | ✅ 部分支持 | ❌ 极少覆盖 |
| **Web Crypto API** | ✅ **支持** | ❌ 部分支持 | ❌ 部分支持 |
| **后量子加密 (PQC)** | ✅ **支持**（扩展） | ❌ 不支持 | ❌ 不支持 |
| **运行性能** | 极高 (Nitro) | 高 (JSI) | 一般 |

## 特性

*   **⚡️ 极致性能**：利用 Nitro Modules 的超低开销，提供接近原生的执行速度。
*   **🔄 Node.js 22 API 兼容**：覆盖 Node.js 22 `crypto` 模块的大部分 API（Hash, HMAC, Cipher, Sign, DiffieHellman, KeyObject, X509 等），已实现接口的参数与 Node.js 对齐。完整状态与已知缺口请参阅 [实现覆盖率](./docs/implementation-coverage.md)。
*   **🌐 Web Crypto API**：支持标准 Web Crypto API (`crypto.subtle`)，开发体验与现代浏览器一致。
*   **🔐 后量子密码学 (PQC)**：以 Nitro 扩展形式提供 **ML-DSA (Dilithium)** 和 **ML-KEM (Kyber)** 等下一代算法。
*   **🦀 现代 Rust 后端**：基于内嵌在 `rust-bundle/` 中的内存安全、高性能 Rust 核心构建。
*   **📱 跨平台**：同时支持 iOS 和 Android。

## 安装

```bash
npm install react-native-nitro-crypto
# 或者
yarn add react-native-nitro-crypto
```

### 环境要求

- 需要安装并正确配置 `react-native-nitro-modules`（peer 依赖，版本 `>=0.35.0 <0.38`）。
- 运行时会自动安装 `react-native-nitro-buffer`（`>=0.0.14`）。
- iOS 最低部署版本为 iOS 15.1（若项目提供 `min_ios_version_supported` 则跟随该值）；同时支持 Android。

## 使用方法

### Node.js Crypto API

您可以将 `react-native-nitro-crypto` 作为 polyfill 引入，或者直接使用它。

```typescript
import crypto from 'react-native-nitro-crypto';

// 哈希 (SHA-256, BLAKE3, RIPEMD 等)
const hash = crypto.createHash('sha256');
hash.update('Hello World');
console.log(hash.digest('hex'));

const blake3Hash = crypto.createHash('blake3');
blake3Hash.update('Hello BLAKE3');
console.log(blake3Hash.digest('hex'));

// HMAC
const hmac = crypto.createHmac('sha256', 'secret-key');
hmac.update('data to sign');
console.log(hmac.digest('hex'));

// 随机字节
const random = crypto.randomBytes(16);
console.log(random.toString('hex'));

// ECDH 与临时签名 (Nitro 扩展)
const ecdh = crypto.createECDH('secp256r1');
ecdh.generateKeys();
const data = new TextEncoder().encode('handshake data');
const signature = ecdh.sign(data.buffer);
console.log(new Uint8Array(signature));
```

### Web Crypto API

Web Crypto API 可通过 `crypto.subtle` 或 `crypto.webcrypto.subtle` 访问。

```typescript
import { webcrypto } from 'react-native-nitro-crypto';

async function signMessage() {
  const keyPair = await webcrypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    true,
    ["sign", "verify"]
  );

  const data = new TextEncoder().encode("Hello World");
  const signature = await webcrypto.subtle.sign(
    {
      name: "ECDSA",
      hash: { name: "SHA-256" },
    },
    keyPair.privateKey,
    data
  );

  console.log(new Uint8Array(signature));
}
```

## 支持的算法

本库支持广泛的算法，包括：

*   **哈希 (Hashes)**：SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, MD5, MD5-SHA1, SHA3-224/256/384/512, SHAKE128/256, cSHAKE128/256, RIPEMD-128/160/320, BLAKE2b-512, BLAKE2s-256, SM3。
*   **HMAC**：支持所有哈希算法。
*   **对称加密 (Symmetric)**：AES (CBC, CTR, GCM, ECB, CCM, CFB, OFB, XTS, KW, OCB), ChaCha20-Poly1305。
*   **非对称加密 (Asymmetric)**：RSA (OAEP, PSS, PKCS#1 v1.5), ECDSA, ECDH。
*   **曲线 (Curves)**：P-256, P-384, P-521, secp256k1；Ed25519, Ed448, X25519, X448。
*   **密钥派生 (KDF)**：PBKDF2, HKDF, Scrypt, Argon2（支持 Node.js 24.7+ 签名并保留旧扩展签名兼容）。
*   **密钥封装 (KEM)**：`crypto.encapsulate()` / `crypto.decapsulate()`（Node.js 24.7+，支持 ML-KEM-512/768/1024、DHKEM X25519/X448/P-256/P-384/P-521、RSA RSASVE）。
*   **Nitro 扩展（超出 Node.js 22）**：BLAKE3 哈希、ML-DSA (44/65/87)、ML-KEM (512/768/1024)、`ECDH.sign()`、`crypto.aesKwWrap()`/`aesKwUnwrap()`、`crypto.aeadEncrypt()`/`aeadDecrypt()`。

有关已实现 API、算法矩阵和已知缺口的详细列表，请参阅 [实现覆盖率](./docs/implementation-coverage.md)。

## 已知缺口

以下与 OpenSSL 强绑定的 Node.js API 在纯 Rust + React Native 架构下无法做底层实现（详情见 [实现覆盖率](./docs/implementation-coverage.md)）：

- `crypto.secureHeapUsed()` 为返回全零对象的存根（Node.js 底层依赖 OpenSSL `--secure-heap` 内存池，未启用时默认也返回全零）。
- `crypto.setEngine()` 仅接受 `'dynamic'`（并校验 `flags` 类型），其余引擎抛出 `ERR_CRYPTO_ENGINE_UNKNOWN`（OpenSSL 3 已废弃 `ENGINE` API，移动端也无法动态加载 OpenSSL 引擎库）。
- `x509.issuerCertificate` 在独立调用 `new X509Certificate(buf)` 时返回 `undefined`（与 Node.js 一致）；TLS 证书链场景可通过内部符号 `kSetIssuerCertificate` 挂载父证书。

## 开发

原生 Rust 核心位于 `rust-bundle/`。

```bash
npm run build          # 重新生成 Nitrogen 绑定并编译 TypeScript
npm run test:rust      # 运行 Rust 单元与集成测试
npm run gen-constants  # 使用 Node.js 22 参照运行时重新生成 src/impl/constants.ts
```

预编译原生库可使用 `rust-bundle/build_all.sh` 重新构建，并通过 `npm run copy-clib` 复制到发布目录。

## 许可证

ISC
