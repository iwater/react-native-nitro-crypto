#include "HybridNodeCrypto.hpp"
#include <cstdio>
#include <iostream>
#include <vector>

extern "C" {
#include "rn_node_crypto.h"
size_t rn_crypto_ecdh_sign(const ::ECDH* ecdh, const uint8_t* data, size_t data_len, uint8_t* out);
}

namespace margelo::nitro::node_crypto {

namespace {
size_t expectedAesKeyLength(const std::string &algorithm) {
  // ⚠️ XTS 的 key 是 **2×**（两个 AES key 拼在一起）—— 实测 node：
  //    `aes-128-xts` keyLength 32、`aes-256-xts` keyLength 64。
  //    按名字里的位数直接推会**误拒**合法的 XTS 调用。
  // ⚠️ 这段逻辑在 JS 侧（`src/impl/Cipheriv.ts` 的 `expectedAesKeyLength`）**也有一份**，
  //    两处必须一起改 —— 本轮就漏了这份，导致 XTS 在 C++ 被挡下。
  const bool xts = algorithm.size() >= 4 &&
                   algorithm.compare(algorithm.size() - 4, 4, "-xts") == 0;
  if (algorithm.rfind("aes-128-", 0) == 0)
    return xts ? 32 : 16;
  if (algorithm.rfind("aes-192-", 0) == 0)
    return xts ? 48 : 24;
  if (algorithm.rfind("aes-256-", 0) == 0)
    return xts ? 64 : 32;
  return 0;
}

void validateCipherParamsOrThrow(const std::string &algorithm, size_t keyLen,
                                 size_t ivLen) {
  size_t expectedKeyLen = expectedAesKeyLength(algorithm);
  if (expectedKeyLen != 0 && keyLen != expectedKeyLen) {
    throw std::runtime_error("Invalid key length");
  }

  if (algorithm.size() >= 4 &&
      algorithm.compare(algorithm.size() - 4, 4, "-cbc") == 0) {
    if (ivLen != 16) {
      throw std::runtime_error("Invalid IV length");
    }
  } else if (algorithm.size() >= 4 &&
             algorithm.compare(algorithm.size() - 4, 4, "-ctr") == 0) {
    if (ivLen != 16) {
      throw std::runtime_error("Invalid IV length");
    }
  } else if (algorithm.size() >= 4 &&
             algorithm.compare(algorithm.size() - 4, 4, "-gcm") == 0) {
    if (ivLen == 0) {
      throw std::runtime_error("Invalid IV length");
    }
  }
}
} // namespace

// ==================== HybridDiffieHellman ====================

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::generateKeys() {
  size_t len = rn_crypto_dh_generate_keys(_dh, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);

  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_generate_keys(_dh, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::computeSecret(
    const std::shared_ptr<ArrayBuffer> &otherPublicKey) {
  if (!otherPublicKey || otherPublicKey->size() == 0)
    return ArrayBuffer::allocate(0);

  size_t len = rn_crypto_dh_compute_secret(_dh, otherPublicKey->data(),
                                           otherPublicKey->size(), nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);

  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_compute_secret(_dh, otherPublicKey->data(),
                              otherPublicKey->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::getPrime() {
  size_t len = rn_crypto_dh_get_prime(_dh, nullptr);
  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_get_prime(_dh, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::getGenerator() {
  size_t len = rn_crypto_dh_get_generator(_dh, nullptr);
  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_get_generator(_dh, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::getPublicKey() {
  size_t len = rn_crypto_dh_get_public_key(_dh, nullptr);
  if (len == 0)
    return nullptr;

  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_get_public_key(_dh, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridDiffieHellman::getPrivateKey() {
  size_t len = rn_crypto_dh_get_private_key(_dh, nullptr);
  if (len == 0)
    return nullptr;

  std::vector<uint8_t> buffer(len);
  rn_crypto_dh_get_private_key(_dh, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

void HybridDiffieHellman::setPublicKey(
    const std::shared_ptr<ArrayBuffer> &key) {
  if (key && key->size() > 0) {
    rn_crypto_dh_set_public_key(_dh, key->data(), key->size());
  }
}

void HybridDiffieHellman::setPrivateKey(
    const std::shared_ptr<ArrayBuffer> &key) {
  if (key && key->size() > 0) {
    rn_crypto_dh_set_private_key(_dh, key->data(), key->size());
  }
}

// ==================== HybridCipher ====================

std::shared_ptr<ArrayBuffer>
HybridCipher::update(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data || data->size() == 0)
    return ArrayBuffer::allocate(0);

  // ⚠️ 累计输入字节数 —— `final()` 要用它定缓冲区（见 hpp 里 `_inputBytes` 的注释）。
  _inputBytes += data->size();

  // For update, output size can be at most input size + block size (buffered)
  // Or exactly input size for CTR.
  // Rust implementation returns exact bytes written. C API will need a buffer.
  // For safety, allocate input size + 32 bytes (block size margin).
  std::vector<uint8_t> buffer(data->size() + 32);
  size_t written =
      rn_crypto_cipher_update(_ctx, data->data(), data->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), written);
}

std::shared_ptr<ArrayBuffer> HybridCipher::final() {
  // ⚠️ 缓冲区按**实际喂进去的字节数**定，不能写死 32：
  //    AEAD（GCM/OCB/ChaCha20-Poly1305）是「缓冲到 final 一次性输出」，
  //    明文超过 32 字节时旧的 32 字节缓冲会被写越界（实测 1000 字节直接崩溃）。
  //    所有模式的上界 = 输入总长 + 32（CBC ≤ +16、AEAD = 输入长、key-wrap = 0）。
  std::vector<uint8_t> buffer(_inputBytes + 32);
  int32_t written =
      rn_crypto_cipher_final(_ctx, buffer.data(), buffer.size());
  if (written < 0) {
    // -1 = finalize 失败（如 GCM 认证失败）**或**输出超出缓冲区 —— 都不能静默。
    throw std::runtime_error(
        "cipher final() failed (authentication failure, or output exceeded buffer)");
  }
  return ArrayBuffer::copy(buffer.data(), static_cast<size_t>(written));
}

void HybridCipher::setAutoPadding(bool auto_padding) {
  rn_crypto_cipher_set_auto_padding(_ctx, auto_padding);
}

void HybridCipher::setAAD(const std::shared_ptr<ArrayBuffer> &aad) {
  if (_ctx && aad && aad->size() > 0) {
    rn_crypto_cipher_set_aad(_ctx, aad->data(), aad->size());
  }
}

std::shared_ptr<ArrayBuffer> HybridCipher::getAuthTag() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);

  // First call with NULL to get length
  int32_t len = rn_crypto_cipher_get_auth_tag(_ctx, nullptr, 0);
  if (len <= 0) {
    // ⚠️ 没有 tag = 这条 cipher **不是 AEAD**（CBC/CTR/key-wrap）或还没 final。
    //    原先返回**空 Buffer** —— 调用方不查长度就会把空 tag 当 tag 传下去。
    //    node 在这里抛 `ERR_CRYPTO_INVALID_STATE`，所以改成抛错（可观测）。
    throw std::runtime_error(
        "Invalid state for getAuthTag — this cipher has no authentication tag "
        "(not an AEAD mode, or final() has not been called)");
  }

  std::vector<uint8_t> buffer(len);
  int32_t res =
      rn_crypto_cipher_get_auth_tag(_ctx, buffer.data(), buffer.size());
  if (res <= 0)
    return ArrayBuffer::allocate(0);

  return ArrayBuffer::copy(buffer.data(), res);
}

// ==================== HybridDecipher ====================

std::shared_ptr<ArrayBuffer>
HybridDecipher::update(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data || data->size() == 0)
    return ArrayBuffer::allocate(0);

  // ⚠️ 必须累计输入字节数 —— `final()` 要用它定缓冲区（见 hpp 里 `_inputBytes` 的注释）。
  //    AEAD 是「缓冲到 final 一次性输出」⇒ 不累计的话 `final()` 只分配 32 字节，
  //    而整个明文都要写进去 ⇒ **堆越界**（实测：GCM 解密 64 字节明文 ⇒ 退出时
  //    `libsystem_malloc` 的 `mfm_free` 报 `EXC_BREAKPOINT` / SIGTRAP）。
  //    这也是为什么只有 AEAD 崩、CBC 不崩：CBC 的 `update` 就把数据出完了，
  //    `final` 只出 padding 余数（≤16 字节），32 字节够用。
  _inputBytes += data->size();

  std::vector<uint8_t> buffer(data->size() + 32);
  size_t written =
      rn_crypto_cipher_update(_ctx, data->data(), data->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), written);
}

std::shared_ptr<ArrayBuffer> HybridDecipher::final() {
  // 同 `HybridCipher::final`：按实际输入字节数定缓冲，避免 AEAD 解密时写越界。
  std::vector<uint8_t> buffer(_inputBytes + 32);
  int32_t written =
      rn_crypto_cipher_final(_ctx, buffer.data(), buffer.size());
  if (written < 0) {
    // -1 = finalize 失败（如 GCM 认证失败）**或**输出超出缓冲区 —— 都不能静默。
    throw std::runtime_error(
        "cipher final() failed (authentication failure, or output exceeded buffer)");
  }
  return ArrayBuffer::copy(buffer.data(), static_cast<size_t>(written));
}

void HybridDecipher::setAutoPadding(bool auto_padding) {
  rn_crypto_cipher_set_auto_padding(_ctx, auto_padding);
}

void HybridDecipher::setAAD(const std::shared_ptr<ArrayBuffer> &aad) {
  if (_ctx && aad && aad->size() > 0) {
    rn_crypto_cipher_set_aad(_ctx, aad->data(), aad->size());
  }
}

void HybridDecipher::setAuthTag(const std::shared_ptr<ArrayBuffer> &tag) {
  if (_ctx && tag && tag->size() > 0) {
    rn_crypto_cipher_set_auth_tag(_ctx, tag->data(), tag->size());
  }
}

// ==================== HybridNodeCrypto ====================

// ... (Previous methods remain unchanged) ...
std::shared_ptr<ArrayBuffer> HybridNodeCrypto::randomBytes(double size) {
  size_t len = static_cast<size_t>(size);
  std::vector<uint8_t> buffer(len);
  rn_crypto_random_bytes(buffer.data(), len);
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha1(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[20];
  rn_crypto_sha1(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 20);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha256(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[32];
  rn_crypto_sha256(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 32);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha512(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[64];
  rn_crypto_sha512(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 64);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::md5(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[16];
  rn_crypto_md5(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 16);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha384(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[48];
  rn_crypto_sha384(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 48);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha3_256(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[32];
  rn_crypto_sha3_256(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 32);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha3_384(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[48];
  rn_crypto_sha3_384(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 48);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha3_512(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  uint8_t hash[64];
  rn_crypto_sha3_512(data->data(), data->size(), hash);
  return ArrayBuffer::copy(hash, 64);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::cshake128(const std::shared_ptr<ArrayBuffer> &data,
                            const std::shared_ptr<ArrayBuffer> &customization,
                            double outputLen) {
  if (!data)
    return ArrayBuffer::allocate(0);
  size_t outLen = static_cast<size_t>(outputLen);
  std::vector<uint8_t> hash(outLen);
  const uint8_t *customData = customization ? customization->data() : nullptr;
  size_t customLen = customization ? customization->size() : 0;
  rn_crypto_cshake128(data->data(), data->size(), customData, customLen,
                      hash.data(), outLen);
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::cshake256(const std::shared_ptr<ArrayBuffer> &data,
                            const std::shared_ptr<ArrayBuffer> &customization,
                            double outputLen) {
  if (!data)
    return ArrayBuffer::allocate(0);
  size_t outLen = static_cast<size_t>(outputLen);
  std::vector<uint8_t> hash(outLen);
  const uint8_t *customData = customization ? customization->data() : nullptr;
  size_t customLen = customization ? customization->size() : 0;
  rn_crypto_cshake256(data->data(), data->size(), customData, customLen,
                      hash.data(), outLen);
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::ripemd128(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(16);
  rn_crypto_ripemd128(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::ripemd160(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(20);
  rn_crypto_ripemd160(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::ripemd320(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(40);
  rn_crypto_ripemd320(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::blake3(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(32);
  rn_crypto_blake3(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha224(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(28);
  rn_crypto_sha224(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha512_224(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(28);
  rn_crypto_sha512_224(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha512_256(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(32);
  rn_crypto_sha512_256(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sha3_224(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(28);
  rn_crypto_sha3_224(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::blake2b512(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(64);
  rn_crypto_blake2b512(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::blake2s256(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(32);
  rn_crypto_blake2s256(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::sm3(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(32);
  rn_crypto_sm3(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::md5_sha1(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> hash(36); // md5(16) || sha1(20)
  rn_crypto_md5_sha1(data->data(), data->size(), hash.data());
  return ArrayBuffer::copy(hash.data(), hash.size());
}

// ==================== 能力枚举 ====================
//
// 三张表的**唯一真值在原生侧**（原生层）：
//   · cipher / curve 的「名字表」与「名字分发」由同一个宏展开 ⇒ 不可能漂移；
//   · hash 由 `hash.rs` 的测试保证「声明即可算」。
// JS 层的 `getHashes()` / `getCiphers()` / `getCurves()` 直接转发这里，
// **不再手写清单**。

namespace {
/// 按 `<kind>_count()` + `<kind>_name(i, buf, len)` 约定枚举一张名字表。
/// `name` 返回写入字节数（不含 NUL），`-1` = 缓冲区不够（当前最长名字 11 字节，256 足够）。
std::vector<std::string> rnListNames(int32_t (*count)(),
                                     int32_t (*name)(int32_t, uint8_t *,
                                                     size_t)) {
  std::vector<std::string> out;
  const int32_t n = count();
  out.reserve(n > 0 ? static_cast<size_t>(n) : 0);
  for (int32_t i = 0; i < n; ++i) {
    char buf[256];
    const int32_t written =
        name(i, reinterpret_cast<uint8_t *>(buf), sizeof(buf));
    if (written < 0)
      continue; // 不该发生：表里没有超长名字
    out.emplace_back(buf, static_cast<size_t>(written));
  }
  return out;
}
} // namespace

std::vector<std::string> HybridNodeCrypto::listHashes() {
  return rnListNames(rn_crypto_hash_count, rn_crypto_hash_name);
}

std::vector<std::string> HybridNodeCrypto::listCiphers() {
  return rnListNames(rn_crypto_cipher_count, rn_crypto_cipher_name);
}

std::vector<std::string> HybridNodeCrypto::listCurves() {
  return rnListNames(rn_crypto_curve_count, rn_crypto_curve_name);
}

std::string HybridNodeCrypto::hashBase(const std::string &name) {
  // 别名表在原生侧（原生层 的 `HASH_ALIASES`）。
  // 解析不出来就**原样返回** —— 调用方（`Hash.ts`）据此抛
  // `Unsupported hash algorithm: <name>`，不会静默算错。
  char buf[256];
  const int32_t written = rn_crypto_hash_base(
      reinterpret_cast<const uint8_t *>(name.data()), name.size(),
      reinterpret_cast<uint8_t *>(buf), sizeof(buf));
  if (written < 0)
    return name;
  return std::string(buf, static_cast<size_t>(written));
}

// ==================== HybridHmac ====================

void HybridHmac::update(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data || data->size() == 0 || !_ctx)
    return;
  rn_crypto_hmac_update(_ctx, data->data(), data->size());
}

std::shared_ptr<ArrayBuffer> HybridHmac::digest() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);

  // Get output length
  // The C API rn_crypto_hmac_digest returns the size written.
  // We need to know the size beforehand or use a large buffer?
  // Or generic HMAC context knows its size?
  // We added `rn_crypto_hmac_output_len` in Rust but it takes algorithm name.
  // HmacContext in Rust knows its size.
  // `rn_crypto_hmac_digest` in Rust currently handles the allocation? No, it
  // takes `out` pointer. "out_slice = slice::from_raw_parts_mut(out,
  // result.len());" in Rust. If we pass a buffer that is too small, we might
  // have issues? Rust implementation: "let result = hmac_ctx.finalize(); let
  // out_slice = ...; out_slice.copy_from_slice(&result);" If `out` buffer is
  // small, this will panic in Rust or corrupt memory if we didn't check size.
  // The Rust function returns `result.len()`.
  //
  // Option 1: Provide a buffer large enough for MAX hash (SHA512 = 64 bytes).
  // SHA3-512 is also 64 bytes.
  // So a 64-byte buffer is sufficient for all supported algorithms.

  std::vector<uint8_t> buffer(64);
  size_t len = rn_crypto_hmac_digest(_ctx, buffer.data());

  // CRITICAL: rn_crypto_hmac_digest() consumes the context (Box::from_raw in
  // Rust) So we must set _ctx to nullptr to prevent double-free in destructor
  _ctx = nullptr;

  if (len == 0) {
    return ArrayBuffer::allocate(0);
  }

  return ArrayBuffer::copy(buffer.data(), len);
}

// ==================== HybridNodeCrypto HMAC Factory ====================

std::shared_ptr<HybridHybridHmacSpec>
HybridNodeCrypto::createHmac(const std::string &algorithm,
                             const std::shared_ptr<ArrayBuffer> &key) {
  if (!key)
    return nullptr;

  ::HmacContext *ctx = rn_crypto_hmac_create(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size());

  if (!ctx)
    return nullptr;

  return std::make_shared<HybridHmac>(ctx);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::pbkdf2Sha256(const std::shared_ptr<ArrayBuffer> &password,
                               const std::shared_ptr<ArrayBuffer> &salt,
                               double iterations, double keylen) {
  if (!password || !salt)
    return ArrayBuffer::allocate(0);
  size_t len = static_cast<size_t>(keylen);
  std::vector<uint8_t> key(len);
  rn_crypto_pbkdf2_sha256(password->data(), password->size(), salt->data(),
                          salt->size(), static_cast<uint32_t>(iterations),
                          key.data(), len);
  return ArrayBuffer::copy(key.data(), key.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::generatePrimeSync(double bits) {
  size_t bit_count = static_cast<size_t>(bits);
  size_t len = rn_crypto_generate_prime(bit_count, nullptr);
  std::vector<uint8_t> buffer(len);
  rn_crypto_generate_prime(bit_count, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

bool HybridNodeCrypto::checkPrimeSync(
    const std::shared_ptr<ArrayBuffer> &candidate) {
  if (!candidate || candidate->size() == 0)
    return false;
  return rn_crypto_check_prime(candidate->data(), candidate->size());
}

std::shared_ptr<HybridHybridDiffieHellmanSpec>
HybridNodeCrypto::createDiffieHellmanWithPrimeLength(double primeBits,
                                                     double generator) {
  ::DiffieHellman *dh = rn_crypto_dh_new_with_prime_length(
      static_cast<size_t>(primeBits), static_cast<size_t>(generator));
  if (!dh)
    return nullptr;
  return std::make_shared<HybridDiffieHellman>(dh);
}

std::shared_ptr<HybridHybridDiffieHellmanSpec>
HybridNodeCrypto::createDiffieHellman(
    const std::shared_ptr<ArrayBuffer> &prime,
    const std::shared_ptr<ArrayBuffer> &generator) {
  if (!prime || !generator)
    return nullptr;

  ::DiffieHellman *dh = rn_crypto_dh_new(prime->data(), prime->size(),
                                         generator->data(), generator->size());

  return std::make_shared<HybridDiffieHellman>(dh);
}

std::shared_ptr<HybridHybridCipherSpec>
HybridNodeCrypto::createCipheriv(const std::string &algorithm,
                                 const std::shared_ptr<ArrayBuffer> &key,
                                 const std::shared_ptr<ArrayBuffer> &iv) {
  if (!key || !iv)
    throw std::runtime_error("Invalid key or IV");

  validateCipherParamsOrThrow(algorithm, key->size(), iv->size());

  ::CipherContext *ctx = rn_crypto_cipher_create(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), iv->data(), iv->size(),
      false); // is_decipher = false
  if (!ctx)
    throw std::runtime_error("createCipheriv failed");

  return std::make_shared<HybridCipher>(ctx);
}

std::shared_ptr<HybridHybridDecipherSpec>
HybridNodeCrypto::createDecipheriv(const std::string &algorithm,
                                   const std::shared_ptr<ArrayBuffer> &key,
                                   const std::shared_ptr<ArrayBuffer> &iv) {
  if (!key || !iv)
    throw std::runtime_error("Invalid key or IV");

  validateCipherParamsOrThrow(algorithm, key->size(), iv->size());

  ::CipherContext *ctx = rn_crypto_cipher_create(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), iv->data(), iv->size(),
      true); // is_decipher = true
  if (!ctx)
    throw std::runtime_error("createDecipheriv failed");

  return std::make_shared<HybridDecipher>(ctx);
}

// ==================== HybridSign ====================

void HybridSign::update(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data || data->size() == 0 || !_ctx)
    return;
  rn_crypto_sign_update(_ctx, data->data(), data->size());
}

std::shared_ptr<ArrayBuffer>
HybridSign::sign(const std::shared_ptr<ArrayBuffer> &privateKeyPem) {
  if (!_ctx || !privateKeyPem)
    return ArrayBuffer::allocate(0);

  // First call with null to get size
  size_t sig_len = rn_crypto_sign_sign(_ctx, privateKeyPem->data(),
                                       privateKeyPem->size(), nullptr);
  if (sig_len == 0)
    return ArrayBuffer::allocate(0);

  std::vector<uint8_t> buffer(sig_len);
  rn_crypto_sign_sign(_ctx, privateKeyPem->data(), privateKeyPem->size(),
                      buffer.data());

  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

// ==================== HybridVerify ====================

void HybridVerify::update(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data || data->size() == 0 || !_ctx)
    return;
  rn_crypto_verify_update(_ctx, data->data(), data->size());
}

bool HybridVerify::verify(const std::shared_ptr<ArrayBuffer> &publicKeyPem,
                          const std::shared_ptr<ArrayBuffer> &signature) {
  if (!_ctx || !publicKeyPem || !signature)
    return false;
  return rn_crypto_verify_verify(_ctx, publicKeyPem->data(),
                                 publicKeyPem->size(), signature->data(),
                                 signature->size());
}

// ==================== Factory Methods ====================

std::shared_ptr<HybridHybridSignSpec>
HybridNodeCrypto::createSign(const std::string &algorithm) {
  ::SignContext *ctx = rn_crypto_sign_create(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length());
  if (!ctx)
    return nullptr;
  return std::make_shared<HybridSign>(ctx);
}

std::shared_ptr<HybridHybridVerifySpec>
HybridNodeCrypto::createVerify(const std::string &algorithm) {
  ::VerifyContext *ctx = rn_crypto_verify_create(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length());
  if (!ctx)
    return nullptr;
  return std::make_shared<HybridVerify>(ctx);
}

// ==================== SPKAC Certificate Methods ====================

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::certExportChallenge(
    const std::shared_ptr<ArrayBuffer> &spkac) {
  if (!spkac)
    return ArrayBuffer::allocate(0);
  size_t len =
      rn_crypto_cert_export_challenge(spkac->data(), spkac->size(), nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_cert_export_challenge(spkac->data(), spkac->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::certExportPublicKey(
    const std::shared_ptr<ArrayBuffer> &spkac) {
  if (!spkac)
    return ArrayBuffer::allocate(0);
  size_t len =
      rn_crypto_cert_export_public_key(spkac->data(), spkac->size(), nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_cert_export_public_key(spkac->data(), spkac->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

bool HybridNodeCrypto::certVerifySpkac(
    const std::shared_ptr<ArrayBuffer> &spkac) {
  if (!spkac)
    return false;
  return rn_crypto_cert_verify_spkac(spkac->data(), spkac->size());
}

// ==================== HybridX509Certificate ====================

std::shared_ptr<HybridHybridX509CertificateSpec>
HybridNodeCrypto::x509Parse(const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return nullptr;
  ::X509Context *ctx = rn_crypto_x509_parse(data->data(), data->size());
  if (!ctx)
    return nullptr;
  return std::make_shared<HybridX509Certificate>(ctx);
}

std::string
HybridX509Certificate::getFingerprint(const std::string &algorithm) {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_fingerprint(
      _ctx, reinterpret_cast<const uint8_t *>(algorithm.c_str()),
      algorithm.length(), nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_fingerprint(
      _ctx, reinterpret_cast<const uint8_t *>(algorithm.c_str()),
      algorithm.length(), reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getIssuer() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_issuer(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_issuer(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getSubject() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_subject(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_subject(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getSerialNumber() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_serial(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_serial(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getValidFrom() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_valid_from(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_valid_from(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getValidTo() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_valid_to(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_valid_to(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getSignatureAlgorithmOid() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_signature_algorithm_oid(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_signature_algorithm_oid(
      _ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::shared_ptr<ArrayBuffer> HybridX509Certificate::getRaw() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_x509_raw(_ctx, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_x509_raw(_ctx, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::string HybridX509Certificate::toPem() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_to_pem(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_to_pem(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

// ==================== New X509 Properties ====================

bool HybridX509Certificate::isCa() {
  if (!_ctx)
    return false;
  return rn_crypto_x509_is_ca(_ctx);
}

std::string HybridX509Certificate::getSubjectAltName() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_subject_alt_name(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_subject_alt_name(_ctx,
                                  reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::shared_ptr<ArrayBuffer> HybridX509Certificate::getPublicKey() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_x509_public_key(_ctx, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_x509_public_key(_ctx, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::string HybridX509Certificate::getKeyUsage() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_key_usage(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_key_usage(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getExtKeyUsage() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_ext_key_usage(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_ext_key_usage(_ctx,
                               reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::getInfoAccess() {
  if (!_ctx)
    return "";
  size_t len = rn_crypto_x509_info_access(_ctx, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_info_access(_ctx, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

// ==================== X509 Verification Methods ====================

std::string HybridX509Certificate::checkEmail(const std::string &email,
                                              bool checkSubject) {
  if (!_ctx || email.empty())
    return "";
  size_t len = rn_crypto_x509_check_email(
      _ctx, reinterpret_cast<const uint8_t *>(email.c_str()), email.length(),
      checkSubject, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_check_email(
      _ctx, reinterpret_cast<const uint8_t *>(email.c_str()), email.length(),
      checkSubject, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::checkHost(const std::string &host,
                                             bool wildcards) {
  if (!_ctx || host.empty())
    return "";
  size_t len = rn_crypto_x509_check_host(
      _ctx, reinterpret_cast<const uint8_t *>(host.c_str()), host.length(),
      wildcards, nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_check_host(
      _ctx, reinterpret_cast<const uint8_t *>(host.c_str()), host.length(),
      wildcards, reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

std::string HybridX509Certificate::checkIP(const std::string &ip) {
  if (!_ctx || ip.empty())
    return "";
  size_t len = rn_crypto_x509_check_ip(
      _ctx, reinterpret_cast<const uint8_t *>(ip.c_str()), ip.length(),
      nullptr);
  if (len == 0)
    return "";
  std::vector<char> buffer(len);
  rn_crypto_x509_check_ip(_ctx, reinterpret_cast<const uint8_t *>(ip.c_str()),
                          ip.length(),
                          reinterpret_cast<uint8_t *>(buffer.data()));
  return std::string(buffer.begin(), buffer.end());
}

bool HybridX509Certificate::verify(
    const std::shared_ptr<ArrayBuffer> &publicKey) {
  if (!_ctx || !publicKey || publicKey->size() == 0)
    return false;
  return rn_crypto_x509_verify(_ctx, publicKey->data(), publicKey->size());
}

bool HybridX509Certificate::checkIssued(
    const std::shared_ptr<HybridHybridX509CertificateSpec> &otherCert) {
  if (!_ctx || !otherCert)
    return false;
  auto other = std::dynamic_pointer_cast<HybridX509Certificate>(otherCert);
  if (!other || !other->getNativeContext())
    return false;
  return rn_crypto_x509_check_issued(_ctx, other->getNativeContext());
}

bool HybridX509Certificate::checkPrivateKey(
    const std::shared_ptr<ArrayBuffer> &privateKey) {
  if (!_ctx || !privateKey || privateKey->size() == 0)
    return false;
  return rn_crypto_x509_check_private_key(_ctx, privateKey->data(),
                                          privateKey->size());
}

// ==================== HybridECDH ====================

std::shared_ptr<HybridHybridECDHSpec>
HybridNodeCrypto::createECDH(const std::string &curveName) {
  ::ECDH *ctx = rn_crypto_ecdh_new(
      reinterpret_cast<const uint8_t *>(curveName.c_str()), curveName.length());
  if (!ctx)
    return nullptr;
  return std::make_shared<HybridECDH>(ctx);
}

// ==================== HybridKeyObject ====================

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectSecret(
    const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return nullptr;
  ::KeyObject *key =
      rn_crypto_key_object_new_secret(data->data(), data->size());
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectPublic(
    const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return nullptr;
  ::KeyObject *key =
      rn_crypto_key_object_new_public(data->data(), data->size());
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectPrivate(
    const std::shared_ptr<ArrayBuffer> &data) {
  if (!data)
    return nullptr;
  ::KeyObject *key =
      rn_crypto_key_object_new_private(data->data(), data->size());
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

KeyPair HybridNodeCrypto::generateKeyPairRSA(double modulusBits,
                                             double publicExponent) {
  ::KeyObject *pub = nullptr;
  ::KeyObject *priv = nullptr;
  int32_t res =
      rn_crypto_keygen_rsa(static_cast<uint32_t>(modulusBits),
                           static_cast<uint32_t>(publicExponent), &pub, &priv);
  if (res != 0) {
    // Return empty/null objects? Or throw?
    // Nitro doesn't easily support throwing specific JS errors from C++ yet
    // without effort. Let's return nulls or throw runtime_error.
    throw std::runtime_error("RSA Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

KeyPair HybridNodeCrypto::generateKeyPairEC(const std::string &curve) {
  ::KeyObject *pub = nullptr;
  ::KeyObject *priv = nullptr;
  int32_t res = rn_crypto_keygen_ec(curve.c_str(), &pub, &priv);
  if (res != 0) {
    throw std::runtime_error("EC Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::generateKeySecret(double length) {
  ::KeyObject *key = nullptr;
  int32_t res = rn_crypto_keygen_secret(static_cast<size_t>(length), &key);
  if (res != 0) {
    throw std::runtime_error("Secret Key Generation failed");
  }
  return std::make_shared<HybridKeyObject>(key);
}

KeyPair HybridNodeCrypto::generateKeyPairEd25519() {
  ::KeyObject *pub = nullptr, *priv = nullptr;
  int32_t res = rn_crypto_keygen_ed25519(&pub, &priv);
  if (res != 0) {
    throw std::runtime_error("Ed25519 Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

KeyPair HybridNodeCrypto::generateKeyPairX25519() {
  ::KeyObject *pub = nullptr, *priv = nullptr;
  int32_t res = rn_crypto_keygen_x25519(&pub, &priv);
  if (res != 0) {
    throw std::runtime_error("X25519 Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

KeyPair HybridNodeCrypto::generateKeyPairX448() {
  ::KeyObject *pub = nullptr, *priv = nullptr;
  int32_t res = rn_crypto_keygen_x448(&pub, &priv);
  if (res != 0) {
    throw std::runtime_error("X448 Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::publicEncrypt(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key,
    const std::shared_ptr<ArrayBuffer> &buffer, double padding) {
  if (!key || !buffer)
    return nullptr;
  auto nativeKey = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!nativeKey || !nativeKey->getNativeKey())
    return nullptr;

  // First call to get length or error
  int32_t len = rn_crypto_public_encrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), nullptr, 0);
  if (len < 0) {
    throw std::runtime_error("publicEncrypt failed");
  }

  std::vector<uint8_t> out(len);
  int32_t res = rn_crypto_public_encrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), out.data(), out.size());
  if (res < 0) {
    throw std::runtime_error("publicEncrypt failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::privateDecrypt(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key,
    const std::shared_ptr<ArrayBuffer> &buffer, double padding) {
  if (!key || !buffer)
    return nullptr;
  auto nativeKey = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!nativeKey || !nativeKey->getNativeKey())
    return nullptr;

  int32_t len = rn_crypto_private_decrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), nullptr, 0);
  if (len < 0) {
    throw std::runtime_error("privateDecrypt failed");
  }

  std::vector<uint8_t> out(len);
  int32_t res = rn_crypto_private_decrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), out.data(), out.size());
  if (res < 0) {
    throw std::runtime_error("privateDecrypt failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::privateEncrypt(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key,
    const std::shared_ptr<ArrayBuffer> &buffer, double padding) {
  if (!key || !buffer)
    return nullptr;
  auto nativeKey = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!nativeKey || !nativeKey->getNativeKey())
    return nullptr;

  int32_t len = rn_crypto_private_encrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), nullptr, 0);
  if (len < 0) {
    throw std::runtime_error("privateEncrypt failed");
  }

  std::vector<uint8_t> out(len);
  int32_t res = rn_crypto_private_encrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), out.data(), out.size());
  if (res < 0) {
    throw std::runtime_error("privateEncrypt failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::publicDecrypt(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key,
    const std::shared_ptr<ArrayBuffer> &buffer, double padding) {
  if (!key || !buffer)
    return nullptr;
  auto nativeKey = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!nativeKey || !nativeKey->getNativeKey())
    return nullptr;

  int32_t len = rn_crypto_public_decrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), nullptr, 0);
  if (len < 0) {
    throw std::runtime_error("publicDecrypt failed");
  }

  std::vector<uint8_t> out(len);
  int32_t res = rn_crypto_public_decrypt(
      nativeKey->getNativeKey(), buffer->data(), buffer->size(),
      static_cast<int32_t>(padding), out.data(), out.size());
  if (res < 0) {
    throw std::runtime_error("publicDecrypt failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::scrypt(const std::shared_ptr<ArrayBuffer> &password,
                         const std::shared_ptr<ArrayBuffer> &salt, double n,
                         double r, double p, double len) {
  if (!password || !salt)
    return nullptr;

  std::vector<uint8_t> out(static_cast<size_t>(len));
  int32_t res = rn_crypto_scrypt(
      password->data(), password->size(), salt->data(), salt->size(),
      static_cast<uint32_t>(n), static_cast<uint32_t>(r),
      static_cast<uint32_t>(p), static_cast<size_t>(len), out.data());

  if (res < 0) {
    throw std::runtime_error("scrypt failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::argon2(const std::shared_ptr<ArrayBuffer> &password,
                         const std::shared_ptr<ArrayBuffer> &salt,
                         double iterations, double memoryLimit,
                         double parallelism, double hashLength, double type,
                         double version) {
  if (!password || !salt)
    throw std::runtime_error("argon2: invalid input");

  std::vector<uint8_t> out(static_cast<size_t>(hashLength));
  int32_t res = rn_crypto_argon2(
      password->data(), password->size(), salt->data(), salt->size(),
      static_cast<uint32_t>(iterations), static_cast<uint32_t>(memoryLimit),
      static_cast<uint32_t>(parallelism), static_cast<uint32_t>(hashLength),
      static_cast<int32_t>(type), static_cast<int32_t>(version), out.data());

  if (res < 0) {
    throw std::runtime_error("argon2 failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::argon2Ex(
    const std::shared_ptr<ArrayBuffer> &password,
    const std::shared_ptr<ArrayBuffer> &salt,
    const std::shared_ptr<ArrayBuffer> &secret,
    const std::shared_ptr<ArrayBuffer> &associatedData, double iterations,
    double memoryLimit, double parallelism, double hashLength, double type,
    double version) {
  if (!password || !salt)
    throw std::runtime_error("argon2: invalid input");

  const uint8_t *secretPtr =
      (secret && secret->size() > 0) ? secret->data() : nullptr;
  size_t secretLen = secret ? secret->size() : 0;
  const uint8_t *adPtr = (associatedData && associatedData->size() > 0)
                             ? associatedData->data()
                             : nullptr;
  size_t adLen = associatedData ? associatedData->size() : 0;

  std::vector<uint8_t> out(static_cast<size_t>(hashLength));
  int32_t res = rn_crypto_argon2_ex(
      password->data(), password->size(), salt->data(), salt->size(), secretPtr,
      secretLen, adPtr, adLen, static_cast<uint32_t>(iterations),
      static_cast<uint32_t>(memoryLimit), static_cast<uint32_t>(parallelism),
      static_cast<uint32_t>(hashLength), static_cast<int32_t>(type),
      static_cast<int32_t>(version), out.data());

  if (res < 0) {
    throw std::runtime_error("argon2 failed");
  }
  return ArrayBuffer::copy(out.data(), out.size());
}

// ==================== HybridKeyObject Methods ====================

double HybridKeyObject::getType() {
  if (!_key)
    return -1;
  return static_cast<double>(rn_crypto_key_object_get_type(_key));
}

double HybridKeyObject::getAsymmetricKeyType() {
  if (!_key)
    return -1;
  return static_cast<double>(
      rn_crypto_key_object_get_asymmetric_key_type(_key));
}

std::shared_ptr<ArrayBuffer> HybridKeyObject::extractData() {
  if (!_key)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_key_object_get_data(_key, nullptr);
  std::vector<uint8_t> buffer(len);
  rn_crypto_key_object_get_data(_key, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridKeyObject::exportKey(double format) {
  if (!_key)
    return ArrayBuffer::allocate(0);

  // First call to get size (returns size or -1 on error)
  int32_t len =
      rn_crypto_key_object_export(_key, static_cast<int32_t>(format), nullptr);
  if (len < 0) {
    // Error or empty
    return ArrayBuffer::allocate(0);
  }

  std::vector<uint8_t> buffer(len);
  int32_t res = rn_crypto_key_object_export(_key, static_cast<int32_t>(format),
                                            buffer.data());
  if (res < 0) {
    return ArrayBuffer::allocate(0);
  }
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

// ==================== HybridKeyObject DH/RSA/EC Methods ====================

std::shared_ptr<ArrayBuffer> HybridKeyObject::getDhPrime() {
  if (!_key)
    return ArrayBuffer::allocate(0);
  int32_t len = rn_crypto_key_object_get_dh_prime(_key, nullptr);
  if (len <= 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_key_object_get_dh_prime(_key, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridKeyObject::getDhGenerator() {
  if (!_key)
    return ArrayBuffer::allocate(0);
  int32_t len = rn_crypto_key_object_get_dh_generator(_key, nullptr);
  if (len <= 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_key_object_get_dh_generator(_key, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

bool HybridKeyObject::isDhKey() {
  if (!_key)
    return false;
  return rn_crypto_key_object_is_dh(_key);
}

extern "C" {
int32_t rn_crypto_key_object_get_rsa_modulus_bits(KeyObject *key);
int32_t rn_crypto_key_object_get_rsa_public_exponent(KeyObject *key, uint8_t *out, size_t out_len);
int32_t rn_crypto_key_object_get_ec_curve_name(KeyObject *key, uint8_t *out, size_t out_len);
}

double HybridKeyObject::getRsaModulusBits() {
  if (!_key) return 0;
  int32_t bits = rn_crypto_key_object_get_rsa_modulus_bits(_key);
  return bits > 0 ? static_cast<double>(bits) : 0;
}

std::shared_ptr<ArrayBuffer> HybridKeyObject::getRsaPublicExponent() {
  if (!_key) return ArrayBuffer::allocate(0);
  int32_t len = rn_crypto_key_object_get_rsa_public_exponent(_key, nullptr, 0);
  if (len <= 0) return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buf(static_cast<size_t>(len));
  int32_t written = rn_crypto_key_object_get_rsa_public_exponent(_key, buf.data(), buf.size());
  if (written <= 0) return ArrayBuffer::allocate(0);
  return ArrayBuffer::copy(buf.data(), static_cast<size_t>(written));
}

std::string HybridKeyObject::getEcCurveName() {
  if (!_key) return "";
  int32_t len = rn_crypto_key_object_get_ec_curve_name(_key, nullptr, 0);
  if (len <= 0) return "";
  std::string buf(static_cast<size_t>(len), '\0');
  int32_t written = rn_crypto_key_object_get_ec_curve_name(
      _key, reinterpret_cast<uint8_t *>(buf.data()), buf.size());
  if (written <= 0) return "";
  buf.resize(static_cast<size_t>(written));
  return buf;
}

// ... existing code ...

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectFromRaw(
    const std::shared_ptr<ArrayBuffer> &data, double algorithm,
    bool is_public) {
  if (!data)
    return nullptr;
  ::KeyObject *key = rn_crypto_key_object_new_from_raw(
      data->data(), data->size(), static_cast<int32_t>(algorithm), is_public);
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

std::shared_ptr<ArrayBuffer> HybridECDH::generateKeys() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_ecdh_generate_keys(_ctx, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_ecdh_generate_keys(_ctx, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer>
HybridECDH::computeSecret(const std::shared_ptr<ArrayBuffer> &otherPublicKey) {
  if (!_ctx || !otherPublicKey)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_ecdh_compute_secret(_ctx, otherPublicKey->data(),
                                             otherPublicKey->size(), nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_ecdh_compute_secret(_ctx, otherPublicKey->data(),
                                otherPublicKey->size(), buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridECDH::getPrivateKey() {
  if (!_ctx)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_ecdh_get_private_key(_ctx, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_ecdh_get_private_key(_ctx, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

std::shared_ptr<ArrayBuffer> HybridECDH::getPublicKey(bool compressed) {
  if (!_ctx)
    return ArrayBuffer::allocate(0);
  size_t len = rn_crypto_ecdh_get_public_key(_ctx, compressed, nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);
  std::vector<uint8_t> buffer(len);
  rn_crypto_ecdh_get_public_key(_ctx, compressed, buffer.data());
  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

bool HybridECDH::setPrivateKey(const std::shared_ptr<ArrayBuffer> &key) {
  if (!_ctx || !key)
    return false;
  return rn_crypto_ecdh_set_private_key(_ctx, key->data(), key->size());
}

bool HybridECDH::setPublicKey(const std::shared_ptr<ArrayBuffer> &key) {
  if (!_ctx || !key)
    return false;
  return rn_crypto_ecdh_set_public_key(_ctx, key->data(), key->size());
}

std::shared_ptr<ArrayBuffer>
HybridECDH::sign(const std::shared_ptr<ArrayBuffer> &data) {
  if (!_ctx || !data)
    return ArrayBuffer::allocate(0);

  size_t len = rn_crypto_ecdh_sign(_ctx, data->data(), data->size(), nullptr);
  if (len == 0)
    return ArrayBuffer::allocate(0);

  std::vector<uint8_t> buffer(len);
  rn_crypto_ecdh_sign(_ctx, data->data(), data->size(), buffer.data());

  return ArrayBuffer::copy(buffer.data(), buffer.size());
}

// ==================== Ed448 Key Generation ====================

KeyPair HybridNodeCrypto::generateKeyPairEd448() {
  ::KeyObject *pub = nullptr, *priv = nullptr;
  int32_t res = rn_crypto_keygen_ed448(&pub, &priv);
  if (res != 0) {
    throw std::runtime_error("Ed448 Key Generation failed");
  }
  return KeyPair{std::make_shared<HybridKeyObject>(pub),
                 std::make_shared<HybridKeyObject>(priv)};
}

// ==================== DSA Key Generation ====================

KeyPair HybridNodeCrypto::generateKeyPairDSA(double L, double N) {
  // TODO: Implement DSA key generation when rn_crypto_keygen_dsa is available
  (void)L;
  (void)N;
  throw std::runtime_error("DSA Key Generation not yet implemented");
}

// ==================== ML-DSA (FIPS 204) ====================

MLDSAKeyPairResult HybridNodeCrypto::mldsaKeygen(double level) {
  int32_t lvl = static_cast<int32_t>(level);
  ::MLDSAKeyPair *kp = rn_crypto_mldsa_keygen(lvl);
  if (!kp) {
    throw std::runtime_error("ML-DSA Key Generation failed");
  }

  auto pk = ArrayBuffer::copy(kp->public_key, kp->public_key_len);
  auto sk = ArrayBuffer::copy(kp->secret_key, kp->secret_key_len);
  rn_crypto_mldsa_keypair_free(kp);

  return MLDSAKeyPairResult{pk, sk};
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::mldsaSign(double level,
                            const std::shared_ptr<ArrayBuffer> &secretKey,
                            const std::shared_ptr<ArrayBuffer> &data) {
  if (!secretKey || !data)
    throw std::runtime_error("ML-DSA Sign: invalid input");

  int32_t lvl = static_cast<int32_t>(level);
  size_t sig_len = rn_crypto_mldsa_sig_len(lvl);
  if (sig_len == 0) {
    throw std::runtime_error("ML-DSA Sign: invalid level");
  }

  std::vector<uint8_t> sig(sig_len);
  size_t written =
      rn_crypto_mldsa_sign(lvl, secretKey->data(), secretKey->size(),
                           data->data(), data->size(), sig.data());
  if (written == 0) {
    throw std::runtime_error("ML-DSA Sign failed");
  }

  return ArrayBuffer::copy(sig.data(), written);
}

bool HybridNodeCrypto::mldsaVerify(
    double level, const std::shared_ptr<ArrayBuffer> &publicKey,
    const std::shared_ptr<ArrayBuffer> &data,
    const std::shared_ptr<ArrayBuffer> &signature) {
  if (!publicKey || !data || !signature)
    return false;

  int32_t lvl = static_cast<int32_t>(level);
  return rn_crypto_mldsa_verify(lvl, publicKey->data(), publicKey->size(),
                                data->data(), data->size(), signature->data(),
                                signature->size());
}

double HybridNodeCrypto::mldsaSigLen(double level) {
  return static_cast<double>(
      rn_crypto_mldsa_sig_len(static_cast<int32_t>(level)));
}

double HybridNodeCrypto::mldsaPkLen(double level) {
  return static_cast<double>(
      rn_crypto_mldsa_pk_len(static_cast<int32_t>(level)));
}

double HybridNodeCrypto::mldsaSkLen(double level) {
  return static_cast<double>(
      rn_crypto_mldsa_sk_len(static_cast<int32_t>(level)));
}

// ==================== ML-KEM (FIPS 203) ====================

MLKEMOneshotResult HybridNodeCrypto::mlkemOneshot(double level) {
  int32_t lvl = static_cast<int32_t>(level);

  // Max sizes for ML-KEM-1024
  std::vector<uint8_t> ct(1568); // Max ciphertext size
  std::vector<uint8_t> ss(32);   // Shared secret is always 32 bytes
  size_t ct_len = 0, ss_len = 0;

  int32_t res =
      rn_crypto_mlkem_oneshot(lvl, ct.data(), &ct_len, ss.data(), &ss_len);
  if (res != 0) {
    throw std::runtime_error("ML-KEM oneshot failed");
  }

  return MLKEMOneshotResult{ArrayBuffer::copy(ct.data(), ct_len),
                            ArrayBuffer::copy(ss.data(), ss_len)};
}

// ==================== AEAD (AES-GCM, ChaCha20-Poly1305) ====================

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::aeadEncrypt(const std::string &algorithm,
                              const std::shared_ptr<ArrayBuffer> &key,
                              const std::shared_ptr<ArrayBuffer> &nonce,
                              const std::shared_ptr<ArrayBuffer> &plaintext,
                              const std::shared_ptr<ArrayBuffer> &aad) {
  if (!key || !nonce || !plaintext)
    throw std::runtime_error("AEAD encrypt: invalid input");

  const uint8_t *aadData = aad ? aad->data() : nullptr;
  size_t aadLen = aad ? aad->size() : 0;

  // First call to get output size
  int32_t outLen = rn_crypto_aead_encrypt(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), nonce->data(), nonce->size(), plaintext->data(),
      plaintext->size(), aadData, aadLen, nullptr, 0);

  if (outLen < 0) {
    throw std::runtime_error("AEAD encrypt failed");
  }

  std::vector<uint8_t> out(outLen);
  int32_t res = rn_crypto_aead_encrypt(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), nonce->data(), nonce->size(), plaintext->data(),
      plaintext->size(), aadData, aadLen, out.data(), out.size());

  if (res < 0) {
    throw std::runtime_error("AEAD encrypt failed");
  }

  return ArrayBuffer::copy(out.data(), res);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::aeadDecrypt(const std::string &algorithm,
                              const std::shared_ptr<ArrayBuffer> &key,
                              const std::shared_ptr<ArrayBuffer> &nonce,
                              const std::shared_ptr<ArrayBuffer> &ciphertext,
                              const std::shared_ptr<ArrayBuffer> &aad) {
  if (!key || !nonce || !ciphertext)
    throw std::runtime_error("AEAD decrypt: invalid input");

  const uint8_t *aadData = aad ? aad->data() : nullptr;
  size_t aadLen = aad ? aad->size() : 0;

  // First call to get output size
  int32_t outLen = rn_crypto_aead_decrypt(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), nonce->data(), nonce->size(),
      ciphertext->data(), ciphertext->size(), aadData, aadLen, nullptr, 0);

  if (outLen < 0) {
    throw std::runtime_error("AEAD decrypt failed: authentication error");
  }

  std::vector<uint8_t> out(outLen);
  int32_t res = rn_crypto_aead_decrypt(
      reinterpret_cast<const uint8_t *>(algorithm.c_str()), algorithm.length(),
      key->data(), key->size(), nonce->data(), nonce->size(),
      ciphertext->data(), ciphertext->size(), aadData, aadLen, out.data(),
      out.size());

  if (res < 0) {
    throw std::runtime_error("AEAD decrypt failed: authentication error");
  }

  return ArrayBuffer::copy(out.data(), res);
}

// ==================== AES-KW (RFC 3394) ====================

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::aesKwWrap(const std::shared_ptr<ArrayBuffer> &kek,
                            const std::shared_ptr<ArrayBuffer> &key) {
  if (!kek || !key)
    throw std::runtime_error("AES-KW wrap: invalid input");

  // First call to get output size
  int32_t outLen = rn_crypto_aes_kw_wrap(kek->data(), kek->size(), key->data(),
                                         key->size(), nullptr);
  if (outLen < 0) {
    throw std::runtime_error("AES-KW wrap failed");
  }

  std::vector<uint8_t> out(outLen);
  int32_t res = rn_crypto_aes_kw_wrap(kek->data(), kek->size(), key->data(),
                                      key->size(), out.data());
  if (res < 0) {
    throw std::runtime_error("AES-KW wrap failed");
  }

  return ArrayBuffer::copy(out.data(), res);
}

std::shared_ptr<ArrayBuffer>
HybridNodeCrypto::aesKwUnwrap(const std::shared_ptr<ArrayBuffer> &kek,
                              const std::shared_ptr<ArrayBuffer> &wrapped) {
  if (!kek || !wrapped)
    throw std::runtime_error("AES-KW unwrap: invalid input");

  // First call to get output size
  int32_t outLen = rn_crypto_aes_kw_unwrap(
      kek->data(), kek->size(), wrapped->data(), wrapped->size(), nullptr);
  if (outLen < 0) {
    throw std::runtime_error("AES-KW unwrap failed");
  }

  std::vector<uint8_t> out(outLen);
  int32_t res = rn_crypto_aes_kw_unwrap(
      kek->data(), kek->size(), wrapped->data(), wrapped->size(), out.data());
  if (res < 0) {
    throw std::runtime_error("AES-KW unwrap failed");
  }

  return ArrayBuffer::copy(out.data(), res);
}

// ==================== DH KeyObject Shared Secret ====================

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::dhComputeSecretFromKeys(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &privateKey,
    const std::shared_ptr<HybridHybridKeyObjectSpec> &publicKey) {
  if (!privateKey || !publicKey)
    throw std::runtime_error("dhComputeSecretFromKeys: invalid input");

  auto privNative = std::dynamic_pointer_cast<HybridKeyObject>(privateKey);
  auto pubNative = std::dynamic_pointer_cast<HybridKeyObject>(publicKey);

  if (!privNative || !privNative->getNativeKey() || !pubNative ||
      !pubNative->getNativeKey()) {
    throw std::runtime_error("dhComputeSecretFromKeys: invalid key objects");
  }

  // First call to get length
  int32_t len = rn_crypto_dh_compute_secret_from_keys(
      privNative->getNativeKey(), pubNative->getNativeKey(), nullptr);
  if (len < 0) {
    throw std::runtime_error("dhComputeSecretFromKeys failed");
  }

  std::vector<uint8_t> out(len);
  int32_t res = rn_crypto_dh_compute_secret_from_keys(
      privNative->getNativeKey(), pubNative->getNativeKey(), out.data());
  if (res < 0) {
    throw std::runtime_error("dhComputeSecretFromKeys failed");
  }

  return ArrayBuffer::copy(out.data(), res);
}

// ==================== DH KeyObject Factory ====================

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectDhPrivate(
    const std::shared_ptr<ArrayBuffer> &prime,
    const std::shared_ptr<ArrayBuffer> &generator,
    const std::shared_ptr<ArrayBuffer> &privateValue) {
  if (!prime || !generator || !privateValue)
    return nullptr;
  ::KeyObject *key = rn_crypto_key_object_new_dh_private(
      prime->data(), prime->size(), generator->data(), generator->size(),
      privateValue->data(), privateValue->size());
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

std::shared_ptr<HybridHybridKeyObjectSpec>
HybridNodeCrypto::createKeyObjectDhPublic(
    const std::shared_ptr<ArrayBuffer> &prime,
    const std::shared_ptr<ArrayBuffer> &generator,
    const std::shared_ptr<ArrayBuffer> &publicValue) {
  if (!prime || !generator || !publicValue)
    return nullptr;
  ::KeyObject *key = rn_crypto_key_object_new_dh_public(
      prime->data(), prime->size(), generator->data(), generator->size(),
      publicValue->data(), publicValue->size());
  if (!key)
    return nullptr;
  return std::make_shared<HybridKeyObject>(key);
}

// ==================== ML-KEM Complete API ====================

MLKEMKeyPairResult HybridNodeCrypto::mlkemKeygen(double level) {
  int32_t lvl = static_cast<int32_t>(level);
  ::MLKEMKeyPair *kp = rn_crypto_mlkem_keygen(lvl);
  if (!kp) {
    throw std::runtime_error("ML-KEM Key Generation failed");
  }

  auto ek = ArrayBuffer::copy(kp->encapsulation_key, kp->encapsulation_key_len);
  auto dk = ArrayBuffer::copy(kp->decapsulation_key, kp->decapsulation_key_len);
  rn_crypto_mlkem_keypair_free(kp);

  return MLKEMKeyPairResult{ek, dk};
}

MLKEMOneshotResult HybridNodeCrypto::mlkemEncapsulate(
    double level, const std::shared_ptr<ArrayBuffer> &encapsulationKey) {
  if (!encapsulationKey)
    throw std::runtime_error("ML-KEM encapsulate: invalid encapsulation key");

  int32_t lvl = static_cast<int32_t>(level);

  // Get expected sizes
  size_t ct_cap = rn_crypto_mlkem_ct_len(lvl);
  size_t ss_cap = 32; // Shared secret is always 32 bytes

  std::vector<uint8_t> ct(ct_cap);
  std::vector<uint8_t> ss(ss_cap);
  size_t ct_len = 0, ss_len = 0;

  int32_t res = rn_crypto_mlkem_encapsulate(lvl, encapsulationKey->data(),
                                            encapsulationKey->size(), ct.data(),
                                            &ct_len, ss.data(), &ss_len);

  if (res != 0) {
    throw std::runtime_error("ML-KEM encapsulate failed");
  }

  return MLKEMOneshotResult{ArrayBuffer::copy(ct.data(), ct_len),
                            ArrayBuffer::copy(ss.data(), ss_len)};
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::mlkemDecapsulate(
    double level, const std::shared_ptr<ArrayBuffer> &decapsulationKey,
    const std::shared_ptr<ArrayBuffer> &ciphertext) {
  if (!decapsulationKey || !ciphertext)
    throw std::runtime_error("ML-KEM decapsulate: invalid input");

  int32_t lvl = static_cast<int32_t>(level);

  std::vector<uint8_t> ss(32); // Shared secret is always 32 bytes
  size_t ss_len = 0;

  int32_t res = rn_crypto_mlkem_decapsulate(
      lvl, decapsulationKey->data(), decapsulationKey->size(),
      ciphertext->data(), ciphertext->size(), ss.data(), &ss_len);

  if (res != 0) {
    throw std::runtime_error("ML-KEM decapsulate failed");
  }

  return ArrayBuffer::copy(ss.data(), ss_len);
}

double HybridNodeCrypto::mlkemEkLen(double level) {
  return static_cast<double>(
      rn_crypto_mlkem_ek_len(static_cast<int32_t>(level)));
}

double HybridNodeCrypto::mlkemDkLen(double level) {
  return static_cast<double>(
      rn_crypto_mlkem_dk_len(static_cast<int32_t>(level)));
}

double HybridNodeCrypto::mlkemCtLen(double level) {
  return static_cast<double>(
      rn_crypto_mlkem_ct_len(static_cast<int32_t>(level)));
}

double HybridNodeCrypto::mlkemSsLen(double level) {
  return static_cast<double>(
      rn_crypto_mlkem_ss_len(static_cast<int32_t>(level)));
}

// ==================== Generic KEM (ML-KEM, DHKEM, RSASVE) ====================

MLKEMOneshotResult HybridNodeCrypto::kemEncapsulate(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key) {
  if (!key)
    throw std::runtime_error("kemEncapsulate: invalid key");

  auto keyNative = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!keyNative || !keyNative->getNativeKey()) {
    throw std::runtime_error("kemEncapsulate: invalid key object");
  }

  std::vector<uint8_t> ct(2048);
  std::vector<uint8_t> ss(1024);
  size_t ct_len = ct.size();
  size_t ss_len = ss.size();

  int32_t res = rn_crypto_kem_encapsulate(keyNative->getNativeKey(), ct.data(),
                                          &ct_len, ss.data(), &ss_len);
  if (res == -3) {
    ct.resize(ct_len);
    ss.resize(ss_len);
    res = rn_crypto_kem_encapsulate(keyNative->getNativeKey(), ct.data(),
                                    &ct_len, ss.data(), &ss_len);
  }
  if (res != 0) {
    throw std::runtime_error("Failed to perform encapsulation");
  }

  return MLKEMOneshotResult{ArrayBuffer::copy(ct.data(), ct_len),
                            ArrayBuffer::copy(ss.data(), ss_len)};
}

std::shared_ptr<ArrayBuffer> HybridNodeCrypto::kemDecapsulate(
    const std::shared_ptr<HybridHybridKeyObjectSpec> &key,
    const std::shared_ptr<ArrayBuffer> &ciphertext) {
  if (!key || !ciphertext)
    throw std::runtime_error("kemDecapsulate: invalid input");

  auto keyNative = std::dynamic_pointer_cast<HybridKeyObject>(key);
  if (!keyNative || !keyNative->getNativeKey()) {
    throw std::runtime_error("kemDecapsulate: invalid key object");
  }

  std::vector<uint8_t> ss(1024);
  size_t ss_len = ss.size();

  int32_t res = rn_crypto_kem_decapsulate(
      keyNative->getNativeKey(), ciphertext->data(), ciphertext->size(),
      ss.data(), &ss_len);
  if (res == -3) {
    ss.resize(ss_len);
    res = rn_crypto_kem_decapsulate(
        keyNative->getNativeKey(), ciphertext->data(), ciphertext->size(),
        ss.data(), &ss_len);
  }
  if (res != 0) {
    throw std::runtime_error("Failed to perform decapsulation");
  }

  return ArrayBuffer::copy(ss.data(), ss_len);
}

} // namespace margelo::nitro::node_crypto
