
#ifndef CRYPTO_SM3_HMAC_H
#define CRYPTO_SM3_HMAC_H

#include "sm3.h"

#include <array>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <algorithm>

class SM3_HMAC {
public:
    using byte = std::uint8_t;
    using Bytes = std::vector<byte>;
    using Digest = SM3::Digest;

    // SM3 分组长度：512 bit
    static constexpr std::size_t BLOCK_SIZE = 64;

    // SM3 摘要长度：256 bit
    static constexpr std::size_t TAG_SIZE = 32;

private:
    using KeyBlock = std::array<byte, BLOCK_SIZE>;

    static constexpr byte IPAD = 0x36;
    static constexpr byte OPAD = 0x5c;

    // =================================
    // 1. 密钥规范化
    // =================================

    static KeyBlock normalizeKey(const Bytes& key) {

        // 初始化为全零
        KeyBlock K0{};

        if (key.size() > BLOCK_SIZE) {

            // 密钥超过 64 字节：
            // 先计算 SM3，再补零
            Digest digest = SM3::hash(key);

            std::copy(
                digest.begin(),
                digest.end(),
                K0.begin()
            );

        } else {

            // 密钥不超过 64 字节：
            // 直接复制，其余位置保持为零
            std::copy(
                key.begin(),
                key.end(),
                K0.begin()
            );
        }

        return K0;
    }

public:

    // =================================
    // 2. 生成 HMAC-SM3
    // =================================

    static Digest mac(
        const Bytes& key,
        const Bytes& message
    ) {

        // 规范化密钥
        KeyBlock K0 = normalizeKey(key);

        // 内层与外层杂凑输入
        Bytes inner(BLOCK_SIZE);
        Bytes outer(BLOCK_SIZE);

        for (std::size_t i = 0; i < BLOCK_SIZE; i++) {

            inner[i] = K0[i] ^ IPAD;

            outer[i] = K0[i] ^ OPAD;
        }

        // 内层：
        // h1 = SM3((K0 xor ipad) || M)

        inner.insert(
            inner.end(),
            message.begin(),
            message.end()
        );

        Digest h1 = SM3::hash(inner);

        // 外层：
        // T = SM3((K0 xor opad) || h1)

        outer.insert(
            outer.end(),
            h1.begin(),
            h1.end()
        );

        return SM3::hash(outer);
    }

    // =================================
    // 3. 认证码比较
    // =================================

    static bool equalTag(
        const Digest& a,
        const Digest& b
    ) {

        unsigned int diff = 0;

        for (std::size_t i = 0; i < TAG_SIZE; i++) {

            diff |= a[i] ^ b[i];
        }

        return diff == 0;
    }

    // =================================
    // 4. 消息认证码验证
    // =================================

    static bool verify(
        const Bytes& key,
        const Bytes& message,
        const Digest& receivedTag
    ) {

        Digest expectedTag = mac(
            key,
            message
        );

        return equalTag(
            expectedTag,
            receivedTag
        );
    }
};

#endif
