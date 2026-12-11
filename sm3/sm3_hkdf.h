
#ifndef CRYPTO_SM3_HKDF_H
#define CRYPTO_SM3_HKDF_H

#include "sm3_hmac.h"

#include <vector>
#include <array>
#include <algorithm>
#include <cstddef>
#include <stdexcept>

class SM3_HKDF {
public:
    using byte = SM3_HMAC::byte;
    using Bytes = SM3_HMAC::Bytes;
    using Digest = SM3_HMAC::Digest;

    static constexpr std::size_t HASH_SIZE = 32;

    static constexpr std::size_t MAX_OUTPUT =
        255 * HASH_SIZE;

    // =================================
    // 1. Extract：提取伪随机密钥
    // =================================

    static Digest extract(
        const Bytes& salt,
        const Bytes& ikm
    ) {
        // 如果没有提供 salt，
        // 则使用 32 字节的全零数组

        if (salt.empty()) {
            return SM3_HMAC::mac(
                Bytes(HASH_SIZE, 0),
                ikm
            );
        }

        // PRK = HMAC(salt, IKM)
        return SM3_HMAC::mac(salt, ikm);
    }

    // =================================
    // 2. Expand：扩展密钥
    // =================================

    static Bytes expand(
        const Digest& prk,
        const Bytes& info,
        std::size_t length
    ) {
        if (length > MAX_OUTPUT) {
            throw std::length_error(
                "HKDF output exceeds 8160 bytes"
            );
        }

        Bytes key(prk.begin(), prk.end());

        Bytes result;
        result.reserve(length);

        // T0 为空字节串
        Bytes previous;

        std::size_t rounds =
            (length + HASH_SIZE - 1) / HASH_SIZE;

        for (std::size_t i = 1; i <= rounds; i++) {

            // input = T_(i-1) || info || i

            Bytes input = previous;

            input.insert(
                input.end(),
                info.begin(),
                info.end()
            );

            // 单字节计数器
            input.push_back(
                static_cast<byte>(i)
            );

            // Ti = HMAC(PRK, input)
            Digest block =
                SM3_HMAC::mac(key, input);

            previous.assign(
                block.begin(),
                block.end()
            );

            // 最后一轮可能不需要完整的 32 字节
            std::size_t count = std::min(
                HASH_SIZE,
                length - result.size()
            );

            result.insert(
                result.end(),
                block.begin(),
                block.begin() + count
            );
        }

        return result;
    }

    // =================================
    // 3. 完整 HKDF
    // =================================

    static Bytes derive(
        const Bytes& salt,
        const Bytes& ikm,
        const Bytes& info,
        std::size_t length
    ) {
        if (length > MAX_OUTPUT) {
            throw std::length_error(
                "HKDF output too large"
            );
        }

        Digest prk = extract(salt, ikm);

        return expand(prk, info, length);
    }
};

#endif
