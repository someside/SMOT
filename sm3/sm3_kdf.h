
#ifndef SM3_KDF_H
#define SM3_KDF_H

#include "sm3.h"
#include <algorithm>
#include <stdexcept>
#include <limits>

class SM3_KDF {
public:
    using byte = SM3::byte;
    using Bytes = SM3::Bytes;

    // 派生任意指定字节长度的密钥材料
    static Bytes derive(
        const Bytes& Z,
        std::size_t outLen
    ) {
        constexpr uint64_t MAX_LEN =
            (uint64_t(0xffffffff) * 32) - 1;

        if (outLen > MAX_LEN) {
            throw std::length_error("KDF output too long");
        }

        Bytes result;
        result.reserve(outLen);

        if (outLen == 0) {
            return result;
        }

        // 使用 64 bit 保存循环计数，
        // 避免最后一次 32 bit 自增发生回绕
        uint64_t counter = 1;

        // 拼接四个字节的计数器
        Bytes input = Z;

        if (input.max_size() - input.size() < 4) {
            throw std::length_error("KDF input too long");
        }

        input.resize(Z.size() + 4);

        std::size_t pos = Z.size();

        while (result.size() < outLen) {

            // 写入 32 bit 大端序计数器
            input[pos]     = byte(counter >> 24);
            input[pos + 1] = byte(counter >> 16);
            input[pos + 2] = byte(counter >> 8);
            input[pos + 3] = byte(counter);

            // 计算 SM3(Z || counter)
            auto digest = SM3::hash(input);

            // 计算需要保留多少字节
            std::size_t len = std::min(
                digest.size(),
                outLen - result.size()
            );

            result.insert(
                result.end(),
                digest.begin(),
                digest.begin() + len
            );

            counter++;
        }

        return result;
    }
};

#endif
