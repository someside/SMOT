
#ifndef CRYPTO_RANDOM_H
#define CRYPTO_RANDOM_H

#include <cstdint>
#include <cstddef>
#include <vector>
#include <stdexcept>

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <bcrypt.h>

#else
#include <fstream>
#endif

class CryptoRandom {
public:
    using byte = uint8_t;
    using Bytes = std::vector<byte>;

    // 生成指定数量的安全随机字节
    static Bytes bytes(std::size_t len) {
        Bytes result(len);

        if (len == 0) {
            return result;
        }

#ifdef _WIN32

        // 分批调用，避免长度类型溢出
        std::size_t pos = 0;

        while (pos < len) {
            std::size_t remaining = len - pos;

            ULONG count = static_cast<ULONG>(
                remaining > 65536 ? 65536 : remaining
            );

            NTSTATUS status = BCryptGenRandom(
                nullptr,
                result.data() + pos,
                count,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG
            );

            if (status != 0) {
                throw std::runtime_error(
                    "BCryptGenRandom failed"
                );
            }

            pos += count;
        }

#else

        std::ifstream in(
            "/dev/urandom",
            std::ios::binary
        );

        if (!in) {
            throw std::runtime_error(
                "Cannot open /dev/urandom"
            );
        }

        std::size_t pos = 0;

        while (pos < len) {
            std::size_t remaining = len - pos;

            std::size_t count =
                remaining > 65536 ? 65536 : remaining;

            if (!in.read(
                reinterpret_cast<char*>(
                    result.data() + pos
                ),
                static_cast<std::streamsize>(count)
            )) {
                throw std::runtime_error(
                    "Random generation failed"
                );
            }

            pos += count;
        }

#endif

        return result;
    }
};

#endif