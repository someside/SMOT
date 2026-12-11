
#ifndef CRYPTO_PSK_H
#define CRYPTO_PSK_H

#include "../sm2/random.h"

#include <vector>
#include <array>
#include <cstdint>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <stdexcept>

#ifdef _WIN32

#include <windows.h>

#else

#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

#endif

class PSK {
public:
    using byte = std::uint8_t;
    using Bytes = std::vector<byte>;

    static constexpr std::size_t KEY_SIZE = 32;

    // =================================
    // 1. 密钥合法性检查
    // =================================

    static void validate(const Bytes& key) {

        if (key.size() != KEY_SIZE) {
            throw std::invalid_argument(
                "PSK must contain exactly 32 bytes"
            );
        }

        // 拒绝明显无效的全零密钥
        bool allZero = std::all_of(
            key.begin(),
            key.end(),
            [](byte b) {
                return b == 0;
            }
        );

        if (allZero) {
            throw std::invalid_argument(
                "All-zero PSK is forbidden"
            );
        }
    }

    // =================================
    // 2. 生成随机 PSK
    // =================================

    static Bytes generate() {

        while (true) {

            Bytes key = CryptoRandom::bytes(KEY_SIZE);

            if (std::any_of(
                    key.begin(),
                    key.end(),
                    [](byte b) {
                        return b != 0;
                    }
                )) {

                return key;
            }
        }
    }

    // =================================
    // 3. 保存密钥
    // =================================

    static void save(
        const std::filesystem::path& path,
        const Bytes& key
    ) {
        validate(key);

#ifdef _WIN32

        // CREATE_NEW：
        // 如果文件已经存在，则直接失败

        HANDLE file = CreateFileW(
            path.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );

        if (file == INVALID_HANDLE_VALUE) {
            throw std::runtime_error(
                "Cannot create PSK file"
            );
        }

        DWORD written = 0;

        BOOL success = WriteFile(
            file,
            key.data(),
            static_cast<DWORD>(key.size()),
            &written,
            nullptr
        );

        BOOL closed = CloseHandle(file);

        if (!success ||
            written != KEY_SIZE ||
            !closed) {

            throw std::runtime_error(
                "PSK file write failed"
            );
        }

#else

        // O_EXCL：禁止覆盖已有文件
        // 0600：仅文件所有者可以读写

        int fd = ::open(
            path.c_str(),
            O_WRONLY | O_CREAT | O_EXCL,
            0600
        );

        if (fd < 0) {
            throw std::runtime_error(
                "Cannot create PSK file"
            );
        }

        std::size_t written = 0;

        while (written < key.size()) {

            auto count = ::write(
                fd,
                key.data() + written,
                key.size() - written
            );

            if (count < 0 && errno == EINTR) {
                continue;
            }

            if (count <= 0) {
                ::close(fd);

                throw std::runtime_error(
                    "PSK file write failed"
                );
            }

            written +=
                static_cast<std::size_t>(count);
        }

        if (::close(fd) != 0) {
            throw std::runtime_error(
                "Cannot close PSK file"
            );
        }

#endif
    }

    // =================================
    // 4. 加载密钥
    // =================================

    static Bytes load(
        const std::filesystem::path& path
    ) {
        if (!std::filesystem::is_regular_file(path)) {
            throw std::runtime_error(
                "PSK is not a regular file"
            );
        }

        std::ifstream in(
            path,
            std::ios::binary
        );

        if (!in) {
            throw std::runtime_error(
                "Cannot open PSK file"
            );
        }

        // 多读取一个字节，
        // 用来检测文件是否超过 32 字节

        std::array<byte, KEY_SIZE + 1> buffer{};

        in.read(
            reinterpret_cast<char*>(buffer.data()),
            static_cast<std::streamsize>(
                buffer.size()
            )
        );

        if (in.bad()) {
            throw std::runtime_error(
                "PSK read failed"
            );
        }

        if (in.gcount() != KEY_SIZE) {
            throw std::invalid_argument(
                "Invalid PSK file size"
            );
        }

        Bytes key(
            buffer.begin(),
            buffer.begin() + KEY_SIZE
        );

        validate(key);

        return key;
    }
};

#endif
