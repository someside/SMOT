
#ifndef CRYPTO_FILE_IO_H
#define CRYPTO_FILE_IO_H

#include "bytes.h"

#include <filesystem>
#include <fstream>
#include <array>
#include <system_error>

namespace file_io {

using Bytes = wire::Bytes;
using byte = wire::byte;

namespace fs = std::filesystem;

// ================================
// 1. 读取二进制文件
// ================================

inline Bytes read(const fs::path& path) {

    if (!fs::is_regular_file(path)) {
        throw std::runtime_error(
            "Not a regular file"
        );
    }

    if (fs::file_size(path) > wire::MAX_CONTENT) {
        throw std::length_error(
            "File exceeds 16 MiB limit"
        );
    }

    std::ifstream in(
        path,
        std::ios::binary
    );

    if (!in) {
        throw std::runtime_error(
            "Cannot open input file"
        );
    }

    Bytes result;

    // 每次读取 64 KiB
    std::array<byte, 64 * 1024> buffer{};

    while (true) {

        in.read(
            reinterpret_cast<char*>(buffer.data()),
            static_cast<std::streamsize>(buffer.size())
        );

        std::size_t count =
            static_cast<std::size_t>(in.gcount());

        // 防止文件在读取过程中变大
        if (count > wire::MAX_CONTENT - result.size()) {
            throw std::length_error(
                "File exceeds 16 MiB limit"
            );
        }

        result.insert(
            result.end(),
            buffer.begin(),
            buffer.begin() + count
        );

        if (in.bad() || (in.fail() && !in.eof())) {
            throw std::runtime_error(
                "File read failed"
            );
        }

        if (in.eof()) {
            break;
        }
    }

    return result;
}

// ================================
// 2. 写入二进制文件
// ================================

inline void write(
    const fs::path& path,
    const Bytes& data,
    bool overwrite = false
) {
    if (data.size() > wire::MAX_CONTENT) {
        throw std::length_error(
            "Output file too large"
        );
    }

    // 默认拒绝覆盖已有文件
    if (!overwrite) {
        std::error_code ec;

        auto status = fs::symlink_status(path, ec);

        if (ec &&
            ec != std::errc::no_such_file_or_directory) {

            throw std::runtime_error(
                "Cannot inspect output path"
            );
        }

        if (status.type() != fs::file_type::not_found) {
            throw std::runtime_error(
                "Output file already exists"
            );
        }
    }

    std::ofstream out(
        path,
        std::ios::binary | std::ios::trunc
    );

    if (!out) {
        throw std::runtime_error(
            "Cannot open output file"
        );
    }

    if (!data.empty()) {
        out.write(
            reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size())
        );
    }

    out.close();

    if (!out) {
        throw std::runtime_error(
            "File write failed"
        );
    }
}

} // namespace file_io

#endif
