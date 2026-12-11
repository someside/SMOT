
#ifndef CRYPTO_BYTES_H
#define CRYPTO_BYTES_H

#include <cstdint>
#include <cstddef>
#include <vector>
#include <array>
#include <algorithm>
#include <stdexcept>

namespace wire {

using byte = std::uint8_t;
using Bytes = std::vector<byte>;

// 第一版系统的容量限制
inline constexpr std::size_t MAX_CONTENT =
    16 * 1024 * 1024;

inline constexpr std::size_t MAX_NAME = 255;

inline constexpr std::size_t PAD_BLOCK = 4096;

// 给文件名、元数据及填充预留空间
inline constexpr std::size_t MAX_PAYLOAD =
    MAX_CONTENT + PAD_BLOCK;

// 拼接任意字节容器
template<typename T>
inline void append(Bytes& dest, const T& src) {
    dest.insert(
        dest.end(),
        src.begin(),
        src.end()
    );
}

// 写入 16 bit 大端序整数
inline void put16(Bytes& out, std::uint16_t x) {
    out.push_back(byte(x >> 8));
    out.push_back(byte(x));
}

// 写入 32 bit 大端序整数
inline void put32(Bytes& out, std::uint32_t x) {
    for (int i = 3; i >= 0; i--) {
        out.push_back(byte(x >> (8 * i)));
    }
}

// 写入 64 bit 大端序整数
inline void put64(Bytes& out, std::uint64_t x) {
    for (int i = 7; i >= 0; i--) {
        out.push_back(byte(x >> (8 * i)));
    }
}

// ================================
// 安全字节流读取器
// ================================

class Reader {
private:
    const Bytes& data_;
    std::size_t pos_ = 0;

    // 检查剩余数据是否足够
    void require(std::size_t n) const {
        if (n > remaining()) {
            throw std::invalid_argument(
                "Truncated byte stream"
            );
        }
    }

public:
    explicit Reader(const Bytes& data)
        : data_(data) {}

    std::size_t remaining() const {
        return data_.size() - pos_;
    }

    std::size_t position() const {
        return pos_;
    }

    bool empty() const {
        return remaining() == 0;
    }

    // 读取一个字节
    byte u8() {
        require(1);

        return data_[pos_++];
    }

    // 读取 16 bit 大端序整数
    std::uint16_t u16() {
        std::uint16_t result = 0;

        for (int i = 0; i < 2; i++) {
            result = std::uint16_t(
                (result << 8) | u8()
            );
        }

        return result;
    }

    // 读取 32 bit 大端序整数
    std::uint32_t u32() {
        std::uint32_t result = 0;

        for (int i = 0; i < 4; i++) {
            result = (result << 8) | u8();
        }

        return result;
    }

    // 读取 64 bit 大端序整数
    std::uint64_t u64() {
        std::uint64_t result = 0;

        for (int i = 0; i < 8; i++) {
            result = (result << 8) | u8();
        }

        return result;
    }

    // 读取固定长度的字节数组
    template<std::size_t N>
    std::array<byte, N> array() {
        require(N);

        std::array<byte, N> result{};

        std::copy_n(
            data_.begin() + pos_,
            N,
            result.begin()
        );

        pos_ += N;

        return result;
    }

    // 读取指定长度的动态字节数组
    Bytes bytes(std::size_t n) {
        require(n);

        Bytes result(
            data_.begin() + pos_,
            data_.begin() + pos_ + n
        );

        pos_ += n;

        return result;
    }

    // 检查是否存在未解析的额外数据
    void finish() const {
        if (!empty()) {
            throw std::invalid_argument(
                "Unexpected trailing bytes"
            );
        }
    }
};

} // namespace wire

#endif
