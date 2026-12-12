
#ifndef SM4_GCM_H
#define SM4_GCM_H

#include "sm4.h"
#include <vector>
#include <array>
#include <algorithm>
#include <optional>
#include <stdexcept>
#include <cstdint>
#include <cstddef>

class SM4_GCM {
public:
    using byte = SM4::byte;
    using Block = SM4::Block;
    using Key = SM4::Key;
    using Bytes = std::vector<byte>;
    using Nonce = std::array<byte, 12>;

    // 认证加密的输出
    struct Ciphertext {
        Nonce nonce;
        Bytes data;
        Block tag;
    };

private:
    SM4 sm4_;

    // GHASH 认证子密钥
    Block H_;

    // 两个分组异或
    static Block xorBlock(
        const Block& X,
        const Block& Y
    ) {
        Block Z{};

        for (int i = 0; i < 16; i++) {
            Z[i] = X[i] ^ Y[i];
        }

        return Z;
    }

    // 128 bit 整体右移一位
    static void shiftRight(Block& V) {
        byte carry = 0;

        for (int i = 0; i < 16; i++) {
            byte nextCarry = V[i] & 1;

            V[i] = (V[i] >> 1) | (carry << 7);

            carry = nextCarry;
        }
    }

    // GF(2^128) 有限域乘法
    static Block gfMul(
        const Block& X,
        const Block& Y
    ) {
        Block Z{};
        Block V = Y;

        for (int i = 0; i < 128; i++) {

            int bit =
                (X[i / 8] >> (7 - i % 8)) & 1;

            if (bit) {
                Z = xorBlock(Z, V);
            }

            bool lsb = V[15] & 1;

            shiftRight(V);

            if (lsb) {
                V[0] ^= 0xe1;
            }
        }

        return Z;
    }

    // uint64_t 转换为大端字节序
    static void store64(
        uint64_t x,
        byte* p
    ) {
        for (int i = 7; i >= 0; i--) {
            p[i] = byte(x & 0xff);
            x >>= 8;
        }
    }

    // GHASH 分组处理，末尾自动补零
    static void ghashUpdate(
        Block& Y,
        const Block& H,
        const Bytes& data
    ) {
        std::size_t i = 0;

        while (i < data.size()) {
            Block X{};

            std::size_t len = std::min(
                std::size_t(16),
                data.size() - i
            );

            for (std::size_t j = 0; j < len; j++) {
                X[j] = data[i + j];
            }

            Y = gfMul(xorBlock(Y, X), H);

            i += len;
        }
    }

    // 完整 GHASH
    static Block ghash(
        const Block& H,
        const Bytes& aad,
        const Bytes& ciphertext
    ) {
        Block Y{};

        ghashUpdate(Y, H, aad);
        ghashUpdate(Y, H, ciphertext);

        Block lengthBlock{};

        store64(
            uint64_t(aad.size()) * 8,
            lengthBlock.data()
        );

        store64(
            uint64_t(ciphertext.size()) * 8,
            lengthBlock.data() + 8
        );

        return gfMul(
            xorBlock(Y, lengthBlock), H
        );
    }

    // 生成 J0 = Nonce || 0x00000001
    static Block makeJ0(const Nonce& nonce) {
        Block J0{};

        for (int i = 0; i < 12; i++) {
            J0[i] = nonce[i];
        }

        J0[15] = 1;

        return J0;
    }

    // GCM 专用计数器自增
    static void inc32(Block& counter) {
        for (int i = 15; i >= 12; i--) {
            counter[i]++;

            if (counter[i] != 0) {
                return;
            }
        }
    }

    // CTR 加解密
    Bytes gctr(
        const Bytes& input,
        Block counter
    ) const {

        const std::size_t n = input.size();

        Bytes output(n);

        // 完整分组覆盖的字节数
        const std::size_t full = n - n % 16;

        // =====================================
        // 1. 处理完整的 128 bit 分组
        // =====================================

        for (std::size_t i = 0; i < full; i += 16) {

            Block stream =
                sm4_.encryptBlock(counter);

            for (std::size_t j = 0; j < 16; ++j) {

                output[i + j] =
                    input[i + j] ^ stream[j];
            }

            // 仅在仍有数据需要处理时更新计数器
            if (i + 16 < n) {
                inc32(counter);
            }
        }

        // =====================================
        // 2. 处理不足 128 bit 的尾部数据
        // =====================================

        if (full < n) {

            Block stream =
                sm4_.encryptBlock(counter);

            const std::size_t remaining = n - full;

            for (std::size_t j = 0; j < remaining; ++j) {

                output.at(full + j) =
                    input.at(full + j) ^ stream[j];
            }
        }

        return output;
    }

    // 计算认证标签
    Block makeTag(
        const Block& J0,
        const Bytes& aad,
        const Bytes& ciphertext
    ) const {
        Block S = ghash(H_, aad, ciphertext);

        Block mask = sm4_.encryptBlock(J0);

        return xorBlock(mask, S);
    }

    // 比较认证标签，不在发现差异时提前退出
    static bool equalTag(
        const Block& A,
        const Block& B
    ) {
        unsigned int diff = 0;

        for (int i = 0; i < 16; i++) {
            diff |= A[i] ^ B[i];
        }

        return diff == 0;
    }

    // 检查 GCM 数据长度限制
    static void checkLength(
        std::size_t dataLen,
        std::size_t aadLen
    ) {
        constexpr uint64_t MAX_DATA =
            (uint64_t(1) << 36) - 32;

        constexpr uint64_t MAX_AAD =
            (uint64_t(1) << 61) - 1;

        if (dataLen > MAX_DATA) {
            throw std::length_error(
                "GCM message too long"
            );
        }

        if (aadLen > MAX_AAD) {
            throw std::length_error(
                "GCM AAD too long"
            );
        }
    }

public:
    explicit SM4_GCM(const Key& key)
        : sm4_(key),
          H_(sm4_.encryptBlock(Block{})) {}

    // 认证加密
    Ciphertext encrypt(
        const Bytes& plaintext,
        const Nonce& nonce,
        const Bytes& aad = {}
    ) const {
        checkLength(plaintext.size(), aad.size());

        Block J0 = makeJ0(nonce);

        Block counter = J0;
        inc32(counter);

        Bytes ciphertext = gctr(plaintext, counter);

        Block tag = makeTag(
            J0, aad, ciphertext
        );

        return Ciphertext{
            nonce,
            std::move(ciphertext),
            tag
        };
    }

    // 认证解密
    std::optional<Bytes> decrypt(
        const Ciphertext& ciphertext,
        const Bytes& aad = {}
    ) const {
        checkLength(
            ciphertext.data.size(),
            aad.size()
        );

        Block J0 = makeJ0(ciphertext.nonce);

        // 重新计算认证标签
        Block expectedTag = makeTag(
            J0, aad, ciphertext.data
        );

        // 认证失败，拒绝返回明文
        if (!equalTag(expectedTag, ciphertext.tag)) {
            return std::nullopt;
        }

        Block counter = J0;
        inc32(counter);

        return gctr(ciphertext.data, counter);
    }
};

#endif
