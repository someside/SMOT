
#ifndef SM4_CTR_H
#define SM4_CTR_H

#include "sm4.h"
#include <vector>
#include <algorithm>
#include <stdexcept>
#include <cstddef>

class SM4_CTR {
public:
    using byte = SM4::byte;
    using Block = SM4::Block;
    using Key = SM4::Key;
    using Bytes = std::vector<byte>;

private:
    SM4 sm4_;

    // 128 bit 计数器自增（大端序）
    static void incrementCounter(Block& counter) {
        for (int i = 15; i >= 0; i--) {
            counter[i]++;

            if (counter[i] != 0) {
                return;
            }
        }

        throw std::overflow_error("Counter overflow");
    }

public:
    // 构造函数
    explicit SM4_CTR(const Key& key)
        : sm4_(key) {}

    // CTR 加解密的共同实现
    Bytes crypt(
        const Bytes& input,
        const Block& initialCounter
    ) const {
        // 拷贝初始计数器
        Block counter = initialCounter;

        // 密文和明文长度相同
        Bytes output(input.size());

        std::size_t i = 0;

        while (i < input.size()) {

            // 加密计数器，产生密钥流
            Block stream = sm4_.encryptBlock(counter);

            // 当前分组实际长度
            std::size_t len = std::min(
                std::size_t(16),
                input.size() - i
            );

            // 异或
            for (std::size_t j = 0; j < len; j++) {
                output[i + j] = input[i + j] ^ stream[j];
            }

            i += len;

            // 还有数据才需要增加计数器
            if (i < input.size()) {
                incrementCounter(counter);
            }
        }

        return output;
    }

    // CTR 加密接口
    Bytes encrypt(
        const Bytes& plaintext,
        const Block& initialCounter
    ) const {
        return crypt(plaintext, initialCounter);
    }

    // CTR 解密接口
    Bytes decrypt(
        const Bytes& ciphertext,
        const Block& initialCounter
    ) const {
        return crypt(ciphertext, initialCounter);
    }
};

#endif
