
#ifndef SM3_H
#define SM3_H

#include <cstdint>
#include <array>
#include <vector>
#include <string>
#include <cstddef>
#include <stdexcept>

class SM3 {
public:
    using byte = uint8_t;
    using word = uint32_t;

    using Bytes = std::vector<byte>;
    using Digest = std::array<byte, 32>;

private:
    using State = std::array<word, 8>;

    // 初始状态
    static constexpr State IV = {
        0x7380166f, 0x4914b2b9,
        0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa,
        0xe38dee4d, 0xb0fb0e4e
    };

    // 循环左移
    static word rotl(word x, int n) {
        n &= 31;
        if (n == 0) return x;

        return (x << n) | (x >> (32 - n));
    }

    // 4 字节转换成 32 bit 字
    static word load32(const byte* p) {
        return (word(p[0]) << 24) |
               (word(p[1]) << 16) |
               (word(p[2]) << 8)  |
                word(p[3]);
    }

    // 32 bit 字转换成 4 字节
    static void store32(word x, byte* p) {
        p[0] = byte(x >> 24);
        p[1] = byte(x >> 16);
        p[2] = byte(x >> 8);
        p[3] = byte(x);
    }

    // 置换函数 P0
    static word P0(word x) {
        return x ^ rotl(x, 9) ^ rotl(x, 17);
    }

    // 置换函数 P1
    static word P1(word x) {
        return x ^ rotl(x, 15) ^ rotl(x, 23);
    }

    // 布尔函数 FF
    static word FF(word X, word Y, word Z, int j) {
        if (j < 16) {
            return X ^ Y ^ Z;
        }

        return (X & Y) | (X & Z) | (Y & Z);
    }

    // 布尔函数 GG
    static word GG(word X, word Y, word Z, int j) {
        if (j < 16) {
            return X ^ Y ^ Z;
        }

        return (X & Y) | (~X & Z);
    }

    // 轮常量
    static word T(int j) {
        return j < 16 ? 0x79cc4519 : 0x7a879d8a;
    }

    // 消息填充
    static Bytes padding(const Bytes& input) {
        constexpr uint64_t MAX_BYTES =
            (uint64_t(1) << 61) - 1;

        if (input.size() > MAX_BYTES) {
            throw std::length_error("SM3 input too long");
        }

        Bytes data = input;

        uint64_t bitLen =
            uint64_t(input.size()) * 8;

        data.push_back(0x80);

        while (data.size() % 64 != 56) {
            data.push_back(0);
        }

        // 追加原始比特长度
        for (int i = 7; i >= 0; i--) {
            data.push_back(byte(bitLen >> (i * 8)));
        }

        return data;
    }

    // 消息扩展
    static void expand(
        const byte* block,
        word W[68],
        word W1[64]
    ) {
        for (int j = 0; j < 16; j++) {
            W[j] = load32(block + j * 4);
        }

        for (int j = 16; j < 68; j++) {
            W[j] =
                P1(W[j - 16] ^
                   W[j - 9] ^
                   rotl(W[j - 3], 15))
                ^ rotl(W[j - 13], 7)
                ^ W[j - 6];
        }

        for (int j = 0; j < 64; j++) {
            W1[j] = W[j] ^ W[j + 4];
        }
    }

    // 压缩函数 CF
    static void compress(State& V, const byte* block) {
        word W[68];
        word W1[64];

        expand(block, W, W1);

        word A = V[0], B = V[1];
        word C = V[2], D = V[3];
        word E = V[4], F = V[5];
        word G = V[6], H = V[7];

        for (int j = 0; j < 64; j++) {
            word SS1 = rotl(
                rotl(A, 12) + E + rotl(T(j), j),
                7
            );

            word SS2 = SS1 ^ rotl(A, 12);

            word TT1 =
                FF(A, B, C, j) + D + SS2 + W1[j];

            word TT2 =
                GG(E, F, G, j) + H + SS1 + W[j];

            D = C;
            C = rotl(B, 9);
            B = A;
            A = TT1;

            H = G;
            G = rotl(F, 19);
            F = E;
            E = P0(TT2);
        }

        V[0] ^= A;
        V[1] ^= B;
        V[2] ^= C;
        V[3] ^= D;
        V[4] ^= E;
        V[5] ^= F;
        V[6] ^= G;
        V[7] ^= H;
    }

public:
    // 计算任意长度二进制数据的杂凑值
    static Digest hash(const Bytes& input) {
        Bytes data = padding(input);

        State V = IV;

        // 迭代压缩
        for (std::size_t i = 0;
             i < data.size();
             i += 64) {

            compress(V, data.data() + i);
        }

        // 将八个 32 bit 字转换为 32 字节
        Digest result{};

        for (int i = 0; i < 8; i++) {
            store32(V[i], result.data() + i * 4);
        }

        return result;
    }

    // 字符串杂凑接口
    static Digest hash(const std::string& input) {
        return hash(Bytes(input.begin(), input.end()));
    }
};

#endif
