
#ifndef SM2_FIELD_H
#define SM2_FIELD_H

#include "../bigint/bigint.h"

#include <array>
#include <cstdint>
#include <cstddef>
#include <stdexcept>

class SM2Field {
public:
    using BigInt = crypto::BigInt;
    using word = uint32_t;
    using dword = uint64_t;

    // 256 bit，低位字在前
    using Elem = std::array<word, 8>;

private:
    using Wide = std::array<word, 17>;

    // SM2 素数 p，小端字序
    static constexpr Elem MOD = {
        0xffffffffu, 0xffffffffu,
        0x00000000u, 0xffffffffu,
        0xffffffffu, 0xffffffffu,
        0xffffffffu, 0xfffffffeu
    };

    // R mod p，其中 R = 2^256
    // Montgomery 域中的 1
    static constexpr Elem MONT_ONE = {
        0x00000001u, 0x00000000u,
        0xffffffffu, 0x00000000u,
        0x00000000u, 0x00000000u,
        0x00000000u, 0x00000001u
    };

    // R^2 mod p，用于进入 Montgomery 域
    static constexpr Elem R2 = {
        0x00000003u, 0x00000002u,
        0xffffffffu, 0x00000002u,
        0x00000001u, 0x00000001u,
        0x00000002u, 0x00000004u
    };

    // ============================
    // 1. 基础字运算
    // ============================

    static int compare(
        const Elem& a,
        const Elem& b
    ) {
        for (int i = 7; i >= 0; i--) {
            if (a[i] != b[i]) {
                return a[i] > b[i] ? 1 : -1;
            }
        }

        return 0;
    }

    // 普通 256 bit 加法，返回进位
    static word addRaw(
        const Elem& a,
        const Elem& b,
        Elem& result
    ) {
        dword carry = 0;

        for (int i = 0; i < 8; i++) {
            dword sum =
                dword(a[i]) + b[i] + carry;

            result[i] = word(sum);
            carry = sum >> 32;
        }

        return word(carry);
    }

    // 普通 256 bit 减法，返回借位
    static word subRaw(
        const Elem& a,
        const Elem& b,
        Elem& result
    ) {
        dword borrow = 0;

        for (int i = 0; i < 8; i++) {
            dword x = a[i];
            dword y = dword(b[i]) + borrow;

            result[i] = word(x - y);

            borrow = x < y ? 1 : 0;
        }

        return word(borrow);
    }

    // T += a * k * B^offset
    // B = 2^32
    static void addMulRow(
        Wide& T,
        std::size_t offset,
        const Elem& a,
        word k
    ) {
        dword carry = 0;

        for (std::size_t j = 0; j < 8; j++) {
            dword cur =
                dword(a[j]) * k
                + T[offset + j]
                + carry;

            T[offset + j] = word(cur);

            carry = cur >> 32;
        }

        std::size_t pos = offset + 8;

        while (carry != 0) {
            dword cur = dword(T[pos]) + carry;

            T[pos] = word(cur);

            carry = cur >> 32;
            pos++;
        }
    }

    // ============================
    // 2. Montgomery 模乘
    // ============================

    // 输入要求：0 <= a,b < p
    // 输出：a*b*R^(-1) mod p
    static Elem montMul(
        const Elem& a,
        const Elem& b
    ) {
        Wide T{};

        // 第一步：256 x 256 bit 乘法
        for (std::size_t i = 0; i < 8; i++) {
            addMulRow(T, i, a, b[i]);
        }

        // 第二步：Montgomery 逐字约减
        for (std::size_t i = 0; i < 8; i++) {

            // SM2 的 -p^(-1) mod 2^32 = 1
            // 因此 m 直接等于 T[i]
            word m = T[i];

            addMulRow(T, i, MOD, m);

            // 此时 T[i] 必定为 0
        }

        // 第三步：除以 R = 2^256
        Elem result{};

        for (int i = 0; i < 8; i++) {
            result[i] = T[i + 8];
        }

        // 第四步：最终模修正
        // 注意保留第 17 个字的进位
        if (T[16] != 0 ||
            compare(result, MOD) >= 0) {

            Elem reduced{};

            subRaw(result, MOD, reduced);

            result = reduced;
        }

        return result;
    }

public:

    // ============================
    // 3. 基本有限域接口
    // ============================

    static Elem zero() {
        return Elem{};
    }

    static Elem one() {
        return MONT_ONE;
    }

    static bool isZero(const Elem& a) {
        word result = 0;

        for (word v : a) {
            result |= v;
        }

        return result == 0;
    }

    // Montgomery 域中的加法
    static Elem add(
        const Elem& a,
        const Elem& b
    ) {
        Elem result{};

        word carry = addRaw(a, b, result);

        if (carry ||
            compare(result, MOD) >= 0) {

            Elem reduced{};

            subRaw(result, MOD, reduced);

            result = reduced;
        }

        return result;
    }

    // Montgomery 域中的减法
    static Elem sub(
        const Elem& a,
        const Elem& b
    ) {
        Elem result{};

        word borrow = subRaw(a, b, result);

        if (borrow) {
            Elem corrected{};

            addRaw(result, MOD, corrected);

            result = corrected;
        }

        return result;
    }

    static Elem negate(const Elem& a) {
        return sub(zero(), a);
    }

    // 模乘
    static Elem mul(
        const Elem& a,
        const Elem& b
    ) {
        return montMul(a, b);
    }

    // 模平方
    static Elem sqr(const Elem& a) {
        return montMul(a, a);
    }

    // 一些常用的小整数倍乘
    static Elem twice(const Elem& a) {
        return add(a, a);
    }

    static Elem triple(const Elem& a) {
        return add(twice(a), a);
    }

    static Elem four(const Elem& a) {
        return twice(twice(a));
    }

    static Elem eight(const Elem& a) {
        return twice(four(a));
    }

    // ============================
    // 4. Montgomery 域转换
    // ============================

    // BigInt -> Montgomery 域
    // 要求 0 <= x < p
    static Elem fromBigInt(BigInt x) {
        if (x < 0) {
            throw std::invalid_argument(
                "Negative field element"
            );
        }

        Elem raw{};

        for (int i = 0; i < 8; i++) {
            word v = 0;

            for (int j = 0; j < 4; j++) {
                v |= word(x.lowByte()) << (8 * j);

                x >>= 8;
            }

            raw[i] = v;
        }

        if (x != 0 || compare(raw, MOD) >= 0) {
            throw std::invalid_argument(
                "Field element out of range"
            );
        }

        // MontMul(x, R^2) = xR mod p
        return montMul(raw, R2);
    }

    // Montgomery 域 -> BigInt
    static BigInt toBigInt(const Elem& a) {
        Elem normalOne{};
        normalOne[0] = 1;

        // MontMul(xR, 1) = x mod p
        Elem raw = montMul(a, normalOne);

        BigInt result = 0;

        for (int i = 7; i >= 0; i--) {
            result <<= 32;

            result += int64_t(raw[i]);
        }

        return result;
    }

    // ============================
    // 5. Montgomery 模幂求逆
    // ============================

    static Elem inverse(const Elem& a) {
        if (isZero(a)) {
            throw std::domain_error(
                "Inverse of zero"
            );
        }

        // 费马小定理：
        // a^(-1) = a^(p-2) mod p

        Elem exponent = MOD;

        // p 的最低字为 ffffffff
        // 直接减 2 不会发生借位
        exponent[0] -= 2;

        // 4 bit 固定窗口预计算表
        // table[i] = a^i
        std::array<Elem, 16> table{};

        table[0] = one();
        table[1] = a;

        for (int i = 2; i < 16; i++) {
            table[i] = mul(table[i - 1], a);
        }

        Elem result = one();

        // 256 bit 指数，共 64 个窗口
        // 从最高窗口开始处理
        for (int i = 63; i >= 0; i--) {

            // result = result^16
            for (int j = 0; j < 4; j++) {
                result = sqr(result);
            }

            word digit =
                (exponent[i / 8]
                 >> ((i % 8) * 4)) & 0x0f;

            if (digit != 0) {
                result = mul(result, table[digit]);
            }
        }

        return result;
    }
};

#endif