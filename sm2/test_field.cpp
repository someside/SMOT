
#include "sm2_field.h"

#include <iostream>
#include <cassert>
#include <random>

using namespace std;

using F = SM2Field;
using BigInt = F::BigInt;
using Elem = F::Elem;

const BigInt p(
    "0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF"
    "FFFFFFFF00000000FFFFFFFFFFFFFFFF"
);

// 仅用于测试的普通模运算
BigInt mod(BigInt x) {
    x %= p;

    if (x < 0) {
        x += p;
    }

    return x;
}

// 测试用随机大整数，不用于密码学
BigInt randomValue(mt19937_64& rng) {
    BigInt x = 0;

    for (int i = 0; i < 8; i++) {
        x <<= 32;

        x += int64_t(uint32_t(rng()));
    }

    return x % p;
}

int main() {

    // Test 1: Montgomery 常量及转换
    BigInt R = BigInt(1) << 256;

    assert(F::toBigInt(F::zero()) == 0);
    assert(F::toBigInt(F::one()) == 1);

    assert(F::fromBigInt(1) == F::one());

    assert(
        F::toBigInt(F::fromBigInt(p - 1))
        == p - 1
    );

    // 验证 Montgomery 域中 1 的原始表示
    BigInt rawOne = 0;

    auto one = F::one();

    for (int i = 7; i >= 0; i--) {
        rawOne <<= 32;
        rawOne += int64_t(one[i]);
    }

    assert(rawOne == R % p);

    cout << "Test 1 (Conversion): PASS\n";

    // Test 2: 模加减边界
    Elem max = F::fromBigInt(p - 1);

    assert(F::isZero(F::add(max, F::one())));

    assert(
        F::toBigInt(F::sub(F::zero(), F::one()))
        == p - 1
    );

    assert(
        F::toBigInt(F::add(max, max))
        == p - 2
    );

    cout << "Test 2 (Addition/subtraction): PASS\n";

    // Test 3: 模乘边界
    assert(F::mul(max, F::zero()) == F::zero());

    assert(F::mul(max, F::one()) == max);

    // (p - 1)^2 mod p = 1
    assert(F::sqr(max) == F::one());

    cout << "Test 3 (Multiplication): PASS\n";

    // Test 4: 10000 组随机交叉验证
    mt19937_64 rng(2026);

    for (int i = 0; i < 10000; i++) {
        BigInt a = randomValue(rng);
        BigInt b = randomValue(rng);

        Elem A = F::fromBigInt(a);
        Elem B = F::fromBigInt(b);

        assert(F::toBigInt(A) == a);

        assert(
            F::toBigInt(F::add(A, B))
            == mod(a + b)
        );

        assert(
            F::toBigInt(F::sub(A, B))
            == mod(a - b)
        );

        assert(
            F::toBigInt(F::mul(A, B))
            == mod(a * b)
        );

        assert(
            F::toBigInt(F::sqr(A))
            == mod(a * a)
        );
    }

    cout << "Test 4 (10000 comparisons): PASS\n";

    // Test 5: Montgomery 模逆
    for (int i = 0; i < 100; i++) {

        BigInt a = randomValue(rng);

        if (a == 0) {
            a = 1;
        }

        Elem A = F::fromBigInt(a);

        Elem inverse = F::inverse(A);

        assert(
            F::mul(A, inverse) == F::one()
        );

        // 使用原来的大整数验证
        BigInt normalInverse = F::toBigInt(inverse);

        assert(
            mod(a * normalInverse) == 1
        );
    }

    cout << "Test 5 (Modular inverse): PASS\n";

    // Test 6: 零不能求逆
    bool rejected = false;

    try {
        F::inverse(F::zero());
    }
    catch (const domain_error&) {
        rejected = true;
    }

    assert(rejected);

    cout << "Test 6 (Inverse of zero): PASS\n";

    // Test 7: 非法元素
    for (const BigInt& x : {BigInt(-1), p, R}) {
        bool invalid = false;

        try {
            F::fromBigInt(x);
        }
        catch (const invalid_argument&) {
            invalid = true;
        }

        assert(invalid);
    }

    cout << "Test 7 (Invalid input): PASS\n";

    cout << "\nAll field tests passed!\n";

    return 0;
}