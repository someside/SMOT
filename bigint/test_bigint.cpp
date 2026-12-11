
#include "bigint.h"
#include <iostream>
#include <cassert>
#include <random>
#include <limits>

using namespace std;
using crypto::BigInt;

int main() {

    // Test 1: 字符串转换
    BigInt a("12345678901234567890");

    assert(a.toString() == "12345678901234567890");

    BigInt b("0x123456789abcdef0");

    assert(b.toHex() == "123456789abcdef0");

    assert(BigInt("-123").toString() == "-123");
    assert(BigInt("-0") == 0);
    assert(BigInt("0x0000") == 0);

    BigInt minValue(numeric_limits<int64_t>::min());

    assert(
        minValue.toString() ==
        "-9223372036854775808"
    );

    cout << "Test 1 (Conversion): PASS\n";


    // Test 2: 跨字进位
    BigInt c("0xffffffff");

    assert(c + 1 == BigInt("0x100000000"));

    BigInt d("0xffffffffffffffff");

    assert(d + 1 == BigInt("0x10000000000000000"));

    cout << "Test 2 (Addition carry): PASS\n";


    // Test 3: 跨字借位
    BigInt e("0x10000000000000000");

    assert(e - 1 == BigInt("0xffffffffffffffff"));

    cout << "Test 3 (Subtraction borrow): PASS\n";


    // Test 4: 有符号加减法
    assert(BigInt(-7) + 3 == -4);
    assert(BigInt(7) + (-3) == 4);
    assert(BigInt(-7) + (-3) == -10);
    assert(BigInt(7) - (-3) == 10);
    assert(BigInt(-7) - (-3) == -4);
    assert(BigInt(-7) + 7 == 0);

    assert(BigInt(-10) < BigInt(-3));
    assert(BigInt(-3) < 0);
    assert(BigInt(0) < 3);

    cout << "Test 4 (Signed arithmetic): PASS\n";


    // Test 5: 乘法
    BigInt f("0xffffffff");

    assert(
        f * f == BigInt("0xfffffffe00000001")
    );

    assert(BigInt(-123) * 456 == -56088);

    cout << "Test 5 (Multiplication): PASS\n";


    // Test 6: 多字除法
    BigInt dividend("0x123456789abcdef0");

    BigInt divisor("0x100000001");

    BigInt q = dividend / divisor;
    BigInt r = dividend % divisor;

    assert(q == BigInt("0x12345678"));
    assert(r == BigInt("0x88888878"));

    assert(dividend == q * divisor + r);

    assert(r >= 0 && r < divisor);

    cout << "Test 6 (Long division): PASS\n";


    // Test 7: 有符号除法
    assert(BigInt(17) / 5 == 3);
    assert(BigInt(17) % 5 == 2);

    assert(BigInt(-17) / 5 == -3);
    assert(BigInt(-17) % 5 == -2);

    assert(BigInt(17) / (-5) == -3);
    assert(BigInt(17) % (-5) == 2);

    assert(BigInt(-17) / (-5) == 3);
    assert(BigInt(-17) % (-5) == -2);

    cout << "Test 7 (Signed division): PASS\n";


    // Test 8: 移位运算
    BigInt one = 1;

    assert(
        (one << 32) ==
        BigInt("0x100000000")
    );

    assert(
        (one << 64) ==
        BigInt("0x10000000000000000")
    );

    assert((one << 256) >> 256 == 1);

    assert(
        (BigInt("0x123456789abcdef0") >> 4)
        == BigInt("0x123456789abcdef")
    );

    assert(BigInt(-17) >> 1 == -8);

    assert(BigInt("0x123456ff").lowByte() == 255);

    assert(BigInt(15).isOdd());
    assert(!BigInt(16).isOdd());

    cout << "Test 8 (Bit shifting): PASS\n";


    // Test 9: 256 bit 和 512 bit 运算
    BigInt p256 = BigInt(1) << 256;

    assert(
        p256.toString() ==
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"
    );

    BigInt max256 = p256 - 1;

    BigInt product = max256 * max256;

    // (2^256 - 1)^2 = 2^512 - 2^257 + 1
    assert(
        product ==
        (BigInt(1) << 512)
        - (BigInt(1) << 257)
        + 1
    );

    assert(product / max256 == max256);
    assert(product % max256 == 0);

    cout << "Test 9 (256/512-bit arithmetic): PASS\n";


    // Test 10: 异常输入
    bool rejected = false;

    try {
        BigInt result = BigInt(123) / 0;
        (void)result;
    }
    catch (const domain_error&) {
        rejected = true;
    }

    assert(rejected);

    rejected = false;

    try {
        BigInt invalid("0xXYZ");
        (void)invalid;
    }
    catch (const invalid_argument&) {
        rejected = true;
    }

    assert(rejected);

    cout << "Test 10 (Invalid input): PASS\n";


    // Test 11: 与 C++ 原生整数交叉验证
    // 此处随机数仅用于测试，不用于密码学
    mt19937_64 rng(2026);

    for (int i = 0; i < 10000; i++) {

        int64_t x =
            int64_t(rng() % 2000001) - 1000000;

        int64_t y =
            int64_t(rng() % 2000001) - 1000000;

        BigInt X(x);
        BigInt Y(y);

        assert(X + Y == BigInt(x + y));
        assert(X - Y == BigInt(x - y));
        assert(X * Y == BigInt(x * y));

        assert((X < Y) == (x < y));
        assert((X == Y) == (x == y));

        if (y != 0) {
            assert(X / Y == BigInt(x / y));
            assert(X % Y == BigInt(x % y));
        }
    }

    cout << "Test 11 (10000 native comparisons): PASS\n";


    // Test 12: 随机大整数除法
    for (int i = 0; i < 1000; i++) {

        BigInt X = 0;
        BigInt Y = 0;

        // 构造两个 512 bit 以内的大整数
        for (int j = 0; j < 16; j++) {

            X <<= 32;
            Y <<= 32;

            X += int64_t(uint32_t(rng()));
            Y += int64_t(uint32_t(rng()));
        }

        if (X < Y) {
            swap(X, Y);
        }

        if (Y == 0) {
            Y = 1;
        }

        // 多字除法，商也可能包含多个字
        X <<= 128;

        BigInt Q = X / Y;
        BigInt R = X % Y;

        assert(X == Q * Y + R);
        assert(R >= 0 && R < Y);
    }

    cout << "Test 12 (Large integer division): PASS\n";


    cout << "\n2^256 =\n";
    cout << p256.toString() << endl;
    
    // Test 13: 商与余数联合计算
    {
        BigInt A("0x123456789abcdef0");
        BigInt B("0x100000001");

        auto [Q, R] = BigInt::divRem(A, B);

        assert(Q == BigInt("0x12345678"));
        assert(R == BigInt("0x88888878"));

        assert(Q == A / B);
        assert(R == A % B);
        assert(A == Q * B + R);

        cout << "Test 13 (Combined divmod): PASS\n";
    }


    // Test 14: Knuth 商估算修正
    {
        BigInt A("0x800000017ffffffffffffffe");
        BigInt B("0x80000000ffffffff");

        auto [Q, R] = BigInt::divRem(A, B);

        assert(Q == BigInt("0x100000000"));
        assert(R == B - 1);
        assert(A == Q * B + R);

        cout << "Test 14 (Quotient correction): PASS\n";
    }


    // Test 15: Knuth 除数加回修正
    {
        BigInt A("0x80000000800000000000000100000000");
        BigInt B("0x800000000000000000000001");

        auto [Q, R] = BigInt::divRem(A, B);

        assert(Q == BigInt("0x100000000"));
        assert(R == B - 1);
        assert(A == Q * B + R);

        cout << "Test 15 (Add-back correction): PASS\n";
    }


    // Test 16: 多字有符号除法
    {
        BigInt A("0x123456789abcdef0");
        BigInt B("0x100000001");

        for (int sa : {-1, 1}) {
            for (int sb : {-1, 1}) {

                BigInt X = A * sa;
                BigInt Y = B * sb;

                auto [Q, R] = BigInt::divRem(X, Y);

                assert(X == Q * Y + R);

                assert(Q == X / Y);
                assert(R == X % Y);

                assert(
                    R == 0 ||
                    R.isNegative() == X.isNegative()
                );

                BigInt absR = R < 0 ? -R : R;
                BigInt absY = Y < 0 ? -Y : Y;

                assert(absR < absY);
            }
        }

        cout << "Test 16 (Signed long division): PASS\n";
    }

    cout << "\nAll BigInt tests passed!\n";

    return 0;
}
