
#include "sm2.h"

#include <iostream>
#include <iomanip>
#include <string>
#include <cassert>

using namespace std;

using BigInt = SM2::BigInt;
using Point = SM2::Point;
using Bytes = SM2::Bytes;

// 输出字节数组
template<typename T>
void printHex(const T& data) {
    for (auto b : data) {
        cout << hex << setw(2)
             << setfill('0') << int(b);
    }

    cout << dec << endl;
}

// 输出椭圆曲线点
void printPoint(const Point& P) {
    if (P.infinity) {
        cout << "Infinity\n";
        return;
    }

    cout << "x = ";
    printHex(SM2::intToBytes(P.x));

    cout << "y = ";
    printHex(SM2::intToBytes(P.y));
}

int main() {
    SM2 sm2;

    Point G = sm2.getG();
    BigInt n = sm2.getN();

    // ==============================
    // Test 1: 标准曲线参数
    // ==============================

    assert(sm2.validatePublicPoint(G));
    assert(sm2.mulG(n).infinity);
    assert(sm2.mulG(n + 1) == G);

    cout << "Test 1 (Curve parameters): PASS\n";

    // ==============================
    // Test 2: 已知倍点结果
    // ==============================

    Point expected2G{
        BigInt(
            "0x56CEFD60D7C87C000D58EF57FA73BA4D"
            "9C0DFA08C08A7331495C2E1DA3F2BD52"
        ),
        BigInt(
            "0x31B7E7E6CC8189F668535CE0F8EAF1BD"
            "6DE84C182F6C8E716F780D3A970A23C3"
        ),
        false
    };

    assert(sm2.doublePoint(G) == expected2G);
    assert(sm2.mulG(2) == expected2G);
    assert(sm2.sub(expected2G, G) == G);

    assert(
        sm2.add(G, sm2.negate(G)).infinity
    );

    cout << "Test 2 (Point arithmetic): PASS\n";

    // ==============================
    // Test 3: 随机标量生成
    // ==============================

    for (int i = 0; i < 32; i++) {
        BigInt k = sm2.randomScalar();

        assert(k > 0 && k < n);
    }

    cout << "Test 3 (Random scalar range): PASS\n";

    // ==============================
    // Test 4: 密钥生成
    // ==============================

    auto alice = sm2.generateKeyPair();
    auto bob   = sm2.generateKeyPair();

    assert(sm2.validScalar(alice.d));
    assert(sm2.validScalar(bob.d));

    assert(sm2.validatePublicPoint(alice.P));
    assert(sm2.validatePublicPoint(bob.P));

    assert(alice.P == sm2.mulG(alice.d));
    assert(bob.P == sm2.mulG(bob.d));

    cout << "Test 4 (Key generation): PASS\n";

    // ==============================
    // Test 5: 共享秘密一致性
    // ==============================

    Point S1 = sm2.mul(alice.d, bob.P);
    Point S2 = sm2.mul(bob.d, alice.P);

    assert(S1 == S2);

    cout << "Test 5 (Shared secret): PASS\n";

    // ==============================
    // Test 6: SM2 正常加解密
    // ==============================

    string message = "Hello, SM2-SM4 OT!";

    Bytes M(
        message.begin(),
        message.end()
    );

    // 使用 Bob 的公钥加密
    auto C = sm2.encrypt(M, bob.P);

    // 使用 Bob 的私钥解密
    auto recovered = sm2.decrypt(C, bob.d);

    assert(recovered.has_value());
    assert(*recovered == M);

    cout << "Test 6 (Encryption/decryption): PASS\n";

    // ==============================
    // Test 7: 随机化加密
    // ==============================

    auto Cnew = sm2.encrypt(M, bob.P);

    assert(C.C1 != Cnew.C1);

    auto recovered2 = sm2.decrypt(
        Cnew, bob.d
    );

    assert(recovered2.has_value());
    assert(*recovered2 == M);

    cout << "Test 7 (Randomized encryption): PASS\n";

    // ==============================
    // Test 8: 错误私钥
    // ==============================

    assert(
        !sm2.decrypt(C, alice.d).has_value()
    );

    cout << "Test 8 (Wrong private key): PASS\n";

    // ==============================
    // Test 9: 篡改 C2
    // ==============================

    auto tampered = C;

    tampered.C2[0] ^= 1;

    assert(
        !sm2.decrypt(tampered, bob.d).has_value()
    );

    cout << "Test 9 (Tampered C2): PASS\n";

    // ==============================
    // Test 10: 篡改 C3
    // ==============================

    tampered = C;

    tampered.C3[0] ^= 1;

    assert(
        !sm2.decrypt(tampered, bob.d).has_value()
    );

    cout << "Test 10 (Tampered C3): PASS\n";

    // ==============================
    // Test 11: 非法 C1
    // ==============================

    tampered = C;

    tampered.C1 = Point{1, 1, false};

    assert(
        !sm2.decrypt(tampered, bob.d).has_value()
    );

    // 无穷远点
    tampered.C1 = Point{};

    assert(
        !sm2.decrypt(tampered, bob.d).has_value()
    );

    cout << "Test 11 (Invalid C1): PASS\n";

    // ==============================
    // Test 12: 非法公钥
    // ==============================

    bool rejected = false;

    try {
        sm2.encrypt(M, Point{1, 1, false});
    }
    catch (const invalid_argument&) {
        rejected = true;
    }

    assert(rejected);

    cout << "Test 12 (Invalid public key): PASS\n";

    // ==============================
    // Test 13: 密文序列化
    // ==============================

    Bytes encoded = sm2.serialize(C);

    assert(encoded.size() == M.size() + 97);
    assert(encoded[0] == 0x04);

    auto decoded = sm2.deserialize(encoded);

    assert(decoded.C1 == C.C1);
    assert(decoded.C2 == C.C2);
    assert(decoded.C3 == C.C3);

    auto result = sm2.decrypt(decoded, bob.d);

    assert(result.has_value());
    assert(*result == M);

    cout << "Test 13 (Serialization): PASS\n";

    // ==============================
    // Test 14: 任意二进制数据
    // ==============================

    Bytes binary(256);

    for (int i = 0; i < 256; i++) {
        binary[i] = static_cast<uint8_t>(i);
    }

    auto binaryC = sm2.encrypt(
        binary, bob.P
    );

    auto binaryM = sm2.decrypt(
        binaryC, bob.d
    );

    assert(binaryM.has_value());
    assert(*binaryM == binary);

    cout << "Test 14 (Binary data): PASS\n";

    // ==============================
    // Test 15: OT 数学正确性
    // ==============================

    BigInt a = sm2.randomScalar();

    Point A = sm2.mulG(a);

    for (int choice = 0; choice <= 1; choice++) {

        BigInt r;
        Point B;

        do {
            r = sm2.randomScalar();

            B = sm2.mulG(r);

            if (choice == 1) {
                B = sm2.add(B, A);
            }

        } while (B.infinity || B == A);

        // Alice 计算的两个秘密点
        Point S0 = sm2.mul(a, B);

        Point S1 = sm2.mul(
            a, sm2.sub(B, A)
        );

        // Bob 计算的秘密点
        Point Sb = sm2.mul(r, A);

        assert(S0 != S1);

        if (choice == 0) {
            assert(Sb == S0);
        } else {
            assert(Sb == S1);
        }
    }

    cout << "Test 15 (OT shared points): PASS\n";

    // ==============================
    // 输出一次完整的加解密演示
    // ==============================

    cout << "\n========== SM2 Demo ==========\n";

    cout << "\nBob's public key:\n";
    printPoint(bob.P);

    cout << "\nPlaintext:\n";
    cout << message << endl;

    cout << "\nC1:\n";
    printPoint(C.C1);

    cout << "\nC2:\n";
    printHex(C.C2);

    cout << "\nC3:\n";
    printHex(C.C3);

    cout << "\nSerialized ciphertext:\n";
    printHex(encoded);

    cout << "\nRecovered plaintext:\n";

    cout << string(
        recovered->begin(),
        recovered->end()
    ) << endl;

    cout << "\nAll SM2 tests passed!\n";

    return 0;
}