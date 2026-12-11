
#include "sm3_hkdf.h"

#include <iostream>
#include <cassert>
#include <string>

using namespace std;

using Bytes = SM3_HKDF::Bytes;

// 字符串转字节数组
Bytes toBytes(const string& text) {
    return Bytes(text.begin(), text.end());
}

// 任意字节容器转十六进制
template<typename T>
string toHex(const T& data) {

    const char* hex = "0123456789abcdef";

    string result;

    for (auto b : data) {
        result += hex[b >> 4];
        result += hex[b & 0x0f];
    }

    return result;
}

Bytes sequence(size_t length, int start = 0) {

    Bytes result(length);

    for (size_t i = 0; i < length; i++) {
        result[i] = uint8_t(start + i);
    }

    return result;
}

int main() {

    Bytes ikm(22, 0x0b);

    Bytes salt = sequence(13);

    Bytes info = sequence(10, 0xf0);

    // =================================
    // Test 1: Extract 测试向量
    // =================================

    auto prk = SM3_HKDF::extract(salt, ikm);

    assert(
        toHex(prk) ==
        "e0d6f7b0bd056327b7659f1f39ad85056"
        "1fbcf4fb10fb58e88eafa55cf7cd01e"
    );

    cout << "Test 1 (Extract vector): PASS\n";


    // =================================
    // Test 2: Expand 测试向量
    // =================================

    auto okm = SM3_HKDF::expand(
        prk, info, 42
    );

    assert(okm.size() == 42);

    assert(
        toHex(okm) ==
        "c69fe91b7aaee2dd5718d72dcaee0cce"
        "93f1b8e41f792da51261b6a517e68b36e"
        "d2c595572b01dfa359b"
    );

    cout << "Test 2 (Expand vector): PASS\n";


    // =================================
    // Test 3: 完整 HKDF
    // =================================

    assert(
        SM3_HKDF::derive(
            salt, ikm, info, 42
        ) == okm
    );

    cout << "Test 3 (Complete HKDF): PASS\n";


    // =================================
    // Test 4: 空 salt 和 info
    // =================================

    auto emptyResult = SM3_HKDF::derive(
        Bytes{}, ikm, Bytes{}, 42
    );

    assert(
        toHex(emptyResult) ==
        "c8c91a38ae2fb3b023a7c38ce9f0748f"
        "28230d59b6b950ba3ba949bf0d713a577"
        "4815778801741cb2034"
    );

    cout << "Test 4 (Empty salt and info): PASS\n";


    // =================================
    // Test 5: 长输入与多轮扩展
    // =================================

    auto longResult = SM3_HKDF::derive(
        sequence(80, 0x60),
        sequence(80),
        sequence(80, 0xb0),
        82
    );

    assert(
        toHex(longResult) ==
        "c1226236bbdefa7921f9febe27b864f3"
        "3e449201b436d8844ea53f58170dd6426"
        "defbd22ed1f3c5960f35523e62e3b6c0"
        "d657f2c61893436f539013199bfaef25a"
        "afd1e7726ede927623a9f5cbb8885c7e5d"
    );

    cout << "Test 5 (Long inputs): PASS\n";


    // =================================
    // Test 6: 输出长度边界
    // =================================

    for (size_t length : {
        0, 1, 31, 32, 33, 63, 64, 65
    }) {

        auto result = SM3_HKDF::expand(
            prk, info, length
        );

        assert(result.size() == length);
    }

    cout << "Test 6 (Length boundaries): PASS\n";


    // =================================
    // Test 7: 最大输出长度
    // =================================

    auto maxResult = SM3_HKDF::expand(
        prk,
        info,
        SM3_HKDF::MAX_OUTPUT
    );

    assert(maxResult.size() == 8160);

    cout << "Test 7 (Maximum output): PASS\n";


    // =================================
    // Test 8: 超过最大输出长度
    // =================================

    bool rejected = false;

    try {
        SM3_HKDF::expand(prk, info, 8161);
    }
    catch (const length_error&) {
        rejected = true;
    }

    assert(rejected);

    cout << "Test 8 (Oversized output): PASS\n";


    // =================================
    // Test 9: 不同用途的密钥派生
    // =================================

    auto K_AB = SM3_HKDF::expand(
        prk, toBytes("Alice-to-Bob"), 32
    );

    auto K_BA = SM3_HKDF::expand(
        prk, toBytes("Bob-to-Alice"), 32
    );

    assert(K_AB != K_BA);

    cout << "Test 9 (Domain separation): PASS\n";


    // =================================
    // Test 10: 不同会话
    // =================================

    Bytes salt2 = salt;

    salt2[0] ^= 1;

    auto prk2 = SM3_HKDF::extract(
        salt2, ikm
    );

    assert(prk != prk2);

    assert(
        SM3_HKDF::expand(prk2, info, 32) !=
        SM3_HKDF::expand(prk, info, 32)
    );

    cout << "Test 10 (Session separation): PASS\n";


    // =================================
    // Test 11: 确定性
    // =================================

    assert(
        SM3_HKDF::derive(salt, ikm, info, 64) ==
        SM3_HKDF::derive(salt, ikm, info, 64)
    );

    cout << "Test 11 (Deterministic derivation): PASS\n";

    cout << "\nAll HKDF tests passed!\n";

    return 0;
}
