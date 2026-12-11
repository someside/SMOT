
#include "sm3_hmac.h"

#include <iostream>
#include <string>
#include <cassert>

using namespace std;

using Bytes = SM3_HMAC::Bytes;
using Digest = SM3_HMAC::Digest;

// 字符串转换为字节数组
Bytes toBytes(const string& text) {
    return Bytes(text.begin(), text.end());
}

// 摘要转换为十六进制字符串
string toHex(const Digest& digest) {

    const char* hex = "0123456789abcdef";

    string result;

    for (auto b : digest) {

        result += hex[b >> 4];

        result += hex[b & 0x0f];
    }

    return result;
}

// 生成连续字节序列
Bytes sequence(size_t length, int start = 0) {

    Bytes result(length);

    for (size_t i = 0; i < length; i++) {

        result[i] = uint8_t(start + i);
    }

    return result;
}

// 检查测试向量
void checkVector(
    const Bytes& key,
    const Bytes& message,
    const string& expected
) {

    auto tag = SM3_HMAC::mac(key, message);

    if (toHex(tag) != expected) {

        cerr << "Expected: " << expected << '\n';

        cerr << "Actual:   " << toHex(tag) << '\n';
    }

    assert(toHex(tag) == expected);

    assert(
        SM3_HMAC::verify(key, message, tag)
    );
}

int main() {

    // =================================
    // Test 1: GM/T 标准测试向量 1
    // =================================
    {
        string text =
            "abcdbcdecdefdefgefghfghighijhijk"
            "ijkljklmklmnlmnomnopnopq";

        checkVector(
            sequence(32, 1),
            toBytes(text + text),
            "ca05e144ed05d1857840d1f318a4a866"
            "9e559fc8391f414485bfdf7bb408963a"
        );

        cout << "Test 1 (Standard vector 1): PASS\n";
    }

    // =================================
    // Test 2: GM/T 标准测试向量 2
    // =================================
    {
        checkVector(
            sequence(37, 1),
            Bytes(50, 0xcd),
            "220bf579ded555393f0159f66c998778"
            "22a3ecf610d1552154b41d44b94db3ae"
        );

        cout << "Test 2 (Standard vector 2): PASS\n";
    }

    // =================================
    // Test 3: GM/T 标准测试向量 3
    // =================================
    {
        checkVector(
            Bytes(32, 0x0b),
            toBytes("Hi There"),
            "c0ba18c68b90c88bc07de794bfc7d2c8"
            "d19ec31ed8773bc2b390c9604e0be11e"
        );

        cout << "Test 3 (Standard vector 3): PASS\n";
    }

    // =================================
    // Test 4: GM/T 标准测试向量 4
    // =================================
    {
        checkVector(
            toBytes("Jefe"),
            toBytes("what do ya want for nothing?"),
            "2e87f1d16862e6d964b50a5200bf2b10"
            "b764faa9680a296a2405f24bec39f882"
        );

        cout << "Test 4 (Standard vector 4): PASS\n";
    }

    // =================================
    // Test 5: 恰好 64 字节的密钥
    // =================================
    {
        checkVector(
            sequence(64),
            toBytes("abc"),
            "14ccadbee92a9be279c849b7359fafac"
            "65a9f04b156fa8723a72700e506927d5"
        );

        cout << "Test 5 (64-byte key): PASS\n";
    }

    // =================================
    // Test 6: 超过 64 字节的密钥
    // =================================
    {
        checkVector(
            sequence(65),
            toBytes("abc"),
            "d8e0da366fe29229d40388a3c8632b6e"
            "01c2aaa6695d3f8983dad620ac27624d"
        );

        checkVector(
            sequence(128),
            sequence(256),
            "43be5a3646ffda8583d746b715315876"
            "7cc01b03c19062df01300b6bab59acd5"
        );

        cout << "Test 6 (Long keys): PASS\n";
    }

    // =================================
    // Test 7: 空消息
    // =================================
    {
        checkVector(
            sequence(32),
            Bytes{},
            "fda7c78d15984d8771f59f20a69d195c"
            "6e237070d37ec962e167326e517433db"
        );

        cout << "Test 7 (Empty message): PASS\n";
    }

    // =================================
    // Test 8: 空密钥算法边界
    // 实际 PSK 模块不允许空密钥
    // =================================
    {
        checkVector(
            Bytes{},
            Bytes{},
            "0d23f72ba15e9c189a879aefc70996b0"
            "6091de6e64d31b7a84004356dd915261"
        );

        cout << "Test 8 (Empty key): PASS\n";
    }

    // =================================
    // Test 9: 消息篡改
    // =================================
    {
        Bytes key = sequence(32);
        Bytes message = toBytes("OT message");

        auto tag = SM3_HMAC::mac(key, message);

        message[0] ^= 1;

        assert(
            !SM3_HMAC::verify(key, message, tag)
        );

        cout << "Test 9 (Tampered message): PASS\n";
    }

    // =================================
    // Test 10: 错误密钥
    // =================================
    {
        Bytes key = sequence(32);
        Bytes message = toBytes("OT message");

        auto tag = SM3_HMAC::mac(key, message);

        key[0] ^= 1;

        assert(
            !SM3_HMAC::verify(key, message, tag)
        );

        cout << "Test 10 (Wrong key): PASS\n";
    }

    // =================================
    // Test 11: 认证码任意字节被篡改
    // =================================
    {
        Bytes key = sequence(32);
        Bytes message = toBytes("OT message");

        auto tag = SM3_HMAC::mac(key, message);

        for (size_t i = 0; i < tag.size(); i++) {

            Digest bad = tag;

            bad[i] ^= 1;

            assert(
                !SM3_HMAC::verify(
                    key, message, bad
                )
            );
        }

        cout << "Test 11 (Tampered tag): PASS\n";
    }

    // =================================
    // Test 12: 消息追加数据
    // =================================
    {
        Bytes key = sequence(32);
        Bytes message = toBytes("OT message");

        auto tag = SM3_HMAC::mac(key, message);

        message.push_back(0x00);
        message.push_back(0x01);

        assert(
            !SM3_HMAC::verify(key, message, tag)
        );

        cout << "Test 12 (Extended message): PASS\n";
    }

    // =================================
    // 演示
    // =================================

    Bytes key = sequence(32);

    Bytes message = toBytes("Hello, HMAC-SM3!");

    auto tag = SM3_HMAC::mac(key, message);

    cout << "\n========== HMAC Demo ==========\n";

    cout << "Message: Hello, HMAC-SM3!\n";

    cout << "Tag: " << toHex(tag) << '\n';

    cout << "Verification: "
         << (
             SM3_HMAC::verify(key, message, tag)
             ? "SUCCESS"
             : "FAIL"
         )
         << '\n';

    cout << "\nAll HMAC tests passed!\n";

    return 0;
}
