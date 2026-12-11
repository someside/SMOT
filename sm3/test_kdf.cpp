#include "sm3_kdf.h"
#include "../sm4/sm4_gcm.h"

#include <iostream>
#include <iomanip>
#include <cassert>
#include <algorithm>

using namespace std;

int main() {
    using Bytes = SM3::Bytes;

    // 模拟 SM2 的共享秘密
    // 仅供测试，实际不能使用固定公开数据
    Bytes Z(64, 0xab);

    // Test 1: 派生 16 字节密钥
    auto keyBytes = SM3_KDF::derive(Z, 16);

    assert(keyBytes.size() == 16);

    cout << "Test 1 (Key length): PASS\n";

    // Test 2: 确定性测试
    assert(SM3_KDF::derive(Z, 16) == keyBytes);

    cout << "Test 2 (Determinism): PASS\n";

    // Test 3: 验证计数器拼接及多轮输出
    Bytes Z1 = Z;
    Z1.insert(Z1.end(), {0, 0, 0, 1});

    Bytes Z2 = Z;
    Z2.insert(Z2.end(), {0, 0, 0, 2});

    auto H1 = SM3::hash(Z1);
    auto H2 = SM3::hash(Z2);

    Bytes expected(H1.begin(), H1.end());

    expected.insert(
        expected.end(),
        H2.begin(),
        H2.end()
    );

    assert(SM3_KDF::derive(Z, 64) == expected);

    expected.resize(37);

    assert(SM3_KDF::derive(Z, 37) == expected);
    assert(SM3_KDF::derive(Z, 0).empty());

    cout << "Test 3 (Counter expansion): PASS\n";

    // Test 4: 修改输入
    Bytes Znew = Z;
    Znew[0] ^= 1;

    assert(SM3_KDF::derive(Znew, 16) != keyBytes);

    cout << "Test 4 (Different input): PASS\n";

    // Test 5: KDF + SM4-GCM
    SM4_GCM::Key key{};

    copy(keyBytes.begin(), keyBytes.end(), key.begin());

    SM4_GCM gcm(key);

    // 仅供单次测试
    SM4_GCM::Nonce nonce{};

    string message = "Hello, SM2-SM4 OT!";

    Bytes plaintext(message.begin(), message.end());

    auto ciphertext = gcm.encrypt(plaintext, nonce);

    auto recovered = gcm.decrypt(ciphertext);

    assert(recovered.has_value());
    assert(*recovered == plaintext);

    cout << "Test 5 (KDF + SM4-GCM): PASS\n";

    cout << "\nAll KDF tests passed!\n";

    return 0;
}