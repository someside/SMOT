
#include "sm4_gcm.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <cassert>
#include <algorithm>
#include <stdexcept>

using namespace std;

using Bytes = SM4_GCM::Bytes;
using Key = SM4_GCM::Key;
using Block = SM4_GCM::Block;
using Nonce = SM4_GCM::Nonce;

// 十六进制字符串转换为字节数组
Bytes fromHex(const string& hex) {
    if (hex.size() % 2 != 0 ||
        hex.find_first_not_of(
            "0123456789abcdefABCDEF"
        ) != string::npos) {
        throw invalid_argument("Invalid hex string");
    }

    Bytes data;

    for (size_t i = 0; i < hex.size(); i += 2) {
        data.push_back(
            static_cast<uint8_t>(
                stoul(hex.substr(i, 2), nullptr, 16)
            )
        );
    }

    return data;
}

// 输出十六进制数据
template<typename T>
void printHex(const T& data) {
    for (auto b : data) {
        cout << hex << setw(2)
             << setfill('0') << int(b);
    }

    cout << dec << endl;
}

int main() {

    // RFC 8998 测试向量
    auto keyBytes = fromHex(
        "0123456789ABCDEFFEDCBA9876543210"
    );

    auto nonceBytes = fromHex(
        "00001234567800000000ABCD"
    );

    Key key{};
    Nonce nonce{};

    copy(
        keyBytes.begin(),
        keyBytes.end(),
        key.begin()
    );

    copy(
        nonceBytes.begin(),
        nonceBytes.end(),
        nonce.begin()
    );

    Bytes plaintext = fromHex(
        "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB"
        "CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"
        "EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFF"
        "EEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA"
    );

    Bytes aad = fromHex(
        "FEEDFACEDEADBEEFFEEDFACEDEADBEEF"
        "ABADDAD2"
    );

    Bytes expectedCiphertext = fromHex(
        "17F399F08C67D5EE19D0DC9969C4BB7D"
        "5FD46FD3756489069157B282BB200735"
        "D82710CA5C22F0CCFA7CBF93D496AC15"
        "A56834CBCF98C397B4024A2691233B8D"
    );

    Bytes expectedTagBytes = fromHex(
        "83DE3541E4C2B58177E065A9BF7B62EC"
    );

    Block expectedTag{};

    copy(
        expectedTagBytes.begin(),
        expectedTagBytes.end(),
        expectedTag.begin()
    );

    SM4_GCM gcm(key);

    // Test 1: 标准密文
    auto result = gcm.encrypt(
        plaintext, nonce, aad
    );

    cout << "Ciphertext:\n";
    printHex(result.data);

    assert(result.data == expectedCiphertext);

    cout << "Test 1 (Ciphertext): PASS\n";

    // Test 2: 标准认证标签
    cout << "Tag:\n";
    printHex(result.tag);

    assert(result.tag == expectedTag);

    cout << "Test 2 (Authentication tag): PASS\n";

    // Test 3: 正常解密
    auto recovered = gcm.decrypt(result, aad);

    assert(recovered.has_value());
    assert(recovered.value() == plaintext);

    cout << "Test 3 (Decryption): PASS\n";

    // Test 4: 篡改密文
    auto tampered = result;
    tampered.data[0] ^= 1;

    assert(!gcm.decrypt(tampered, aad).has_value());

    cout << "Test 4 (Tampered ciphertext): PASS\n";

    // Test 5: 篡改认证标签
    tampered = result;
    tampered.tag[0] ^= 1;

    assert(!gcm.decrypt(tampered, aad).has_value());

    cout << "Test 5 (Tampered tag): PASS\n";

    // Test 6: 篡改 AAD
    Bytes badAAD = aad;
    badAAD[0] ^= 1;

    assert(!gcm.decrypt(result, badAAD).has_value());

    cout << "Test 6 (Tampered AAD): PASS\n";

    // Test 7: 篡改 Nonce
    tampered = result;
    tampered.nonce[0] ^= 1;

    assert(!gcm.decrypt(tampered, aad).has_value());

    cout << "Test 7 (Tampered nonce): PASS\n";

    // Test 8: 空明文、空 AAD
    Nonce nonce2 = nonce;
    nonce2[0] ^= 1;

    auto empty = gcm.encrypt(Bytes{}, nonce2);
    auto emptyRecovered = gcm.decrypt(empty);

    assert(emptyRecovered.has_value());
    assert(emptyRecovered->empty());

    cout << "Test 8 (Empty plaintext): PASS\n";

    // Test 9: 非完整分组
    Nonce nonce3 = nonce;
    nonce3[0] ^= 2;

    Bytes partial(37, 0xab);

    auto partialCipher = gcm.encrypt(
        partial, nonce3, aad
    );

    auto partialRecovered = gcm.decrypt(
        partialCipher, aad
    );

    assert(partialCipher.data.size() == 37);
    assert(partialRecovered.has_value());
    assert(partialRecovered.value() == partial);

    cout << "Test 9 (Partial block): PASS\n";

    cout << "\nAll GCM tests passed!\n";

    return 0;
}
