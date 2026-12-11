#include "sm4.h"
#include <iostream>
#include <iomanip>

using namespace std;

void printBlock(const SM4::Block& block) {
    for (auto b : block) {
        cout << hex << setw(2)
             << setfill('0') << int(b);
    }
    cout << endl;
}

int main() {
    SM4::Key key = {
        0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98,
        0x76, 0x54, 0x32, 0x10
    };

    SM4::Block plaintext = key;

    SM4::Block expected = {
        0x68, 0x1e, 0xdf, 0x34,
        0xd2, 0x06, 0x96, 0x5e,
        0x86, 0xb3, 0xe9, 0x4f,
        0x53, 0x6e, 0x42, 0x46
    };

    SM4 sm4(key);

    auto ciphertext = sm4.encryptBlock(plaintext);
    auto recovered = sm4.decryptBlock(ciphertext);

    cout << "明文：";
    printBlock(plaintext);

    cout << "密文：";
    printBlock(ciphertext);

    cout << "解密：";
    printBlock(recovered);

    cout << "加密测试："
         << (ciphertext == expected ? "PASS" : "FAIL")
         << endl;

    cout << "解密测试："
         << (recovered == plaintext ? "PASS" : "FAIL")
         << endl;

    // 测试不同 SM4 对象是否相互干扰
    SM4::Key key2{};
    SM4 sm4_2(key2);

    cout << "多对象独立性测试："
         << (sm4.encryptBlock(plaintext) == expected
             ? "PASS" : "FAIL")
         << endl;

    return 0;
}