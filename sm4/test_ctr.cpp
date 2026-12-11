
#include "sm4_ctr.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <cassert>

using namespace std;

using Bytes = SM4_CTR::Bytes;
using Block = SM4_CTR::Block;
using Key = SM4_CTR::Key;

void printBytes(const Bytes& data) {
    for (auto b : data) {
        cout << hex << setw(2)
             << setfill('0') << int(b);
    }

    cout << dec << endl;
}

int main() {
    Key key = {
        0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98,
        0x76, 0x54, 0x32, 0x10
    };

    Block counter = key;

    SM4_CTR ctr(key);

    // Test 1: 已知答案测试
    Bytes zeros(16, 0);

    Bytes expected = {
        0x68, 0x1e, 0xdf, 0x34,
        0xd2, 0x06, 0x96, 0x5e,
        0x86, 0xb3, 0xe9, 0x4f,
        0x53, 0x6e, 0x42, 0x46
    };

    assert(ctr.encrypt(zeros, counter) == expected);

    cout << "Test 1 (Known answer): PASS\n";


    // Test 2: 多分组与计数器进位
    Block c0{};
    c0[15] = 0xff;

    Block c1{};
    c1[14] = 0x01;
    c1[15] = 0x00;

    SM4 sm4(key);

    Block s0 = sm4.encryptBlock(c0);
    Block s1 = sm4.encryptBlock(c1);

    Bytes expected2;
    expected2.insert(expected2.end(), s0.begin(), s0.end());
    expected2.insert(expected2.end(), s1.begin(), s1.end());

    assert(ctr.encrypt(Bytes(32, 0), c0) == expected2);

    cout << "Test 2 (Counter carry): PASS\n";


    // Test 3: 非完整分组加解密
    string message = "Hello! This is an SM4-CTR test.";

    Bytes plaintext(message.begin(), message.end());

    // 独立测试使用不同的计数器
    Block counter3{};
    counter3[0] = 0x01;

    Bytes ciphertext = ctr.encrypt(plaintext, counter3);
    Bytes recovered = ctr.decrypt(ciphertext, counter3);

    assert(plaintext == recovered);
    assert(plaintext.size() == ciphertext.size());

    cout << "Test 3 (Partial block): PASS\n";

    cout << "Plaintext : " << message << endl;

    cout << "Ciphertext: ";
    printBytes(ciphertext);

    cout << "Recovered : "
         << string(recovered.begin(), recovered.end())
         << endl;


    // Test 4: 空数据测试
    assert(ctr.encrypt(Bytes{}, counter).empty());

    cout << "Test 4 (Empty input): PASS\n";


    // Test 5: 计数器溢出测试
    Block maxCounter{};
    maxCounter.fill(0xff);

    bool overflowDetected = false;

    try {
        ctr.encrypt(Bytes(17, 0), maxCounter);
    }
    catch (const overflow_error&) {
        overflowDetected = true;
    }

    assert(overflowDetected);

    cout << "Test 5 (Counter overflow): PASS\n";

    cout << "\nAll tests passed!" << endl;

    return 0;
}
