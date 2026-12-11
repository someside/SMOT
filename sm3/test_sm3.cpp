#include "sm3.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <cassert>

using namespace std;

string toHex(const SM3::Digest& digest) {
    ostringstream out;

    for (auto b : digest) {
        out << hex << setw(2)
            << setfill('0') << int(b);
    }

    return out.str();
}

int main() {

    // Test 1: abc
    string expected1 =
        "66c7f0f462eeedd9d1f2d46bdc10e4e2"
        "4167c4875cf2f7a2297da02b8f4ba8e0";

    auto digest1 = SM3::hash("abc");

    cout << "SM3(abc):\n"
         << toHex(digest1) << endl;

    assert(toHex(digest1) == expected1);

    cout << "Test 1 (abc): PASS\n\n";

    // Test 2: abcd 重复 16 次
    string message;

    for (int i = 0; i < 16; i++) {
        message += "abcd";
    }

    string expected2 =
        "debe9ff92275b8a138604889c18e5a4d"
        "6fdb70e5387e5765293dcba39c0c5732";

    auto digest2 = SM3::hash(message);

    cout << "SM3(abcd * 16):\n"
         << toHex(digest2) << endl;

    assert(toHex(digest2) == expected2);

    cout << "Test 2 (Multi-block): PASS\n\n";

    // Test 3: 空消息
    string expected3 =
        "1ab21d8355cfa17f8e61194831e81a8f"
        "22bec8c728fefb747ed035eb5082aa2b";

    assert(toHex(SM3::hash("")) == expected3);

    cout << "Test 3 (Empty input): PASS\n";

    // Test 4: 二进制接口一致性
    SM3::Bytes data = {0x61, 0x62, 0x63};

    assert(SM3::hash(data) == digest1);

    cout << "Test 4 (Binary input): PASS\n";

    cout << "\nAll SM3 tests passed!\n";

    return 0;
}