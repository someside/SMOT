
#include "ot.h"

#include <iostream>
#include <cassert>
#include <string>
#include <chrono>
#include <algorithm>
#include <iomanip>

using namespace std;

using Bytes = OT::Bytes;
using Point = OT::Point;

// 字符串转字节数组
Bytes toBytes(const string& text) {
    return Bytes(text.begin(), text.end());
}

// 字节数组转字符串
string toString(const Bytes& data) {
    return string(data.begin(), data.end());
}

// 完成一次完整 OT
optional<Bytes> runOT(
    const Bytes& M0,
    const Bytes& M1,
    int choice
) {
    OT::Sender alice(M0, M1);

    auto offer = alice.offer();

    OT::Receiver bob(offer, choice);

    auto request = bob.request();

    auto reply = alice.respond(request);

    return bob.recover(reply);
}

int main() {

    Bytes M0 = toBytes("Secret message 0");
    Bytes M1 = toBytes("Secret message 1");

    // ==================================
    // Test 1: 选择消息 0
    // ==================================
    {
        auto result = runOT(M0, M1, 0);

        assert(result.has_value());
        assert(*result == M0);

        cout << "Test 1 (Choice 0): PASS\n";
    }

    // ==================================
    // Test 2: 选择消息 1
    // ==================================
    {
        auto result = runOT(M0, M1, 1);

        assert(result.has_value());
        assert(*result == M1);

        cout << "Test 2 (Choice 1): PASS\n";
    }

    // ==================================
    // Test 3: 二进制数据传输
    // ==================================
    {
        Bytes binary0(1024);
        Bytes binary1(1024);

        for (size_t i = 0; i < 1024; i++) {
            binary0[i] = uint8_t(i);
            binary1[i] = uint8_t(255 - i % 256);
        }

        auto result0 = runOT(
            binary0, binary1, 0
        );

        auto result1 = runOT(
            binary0, binary1, 1
        );

        assert(result0.has_value());
        assert(result1.has_value());

        assert(*result0 == binary0);
        assert(*result1 == binary1);

        cout << "Test 3 (Binary data): PASS\n";
    }

    // ==================================
    // Test 4: 篡改所选分支的密文
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 0);

        auto reply =
            alice.respond(bob.request());

        reply.payload[0].data[0] ^= 1;

        auto result = bob.recover(reply);

        assert(!result.has_value());

        cout << "Test 4 (Tampered ciphertext): PASS\n";
    }

    // ==================================
    // Test 5: 篡改认证标签
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 1);

        auto reply =
            alice.respond(bob.request());

        reply.payload[1].tag[0] ^= 1;

        assert(
            !bob.recover(reply).has_value()
        );

        cout << "Test 5 (Tampered tag): PASS\n";
    }

    // ==================================
    // Test 6: 交换两个密文
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 0);

        auto reply =
            alice.respond(bob.request());

        swap(
            reply.payload[0],
            reply.payload[1]
        );

        assert(
            !bob.recover(reply).has_value()
        );

        cout << "Test 6 (Swapped ciphertexts): PASS\n";
    }

    // ==================================
    // Test 7: 篡改未选择的消息
    // 不影响本地所选分支的解密
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 0);

        auto reply =
            alice.respond(bob.request());

        // Bob 选择的是 0，这里只修改 1
        reply.payload[1].data[0] ^= 1;

        auto result = bob.recover(reply);

        assert(result.has_value());
        assert(*result == M0);

        cout << "Test 7 (Unselected branch): PASS\n";
    }

    // ==================================
    // Test 8: 会话 ID 篡改
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 1);

        auto reply =
            alice.respond(bob.request());

        reply.sid[0] ^= 1;

        assert(
            !bob.recover(reply).has_value()
        );

        cout << "Test 8 (Session mismatch): PASS\n";
    }

    // ==================================
    // Test 9: 跨会话替换密文
    // ==================================
    {
        OT::Sender alice1(M0, M1);
        OT::Receiver bob1(alice1.offer(), 0);

        auto reply1 =
            alice1.respond(bob1.request());

        OT::Sender alice2(M0, M1);
        OT::Receiver bob2(alice2.offer(), 0);

        auto reply2 =
            alice2.respond(bob2.request());

        // 保留会话 2 的 SID
        // 但将密文替换成会话 1 的密文
        reply2.payload = reply1.payload;

        assert(
            !bob2.recover(reply2).has_value()
        );

        cout << "Test 9 (Cross-session substitution): PASS\n";
    }

    // ==================================
    // Test 10: 非法 Alice 公开点
    // ==================================
    {
        OT::Sender alice(M0, M1);

        auto offer = alice.offer();

        offer.A = Point{1, 1, false};

        bool rejected = false;

        try {
            OT::Receiver bob(offer, 0);
        }
        catch (const invalid_argument&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 10 (Invalid sender point): PASS\n";
    }

    // ==================================
    // Test 11: 非法 Bob 公开点
    // ==================================
    {
        OT::Sender alice(M0, M1);

        OT::Receiver bob(alice.offer(), 0);

        auto request = bob.request();

        request.B = Point{};

        bool rejected = false;

        try {
            alice.respond(request);
        }
        catch (const invalid_argument&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 11 (Invalid receiver point): PASS\n";
    }

    // ==================================
    // Test 12: 特殊点 B = A
    // ==================================
    {
        OT::Sender alice(M0, M1);

        OT::Receiver bob(alice.offer(), 1);

        auto request = bob.request();

        request.B = alice.offer().A;

        bool rejected = false;

        try {
            alice.respond(request);
        }
        catch (const invalid_argument&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 12 (Forbidden point): PASS\n";
    }

    // ==================================
    // Test 13: 重复使用发送方会话
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 0);

        auto request = bob.request();

        auto reply = alice.respond(request);

        bool rejected = false;

        try {
            alice.respond(request);
        }
        catch (const logic_error&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 13 (Sender reuse): PASS\n";
    }

    // ==================================
    // Test 14: 重复使用接收方会话
    // ==================================
    {
        OT::Sender alice(M0, M1);
        OT::Receiver bob(alice.offer(), 1);

        auto reply =
            alice.respond(bob.request());

        auto result = bob.recover(reply);

        assert(result.has_value());

        bool rejected = false;

        try {
            bob.recover(reply);
        }
        catch (const logic_error&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 14 (Receiver reuse): PASS\n";
    }

    // ==================================
    // Test 15: 非法选择比特
    // ==================================
    {
        OT::Sender alice(M0, M1);

        bool rejected = false;

        try {
            OT::Receiver bob(alice.offer(), 2);
        }
        catch (const invalid_argument&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 15 (Invalid choice): PASS\n";
    }

    // ==================================
    // Test 16: 不等长消息
    // ==================================
    {
        bool rejected = false;

        try {
            OT::Sender alice(
                toBytes("Hello"),
                toBytes("World!")
            );
        }
        catch (const invalid_argument&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 16 (Unequal length): PASS\n";
    }

    // ==================================
    // Test 17: 空消息
    // ==================================
    {
        auto result = runOT(
            Bytes{}, Bytes{}, 0
        );

        assert(result.has_value());
        assert(result->empty());

        cout << "Test 17 (Empty message): PASS\n";
    }

    // ==================================
    // Test 18: 随机化
    // ==================================
    {
        OT::Sender alice1(M0, M1);
        OT::Sender alice2(M0, M1);

        auto offer1 = alice1.offer();
        auto offer2 = alice2.offer();

        assert(offer1.sid != offer2.sid);
        assert(offer1.A != offer2.A);

        cout << "Test 18 (Randomized sessions): PASS\n";
    }

    // ==================================
    // 性能测试
    // ==================================

    constexpr int rounds = 100;

    auto start = chrono::steady_clock::now();

    for (int i = 0; i < rounds; i++) {

        int choice = i % 2;

        auto result = runOT(M0, M1, choice);

        assert(result.has_value());

        assert(
            *result == (choice == 0 ? M0 : M1)
        );
    }

    auto end = chrono::steady_clock::now();

    double ms =
        chrono::duration<double, milli>(
            end - start
        ).count();

    cout << fixed << setprecision(3);

    cout << "\n========== Benchmark ==========\n";

    cout << "OT rounds: " << rounds << endl;

    cout << "Total time: "
         << ms << " ms\n";

    cout << "Average time: "
         << ms / rounds << " ms/OT\n";

    cout << "Throughput: "
         << rounds * 1000.0 / ms
         << " OT/s\n";

    // ==================================
    // 一次简单的人机交互演示
    // ==================================

    cout << "\n========== OT Demo ==========\n";

    cout << "Alice has two messages:\n";
    cout << "M0 = " << toString(M0) << endl;
    cout << "M1 = " << toString(M1) << endl;

    int choice;

    cout << "\nBob's choice (0 or 1): ";

    if (!(cin >> choice) ||
        (choice != 0 && choice != 1)) {

        cerr << "Invalid choice\n";
        return 1;
    }

    auto result = runOT(M0, M1, choice);

    if (!result.has_value()) {
        cerr << "OT failed\n";
        return 1;
    }

    cout << "\nBob received:\n";
    cout << toString(*result) << endl;

    cout << "\nAll OT tests passed!\n";

    return 0;
}
