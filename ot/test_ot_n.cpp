
#include "ot_n.h"
#include "../sm4/sm4_gcm.h"

#include <iostream>
#include <stdexcept>
#include <set>
#include <chrono>
#include <iomanip>

using namespace std;

using Bytes = OTN::Bytes;
using Key = OTN::Key;

void check(bool condition) {

    if (!condition) {
        throw runtime_error("Test failed");
    }
}

template<typename Func>
void expectReject(Func f) {

    try {
        f();
    }
    catch (const exception&) {
        return;
    }

    throw runtime_error(
        "Invalid operation was accepted"
    );
}

// =================================
// 执行一次完整多选一 OT
// =================================

void testChoice(size_t count, size_t choice) {

    OTN::Sender alice(count);

    auto offer = alice.offer();

    check(
        offer.rounds.size() ==
        OTN::roundsFor(count)
    );

    OTN::Receiver bob(offer, choice);

    auto result = alice.respond(
        bob.request()
    );

    auto recovered = bob.recover(
        result.reply
    );

    check(result.keys.size() == count);

    check(recovered.has_value());

    check(*recovered == result.keys[choice]);

    // 检查文件密钥是否各不相同
    set<Key> uniqueKeys(
        result.keys.begin(),
        result.keys.end()
    );

    check(uniqueKeys.size() == count);
}

// =================================
// 测试与 SM4-GCM 的配合
// =================================

void testEncryption(
    size_t count,
    size_t choice
) {
    OTN::Sender alice(count);

    OTN::Receiver bob(
        alice.offer(), choice
    );

    auto result = alice.respond(
        bob.request()
    );

    auto recovered = bob.recover(
        result.reply
    );

    check(recovered.has_value());

    vector<SM4_GCM::Ciphertext> ciphertexts;

    vector<Bytes> messages;

    // Alice 加密全部文件
    for (size_t i = 0; i < count; i++) {

        Bytes message{
            'F', 'I', 'L', 'E',
            static_cast<uint8_t>(i),
            0x00, 0xff
        };

        messages.push_back(message);

        SM4_GCM gcm(result.keys[i]);

        SM4_GCM::Nonce nonce{};

        auto random =
            CryptoRandom::bytes(nonce.size());

        copy(
            random.begin(),
            random.end(),
            nonce.begin()
        );

        // 测试用 AAD
        Bytes aad{
            static_cast<uint8_t>(i)
        };

        ciphertexts.push_back(
            gcm.encrypt(message, nonce, aad)
        );
    }

    // Bob 使用唯一获得的密钥，
    // 尝试解密所有文件
    SM4_GCM gcm(*recovered);

    for (size_t i = 0; i < count; i++) {

        Bytes aad{
            static_cast<uint8_t>(i)
        };

        auto plain = gcm.decrypt(
            ciphertexts[i], aad
        );

        if (i == choice) {

            check(plain.has_value());

            check(*plain == messages[i]);

        } else {

            check(!plain.has_value());
        }
    }
}

// =================================
// 主测试程序
// =================================

int main() {

    // Test 1: 子 OT 数量
    {
        check(OTN::roundsFor(2) == 1);
        check(OTN::roundsFor(3) == 2);
        check(OTN::roundsFor(4) == 2);
        check(OTN::roundsFor(5) == 3);
        check(OTN::roundsFor(8) == 3);
        check(OTN::roundsFor(9) == 4);
        check(OTN::roundsFor(16) == 4);

        cout << "Test 1 (Round count): PASS\n";
    }

    // Test 2: 兼容二选一
    {
        testChoice(2, 0);
        testChoice(2, 1);

        cout << "Test 2 (2-out-of-1 choices): PASS\n";
    }

    // Test 3: 三选一
    {
        for (size_t i = 0; i < 3; i++) {
            testChoice(3, i);
        }

        cout << "Test 3 (1-out-of-3): PASS\n";
    }

    // Test 4: 四选一
    {
        for (size_t i = 0; i < 4; i++) {
            testChoice(4, i);
        }

        cout << "Test 4 (1-out-of-4): PASS\n";
    }

    // Test 5: 五选一
    {
        for (size_t i = 0; i < 5; i++) {
            testChoice(5, i);
        }

        cout << "Test 5 (1-out-of-5): PASS\n";
    }

    // Test 6: 八选一
    {
        for (size_t i = 0; i < 8; i++) {
            testChoice(8, i);
        }

        cout << "Test 6 (1-out-of-8): PASS\n";
    }

    // Test 7: 十六选一
    {
        for (size_t i = 0; i < 16; i++) {
            testChoice(16, i);
        }

        cout << "Test 7 (1-out-of-16): PASS\n";
    }

    // Test 8: 文件密钥正确性与隔离
    {
        testEncryption(4, 2);
        testEncryption(5, 4);
        testEncryption(8, 5);
        testEncryption(16, 15);

        cout << "Test 8 (SM4 key isolation): PASS\n";
    }

    // Test 9: 非法文件数量
    {
        expectReject([] {
            OTN::Sender alice(0);
        });

        expectReject([] {
            OTN::Sender alice(1);
        });

        expectReject([] {
            OTN::Sender alice(17);
        });

        cout << "Test 9 (Invalid count): PASS\n";
    }

    // Test 10: 非法选择
    {
        OTN::Sender alice(5);

        auto offer = alice.offer();

        // 5、6、7 都属于不存在的文件
        for (size_t i = 5; i < 8; i++) {

            expectReject([&] {
                OTN::Receiver bob(offer, i);
            });
        }

        cout << "Test 10 (Invalid choice): PASS\n";
    }

    // Test 11: Offer 子 OT 数量错误
    {
        OTN::Sender alice(4);

        auto offer = alice.offer();

        offer.rounds.pop_back();

        expectReject([&] {
            OTN::Receiver bob(offer, 1);
        });

        cout << "Test 11 (Invalid offer rounds): PASS\n";
    }

    // Test 12: 重复的子会话
    {
        OTN::Sender alice(4);

        auto offer = alice.offer();

        offer.rounds[1].sid =
            offer.rounds[0].sid;

        expectReject([&] {
            OTN::Receiver bob(offer, 1);
        });

        cout << "Test 12 (Duplicate child SID): PASS\n";
    }

    // Test 13: 父会话 ID 错误
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto request = bob.request();

        request.sid[0] ^= 1;

        expectReject([&] {
            alice.respond(request);
        });

        cout << "Test 13 (Wrong parent SID): PASS\n";
    }

    // Test 14: 文件数量被篡改
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto request = bob.request();

        request.count = 3;

        expectReject([&] {
            alice.respond(request);
        });

        cout << "Test 14 (Tampered count): PASS\n";
    }

    // Test 15: 交换两个子 OT Request
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto request = bob.request();

        swap(
            request.rounds[0],
            request.rounds[1]
        );

        expectReject([&] {
            alice.respond(request);
        });

        cout << "Test 15 (Swapped requests): PASS\n";
    }

    // Test 16: 交换两个子 OT Reply
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto result = alice.respond(
            bob.request()
        );

        swap(
            result.reply.rounds[0],
            result.reply.rounds[1]
        );

        expectReject([&] {
            bob.recover(result.reply);
        });

        cout << "Test 16 (Swapped replies): PASS\n";
    }

    // Test 17: 跨会话替换 Reply
    {
        OTN::Sender alice1(4);
        OTN::Sender alice2(4);

        OTN::Receiver bob1(
            alice1.offer(), 1
        );

        OTN::Receiver bob2(
            alice2.offer(), 1
        );

        auto result2 = alice2.respond(
            bob2.request()
        );

        expectReject([&] {
            bob1.recover(result2.reply);
        });

        cout << "Test 17 (Cross-session reply): PASS\n";
    }

    // Test 18: 篡改所选种子的认证码
    {
        // 5 = (101)_2
        OTN::Sender alice(8);

        OTN::Receiver bob(
            alice.offer(), 5
        );

        auto result = alice.respond(
            bob.request()
        );

        // 第一轮秘密选择为 1
        result.reply.rounds[0]
            .payload[1].tag[0] ^= 1;

        auto recovered = bob.recover(
            result.reply
        );

        check(!recovered.has_value());

        cout << "Test 18 (Tampered selected seed): PASS\n";
    }

    // Test 19: 篡改未选种子的认证码
    {
        OTN::Sender alice(8);

        OTN::Receiver bob(
            alice.offer(), 5
        );

        auto result = alice.respond(
            bob.request()
        );

        // 第一轮未选择分支 0
        result.reply.rounds[0]
            .payload[0].tag[0] ^= 1;

        auto recovered = bob.recover(
            result.reply
        );

        check(recovered.has_value());

        check(*recovered == result.keys[5]);

        cout << "Test 19 (Unselected seed tamper): PASS\n";
    }

    // Test 20: 非法种子密文长度
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto result = alice.respond(
            bob.request()
        );

        result.reply.rounds[0]
            .payload[0].data.pop_back();

        expectReject([&] {
            bob.recover(result.reply);
        });

        cout << "Test 20 (Invalid seed length): PASS\n";
    }

    // Test 21: Sender / Receiver 不允许重复使用
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 2
        );

        auto request = bob.request();

        auto result = alice.respond(request);

        auto recovered = bob.recover(
            result.reply
        );

        check(recovered.has_value());

        expectReject([&] {
            alice.respond(request);
        });

        expectReject([&] {
            bob.recover(result.reply);
        });

        cout << "Test 21 (Session reuse): PASS\n";
    }

    // Test 22: 失败之后也不能再次使用
    {
        OTN::Sender alice(4);

        OTN::Receiver bob(
            alice.offer(), 1
        );

        auto request = bob.request();

        auto bad = request;

        bad.sid[0] ^= 1;

        expectReject([&] {
            alice.respond(bad);
        });

        expectReject([&] {
            alice.respond(request);
        });

        cout << "Test 22 (Failed session reuse): PASS\n";
    }

    // Test 23: 不同会话的密钥隔离
    {
        OTN::Sender alice1(4);
        OTN::Sender alice2(4);

        OTN::Receiver bob1(
            alice1.offer(), 2
        );

        OTN::Receiver bob2(
            alice2.offer(), 2
        );

        auto result1 = alice1.respond(
            bob1.request()
        );

        auto result2 = alice2.respond(
            bob2.request()
        );

        for (size_t i = 0; i < 4; i++) {

            check(
                result1.keys[i] !=
                result2.keys[i]
            );
        }

        cout << "Test 23 (Session key isolation): PASS\n";
    }

    cout << "\nAll OTN tests passed!\n";

    // =================================
    // 性能测试
    // =================================

    cout << "\n========== OTN Benchmark ==========\n";

    constexpr int RUNS = 20;

    cout << fixed << setprecision(3);

    for (size_t count : {2, 4, 8, 16}) {

        auto start =
            chrono::steady_clock::now();

        for (int i = 0; i < RUNS; i++) {

            testChoice(
                count,
                static_cast<size_t>(i) % count
            );
        }

        auto end =
            chrono::steady_clock::now();

        double elapsed =
            chrono::duration<double, milli>(
                end - start
            ).count();

        cout << "N = " << count
             << ", Base OT = "
             << OTN::roundsFor(count)
             << ", Average = "
             << elapsed / RUNS
             << " ms\n";
    }

    return 0;
}
