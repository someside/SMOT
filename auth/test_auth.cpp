
#include "auth_codec.h"

#include <iostream>
#include <stdexcept>
#include <utility>

using namespace std;

using Bytes = Auth::Bytes;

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
        "Invalid authentication was accepted"
    );
}

// 完整执行一次认证
pair<Auth::Session, Auth::Session> handshake(
    const Bytes& psk
) {
    Auth::Alice alice(psk);

    Auth::Bob bob(psk, alice.hello());

    auto [finish, sessionA] =
        alice.complete(bob.response());

    auto sessionB = bob.complete(finish);

    return {
        std::move(sessionA),
        std::move(sessionB)
    };
}

int main() {

    auto psk = PSK::generate();

    // Test 1: 正常双向认证
    {
        auto [a, b] = handshake(psk);

        check(a.sid == b.sid);
        check(a.keyAB == b.keyAB);
        check(a.keyBA == b.keyBA);

        check(a.keyAB.size() == 32);
        check(a.keyBA.size() == 32);

        cout << "Test 1 (Mutual authentication): PASS\n";
    }

    // Test 2: 双向密钥分离
    {
        auto [a, b] = handshake(psk);

        check(a.keyAB != a.keyBA);
        check(b.keyAB != b.keyBA);

        cout << "Test 2 (Direction separation): PASS\n";
    }

    // Test 3: 不同会话产生不同的密钥
    {
        auto first = handshake(psk);
        auto second = handshake(psk);

        check(first.first.sid != second.first.sid);

        check(
            first.first.keyAB !=
            second.first.keyAB
        );

        check(
            first.first.keyBA !=
            second.first.keyBA
        );

        cout << "Test 3 (Session separation): PASS\n";
    }

    // Test 4: 双方持有不同 PSK
    {
        auto wrongKey = psk;

        wrongKey[0] ^= 1;

        Auth::Alice alice(psk);

        Auth::Bob bob(
            wrongKey, alice.hello()
        );

        expectReject([&] {
            alice.complete(bob.response());
        });

        cout << "Test 4 (Wrong PSK): PASS\n";
    }

    // Test 5: Alice 的随机挑战被篡改
    {
        Auth::Alice alice(psk);

        auto hello = alice.hello();

        hello.na[0] ^= 1;

        Auth::Bob bob(psk, hello);

        expectReject([&] {
            alice.complete(bob.response());
        });

        cout << "Test 5 (Tampered Hello): PASS\n";
    }

    // Test 6: Bob 的随机挑战被篡改
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        auto response = bob.response();

        response.nb[0] ^= 1;

        expectReject([&] {
            alice.complete(response);
        });

        cout << "Test 6 (Tampered nonce): PASS\n";
    }

    // Test 7: Bob 的认证证明被篡改
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        auto response = bob.response();

        response.proof[0] ^= 1;

        expectReject([&] {
            alice.complete(response);
        });

        cout << "Test 7 (Tampered Bob proof): PASS\n";
    }

    // Test 8: Alice 的认证证明被篡改
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        auto [finish, session] =
            alice.complete(bob.response());

        finish.proof[0] ^= 1;

        expectReject([&] {
            bob.complete(finish);
        });

        cout << "Test 8 (Tampered Alice proof): PASS\n";
    }

    // Test 9: 重放 Bob 的旧认证证明
    {
        Auth::Alice alice1(psk);

        Auth::Bob bob1(
            psk, alice1.hello()
        );

        auto oldResponse = bob1.response();

        Auth::Alice alice2(psk);

        expectReject([&] {
            alice2.complete(oldResponse);
        });

        cout << "Test 9 (Response replay): PASS\n";
    }

    // Test 10: 重放 Alice 的旧认证证明
    {
        Auth::Alice alice(psk);

        auto hello = alice.hello();

        Auth::Bob bob1(psk, hello);

        auto [oldFinish, session] =
            alice.complete(bob1.response());

        bob1.complete(oldFinish);

        // 重放旧 Hello，但 Bob 会生成新的随机数
        Auth::Bob bob2(psk, hello);

        expectReject([&] {
            bob2.complete(oldFinish);
        });

        cout << "Test 10 (Finish replay): PASS\n";
    }

    // Test 11: 反射攻击
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        // 将 Bob 的证明直接伪装成 Alice 的证明
        Auth::Finish forged;

        forged.proof = bob.response().proof;

        expectReject([&] {
            bob.complete(forged);
        });

        cout << "Test 11 (Reflection attack): PASS\n";
    }

    // Test 12: 拒绝重复使用认证对象
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        auto response = bob.response();

        auto [finish, session] =
            alice.complete(response);

        bob.complete(finish);

        expectReject([&] {
            alice.complete(response);
        });

        expectReject([&] {
            bob.complete(finish);
        });

        cout << "Test 12 (Session reuse): PASS\n";
    }

    // Test 13: 认证失败后禁止重试
    {
        Auth::Alice alice(psk);

        Auth::Bob bob(psk, alice.hello());

        auto validResponse = bob.response();
        auto invalidResponse = validResponse;

        invalidResponse.proof[0] ^= 1;

        expectReject([&] {
            alice.complete(invalidResponse);
        });

        expectReject([&] {
            alice.complete(validResponse);
        });

        cout << "Test 13 (Failed session reuse): PASS\n";
    }

    // Test 14: 非法 PSK
    {
        expectReject([] {
            Auth::Alice alice(Bytes(31, 1));
        });

        expectReject([] {
            Auth::Alice alice(Bytes(32, 0));
        });

        cout << "Test 14 (Invalid PSK): PASS\n";
    }

    // Test 15: 完整序列化与反序列化
    {
        Auth::Alice alice(psk);

        auto helloPacket =
            AuthCodec::encodeHello(
                alice.hello()
            );

        check(helloPacket.size() == 38);

        auto hello =
            AuthCodec::decodeHello(helloPacket);

        Auth::Bob bob(psk, hello);

        auto responsePacket =
            AuthCodec::encodeResponse(
                bob.response()
            );

        check(responsePacket.size() == 70);

        auto response =
            AuthCodec::decodeResponse(
                responsePacket
            );

        auto [finish, sessionA] =
            alice.complete(response);

        auto finishPacket =
            AuthCodec::encodeFinish(finish);

        check(finishPacket.size() == 38);

        auto sessionB = bob.complete(
            AuthCodec::decodeFinish(finishPacket)
        );

        check(sessionA.sid == sessionB.sid);

        check(sessionA.keyAB == sessionB.keyAB);
        check(sessionA.keyBA == sessionB.keyBA);

        cout << "Test 15 (Auth codec round trip): PASS\n";
    }

    // Test 16: 非法握手报文格式
    {
        Auth::Alice alice(psk);

        auto packet = AuthCodec::encodeHello(
            alice.hello()
        );

        // Magic 错误
        auto bad = packet;
        bad[0] ^= 1;

        expectReject([&] {
            AuthCodec::decodeHello(bad);
        });

        // 版本错误
        bad = packet;
        bad[4] ^= 1;

        expectReject([&] {
            AuthCodec::decodeHello(bad);
        });

        // 类型错误
        bad = packet;
        bad[5] = 3;

        expectReject([&] {
            AuthCodec::decodeHello(bad);
        });

        // 截断报文
        bad = packet;
        bad.pop_back();

        expectReject([&] {
            AuthCodec::decodeHello(bad);
        });

        // 尾部附加数据
        bad = packet;
        bad.push_back(0);

        expectReject([&] {
            AuthCodec::decodeHello(bad);
        });

        cout << "Test 16 (Invalid auth packets): PASS\n";
    }

    cout << "\nAll authentication tests passed!\n";

    return 0;
}
