
#include "auth_channel.h"

#include <iostream>
#include <future>
#include <stdexcept>
#include <utility>

using namespace std;

using Bytes = Auth::Bytes;
using Socket = net::TcpSocket;

constexpr uint8_t TEST_MESSAGE = 0x20;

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
        "Invalid packet was accepted"
    );
}

// =================================
// 建立一对真实 TCP 连接
// =================================

template<typename Server, typename Client>
void runPair(Server server, Client client) {

    auto listener = Socket::listenOn(
        "127.0.0.1", 0
    );

    auto bobSocket = Socket::connectTo(
        "127.0.0.1",
        listener.localPort()
    );

    auto aliceSocket = listener.accept();

    listener.close();

    // Alice 在独立线程执行
    auto task = async(
        launch::async,
        [
            socket = std::move(aliceSocket),
            server = std::move(server)
        ]() mutable {

            server(std::move(socket));
        }
    );

    // Bob 在当前线程执行
    client(std::move(bobSocket));

    // 获取 Alice 端执行结果及异常
    task.get();
}

// =================================
// 模拟能够自行构造报文的 Bob
// =================================

Auth::Session rawBob(
    Socket& socket,
    const Bytes& psk
) {
    auto hello = AuthCodec::decodeHello(
        socket.recvExact(
            AuthCodec::HELLO_SIZE
        )
    );

    Auth::Bob bob(psk, hello);

    socket.sendAll(
        AuthCodec::encodeResponse(
            bob.response()
        )
    );

    auto finish = AuthCodec::decodeFinish(
        socket.recvExact(
            AuthCodec::FINISH_SIZE
        )
    );

    return bob.complete(finish);
}

// =================================
// 攻击测试类型
// =================================

enum class Attack {
    TamperedBody,
    TamperedTag,
    Replay,
    WrongSequence,
    WrongSession,
    WrongDirection,
    WrongType,
    OversizedLength
};

// =================================
// 独立构造测试认证报文
// =================================

Bytes makeRawPacket(
    const Auth::Session& session,
    Attack attack
) {
    Bytes body{'a', 'b', 'c'};

    uint8_t direction = AuthChannel::DIR_BA;
    uint8_t type = TEST_MESSAGE;

    auto sid = session.sid;

    uint64_t seq = 0;
    uint64_t length = body.size();

    // 某些攻击即使拥有合法 HMAC，
    // 也应当由于协议状态错误而被拒绝。

    if (attack == Attack::WrongDirection) {
        direction = AuthChannel::DIR_AB;
    }

    if (attack == Attack::WrongType) {
        type = TEST_MESSAGE + 1;
    }

    if (attack == Attack::WrongSession) {
        sid[0] ^= 1;
    }

    if (attack == Attack::WrongSequence) {
        seq = 1;
    }

    if (attack == Attack::OversizedLength) {
        length = AuthChannel::MAX_BODY + 1;
    }

    Bytes packet{
        'S', 'M', 'A', 'C',
        AuthChannel::VERSION,
        direction,
        type
    };

    wire::append(packet, sid);

    wire::put64(packet, seq);
    wire::put64(packet, length);

    // 超长报文测试只发送报文头
    // 正确实现应直接拒绝，不继续读取 Body
    if (attack == Attack::OversizedLength) {
        return packet;
    }

    wire::append(packet, body);

    auto tag = SM3_HMAC::mac(
        session.keyBA,
        packet
    );

    wire::append(packet, tag);

    // 模拟报文生成后被篡改

    if (attack == Attack::TamperedBody) {
        packet[AuthChannel::HEADER_SIZE] ^= 1;
    }

    if (attack == Attack::TamperedTag) {
        packet.back() ^= 1;
    }

    return packet;
}

// =================================
// 执行认证报文攻击测试
// =================================

void testAttack(
    const Bytes& psk,
    Attack attack
) {
    runPair(

        // Alice：正常的认证通道
        [&](Socket socket) {

            auto channel = AuthChannel::asAlice(
                std::move(socket), psk
            );

            if (attack == Attack::Replay) {

                // 第一次发送应该正常通过
                auto body =
                    channel.receive(TEST_MESSAGE);

                check(body == Bytes{'a', 'b', 'c'});
            }

            // 异常报文必须被拒绝
            expectReject([&] {
                channel.receive(TEST_MESSAGE);
            });

            // 拒绝后必须关闭通道
            check(!channel.valid());
        },

        // Bob：手动构造异常报文
        [&](Socket socket) {

            auto session = rawBob(socket, psk);

            auto packet = makeRawPacket(
                session, attack
            );

            socket.sendAll(packet);

            if (attack == Attack::Replay) {
                socket.sendAll(packet);
            }
        }
    );
}

// =================================
// 测试认证通道承载现有二选一 OT
// =================================

void testAuthenticatedOT(
    const Bytes& psk,
    int choice
) {
    constexpr uint8_t OFFER   = 0x10;
    constexpr uint8_t REQUEST = 0x11;
    constexpr uint8_t REPLY   = 0x12;

    Bytes M0{'A', 'A', 'A'};
    Bytes M1{'B', 'B', 'B'};

    runPair(

        // Alice：OT 发送方
        [&](Socket socket) {

            auto channel = AuthChannel::asAlice(
                std::move(socket), psk
            );

            OT::Sender alice(M0, M1);

            // 发送 Offer
            channel.send(
                OFFER,
                OTCodec::encodeOffer(
                    alice.offer()
                )
            );

            // 接收 Request
            auto request =
                OTCodec::decodeRequest(
                    channel.receive(REQUEST)
                );

            auto reply = alice.respond(request);

            // 发送 Reply
            channel.send(
                REPLY,
                OTCodec::encodeReply(reply)
            );

            channel.close();
        },

        // Bob：OT 接收方
        [&](Socket socket) {

            auto channel = AuthChannel::asBob(
                std::move(socket), psk
            );

            // 接收 Offer
            auto offer = OTCodec::decodeOffer(
                channel.receive(OFFER)
            );

            OT::Receiver bob(offer, choice);

            // 发送 Request
            channel.send(
                REQUEST,
                OTCodec::encodeRequest(
                    bob.request()
                )
            );

            // 接收 Reply
            auto packet = channel.receive(REPLY);

            // 在解密前关闭连接，
            // 不向发送方反馈所选分支的解密结果
            channel.close();

            auto reply =
                OTCodec::decodeReply(packet);

            auto recovered =
                bob.recover(reply);

            check(recovered.has_value());

            check(
                *recovered ==
                (choice == 0 ? M0 : M1)
            );
        }
    );
}

// =================================
// 主测试程序
// =================================

int main() {

    auto psk = PSK::generate();

    // Test 1: 双向认证通信
    {
        runPair(

            [&](Socket socket) {

                auto channel = AuthChannel::asAlice(
                    std::move(socket), psk
                );

                channel.send(
                    TEST_MESSAGE,
                    Bytes{'A', 'B', 'C'}
                );

                auto reply =
                    channel.receive(TEST_MESSAGE);

                check(
                    reply == Bytes{'O', 'K'}
                );

                // 测试空报文
                channel.send(
                    TEST_MESSAGE, Bytes{}
                );
            },

            [&](Socket socket) {

                auto channel = AuthChannel::asBob(
                    std::move(socket), psk
                );

                auto body =
                    channel.receive(TEST_MESSAGE);

                check(
                    body == Bytes{'A', 'B', 'C'}
                );

                channel.send(
                    TEST_MESSAGE,
                    Bytes{'O', 'K'}
                );

                check(
                    channel.receive(
                        TEST_MESSAGE
                    ).empty()
                );
            }
        );

        cout << "Test 1 (Authenticated TCP): PASS\n";
    }

    // Test 2: 错误 PSK 无法建立通道
    {
        auto wrongKey = psk;
        wrongKey[0] ^= 1;

        runPair(

            [&](Socket socket) {

                expectReject([&] {

                    auto channel =
                        AuthChannel::asAlice(
                            std::move(socket), psk
                        );
                });
            },

            [&](Socket socket) {

                expectReject([&] {

                    auto channel =
                        AuthChannel::asBob(
                            std::move(socket),
                            wrongKey
                        );
                });
            }
        );

        cout << "Test 2 (Wrong PSK): PASS\n";
    }

    testAttack(psk, Attack::TamperedBody);

    cout << "Test 3 (Tampered body): PASS\n";

    testAttack(psk, Attack::TamperedTag);

    cout << "Test 4 (Tampered tag): PASS\n";

    testAttack(psk, Attack::Replay);

    cout << "Test 5 (Packet replay): PASS\n";

    testAttack(psk, Attack::WrongSequence);

    cout << "Test 6 (Invalid sequence): PASS\n";

    testAttack(psk, Attack::WrongSession);

    cout << "Test 7 (Invalid session): PASS\n";

    testAttack(psk, Attack::WrongDirection);

    cout << "Test 8 (Invalid direction): PASS\n";

    testAttack(psk, Attack::WrongType);

    cout << "Test 9 (Invalid type): PASS\n";

    testAttack(psk, Attack::OversizedLength);

    cout << "Test 10 (Oversized packet): PASS\n";

    // Test 11: 对方异常断开连接
    {
        runPair(

            [&](Socket socket) {

                auto channel =
                    AuthChannel::asAlice(
                        std::move(socket), psk
                    );

                expectReject([&] {
                    channel.receive(TEST_MESSAGE);
                });

                check(!channel.valid());
            },

            [&](Socket socket) {

                auto channel =
                    AuthChannel::asBob(
                        std::move(socket), psk
                    );

                channel.close();
            }
        );

        cout << "Test 11 (Peer disconnect): PASS\n";
    }

    // Test 12、13：与现有 OT 集成

    testAuthenticatedOT(psk, 0);

    cout << "Test 12 (Authenticated OT choice 0): PASS\n";

    testAuthenticatedOT(psk, 1);

    cout << "Test 13 (Authenticated OT choice 1): PASS\n";

    cout << "\nAll channel tests passed!\n";

    return 0;
}
