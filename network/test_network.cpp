
#include "tcp.h"

#include <iostream>
#include <cassert>
#include <utility>

using namespace std;

using Socket = net::TcpSocket;
using Bytes = OT::Bytes;

// 创建一对已经连接的 TCP Socket
pair<Socket, Socket> connectedPair() {

    // 端口 0：操作系统自动选择空闲端口
    auto listener = Socket::listenOn(
        "127.0.0.1", 0
    );

    auto client = Socket::connectTo(
        "127.0.0.1",
        listener.localPort()
    );

    auto server = listener.accept();

    return {
        std::move(client),
        std::move(server)
    };
}

template<typename Func>
void expectReject(Func f) {
    bool rejected = false;

    try {
        f();
    }
    catch (const invalid_argument&) {
        rejected = true;
    }
    catch (const length_error&) {
        rejected = true;
    }

    assert(rejected);
}

int main() {

    // =================================
    // Test 1: TCP 连接与双向通信
    // =================================
    {
        auto [client, server] = connectedPair();

        assert(client.valid());
        assert(server.valid());

        Bytes data{0, 1, 2, 3, 255};

        client.sendAll(data);

        assert(
            server.recvExact(data.size()) == data
        );

        server.sendAll(data);

        assert(
            client.recvExact(data.size()) == data
        );

        cout << "Test 1 (TCP connection): PASS\n";
    }

    // =================================
    // Test 2: 分多次发送同一报文
    // =================================
    {
        auto [client, server] = connectedPair();

        OT::Sender alice(
            Bytes{1},
            Bytes{2}
        );

        Bytes packet = OTCodec::encodeOffer(
            alice.offer()
        );

        // 将报文分成三个部分发送
        client.sendAll(
            Bytes(packet.begin(),
                  packet.begin() + 5)
        );

        client.sendAll(
            Bytes(packet.begin() + 5,
                  packet.begin() + 50)
        );

        client.sendAll(
            Bytes(packet.begin() + 50,
                  packet.end())
        );

        Bytes recovered = server.recvPacket(
            OTCodec::Type::Offer
        );

        assert(recovered == packet);

        cout << "Test 2 (Split writes): PASS\n";
    }

    // =================================
    // Test 3: 连续发送两个报文
    // =================================
    {
        auto [client, server] = connectedPair();

        OT::Sender alice(
            Bytes{1},
            Bytes{2}
        );

        Bytes p1 = OTCodec::encodeOffer(
            alice.offer()
        );

        OT::Receiver bob(alice.offer(), 0);

        Bytes p2 = OTCodec::encodeRequest(
            bob.request()
        );

        Bytes combined = p1;

        wire::append(combined, p2);

        client.sendAll(combined);

        assert(
            server.recvPacket(
                OTCodec::Type::Offer
            ) == p1
        );

        assert(
            server.recvPacket(
                OTCodec::Type::Request
            ) == p2
        );

        cout << "Test 3 (Packet boundaries): PASS\n";
    }

    // =================================
    // Test 4: 非法报文长度
    // =================================
    {
        auto [client, server] = connectedPair();

        OT::Sender alice(
            Bytes{1},
            Bytes{2}
        );

        Bytes packet = OTCodec::encodeOffer(
            alice.offer()
        );

        // 将报文类型改为 Reply
        packet[5] = 0x03;

        // 伪造巨大的报文体长度
        fill(
            packet.begin() + 6,
            packet.begin() + 14,
            0xff
        );

        // 绕过正常发送检查，模拟畸形报文
        client.sendAll(packet);

        expectReject([&] {
            server.recvPacket(
                OTCodec::Type::Reply
            );
        });

        cout << "Test 4 (Oversized packet): PASS\n";
    }

    // =================================
    // Test 5: 报文类型错误
    // =================================
    {
        auto [client, server] = connectedPair();

        OT::Sender alice(
            Bytes{1},
            Bytes{2}
        );

        client.sendPacket(
            OTCodec::encodeOffer(
                alice.offer()
            )
        );

        expectReject([&] {
            server.recvPacket(
                OTCodec::Type::Request
            );
        });

        cout << "Test 5 (Unexpected type): PASS\n";
    }

    // =================================
    // Test 6: 接收过程中连接断开
    // =================================
    {
        auto [client, server] = connectedPair();

        client.sendAll(
            Bytes{1, 2, 3, 4, 5}
        );

        // 未发送完完整报文就关闭连接
        client.close();

        bool rejected = false;

        try {
            server.recvExact(110);
        }
        catch (const runtime_error&) {
            rejected = true;
        }

        assert(rejected);

        cout << "Test 6 (Disconnected peer): PASS\n";
    }

    // =================================
    // Test 7: 完整 TCP OT
    // =================================
    {
        Bytes M0{'H', 'e', 'l', 'l', 'o'};
        Bytes M1{'W', 'o', 'r', 'l', 'd'};

        for (int choice = 0; choice <= 1; choice++) {

            auto [client, server] =
                connectedPair();

            // Alice
            OT::Sender alice(M0, M1);

            server.sendPacket(
                OTCodec::encodeOffer(
                    alice.offer()
                )
            );

            // Bob
            auto offer = OTCodec::decodeOffer(
                client.recvPacket(
                    OTCodec::Type::Offer
                )
            );

            OT::Receiver bob(offer, choice);

            client.sendPacket(
                OTCodec::encodeRequest(
                    bob.request()
                )
            );

            // Alice
            auto request = OTCodec::decodeRequest(
                server.recvPacket(
                    OTCodec::Type::Request
                )
            );

            auto reply = alice.respond(request);

            server.sendPacket(
                OTCodec::encodeReply(reply)
            );

            // Bob
            auto packet = client.recvPacket(
                OTCodec::Type::Reply
            );

            client.close();
            server.close();

            auto result = bob.recover(
                OTCodec::decodeReply(packet)
            );

            assert(result.has_value());

            assert(
                *result == (choice == 0 ? M0 : M1)
            );
        }

        cout << "Test 7 (TCP OT): PASS\n";
    }

    cout << "\nAll network tests passed!\n";

    return 0;
}
