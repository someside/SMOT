
#include "ot_n_transfer.h"

#include <iostream>
#include <future>
#include <stdexcept>
#include <utility>
#include <string>

using namespace std;

using Bytes = OTN::Bytes;
using Item = OTPayload::Item;
using Socket = net::TcpSocket;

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

// 比较恢复后的文件内容
void checkItem(
    const Item& a,
    const Item& b
) {
    check(a.kind == b.kind);
    check(a.name == b.name);
    check(a.data == b.data);
}

// =================================
// 生成不同长度的测试文件
// =================================

vector<Item> makeItems(size_t count) {

    vector<Item> items;

    for (size_t i = 0; i < count; i++) {

        if (i % 2 == 0) {

            items.push_back(
                OTPayload::fromText(
                    "Message " + to_string(i)
                )
            );

        } else {

            Bytes data(
                5000 + i * 37
            );

            for (size_t j = 0;
                 j < data.size();
                 j++) {

                data[j] =
                    static_cast<uint8_t>(i + j);
            }

            items.push_back(
                Item{
                    OTPayload::Kind::File,
                    "file_" + to_string(i) + ".bin",
                    std::move(data)
                }
            );
        }
    }

    return items;
}

// =================================
// 建立真实 TCP 连接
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

    auto task = async(
        launch::async,
        [
            socket = std::move(aliceSocket),
            server = std::move(server)
        ]() mutable {

            server(std::move(socket));
        }
    );

    client(std::move(bobSocket));

    task.get();
}

// =================================
// 正常网络传输
// =================================

void testTransfer(
    size_t count,
    size_t choice
) {
    auto psk = PSK::generate();

    auto items = makeItems(count);

    runPair(

        // Alice
        [&](Socket socket) {

            auto channel =
                AuthChannel::asAlice(
                    std::move(socket), psk
                );

            OTNTransfer::send(
                channel, items
            );

            check(!channel.valid());
        },

        // Bob
        [&](Socket socket) {

            auto channel =
                AuthChannel::asBob(
                    std::move(socket), psk
                );

            auto offer =
                OTNTransfer::receiveOffer(
                    channel
                );

            check(offer.count == count);

            auto item = OTNTransfer::receive(
                channel,
                offer,
                choice
            );

            checkItem(item, items[choice]);

            check(!channel.valid());
        }
    );
}

// =================================
// 模拟合法发送方故意篡改文件密文
// =================================

void testTamperedTransfer(
    size_t choice,
    size_t tamperedIndex
) {
    auto psk = PSK::generate();

    auto items = makeItems(4);

    runPair(

        // Alice 手动执行发送流程
        [&](Socket socket) {

            auto channel =
                AuthChannel::asAlice(
                    std::move(socket), psk
                );

            auto packed =
                OTNPayload::pack(items);

            OTN::Sender alice(items.size());

            auto offer = alice.offer();

            channel.send(
                OTNTransfer::OFFER,
                OTNCodec::encodeOffer(offer)
            );

            auto request =
                OTNCodec::decodeRequest(
                    channel.receive(
                        OTNTransfer::REQUEST
                    )
                );

            auto result = alice.respond(request);

            channel.send(
                OTNTransfer::REPLY,
                OTNCodec::encodeReply(
                    result.reply
                )
            );

            auto manifest =
                OTNPayload::makeManifest(
                    offer,
                    packed.front().size()
                );

            channel.send(
                OTNTransfer::MANIFEST,
                OTNPayload::encodeManifest(
                    manifest
                )
            );

            auto authSID = channel.sessionID();

            for (size_t i = 0;
                 i < items.size();
                 i++) {

                auto ciphertext =
                    OTNPayload::seal(
                        manifest,
                        authSID,
                        i,
                        result.keys[i],
                        packed[i]
                    );

                // 故意破坏某个文件的 GCM Tag
                if (i == tamperedIndex) {
                    ciphertext.tag[0] ^= 1;
                }

                // AuthChannel 仍然生成合法 HMAC
                // 模拟已通过身份认证的恶意发送方
                channel.send(
                    OTNTransfer::FILE_DATA,
                    OTNPayload::encodeFile(
                        manifest,
                        i,
                        ciphertext
                    )
                );
            }

            channel.close();
        },

        // Bob 使用正常接收逻辑
        [&](Socket socket) {

            auto channel =
                AuthChannel::asBob(
                    std::move(socket), psk
                );

            auto offer =
                OTNTransfer::receiveOffer(
                    channel
                );

            if (choice == tamperedIndex) {

                expectReject([&] {

                    OTNTransfer::receive(
                        channel,
                        offer,
                        choice
                    );
                });

            } else {

                auto item =
                    OTNTransfer::receive(
                        channel,
                        offer,
                        choice
                    );

                checkItem(item, items[choice]);
            }

            // 成功或失败，网络连接均已关闭
            check(!channel.valid());
        }
    );
}

// =================================
// 主测试程序
// =================================

int main() {

    // Test 1: OTN 编解码完整流程
    {
        OTN::Sender alice(5);

        auto offer = OTNCodec::decodeOffer(
            OTNCodec::encodeOffer(
                alice.offer()
            )
        );

        OTN::Receiver bob(offer, 4);

        auto request =
            OTNCodec::decodeRequest(
                OTNCodec::encodeRequest(
                    bob.request()
                )
            );

        auto result = alice.respond(request);

        auto reply = OTNCodec::decodeReply(
            OTNCodec::encodeReply(
                result.reply
            )
        );

        auto key = bob.recover(reply);

        check(key.has_value());

        check(*key == result.keys[4]);

        cout << "Test 1 (OTN codec round trip): PASS\n";
    }

    // Test 2: OTN 报文大小
    {
        OTN::Sender alice(16);

        auto offer = alice.offer();

        OTN::Receiver bob(offer, 15);

        auto request = bob.request();

        auto result = alice.respond(request);

        check(
            OTNCodec::encodeOffer(offer).size()
            == 40 + 4 * 110
        );

        check(
            OTNCodec::encodeRequest(request).size()
            == 40 + 4 * 110
        );

        check(
            OTNCodec::encodeReply(
                result.reply
            ).size()
            == 40 + 4 * 182
        );

        cout << "Test 2 (OTN packet sizes): PASS\n";
    }

    // Test 3: 非法 OTN 报文
    {
        OTN::Sender alice(4);

        auto packet =
            OTNCodec::encodeOffer(
                alice.offer()
            );

        auto bad = packet;

        // Magic 错误
        bad[0] ^= 1;

        expectReject([&] {
            OTNCodec::decodeOffer(bad);
        });

        // Version 错误
        bad = packet;
        bad[4] ^= 1;

        expectReject([&] {
            OTNCodec::decodeOffer(bad);
        });

        // 截断报文
        bad = packet;
        bad.pop_back();

        expectReject([&] {
            OTNCodec::decodeOffer(bad);
        });

        // 多余字节
        bad = packet;
        bad.push_back(0);

        expectReject([&] {
            OTNCodec::decodeOffer(bad);
        });

        // 文件数量错误
        bad = packet;
        bad[6] = 0;
        bad[7] = 17;

        expectReject([&] {
            OTNCodec::decodeOffer(bad);
        });

        cout << "Test 3 (Invalid OTN packets): PASS\n";
    }

    // Test 4: 多文件等长填充
    {
        auto items = makeItems(5);

        auto packed = OTNPayload::pack(items);

        check(packed.size() == items.size());

        for (size_t i = 0;
             i < packed.size();
             i++) {

            check(packed[i].size() == 8192);

            auto recovered =
                OTPayload::unpack(packed[i]);

            checkItem(recovered, items[i]);
        }

        cout << "Test 4 (Multi-file padding): PASS\n";
    }

    // Test 5: Manifest 编解码及限制
    {
        OTN::Sender alice(4);

        auto offer = alice.offer();

        auto manifest =
            OTNPayload::makeManifest(
                offer, 8192
            );

        auto packet =
            OTNPayload::encodeManifest(
                manifest
            );

        check(packet.size() == 42);

        auto decoded =
            OTNPayload::decodeManifest(packet);

        OTNPayload::checkManifest(
            offer, decoded
        );

        check(decoded.paddedLength == 8192);

        // 未对齐的填充长度
        auto bad = manifest;

        bad.paddedLength = 8193;

        expectReject([&] {
            OTNPayload::encodeManifest(bad);
        });

        // 超出总会话容量
        bad.count = 16;
        bad.paddedLength = 16 * 1024 * 1024;

        expectReject([&] {
            OTNPayload::encodeManifest(bad);
        });

        // 会话 ID 错误
        bad = manifest;
        bad.sid[0] ^= 1;

        expectReject([&] {
            OTNPayload::checkManifest(
                offer, bad
            );
        });

        cout << "Test 5 (Manifest validation): PASS\n";
    }

    // Test 6: 文件密文编解码
    {
        auto items = makeItems(4);

        auto packed = OTNPayload::pack(items);

        OTN::Sender alice(4);

        auto offer = alice.offer();

        OTN::Receiver bob(offer, 1);

        auto result = alice.respond(
            bob.request()
        );

        auto key = bob.recover(result.reply);

        check(key.has_value());

        auto manifest =
            OTNPayload::makeManifest(
                offer, packed[0].size()
            );

        // 本地测试专用的认证会话 ID
        OTN::SessionID authSID{};

        auto ciphertext = OTNPayload::seal(
            manifest,
            authSID,
            1,
            result.keys[1],
            packed[1]
        );

        auto packet = OTNPayload::encodeFile(
            manifest, 1, ciphertext
        );

        check(
            packet.size() ==
            64 + packed[1].size()
        );

        auto decoded = OTNPayload::decodeFile(
            manifest, 1, packet
        );

        auto recovered = OTNPayload::open(
            manifest,
            authSID,
            1,
            *key,
            decoded
        );

        checkItem(recovered, items[1]);

        // 错误文件索引
        expectReject([&] {
            OTNPayload::decodeFile(
                manifest, 2, packet
            );
        });

        // 错误报文长度
        auto truncated = packet;

        truncated.pop_back();

        expectReject([&] {
            OTNPayload::decodeFile(
                manifest, 1, truncated
            );
        });

        cout << "Test 6 (File packet codec): PASS\n";
    }

    // Test 7: GCM 上下文绑定
    {
        auto items = makeItems(4);

        auto packed = OTNPayload::pack(items);

        OTN::Sender alice(4);

        auto offer = alice.offer();

        OTN::Receiver bob(offer, 1);

        auto result = alice.respond(
            bob.request()
        );

        auto key = bob.recover(result.reply);

        check(key.has_value());

        auto manifest =
            OTNPayload::makeManifest(
                offer, packed[0].size()
            );

        OTN::SessionID authSID{};

        auto ciphertext = OTNPayload::seal(
            manifest,
            authSID,
            1,
            *key,
            packed[1]
        );

        // 错误认证通信 SID
        auto badSID = authSID;

        badSID[0] ^= 1;

        expectReject([&] {
            OTNPayload::open(
                manifest,
                badSID,
                1,
                *key,
                ciphertext
            );
        });

        // 错误 OTN 父会话 SID
        auto badManifest = manifest;

        badManifest.sid[0] ^= 1;

        expectReject([&] {
            OTNPayload::open(
                badManifest,
                authSID,
                1,
                *key,
                ciphertext
            );
        });

        // 错误文件索引
        expectReject([&] {
            OTNPayload::open(
                manifest,
                authSID,
                2,
                *key,
                ciphertext
            );
        });

        // 错误文件密钥
        expectReject([&] {
            OTNPayload::open(
                manifest,
                authSID,
                1,
                result.keys[0],
                ciphertext
            );
        });

        cout << "Test 7 (File context binding): PASS\n";
    }

    // Test 8: 空文件及空文本
    {
        vector<Item> items{
            OTPayload::fromText(""),
            Item{
                OTPayload::Kind::File,
                "empty.bin",
                Bytes{}
            }
        };

        auto packed = OTNPayload::pack(items);

        check(packed[0].size() == 4096);
        check(packed[1].size() == 4096);

        checkItem(
            OTPayload::unpack(packed[0]),
            items[0]
        );

        checkItem(
            OTPayload::unpack(packed[1]),
            items[1]
        );

        cout << "Test 8 (Empty payloads): PASS\n";
    }

    // Test 9: 真实 TCP 二选一
    {
        testTransfer(2, 0);
        testTransfer(2, 1);

        cout << "Test 9 (TCP 1-out-of-2): PASS\n";
    }

    // Test 10: 非 2 的幂次的多选一
    {
        testTransfer(3, 2);
        testTransfer(5, 4);

        cout << "Test 10 (TCP non-power-of-two): PASS\n";
    }

    // Test 11: 八选一和十六选一
    {
        testTransfer(8, 5);
        testTransfer(16, 15);

        cout << "Test 11 (TCP multi-file OT): PASS\n";
    }

    // Test 12: 所选文件的 GCM Tag 被篡改
    {
        testTamperedTransfer(2, 2);

        cout << "Test 12 (Selected file tamper): PASS\n";
    }

    // Test 13: 未选文件的 GCM Tag 被篡改
    {
        testTamperedTransfer(2, 1);

        cout << "Test 13 (Unselected file tamper): PASS\n";
    }

    cout << "\nAll transfer tests passed!\n";

    return 0;
}
