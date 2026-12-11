
#include "ot_codec.h"

#include <iostream>
#include <cassert>
#include <string>

using namespace std;

using Bytes = OT::Bytes;

// 判断非法报文是否被拒绝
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
    Bytes M0{'H', 'e', 'l', 'l', 'o'};
    Bytes M1{'W', 'o', 'r', 'l', 'd'};

    OT::Sender alice(M0, M1);

    // Test 1: Offer 编解码

    auto offer = alice.offer();

    Bytes offerPacket =
        OTCodec::encodeOffer(offer);

    assert(offerPacket.size() == 110);

    auto decodedOffer =
        OTCodec::decodeOffer(offerPacket);

    assert(decodedOffer.sid == offer.sid);
    assert(decodedOffer.A == offer.A);

    cout << "Test 1 (Offer codec): PASS\n";


    // Test 2: Request 编解码

    OT::Receiver bob(decodedOffer, 1);

    auto request = bob.request();

    Bytes requestPacket =
        OTCodec::encodeRequest(request);

    assert(requestPacket.size() == 110);

    auto decodedRequest =
        OTCodec::decodeRequest(requestPacket);

    assert(decodedRequest.sid == request.sid);
    assert(decodedRequest.B == request.B);

    cout << "Test 2 (Request codec): PASS\n";


    // Test 3: Reply 编解码

    auto reply = alice.respond(decodedRequest);

    Bytes replyPacket =
        OTCodec::encodeReply(reply);

    assert(replyPacket.size() == 118 + 2 * M0.size());

    auto decodedReply =
        OTCodec::decodeReply(replyPacket);

    assert(decodedReply.sid == reply.sid);

    for (int i = 0; i < 2; i++) {
        assert(
            decodedReply.payload[i].nonce ==
            reply.payload[i].nonce
        );

        assert(
            decodedReply.payload[i].data ==
            reply.payload[i].data
        );

        assert(
            decodedReply.payload[i].tag ==
            reply.payload[i].tag
        );
    }

    cout << "Test 3 (Reply codec): PASS\n";


    // Test 4: 经过序列化的完整 OT

    auto result = bob.recover(decodedReply);

    assert(result.has_value());
    assert(*result == M1);

    cout << "Test 4 (Serialized OT): PASS\n";


    // Test 5: 独立解析报文头

    Bytes header(
        replyPacket.begin(),
        replyPacket.begin() + OTCodec::HEADER_SIZE
    );

    auto h = OTCodec::decodeHeader(header);

    assert(h.type == OTCodec::Type::Reply);

    assert(
        h.length ==
        replyPacket.size() - OTCodec::HEADER_SIZE
    );

    cout << "Test 5 (Header): PASS\n";


    // Test 6: 错误 Magic

    Bytes bad = offerPacket;

    bad[0] ^= 1;

    expectReject([&] {
        OTCodec::decodeOffer(bad);
    });

    cout << "Test 6 (Invalid magic): PASS\n";


    // Test 7: 错误版本号

    bad = offerPacket;
    bad[4] = 2;

    expectReject([&] {
        OTCodec::decodeOffer(bad);
    });

    cout << "Test 7 (Invalid version): PASS\n";


    // Test 8: 消息类型错误

    expectReject([&] {
        OTCodec::decodeRequest(offerPacket);
    });

    bad = offerPacket;
    bad[5] = 0xff;

    expectReject([&] {
        OTCodec::decodeOffer(bad);
    });

    cout << "Test 8 (Invalid type): PASS\n";


    // Test 9: 所有可能的截断位置

    for (size_t i = 0; i < offerPacket.size(); i++) {
        Bytes truncated(
            offerPacket.begin(),
            offerPacket.begin() + i
        );

        expectReject([&] {
            OTCodec::decodeOffer(truncated);
        });
    }

    for (size_t i = 0; i < replyPacket.size(); i++) {
        Bytes truncated(
            replyPacket.begin(),
            replyPacket.begin() + i
        );

        expectReject([&] {
            OTCodec::decodeReply(truncated);
        });
    }

    cout << "Test 9 (Truncated packets): PASS\n";


    // Test 10: 报文后附加多余字节

    bad = replyPacket;
    bad.push_back(0);

    expectReject([&] {
        OTCodec::decodeReply(bad);
    });

    cout << "Test 10 (Trailing bytes): PASS\n";


    // Test 11: 超大 Payload 长度

    bad = replyPacket;

    // Header 的 Length 位于字节 6~13
    fill(
        bad.begin() + 6,
        bad.begin() + 14,
        0xff
    );

    expectReject([&] {
        OTCodec::decodeReply(bad);
    });

    cout << "Test 11 (Oversized packet): PASS\n";


    // Test 12: 非法内部密文长度

    bad = replyPacket;

    // 14 B Header + 32 B SID + 12 B Nonce
    constexpr size_t offset = 58;

    fill(
        bad.begin() + offset,
        bad.begin() + offset + 8,
        0xff
    );

    expectReject([&] {
        OTCodec::decodeReply(bad);
    });

    cout << "Test 12 (Invalid inner length): PASS\n";


    // Test 13: 非法椭圆曲线点

    bad = offerPacket;

    // 将 64 字节坐标全部置零
    fill(
        bad.begin() + 14 + 32,
        bad.end(),
        0
    );

    expectReject([&] {
        OTCodec::decodeOffer(bad);
    });

    cout << "Test 13 (Invalid curve point): PASS\n";


    // Test 14: 空消息的 Reply 编解码

    OT::Sender emptySender(Bytes{}, Bytes{});

    OT::Receiver emptyReceiver(
        emptySender.offer(), 0
    );

    auto emptyReply = emptySender.respond(
        emptyReceiver.request()
    );

    Bytes packet =
        OTCodec::encodeReply(emptyReply);

    assert(packet.size() == 118);

    auto emptyResult = emptyReceiver.recover(
        OTCodec::decodeReply(packet)
    );

    assert(emptyResult.has_value());
    assert(emptyResult->empty());

    cout << "Test 14 (Empty ciphertext): PASS\n";

    cout << "\nAll codec tests passed!\n";

    return 0;
}
