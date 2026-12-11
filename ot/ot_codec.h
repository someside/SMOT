
#ifndef OT_CODEC_H
#define OT_CODEC_H

#include "ot.h"
#include "../utils/bytes.h"

class OTCodec {
public:
    using byte = wire::byte;
    using Bytes = wire::Bytes;

    enum class Type : byte {
        Offer   = 0x01,
        Request = 0x02,
        Reply   = 0x03
    };

    struct Header {
        Type type;
        std::uint64_t length;
    };

    static constexpr std::size_t HEADER_SIZE = 14;

    static constexpr std::size_t POINT_BODY_SIZE = 96;

    // SID + 两组 Nonce、Length、Tag
    static constexpr std::size_t REPLY_OVERHEAD = 104;

    static constexpr std::size_t MAX_BODY =
        REPLY_OVERHEAD + 2 * wire::MAX_PAYLOAD;

    static constexpr std::size_t MAX_PACKET =
        HEADER_SIZE + MAX_BODY;

private:
    inline static constexpr
        std::array<byte, 4> MAGIC = {
            'S', 'M', 'O', 'T'
        };

    static constexpr byte VERSION = 1;

    // ================================
    // 1. 公共报文头
    // ================================

    static void validateHeader(const Header& h) {
        switch (h.type) {

        case Type::Offer:
        case Type::Request:

            if (h.length != POINT_BODY_SIZE) {
                throw std::invalid_argument(
                    "Invalid point message length"
                );
            }

            break;

        case Type::Reply:

            if (h.length < REPLY_OVERHEAD ||
                h.length > MAX_BODY ||
                (h.length - REPLY_OVERHEAD) % 2 != 0) {

                throw std::invalid_argument(
                    "Invalid reply length"
                );
            }

            break;

        default:
            throw std::invalid_argument(
                "Unknown OT message type"
            );
        }
    }

    // 创建报文并写入 Header
    static Bytes beginPacket(
        Type type,
        std::uint64_t length
    ) {
        validateHeader(Header{type, length});

        Bytes out;

        out.reserve(
            HEADER_SIZE +
            static_cast<std::size_t>(length)
        );

        wire::append(out, MAGIC);

        out.push_back(VERSION);

        out.push_back(
            static_cast<byte>(type)
        );

        wire::put64(out, length);

        return out;
    }

    // 从 Reader 读取 Header
    static Header readHeader(wire::Reader& reader) {

        if (reader.array<4>() != MAGIC) {
            throw std::invalid_argument(
                "Invalid OT magic"
            );
        }

        if (reader.u8() != VERSION) {
            throw std::invalid_argument(
                "Unsupported OT version"
            );
        }

        Type type =
            static_cast<Type>(reader.u8());

        std::uint64_t length = reader.u64();

        Header h{type, length};

        validateHeader(h);

        return h;
    }

    // 检查完整报文及预期消息类型
    static wire::Reader readPacket(
        const Bytes& data,
        Type expectedType
    ) {
        wire::Reader reader(data);

        Header h = readHeader(reader);

        if (h.type != expectedType) {
            throw std::invalid_argument(
                "Unexpected OT message type"
            );
        }

        if (h.length != reader.remaining()) {
            throw std::invalid_argument(
                "OT packet length mismatch"
            );
        }

        return reader;
    }

    // ================================
    // 2. GCM 密文编解码
    // ================================

    static void writeCiphertext(
        Bytes& out,
        const SM4_GCM::Ciphertext& C
    ) {
        if (C.data.size() > wire::MAX_PAYLOAD) {
            throw std::length_error(
                "Ciphertext too large"
            );
        }

        // Nonce || Length || Data || Tag
        wire::append(out, C.nonce);

        wire::put64(out, C.data.size());

        wire::append(out, C.data);

        wire::append(out, C.tag);
    }

    static SM4_GCM::Ciphertext readCiphertext(
        wire::Reader& reader,
        std::size_t expectedLength
    ) {
        SM4_GCM::Ciphertext C{};

        C.nonce = reader.array<12>();

        std::uint64_t length = reader.u64();

        // 必须与报文头推导出的分支长度一致
        if (length > wire::MAX_PAYLOAD ||
            length != expectedLength) {

            throw std::invalid_argument(
                "Invalid ciphertext length"
            );
        }

        C.data = reader.bytes(
            static_cast<std::size_t>(length)
        );

        C.tag = reader.array<16>();

        return C;
    }

public:

    // ================================
    // 3. 对外报文头接口
    // ================================

    // 只解析固定 14 字节报文头
    // 以后 TCP recvPacket() 会用到这个接口
    static Header decodeHeader(
        const Bytes& data
    ) {
        if (data.size() != HEADER_SIZE) {
            throw std::invalid_argument(
                "Invalid header size"
            );
        }

        wire::Reader reader(data);

        Header h = readHeader(reader);

        reader.finish();

        return h;
    }

    // ================================
    // 4. Offer
    // ================================

    static Bytes encodeOffer(
        const OT::Offer& offer
    ) {
        SM2 sm2;

        if (!sm2.validatePublicPoint(offer.A)) {
            throw std::invalid_argument(
                "Invalid sender point"
            );
        }

        Bytes out = beginPacket(
            Type::Offer,
            POINT_BODY_SIZE
        );

        wire::append(out, offer.sid);

        wire::append(
            out,
            sm2.encodePoint(offer.A)
        );

        return out;
    }

    static OT::Offer decodeOffer(
        const Bytes& data
    ) {
        auto reader = readPacket(
            data, Type::Offer
        );

        SM2 sm2;

        OT::Offer offer{};

        offer.sid = reader.array<32>();

        offer.A = sm2.decodePoint(
            reader.bytes(64)
        );

        reader.finish();

        return offer;
    }

    // ================================
    // 5. Request
    // ================================

    static Bytes encodeRequest(
        const OT::Request& request
    ) {
        SM2 sm2;

        if (!sm2.validatePublicPoint(request.B)) {
            throw std::invalid_argument(
                "Invalid receiver point"
            );
        }

        Bytes out = beginPacket(
            Type::Request,
            POINT_BODY_SIZE
        );

        wire::append(out, request.sid);

        wire::append(
            out,
            sm2.encodePoint(request.B)
        );

        return out;
    }

    static OT::Request decodeRequest(
        const Bytes& data
    ) {
        auto reader = readPacket(
            data, Type::Request
        );

        SM2 sm2;

        OT::Request request{};

        request.sid = reader.array<32>();

        request.B = sm2.decodePoint(
            reader.bytes(64)
        );

        reader.finish();

        return request;
    }

    // ================================
    // 6. Reply
    // ================================

    static Bytes encodeReply(
        const OT::Reply& reply
    ) {
        std::size_t n =
            reply.payload[0].data.size();

        if (n != reply.payload[1].data.size()) {
            throw std::invalid_argument(
                "Unequal ciphertext lengths"
            );
        }

        if (n > wire::MAX_PAYLOAD) {
            throw std::length_error(
                "Reply too large"
            );
        }

        // 两个密文等长，报文长度可直接计算
        std::uint64_t length =
            REPLY_OVERHEAD +
            2 * std::uint64_t(n);

        Bytes out = beginPacket(
            Type::Reply, length
        );

        wire::append(out, reply.sid);

        writeCiphertext(
            out, reply.payload[0]
        );

        writeCiphertext(
            out, reply.payload[1]
        );

        return out;
    }

    static OT::Reply decodeReply(
        const Bytes& data
    ) {
        auto reader = readPacket(
            data, Type::Reply
        );

        // 根据整个 Payload 长度推导每个分支长度
        std::size_t n =
            (reader.remaining() - REPLY_OVERHEAD)
            / 2;

        OT::Reply reply{};

        reply.sid = reader.array<32>();

        reply.payload[0] =
            readCiphertext(reader, n);

        reply.payload[1] =
            readCiphertext(reader, n);

        reader.finish();

        return reply;
    }
};

#endif
