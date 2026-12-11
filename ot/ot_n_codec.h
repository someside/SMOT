
#ifndef CRYPTO_OT_N_CODEC_H
#define CRYPTO_OT_N_CODEC_H

#include "ot_n.h"
#include "ot_codec.h"
#include "../utils/bytes.h"

#include <set>
#include <stdexcept>

class OTNCodec {
public:
    using byte = OTN::byte;
    using Bytes = OTN::Bytes;

    enum class Type : byte {
        Offer   = 1,
        Request = 2,
        Reply   = 3
    };

    static constexpr byte VERSION = 1;

    static constexpr std::size_t HEADER_SIZE = 40;

    static constexpr std::size_t OFFER_SIZE = 110;
    static constexpr std::size_t REQUEST_SIZE = 110;
    static constexpr std::size_t REPLY_SIZE = 182;

private:

    // =================================
    // 通用编码函数
    // =================================

    template<typename Packet, typename Encoder>
    static Bytes encode(
        const Packet& packet,
        Type type,
        std::size_t childSize,
        Encoder encoder
    ) {
        auto t = OTN::roundsFor(packet.count);

        if (packet.rounds.size() != t) {
            throw std::invalid_argument(
                "Invalid OTN round count"
            );
        }

        Bytes result{
            'S', 'M', 'O', 'N',
            VERSION,
            static_cast<byte>(type)
        };

        result.reserve(
            HEADER_SIZE + t * childSize
        );

        wire::put16(result, packet.count);

        wire::append(result, packet.sid);

        std::set<OTN::SessionID> seen;

        for (const auto& child : packet.rounds) {

            if (!seen.insert(child.sid).second) {
                throw std::invalid_argument(
                    "Duplicate child SID"
                );
            }

            Bytes encoded = encoder(child);

            if (encoded.size() != childSize) {
                throw std::invalid_argument(
                    "Invalid child packet size"
                );
            }

            wire::append(result, encoded);
        }

        return result;
    }

    // =================================
    // 通用解码函数
    // =================================

    template<typename Packet, typename Decoder>
    static Packet decode(
        const Bytes& data,
        Type expectedType,
        std::size_t childSize,
        Decoder decoder
    ) {
        if (data.size() < HEADER_SIZE) {
            throw std::invalid_argument(
                "Truncated OTN packet"
            );
        }

        wire::Reader reader(data);

        if (reader.u8() != 'S' ||
            reader.u8() != 'M' ||
            reader.u8() != 'O' ||
            reader.u8() != 'N') {

            throw std::invalid_argument(
                "Invalid OTN magic"
            );
        }

        if (reader.u8() != VERSION) {
            throw std::invalid_argument(
                "Invalid OTN version"
            );
        }

        if (reader.u8() !=
            static_cast<byte>(expectedType)) {

            throw std::invalid_argument(
                "Invalid OTN packet type"
            );
        }

        Packet result;

        result.count = reader.u16();

        result.sid = reader.array<32>();

        auto t = OTN::roundsFor(result.count);

        if (reader.remaining() != t * childSize) {
            throw std::invalid_argument(
                "Invalid OTN packet length"
            );
        }

        result.rounds.reserve(t);

        std::set<OTN::SessionID> seen;

        for (std::size_t j = 0; j < t; j++) {

            auto child = decoder(
                reader.bytes(childSize)
            );

            if (!seen.insert(child.sid).second) {
                throw std::invalid_argument(
                    "Duplicate child SID"
                );
            }

            result.rounds.push_back(
                std::move(child)
            );
        }

        reader.finish();

        return result;
    }

public:

    // =================================
    // Offer
    // =================================

    static Bytes encodeOffer(
        const OTN::Offer& offer
    ) {
        return encode(
            offer,
            Type::Offer,
            OFFER_SIZE,
            [](const OT::Offer& child) {
                return OTCodec::encodeOffer(child);
            }
        );
    }

    static OTN::Offer decodeOffer(
        const Bytes& data
    ) {
        return decode<OTN::Offer>(
            data,
            Type::Offer,
            OFFER_SIZE,
            [](const Bytes& child) {
                return OTCodec::decodeOffer(child);
            }
        );
    }

    // =================================
    // Request
    // =================================

    static Bytes encodeRequest(
        const OTN::Request& request
    ) {
        return encode(
            request,
            Type::Request,
            REQUEST_SIZE,
            [](const OT::Request& child) {
                return OTCodec::encodeRequest(child);
            }
        );
    }

    static OTN::Request decodeRequest(
        const Bytes& data
    ) {
        return decode<OTN::Request>(
            data,
            Type::Request,
            REQUEST_SIZE,
            [](const Bytes& child) {
                return OTCodec::decodeRequest(child);
            }
        );
    }

    // =================================
    // Reply
    // =================================

    static Bytes encodeReply(
        const OTN::Reply& reply
    ) {
        return encode(
            reply,
            Type::Reply,
            REPLY_SIZE,
            [](const OT::Reply& child) {

                for (const auto& ct : child.payload) {
                    if (ct.data.size() != OTN::SEED_SIZE) {
                        throw std::invalid_argument(
                            "Invalid encrypted seed size"
                        );
                    }
                }

                return OTCodec::encodeReply(child);
            }
        );
    }

    static OTN::Reply decodeReply(
        const Bytes& data
    ) {
        return decode<OTN::Reply>(
            data,
            Type::Reply,
            REPLY_SIZE,
            [](const Bytes& child) {

                auto reply = OTCodec::decodeReply(child);

                for (const auto& ct : reply.payload) {
                    if (ct.data.size() != OTN::SEED_SIZE) {
                        throw std::invalid_argument(
                            "Invalid encrypted seed size"
                        );
                    }
                }

                return reply;
            }
        );
    }
};

#endif
