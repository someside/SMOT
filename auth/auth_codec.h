
#ifndef CRYPTO_AUTH_CODEC_H
#define CRYPTO_AUTH_CODEC_H

#include "auth.h"
#include "../utils/bytes.h"

#include <stdexcept>

class AuthCodec {
public:
    using byte = Auth::byte;
    using Bytes = Auth::Bytes;

    enum class Type : byte {
        Hello    = 1,
        Response = 2,
        Finish   = 3
    };

    static constexpr byte VERSION = 1;

    static constexpr std::size_t HEADER_SIZE = 6;

    static constexpr std::size_t HELLO_SIZE =
        HEADER_SIZE + 32;

    static constexpr std::size_t RESPONSE_SIZE =
        HEADER_SIZE + 64;

    static constexpr std::size_t FINISH_SIZE =
        HEADER_SIZE + 32;

private:

    static Bytes begin(Type type) {
        return Bytes{
            'S', 'M', 'A', 'H',
            VERSION,
            static_cast<byte>(type)
        };
    }

    static void checkHeader(
        wire::Reader& reader,
        Type expected
    ) {
        if (reader.u8() != 'S' ||
            reader.u8() != 'M' ||
            reader.u8() != 'A' ||
            reader.u8() != 'H') {

            throw std::invalid_argument(
                "Invalid authentication magic"
            );
        }

        if (reader.u8() != VERSION) {
            throw std::invalid_argument(
                "Unsupported authentication version"
            );
        }

        if (reader.u8() !=
            static_cast<byte>(expected)) {

            throw std::invalid_argument(
                "Unexpected authentication packet"
            );
        }
    }

public:

    // Hello

    static Bytes encodeHello(
        const Auth::Hello& hello
    ) {
        Bytes result = begin(Type::Hello);

        wire::append(result, hello.na);

        return result;
    }

    static Auth::Hello decodeHello(
        const Bytes& packet
    ) {
        if (packet.size() != HELLO_SIZE) {
            throw std::invalid_argument(
                "Invalid Hello size"
            );
        }

        wire::Reader reader(packet);

        checkHeader(reader, Type::Hello);

        Auth::Hello result;

        result.na = reader.array<32>();

        reader.finish();

        return result;
    }

    // Response

    static Bytes encodeResponse(
        const Auth::Response& response
    ) {
        Bytes result = begin(Type::Response);

        wire::append(result, response.nb);
        wire::append(result, response.proof);

        return result;
    }

    static Auth::Response decodeResponse(
        const Bytes& packet
    ) {
        if (packet.size() != RESPONSE_SIZE) {
            throw std::invalid_argument(
                "Invalid Response size"
            );
        }

        wire::Reader reader(packet);

        checkHeader(reader, Type::Response);

        Auth::Response result;

        result.nb = reader.array<32>();
        result.proof = reader.array<32>();

        reader.finish();

        return result;
    }

    // Finish

    static Bytes encodeFinish(
        const Auth::Finish& finish
    ) {
        Bytes result = begin(Type::Finish);

        wire::append(result, finish.proof);

        return result;
    }

    static Auth::Finish decodeFinish(
        const Bytes& packet
    ) {
        if (packet.size() != FINISH_SIZE) {
            throw std::invalid_argument(
                "Invalid Finish size"
            );
        }

        wire::Reader reader(packet);

        checkHeader(reader, Type::Finish);

        Auth::Finish result;

        result.proof = reader.array<32>();

        reader.finish();

        return result;
    }
};

#endif
