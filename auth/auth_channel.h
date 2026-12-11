
#ifndef CRYPTO_AUTH_CHANNEL_H
#define CRYPTO_AUTH_CHANNEL_H

#include "../network/tcp.h"
#include "auth_codec.h"

#include <cstdint>
#include <limits>
#include <stdexcept>
#include <utility>

class AuthChannel {
public:
    using byte = Auth::byte;
    using Bytes = Auth::Bytes;
    using SessionID = Auth::SessionID;

    static constexpr byte VERSION = 1;

    static constexpr byte DIR_AB = 1;
    static constexpr byte DIR_BA = 2;

    static constexpr std::size_t HEADER_SIZE = 55;
    static constexpr std::size_t TAG_SIZE = 32;

    // 暂时沿用现有 TCP 模块的单次报文上限
    static constexpr std::size_t MAX_BODY =
        OTCodec::MAX_PACKET;

private:

    net::TcpSocket socket_;

    Auth::Session session_;

    bool isAlice_;

    std::uint64_t sendSeq_ = 0;
    std::uint64_t recvSeq_ = 0;

    AuthChannel(
        net::TcpSocket socket,
        Auth::Session session,
        bool isAlice
    )
        : socket_(std::move(socket)),
          session_(std::move(session)),
          isAlice_(isAlice) {}

    byte sendDirection() const {
        return isAlice_ ? DIR_AB : DIR_BA;
    }

    byte recvDirection() const {
        return isAlice_ ? DIR_BA : DIR_AB;
    }

    const Bytes& sendKey() const {
        return isAlice_
            ? session_.keyAB
            : session_.keyBA;
    }

    const Bytes& recvKey() const {
        return isAlice_
            ? session_.keyBA
            : session_.keyAB;
    }

    // =================================
    // 构造报文头
    // =================================

    Bytes makeHeader(
        byte type,
        std::size_t length
    ) const {

        Bytes header{
            'S', 'M', 'A', 'C',
            VERSION,
            sendDirection(),
            type
        };

        wire::append(header, session_.sid);

        wire::put64(header, sendSeq_);

        wire::put64(
            header,
            static_cast<std::uint64_t>(length)
        );

        return header;
    }

    static void checkSequence(
        std::uint64_t seq
    ) {
        if (seq ==
            std::numeric_limits<std::uint64_t>::max()) {

            throw std::overflow_error(
                "Authentication sequence exhausted"
            );
        }
    }

public:

    AuthChannel(const AuthChannel&) = delete;
    AuthChannel& operator=(const AuthChannel&) = delete;

    AuthChannel(AuthChannel&&) = delete;
    AuthChannel& operator=(AuthChannel&&) = delete;

    // =================================
    // 1. Alice 端建立认证通信
    // =================================

    static AuthChannel asAlice(
        net::TcpSocket socket,
        const Bytes& psk
    ) {

        Auth::Alice alice(psk);

        // 发送 Hello
        socket.sendAll(
            AuthCodec::encodeHello(
                alice.hello()
            )
        );

        // 接收 Response
        auto response = AuthCodec::decodeResponse(
            socket.recvExact(
                AuthCodec::RESPONSE_SIZE
            )
        );

        // 验证 Bob，生成 Finish
        auto [finish, session] =
            alice.complete(response);

        // 发送 Finish
        socket.sendAll(
            AuthCodec::encodeFinish(finish)
        );

        return AuthChannel(
            std::move(socket),
            std::move(session),
            true
        );
    }

    // =================================
    // 2. Bob 端建立认证通信
    // =================================

    static AuthChannel asBob(
        net::TcpSocket socket,
        const Bytes& psk
    ) {

        // 接收 Hello
        auto hello = AuthCodec::decodeHello(
            socket.recvExact(
                AuthCodec::HELLO_SIZE
            )
        );

        Auth::Bob bob(psk, hello);

        // 发送 Response
        socket.sendAll(
            AuthCodec::encodeResponse(
                bob.response()
            )
        );

        // 接收 Finish
        auto finish = AuthCodec::decodeFinish(
            socket.recvExact(
                AuthCodec::FINISH_SIZE
            )
        );

        // 验证 Alice
        auto session = bob.complete(finish);

        return AuthChannel(
            std::move(socket),
            std::move(session),
            false
        );
    }

    // =================================
    // 3. 发送经过认证的报文
    // =================================

    void send(
        byte type,
        const Bytes& body
    ) {

        try {

            if (!socket_.valid()) {
                throw std::runtime_error(
                    "Authentication channel closed"
                );
            }

            if (type == 0) {
                throw std::invalid_argument(
                    "Invalid message type"
                );
            }

            if (body.size() > MAX_BODY) {
                throw std::length_error(
                    "Authentication packet too large"
                );
            }

            checkSequence(sendSeq_);

            Bytes packet = makeHeader(
                type, body.size()
            );

            wire::append(packet, body);

            // HMAC 覆盖 Header 和 Body
            auto tag = SM3_HMAC::mac(
                sendKey(), packet
            );

            wire::append(packet, tag);

            socket_.sendAll(packet);

            ++sendSeq_;

        }
        catch (...) {

            // 任何异常发生后终止此认证连接
            socket_.close();

            throw;
        }
    }

    // =================================
    // 4. 接收并验证认证报文
    // =================================

    Bytes receive(byte expectedType) {

        try {

            if (!socket_.valid()) {
                throw std::runtime_error(
                    "Authentication channel closed"
                );
            }

            if (expectedType == 0) {
                throw std::invalid_argument(
                    "Invalid message type"
                );
            }

            checkSequence(recvSeq_);

            // 先读取固定长度报文头
            Bytes header =
                socket_.recvExact(HEADER_SIZE);

            wire::Reader reader(header);

            if (reader.u8() != 'S' ||
                reader.u8() != 'M' ||
                reader.u8() != 'A' ||
                reader.u8() != 'C') {

                throw std::runtime_error(
                    "Invalid channel packet"
                );
            }

            if (reader.u8() != VERSION) {
                throw std::runtime_error(
                    "Invalid channel version"
                );
            }

            if (reader.u8() != recvDirection()) {
                throw std::runtime_error(
                    "Invalid channel direction"
                );
            }

            byte type = reader.u8();

            if (type != expectedType) {
                throw std::runtime_error(
                    "Unexpected channel message"
                );
            }

            auto sid = reader.array<32>();

            if (sid != session_.sid) {
                throw std::runtime_error(
                    "Invalid channel session"
                );
            }

            auto seq = reader.u64();

            if (seq != recvSeq_) {
                throw std::runtime_error(
                    "Invalid channel sequence"
                );
            }

            auto length = reader.u64();

            reader.finish();

            // 在读取 Body 之前检查长度上限
            if (length > MAX_BODY) {
                throw std::length_error(
                    "Authentication packet too large"
                );
            }

            Bytes body;

            if (length != 0) {
                body = socket_.recvExact(
                    static_cast<std::size_t>(length)
                );
            }

            Bytes tagBytes =
                socket_.recvExact(TAG_SIZE);

            Auth::Digest receivedTag{};

            std::copy(
                tagBytes.begin(),
                tagBytes.end(),
                receivedTag.begin()
            );

            // 重新构造被认证的数据
            wire::append(header, body);

            if (!SM3_HMAC::verify(
                    recvKey(),
                    header,
                    receivedTag
                )) {

                throw std::runtime_error(
                    "Message authentication failed"
                );
            }

            ++recvSeq_;

            // 只有认证通过的数据才交给上层
            return body;

        }
        catch (...) {

            socket_.close();

            throw;
        }
    }

    // =================================
    // 5. 通道管理
    // =================================

    SessionID sessionID() const {
        return session_.sid;
    }

    bool valid() const {
        return socket_.valid();
    }

    void close() {
        socket_.close();
    }
};

#endif
