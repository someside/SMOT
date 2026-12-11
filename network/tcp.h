
#ifndef CRYPTO_TCP_H
#define CRYPTO_TCP_H

// Windows 下必须先包含 Winsock2，
// 再包含可能引入 windows.h 的密码模块。

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#else

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cerrno>

#endif

#include "../ot/ot_codec.h"

#include <algorithm>
#include <string>
#include <stdexcept>
#include <cstdint>
#include <utility>

namespace net {

using Bytes = wire::Bytes;
using byte = wire::byte;

// ====================================
// 1. 平台相关定义
// ====================================

#ifdef _WIN32

using NativeSocket = SOCKET;
using AddressLength = int;

inline constexpr NativeSocket INVALID =
    INVALID_SOCKET;

inline int lastError() {
    return WSAGetLastError();
}

inline void closeNative(NativeSocket s) {
    ::closesocket(s);
}

inline bool interrupted(int error) {
    return error == WSAEINTR;
}

// Winsock 初始化与清理
class Runtime {
public:
    Runtime() {
        WSADATA data{};

        int result = WSAStartup(
            MAKEWORD(2, 2),
            &data
        );

        if (result != 0) {
            throw std::runtime_error(
                "WSAStartup failed: " +
                std::to_string(result)
            );
        }
    }

    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;

    ~Runtime() {
        WSACleanup();
    }
};

inline void initialize() {
    // 整个程序只初始化一次
    static Runtime runtime;
}

#else

using NativeSocket = int;
using AddressLength = socklen_t;

inline constexpr NativeSocket INVALID = -1;

inline int lastError() {
    return errno;
}

inline void closeNative(NativeSocket s) {
    ::close(s);
}

inline bool interrupted(int error) {
    return error == EINTR;
}

inline void initialize() {
    // POSIX 不需要额外初始化
}

#endif

[[noreturn]]
inline void fail(
    const std::string& operation,
    int error
) {
    throw std::runtime_error(
        operation + " failed, error = " +
        std::to_string(error)
    );
}

// ====================================
// 2. TCP Socket 类
// ====================================

class TcpSocket {
private:
    NativeSocket socket_ = INVALID;

    static constexpr std::size_t IO_CHUNK =
        64 * 1024;

    // 单次阻塞收发超时：120 秒
    static constexpr int TIMEOUT_SECONDS = 120;

    explicit TcpSocket(NativeSocket socket)
        : socket_(socket) {}

    void requireValid() const {
        if (!valid()) {
            throw std::logic_error(
                "Invalid TCP socket"
            );
        }
    }

    // 创建 IPv4 TCP Socket
    static TcpSocket create() {
        initialize();

        NativeSocket s = ::socket(
            AF_INET,
            SOCK_STREAM,
            IPPROTO_TCP
        );

        if (s == INVALID) {
            fail("socket", lastError());
        }

        return TcpSocket(s);
    }

    // 构造 IPv4 网络地址
    static sockaddr_in makeAddress(
        const std::string& ip,
        std::uint16_t port
    ) {
        sockaddr_in addr{};

        addr.sin_family = AF_INET;

        // 主机字节序 -> 网络字节序
        addr.sin_port = htons(port);

        int result = ::inet_pton(
            AF_INET,
            ip.c_str(),
            &addr.sin_addr
        );

        if (result != 1) {
            throw std::invalid_argument(
                "Invalid IPv4 address: " + ip
            );
        }

        return addr;
    }

    // 设置连接 Socket 的收发超时
    void configureConnected() {
        requireValid();

#ifdef _WIN32

        DWORD timeout =
            TIMEOUT_SECONDS * 1000;

        if (::setsockopt(
                socket_,
                SOL_SOCKET,
                SO_RCVTIMEO,
                reinterpret_cast<const char*>(&timeout),
                sizeof(timeout)
            ) != 0) {

            fail("SO_RCVTIMEO", lastError());
        }

        if (::setsockopt(
                socket_,
                SOL_SOCKET,
                SO_SNDTIMEO,
                reinterpret_cast<const char*>(&timeout),
                sizeof(timeout)
            ) != 0) {

            fail("SO_SNDTIMEO", lastError());
        }

#else

        timeval timeout{};
        timeout.tv_sec = TIMEOUT_SECONDS;

        if (::setsockopt(
                socket_,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &timeout,
                sizeof(timeout)
            ) != 0) {

            fail("SO_RCVTIMEO", lastError());
        }

        if (::setsockopt(
                socket_,
                SOL_SOCKET,
                SO_SNDTIMEO,
                &timeout,
                sizeof(timeout)
            ) != 0) {

            fail("SO_SNDTIMEO", lastError());
        }

#ifdef SO_NOSIGPIPE

        // macOS：避免对已断开的 Socket 写入时
        // 产生 SIGPIPE 并终止整个进程
        int enabled = 1;

        if (::setsockopt(
                socket_,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &enabled,
                sizeof(enabled)
            ) != 0) {

            fail("SO_NOSIGPIPE", lastError());
        }

#endif
#endif
    }

    // =================================
    // 3. 底层完整接收
    // =================================

    void readInto(
        byte* dest,
        std::size_t length
    ) {
        requireValid();

        std::size_t received = 0;

        while (received < length) {

            int count = static_cast<int>(
                std::min(
                    IO_CHUNK,
                    length - received
                )
            );

            auto result = ::recv(
                socket_,
                reinterpret_cast<char*>(
                    dest + received
                ),
                count,
                0
            );

            if (result < 0) {
                int error = lastError();

                if (interrupted(error)) {
                    continue;
                }

                fail("recv", error);
            }

            // TCP 对端关闭连接
            if (result == 0) {
                throw std::runtime_error(
                    "Peer disconnected before "
                    "the complete message arrived"
                );
            }

            received +=
                static_cast<std::size_t>(result);
        }
    }

public:

    TcpSocket() = default;

    // Socket 不能被复制
    TcpSocket(const TcpSocket&) = delete;

    TcpSocket& operator=(
        const TcpSocket&
    ) = delete;

    // 允许移动所有权
    TcpSocket(TcpSocket&& other) noexcept
        : socket_(std::exchange(
            other.socket_, INVALID
        )) {}

    TcpSocket& operator=(
        TcpSocket&& other
    ) noexcept {

        if (this != &other) {
            close();

            socket_ = std::exchange(
                other.socket_,
                INVALID
            );
        }

        return *this;
    }

    ~TcpSocket() {
        close();
    }

    bool valid() const {
        return socket_ != INVALID;
    }

    void close() noexcept {
        if (valid()) {
            closeNative(socket_);
            socket_ = INVALID;
        }
    }

    // =================================
    // 4. 服务端：监听与接受连接
    // =================================

    static TcpSocket listenOn(
        const std::string& ip,
        std::uint16_t port
    ) {
        TcpSocket server = create();

        sockaddr_in addr =
            makeAddress(ip, port);

#ifdef _WIN32

        // Windows 下避免其他 Socket
        // 重复绑定相同地址和端口
        BOOL exclusive = TRUE;

        if (::setsockopt(
                server.socket_,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                reinterpret_cast<const char*>(&exclusive),
                sizeof(exclusive)
            ) != 0) {

            fail("SO_EXCLUSIVEADDRUSE", lastError());
        }

#else

        int reuse = 1;

        if (::setsockopt(
                server.socket_,
                SOL_SOCKET,
                SO_REUSEADDR,
                &reuse,
                sizeof(reuse)
            ) != 0) {

            fail("SO_REUSEADDR", lastError());
        }

#endif

        // 绑定 IP 和端口
        if (::bind(
                server.socket_,
                reinterpret_cast<sockaddr*>(&addr),
                sizeof(addr)
            ) != 0) {

            fail("bind", lastError());
        }

        // 开始监听连接
        if (::listen(
                server.socket_, 1
            ) != 0) {

            fail("listen", lastError());
        }

        return server;
    }

    // 接受一个 TCP 连接
    TcpSocket accept() const {
        requireValid();

        NativeSocket client;

        while (true) {

            client = ::accept(
                socket_,
                nullptr,
                nullptr
            );

            if (client != INVALID) {
                break;
            }

            int error = lastError();

            if (!interrupted(error)) {
                fail("accept", error);
            }
        }

        TcpSocket result(client);

        result.configureConnected();

        return result;
    }

    // 获取实际绑定的本地端口
    // 当 listenOn 的 port = 0 时，
    // 操作系统会自动分配一个空闲端口
    std::uint16_t localPort() const {
        requireValid();

        sockaddr_in addr{};

        AddressLength length = sizeof(addr);

        if (::getsockname(
                socket_,
                reinterpret_cast<sockaddr*>(&addr),
                &length
            ) != 0) {

            fail("getsockname", lastError());
        }

        return ntohs(addr.sin_port);
    }

    // =================================
    // 5. 客户端：建立连接
    // =================================

    static TcpSocket connectTo(
        const std::string& ip,
        std::uint16_t port
    ) {
        if (port == 0) {
            throw std::invalid_argument(
                "Invalid remote port"
            );
        }

        TcpSocket client = create();

        sockaddr_in addr =
            makeAddress(ip, port);

        if (::connect(
                client.socket_,
                reinterpret_cast<sockaddr*>(&addr),
                sizeof(addr)
            ) != 0) {

            fail("connect", lastError());
        }

        client.configureConnected();

        return client;
    }

    // =================================
    // 6. 完整发送与接收
    // =================================

    void sendAll(const Bytes& data) {
        requireValid();

        std::size_t sent = 0;

        while (sent < data.size()) {

            int count = static_cast<int>(
                std::min(
                    IO_CHUNK,
                    data.size() - sent
                )
            );

            int flags = 0;

#ifdef MSG_NOSIGNAL
            // Linux：避免 SIGPIPE
            flags = MSG_NOSIGNAL;
#endif

            auto result = ::send(
                socket_,
                reinterpret_cast<const char*>(
                    data.data() + sent
                ),
                count,
                flags
            );

            if (result < 0) {
                int error = lastError();

                if (interrupted(error)) {
                    continue;
                }

                fail("send", error);
            }

            if (result == 0) {
                throw std::runtime_error(
                    "TCP send made no progress"
                );
            }

            sent +=
                static_cast<std::size_t>(result);
        }
    }

    Bytes recvExact(std::size_t length) {

        if (length > OTCodec::MAX_PACKET) {
            throw std::length_error(
                "Receive length exceeds limit"
            );
        }

        Bytes data(length);

        readInto(
            data.data(),
            data.size()
        );

        return data;
    }

    // =================================
    // 7. OT 报文发送与接收
    // =================================

    void sendPacket(const Bytes& packet) {

        if (packet.size() < OTCodec::HEADER_SIZE ||
            packet.size() > OTCodec::MAX_PACKET) {

            throw std::invalid_argument(
                "Invalid OT packet size"
            );
        }

        Bytes header(
            packet.begin(),
            packet.begin() + OTCodec::HEADER_SIZE
        );

        auto h = OTCodec::decodeHeader(header);

        if (h.length !=
            packet.size() - OTCodec::HEADER_SIZE) {

            throw std::invalid_argument(
                "Invalid OT packet length"
            );
        }

        sendAll(packet);
    }

    Bytes recvPacket(
        OTCodec::Type expectedType
    ) {
        // 先读取固定长度报文头
        Bytes packet = recvExact(
            OTCodec::HEADER_SIZE
        );

        auto h = OTCodec::decodeHeader(packet);

        // 按协议状态检查消息类型
        if (h.type != expectedType) {
            throw std::invalid_argument(
                "Unexpected OT packet type"
            );
        }

        // decodeHeader 已经检查过长度上限
        std::size_t bodyLength =
            static_cast<std::size_t>(h.length);

        // 直接扩展原缓冲区，避免额外复制报文体
        packet.resize(
            OTCodec::HEADER_SIZE + bodyLength
        );

        readInto(
            packet.data() + OTCodec::HEADER_SIZE,
            bodyLength
        );

        return packet;
    }
};

} // namespace net

#endif
