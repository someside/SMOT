
#ifndef CRYPTO_OT_H
#define CRYPTO_OT_H

#include "../sm2/sm2.h"
#include "../sm2/random.h"
#include "../sm3/sm3_kdf.h"
#include "../sm4/sm4_gcm.h"

#include <array>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <optional>
#include <utility>

class OT {
public:
    using byte = uint8_t;
    using Bytes = std::vector<byte>;

    using BigInt = SM2::BigInt;
    using Point = SM2::Point;

    using Key = SM4_GCM::Key;
    using Nonce = SM4_GCM::Nonce;

    using SessionID = std::array<byte, 32>;

    // ==================================
    // 1. 三种协议消息
    // ==================================

    // Alice -> Bob
    struct Offer {
        SessionID sid{};
        Point A;
    };

    // Bob -> Alice
    struct Request {
        SessionID sid{};
        Point B;
    };

    // Alice -> Bob
    struct Reply {
        SessionID sid{};

        std::array<
            SM4_GCM::Ciphertext, 2
        > payload{};
    };

private:

    // ==================================
    // 2. 公共辅助函数
    // ==================================

    // 将数组或 vector 拼接到字节数组末尾
    template<typename T>
    static void append(
        Bytes& dest,
        const T& src
    ) {
        dest.insert(
            dest.end(),
            src.begin(),
            src.end()
        );
    }

    // 生成随机会话标识符
    static SessionID randomSessionID() {
        auto data = CryptoRandom::bytes(32);

        SessionID sid{};

        std::copy(
            data.begin(),
            data.end(),
            sid.begin()
        );

        return sid;
    }

    // 生成 GCM 随机 Nonce
    static Nonce randomNonce() {
        auto data = CryptoRandom::bytes(12);

        Nonce nonce{};

        std::copy(
            data.begin(),
            data.end(),
            nonce.begin()
        );

        return nonce;
    }

    // 构造协议上下文
    //
    // ProtocolID || SID || A || B || index
    static Bytes makeContext(
        const SM2& sm2,
        const Offer& offer,
        const Request& request,
        int index
    ) {
        if (index != 0 && index != 1) {
            throw std::invalid_argument(
                "Invalid OT index"
            );
        }

        // 固定协议标识，包含版本号
        Bytes context{
            'S', 'M', '2', '-',
            'O', 'T', '-', 'v', '1'
        };

        append(context, offer.sid);

        append(
            context,
            sm2.encodePoint(offer.A)
        );

        append(
            context,
            sm2.encodePoint(request.B)
        );

        context.push_back(byte(index));

        return context;
    }

    // ==================================
    // 3. 密钥派生
    // ==================================

    static Key deriveKey(
        const SM2& sm2,
        const Point& shared,
        const Bytes& context
    ) {
        if (shared.infinity) {
            throw std::invalid_argument(
                "Invalid shared point"
            );
        }

        // Z = 01 || S || context
        Bytes Z{0x01};

        append(
            Z,
            sm2.encodePoint(shared)
        );

        append(Z, context);

        Bytes keyBytes =
            SM3_KDF::derive(Z, 16);

        Key key{};

        std::copy(
            keyBytes.begin(),
            keyBytes.end(),
            key.begin()
        );

        return key;
    }

    // GCM 的附加认证数据
    static Bytes makeAAD(
        const Bytes& context
    ) {
        Bytes aad{0x02};

        append(aad, context);

        return aad;
    }

    // ==================================
    // 4. 使用共享点加密
    // ==================================

    static SM4_GCM::Ciphertext seal(
        const SM2& sm2,
        const Point& shared,
        const Bytes& context,
        const Bytes& message
    ) {
        Key key = deriveKey(
            sm2, shared, context
        );

        Nonce nonce = randomNonce();

        Bytes aad = makeAAD(context);

        SM4_GCM gcm(key);

        return gcm.encrypt(
            message,
            nonce,
            aad
        );
    }

    // 使用共享点解密
    static std::optional<Bytes> open(
        const SM2& sm2,
        const Point& shared,
        const Bytes& context,
        const SM4_GCM::Ciphertext& C
    ) {
        Key key = deriveKey(
            sm2, shared, context
        );

        Bytes aad = makeAAD(context);

        SM4_GCM gcm(key);

        return gcm.decrypt(C, aad);
    }

public:

    // ==================================
    // 5. 发送方 Alice
    // ==================================

    class Sender {
    private:
        SM2 sm2_;

        // 两条待传输消息
        std::array<Bytes, 2> messages_;

        // Alice 的秘密标量
        BigInt a_;

        // 第一条协议消息
        Offer offer_;

        // 一个对象只允许完成一次 OT
        bool consumed_ = false;

    public:
        Sender(Bytes M0, Bytes M1)
            : messages_{
                std::move(M0),
                std::move(M1)
            } {

            // 防止额外的消息长度泄露
            if (messages_[0].size() !=
                messages_[1].size()) {

                throw std::invalid_argument(
                    "OT messages must have equal length"
                );
            }

            // 随机生成 a
            a_ = sm2_.randomScalar();

            // 生成会话 ID
            offer_.sid = randomSessionID();

            // A = aG
            offer_.A = sm2_.mulG(a_);
        }

        // 禁止复制带秘密状态的会话对象
        Sender(const Sender&) = delete;

        Sender& operator=(
            const Sender&
        ) = delete;

        // 返回第一条协议消息
        Offer offer() const {
            return offer_;
        }

        // 收到 Bob 的请求后生成两个密文
        Reply respond(const Request& request) {

            // 防止同一会话被重复使用
            if (consumed_) {
                throw std::logic_error(
                    "OT sender already consumed"
                );
            }

            // 无论成功还是失败，只处理一次
            consumed_ = true;

            // 验证会话 ID
            if (request.sid != offer_.sid) {
                throw std::invalid_argument(
                    "OT session mismatch"
                );
            }

            // 验证 Bob 发送的曲线点
            if (!sm2_.validatePublicPoint(
                    request.B
                )) {

                throw std::invalid_argument(
                    "Invalid OT receiver point"
                );
            }

            // 排除 B = A
            if (request.B == offer_.A) {
                throw std::invalid_argument(
                    "Invalid OT receiver point"
                );
            }

            // S0 = aB
            Point S0 = sm2_.mul(
                a_, request.B
            );

            // S1 = a(B - A)
            Point S1 = sm2_.mul(
                a_,
                sm2_.sub(
                    request.B,
                    offer_.A
                )
            );

            // 构造两个分支的上下文
            Bytes context0 = makeContext(
                sm2_, offer_, request, 0
            );

            Bytes context1 = makeContext(
                sm2_, offer_, request, 1
            );

            Reply reply{};

            reply.sid = offer_.sid;

            // C0 = Enc(K0, M0)
            reply.payload[0] = seal(
                sm2_,
                S0,
                context0,
                messages_[0]
            );

            // C1 = Enc(K1, M1)
            reply.payload[1] = seal(
                sm2_,
                S1,
                context1,
                messages_[1]
            );

            return reply;
        }
    };

    // ==================================
    // 6. 接收方 Bob
    // ==================================

    class Receiver {
    private:
        SM2 sm2_;

        // Bob 的秘密选择
        int choice_;

        // Bob 的秘密标量
        BigInt r_;

        // 收到的第一条消息
        Offer offer_;

        // 发送给 Alice 的第二条消息
        Request request_;

        bool consumed_ = false;

    public:
        Receiver(
            const Offer& offer,
            int choice
        )
            : choice_(choice),
              offer_(offer) {

            // 验证选择是否合法
            if (choice_ != 0 && choice_ != 1) {
                throw std::invalid_argument(
                    "OT choice must be 0 or 1"
                );
            }

            // 验证 Alice 的公开点
            if (!sm2_.validatePublicPoint(
                    offer_.A
                )) {

                throw std::invalid_argument(
                    "Invalid OT sender point"
                );
            }

            request_.sid = offer_.sid;

            // 生成 B = rG + choice*A
            // 统一排除 B = O 和 B = A
            do {

                r_ = sm2_.randomScalar();

                request_.B = sm2_.mulG(r_);

                if (choice_ == 1) {
                    request_.B = sm2_.add(
                        request_.B,
                        offer_.A
                    );
                }

            } while (
                request_.B.infinity ||
                request_.B == offer_.A
            );
        }

        // 禁止复制秘密会话状态
        Receiver(const Receiver&) = delete;

        Receiver& operator=(
            const Receiver&
        ) = delete;

        // 获取第二条协议消息
        Request request() const {
            return request_;
        }

        // 恢复自己选择的消息
        std::optional<Bytes> recover(
            const Reply& reply
        ) {
            if (consumed_) {
                throw std::logic_error(
                    "OT receiver already consumed"
                );
            }

            consumed_ = true;

            // 验证会话 ID
            if (reply.sid != offer_.sid) {
                return std::nullopt;
            }

            // 验证两个密文的消息长度一致
            if (reply.payload[0].data.size() !=
                reply.payload[1].data.size()) {

                return std::nullopt;
            }

            // S = rA
            Point shared = sm2_.mul(
                r_, offer_.A
            );

            if (shared.infinity) {
                return std::nullopt;
            }

            // 只构造自己选择的分支上下文
            Bytes context = makeContext(
                sm2_,
                offer_,
                request_,
                choice_
            );

            // 只解密 C_choice
            return open(
                sm2_,
                shared,
                context,
                reply.payload[choice_]
            );
        }
    };
};

#endif
