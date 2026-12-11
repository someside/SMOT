
#ifndef CRYPTO_AUTH_H
#define CRYPTO_AUTH_H

#include "psk.h"
#include "../sm3/sm3_hkdf.h"

#include <array>
#include <vector>
#include <string>
#include <algorithm>
#include <stdexcept>
#include <utility>

class Auth {
public:
    using byte = SM3_HMAC::byte;
    using Bytes = SM3_HMAC::Bytes;
    using Digest = SM3_HMAC::Digest;
    using Nonce = std::array<byte, 32>;
    using SessionID = Digest;

    // Alice -> Bob
    struct Hello {
        Nonce na{};
    };

    // Bob -> Alice
    struct Response {
        Nonce nb{};
        Digest proof{};
    };

    // Alice -> Bob
    struct Finish {
        Digest proof{};
    };

    // 认证完成后的会话信息
    struct Session {
        SessionID sid{};
        Bytes keyAB;
        Bytes keyBA;
    };

private:

    // 握手期间使用的秘密数据
    struct Secrets {
        Bytes context;
        Bytes proofKeyA;
        Bytes proofKeyB;
        Session session;
    };

    template<typename T>
    static void append(Bytes& dst, const T& src) {
        dst.insert(dst.end(), src.begin(), src.end());
    }

    static Bytes text(const std::string& s) {
        return Bytes(s.begin(), s.end());
    }

    // =================================
    // 1. 生成随机挑战
    // =================================

    static Nonce randomNonce() {
        auto data = CryptoRandom::bytes(32);

        Nonce nonce{};

        std::copy(
            data.begin(),
            data.end(),
            nonce.begin()
        );

        return nonce;
    }

    // =================================
    // 2. 构造会话上下文
    // =================================

    static Bytes makeContext(
        const Nonce& na,
        const Nonce& nb
    ) {
        Bytes ctx = text("SMOT-PSK-AUTH-v1");

        append(ctx, na);
        append(ctx, nb);

        return ctx;
    }

    // =================================
    // 3. 派生指定用途的密钥
    // =================================

    static Bytes deriveKey(
        const Digest& prk,
        const Bytes& ctx,
        const std::string& label
    ) {
        Bytes info = ctx;

        append(info, text(label));

        return SM3_HKDF::expand(
            prk, info, 32
        );
    }

    // =================================
    // 4. 派生所有握手与会话密钥
    // =================================

    static Secrets derive(
        const Bytes& psk,
        const Nonce& na,
        const Nonce& nb
    ) {
        PSK::validate(psk);

        Secrets result;

        result.context = makeContext(na, nb);

        Bytes salt;

        append(salt, na);
        append(salt, nb);

        auto prk = SM3_HKDF::extract(
            salt, psk
        );

        result.session.sid =
            SM3::hash(result.context);

        result.proofKeyA = deriveKey(
            prk, result.context, "proof-A"
        );

        result.proofKeyB = deriveKey(
            prk, result.context, "proof-B"
        );

        result.session.keyAB = deriveKey(
            prk, result.context, "channel-A2B"
        );

        result.session.keyBA = deriveKey(
            prk, result.context, "channel-B2A"
        );

        return result;
    }

    // =================================
    // 5. 计算 Bob 的身份认证证明
    // =================================

    static Digest proofB(const Secrets& secrets) {

        Bytes message = secrets.context;

        append(message, text("B-proof"));

        return SM3_HMAC::mac(
            secrets.proofKeyB,
            message
        );
    }

    // =================================
    // 6. 计算 Alice 的身份认证证明
    // =================================

    static Digest proofA(
        const Secrets& secrets,
        const Digest& tagB
    ) {
        Bytes message = secrets.context;

        append(message, text("A-proof"));
        append(message, tagB);

        return SM3_HMAC::mac(
            secrets.proofKeyA,
            message
        );
    }

public:

    // =================================
    // Alice：认证发起方
    // =================================

    class Alice {
    private:
        Bytes psk_;
        Hello hello_;
        bool consumed_ = false;

    public:

        explicit Alice(const Bytes& psk)
            : psk_(psk) {

            PSK::validate(psk_);

            hello_.na = randomNonce();
        }

        Alice(const Alice&) = delete;
        Alice& operator=(const Alice&) = delete;

        Hello hello() const {

            if (consumed_) {
                throw std::logic_error(
                    "Alice auth session already consumed"
                );
            }

            return hello_;
        }

        std::pair<Finish, Session> complete(
            const Response& response
        ) {
            if (consumed_) {
                throw std::logic_error(
                    "Alice auth session already consumed"
                );
            }

            // 无论成功还是失败，均不允许再次使用
            consumed_ = true;

            auto secrets = derive(
                psk_,
                hello_.na,
                response.nb
            );

            // 验证 Bob 的身份
            auto expected = proofB(secrets);

            if (!SM3_HMAC::equalTag(
                    expected,
                    response.proof
                )) {

                throw std::runtime_error(
                    "Authentication failed"
                );
            }

            // 生成 Alice 的身份证明
            Finish finish;

            finish.proof = proofA(
                secrets,
                response.proof
            );

            return {
                finish,
                std::move(secrets.session)
            };
        }
    };

    // =================================
    // Bob：认证响应方
    // =================================

    class Bob {
    private:
        Response response_;
        Secrets secrets_;
        bool consumed_ = false;

    public:

        Bob(
            const Bytes& psk,
            const Hello& hello
        ) {
            PSK::validate(psk);

            response_.nb = randomNonce();

            secrets_ = derive(
                psk,
                hello.na,
                response_.nb
            );

            response_.proof = proofB(secrets_);
        }

        Bob(const Bob&) = delete;
        Bob& operator=(const Bob&) = delete;

        Response response() const {

            if (consumed_) {
                throw std::logic_error(
                    "Bob auth session already consumed"
                );
            }

            return response_;
        }

        Session complete(const Finish& finish) {

            if (consumed_) {
                throw std::logic_error(
                    "Bob auth session already consumed"
                );
            }

            consumed_ = true;

            auto expected = proofA(
                secrets_,
                response_.proof
            );

            if (!SM3_HMAC::equalTag(
                    expected,
                    finish.proof
                )) {

                throw std::runtime_error(
                    "Authentication failed"
                );
            }

            return std::move(secrets_.session);
        }
    };
};

#endif
