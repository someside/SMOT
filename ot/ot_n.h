
#ifndef CRYPTO_OT_N_H
#define CRYPTO_OT_N_H

#include "ot.h"
#include "../sm2/random.h"
#include "../sm3/sm3_hmac.h"
#include "../sm3/sm3_hkdf.h"
#include "../utils/bytes.h"

#include <array>
#include <vector>
#include <memory>
#include <optional>
#include <algorithm>
#include <set>
#include <string>
#include <stdexcept>
#include <utility>

class OTN {
public:
    using byte = OT::byte;
    using Bytes = OT::Bytes;
    using Key = OT::Key;
    using SessionID = OT::SessionID;

    static constexpr std::size_t MIN_COUNT = 2;
    static constexpr std::size_t MAX_COUNT = 16;
    static constexpr std::size_t SEED_SIZE = 32;

    // =================================
    // 多选一 OT 报文
    // =================================

    struct Offer {
        SessionID sid{};
        std::uint16_t count = 0;

        std::vector<OT::Offer> rounds;
    };

    struct Request {
        SessionID sid{};
        std::uint16_t count = 0;

        std::vector<OT::Request> rounds;
    };

    struct Reply {
        SessionID sid{};
        std::uint16_t count = 0;

        std::vector<OT::Reply> rounds;
    };

    // 仅供发送方本地使用
    // keys 绝对不能被序列化后发送给 Bob
    struct SenderResult {
        Reply reply;

        std::vector<Key> keys;
    };

    // =================================
    // 计算需要执行多少次二选一 OT
    // =================================

    static std::size_t roundsFor(
        std::size_t count
    ) {
        if (count < MIN_COUNT ||
            count > MAX_COUNT) {

            throw std::invalid_argument(
                "OTN count must be between 2 and 16"
            );
        }

        std::size_t t = 0;
        std::size_t capacity = 1;

        while (capacity < count) {

            capacity <<= 1;
            ++t;
        }

        return t;
    }

private:

    // =================================
    // 1. 获取索引的第 j 个二进制位
    // 从最高位开始
    // =================================

    static int bitAt(
        std::size_t index,
        std::size_t j,
        std::size_t t
    ) {
        return static_cast<int>(
            (index >> (t - 1 - j)) & 1
        );
    }

    // =================================
    // 2. 生成父会话 ID
    // =================================

    static SessionID randomSessionID() {

        auto bytes = CryptoRandom::bytes(32);

        SessionID sid{};

        std::copy(
            bytes.begin(),
            bytes.end(),
            sid.begin()
        );

        return sid;
    }

    // =================================
    // 3. 检查 Offer 格式
    // =================================

    static void validateOffer(
        const Offer& offer
    ) {
        std::size_t t = roundsFor(
            offer.count
        );

        if (offer.rounds.size() != t) {

            throw std::invalid_argument(
                "Invalid number of OT rounds"
            );
        }

        // 所有子 OT 必须拥有不同的会话 ID
        std::set<SessionID> seen;

        for (const auto& child : offer.rounds) {

            if (!seen.insert(child.sid).second) {

                throw std::invalid_argument(
                    "Duplicate child session ID"
                );
            }
        }
    }

    // =================================
    // 4. 检查 Request / Reply
    // 与原始 Offer 是否一致
    // =================================

    template<typename Packet>
    static void validateBatch(
        const Offer& offer,
        const Packet& packet
    ) {
        if (packet.sid != offer.sid) {

            throw std::invalid_argument(
                "OTN parent session mismatch"
            );
        }

        if (packet.count != offer.count) {

            throw std::invalid_argument(
                "OTN count mismatch"
            );
        }

        if (packet.rounds.size() !=
            offer.rounds.size()) {

            throw std::invalid_argument(
                "OTN round count mismatch"
            );
        }

        // 子会话 ID 与顺序均必须一致
        for (std::size_t j = 0;
             j < offer.rounds.size();
             ++j) {

            if (packet.rounds[j].sid !=
                offer.rounds[j].sid) {

                throw std::invalid_argument(
                    "OTN child session mismatch"
                );
            }
        }
    }

    // =================================
    // 5. 构造密钥派生上下文
    // =================================

    static Bytes makeContext(
        const Offer& offer,
        std::size_t index,
        const std::string& label
    ) {
        Bytes ctx(label.begin(), label.end());

        // 父会话 ID
        wire::append(ctx, offer.sid);

        // 文件数量
        wire::put16(ctx, offer.count);

        // 文件索引
        wire::put16(
            ctx,
            static_cast<std::uint16_t>(index)
        );

        // 子 OT 数量
        wire::put16(
            ctx,
            static_cast<std::uint16_t>(
                offer.rounds.size()
            )
        );

        // 绑定所有子会话及其顺序
        for (const auto& child : offer.rounds) {

            wire::append(ctx, child.sid);
        }

        return ctx;
    }

    // =================================
    // 6. 组合种子，派生文件密钥
    // =================================

    static Key deriveFileKey(
        const Offer& offer,
        std::size_t index,
        const std::vector<Bytes>& seeds
    ) {
        if (index >= offer.count ||
            seeds.size() != offer.rounds.size()) {

            throw std::invalid_argument(
                "Invalid OTN key derivation input"
            );
        }

        // W 初始化为 32 字节全零
        SM3_HMAC::Digest W{};

        Bytes base = makeContext(
            offer,
            index,
            "SMOT-OTN-v1/file-prf"
        );

        // W = F(s0, ctx0) xor F(s1, ctx1) ...
        for (std::size_t j = 0;
             j < seeds.size();
             ++j) {

            if (seeds[j].size() != SEED_SIZE) {

                throw std::invalid_argument(
                    "Invalid OTN seed length"
                );
            }

            Bytes ctx = base;

            // 区分不同子 OT
            wire::put16(
                ctx,
                static_cast<std::uint16_t>(j)
            );

            auto block = SM3_HMAC::mac(
                seeds[j], ctx
            );

            // 组合各个 PRF 输出
            for (std::size_t k = 0;
                 k < W.size();
                 ++k) {

                W[k] ^= block[k];
            }
        }

        // 区分 PRF 与最终文件密钥派生
        Bytes info = makeContext(
            offer,
            index,
            "SMOT-OTN-v1/file-key"
        );

        // W 在 PRF 安全假设下作为伪随机密钥，
        // 直接用于 HKDF-Expand
        auto rawKey = SM3_HKDF::expand(
            W, info, 16
        );

        Key key{};

        std::copy(
            rawKey.begin(),
            rawKey.end(),
            key.begin()
        );

        return key;
    }

public:

    // =================================
    // Alice：多选一 OT 发送方
    // =================================

    class Sender {
    private:

        Offer offer_;

        // 每一轮包含两个秘密种子
        std::vector<
            std::array<Bytes, 2>
        > seeds_;

        // 复用原有二选一 OT 对象
        std::vector<
            std::unique_ptr<OT::Sender>
        > senders_;

        bool consumed_ = false;

    public:

        explicit Sender(std::size_t count) {

            std::size_t t = roundsFor(count);

            offer_.sid = randomSessionID();

            offer_.count =
                static_cast<std::uint16_t>(count);

            seeds_.resize(t);

            senders_.reserve(t);

            offer_.rounds.reserve(t);

            // 初始化所有子 OT
            for (std::size_t j = 0;
                 j < t;
                 ++j) {

                // 每一轮生成两个独立种子
                seeds_[j][0] =
                    CryptoRandom::bytes(SEED_SIZE);

                seeds_[j][1] =
                    CryptoRandom::bytes(SEED_SIZE);

                // 直接复用之前的 OT::Sender
                auto sender =
                    std::make_unique<OT::Sender>(
                        seeds_[j][0],
                        seeds_[j][1]
                    );

                offer_.rounds.push_back(
                    sender->offer()
                );

                senders_.push_back(
                    std::move(sender)
                );
            }

            validateOffer(offer_);
        }

        Sender(const Sender&) = delete;
        Sender& operator=(const Sender&) = delete;

        // 获取全部子 OT 的 Offer
        Offer offer() const {

            if (consumed_) {

                throw std::logic_error(
                    "OTN sender already consumed"
                );
            }

            return offer_;
        }

        // 处理全部 Request，
        // 并在本地派生 N 把文件密钥
        SenderResult respond(
            const Request& request
        ) {
            if (consumed_) {

                throw std::logic_error(
                    "OTN sender already consumed"
                );
            }

            consumed_ = true;

            validateBatch(offer_, request);

            SenderResult result;

            result.reply.sid = offer_.sid;
            result.reply.count = offer_.count;

            std::size_t t = senders_.size();

            result.reply.rounds.reserve(t);

            // 完成所有二选一 OT
            for (std::size_t j = 0;
                 j < t;
                 ++j) {

                auto childReply =
                    senders_[j]->respond(
                        request.rounds[j]
                    );

                result.reply.rounds.push_back(
                    std::move(childReply)
                );
            }

            // 派生全部文件密钥
            result.keys.reserve(offer_.count);

            for (std::size_t i = 0;
                 i < offer_.count;
                 ++i) {

                std::vector<Bytes> selectedSeeds;

                selectedSeeds.reserve(t);

                for (std::size_t j = 0;
                     j < t;
                     ++j) {

                    int b = bitAt(i, j, t);

                    selectedSeeds.push_back(
                        seeds_[j][b]
                    );
                }

                result.keys.push_back(
                    deriveFileKey(
                        offer_,
                        i,
                        selectedSeeds
                    )
                );
            }

            return result;
        }
    };

    // =================================
    // Bob：多选一 OT 接收方
    // =================================

    class Receiver {
    private:

        Offer offer_;
        Request request_;

        std::size_t choice_;

        std::vector<
            std::unique_ptr<OT::Receiver>
        > receivers_;

        bool consumed_ = false;

    public:

        Receiver(
            const Offer& offer,
            std::size_t choice
        )
            : offer_(offer),
              choice_(choice) {

            validateOffer(offer_);

            if (choice_ >= offer_.count) {

                throw std::invalid_argument(
                    "Invalid OTN choice"
                );
            }

            request_.sid = offer_.sid;
            request_.count = offer_.count;

            std::size_t t =
                offer_.rounds.size();

            receivers_.reserve(t);

            request_.rounds.reserve(t);

            for (std::size_t j = 0;
                 j < t;
                 ++j) {

                // 取出秘密索引的第 j 个比特
                int b = bitAt(
                    choice_, j, t
                );

                // 复用原有二选一 OT
                auto receiver =
                    std::make_unique<OT::Receiver>(
                        offer_.rounds[j],
                        b
                    );

                request_.rounds.push_back(
                    receiver->request()
                );

                receivers_.push_back(
                    std::move(receiver)
                );
            }
        }

        Receiver(const Receiver&) = delete;

        Receiver& operator=(
            const Receiver&
        ) = delete;

        Request request() const {

            if (consumed_) {

                throw std::logic_error(
                    "OTN receiver already consumed"
                );
            }

            return request_;
        }

        // Bob 最终只能派生所选文件的密钥
        std::optional<Key> recover(
            const Reply& reply
        ) {
            if (consumed_) {

                throw std::logic_error(
                    "OTN receiver already consumed"
                );
            }

            consumed_ = true;

            validateBatch(offer_, reply);

            std::size_t t = receivers_.size();

            // 先检查所有分支的公开格式，
            // 不能根据秘密选择检查长度
            for (const auto& child : reply.rounds) {

                for (const auto& ct : child.payload) {

                    if (ct.data.size() != SEED_SIZE) {

                        throw std::invalid_argument(
                            "Invalid encrypted seed size"
                        );
                    }
                }
            }

            std::vector<Bytes> selectedSeeds;

            selectedSeeds.reserve(t);

            bool valid = true;

            // 完成全部子 OT 的恢复
            for (std::size_t j = 0;
                 j < t;
                 ++j) {

                auto seed =
                    receivers_[j]->recover(
                        reply.rounds[j]
                    );

                if (!seed.has_value() ||
                    seed->size() != SEED_SIZE) {

                    valid = false;

                    // 不因某个分支认证失败
                    // 而提前结束剩余子 OT
                    selectedSeeds.emplace_back(
                        SEED_SIZE, 0
                    );

                } else {

                    selectedSeeds.push_back(
                        std::move(*seed)
                    );
                }
            }

            if (!valid) {
                return std::nullopt;
            }

            return deriveFileKey(
                offer_,
                choice_,
                selectedSeeds
            );
        }
    };
};

#endif
