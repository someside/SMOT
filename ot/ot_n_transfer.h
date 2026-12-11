
#ifndef CRYPTO_OT_N_TRANSFER_H
#define CRYPTO_OT_N_TRANSFER_H

// Windows 下必须先包含网络模块
#include "../auth/auth_channel.h"

#include "ot_n_codec.h"
#include "ot_n_payload.h"

#include <vector>
#include <stdexcept>
#include <utility>

class OTNTransfer {
public:
    using byte = OTN::byte;
    using Bytes = OTN::Bytes;
    using Item = OTPayload::Item;

    static constexpr byte OFFER   = 0x30;
    static constexpr byte REQUEST = 0x31;
    static constexpr byte REPLY   = 0x32;
    static constexpr byte MANIFEST = 0x33;
    static constexpr byte FILE_DATA = 0x34;

    // 保证单个文件报文不会超过认证通道上限
    static_assert(
        OTNPayload::FILE_OVERHEAD +
        wire::MAX_PAYLOAD <= AuthChannel::MAX_BODY,
        "File packet exceeds AuthChannel limit"
    );

private:

    // 在解密之前检查公开会话信息
    static void checkReply(
        const OTN::Offer& offer,
        const OTN::Reply& reply
    ) {
        if (reply.sid != offer.sid ||
            reply.count != offer.count ||
            reply.rounds.size() !=
                offer.rounds.size()) {

            throw std::invalid_argument(
                "Invalid OTN reply context"
            );
        }

        for (std::size_t j = 0;
             j < offer.rounds.size();
             j++) {

            if (reply.rounds[j].sid !=
                offer.rounds[j].sid) {

                throw std::invalid_argument(
                    "Invalid child reply SID"
                );
            }
        }
    }

public:

    // =================================
    // Alice：完整发送流程
    // =================================

    static void send(
        AuthChannel& channel,
        const std::vector<Item>& items
    ) {
        try {

            // 1. 所有文件统一填充
            auto packed = OTNPayload::pack(items);

            // 2. 初始化多选一 OT
            OTN::Sender alice(items.size());

            auto offer = alice.offer();

            // 3. 发送 Offer
            channel.send(
                OFFER,
                OTNCodec::encodeOffer(offer)
            );

            // 4. 接收 Request
            auto request = OTNCodec::decodeRequest(
                channel.receive(REQUEST)
            );

            // 5. 生成秘密种子的 Reply
            // 并在本地派生全部文件密钥
            auto result = alice.respond(request);

            // 只发送 reply，绝不发送 keys
            channel.send(
                REPLY,
                OTNCodec::encodeReply(
                    result.reply
                )
            );

            // 6. 创建并发送 Manifest
            auto manifest =
                OTNPayload::makeManifest(
                    offer,
                    packed.front().size()
                );

            channel.send(
                MANIFEST,
                OTNPayload::encodeManifest(
                    manifest
                )
            );

            auto authSID = channel.sessionID();

            // 7. 逐个加密并发送所有文件
            for (std::size_t i = 0;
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

                channel.send(
                    FILE_DATA,
                    OTNPayload::encodeFile(
                        manifest,
                        i,
                        ciphertext
                    )
                );
            }

            // 8. 全部发送后关闭连接
            // 不等待 Bob 的解密结果
            channel.close();

        }
        catch (...) {

            channel.close();

            throw;
        }
    }

    // =================================
    // Bob：先接收 Offer
    // =================================

    static OTN::Offer receiveOffer(
        AuthChannel& channel
    ) {
        try {

            return OTNCodec::decodeOffer(
                channel.receive(OFFER)
            );

        }
        catch (...) {

            channel.close();

            throw;
        }
    }

    // =================================
    // Bob：选择并恢复文件
    // =================================

    static Item receive(
        AuthChannel& channel,
        const OTN::Offer& offer,
        std::size_t choice
    ) {
        try {

            // 1. 初始化多选一 OT 接收方
            OTN::Receiver bob(offer, choice);

            // 2. 发送 Request
            channel.send(
                REQUEST,
                OTNCodec::encodeRequest(
                    bob.request()
                )
            );

            // 3. 接收秘密种子密文
            // 此时先不进行 OT 恢复
            auto reply = OTNCodec::decodeReply(
                channel.receive(REPLY)
            );

            checkReply(offer, reply);

            // 4. 接收并验证 Manifest
            auto manifest =
                OTNPayload::decodeManifest(
                    channel.receive(MANIFEST)
                );

            OTNPayload::checkManifest(
                offer, manifest
            );

            auto authSID = channel.sessionID();

            // 5. 接收全部文件密文
            std::vector<SM4_GCM::Ciphertext>
                ciphertexts;

            ciphertexts.reserve(
                manifest.count
            );

            for (std::size_t i = 0;
                 i < manifest.count;
                 i++) {

                auto ciphertext =
                    OTNPayload::decodeFile(
                        manifest,
                        i,
                        channel.receive(FILE_DATA)
                    );

                ciphertexts.push_back(
                    std::move(ciphertext)
                );
            }

            // =================================
            // 关键安全设计：
            // 在任何秘密分支解密之前关闭连接
            // =================================

            channel.close();

            // 6. 恢复所选秘密种子
            // 并派生唯一的文件密钥
            auto key = bob.recover(reply);

            if (!key.has_value()) {
                throw std::runtime_error(
                    "OTN key recovery failed"
                );
            }

            // 7. 仅解密选择的文件
            auto item = OTNPayload::open(
                manifest,
                authSID,
                choice,
                *key,
                ciphertexts[choice]
            );

            // 8. 返回恢复的文件
            // 不在这里向网络发送任何反馈
            return item;

        }
        catch (...) {

            channel.close();

            throw;
        }
    }
};

#endif
