
#ifndef CRYPTO_OT_N_PAYLOAD_H
#define CRYPTO_OT_N_PAYLOAD_H

#include "ot_n.h"
#include "ot_payload.h"
#include "../sm4/sm4_gcm.h"
#include "../utils/bytes.h"

#include <vector>
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>

class OTNPayload {
public:
    using byte = OTN::byte;
    using Bytes = OTN::Bytes;
    using Key = OTN::Key;
    using SessionID = OTN::SessionID;

    using Item = OTPayload::Item;
    using Ciphertext = SM4_GCM::Ciphertext;

    // 整个会话的填充后数据上限
    static constexpr std::size_t MAX_TOTAL =
        64ULL * 1024 * 1024;

    static constexpr std::size_t MANIFEST_SIZE = 42;

    static constexpr std::size_t FILE_OVERHEAD = 64;

    struct Manifest {
        SessionID sid{};
        std::uint16_t count = 0;
        std::uint64_t paddedLength = 0;
    };

private:

    // =================================
    // 检查公开文件长度
    // =================================

    static void validateSize(
        std::size_t count,
        std::uint64_t length
    ) {
        OTN::roundsFor(count);

        if (length == 0 ||
            length > wire::MAX_PAYLOAD ||
            length % wire::PAD_BLOCK != 0) {

            throw std::invalid_argument(
                "Invalid padded file length"
            );
        }

        // 使用除法判断，避免乘法溢出
        if (count > MAX_TOTAL / length) {
            throw std::length_error(
                "Total payload exceeds 64 MiB"
            );
        }
    }

    static void validateIndex(
        const Manifest& manifest,
        std::size_t index
    ) {
        validateSize(
            manifest.count,
            manifest.paddedLength
        );

        if (index >= manifest.count) {
            throw std::invalid_argument(
                "Invalid file index"
            );
        }
    }

    // =================================
    // 构造文件级 GCM AAD
    // =================================

    static Bytes makeAAD(
        const Manifest& manifest,
        const SessionID& authSID,
        std::size_t index
    ) {
        validateIndex(manifest, index);

        const std::string label =
            "SMOT-OTN-v1/file-aad";

        Bytes aad(label.begin(), label.end());

        // 认证通信层 SID
        wire::append(aad, authSID);

        // OTN 父会话 SID
        wire::append(aad, manifest.sid);

        wire::put16(aad, manifest.count);

        wire::put16(
            aad,
            static_cast<std::uint16_t>(index)
        );

        wire::put64(
            aad,
            manifest.paddedLength
        );

        return aad;
    }

    static SM4_GCM::Nonce randomNonce() {

        SM4_GCM::Nonce nonce{};

        auto bytes =
            CryptoRandom::bytes(nonce.size());

        std::copy(
            bytes.begin(),
            bytes.end(),
            nonce.begin()
        );

        return nonce;
    }

public:

    // =================================
    // 1. 多文件统一填充
    // =================================

    static std::vector<Bytes> pack(
        const std::vector<Item>& items
    ) {
        OTN::roundsFor(items.size());

        std::size_t maxLength = 0;

        // OTPayload 原始头部长度：
        // Version 1 B
        // Kind    1 B
        // NameLen 2 B
        // DataLen 8 B
        constexpr std::size_t RAW_HEADER = 12;

        for (const auto& item : items) {

            if (item.data.size() > wire::MAX_CONTENT) {
                throw std::length_error(
                    "File content too large"
                );
            }

            if (item.name.size() > wire::MAX_NAME) {
                throw std::length_error(
                    "File name too long"
                );
            }

            std::size_t length =
                RAW_HEADER +
                item.name.size() +
                item.data.size();

            if (length > maxLength) {
                maxLength = length;
            }
        }

        // 向上取整至 4096 字节的整数倍
        std::size_t paddedLength =
            ((maxLength + wire::PAD_BLOCK - 1)
            / wire::PAD_BLOCK)
            * wire::PAD_BLOCK;

        // 必须先检查总容量，再分配内存
        validateSize(
            items.size(),
            paddedLength
        );

        std::vector<Bytes> result;

        result.reserve(items.size());

        for (const auto& item : items) {

            // 复用之前的 OTPayload
            // 两份输入相同，只保留其中一份
            auto pair = OTPayload::packPair(
                item,
                item,
                paddedLength
            );

            if (pair.first.size() != paddedLength) {
                throw std::logic_error(
                    "Unexpected packed payload size"
                );
            }

            result.push_back(
                std::move(pair.first)
            );
        }

        return result;
    }

    // =================================
    // 2. 创建文件传输清单
    // =================================

    static Manifest makeManifest(
        const OTN::Offer& offer,
        std::size_t paddedLength
    ) {
        validateSize(
            offer.count,
            paddedLength
        );

        Manifest result;

        result.sid = offer.sid;
        result.count = offer.count;
        result.paddedLength = paddedLength;

        return result;
    }

    static void checkManifest(
        const OTN::Offer& offer,
        const Manifest& manifest
    ) {
        validateSize(
            manifest.count,
            manifest.paddedLength
        );

        if (manifest.sid != offer.sid ||
            manifest.count != offer.count) {

            throw std::invalid_argument(
                "Manifest session mismatch"
            );
        }
    }

    // =================================
    // 3. Manifest 编码
    // =================================

    static Bytes encodeManifest(
        const Manifest& manifest
    ) {
        validateSize(
            manifest.count,
            manifest.paddedLength
        );

        Bytes packet;

        packet.reserve(MANIFEST_SIZE);

        wire::append(packet, manifest.sid);

        wire::put16(packet, manifest.count);

        wire::put64(
            packet,
            manifest.paddedLength
        );

        return packet;
    }

    // =================================
    // 4. Manifest 解码
    // =================================

    static Manifest decodeManifest(
        const Bytes& packet
    ) {
        if (packet.size() != MANIFEST_SIZE) {
            throw std::invalid_argument(
                "Invalid manifest length"
            );
        }

        wire::Reader reader(packet);

        Manifest manifest;

        manifest.sid = reader.array<32>();

        manifest.count = reader.u16();

        manifest.paddedLength = reader.u64();

        reader.finish();

        validateSize(
            manifest.count,
            manifest.paddedLength
        );

        return manifest;
    }

    // =================================
    // 5. 使用独立文件密钥加密
    // =================================

    static Ciphertext seal(
        const Manifest& manifest,
        const SessionID& authSID,
        std::size_t index,
        const Key& key,
        const Bytes& packed
    ) {
        validateIndex(manifest, index);

        if (packed.size() != manifest.paddedLength) {
            throw std::invalid_argument(
                "Invalid plaintext length"
            );
        }

        SM4_GCM gcm(key);

        auto aad = makeAAD(
            manifest, authSID, index
        );

        return gcm.encrypt(
            packed,
            randomNonce(),
            aad
        );
    }

    // =================================
    // 6. 解密并恢复原始文件
    // =================================

    static Item open(
        const Manifest& manifest,
        const SessionID& authSID,
        std::size_t index,
        const Key& key,
        const Ciphertext& ciphertext
    ) {
        validateIndex(manifest, index);

        if (ciphertext.data.size() !=
            manifest.paddedLength) {

            throw std::invalid_argument(
                "Invalid ciphertext length"
            );
        }

        SM4_GCM gcm(key);

        auto aad = makeAAD(
            manifest, authSID, index
        );

        auto plaintext = gcm.decrypt(
            ciphertext, aad
        );

        if (!plaintext.has_value()) {
            throw std::runtime_error(
                "File authentication failed"
            );
        }

        // 只有 GCM 验证成功后才解析文件
        return OTPayload::unpack(*plaintext);
    }

    // =================================
    // 7. 文件密文报文编码
    // =================================

    static Bytes encodeFile(
        const Manifest& manifest,
        std::size_t index,
        const Ciphertext& ciphertext
    ) {
        validateIndex(manifest, index);

        if (ciphertext.data.size() !=
            manifest.paddedLength) {

            throw std::invalid_argument(
                "Invalid ciphertext length"
            );
        }

        Bytes packet;

        packet.reserve(
            FILE_OVERHEAD + ciphertext.data.size()
        );

        wire::append(packet, manifest.sid);

        wire::put16(packet, manifest.count);

        wire::put16(
            packet,
            static_cast<std::uint16_t>(index)
        );

        wire::append(packet, ciphertext.nonce);

        wire::append(packet, ciphertext.tag);

        wire::append(packet, ciphertext.data);

        return packet;
    }

    // =================================
    // 8. 文件密文报文解码
    // =================================

    static Ciphertext decodeFile(
        const Manifest& manifest,
        std::size_t expectedIndex,
        const Bytes& packet
    ) {
        validateIndex(
            manifest,
            expectedIndex
        );

        if (packet.size() !=
            FILE_OVERHEAD + manifest.paddedLength) {

            throw std::invalid_argument(
                "Invalid file packet length"
            );
        }

        wire::Reader reader(packet);

        auto sid = reader.array<32>();

        auto count = reader.u16();

        auto index = reader.u16();

        if (sid != manifest.sid ||
            count != manifest.count ||
            index != expectedIndex) {

            throw std::invalid_argument(
                "Invalid file packet context"
            );
        }

        Ciphertext result;

        result.nonce = reader.array<12>();

        result.tag = reader.array<16>();

        result.data = reader.bytes(
            static_cast<std::size_t>(
                manifest.paddedLength
            )
        );

        reader.finish();

        return result;
    }
};

#endif
