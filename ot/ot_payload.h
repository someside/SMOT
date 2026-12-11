
#ifndef OT_PAYLOAD_H
#define OT_PAYLOAD_H

#include "../utils/bytes.h"
#include "../utils/file_io.h"

#include <string>
#include <utility>
#include <filesystem>

class OTPayload {
public:
    using byte = wire::byte;
    using Bytes = wire::Bytes;

    enum class Kind : byte {
        Text = 0x01,
        File = 0x02
    };

    // 封装前、解包后的应用层数据
    struct Item {
        Kind kind;
        std::string name;
        Bytes data;
    };

    static constexpr std::size_t HEADER_SIZE = 12;

private:
    static constexpr byte VERSION = 1;

    // 文件名只作为元数据，不允许包含路径
    static void validateName(
        const std::string& name
    ) {
        if (name.empty() ||
            name.size() > wire::MAX_NAME ||
            name == "." ||
            name == "..") {

            throw std::invalid_argument(
                "Invalid filename"
            );
        }

        for (unsigned char c : name) {

            if (c < 0x20 || c == 0x7f ||
                c == '/' || c == '\\' ||
                c == ':' || c == '<' ||
                c == '>' || c == '|' ||
                c == '?' || c == '*' ||
                c == '"') {

                throw std::invalid_argument(
                    "Invalid filename character"
                );
            }
        }
    }

    // 检查应用层数据
    static void validate(const Item& item) {

        if (item.data.size() > wire::MAX_CONTENT) {
            throw std::length_error(
                "Payload content too large"
            );
        }

        switch (item.kind) {

        case Kind::Text:

            if (!item.name.empty()) {
                throw std::invalid_argument(
                    "Text cannot have a filename"
                );
            }

            break;

        case Kind::File:

            validateName(item.name);

            break;

        default:
            throw std::invalid_argument(
                "Unknown payload kind"
            );
        }
    }

    // 生成尚未填充的明文
    static Bytes encodeRaw(const Item& item) {
        validate(item);

        Bytes out;

        out.reserve(
            HEADER_SIZE +
            item.name.size() +
            item.data.size()
        );

        out.push_back(VERSION);

        out.push_back(
            static_cast<byte>(item.kind)
        );

        wire::put16(
            out,
            static_cast<std::uint16_t>(
                item.name.size()
            )
        );

        wire::put64(
            out,
            item.data.size()
        );

        wire::append(out, item.name);
        wire::append(out, item.data);

        return out;
    }

    // 向上取整到 4096 字节的整数倍
    static std::size_t roundUp(
        std::size_t n
    ) {
        return (
            (n + wire::PAD_BLOCK - 1) /
            wire::PAD_BLOCK
        ) * wire::PAD_BLOCK;
    }

public:

    // ================================
    // 1. 文本与文件的输入接口
    // ================================

    static Item fromText(
        const std::string& text
    ) {
        Item item{
            Kind::Text,
            "",
            Bytes(text.begin(), text.end())
        };

        validate(item);

        return item;
    }

    static Item fromFile(
        const std::filesystem::path& path
    ) {
        // 只保留文件名，不保留完整路径
        std::string name =
            path.filename().u8string();

        validateName(name);

        Item item{
            Kind::File,
            std::move(name),
            file_io::read(path)
        };

        validate(item);

        return item;
    }

    // ================================
    // 2. 两条消息的等长封装
    // ================================

    // fixedLength = 0：
    // 自动向上取整到 4096 字节的整数倍
    //
    // fixedLength != 0：
    // 使用外部指定的固定填充长度

    static std::pair<Bytes, Bytes> packPair(
        const Item& item0,
        const Item& item1,
        std::size_t fixedLength = 0
    ) {
        Bytes M0 = encodeRaw(item0);
        Bytes M1 = encodeRaw(item1);

        std::size_t required = std::max(
            M0.size(),
            M1.size()
        );

        std::size_t target =
            fixedLength == 0
            ? roundUp(required)
            : fixedLength;

        if (target < required ||
            target > wire::MAX_PAYLOAD ||
            target % wire::PAD_BLOCK != 0) {

            throw std::invalid_argument(
                "Invalid padding length"
            );
        }

        // resize 的第二个参数表示新增字节的值
        M0.resize(target, 0);
        M1.resize(target, 0);

        return {
            std::move(M0),
            std::move(M1)
        };
    }

    // ================================
    // 3. 解包与去填充
    // ================================

    // 只能对已经通过 GCM 认证的明文调用
    static Item unpack(const Bytes& data) {

        if (data.size() < HEADER_SIZE ||
            data.size() > wire::MAX_PAYLOAD ||
            data.size() % wire::PAD_BLOCK != 0) {

            throw std::invalid_argument(
                "Invalid padded payload size"
            );
        }

        wire::Reader reader(data);

        if (reader.u8() != VERSION) {
            throw std::invalid_argument(
                "Unsupported payload version"
            );
        }

        Kind kind =
            static_cast<Kind>(reader.u8());

        if (kind != Kind::Text &&
            kind != Kind::File) {

            throw std::invalid_argument(
                "Invalid payload kind"
            );
        }

        std::uint16_t nameLen = reader.u16();

        std::uint64_t dataLen = reader.u64();

        // 在申请空间之前验证长度
        if (nameLen > wire::MAX_NAME ||
            dataLen > wire::MAX_CONTENT ||
            nameLen > reader.remaining()) {

            throw std::invalid_argument(
                "Invalid payload lengths"
            );
        }

        // 避免直接进行 nameLen + dataLen
        if (dataLen > reader.remaining() - nameLen) {
            throw std::invalid_argument(
                "Truncated payload"
            );
        }

        Bytes nameBytes = reader.bytes(nameLen);

        std::string name(
            nameBytes.begin(),
            nameBytes.end()
        );

        Bytes content = reader.bytes(
            static_cast<std::size_t>(dataLen)
        );

        // 剩余数据必须全部为零填充
        while (!reader.empty()) {
            if (reader.u8() != 0) {
                throw std::invalid_argument(
                    "Invalid payload padding"
                );
            }
        }

        Item item{
            kind,
            std::move(name),
            std::move(content)
        };

        validate(item);

        return item;
    }

    // ================================
    // 4. 恢复文本或文件
    // ================================

    static std::string toText(
        const Item& item
    ) {
        validate(item);

        if (item.kind != Kind::Text) {
            throw std::invalid_argument(
                "Payload is not text"
            );
        }

        return std::string(
            item.data.begin(),
            item.data.end()
        );
    }

    static void saveFile(
        const Item& item,
        const std::filesystem::path& outputPath,
        bool overwrite = false
    ) {
        validate(item);

        if (item.kind != Kind::File) {
            throw std::invalid_argument(
                "Payload is not a file"
            );
        }

        // 必须由接收方指定输出路径
        // 不直接使用发送方提供的文件名
        file_io::write(
            outputPath,
            item.data,
            overwrite
        );
    }
};

#endif
