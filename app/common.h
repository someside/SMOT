
#ifndef OT_APP_COMMON_H
#define OT_APP_COMMON_H

// tcp.h 必须先包含，避免 Windows Socket 头文件冲突
#include "../network/tcp.h"
#include "../ot/ot_payload.h"
#include "../utils/path_input.h"

#include <iostream>
#include <string>
#include <cstdint>
#include <filesystem>
#include <stdexcept>

namespace app {

// 读取一整行输入，支持空格
inline std::string ask(
    const std::string& prompt
) {
    std::cout << prompt << std::flush;

    std::string input;

    if (!std::getline(std::cin, input)) {
        throw std::runtime_error(
            "Input cancelled"
        );
    }

    return input;
}

// 带默认值的输入
inline std::string askDefault(
    const std::string& prompt,
    const std::string& defaultValue
) {
    std::string input = ask(prompt);

    return input.empty()
        ? defaultValue
        : input;
}

// 严格解析端口号
inline std::uint16_t readPort() {

    std::string input = askDefault(
        "Port [9000]: ", "9000"
    );

    unsigned int port = 0;

    for (char c : input) {

        if (c < '0' || c > '9') {
            throw std::invalid_argument(
                "Invalid port"
            );
        }

        port = port * 10 + (c - '0');

        if (port > 65535) {
            throw std::invalid_argument(
                "Port out of range"
            );
        }
    }

    if (port == 0) {
        throw std::invalid_argument(
            "Port cannot be zero"
        );
    }

    return static_cast<std::uint16_t>(port);
}

// 接收方读取秘密选择
inline int readChoice() {

    std::string choice = ask(
        "Choose message (0 or 1): "
    );

    if (choice == "0") return 0;
    if (choice == "1") return 1;

    throw std::invalid_argument(
        "Choice must be 0 or 1"
    );
}

// 发送方读取一个待传输对象
inline OTPayload::Item readItem(int index) {

    std::cout << "\n========== Message "
              << index
              << " ==========\n";

    std::cout << "1. Text\n";
    std::cout << "2. File\n";

    std::string type = ask("Select type: ");

    if (type == "1") {

        std::string text = ask(
            "Enter text: "
        );

        return OTPayload::fromText(text);

    } else if (type == "2") {

        std::string path = ask(
            "Enter file path: "
        );

        if (path.empty()) {
            throw std::invalid_argument(
                "Empty file path"
            );
        }

        // C++17 UTF-8 路径转换
        return OTPayload::fromFile(
            path_input::parse(path)
        );
    }

    throw std::invalid_argument(
        "Unknown message type"
    );
}

// 显示字节文本时转义部分控制字符，
// 防止收到的文本直接执行常见终端控制序列
inline void printSafe(
    const std::string& text
) {
    const char* hex = "0123456789abcdef";

    for (unsigned char c : text) {

        if ((c < 0x20 && c != '\n' && c != '\t')
            || c == 0x7f) {

            std::cout << "\\x"
                      << hex[c >> 4]
                      << hex[c & 0x0f];

        } else {
            std::cout << static_cast<char>(c);
        }
    }
}

// 恢复并显示接收方选中的对象

inline void displayResult(
    const OTPayload::Item& item
) {

    // =================================
    // 1. 文本消息
    // =================================

    if (item.kind == OTPayload::Kind::Text) {

        std::cout
            << "\nReceived text ("
            << item.data.size()
            << " bytes):\n";

        printSafe(
            OTPayload::toText(item)
        );

        std::cout << '\n';

        return;
    }

    // =================================
    // 2. 文件消息
    // =================================

    std::cout << "\nReceived file: ";

    printSafe(item.name);

    std::cout
        << "\nFile size: "
        << item.data.size()
        << " bytes\n";

    // =================================
    // 3. 输入保存路径
    // =================================

    std::string output = ask(
        "Save as (directory or file path): "
    );

    auto path = path_input::resolveSavePath(
        output,
        item.name
    );

    // =================================
    // 4. 保存文件
    // =================================

    OTPayload::saveFile(item, path);

    std::cout << "[OK] File saved to: ";

    printSafe(
        std::filesystem::absolute(path).u8string()
    );

    std::cout << '\n';
}


} // namespace app

#endif
