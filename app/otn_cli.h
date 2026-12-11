
#ifndef CRYPTO_OTN_CLI_H
#define CRYPTO_OTN_CLI_H

// Windows 下网络模块必须优先包含
#include "../ot/ot_n_transfer.h"
#include "common.h"
#include "../utils/path_input.h"

#include <iostream>
#include <string>
#include <filesystem>
#include <stdexcept>
#include <cstddef>

namespace otn_cli {

    // =================================
    // 1. 输入指定范围内的整数
    // =================================

    inline std::size_t readNumber(
        const std::string& prompt,
        std::size_t minValue,
        std::size_t maxValue
    ) {
        while (true) {

            std::cout << prompt;

            std::string input;

            if (!std::getline(std::cin, input)) {
                throw std::runtime_error(
                    "Input closed"
                );
            }

            bool valid = !input.empty();

            std::size_t value = 0;

            for (char ch : input) {

                if (ch < '0' || ch > '9') {
                    valid = false;
                    break;
                }

                // 本系统的 maxValue 不超过 16，
                // 每次检查范围，避免整数溢出
                value = value * 10 + (ch - '0');

                if (value > maxValue) {
                    valid = false;
                    break;
                }
            }

            if (valid &&
                value >= minValue &&
                value <= maxValue) {

                return value;
            }

            std::cout
                << "[ERROR] Enter an integer between "
                << minValue
                << " and "
                << maxValue
                << ".\n";
        }
    }

    // =================================
    // 2. 输入发送方的文件数量
    // =================================

    inline std::size_t readCount() {

        return readNumber(
            "Number of messages (2-16): ",
            OTN::MIN_COUNT,
            OTN::MAX_COUNT
        );
    }

    // =================================
    // 3. 接收方秘密选择
    // =================================

    inline std::size_t readChoice(
        std::size_t count
    ) {
        OTN::roundsFor(count);

        return readNumber(
            "Choose message (0-" +
            std::to_string(count - 1) +
            "): ",
            0,
            count - 1
        );
    }

    // =================================
    // 4. 加载预共享密钥
    // =================================

    inline PSK::Bytes loadPSK() {

        std::string input = app::ask(
            "PSK file path: "
        );

        if (input.empty()) {
            throw std::invalid_argument(
                "PSK file path cannot be empty"
            );
        }

        auto path =
            path_input::parse(input);

        auto key = PSK::load(path);

        std::cout
            << "[OK] PSK loaded ("
            << key.size() * 8
            << " bits)\n";

        // 绝不打印 PSK 内容

        return key;
    }
}

#endif
