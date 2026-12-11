
#ifndef CRYPTO_PATH_INPUT_H
#define CRYPTO_PATH_INPUT_H

#include <filesystem>
#include <string>
#include <stdexcept>

namespace path_input {

    namespace fs = std::filesystem;

    // =================================
    // 1. 统一处理用户输入的路径
    // =================================

    inline fs::path parse(std::string input) {

        // 去除路径外部的空白字符
        auto first = input.find_first_not_of(" \t\r\n");
        auto last = input.find_last_not_of(" \t\r\n");

        if (first == std::string::npos) {
            throw std::invalid_argument(
                "Path cannot be empty"
            );
        }

        input = input.substr(
            first, last - first + 1
        );

        // 去除成对的双引号
        if (input.size() >= 2 &&
            input.front() == '"' &&
            input.back() == '"') {

            input = input.substr(
                1, input.size() - 2
            );
        }

        // 检查剩余的非法双引号
        if (input.find('"') != std::string::npos) {
            throw std::invalid_argument(
                "Invalid quotation marks in path"
            );
        }

        if (input.empty()) {
            throw std::invalid_argument(
                "Path cannot be empty"
            );
        }

        return fs::u8path(input);
    }

    // =================================
    // 2. 检查网络传输得到的原始文件名
    // =================================

    inline fs::path safeFilename(
        const std::string& name
    ) {
        auto path = fs::u8path(name);

        if (path.empty() ||
            path.has_root_path() ||
            path.has_parent_path() ||
            path.filename() != path ||
            path == "." ||
            path == "..") {

            throw std::invalid_argument(
                "Invalid received filename"
            );
        }

#ifdef _WIN32

        // Windows 不允许文件名以空格或点结尾
        if (name.back() == ' ' ||
            name.back() == '.') {

            throw std::invalid_argument(
                "Invalid Windows filename"
            );
        }

        // 检查 Windows 保留设备名称
        std::string stem =
            name.substr(0, name.find('.'));

        while (!stem.empty() && stem.back() == ' ') {
            stem.pop_back();
        }

        for (char& ch : stem) {
            if (ch >= 'a' && ch <= 'z') {
                ch = ch - 'a' + 'A';
            }
        }

        if (stem == "CON" ||
            stem == "PRN" ||
            stem == "AUX" ||
            stem == "NUL" ||
            stem == "CONIN$" ||
            stem == "CONOUT$") {

            throw std::invalid_argument(
                "Reserved Windows filename"
            );
        }

        for (const auto& prefix : {"COM", "LPT"}) {

            for (const auto& suffix : {
                "1", "2", "3", "4", "5",
                "6", "7", "8", "9",
                u8"\u00B9", u8"\u00B2", u8"\u00B3"
            }) {

                if (stem == std::string(prefix) + suffix) {
                    throw std::invalid_argument(
                        "Reserved Windows filename"
                    );
                }
            }
        }

#endif

        return path;
    }

    // =================================
    // 3. 解析文件保存路径
    // =================================

    inline fs::path resolveSavePath(
        const std::string& input,
        const std::string& originalName
    ) {
        auto path = parse(input);

        // 如果是已有目录，则拼接原始文件名
        if (fs::is_directory(path)) {

            return path / safeFilename(originalName);
        }

        // 拒绝不存在的、以分隔符结尾的目录
        if (path.filename().empty()) {

            throw std::invalid_argument(
                "Output directory does not exist"
            );
        }

        // 否则视为完整文件保存路径
        return path;
    }

}

#endif
