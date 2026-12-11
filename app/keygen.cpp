
#include "../auth/psk.h"
#include "../utils/path_input.h"

#include <iostream>
#include <filesystem>
#include <stdexcept>

using namespace std;

int main(int argc, char* argv[]) {

    try {

        cout << "============================\n";
        cout << "     SMOT PSK Generator\n";
        cout << "============================\n";

        if (argc != 2) {

            cout << "Usage:\n";
            cout << "  keygen <output.key>\n";

            return 1;
        }

        // 1. 获取密钥保存路径
        auto path = path_input::parse(argv[1]);

        // 2. 生成 256 bit 随机密钥
        auto key = PSK::generate();

        // 3. 保存密钥
        PSK::save(path, key);

        // 4. 验证保存结果
        auto loaded = PSK::load(path);

        if (loaded != key) {
            throw runtime_error(
                "PSK verification failed"
            );
        }

        cout << "\n[OK] Random PSK generated\n";

        cout << "[OK] Key size: "
             << key.size() * 8
             << " bits\n";

        cout << "[OK] Saved to: "
             << path.u8string()
             << '\n';

        cout << "\nIMPORTANT:\n";

        cout << "Share this key securely "
             << "with your intended peer.\n";

        cout << "Never publish the key "
             << "or send it over raw TCP.\n";

        return 0;

    }
    catch (const exception& e) {

        cerr << "[ERROR] "
             << e.what()
             << '\n';

        return 1;
    }
}
