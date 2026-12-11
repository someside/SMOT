
#include "otn_cli.h"

#include <iostream>
#include <vector>
#include <chrono>
#include <iomanip>
#include <exception>
#include <utility>

using namespace std;

int main() {

    try {

        cout << "================================\n";
        cout << "       SMOT Sender v2.0\n";
        cout << "  Authenticated 1-out-of-N OT\n";
        cout << "================================\n\n";

        // =================================
        // 1. 加载 PSK
        // =================================

        auto psk = otn_cli::loadPSK();

        // =================================
        // 2. 输入文件数量
        // =================================

        size_t count = otn_cli::readCount();

        vector<OTPayload::Item> items;

        items.reserve(count);

        // =================================
        // 3. 读取所有待发送内容
        // =================================

        for (size_t i = 0; i < count; i++) {

            auto item = app::readItem(
                static_cast<int>(i)
            );

            items.push_back(std::move(item));
        }

        // =================================
        // 4. 显示本地发送清单
        // =================================

        cout << "\n========== Summary ==========\n";

        cout << "Protocol: 1-out-of-"
             << count
             << " OT\n";

        cout << "Base OT rounds: "
             << OTN::roundsFor(count)
             << '\n';

        size_t totalBytes = 0;

        for (size_t i = 0; i < count; i++) {

            const auto& item = items[i];

            cout << "Message " << i << ": ";

            if (item.kind == OTPayload::Kind::File) {

                cout << "File (";

                app::printSafe(item.name);

                cout << ")";

            } else {

                cout << "Text";
            }

            cout << ", "
                 << item.data.size()
                 << " bytes\n";

            totalBytes += item.data.size();
        }

        cout << "Original data size: "
             << totalBytes
             << " bytes\n";

        // =================================
        // 5. 网络配置
        // =================================

        cout << "\n========== Network ==========\n";

        string ip = app::askDefault(
            "Listen IP [127.0.0.1]: ",
            "127.0.0.1"
        );

        uint16_t port = app::readPort();

        // =================================
        // 6. 创建 TCP 监听服务
        // =================================

        auto listener =
            net::TcpSocket::listenOn(ip, port);

        cout << "\nListening on "
             << ip
             << ":"
             << port
             << "...\n";

        auto connection = listener.accept();

        // 当前系统每次只处理一个连接
        listener.close();

        cout << "[OK] Receiver connected\n";

        auto start =
            chrono::steady_clock::now();

        // =================================
        // 7. PSK 双向身份认证
        // =================================

        cout << "[INFO] Authenticating peer...\n";

        auto channel = AuthChannel::asAlice(
            std::move(connection),
            psk
        );

        cout << "[OK] Receiver PSK proof verified\n";

        // =================================
        // 8. 执行多选一 OT 和文件传输
        // =================================

        cout << "[INFO] Starting authenticated "
             << "1-out-of-"
             << count
             << " OT...\n";

        cout << "[INFO] Waiting for receiver request "
             << "and transferring ciphertexts...\n";

        OTNTransfer::send(channel, items);

        auto end =
            chrono::steady_clock::now();

        double elapsed =
            chrono::duration<double, milli>(
                end - start
            ).count();

        // =================================
        // 9. 显示结果
        // =================================

        cout << "\n========== Result ==========\n";

        cout << "[OK] OT protocol completed\n";
        cout << "[OK] All ciphertexts sent\n";
        cout << "[OK] Connection closed\n";

        cout << "Messages offered: "
             << count
             << '\n';

        cout << "Base OT rounds: "
             << OTN::roundsFor(count)
             << '\n';

        cout << "Receiver choice: Hidden\n";

        cout << "Receiver decryption status: Unknown\n";

        cout << "Receiver file saving status: Unknown\n";

        cout << fixed
             << setprecision(3)
             << "Session elapsed: "
             << elapsed
             << " ms\n";

        return 0;

    }
    catch (const exception& e) {

        cerr << "\n[ERROR] "
             << e.what()
             << '\n';

        return 1;
    }
}
