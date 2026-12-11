
#include "otn_cli.h"

#include <iostream>
#include <chrono>
#include <iomanip>
#include <exception>
#include <utility>

using namespace std;

int main() {

    try {

        cout << "================================\n";
        cout << "       SMOT Receiver v2.0\n";
        cout << "  Authenticated 1-out-of-N OT\n";
        cout << "================================\n\n";

        // =================================
        // 1. 加载 PSK
        // =================================

        auto psk = otn_cli::loadPSK();

        // =================================
        // 2. 网络配置
        // =================================

        string ip = app::askDefault(
            "Sender IP [127.0.0.1]: ",
            "127.0.0.1"
        );

        uint16_t port = app::readPort();

        // =================================
        // 3. 建立 TCP 连接
        // =================================

        cout << "\nConnecting...\n";

        auto connection =
            net::TcpSocket::connectTo(
                ip, port
            );

        cout << "[OK] Connected to sender\n";

        auto sessionStart =
            chrono::steady_clock::now();

        // =================================
        // 4. PSK 双向身份认证
        // =================================

        cout << "[INFO] Authenticating peer...\n";

        auto channel = AuthChannel::asBob(
            std::move(connection),
            psk
        );

        cout << "[OK] Sender PSK proof verified\n";

        // =================================
        // 5. 接收多选一 OT Offer
        // =================================

        auto offer =
            OTNTransfer::receiveOffer(channel);

        cout << "\n========== Offer ==========\n";

        cout << "Available messages: "
             << offer.count
             << '\n';

        cout << "Protocol: 1-out-of-"
             << offer.count
             << " OT\n";

        cout << "Base OT rounds: "
             << OTN::roundsFor(offer.count)
             << '\n';

        // =================================
        // 6. 输入秘密选择
        // =================================

        size_t choice =
            otn_cli::readChoice(offer.count);

        auto transferStart =
            chrono::steady_clock::now();

        // =================================
        // 7. 执行 OT 并接收全部文件密文
        //
        // OTNTransfer::receive 内部会：
        // - 发送 OT Request
        // - 接收 OT Reply
        // - 接收 Manifest
        // - 接收全部文件密文
        // - 关闭网络连接
        // - 恢复选中的秘密种子
        // - 派生文件密钥
        // - 验证 GCM 并解密所选文件
        // =================================

        cout << "\n[INFO] Receiving authenticated "
             << "ciphertexts...\n";

        auto item = OTNTransfer::receive(
            channel,
            offer,
            choice
        );

        auto end =
            chrono::steady_clock::now();

        double sessionElapsed =
            chrono::duration<double, milli>(
                end - sessionStart
            ).count();

        double transferElapsed =
            chrono::duration<double, milli>(
                end - transferStart
            ).count();

        // =================================
        // 8. 显示密码协议执行结果
        // =================================

        cout << "[OK] All ciphertexts received\n";
        cout << "[OK] Connection closed\n";
        cout << "[OK] Selected file key recovered\n";
        cout << "[OK] GCM authentication passed\n";
        cout << "[OK] Payload unpacked\n";

        cout << "\n========== Result ==========\n";

        cout << "Selected message: "
             << choice
             << '\n';

        cout << fixed
             << setprecision(3);

        cout << "Session elapsed: "
             << sessionElapsed
             << " ms\n";

        cout << "Transfer and recovery: "
             << transferElapsed
             << " ms\n\n";

        // =================================
        // 9. 本地显示或保存
        //
        // 此时 TCP 连接已经关闭，
        // 不会向发送方反馈所选内容。
        // =================================

        app::displayResult(item);

        return 0;

    }
    catch (const exception& e) {

        cerr << "\n[ERROR] "
             << e.what()
             << '\n';

        return 1;
    }
}
