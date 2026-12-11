
// gui/main.cpp

// 必须先包含网络模块，避免 Winsock 头文件冲突
#include "../ot/ot_n_transfer.h"
#include "../utils/path_input.h"
#include "theme.h"
#include <cwchar>

#include <windows.h>
#include <commdlg.h>

#include <shobjidl.h>
#include <objbase.h>
#include <memory>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <optional>
#include <chrono>
#include <algorithm>
#include <stdexcept>
#include <utility>

using namespace std;

namespace fs = std::filesystem;

using Item = OTPayload::Item;

// =========================================
// 1. 控件 ID 和窗口消息
// =========================================

enum ControlID {
    ID_PSK_BROWSE = 100,
    ID_PSK_GENERATE,

    ID_ADD_FILE,
    ID_ADD_TEXT,
    ID_REMOVE,
    ID_CLEAR,

    ID_SEND,
    ID_CONNECT,
    ID_CONFIRM,

    ID_SAVE_BROWSE,
    ID_SAVE
};

constexpr UINT MSG_LOG   = WM_APP + 1;
constexpr UINT MSG_OFFER = WM_APP + 2;
constexpr UINT MSG_DONE  = WM_APP + 3;

enum LogCode {
    LOG_LISTEN = 1,
    LOG_CONNECTED,
    LOG_AUTH,
    LOG_SEND,
    LOG_RECEIVE
};

// =========================================
// 2. 全局界面状态
//
// 控件只能由 GUI 主线程操作
// =========================================

HWND mainWindow = nullptr;

HWND pskEdit;
HWND ipEdit;
HWND portEdit;

HWND itemList;
HWND textEdit;

HWND choiceBox;
HWND confirmButton;

HWND resultEdit;
HWND saveEdit;
HWND saveButton;
HWND saveBrowseButton;

HWND logEdit;

HFONT guiFont = nullptr;

HWND titleLabel = nullptr;
HWND subtitleLabel = nullptr;
HWND statusLabel = nullptr;
HWND countLabel = nullptr;

int dpi = 96;

vector<HWND> busyControls;

// 发送方本地消息列表
vector<Item> items;

// 接收结果
optional<Item> receivedItem;

// =========================================
// 工作线程状态
// =========================================

thread worker;

bool busy = false;
bool awaitingChoice = false;

mutex choiceMutex;
condition_variable choiceCV;

int selectedChoice = -1;

// 以下结果仅在工作线程结束后
// 由 GUI 主线程读取
optional<Item> workerResult;
wstring workerError;

// =========================================
// 3. UTF-8 / UTF-16 转换
// =========================================

wstring toWide(const string& input) {

    if (input.empty()) {
        return {};
    }

    int length = MultiByteToWideChar(
        CP_UTF8, 0,
        input.data(),
        static_cast<int>(input.size()),
        nullptr, 0
    );

    if (length <= 0) {
        throw runtime_error(
            "UTF-8 conversion failed"
        );
    }

    wstring result(length, L'\0');

    if (!MultiByteToWideChar(
            CP_UTF8, 0,
            input.data(),
            static_cast<int>(input.size()),
            result.data(), length
        )) {

        throw runtime_error(
            "UTF-8 conversion failed"
        );
    }

    return result;
}

string toUTF8(const wstring& input) {

    if (input.empty()) {
        return {};
    }

    int length = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS,
        input.data(),
        static_cast<int>(input.size()),
        nullptr, 0,
        nullptr, nullptr
    );

    if (length <= 0) {
        throw runtime_error(
            "Unicode conversion failed"
        );
    }

    string result(length, '\0');

    if (!WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS,
            input.data(),
            static_cast<int>(input.size()),
            result.data(), length,
            nullptr, nullptr
        )) {

        throw runtime_error(
            "Unicode conversion failed"
        );
    }

    return result;
}

// 避免 NUL 等控制字符干扰显示
wstring safeText(wstring text) {

    for (auto& ch : text) {

        if (ch < 32 &&
            ch != L'\r' &&
            ch != L'\n' &&
            ch != L'\t') {

            ch = L'\uFFFD';
        }
    }

    return text;
}

// =========================================
// 4. 公共界面工具
// =========================================

// DPI 缩放
int scale(int value) {
    return MulDiv(value, dpi, 96);
}

wstring getText(HWND control) {

    int length = GetWindowTextLengthW(control);

    wstring text(length + 1, L'\0');

    int copied = GetWindowTextW(
        control,
        text.data(),
        length + 1
    );

    text.resize(copied);

    return text;
}

void setText(HWND control, const wstring& text) {
    SetWindowTextW(control, text.c_str());
}

void appendLog(const wstring& text) {

    wstring line = safeText(text) + L"\r\n";

    int length = GetWindowTextLengthW(logEdit);

    SendMessageW(
        logEdit,
        EM_SETSEL,
        length,
        length
    );

    SendMessageW(
        logEdit,
        EM_REPLACESEL,
        FALSE,
        reinterpret_cast<LPARAM>(line.c_str())
    );

    SendMessageW(logEdit, EM_SCROLLCARET, 0, 0);
}

void showError(const wstring& error) {

    appendLog(L"[ERROR] " + error);

    MessageBoxW(
        mainWindow,
        error.c_str(),
        L"SMOT - 操作失败",
        MB_OK | MB_ICONERROR
    );
}

// 统一创建 Windows 控件

HWND createControl(
    const wchar_t* className,
    const wchar_t* text,
    DWORD style,
    int x,
    int y,
    int width,
    int height,
    int id = 0,
    DWORD exStyle = 0
) {

    HFONT font = guiFont;

    // =====================================
    // 1. 改造按钮和 GroupBox
    // =====================================

    if (std::wcscmp(className, L"BUTTON") == 0) {

        if ((style & BS_TYPEMASK) == BS_GROUPBOX) {

            // 原来的分组框替换成分区标题
            // 卡片背景由 WM_PAINT 统一绘制

            className = L"STATIC";

            style = SS_LEFT | SS_NOPREFIX;

            x += 12;
            y += 4;

            width = 220;
            height = 22;

            if (ui_theme::theme.sectionFont) {

                font =
                    ui_theme::theme.sectionFont;
            }

        } else {

            // 保留原来的按钮交互行为，
            // 将外观交给我们自行绘制

            style =
                (style & ~BS_TYPEMASK)
                | BS_OWNERDRAW;

            if (ui_theme::theme.buttonFont) {

                font =
                    ui_theme::theme.buttonFont;
            }
        }
    }

    // =====================================
    // 2. 去除老式立体边框
    // =====================================

    if (exStyle & WS_EX_CLIENTEDGE) {

        exStyle &= ~WS_EX_CLIENTEDGE;

        style |= WS_BORDER;
    }

    // =====================================
    // 3. 创建控件
    // =====================================

    HWND control = CreateWindowExW(
        exStyle,
        className,
        text,
        WS_CHILD | WS_VISIBLE | style,
        scale(x),
        scale(y),
        scale(width),
        scale(height),
        mainWindow,
        reinterpret_cast<HMENU>(
            static_cast<INT_PTR>(id)
        ),
        GetModuleHandleW(nullptr),
        nullptr
    );

    if (!control) {

        throw runtime_error(
            "Cannot create Windows control"
        );
    }

    SendMessageW(
        control,
        WM_SETFONT,
        reinterpret_cast<WPARAM>(font),
        TRUE
    );

    return control;
}


// =========================================
// 5. 文件选择对话框
// =========================================

optional<fs::path> fileDialog(
    bool save,
    const wchar_t* filter,
    const wchar_t* extension = nullptr
) {

    vector<wchar_t> buffer(32768, L'\0');

    OPENFILENAMEW dialog{};

    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = mainWindow;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();

    dialog.nMaxFile =
        static_cast<DWORD>(buffer.size());

    dialog.lpstrDefExt = extension;

    dialog.Flags =
        OFN_EXPLORER |
        OFN_PATHMUSTEXIST |
        OFN_NOCHANGEDIR;

    if (!save) {
        dialog.Flags |= OFN_FILEMUSTEXIST;
    }

    BOOL success = save
        ? GetSaveFileNameW(&dialog)
        : GetOpenFileNameW(&dialog);

    if (!success) {

        if (CommDlgExtendedError() != 0) {
            throw runtime_error(
                "File dialog failed"
            );
        }

        // 用户取消操作
        return nullopt;
    }

    return fs::path(buffer.data());
}

optional<fs::path> folderDialog() {

    // 初始化 COM
    HRESULT hr = CoInitializeEx(
        nullptr,
        COINIT_APARTMENTTHREADED
    );

    if (FAILED(hr)) {
        throw runtime_error(
            "COM initialization failed"
        );
    }

    // 离开函数时自动释放 COM
    struct COMGuard {
        ~COMGuard() {
            CoUninitialize();
        }
    } guard;

    // COM 对象释放函数
    auto release = [](auto* ptr) {
        if (ptr) {
            ptr->Release();
        }
    };

    IFileOpenDialog* rawDialog = nullptr;

    hr = CoCreateInstance(
        CLSID_FileOpenDialog,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IFileOpenDialog,
        reinterpret_cast<void**>(&rawDialog)
    );

    if (FAILED(hr)) {
        throw runtime_error(
            "Cannot create folder dialog"
        );
    }

    unique_ptr<IFileOpenDialog, decltype(release)>
        dialog(rawDialog, release);

    // 设置为文件夹选择模式
    DWORD options = 0;

    if (FAILED(dialog->GetOptions(&options))) {
        throw runtime_error(
            "Cannot get dialog options"
        );
    }

    hr = dialog->SetOptions(
        options |
        FOS_PICKFOLDERS |
        FOS_FORCEFILESYSTEM |
        FOS_PATHMUSTEXIST |
        FOS_NOCHANGEDIR
    );

    if (FAILED(hr)) {
        throw runtime_error(
            "Cannot set dialog options"
        );
    }

    dialog->SetTitle(L"选择文件保存目录");

    // 显示对话框
    hr = dialog->Show(mainWindow);

    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        return nullopt;
    }

    if (FAILED(hr)) {
        throw runtime_error(
            "Folder dialog failed"
        );
    }

    // 获取用户选择的文件夹
    IShellItem* rawItem = nullptr;

    hr = dialog->GetResult(&rawItem);

    if (FAILED(hr)) {
        throw runtime_error(
            "Cannot get selected folder"
        );
    }

    unique_ptr<IShellItem, decltype(release)>
        item(rawItem, release);

    PWSTR rawPath = nullptr;

    hr = item->GetDisplayName(
        SIGDN_FILESYSPATH,
        &rawPath
    );

    if (FAILED(hr)) {
        throw runtime_error(
            "Cannot get folder path"
        );
    }

    // 自动释放 Windows 分配的路径内存
    auto freePath = [](wchar_t* ptr) {
        CoTaskMemFree(ptr);
    };

    unique_ptr<wchar_t, decltype(freePath)>
        path(rawPath, freePath);

    return fs::path(path.get());
}


// =========================================
// 6. PSK 管理
// =========================================

void browsePSK() {

    auto path = fileDialog(
        false,
        L"PSK 密钥文件 (*.key)\0*.key\0"
        L"所有文件 (*.*)\0*.*\0"
    );

    if (path) {
        setText(pskEdit, path->wstring());
    }
}

void generatePSK() {

    auto path = fileDialog(
        true,
        L"PSK 密钥文件 (*.key)\0*.key\0",
        L"key"
    );

    if (!path) {
        return;
    }

    auto key = PSK::generate();

    PSK::save(*path, key);

    setText(pskEdit, path->wstring());

    appendLog(L"[OK] 已生成 256 bit 随机 PSK");

    MessageBoxW(
        mainWindow,
        L"密钥生成成功。\n\n"
        L"请通过可信方式将密钥文件共享给通信对方。\n"
        L"不要公开密钥内容。",
        L"SMOT - PSK",
        MB_OK | MB_ICONINFORMATION
    );
}

PSK::Bytes loadPSK() {

    auto path = path_input::parse(
        toUTF8(getText(pskEdit))
    );

    auto key = PSK::load(path);

    appendLog(L"[OK] PSK 已加载");

    return key;
}

// =========================================
// 7. 发送方消息列表管理
// =========================================

void refreshItems() {

    if (countLabel) {

        setText(
            countLabel,
            to_wstring(items.size())
            + L" / 16 项"
        );
    }

    SendMessageW(itemList, LB_RESETCONTENT, 0, 0);

    for (size_t i = 0; i < items.size(); i++) {

        const auto& item = items[i];

        wstring label =
            to_wstring(i) + L"    ";

        if (item.kind == OTPayload::Kind::File) {

            label += L"[文件] ";
            label += safeText(toWide(item.name));

        } else {

            label += L"[文本] ";
            label += to_wstring(item.data.size());
            label += L" B";
        }

        SendMessageW(
            itemList,
            LB_ADDSTRING,
            0,
            reinterpret_cast<LPARAM>(
                label.c_str()
            )
        );
    }
}

// 提前检查统一填充后的数据总量
void addItem(Item item) {

    if (items.size() >= OTN::MAX_COUNT) {

        throw runtime_error(
            "A maximum of 16 messages is allowed"
        );
    }

    size_t maxLength =
        12 + item.name.size() + item.data.size();

    for (const auto& existing : items) {

        size_t length =
            12 + existing.name.size() +
            existing.data.size();

        maxLength = std::max(maxLength, length);
    }

    size_t padded =
        ((maxLength + wire::PAD_BLOCK - 1)
        / wire::PAD_BLOCK)
        * wire::PAD_BLOCK;

    if (padded > wire::MAX_PAYLOAD ||
        padded > OTNPayload::MAX_TOTAL /
                     (items.size() + 1)) {

        throw runtime_error(
            "Total padded data exceeds session limit"
        );
    }

    items.push_back(std::move(item));

    refreshItems();

    appendLog(
        L"[OK] 已添加消息，当前数量：" +
        to_wstring(items.size())
    );
}

void addFile() {

    auto path = fileDialog(
        false,
        L"所有文件 (*.*)\0*.*\0"
    );

    if (path) {
        addItem(OTPayload::fromFile(*path));
    }
}

void addText() {

    auto text = toUTF8(getText(textEdit));

    addItem(OTPayload::fromText(text));

    setText(textEdit, L"");
}

void removeItem() {

    auto index = SendMessageW(
        itemList, LB_GETCURSEL, 0, 0
    );

    if (index == LB_ERR) {
        return;
    }

    items.erase(
        items.begin() + index
    );

    refreshItems();
}

// =========================================
// 8. 网络配置读取
// =========================================

uint16_t readPort() {

    wstring text = getText(portEdit);

    if (text.empty()) {
        return 9000;
    }

    unsigned int value = 0;

    for (wchar_t ch : text) {

        if (ch < L'0' || ch > L'9') {
            throw invalid_argument(
                "Invalid port"
            );
        }

        value = value * 10 + (ch - L'0');

        if (value > 65535) {
            throw invalid_argument(
                "Invalid port"
            );
        }
    }

    if (value == 0) {
        throw invalid_argument(
            "Invalid port"
        );
    }

    return static_cast<uint16_t>(value);
}

string readIP() {

    auto ip = toUTF8(getText(ipEdit));

    return ip.empty() ? "127.0.0.1" : ip;
}

// =========================================
// 9. GUI 工作状态管理
// =========================================

void setBusy(bool value) {

    busy = value;

    // 更新顶部运行状态
    if (statusLabel) {

        if (busy && awaitingChoice) {

            setText(
                statusLabel,
                L"● 等待秘密选择"
            );

        } else if (busy) {

            setText(
                statusLabel,
                L"● 通信任务执行中"
            );

        } else {

            setText(
                statusLabel,
                L"● 系统就绪  |  GUI 1.1"
            );
        }
    }

    for (HWND control : busyControls) {

        EnableWindow(control, !busy);
    }

    EnableWindow(
        choiceBox,
        busy && awaitingChoice
    );

    EnableWindow(
        confirmButton,
        busy && awaitingChoice
    );

    bool canSave =
        !busy &&
        receivedItem.has_value() &&
        receivedItem->kind ==
            OTPayload::Kind::File;

    EnableWindow(saveButton, canSave);
    EnableWindow(saveBrowseButton, canSave);
    EnableWindow(saveEdit, canSave);
}

// 工作线程不能直接修改 GUI 控件
void postLog(LogCode code) {

    PostMessageW(
        mainWindow,
        MSG_LOG,
        static_cast<WPARAM>(code),
        0
    );
}

// 通用后台任务入口
template<typename Func>
void startWorker(Func task) {

    if (busy || worker.joinable()) {
        return;
    }

    receivedItem.reset();
    workerResult.reset();
    workerError.clear();

    awaitingChoice = false;

    {
        lock_guard<mutex> lock(choiceMutex);
        selectedChoice = -1;
    }

    setText(resultEdit, L"");

    SendMessageW(
        choiceBox, CB_RESETCONTENT, 0, 0
    );

    setBusy(true);

    try {

        worker = thread(
            [task = std::move(task)]() mutable {

                try {
                    task();
                }
                catch (const exception& e) {
                    workerError = toWide(e.what());
                }
                catch (...) {
                    workerError = L"未知错误";
                }

                PostMessageW(
                    mainWindow,
                    MSG_DONE,
                    0, 0
                );
            }
        );

    }
    catch (...) {

        setBusy(false);

        throw;
    }
}

// =========================================
// 10. Alice 发送方业务逻辑
// =========================================

void startSender() {

    OTN::roundsFor(items.size());

    auto psk = loadPSK();

    auto ip = readIP();

    auto port = readPort();

    // 为当前工作线程准备独立的消息副本
    auto messages = items;

    appendLog(
        L"[INFO] 启动发送服务：" +
        toWide(ip) + L":" +
        to_wstring(port)
    );

    startWorker(
        [
            psk = std::move(psk),
            ip = std::move(ip),
            port,
            messages = std::move(messages)
        ]() {

            auto listener =
                net::TcpSocket::listenOn(
                    ip, port
                );

            postLog(LOG_LISTEN);

            auto connection = listener.accept();

            listener.close();

            postLog(LOG_CONNECTED);

            auto channel =
                AuthChannel::asAlice(
                    std::move(connection),
                    psk
                );

            postLog(LOG_AUTH);

            postLog(LOG_SEND);

            // 调用已经通过测试的传输模块
            OTNTransfer::send(
                channel,
                messages
            );
        }
    );
}

// =========================================
// 11. Bob 接收方业务逻辑
// =========================================

void startReceiver() {

    auto psk = loadPSK();

    auto ip = readIP();

    auto port = readPort();

    appendLog(
        L"[INFO] 正在连接 " +
        toWide(ip) + L":" +
        to_wstring(port)
    );

    startWorker(
        [
            psk = std::move(psk),
            ip = std::move(ip),
            port
        ]() {

            auto connection =
                net::TcpSocket::connectTo(
                    ip, port
                );

            postLog(LOG_CONNECTED);

            auto channel =
                AuthChannel::asBob(
                    std::move(connection),
                    psk
                );

            postLog(LOG_AUTH);

            auto offer =
                OTNTransfer::receiveOffer(
                    channel
                );

            // 通知 GUI 主线程更新选择列表
            PostMessageW(
                mainWindow,
                MSG_OFFER,
                offer.count,
                0
            );

            size_t choice;

            {
                unique_lock<mutex> lock(
                    choiceMutex
                );

                // 等待用户确认秘密选择
                // 90 秒后终止本次会话
                bool ready = choiceCV.wait_for(
                    lock,
                    chrono::seconds(90),
                    [] {
                        return selectedChoice >= 0;
                    }
                );

                if (!ready) {

                    throw runtime_error(
                        "Receiver selection timed out"
                    );
                }

                choice =
                    static_cast<size_t>(
                        selectedChoice
                    );
            }

            postLog(LOG_RECEIVE);

            // 内部完成全部密文接收、关闭连接、
            // OT 密钥恢复及所选文件解密
            workerResult =
                OTNTransfer::receive(
                    channel,
                    offer,
                    choice
                );
        }
    );
}

// =========================================
// 12. 接收方秘密选择
// =========================================

void showOffer(size_t count) {

    OTN::roundsFor(count);

    SendMessageW(
        choiceBox,
        CB_RESETCONTENT,
        0, 0
    );

    for (size_t i = 0; i < count; i++) {

        wstring label =
            L"消息 " + to_wstring(i);

        SendMessageW(
            choiceBox,
            CB_ADDSTRING,
            0,
            reinterpret_cast<LPARAM>(
                label.c_str()
            )
        );
    }

    // 不替用户选择默认分支
    SendMessageW(
        choiceBox,
        CB_SETCURSEL,
        static_cast<WPARAM>(-1),
        0
    );

    awaitingChoice = true;

    setBusy(true);

    appendLog(
        L"[INFO] 可选消息数量：" +
        to_wstring(count)
    );

    appendLog(
        L"[INFO] 请在 90 秒内确认秘密选择"
    );
}

void confirmChoice() {

    if (!awaitingChoice) {
        return;
    }

    auto index = SendMessageW(
        choiceBox,
        CB_GETCURSEL,
        0, 0
    );

    if (index == CB_ERR) {

        throw invalid_argument(
            "Please select a message"
        );
    }

    {
        lock_guard<mutex> lock(choiceMutex);

        selectedChoice =
            static_cast<int>(index);
    }

    awaitingChoice = false;

    setBusy(true);

    choiceCV.notify_one();

    appendLog(L"[OK] 已在本地确认秘密选择");
}

// =========================================
// 13. 接收结果显示与保存
// =========================================

void showResult() {

    if (!receivedItem) {
        return;
    }

    const auto& item = *receivedItem;

    if (item.kind == OTPayload::Kind::Text) {

        auto text = OTPayload::toText(item);

        // 仅限制 GUI 预览长度，不修改原始数据
        constexpr size_t PREVIEW_LIMIT = 32768;

        bool truncated =
            text.size() > PREVIEW_LIMIT;

        if (truncated) {
            text.resize(PREVIEW_LIMIT);
        }

        wstring display =
            safeText(toWide(text));

        if (truncated) {
            display += L"\r\n[预览已截断]";
        }

        setText(resultEdit, display);

    } else {

        wstring information =
            L"已恢复文件：\r\n";

        information +=
            safeText(toWide(item.name));

        information += L"\r\n文件大小：";

        information +=
            to_wstring(item.data.size());

        information += L" B";

        setText(resultEdit, information);
    }
}

void browseSavePath() {

    if (!receivedItem ||
        receivedItem->kind !=
            OTPayload::Kind::File) {

        return;
    }

    // 创建弹出菜单
    HMENU menu = CreatePopupMenu();

    if (!menu) {
        throw runtime_error(
            "Cannot create save menu"
        );
    }

    AppendMenuW(
        menu,
        MF_STRING,
        1,
        L"选择文件夹（保留原名）"
    );

    AppendMenuW(
        menu,
        MF_STRING,
        2,
        L"另存为指定文件..."
    );

    // 获取浏览按钮的位置
    RECT rect{};

    GetWindowRect(
        saveBrowseButton,
        &rect
    );

    // 在按钮下方显示菜单
    UINT choice = TrackPopupMenu(
        menu,
        TPM_RETURNCMD |
        TPM_NONOTIFY |
        TPM_LEFTALIGN |
        TPM_TOPALIGN,
        rect.left,
        rect.bottom,
        0,
        mainWindow,
        nullptr
    );

    DestroyMenu(menu);

    optional<fs::path> path;

    // 选择文件夹
    if (choice == 1) {

        path = folderDialog();

    }
    // 选择完整文件路径
    else if (choice == 2) {

        path = fileDialog(
            true,
            L"所有文件 (*.*)\0*.*\0"
        );

    } else {

        // 用户取消
        return;
    }

    // 更新保存路径输入框
    if (path.has_value()) {

        setText(
            saveEdit,
            path->wstring()
        );
    }
}

void saveReceivedFile() {

    if (!receivedItem ||
        receivedItem->kind !=
            OTPayload::Kind::File) {

        return;
    }

    // 复用之前实现的路径处理模块：
    // 支持目录、完整文件名、双引号
    auto path =
        path_input::resolveSavePath(
            toUTF8(getText(saveEdit)),
            receivedItem->name
        );

    OTPayload::saveFile(
        *receivedItem, path
    );

    appendLog(
        L"[OK] 文件已保存：" +
        fs::absolute(path).wstring()
    );

    MessageBoxW(
        mainWindow,
        L"文件保存成功！",
        L"SMOT",
        MB_OK | MB_ICONINFORMATION
    );
}

// =========================================
// 14. 工作线程结束
// =========================================

void finishWorker() {

    if (worker.joinable()) {

        worker.join();
    }

    awaitingChoice = false;

    if (!workerError.empty()) {

        setBusy(false);

        showError(workerError);

        return;
    }

    if (workerResult.has_value()) {

        receivedItem =
            std::move(workerResult);

        appendLog(
            L"[OK] 全部认证密文已接收"
        );

        appendLog(
            L"[OK] 网络连接已关闭"
        );

        appendLog(
            L"[OK] 所选密钥恢复成功"
        );

        appendLog(
            L"[OK] GCM 验证及解密成功"
        );

        showResult();

    } else {

        appendLog(L"[OK] 所有密文已发送");

        appendLog(L"[OK] 网络连接已关闭");

        appendLog(L"[INFO] 接收方选择：隐藏");

        appendLog(L"[INFO] 对方解密状态：未知");
    }

    setBusy(false);
}

// =========================================
// 15. 创建全部 GUI 控件
// =========================================

void createUI() {

    // 主标题
    titleLabel = createControl(
        L"STATIC",
        L"SMOT  |  国密不经意传输系统",
        SS_LEFT | SS_NOPREFIX,
        18, 8, 620, 31
    );

    if (ui_theme::theme.titleFont) {

        SendMessageW(
            titleLabel,
            WM_SETFONT,
            reinterpret_cast<WPARAM>(
                ui_theme::theme.titleFont
            ),
            TRUE
        );
    }

    // 副标题
    subtitleLabel = createControl(
        L"STATIC",
        L"SM2 + SM3 + SM4  /  Authenticated 1-out-of-N OT",
        SS_LEFT | SS_NOPREFIX,
        19, 39, 650, 20
    );

    // 系统运行状态
    statusLabel = createControl(
        L"STATIC",
        L"● 系统就绪  |  GUI 1.1",
        SS_RIGHT | SS_NOPREFIX,
        650, 15, 212, 25
    );

    // -------------------------------------
    // 密钥与网络配置
    // -------------------------------------

    createControl(
        L"BUTTON",
        L"密钥与网络配置",
        BS_GROUPBOX,
        12, 70, 866, 100
    );

    createControl(
        L"STATIC", L"PSK 文件：",
        SS_LEFT,
        25, 99, 85, 24
    );

    pskEdit = createControl(
        L"EDIT", L"",
        WS_TABSTOP | ES_AUTOHSCROLL,
        112, 96, 520, 26,
        0, WS_EX_CLIENTEDGE
    );

    auto browse = createControl(
        L"BUTTON", L"浏览...",
        WS_TABSTOP | BS_PUSHBUTTON,
        642, 95, 95, 28,
        ID_PSK_BROWSE
    );

    auto generate = createControl(
        L"BUTTON", L"生成密钥",
        WS_TABSTOP | BS_PUSHBUTTON,
        747, 95, 115, 28,
        ID_PSK_GENERATE
    );

    createControl(
        L"STATIC", L"IP 地址：",
        SS_LEFT,
        25, 136, 85, 22
    );

    ipEdit = createControl(
        L"EDIT", L"127.0.0.1",
        WS_TABSTOP | ES_AUTOHSCROLL,
        112, 132, 240, 26,
        0, WS_EX_CLIENTEDGE
    );

    createControl(
        L"STATIC", L"端口：",
        SS_LEFT,
        375, 136, 55, 22
    );

    portEdit = createControl(
        L"EDIT", L"9000",
        WS_TABSTOP | ES_NUMBER,
        430, 132, 100, 26,
        0, WS_EX_CLIENTEDGE
    );

    // -------------------------------------
    // 左侧：发送方
    // -------------------------------------

    createControl(
        L"BUTTON",
        L"发送方 / Alice",
        BS_GROUPBOX,
        12, 182, 425, 350
    );

    countLabel = createControl(
        L"STATIC",
        L"0 / 16 项",
        SS_RIGHT | SS_NOPREFIX,
        275, 186, 148, 20
    );

    itemList = createControl(
        L"LISTBOX", L"",
        WS_TABSTOP |
        WS_VSCROLL |
        LBS_NOINTEGRALHEIGHT,
        25, 209, 398, 140,
        0, WS_EX_CLIENTEDGE
    );

    createControl(
        L"STATIC",
        L"输入待添加的文本：",
        SS_LEFT,
        25, 360, 250, 22
    );

    textEdit = createControl(
        L"EDIT", L"",
        WS_TABSTOP |
        ES_MULTILINE |
        ES_AUTOVSCROLL |
        ES_WANTRETURN |
        WS_VSCROLL,
        25, 385, 398, 61,
        0, WS_EX_CLIENTEDGE
    );

    auto addFileButton = createControl(
        L"BUTTON", L"添加文件",
        WS_TABSTOP,
        25, 455, 96, 28,
        ID_ADD_FILE
    );

    auto addTextButton = createControl(
        L"BUTTON", L"添加文本",
        WS_TABSTOP,
        126, 455, 96, 28,
        ID_ADD_TEXT
    );

    auto removeButton = createControl(
        L"BUTTON", L"移除",
        WS_TABSTOP,
        227, 455, 96, 28,
        ID_REMOVE
    );

    auto clearButton = createControl(
        L"BUTTON", L"清空",
        WS_TABSTOP,
        328, 455, 95, 28,
        ID_CLEAR
    );

    auto sendButton = createControl(
        L"BUTTON", L"启动发送服务",
        WS_TABSTOP | BS_PUSHBUTTON,
        25, 492, 398, 30,
        ID_SEND
    );

    // -------------------------------------
    // 右侧：接收方
    // -------------------------------------

    createControl(
        L"BUTTON",
        L"接收方 / Bob",
        BS_GROUPBOX,
        450, 182, 428, 350
    );

    auto connectButton = createControl(
        L"BUTTON", L"连接发送方",
        WS_TABSTOP | BS_PUSHBUTTON,
        463, 210, 401, 31,
        ID_CONNECT
    );

    createControl(
        L"STATIC",
        L"请选择要获取的消息：",
        SS_LEFT,
        463, 251, 401, 23
    );

    choiceBox = createControl(
        L"COMBOBOX", L"",
        WS_TABSTOP |
        CBS_DROPDOWNLIST |
        WS_VSCROLL,
        463, 278, 280, 250
    );

    confirmButton = createControl(
        L"BUTTON", L"确认选择",
        WS_TABSTOP,
        753, 277, 111, 29,
        ID_CONFIRM
    );

    createControl(
        L"STATIC",
        L"接收结果：",
        SS_LEFT,
        463, 319, 250, 22
    );

    resultEdit = createControl(
        L"EDIT", L"",
        ES_MULTILINE |
        ES_READONLY |
        ES_AUTOVSCROLL |
        WS_VSCROLL,
        463, 343, 401, 103,
        0, WS_EX_CLIENTEDGE
    );

    createControl(
        L"STATIC",
        L"保存到目录或指定文件路径：",
        SS_LEFT,
        463, 455, 401, 21
    );

    saveEdit = createControl(
        L"EDIT", L"",
        WS_TABSTOP | ES_AUTOHSCROLL,
        463, 492, 238, 29,
        0, WS_EX_CLIENTEDGE
    );

    saveBrowseButton = createControl(
        L"BUTTON", L"浏览...",
        WS_TABSTOP,
        708, 492, 77, 29,
        ID_SAVE_BROWSE
    );

    saveButton = createControl(
        L"BUTTON", L"保存",
        WS_TABSTOP,
        792, 492, 72, 29,
        ID_SAVE
    );

    // -------------------------------------
    // 底部：运行日志
    // -------------------------------------

    createControl(
        L"BUTTON", L"运行日志",
        BS_GROUPBOX,
        12, 543, 866, 155
    );

    logEdit = createControl(
        L"EDIT", L"",
        ES_MULTILINE |
        ES_READONLY |
        ES_AUTOVSCROLL |
        WS_VSCROLL,
        25, 568, 839, 117,
        0, WS_EX_CLIENTEDGE
    );

    SendMessageW(
        logEdit, EM_SETLIMITTEXT,
        1024 * 1024, 0
    );

    // 传输期间禁止修改的控件
    busyControls = {
        pskEdit,
        ipEdit,
        portEdit,
        browse,
        generate,
        itemList,
        textEdit,
        addFileButton,
        addTextButton,
        removeButton,
        clearButton,
        sendButton,
        connectButton
    };

    refreshItems();
    setBusy(false);

    appendLog(L"[INFO] SMOT GUI 1.1 已启动");

    appendLog(
        L"[INFO] 请配置 PSK，"
        L"然后启动发送或接收服务"
    );
}

// =========================================
// 16. Windows 消息处理函数
// =========================================

LRESULT CALLBACK WindowProc(
    HWND hwnd,
    UINT message,
    WPARAM wParam,
    LPARAM lParam
) {

    try {

        switch (message) {

        // =====================================
        // 绘制窗口背景及功能卡片
        // =====================================

        case WM_PAINT: {

            PAINTSTRUCT ps{};

            HDC dc = BeginPaint(hwnd, &ps);

            ui_theme::paintBackground(
                hwnd,
                dc,
                dpi
            );

            EndPaint(hwnd, &ps);

            return 0;
        }

        // =====================================
        // 自定义按钮绘制
        // =====================================

        case WM_DRAWITEM: {

            auto* item =
                reinterpret_cast<DRAWITEMSTRUCT*>(
                    lParam
                );

            if (item && item->CtlType == ODT_BUTTON) {

                // 核心业务按钮使用主色
                bool primary =
                    item->CtlID == ID_SEND ||
                    item->CtlID == ID_CONNECT ||
                    item->CtlID == ID_CONFIRM ||
                    item->CtlID == ID_SAVE;

                ui_theme::drawButton(
                    *item,
                    primary,
                    dpi
                );

                return TRUE;
            }

            break;
        }

        // =====================================
        // 设置静态文字及只读输入框的颜色
        // =====================================

        case WM_CTLCOLORSTATIC: {

            HDC dc =
                reinterpret_cast<HDC>(wParam);

            HWND control =
                reinterpret_cast<HWND>(lParam);

            SetBkMode(dc, OPAQUE);

            // 顶部主标题
            if (control == titleLabel) {

                SetTextColor(
                    dc,
                    RGB(255, 255, 255)
                );

                SetBkColor(
                    dc,
                    ui_theme::HEADER
                );

                return reinterpret_cast<LRESULT>(
                    ui_theme::theme.headerBrush
                );
            }

            // 顶部副标题及状态栏
            if (control == subtitleLabel ||
                control == statusLabel) {

                SetTextColor(
                    dc,
                    RGB(190, 225, 229)
                );

                SetBkColor(
                    dc,
                    ui_theme::HEADER
                );

                return reinterpret_cast<LRESULT>(
                    ui_theme::theme.headerBrush
                );
            }

            // 日志及接收结果区域
            if (control == logEdit ||
                control == resultEdit) {

                SetTextColor(
                    dc,
                    ui_theme::TEXT
                );

                SetBkColor(
                    dc,
                    ui_theme::LOG_BG
                );

                return reinterpret_cast<LRESULT>(
                    ui_theme::theme.logBrush
                );
            }

            // 消息数量
            if (control == countLabel) {

                SetTextColor(
                    dc,
                    ui_theme::MUTED
                );

            } else {

                SetTextColor(
                    dc,
                    ui_theme::TEXT
                );
            }

            SetBkColor(
                dc,
                ui_theme::CARD
            );

            return reinterpret_cast<LRESULT>(
                ui_theme::theme.cardBrush
            );
        }

        // =====================================
        // 输入框及列表框配色
        // =====================================

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {

            HDC dc =
                reinterpret_cast<HDC>(wParam);

            SetTextColor(
                dc,
                ui_theme::TEXT
            );

            SetBkColor(
                dc,
                ui_theme::CARD
            );

            return reinterpret_cast<LRESULT>(
                ui_theme::theme.cardBrush
            );
        }


        case WM_CREATE:

            mainWindow = hwnd;

            createUI();

            return 0;

        // ---------------------------------
        // 用户点击按钮
        // ---------------------------------

        case WM_COMMAND:

            switch (LOWORD(wParam)) {

            case ID_PSK_BROWSE:
                browsePSK();
                break;

            case ID_PSK_GENERATE:
                generatePSK();
                break;

            case ID_ADD_FILE:
                addFile();
                break;

            case ID_ADD_TEXT:
                addText();
                break;

            case ID_REMOVE:
                removeItem();
                break;

            case ID_CLEAR:
                items.clear();
                refreshItems();
                break;

            case ID_SEND:
                startSender();
                break;

            case ID_CONNECT:
                startReceiver();
                break;

            case ID_CONFIRM:
                confirmChoice();
                break;

            case ID_SAVE_BROWSE:
                browseSavePath();
                break;

            case ID_SAVE:
                saveReceivedFile();
                break;
            }

            return 0;

        // ---------------------------------
        // 后台网络线程发送的状态消息
        // ---------------------------------

        case MSG_LOG:

            switch (wParam) {

            case LOG_LISTEN:

                appendLog(
                    L"[INFO] 正在等待接收方连接..."
                );

                break;

            case LOG_CONNECTED:

                appendLog(
                    L"[OK] TCP 连接已建立"
                );

                break;

            case LOG_AUTH:

                appendLog(
                    L"[OK] 对端 PSK 身份证明已验证"
                );

                break;

            case LOG_SEND:

                appendLog(
                    L"[INFO] 正在执行 OT 并发送密文..."
                );

                break;

            case LOG_RECEIVE:

                appendLog(
                    L"[INFO] 正在接收全部认证密文..."
                );

                break;
            }

            return 0;

        case MSG_OFFER:

            showOffer(
                static_cast<size_t>(wParam)
            );

            return 0;

        case MSG_DONE:

            finishWorker();

            return 0;

        // ---------------------------------
        // 窗口关闭
        // ---------------------------------

        case WM_CLOSE:

            if (busy) {

                int answer = MessageBoxW(
                    hwnd,
                    L"当前网络任务尚未结束。\n"
                    L"强制退出将中断本次传输。\n\n"
                    L"是否确认退出？",
                    L"SMOT - 确认退出",
                    MB_YESNO |
                    MB_ICONWARNING |
                    MB_DEFBUTTON2
                );

                if (answer != IDYES) {
                    return 0;
                }

                // 初版紧急退出机制。
                // 操作系统负责回收 Socket。
                // 正常传输完成时不执行此分支。
                ExitProcess(1);
            }

            DestroyWindow(hwnd);

            return 0;

        case WM_DESTROY:

            PostQuitMessage(0);

            return 0;
        }

    }
    catch (const exception& e) {

        if (message == WM_CREATE) {

            MessageBoxW(
                hwnd,
                L"界面初始化失败",
                L"SMOT",
                MB_OK | MB_ICONERROR
            );

            return -1;
        }

        showError(toWide(e.what()));

        return 0;
    }

    return DefWindowProcW(
        hwnd,
        message,
        wParam,
        lParam
    );
}

// =========================================
// 17. Windows GUI 程序入口
// =========================================

int WINAPI wWinMain(
    HINSTANCE instance,
    HINSTANCE,
    PWSTR,
    int showCommand
) {

    SetProcessDPIAware();

    HDC dc = GetDC(nullptr);

    if (dc) {

        dpi = GetDeviceCaps(
            dc, LOGPIXELSX
        );

        ReleaseDC(nullptr, dc);
    }

    guiFont = CreateFontW(
        -MulDiv(10, dpi, 72),
        0, 0, 0,
        FW_NORMAL,
        FALSE, FALSE, FALSE,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE,
        L"Microsoft YaHei UI"
    );

    ui_theme::theme.initialize(dpi);

    constexpr wchar_t CLASS_NAME[] =
        L"SMOTMainWindow";

    WNDCLASSEXW wc{};

    wc.cbSize = sizeof(wc);

    wc.lpfnWndProc = WindowProc;

    wc.hInstance = instance;

    wc.lpszClassName = CLASS_NAME;

    wc.hCursor = LoadCursorW(
        nullptr, IDC_ARROW
    );

    wc.hIcon = LoadIconW(
        nullptr, IDI_APPLICATION
    );

    wc.hbrBackground =
        ui_theme::theme.backgroundBrush;

    if (!RegisterClassExW(&wc)) {

        DeleteObject(guiFont);

        return 1;
    }

    DWORD style =
        WS_OVERLAPPED |
        WS_CAPTION |
        WS_SYSMENU |
        WS_MINIMIZEBOX |
        WS_CLIPCHILDREN;

    RECT rect{
        0, 0,
        scale(890),
        scale(710)
    };

    AdjustWindowRectEx(
        &rect,
        style,
        FALSE,
        0
    );

    HWND hwnd = CreateWindowExW(
        0,
        CLASS_NAME,
        L"SMOT - 国密不经意传输系统",
        style,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        rect.right - rect.left,
        rect.bottom - rect.top,
        nullptr,
        nullptr,
        instance,
        nullptr
    );

    if (!hwnd) {

        DeleteObject(guiFont);

        return 1;
    }

    ShowWindow(hwnd, showCommand);

    UpdateWindow(hwnd);

    MSG msg{};

    BOOL result;

    while ((result = GetMessageW(
                &msg, nullptr, 0, 0
           )) > 0) {

        // 支持 Tab 键切换输入控件
        if (!IsDialogMessageW(hwnd, &msg)) {

            TranslateMessage(&msg);

            DispatchMessageW(&msg);
        }
    }

    if (guiFont) {
        DeleteObject(guiFont);
    }

    return result == -1
        ? 1
        : static_cast<int>(msg.wParam);
}
