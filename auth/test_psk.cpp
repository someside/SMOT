
#include "psk.h"

#include <iostream>
#include <cassert>
#include <string>
#include <fstream>

using namespace std;

namespace fs = std::filesystem;

using Bytes = PSK::Bytes;

// 检查异常输入是否被拒绝
template<typename Func>
void expectReject(Func f) {

    bool rejected = false;

    try {
        f();
    }
    catch (const exception&) {
        rejected = true;
    }

    assert(rejected);
}

// 临时测试目录
class TestDirectory {
private:
    fs::path path_;

public:
    TestDirectory() {

        const char* hex = "0123456789abcdef";

        string name = "smot_psk_test_";

        for (auto b : CryptoRandom::bytes(8)) {
            name += hex[b >> 4];
            name += hex[b & 0x0f];
        }

        path_ = fs::temp_directory_path() / name;

        if (!fs::create_directory(path_)) {
            throw runtime_error(
                "Cannot create test directory"
            );
        }
    }

    TestDirectory(const TestDirectory&) = delete;

    TestDirectory& operator=(
        const TestDirectory&
    ) = delete;

    ~TestDirectory() {

        error_code ec;

        fs::remove_all(path_, ec);
    }

    const fs::path& path() const {
        return path_;
    }
};

// 专门用于构造非法测试文件
void writeTestFile(
    const fs::path& path,
    size_t length
) {
    ofstream out(path, ios::binary);

    if (!out) {
        throw runtime_error(
            "Cannot create test file"
        );
    }

    for (size_t i = 0; i < length; i++) {
        out.put('A');
    }

    out.close();

    if (!out) {
        throw runtime_error(
            "Cannot write test file"
        );
    }
}

int main() {

    // =================================
    // Test 1: 生成随机 PSK
    // =================================

    Bytes key = PSK::generate();

    assert(key.size() == 32);

    PSK::validate(key);

    cout << "Test 1 (Key generation): PASS\n";


    // =================================
    // Test 2: 随机性基本检查
    // =================================

    Bytes key2 = PSK::generate();

    assert(key != key2);

    cout << "Test 2 (Different keys): PASS\n";


    // =================================
    // Test 3: 保存与加载
    // =================================

    TestDirectory temp;

    auto keyPath = temp.path() / "alice_bob.key";

    PSK::save(keyPath, key);

    assert(fs::file_size(keyPath) == 32);

    auto loaded = PSK::load(keyPath);

    assert(loaded == key);

    cout << "Test 3 (Save and load): PASS\n";


    // =================================
    // Test 4: 双端加载相同密钥
    // =================================

    auto aliceKey = PSK::load(keyPath);
    auto bobKey = PSK::load(keyPath);

    assert(aliceKey == bobKey);

    cout << "Test 4 (Shared PSK): PASS\n";


    // =================================
    // Test 5: 拒绝覆盖已有密钥
    // =================================

    expectReject([&] {
        PSK::save(keyPath, key2);
    });

    assert(PSK::load(keyPath) == key);

    cout << "Test 5 (Overwrite protection): PASS\n";


    // =================================
    // Test 6: 错误密钥长度
    // =================================

    expectReject([] {
        PSK::validate(Bytes{});
    });

    expectReject([] {
        PSK::validate(Bytes(31, 1));
    });

    expectReject([] {
        PSK::validate(Bytes(33, 1));
    });

    cout << "Test 6 (Invalid key lengths): PASS\n";


    // =================================
    // Test 7: 全零密钥
    // =================================

    expectReject([] {
        PSK::validate(Bytes(32, 0));
    });

    cout << "Test 7 (All-zero key): PASS\n";


    // =================================
    // Test 8: 不存在的密钥文件
    // =================================

    expectReject([&] {
        PSK::load(
            temp.path() / "not_found.key"
        );
    });

    cout << "Test 8 (Missing key file): PASS\n";


    // =================================
    // Test 9: 截断密钥文件
    // =================================

    auto shortPath =
        temp.path() / "short.key";

    writeTestFile(shortPath, 31);

    expectReject([&] {
        PSK::load(shortPath);
    });

    cout << "Test 9 (Truncated key file): PASS\n";


    // =================================
    // Test 10: 超长密钥文件
    // =================================

    auto longPath =
        temp.path() / "long.key";

    writeTestFile(longPath, 33);

    expectReject([&] {
        PSK::load(longPath);
    });

    cout << "Test 10 (Oversized key file): PASS\n";


    // =================================
    // Test 11: 拒绝将目录当作密钥文件
    // =================================

    expectReject([&] {
        PSK::load(temp.path());
    });

    cout << "Test 11 (Invalid file type): PASS\n";


    // =================================
    // Test 12: 拒绝保存非法密钥
    // =================================

    auto invalidPath =
        temp.path() / "invalid.key";

    expectReject([&] {
        PSK::save(invalidPath, Bytes(16, 1));
    });

    assert(!fs::exists(invalidPath));

    cout << "Test 12 (Invalid key saving): PASS\n";

    cout << "\nAll PSK tests passed!\n";

    return 0;
}
