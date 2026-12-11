
#include "ot.h"
#include "ot_codec.h"
#include "ot_payload.h"

#include <iostream>
#include <cassert>
#include <string>
#include <filesystem>

using namespace std;

namespace fs = std::filesystem;

using Bytes = OT::Bytes;
using Item = OTPayload::Item;

// 完整的 OT 传输
// 双方只能通过序列化后的报文交换数据
Item runSerializedOT(
    const Item& item0,
    const Item& item1,
    int choice
) {
    // 封装与填充
    auto [M0, M1] = OTPayload::packPair(
        item0, item1
    );

    assert(M0.size() == M1.size());

    OT::Sender alice(
        std::move(M0),
        std::move(M1)
    );

    // 第一轮：Alice -> Bob
    Bytes packet1 = OTCodec::encodeOffer(
        alice.offer()
    );

    OT::Receiver bob(
        OTCodec::decodeOffer(packet1),
        choice
    );

    // 第二轮：Bob -> Alice
    Bytes packet2 = OTCodec::encodeRequest(
        bob.request()
    );

    // 第三轮：Alice -> Bob
    Bytes packet3 = OTCodec::encodeReply(
        alice.respond(
            OTCodec::decodeRequest(packet2)
        )
    );

    // Bob 解密所选择的消息
    auto recovered = bob.recover(
        OTCodec::decodeReply(packet3)
    );

    if (!recovered.has_value()) {
        throw runtime_error(
            "OT authentication failed"
        );
    }

    // 解包、去填充
    return OTPayload::unpack(*recovered);
}

// 检查非法输入是否被拒绝
template<typename Func>
void expectReject(Func f) {
    bool rejected = false;

    try {
        f();
    }
    catch (const invalid_argument&) {
        rejected = true;
    }
    catch (const length_error&) {
        rejected = true;
    }

    assert(rejected);
}

// 临时测试目录
// 避免覆盖用户原有文件
class TestDirectory {
private:
    fs::path path_;

public:
    TestDirectory() {
        const char* hex = "0123456789abcdef";

        string name = "sm2_ot_test_";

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

int main() {

    // ================================
    // Test 1: 不等长文本封装
    // ================================

    auto text0 = OTPayload::fromText("Hello");

    auto text1 = OTPayload::fromText(
        "This is a much longer message."
    );

    auto [M0, M1] = OTPayload::packPair(
        text0, text1
    );

    assert(M0.size() == M1.size());
    assert(M0.size() == 4096);

    assert(
        OTPayload::toText(
            OTPayload::unpack(M0)
        ) == "Hello"
    );

    assert(
        OTPayload::toText(
            OTPayload::unpack(M1)
        ) == "This is a much longer message."
    );

    cout << "Test 1 (Text packing): PASS\n";


    // ================================
    // Test 2: 不等长文本的完整 OT
    // ================================

    auto result0 = runSerializedOT(
        text0, text1, 0
    );

    auto result1 = runSerializedOT(
        text0, text1, 1
    );

    assert(result0.data == text0.data);
    assert(result1.data == text1.data);

    cout << "Test 2 (Text OT): PASS\n";


    // ================================
    // Test 3: 空文本
    // ================================

    auto empty = OTPayload::fromText("");

    auto result = runSerializedOT(
        empty, text1, 0
    );

    assert(result.data.empty());

    cout << "Test 3 (Empty text): PASS\n";


    // ================================
    // Test 4: 跨填充块的消息
    // ================================

    auto longText = OTPayload::fromText(
        string(5000, 'A')
    );

    auto [P0, P1] = OTPayload::packPair(
        text0, longText
    );

    assert(P0.size() == 8192);
    assert(P1.size() == 8192);

    assert(
        OTPayload::unpack(P1).data ==
        longText.data
    );

    cout << "Test 4 (Padding boundaries): PASS\n";


    // ================================
    // Test 5: 固定长度填充
    // ================================

    auto [F0, F1] = OTPayload::packPair(
        text0, text1, 16384
    );

    assert(F0.size() == 16384);
    assert(F1.size() == 16384);

    expectReject([&] {
        OTPayload::packPair(
            text0, longText, 4096
        );
    });

    expectReject([&] {
        OTPayload::packPair(
            text0, text1, 4097
        );
    });

    expectReject([&] {
        OTPayload::packPair(
            text0,
            text1,
            wire::MAX_PAYLOAD + wire::PAD_BLOCK
        );
    });

    cout << "Test 5 (Fixed padding): PASS\n";


    // ================================
    // Test 6: 非法封装格式
    // ================================

    Bytes bad = M0;

    // 非法版本号
    bad[0] = 2;

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    // 非法 Kind
    bad = M0;
    bad[1] = 0xff;

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    // 非法文件名长度
    bad = M0;
    bad[2] = 0xff;
    bad[3] = 0xff;

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    // 非法原始数据长度
    bad = M0;

    fill(
        bad.begin() + 4,
        bad.begin() + 12,
        0xff
    );

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    // 非法填充
    bad = M0;
    bad.back() = 1;

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    // 截断数据
    bad = M0;
    bad.pop_back();

    expectReject([&] {
        OTPayload::unpack(bad);
    });

    cout << "Test 6 (Malformed payload): PASS\n";


    // ================================
    // Test 7: 非法文件名
    // ================================

    Item invalid{
        OTPayload::Kind::File,
        "../secret.txt",
        Bytes{1, 2, 3}
    };

    expectReject([&] {
        OTPayload::packPair(
            invalid, text0
        );
    });

    invalid.name = "C:\\secret.txt";

    expectReject([&] {
        OTPayload::packPair(
            invalid, text0
        );
    });

    cout << "Test 7 (Invalid filename): PASS\n";


    // ================================
    // Test 8: 实际二进制文件读写
    // ================================

    TestDirectory temp;

    auto path0 = temp.path() / "A.bin";
    auto path1 = temp.path() / "B.bin";

    Bytes binary0(1024);
    Bytes binary1(8193);

    for (size_t i = 0; i < binary0.size(); i++) {
        binary0[i] = uint8_t(i);
    }

    for (size_t i = 0; i < binary1.size(); i++) {
        binary1[i] = uint8_t(255 - i % 256);
    }

    file_io::write(path0, binary0);
    file_io::write(path1, binary1);

    assert(file_io::read(path0) == binary0);
    assert(file_io::read(path1) == binary1);

    cout << "Test 8 (Binary file I/O): PASS\n";


    // ================================
    // Test 9: 不等长文件的完整 OT
    // ================================

    auto file0 = OTPayload::fromFile(path0);
    auto file1 = OTPayload::fromFile(path1);

    auto recovered0 = runSerializedOT(
        file0, file1, 0
    );

    auto recovered1 = runSerializedOT(
        file0, file1, 1
    );

    assert(recovered0.kind == OTPayload::Kind::File);
    assert(recovered1.kind == OTPayload::Kind::File);

    assert(recovered0.name == "A.bin");
    assert(recovered1.name == "B.bin");

    assert(recovered0.data == binary0);
    assert(recovered1.data == binary1);

    auto output0 =
        temp.path() / "received_A.bin";

    auto output1 =
        temp.path() / "received_B.bin";

    OTPayload::saveFile(
        recovered0, output0
    );

    OTPayload::saveFile(
        recovered1, output1
    );

    // 逐字节验证恢复的文件
    assert(file_io::read(output0) == binary0);
    assert(file_io::read(output1) == binary1);

    cout << "Test 9 (Complete file OT): PASS\n";


    // ================================
    // Test 10: 混合类型 OT
    // ================================

    auto mixed0 = runSerializedOT(
        text0, file1, 0
    );

    auto mixed1 = runSerializedOT(
        text0, file1, 1
    );

    assert(mixed0.kind == OTPayload::Kind::Text);
    assert(mixed1.kind == OTPayload::Kind::File);

    assert(mixed0.data == text0.data);
    assert(mixed1.data == binary1);

    cout << "Test 10 (Mixed payload types): PASS\n";


    // ================================
    // Test 11: 空文件
    // ================================

    auto emptyPath =
        temp.path() / "empty.bin";

    file_io::write(emptyPath, Bytes{});

    auto emptyFile =
        OTPayload::fromFile(emptyPath);

    auto receivedEmpty = runSerializedOT(
        emptyFile, file1, 0
    );

    assert(receivedEmpty.kind == OTPayload::Kind::File);
    assert(receivedEmpty.name == "empty.bin");
    assert(receivedEmpty.data.empty());

    auto emptyOutput =
        temp.path() / "received_empty.bin";

    OTPayload::saveFile(
        receivedEmpty, emptyOutput
    );

    assert(fs::file_size(emptyOutput) == 0);

    cout << "Test 11 (Empty file): PASS\n";


    // ================================
    // Test 12: 防止意外覆盖
    // ================================

    bool rejected = false;

    try {
        OTPayload::saveFile(
            recovered0, output0
        );
    }
    catch (const runtime_error&) {
        rejected = true;
    }

    assert(rejected);

    assert(file_io::read(output0) == binary0);

    cout << "Test 12 (Overwrite protection): PASS\n";


    // ================================
    // Test 13: 密文认证失败
    // ================================

    auto [T0, T1] = OTPayload::packPair(
        file0, file1
    );

    OT::Sender alice(
        std::move(T0),
        std::move(T1)
    );

    OT::Receiver bob(
        alice.offer(), 1
    );

    auto reply = alice.respond(
        bob.request()
    );

    reply.payload[1].data[0] ^= 1;

    // 即使被篡改，报文格式仍可能正确
    Bytes packet =
        OTCodec::encodeReply(reply);

    auto tampered =
        OTCodec::decodeReply(packet);

    // 但 GCM 认证必须失败
    assert(!bob.recover(tampered).has_value());

    cout << "Test 13 (Authentication failure): PASS\n";


    cout << "\nAll payload tests passed!\n";

    return 0;
}
