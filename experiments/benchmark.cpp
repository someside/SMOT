// Place in SMOT/experiments/benchmark.cpp. C++17, MinGW-w64.
// Only invokes existing public APIs; no changes to cryptographic modules.
#include "../ot/ot_n_transfer.h" // Winsock must precede Windows headers.
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <iostream>
#include <locale>
#include <map>
#include <numeric>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using Bytes = OTN::Bytes;
using Item = OTPayload::Item;
using Socket = net::TcpSocket;
constexpr std::size_t KiB = 1024, MiB = 1024 * KiB;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

double ms(Clock::time_point start, Clock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

// Synthetic binary data. Not used for generating cryptographic secrets.
Bytes makeData(std::size_t size, std::size_t index) {
    Bytes data(size);
    for (std::size_t j = 0; j < size; ++j)
        data[j] = static_cast<unsigned char>((j * 31 + (j >> 8) + index * 17) & 255);
    return data;
}

std::vector<Item> makeItems(const std::vector<std::size_t>& sizes) {
    std::vector<Item> items;
    items.reserve(sizes.size());
    for (std::size_t i = 0; i < sizes.size(); ++i)
        items.push_back(Item{OTPayload::Kind::File,
                             "sample_" + std::to_string(i) + ".bin",
                             makeData(sizes[i], i)});
    return items;
}

struct Group {
    std::string experiment;
    std::size_t count, bytes_per_item, rounds, offered_bytes, selected_bytes;
    bool operator<(const Group& other) const {
        return std::tie(experiment, count, bytes_per_item, rounds, offered_bytes, selected_bytes)
             < std::tie(other.experiment, other.count, other.bytes_per_item, other.rounds,
                        other.offered_bytes, other.selected_bytes);
    }
};

void writeGroup(std::ostream& out, const Group& g) {
    out << g.experiment << ',' << g.count << ',' << g.bytes_per_item << ','
        << g.rounds << ',' << g.offered_bytes << ',' << g.selected_bytes;
}

class Recorder {
    fs::path dir_;
    std::ofstream raw_;
    std::map<Group, std::vector<double>> groups_;
public:
    explicit Recorder(const fs::path& dir)
        : dir_(dir), raw_(dir / "benchmark_samples.csv") {
        require(bool(raw_), "Cannot open samples CSV");
        raw_.imbue(std::locale::classic());
        raw_ << std::fixed << std::setprecision(9)
             << "experiment,count,bytes_per_item,base_ot_rounds,offered_bytes,selected_bytes,trial,choice,elapsed_ms\n";
    }
    void record(const Group& g, int trial, int choice, double elapsed) {
        require(std::isfinite(elapsed) && elapsed >= 0, "Invalid timing");
        groups_[g].push_back(elapsed);
        writeGroup(raw_, g);
        raw_ << ',' << trial << ',';
        if (choice >= 0) raw_ << choice;
        raw_ << ',' << elapsed << '\n';
        raw_.flush();
        require(bool(raw_), "Cannot write samples CSV");
    }
    void finish() {
        std::ofstream out(dir_ / "benchmark_summary.csv");
        require(bool(out), "Cannot open summary CSV");
        out.imbue(std::locale::classic());
        out << std::fixed << std::setprecision(9)
            << "experiment,count,bytes_per_item,base_ot_rounds,offered_bytes,selected_bytes,samples,mean_ms,median_ms,stddev_ms,min_ms,max_ms,offered_MiB_per_s,selected_MiB_per_s\n";
        for (const auto& entry : groups_) {
            const auto& g = entry.first;
            auto v = entry.second;
            std::sort(v.begin(), v.end());
            const double mean = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
            const double median = v.size() % 2 ? v[v.size()/2]
                : (v[v.size()/2-1] + v[v.size()/2]) / 2;
            double sq = 0;
            for (double x : v) sq += (x - mean) * (x - mean);
            writeGroup(out, g);
            out << ',' << v.size() << ',' << mean << ',' << median << ',';
            // Sample standard deviation; undefined for one quick-run sample.
            if (v.size() > 1) out << std::sqrt(sq / (v.size() - 1));
            out << ',' << v.front() << ',' << v.back() << ',';
            if (g.offered_bytes && mean > 0) out << g.offered_bytes * 1000.0 / MiB / mean;
            out << ',';
            if (g.selected_bytes && mean > 0) out << g.selected_bytes * 1000.0 / MiB / mean;
            out << '\n';
            std::cout << g.experiment << " N=" << g.count << " bytes=" << g.bytes_per_item
                      << " mean=" << std::fixed << std::setprecision(3) << mean << " ms\n";
        }
        out.close();
        require(bool(out), "Cannot write summary CSV");
    }
};

// Trial zero is warm-up; record only successful, verified measured trials.
void benchSM2(Recorder& rec, int repeats) {
    std::cout << "[P01] SM2 (32-byte message)\n";
    SM2 sm2;
    const auto message = makeData(32, 1);
    for (int i = 0; i <= repeats; ++i) {
        const auto t0 = Clock::now();
        auto kp = sm2.generateKeyPair();
        const auto t1 = Clock::now();
        auto ct = sm2.encrypt(message, kp.P);
        const auto t2 = Clock::now();
        auto recovered = sm2.decrypt(ct, kp.d);
        const auto t3 = Clock::now();
        require(recovered && *recovered == message, "SM2 recovery mismatch");
        if (i) {
            rec.record({"sm2_keygen", 0, 0, 0, 0, 0}, i, -1, ms(t0,t1));
            rec.record({"sm2_encrypt", 0, 32, 0, 0, 0}, i, -1, ms(t1,t2));
            rec.record({"sm2_decrypt", 0, 32, 0, 0, 0}, i, -1, ms(t2,t3));
        }
    }
}

void benchGCM(Recorder& rec, int repeats, bool quick) {
    std::cout << "[P03] SM4-GCM\n";
    const std::vector<std::size_t> sizes = quick ? std::vector<std::size_t>{KiB, 64*KiB}
        : std::vector<std::size_t>{KiB, 4*KiB, 64*KiB, 256*KiB, MiB, 4*MiB};
    const Bytes aad(64, 0x41);
    for (auto n : sizes) {
        auto message = makeData(n, 0);
        for (int i = 0; i <= repeats; ++i) {
            SM4_GCM::Key key{};
            SM4_GCM::Nonce nonce{};
            auto random = CryptoRandom::bytes(key.size() + nonce.size());
            std::copy_n(random.begin(), key.size(), key.begin());
            std::copy_n(random.begin() + key.size(), nonce.size(), nonce.begin());
            SM4_GCM gcm(key); // Key expansion and RNG excluded.
            const auto t0 = Clock::now();
            auto ct = gcm.encrypt(message, nonce, aad);
            const auto t1 = Clock::now();
            auto recovered = gcm.decrypt(ct, aad);
            const auto t2 = Clock::now();
            require(recovered && *recovered == message, "GCM recovery mismatch");
            if (i) {
                rec.record({"gcm_encrypt", 1, n, 0, n, 0}, i, -1, ms(t0,t1));
                rec.record({"gcm_decrypt", 1, n, 0, n, 0}, i, -1, ms(t1,t2));
            }
        }
        std::cout << "  bytes=" << n << " verified\n";
    }
}

void benchOTN(Recorder& rec, int repeats, bool quick) {
    std::cout << "[P04] OTN key acquisition (in memory)\n";
    const std::vector<std::size_t> counts = quick ? std::vector<std::size_t>{2,3,4}
        : std::vector<std::size_t>{2,3,4,5,8,9,16};
    for (auto n : counts) {
        for (int i = 0; i <= repeats; ++i) {
            const auto choice = static_cast<std::size_t>(i) % n;
            const auto t0 = Clock::now();
            OTN::Sender alice(n);
            OTN::Receiver bob(alice.offer(), choice);
            auto result = alice.respond(bob.request());
            auto key = bob.recover(result.reply);
            const auto t1 = Clock::now();
            require(key && *key == result.keys.at(choice), "OTN key mismatch");
            if (i) rec.record({"otn", n, 0, OTN::roundsFor(n), 0, 0},
                              i, static_cast<int>(choice), ms(t0,t1));
        }
    }
}

// Establish local TCP before timing; use an OS-assigned ephemeral port.
struct Pair { Socket alice; Socket bob; };
Pair connectPair() {
    auto listener = Socket::listenOn("127.0.0.1", 0);
    auto bob = Socket::connectTo("127.0.0.1", listener.localPort());
    auto alice = listener.accept();
    listener.close();
    return Pair{std::move(alice), std::move(bob)};
}

void benchAuth(Recorder& rec, int repeats) {
    std::cout << "[P08] PSK handshake (TCP loopback)\n";
    auto psk = PSK::generate();
    for (int i = 0; i <= repeats; ++i) {
        auto pair = connectPair();
        const auto t0 = Clock::now();
        auto sender = std::async(std::launch::async,
            [socket = std::move(pair.alice), &psk]() mutable {
                auto channel = AuthChannel::asAlice(std::move(socket), psk);
                auto sid = channel.sessionID();
                return sid; // copy before destruction
            });
        auto channel = AuthChannel::asBob(std::move(pair.bob), psk);
        auto sid = channel.sessionID();
        auto senderSid = sender.get();
        const auto t1 = Clock::now();
        require(sid == senderSid, "Auth session mismatch");
        channel.close();
        if (i) rec.record({"psk_handshake", 0, 0, 0, 0, 0}, i, -1, ms(t0,t1));
    }
}

void benchTransferCase(Recorder& rec, const std::string& name,
                       std::size_t count, std::size_t size, int repeats) {
    auto items = makeItems(std::vector<std::size_t>(count, size));
    auto psk = PSK::generate();
    for (int i = 0; i <= repeats; ++i) {
        const auto choice = static_cast<std::size_t>(i) % count;
        auto pair = connectPair();
        const auto t0 = Clock::now();
        auto sender = std::async(std::launch::async,
            [socket = std::move(pair.alice), &psk, &items]() mutable {
                auto channel = AuthChannel::asAlice(std::move(socket), psk);
                OTNTransfer::send(channel, items);
                require(!channel.valid(), "Sender channel not closed");
            });
        auto channel = AuthChannel::asBob(std::move(pair.bob), psk);
        auto offer = OTNTransfer::receiveOffer(channel);
        require(offer.count == count, "Offer count mismatch");
        auto result = OTNTransfer::receive(channel, offer, choice);
        sender.get();
        const auto t1 = Clock::now();
        require(!channel.valid(), "Receiver channel not closed");
        const auto& expected = items.at(choice);
        require(result.kind == expected.kind && result.name == expected.name &&
                result.data == expected.data, "Transfer recovery mismatch");
        if (i) rec.record({name, count, size, OTN::roundsFor(count), count*size, size},
                          i, static_cast<int>(choice), ms(t0,t1));
    }
    std::cout << "  N=" << count << " bytes/file=" << size << " verified\n";
}

void benchTransfers(Recorder& rec, int repeats, bool quick) {
    std::cout << "[P05] Full protocol, varying file size (N=4)\n";
    const std::vector<std::size_t> sizes = quick ? std::vector<std::size_t>{KiB}
        : std::vector<std::size_t>{KiB, 4*KiB, 64*KiB, 256*KiB, MiB};
    for (auto size : sizes) benchTransferCase(rec, "transfer_by_size", 4, size, repeats);
    std::cout << "[P06] Full protocol, varying file count (64 KiB/file)\n";
    const std::vector<std::size_t> counts = quick ? std::vector<std::size_t>{2,3}
        : std::vector<std::size_t>{2,3,4,5,8,9,16};
    for (auto n : counts) benchTransferCase(rec, "transfer_by_count", n, 64*KiB, repeats);
}

void benchPadding(const fs::path& dir) {
    std::cout << "[P07] Padding overhead\n";
    std::ofstream out(dir / "padding.csv");
    require(bool(out), "Cannot open padding CSV");
    out.imbue(std::locale::classic());
    out << std::fixed << std::setprecision(6)
        << "case,count,min_content_bytes,max_content_bytes,raw_content_bytes,encoded_before_padding_bytes,padded_bytes,padding_only_bytes,padding_pct_of_encoded,padding_and_metadata_pct_of_raw\n";
    const std::vector<std::pair<std::string, std::vector<std::size_t>>> cases = {
        {"equal_1KiB", {KiB,KiB,KiB,KiB}},
        {"equal_64KiB", {64*KiB,64*KiB,64*KiB,64*KiB}},
        {"near_boundary", {4000,4096,4100,4200}},
        {"unequal_moderate", {8*KiB,16*KiB,32*KiB,64*KiB}},
        {"unequal_large", {KiB,KiB,KiB,MiB}}
    };
    for (const auto& entry : cases) {
        const auto& sizes = entry.second;
        auto items = makeItems(sizes);
        auto packed = OTNPayload::pack(items);
        require(packed.size() == sizes.size(), "Wrong packed count");
        std::size_t raw = 0, encoded = 0, padded = 0;
        for (std::size_t i = 0; i < items.size(); ++i) {
            raw += items[i].data.size();
            encoded += 12 + items[i].name.size() + items[i].data.size();
            padded += packed[i].size();
            require(packed[i].size() == packed.front().size(), "Unequal padded length");
        }
        require(padded >= encoded && encoded >= raw, "Unexpected padding size");
        out << entry.first << ',' << sizes.size() << ','
            << *std::min_element(sizes.begin(), sizes.end()) << ','
            << *std::max_element(sizes.begin(), sizes.end()) << ','
            << raw << ',' << encoded << ',' << padded << ',' << padded-encoded << ','
            << (padded-encoded)*100.0/encoded << ',' << (padded-raw)*100.0/raw << '\n';
    }
    out.close();
    require(bool(out), "Cannot write padding CSV");
}

int main(int argc, char** argv) {
    try {
        if (argc > 2 || (argc == 2 && std::string(argv[1]) != "--quick")) {
            std::cerr << "Usage: benchmark.exe [--quick]\n";
            return 2;
        }
        const bool quick = argc == 2;
        const int fastRepeats = quick ? 1 : 30;
        const int bulkRepeats = quick ? 1 : 5;
        const auto stamp = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        fs::path root = fs::path("experiments") / "results";
        fs::create_directories(root);
        fs::path dir = root / ((quick ? std::string("quick-") : std::string("run-")) + std::to_string(stamp));
        require(fs::create_directory(dir), "Results directory already exists");
        std::cout << "SMOT benchmark: " << (quick ? "quick check" : "formal run") << '\n'
                  << "Results: " << dir.string() << std::endl;
        {
            std::ofstream meta(dir / "run_info.txt");
            require(bool(meta), "Cannot open run metadata");
            meta << "mode=" << (quick ? "quick" : "formal") << "\n"
                 << "compiler=" << __VERSION__ << "\n"
                 << "cplusplus=" << __cplusplus << "\n"
                 << "fast_repeats=" << fastRepeats << "\n"
                 << "bulk_repeats=" << bulkRepeats << "\n"
                 << "warmup_per_case=1\nclock=steady_clock\nnetwork=TCP IPv4 loopback\n"
                 << "tcp_connect_excluded=true\nfilesystem_io_excluded=true\n"
                 << "data=synthetic binary\n";
            meta.close();
            require(bool(meta), "Cannot write run metadata");
        }
        Recorder rec(dir);
        benchSM2(rec, fastRepeats);
        benchGCM(rec, bulkRepeats, quick);
        benchOTN(rec, fastRepeats, quick);
        benchAuth(rec, fastRepeats);
        benchTransfers(rec, bulkRepeats, quick);
        benchPadding(dir);
        rec.finish();
        std::ofstream done(dir / "SUCCESS.txt");
        done << "All benchmark cases completed and recovery checks passed.\n";
        done.close();
        require(bool(done), "Cannot write completion marker");
        std::cout << "[OK] All benchmark cases completed.\nResults: " << dir.string() << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] " << e.what() << '\n';
        return 1;
    }
}
