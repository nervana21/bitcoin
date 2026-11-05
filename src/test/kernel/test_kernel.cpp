// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/bitcoinkernel.h>
#include <kernel/bitcoinkernel_wrapper.h>
#include <util/byte_units.h>
#include <util/fs.h>

// Boost.Test's SIGSTKSZ alternate stack can be smaller than Linux requires on musl.
#define BOOST_TEST_DISABLE_ALT_STACK
#define BOOST_TEST_MODULE Bitcoin Kernel Test Suite
#include <boost/test/included/unit_test.hpp>

#include <test/kernel/block_data.h>
#include <test/util/common.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <charconv>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <ranges>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace btck;

std::string random_string(uint32_t length)
{
    const std::string chars = "0123456789"
                              "abcdefghijklmnopqrstuvwxyz"
                              "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    static std::random_device rd;
    static std::default_random_engine dre{rd()};
    static std::uniform_int_distribution<> distribution(0, chars.size() - 1);

    std::string random;
    random.reserve(length);
    for (uint32_t i = 0; i < length; i++) {
        random += chars[distribution(dre)];
    }
    return random;
}

std::vector<std::byte> hex_string_to_byte_vec(std::string_view hex)
{
    std::vector<std::byte> bytes;
    bytes.reserve(hex.length() / 2);

    for (size_t i{0}; i < hex.length(); i += 2) {
        uint8_t byte_value;
        auto [ptr, ec] = std::from_chars(hex.data() + i, hex.data() + i + 2, byte_value, 16);

        if (ec != std::errc{} || ptr != hex.data() + i + 2) {
            throw std::invalid_argument("Invalid hex character");
        }
        bytes.push_back(static_cast<std::byte>(byte_value));
    }
    return bytes;
}

std::string byte_span_to_hex_string_reversed(std::span<const std::byte> bytes)
{
    std::ostringstream oss;

    // Iterate in reverse order
    for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) {
        oss << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(static_cast<uint8_t>(*it));
    }

    return oss.str();
}

constexpr int32_t PRUNE_KEEP_BLOCKS{288};

void append_le32(std::vector<std::byte>& bytes, uint32_t value)
{
    for (int i{0}; i < 4; ++i) bytes.push_back(std::byte(value >> (8 * i)));
}

Block create_regtest_block(std::span<const std::byte, 32> prev_hash, int32_t height, uint32_t time)
{
    assert(height > 16); // lower heights are pushed as OP_1 to OP_16
    std::vector<std::byte> height_push;
    for (auto h{static_cast<uint32_t>(height)}; h > 0; h >>= 8) height_push.push_back(std::byte(h));
    if ((height_push.back() & std::byte{0x80}) != std::byte{0}) height_push.push_back(std::byte{0});

    // Null prevout with the BIP34 height push, and one zero-value OP_TRUE output
    std::vector<std::byte> coinbase;
    append_le32(coinbase, 1);
    coinbase.push_back(std::byte{1});
    coinbase.insert(coinbase.end(), 32, std::byte{0});
    append_le32(coinbase, 0xffffffff);
    coinbase.push_back(std::byte(height_push.size() + 1));
    coinbase.push_back(std::byte(height_push.size()));
    coinbase.insert(coinbase.end(), height_push.begin(), height_push.end());
    append_le32(coinbase, 0xffffffff);
    coinbase.push_back(std::byte{1});
    coinbase.insert(coinbase.end(), 8, std::byte{0});
    coinbase.push_back(std::byte{1});
    coinbase.push_back(std::byte{0x51});
    append_le32(coinbase, 0);

    const auto merkle_root{Transaction{coinbase}.Txid().ToBytes()};
    std::vector<std::byte> block;
    append_le32(block, 0x20000000);
    block.insert(block.end(), prev_hash.begin(), prev_hash.end());
    block.insert(block.end(), merkle_root.begin(), merkle_root.end());
    append_le32(block, time);
    append_le32(block, 0x207fffff); // regtest proof of work limit
    append_le32(block, 0);
    // Below the regtest target when the most significant byte is below 0x7f
    for (uint32_t nonce{1}; BlockHeader{block}.Hash().ToBytes()[31] >= std::byte{0x7f}; ++nonce) {
        for (int i{0}; i < 4; ++i) block[76 + i] = std::byte(nonce >> (8 * i));
    }
    block.push_back(std::byte{1});
    block.insert(block.end(), coinbase.begin(), coinbase.end());
    return Block{block};
}

//! Extend the chain processed from REGTEST_BLOCK_DATA by count blocks.
void extend_regtest_chain(ChainMan& chainman, int count)
{
    const auto chain{chainman.GetChain()};
    Block last_block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA.back())};
    auto prev_hash{last_block.GetHash().ToBytes()};
    auto time{last_block.GetHeader().Timestamp()};
    for (int i{0}; i < count; ++i) {
        Block block{create_regtest_block(prev_hash, chain.Height() + 1, ++time)};
        BOOST_REQUIRE(chainman.ProcessBlock(block, nullptr));
        prev_hash = block.GetHash().ToBytes();
    }
}

constexpr auto VERIFY_ALL_PRE_SEGWIT{ScriptVerificationFlags::P2SH | ScriptVerificationFlags::DERSIG |
                                     ScriptVerificationFlags::NULLDUMMY | ScriptVerificationFlags::CHECKLOCKTIMEVERIFY |
                                     ScriptVerificationFlags::CHECKSEQUENCEVERIFY};
constexpr auto VERIFY_ALL_PRE_TAPROOT{VERIFY_ALL_PRE_SEGWIT | ScriptVerificationFlags::WITNESS};

void check_equal(std::span<const std::byte> _actual, std::span<const std::byte> _expected)
{
    std::span<const uint8_t> actual{reinterpret_cast<const unsigned char*>(_actual.data()), _actual.size()};
    std::span<const uint8_t> expected{reinterpret_cast<const unsigned char*>(_expected.data()), _expected.size()};
    BOOST_CHECK_EQUAL_COLLECTIONS(
        actual.begin(), actual.end(),
        expected.begin(), expected.end());
}

class TestLog
{
public:
    void LogMessage(const LogEntry& entry)
    {
        // LogMessage() can run on multiple threads at the same time. Format the full line first and
        // write it at once, so that lines from different threads do not mix.
        std::ostringstream line;
        line << "kernel: " << entry.Timestamp().time_since_epoch().count()
             << " [" << Name(entry.Category()) << ":"
             << Name(entry.Level()) << "] "
             << entry.Message() << "\n";
        std::cout << line.str();
    }
};

struct TestDirectory {
    fs::path m_directory;
    TestDirectory(std::string directory_name)
        : m_directory{fs::path{fs::temp_directory_path()} / fs::u8path(directory_name + "_🌽_" + random_string(16))}
    {
        fs::create_directories(m_directory);
    }

    ~TestDirectory()
    {
        fs::remove_all(m_directory);
    }
};

class TestKernelNotifications : public KernelNotifications
{
public:
    void HeaderTipHandler(SynchronizationState state, int64_t height, int64_t timestamp, bool presync) override
    {
        BOOST_CHECK_GE(height, 0);
        BOOST_CHECK_GT(timestamp, 0);
    }

    void ProgressHandler(std::string_view title, int progress_percent, bool resume_possible) override
    {
        BOOST_CHECK_GE(progress_percent, 0);
        BOOST_CHECK_LE(progress_percent, 100);
    }

    void WarningSetHandler(Warning warning, std::string_view message) override
    {
        BOOST_FAIL("Received unexpected warning");
    }

    void WarningUnsetHandler(Warning warning) override
    {
        BOOST_CHECK_EQUAL(Warning::LARGE_WORK_INVALID_CHAIN, warning);
    }

    void FlushErrorHandler(FlushError error) override
    {
        std::cout << "Flush error: " << static_cast<std::underlying_type_t<FlushError>>(error) << std::endl;
    }

    void FatalErrorHandler(FatalError error) override
    {
        std::cout << "Fatal error: " << static_cast<std::underlying_type_t<FatalError>>(error) << std::endl;
    }
};

class TestValidationInterface : public ValidationInterface
{
public:
    std::optional<std::vector<std::byte>> m_expected_valid_block = std::nullopt;

    // Last BlockChecked snapshot for kernel-door-vectors process_new_block dump.
    bool m_block_checked{false};
    ValidationMode m_last_mode{ValidationMode::INTERNAL_ERROR};
    BlockValidationResult m_last_result{BlockValidationResult::UNSET};
    std::string m_last_reject_reason;

    void ClearBlockChecked()
    {
        m_block_checked = false;
        m_last_mode = ValidationMode::INTERNAL_ERROR;
        m_last_result = BlockValidationResult::UNSET;
        m_last_reject_reason.clear();
    }

    void BlockChecked(Block block, BlockValidationStateView state) override
    {
        m_block_checked = true;
        m_last_mode = state.GetValidationMode();
        m_last_result = state.GetBlockValidationResult();
        m_last_reject_reason = state.GetRejectReason();

        if (m_expected_valid_block.has_value()) {
            auto ser_block{block.ToBytes()};
            check_equal(m_expected_valid_block.value(), ser_block);
        }

        auto mode{state.GetValidationMode()};
        switch (mode) {
        case ValidationMode::VALID: {
            std::cout << "Valid block" << std::endl;
            return;
        }
        case ValidationMode::INVALID: {
            std::cout << "Invalid block: ";
            auto result{state.GetBlockValidationResult()};
            switch (result) {
            case BlockValidationResult::UNSET:
                std::cout << "initial value. Block has not yet been rejected" << std::endl;
                break;
            case BlockValidationResult::HEADER_LOW_WORK:
                std::cout << "the block header may be on a too-little-work chain" << std::endl;
                break;
            case BlockValidationResult::CONSENSUS:
                std::cout << "invalid by consensus rules (excluding any below reasons)" << std::endl;
                break;
            case BlockValidationResult::CACHED_INVALID:
                std::cout << "this block was cached as being invalid and we didn't store the reason why" << std::endl;
                break;
            case BlockValidationResult::INVALID_HEADER:
                std::cout << "invalid proof of work or time too old" << std::endl;
                break;
            case BlockValidationResult::MUTATED:
                std::cout << "the block's data didn't match the data committed to by the PoW" << std::endl;
                break;
            case BlockValidationResult::MISSING_PREV:
                std::cout << "We don't have the previous block the checked one is built on" << std::endl;
                break;
            case BlockValidationResult::INVALID_PREV:
                std::cout << "A block this one builds on is invalid" << std::endl;
                break;
            case BlockValidationResult::TIME_FUTURE:
                std::cout << "block timestamp was > 2 hours in the future (or our clock is bad)" << std::endl;
                break;
            }
            return;
        }
        case ValidationMode::INTERNAL_ERROR: {
            std::cout << "Internal error" << std::endl;
            return;
        }
        }
    }

    void BlockConnected(Block block, BlockTreeEntry entry) override
    {
        std::cout << "Block connected." << std::endl;
    }

    void PowValidBlock(BlockTreeEntry entry, Block block) override
    {
        std::cout << "Block passed pow verification" << std::endl;
    }

    void BlockDisconnected(Block block, BlockTreeEntry entry) override
    {
        std::cout << "Block disconnected." << std::endl;
    }
};

void run_verify_test(
    const ScriptPubkey& spent_script_pubkey,
    const Transaction& spending_tx,
    const PrecomputedTransactionData* precomputed_txdata,
    int64_t amount,
    unsigned int input_index,
    bool taproot)
{
    auto status = ScriptVerifyStatus::OK;

    if (taproot) {
        BOOST_CHECK(spent_script_pubkey.Verify(
            amount,
            spending_tx,
            precomputed_txdata,
            input_index,
            ScriptVerificationFlags::ALL,
            status));
        BOOST_CHECK(status == ScriptVerifyStatus::OK);
    } else {
        BOOST_CHECK(!spent_script_pubkey.Verify(
            amount,
            spending_tx,
            precomputed_txdata,
            input_index,
            ScriptVerificationFlags::ALL,
            status));
        BOOST_CHECK(status == ScriptVerifyStatus::ERROR_SPENT_OUTPUTS_REQUIRED);
    }

    BOOST_CHECK(spent_script_pubkey.Verify(
        amount,
        spending_tx,
        precomputed_txdata,
        input_index,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    BOOST_CHECK(status == ScriptVerifyStatus::OK);

    BOOST_CHECK(spent_script_pubkey.Verify(
        0,
        spending_tx,
        precomputed_txdata,
        input_index,
        VERIFY_ALL_PRE_SEGWIT,
        status));
    BOOST_CHECK(status == ScriptVerifyStatus::OK);
}

template <typename T>
concept HasToBytes = requires(T t) {
    { t.ToBytes() } -> std::convertible_to<std::span<const std::byte>>;
};

template <typename T>
void CheckHandle(T object, T distinct_object)
{
    BOOST_CHECK(object.get() != nullptr);
    BOOST_CHECK(distinct_object.get() != nullptr);
    BOOST_CHECK(object.get() != distinct_object.get());

    if constexpr (HasToBytes<T>) {
        const auto object_bytes = object.ToBytes();
        const auto distinct_bytes = distinct_object.ToBytes();
        BOOST_CHECK(!std::ranges::equal(object_bytes, distinct_bytes));
    }

    // Copy constructor
    T object2(distinct_object);
    BOOST_CHECK_NE(distinct_object.get(), object2.get());
    if constexpr (HasToBytes<T>) {
        check_equal(distinct_object.ToBytes(), object2.ToBytes());
    }

    // Copy assignment
    T object3{distinct_object};
    object2 = object3;
    BOOST_CHECK_NE(object3.get(), object2.get());
    if constexpr (HasToBytes<T>) {
        check_equal(object3.ToBytes(), object2.ToBytes());
    }

    // Move constructor
    auto* original_ptr = object2.get();
    T object4{std::move(object2)};
    BOOST_CHECK_EQUAL(object4.get(), original_ptr);
    BOOST_CHECK_EQUAL(object2.get(), nullptr); // NOLINT(bugprone-use-after-move)
    if constexpr (HasToBytes<T>) {
        check_equal(object4.ToBytes(), object3.ToBytes());
    }

    // Move assignment
    original_ptr = object4.get();
    object2 = std::move(object4);
    BOOST_CHECK_EQUAL(object2.get(), original_ptr);
    BOOST_CHECK_EQUAL(object4.get(), nullptr); // NOLINT(bugprone-use-after-move)
    if constexpr (HasToBytes<T>) {
        check_equal(object2.ToBytes(), object3.ToBytes());
    }

    // Self move-assignment must not destroy the held resource.
    // Use a reference to avoid -Wself-move warnings.
    original_ptr = object2.get();
    auto& object2_ref = object2;
    object2 = std::move(object2_ref);
    BOOST_CHECK_EQUAL(object2.get(), original_ptr);
    if constexpr (HasToBytes<T>) {
        check_equal(object2.ToBytes(), object3.ToBytes());
    }
}

template <typename RangeType>
    requires std::ranges::random_access_range<RangeType>
void CheckRange(const RangeType& range, size_t expected_size)
{
    using value_type = std::ranges::range_value_t<RangeType>;

    BOOST_CHECK_EQUAL(range.size(), expected_size);
    BOOST_REQUIRE(range.size() > 0); // Some checks below assume a non-empty range
    BOOST_REQUIRE(!range.empty());

    BOOST_CHECK(range.begin() != range.end());
    BOOST_CHECK_EQUAL(std::distance(range.begin(), range.end()), static_cast<std::ptrdiff_t>(expected_size));
    BOOST_CHECK(range.cbegin() == range.begin());
    BOOST_CHECK(range.cend() == range.end());

    for (size_t i = 0; i < range.size(); ++i) {
        BOOST_CHECK_EQUAL(range[i].get(), (*(range.begin() + i)).get());
    }

    BOOST_CHECK_THROW(range.at(expected_size), std::out_of_range);

    BOOST_CHECK_EQUAL(range.front().get(), range[0].get());
    BOOST_CHECK_EQUAL(range.back().get(), range[expected_size - 1].get());

    auto it = range.begin();
    auto it_copy = it;
    ++it;
    BOOST_CHECK(it != it_copy);
    --it;
    BOOST_CHECK(it == it_copy);
    it = range.begin();
    auto old_it = it++;
    BOOST_CHECK(old_it == range.begin());
    BOOST_CHECK(it == range.begin() + 1);
    old_it = it--;
    BOOST_CHECK(old_it == range.begin() + 1);
    BOOST_CHECK(it == range.begin());

    it = range.begin();
    it += 2;
    BOOST_CHECK(it == range.begin() + 2);
    it -= 2;
    BOOST_CHECK(it == range.begin());

    BOOST_CHECK(range.begin() < range.end());
    BOOST_CHECK(range.begin() <= range.end());
    BOOST_CHECK(range.end() > range.begin());
    BOOST_CHECK(range.end() >= range.begin());
    BOOST_CHECK(range.begin() == range.begin());

    BOOST_CHECK_EQUAL(range.begin()[0].get(), range[0].get());

    size_t count = 0;
    for (auto rit = range.end(); rit != range.begin();) {
        --rit;
        ++count;
    }
    BOOST_CHECK_EQUAL(count, expected_size);

    std::vector<value_type> collected;
    for (const auto& elem : range) {
        collected.push_back(elem);
    }
    BOOST_CHECK_EQUAL(collected.size(), expected_size);

    BOOST_CHECK_EQUAL(std::ranges::size(range), expected_size);

    it = range.begin();
    auto it2 = 1 + it;
    BOOST_CHECK(it2 == it + 1);
}

struct ScriptTracer {
    struct Snapshot {
        ScriptTraceFrameKind m_kind;
        std::optional<int32_t> m_script_error;
        bool m_exec;
    };
    std::vector<Snapshot>& m_state;

    void ScriptTrace(const ScriptTraceFrameView& frame)
    {
        m_state.push_back({frame.Kind(), frame.GetScriptError(), frame.Exec()});
    }
};

BOOST_AUTO_TEST_CASE(btck_script_trace_tests)
{
    std::vector<ScriptTracer::Snapshot> states;
#ifndef ENABLE_SCRIPT_TRACE
    BOOST_CHECK_EXCEPTION(
        ScriptTraceSetCallback(std::make_unique<ScriptTracer>(states)),
        std::runtime_error,
        HasReason("Script Tracing is not available. Compile bitcoin kernel with ENABLE_SCRIPT_TRACE"));
    // Should be no-op
    ScriptTraceUnsetCallback();
#else
    ScriptTraceSetCallback(std::make_unique<ScriptTracer>(states));

    auto legacy_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")}};
    auto legacy_spending_tx{Transaction{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")}};
    auto status{ScriptVerifyStatus::OK};
    BOOST_CHECK(legacy_spent_script_pubkey.Verify(
        /*amount=*/0,
        /*tx_to=*/legacy_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*input_index=*/0,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    BOOST_CHECK(status == ScriptVerifyStatus::OK);

    const auto frame_count = states.size();
    ScriptTraceUnsetCallback();

    BOOST_CHECK(legacy_spent_script_pubkey.Verify(
        /*amount=*/0,
        /*tx_to=*/legacy_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*input_index=*/0,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    BOOST_CHECK_EQUAL(states.size(), frame_count);

    BOOST_REQUIRE_EQUAL(states.size(), 11);
    BOOST_CHECK(states[0].m_kind == ScriptTraceFrameKind::BEGIN);
    BOOST_CHECK(states[3].m_kind == ScriptTraceFrameKind::END);
    BOOST_CHECK(states[4].m_kind == ScriptTraceFrameKind::BEGIN);
    BOOST_CHECK(states[10].m_kind == ScriptTraceFrameKind::END);
    for (int i : {1, 2, 5, 6, 7, 8, 9}) {
        BOOST_CHECK(states[i].m_kind == ScriptTraceFrameKind::STEP);
    }
    BOOST_CHECK_EQUAL(states[3].m_script_error, 0);
    BOOST_CHECK_EQUAL(states[10].m_script_error, 0);

    ScriptTraceSetCallback(std::make_unique<ScriptTracer>(states));
    BOOST_CHECK(legacy_spent_script_pubkey.Verify(
        /*amount=*/0,
        /*tx_to=*/legacy_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*input_index=*/0,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    BOOST_CHECK_EQUAL(states.size(), 22);
    ScriptTraceUnsetCallback();

    // Checking a signet block invokes script evaluation without communicating an error code.
    states.clear();
    ChainParams signet_params{ChainType::SIGNET};
    Block signet_block{hex_string_to_byte_vec(
        "00000020f61eee3b63a380a477a063af32b2bbc97c9ff9f01f2c4225e973988108000000f575c83235984e7dc4afc1f30944c170462e84437ab6f2d52e16878a79e4678bd1914d5fae77031eccf4070001010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff025151feffffff0200f2052a010000001600149243f727dd5343293eb83174324019ec16c2630f0000000000000000776a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf94c4fecc7daa2490047304402205e423a8754336ca99dbe16509b877ef1bf98d008836c725005b3c787c41ebe46022047246e4467ad7cc7f1ad98662afcaf14c115e0095a227c7b05c5182591c23e7e01000120000000000000000000000000000000000000000000000000000000000000000000000000")};
    BlockValidationState validation_state;
    ScriptTraceSetCallback(std::make_unique<ScriptTracer>(states));
    const bool valid{signet_block.Check(signet_params.GetConsensusParams(), BlockCheckFlags::ALL, validation_state)};
    ScriptTraceUnsetCallback();
    BOOST_CHECK(valid);
    BOOST_REQUIRE(!states.empty());
    BOOST_CHECK(!states.back().m_script_error);

    ScriptPubkey script_pubkey{hex_string_to_byte_vec("00636451675168675168")};
    std::vector<bool> expected_exec{true, true, false, false, false, false, false, false, true, true};
    const Transaction exec_tx{hex_string_to_byte_vec("020000000100000000000000000000000000000000000000000000000000000000000000000000000000ffffffff0100000000000000000000000000")};
    states.clear();
    ScriptTraceSetCallback(std::make_unique<ScriptTracer>(states));
    BOOST_CHECK(script_pubkey.Verify(
        /*amount=*/0,
        /*tx_to=*/exec_tx,
        /*precomputed_txdata=*/nullptr,
        /*input_index=*/0,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    ScriptTraceUnsetCallback();
    std::vector<bool> exec;
    for (const auto& s : states) {
        if (s.m_kind == ScriptTraceFrameKind::STEP) exec.push_back(s.m_exec);
    }
    BOOST_CHECK_EQUAL_COLLECTIONS(exec.begin(), exec.end(), expected_exec.begin(), expected_exec.end());
#endif
}

BOOST_AUTO_TEST_CASE(btck_transaction_tests)
{
    auto tx_data{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")};
    auto tx{Transaction{tx_data}};
    auto tx_data_2{hex_string_to_byte_vec("02000000000101904f4ee5c87d20090b642f116e458cd6693292ad9ece23e72f15fb6c05b956210500000000fdffffff02e2010000000000002251200839a723933b56560487ec4d67dda58f09bae518ffa7e148313c5696ac837d9f10060000000000002251205826bcdae7abfb1c468204170eab00d887b61ab143464a4a09e1450bdc59a3340140f26e7af574e647355830772946356c27e7bbc773c5293688890f58983499581be84de40be7311a14e6d6422605df086620e75adae84ff06b75ce5894de5e994a00000000")};
    auto tx2{Transaction{tx_data_2}};
    CheckHandle(tx, tx2);

    BOOST_CHECK(!tx.IsCoinbase());
    BOOST_CHECK(!tx2.IsCoinbase());

    auto invalid_data = hex_string_to_byte_vec("012300");
    BOOST_CHECK_THROW(Transaction{invalid_data}, std::runtime_error);
    auto empty_data = hex_string_to_byte_vec("");
    BOOST_CHECK_THROW(Transaction{empty_data}, std::runtime_error);

    BOOST_CHECK_EQUAL(tx.CountOutputs(), 2);
    BOOST_CHECK_EQUAL(tx.CountInputs(), 1);
    BOOST_CHECK_EQUAL(tx.GetLocktime(), 510826);

    BOOST_CHECK_EQUAL(tx.GetVersion(), 2);
    for (const auto& [version_hex, version] : {std::pair{"00000000", 0u}, {"ffffffff", 0xffffffffu}}) {
        auto versioned_tx_data{tx_data};
        std::ranges::copy(hex_string_to_byte_vec(version_hex), versioned_tx_data.begin());
        BOOST_CHECK_EQUAL(Transaction{versioned_tx_data}.GetVersion(), version);
    }

    auto broken_tx_data{std::span<std::byte>{tx_data.begin(), tx_data.begin() + 10}};
    BOOST_CHECK_THROW(Transaction{broken_tx_data}, std::runtime_error);
    auto input{tx.GetInput(0)};
    BOOST_CHECK_EQUAL(input.GetSequence(), 0xfffffffe);
    auto output{tx.GetOutput(tx.CountOutputs() - 1)};
    BOOST_CHECK_EQUAL(output.Amount(), 42130042);
    auto script_pubkey{output.GetScriptPubkey()};
    {
        auto tx_new{Transaction{tx_data}};
        // This is safe, because we now use copy assignment
        TransactionOutput output = tx_new.GetOutput(tx_new.CountOutputs() - 1);
        ScriptPubkey script = output.GetScriptPubkey();

        TransactionOutputView output2 = tx_new.GetOutput(tx_new.CountOutputs() - 1);
        BOOST_CHECK_NE(output.get(), output2.get());
        BOOST_CHECK_EQUAL(output.Amount(), output2.Amount());
        TransactionOutput output3 = output2;
        BOOST_CHECK_NE(output3.get(), output2.get());
        BOOST_CHECK_EQUAL(output3.Amount(), output2.Amount());

        // Non-owned view
        ScriptPubkeyView script2 = output.GetScriptPubkey();
        BOOST_CHECK_NE(script.get(), script2.get());
        check_equal(script.ToBytes(), script2.ToBytes());

        // Non-owned to owned
        ScriptPubkey script3 = script2;
        BOOST_CHECK_NE(script3.get(), script2.get());
        check_equal(script3.ToBytes(), script2.ToBytes());
    }
    BOOST_CHECK_EQUAL(output.Amount(), 42130042);

    auto tx_roundtrip{Transaction{tx.ToBytes()}};
    check_equal(tx_roundtrip.ToBytes(), tx_data);

    // The following code is unsafe, but left here to show limitations of the
    // API, because we preserve the output view beyond the lifetime of the
    // transaction. The view type wrapper should make this clear to the user.
    // auto get_output = [&]() -> TransactionOutputView {
    //     auto tx{Transaction{tx_data}};
    //     return tx.GetOutput(0);
    // };
    // auto output_new = get_output();
    // BOOST_CHECK_EQUAL(output_new.Amount(), 20737411);

    int64_t total_amount{0};
    for (const auto output : tx.Outputs()) {
        total_amount += output.Amount();
    }
    BOOST_CHECK_EQUAL(total_amount, 62867453);

    auto amount = *(tx.Outputs() | std::ranges::views::filter([](const auto& output) {
                        return output.Amount() == 42130042;
                    }) |
                    std::views::transform([](const auto& output) {
                        return output.Amount();
                    })).begin();
    BOOST_REQUIRE(amount);
    BOOST_CHECK_EQUAL(amount, 42130042);

    CheckRange(tx.Outputs(), tx.CountOutputs());

    ScriptPubkey script_pubkey_roundtrip{script_pubkey.ToBytes()};
    check_equal(script_pubkey_roundtrip.ToBytes(), script_pubkey.ToBytes());
}

BOOST_AUTO_TEST_CASE(btck_transaction_id_tests)
{
    auto legacy_tx{Transaction{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")}};
    auto witness_tx{Transaction{hex_string_to_byte_vec("02000000000101904f4ee5c87d20090b642f116e458cd6693292ad9ece23e72f15fb6c05b956210500000000fdffffff02e2010000000000002251200839a723933b56560487ec4d67dda58f09bae518ffa7e148313c5696ac837d9f10060000000000002251205826bcdae7abfb1c468204170eab00d887b61ab143464a4a09e1450bdc59a3340140f26e7af574e647355830772946356c27e7bbc773c5293688890f58983499581be84de40be7311a14e6d6422605df086620e75adae84ff06b75ce5894de5e994a00000000")}};

    BOOST_CHECK(!legacy_tx.HasWitness());
    BOOST_CHECK(witness_tx.HasWitness());

    // Txid and Wtxid are distinct types and cannot be compared with each other.
    static_assert(!std::equality_comparable_with<TxidView, WtxidView>);
    static_assert(!std::equality_comparable_with<Txid, Wtxid>);

    // View equality on the same object and across objects.
    BOOST_CHECK(legacy_tx.Txid() == legacy_tx.Txid());
    BOOST_CHECK(legacy_tx.Wtxid() == legacy_tx.Wtxid());
    BOOST_CHECK(legacy_tx.Txid() != witness_tx.Txid());
    BOOST_CHECK(legacy_tx.Wtxid() != witness_tx.Wtxid());

    // Owned handles created from views compare equal to their copies.
    Txid owned_txid{legacy_tx.Txid()};
    Txid owned_txid_copy{owned_txid}; // NOLINT(performance-unnecessary-copy-initialization)
    BOOST_CHECK(owned_txid == owned_txid_copy);
    BOOST_CHECK(owned_txid != Txid{witness_tx.Txid()});
    CheckHandle(owned_txid, Txid{witness_tx.Txid()});

    Wtxid owned_wtxid{legacy_tx.Wtxid()};
    Wtxid owned_wtxid_copy{owned_wtxid}; // NOLINT(performance-unnecessary-copy-initialization)
    BOOST_CHECK(owned_wtxid == owned_wtxid_copy);
    BOOST_CHECK(owned_wtxid != Wtxid{witness_tx.Wtxid()});
    CheckHandle(owned_wtxid, Wtxid{witness_tx.Wtxid()});

    // Without witness data, the wtxid equals the txid; with witness data, it differs.
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(legacy_tx.Txid().ToBytes()), "aca326a724eda9a461c10a876534ecd5ae7b27f10f26c3862fb996f80ea2d45d");
    check_equal(legacy_tx.Txid().ToBytes(), legacy_tx.Wtxid().ToBytes());

    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(witness_tx.Txid().ToBytes()), "9d04c6435f39a114f26b5807e92117b388f15c54c2afe7e62c96757f18cec891");
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(witness_tx.Wtxid().ToBytes()), "c5cd58b8eb3dda755eb99c89c4bcb7409e4074c8942c263e3d6d09011984a210");
    BOOST_CHECK(!std::ranges::equal(witness_tx.Txid().ToBytes(), witness_tx.Wtxid().ToBytes()));
}

BOOST_AUTO_TEST_CASE(btck_script_pubkey)
{
    auto script_data{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")};
    std::vector<std::byte> script_data_2 = script_data;
    script_data_2.push_back(std::byte{0x51});
    ScriptPubkey script{script_data};
    ScriptPubkey script2{script_data_2};
    CheckHandle(script, script2);

    std::span<std::byte> empty_data{};
    ScriptPubkey empty_script{empty_data};
    CheckHandle(script, empty_script);
}

BOOST_AUTO_TEST_CASE(btck_transaction_output)
{
    ScriptPubkey script{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")};
    TransactionOutput output{script, 1};
    TransactionOutput output2{script, 2};
    CheckHandle(output, output2);
}

BOOST_AUTO_TEST_CASE(btck_coin)
{
    ScriptPubkey script{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")};
    TransactionOutput output{script, 1};

    BOOST_CHECK_EXCEPTION((Coin{output, std::numeric_limits<uint32_t>::max(), false}), std::runtime_error, HasReason{"failed to instantiate btck object"});
    Coin coin{output, 0, false};
    Coin coin2{output, 1, true};
    CheckHandle(coin, coin2);

    BOOST_CHECK(!coin.IsCoinbase());
    BOOST_CHECK_EQUAL(coin.GetConfirmationHeight(), 0);
    BOOST_CHECK(coin2.IsCoinbase());
    BOOST_CHECK_EQUAL(coin2.GetConfirmationHeight(), 1);
}

BOOST_AUTO_TEST_CASE(btck_transaction_input)
{
    Transaction tx{hex_string_to_byte_vec("020000000248c03e66fd371c7033196ce24298628e59ebefa00363026044e0f35e0325a65d000000006a473044022004893432347f39beaa280e99da595681ddb20fc45010176897e6e055d716dbfa022040a9e46648a5d10c33ef7cee5e6cf4b56bd513eae3ae044f0039824b02d0f44c012102982331a52822fd9b62e9b5d120da1d248558fac3da3a3c51cd7d9c8ad3da760efeffffffb856678c6e4c3c84e39e2ca818807049d6fba274b42af3c6d3f9d4b6513212d2000000006a473044022068bcedc7fe39c9f21ad318df2c2da62c2dc9522a89c28c8420ff9d03d2e6bf7b0220132afd752754e5cb1ea2fd0ed6a38ec666781e34b0e93dc9a08f2457842cf5660121033aeb9c079ea3e08ea03556182ab520ce5c22e6b0cb95cee6435ee17144d860cdfeffffff0260d50b00000000001976a914363cc8d55ea8d0500de728ef6d63804ddddbdc9888ac67040f00000000001976a914c303bdc5064bf9c9a8b507b5496bd0987285707988ac6acb0700")};
    TransactionInput input_0 = tx.GetInput(0);
    TransactionInput input_1 = tx.GetInput(1);
    CheckHandle(input_0, input_1);
    CheckRange(tx.Inputs(), tx.CountInputs());
    OutPoint point_0 = input_0.OutPoint();
    OutPoint point_1 = input_1.OutPoint();
    CheckHandle(point_0, point_1);
    BOOST_CHECK(point_0 != point_1);
    OutPoint max_index_point{point_0.Txid(), std::numeric_limits<uint32_t>::max()};
    BOOST_CHECK_EQUAL(max_index_point.index(), std::numeric_limits<uint32_t>::max());
    OutPoint point{point_0.Txid(), point_0.index()};
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(point.Txid().ToBytes()), byte_span_to_hex_string_reversed(point_0.Txid().ToBytes()));
    BOOST_CHECK(point == point_0);

    WitnessStackView ws_0 = input_0.GetWitnessStack();
    BOOST_CHECK_EQUAL(ws_0.CountItems(), 0);
    BOOST_CHECK(ws_0.Items().empty());

    // P2PKH: DER sig + compressed pubkey push.
    BOOST_CHECK(input_0.GetScriptSig() == hex_string_to_byte_vec("473044022004893432347f39beaa280e99da595681ddb20fc45010176897e6e055d716dbfa022040a9e46648a5d10c33ef7cee5e6cf4b56bd513eae3ae044f0039824b02d0f44c012102982331a52822fd9b62e9b5d120da1d248558fac3da3a3c51cd7d9c8ad3da760e"));
    BOOST_CHECK(input_1.GetScriptSig() == hex_string_to_byte_vec("473044022068bcedc7fe39c9f21ad318df2c2da62c2dc9522a89c28c8420ff9d03d2e6bf7b0220132afd752754e5cb1ea2fd0ed6a38ec666781e34b0e93dc9a08f2457842cf5660121033aeb9c079ea3e08ea03556182ab520ce5c22e6b0cb95cee6435ee17144d860cd"));

    // P2WSH input: OP_0, sig, sig, redeem_script (0, 71, 71, 105 bytes); no scriptSig.
    Transaction segwit_tx{hex_string_to_byte_vec("010000000001011f97548fbbe7a0db7588a66e18d803d0089315aa7d4cc28360b6ec50ef36718a0100000000ffffffff02df1776000000000017a9146c002a686959067f4866b8fb493ad7970290ab728757d29f0000000000220020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d04004730440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc014730440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd4355016952210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae00000000")};
    TransactionInputView segwit_input = segwit_tx.GetInput(0);
    WitnessStackView ws = segwit_input.GetWitnessStack();
    BOOST_CHECK_EQUAL(ws.CountItems(), 4);
    BOOST_CHECK(ws.GetItem(0).empty());
    BOOST_CHECK(ws.GetItem(1) == hex_string_to_byte_vec("30440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc01"));
    BOOST_CHECK(ws.GetItem(2) == hex_string_to_byte_vec("30440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd435501"));
    BOOST_CHECK(ws.GetItem(3) == hex_string_to_byte_vec("52210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae"));
    auto items = ws.Items();
    BOOST_CHECK_EQUAL(items.size(), 4);
    for (size_t i = 0; i < items.size(); ++i) {
        BOOST_CHECK(items[i] == ws.GetItem(i));
    }
    WitnessStack owned_ws_0{ws_0};
    WitnessStack owned_ws{ws};
    CheckHandle(owned_ws_0, owned_ws);
    BOOST_CHECK(segwit_input.GetScriptSig().empty());
}

BOOST_AUTO_TEST_CASE(btck_precomputed_txdata) {
    auto tx_data{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")};
    auto tx{Transaction{tx_data}};
    auto tx_data_2{hex_string_to_byte_vec("02000000000101904f4ee5c87d20090b642f116e458cd6693292ad9ece23e72f15fb6c05b956210500000000fdffffff02e2010000000000002251200839a723933b56560487ec4d67dda58f09bae518ffa7e148313c5696ac837d9f10060000000000002251205826bcdae7abfb1c468204170eab00d887b61ab143464a4a09e1450bdc59a3340140f26e7af574e647355830772946356c27e7bbc773c5293688890f58983499581be84de40be7311a14e6d6422605df086620e75adae84ff06b75ce5894de5e994a00000000")};
    auto tx2{Transaction{tx_data_2}};
    auto precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/tx,
        /*spent_outputs=*/{},
    }};
    auto precomputed_txdata_2{PrecomputedTransactionData{
        /*tx_to=*/tx2,
        /*spent_outputs=*/{},
    }};
    CheckHandle(precomputed_txdata, precomputed_txdata_2);
}

BOOST_AUTO_TEST_CASE(btck_script_verify_tests)
{
    // Legacy transaction aca326a724eda9a461c10a876534ecd5ae7b27f10f26c3862fb996f80ea2d45d
    auto legacy_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")}};
    auto legacy_spending_tx{Transaction{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")}};
    run_verify_test(
        /*spent_script_pubkey=*/legacy_spent_script_pubkey,
        /*spending_tx=*/legacy_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*amount=*/0,
        /*input_index=*/0,
        /*taproot=*/false);

    // Legacy transaction aca326a724eda9a461c10a876534ecd5ae7b27f10f26c3862fb996f80ea2d45d with precomputed_txdata
    auto legacy_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/legacy_spending_tx,
        /*spent_outputs=*/{},
    }};
    run_verify_test(
        /*spent_script_pubkey=*/legacy_spent_script_pubkey,
        /*spending_tx=*/legacy_spending_tx,
        /*precomputed_txdata=*/&legacy_precomputed_txdata,
        /*amount=*/0,
        /*input_index=*/0,
        /*taproot=*/false);

    // Segwit transaction 1a3e89644985fbbb41e0dcfe176739813542b5937003c46a07de1e3ee7a4a7f3
    auto segwit_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("0020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d")}};
    auto segwit_spending_tx{Transaction{hex_string_to_byte_vec("010000000001011f97548fbbe7a0db7588a66e18d803d0089315aa7d4cc28360b6ec50ef36718a0100000000ffffffff02df1776000000000017a9146c002a686959067f4866b8fb493ad7970290ab728757d29f0000000000220020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d04004730440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc014730440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd4355016952210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae00000000")}};
    run_verify_test(
        /*spent_script_pubkey=*/segwit_spent_script_pubkey,
        /*spending_tx=*/segwit_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*amount=*/18393430,
        /*input_index=*/0,
        /*taproot=*/false);

    // Segwit transaction 1a3e89644985fbbb41e0dcfe176739813542b5937003c46a07de1e3ee7a4a7f3 with precomputed_txdata
    auto segwit_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/segwit_spending_tx,
        /*spent_outputs=*/{},
    }};
    run_verify_test(
        /*spent_script_pubkey=*/segwit_spent_script_pubkey,
        /*spending_tx=*/segwit_spending_tx,
        /*precomputed_txdata=*/&segwit_precomputed_txdata,
        /*amount=*/18393430,
        /*input_index=*/0,
        /*taproot=*/false);

    // Taproot transaction 33e794d097969002ee05d336686fc03c9e15a597c1b9827669460fac98799036
    auto taproot_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("5120339ce7e165e67d93adb3fef88a6d4beed33f01fa876f05a225242b82a631abc0")}};
    auto taproot_spending_tx{Transaction{hex_string_to_byte_vec("01000000000101d1f1c1f8cdf6759167b90f52c9ad358a369f95284e841d7a2536cef31c0549580100000000fdffffff020000000000000000316a2f49206c696b65205363686e6f7272207369677320616e6420492063616e6e6f74206c69652e204062697462756734329e06010000000000225120a37c3903c8d0db6512e2b40b0dffa05e5a3ab73603ce8c9c4b7771e5412328f90140a60c383f71bac0ec919b1d7dbc3eb72dd56e7aa99583615564f9f99b8ae4e837b758773a5b2e4c51348854c8389f008e05029db7f464a5ff2e01d5e6e626174affd30a00")}};
    std::vector<TransactionOutput> taproot_spent_outputs;
    taproot_spent_outputs.emplace_back(taproot_spent_script_pubkey, 88480);
    auto taproot_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/taproot_spending_tx,
        /*spent_outputs=*/taproot_spent_outputs,
    }};
    run_verify_test(
        /*spent_script_pubkey=*/taproot_spent_script_pubkey,
        /*spending_tx=*/taproot_spending_tx,
        /*precomputed_txdata=*/&taproot_precomputed_txdata,
        /*amount=*/88480,
        /*input_index=*/0,
        /*taproot=*/true);

    // Two-input taproot transaction e8e8320f40c31ed511570e9cdf1d241f8ec9a5cc392e6105240ac8dbea2098de
    auto taproot2_spent_script_pubkey0{ScriptPubkey{hex_string_to_byte_vec("5120b7da80f57e36930b0515eb09293e25858d13e6b91fee6184943f5a584cb4248e")}};
    auto taproot2_spent_script_pubkey1{ScriptPubkey{hex_string_to_byte_vec("5120ab78e077d062e7b8acd7063668b4db5355a1b5d5fd2a46a8e98e62e5e63fab77")}};
    auto taproot2_spending_tx{Transaction{hex_string_to_byte_vec("02000000000102c0f01ead18750892c84b1d4f595149ad38f16847df1fbf490e235b3b78c1f98a0100000000ffffffff456764a19c2682bf5b1567119f06a421849ad1664cf42b5ef95b69d6e2159e9d0000000000ffffffff022202000000000000225120b6c0c2a8ee25a2ae0322ab7f1a06f01746f81f6b90d179c3c2a51a356e6188f1d70e020000000000225120b7da80f57e36930b0515eb09293e25858d13e6b91fee6184943f5a584cb4248e0141933fdc49eb1af1f08ed1e9cf5559259309a8acd25ff1e6999b6955124438aef4fceaa4e6a5f85286631e24837329563595bc3cf4b31e1c687442abb01c4206818101401c9620faf1e8c84187762ad14d04ae3857f59a2f03f1dcbb99290e16dfc572a63b4ea435780a5787af59beb5742fd71cda8a95381517a1ff14b4c67996c4bf8100000000")}};
    std::vector<TransactionOutput> taproot2_spent_outputs;
    taproot2_spent_outputs.emplace_back(taproot2_spent_script_pubkey0, 546);
    taproot2_spent_outputs.emplace_back(taproot2_spent_script_pubkey1, 135125);
    auto taproot2_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/taproot2_spending_tx,
        /*spent_outputs=*/taproot2_spent_outputs,
    }};
    run_verify_test(
        /*spent_script_pubkey=*/taproot2_spent_script_pubkey0,
        /*spending_tx=*/taproot2_spending_tx,
        /*precomputed_txdata=*/&taproot2_precomputed_txdata,
        /*amount=*/546,
        /*input_index=*/0,
        /*taproot=*/true);
    run_verify_test(
        /*spent_script_pubkey=*/taproot2_spent_script_pubkey1,
        /*spending_tx=*/taproot2_spending_tx,
        /*precomputed_txdata=*/&taproot2_precomputed_txdata,
        /*amount=*/135125,
        /*input_index=*/1,
        /*taproot=*/true);
}

//! Counts delivered entries per message, and its own destruction, which the kernel triggers through
//! the user_data_destroy_callback when the connection is destroyed.
class CountingLog
{
    std::map<std::string, int>& m_messages;
    int& m_destroyed;

public:
    CountingLog(std::map<std::string, int>& messages, int& destroyed)
        : m_messages{messages}, m_destroyed{destroyed} {}
    ~CountingLog() { ++m_destroyed; }

    void LogMessage(const LogEntry& entry) { ++m_messages[std::string{entry.Message()}]; }
};

//! Error logged by LogContextError.
const std::string EMPTY_DIR_ERROR{"Failed to create chainstate manager options: dir must be non-null and non-empty"};

//! Make the context log EMPTY_DIR_ERROR, by creating chainstate manager options with an empty data
//! directory.
void LogContextError(const Context& context)
{
    BOOST_CHECK(!btck_chainstate_manager_options_create(context.get(), "", 0));
}

//! Tip logging is per-context (SetLogger), not a process-wide KernelLogger fan-out. Hang tests from
//! #36768 used ChainParams{challenge} LogInfo, which has a null logger here and never reaches the
//! callback (concurrency then waits forever). Drive entries with LogContextError on a bound context.
//!
//! Caller keeps `logger` alive for the Context lifetime: declare Logger before any Context that
//! uses it so ~Context runs AddUse(-1) before ~LogConnection (which asserts m_uses == 0). No
//! ChainMan here. A failed ChainMan leaves g_validation_mutex_owner set and poisons later
//! chainman tests.
template <Log T>
Context ContextWithLogger(Logger<T>& logger)
{
    ContextOptions options{};
    options.SetLogger(logger);
    return Context{options};
}

//! One-shot: bind, log EMPTY_DIR_ERROR, drop context.
template <Log T>
void LogWith(Logger<T>& logger)
{
    LogContextError(ContextWithLogger(logger));
}

//! This test is focused on the public kernel logging interface, to the extent it is testable.
BOOST_AUTO_TEST_CASE(logging_connection_tests)
{
    std::map<std::string, int> messages_1;
    std::map<std::string, int> messages_2;
    std::map<std::string, int> messages_unused;
    int destroyed{0};

    {
        Logger logger_1{std::make_unique<CountingLog>(messages_1, destroyed)};
        Logger logger_2{std::make_unique<CountingLog>(messages_2, destroyed)};
        Logger logger_unused{std::make_unique<CountingLog>(messages_unused, destroyed)};
        Context context_1{ContextWithLogger(logger_1)};
        Context context_2{ContextWithLogger(logger_2)};
        Context context_no_logger{};

        // Each context's entries reach only its own connection.
        LogContextError(context_1);
        BOOST_CHECK_EQUAL(messages_1[EMPTY_DIR_ERROR], 1);
        BOOST_CHECK(messages_2.empty());
        LogContextError(context_2);
        BOOST_CHECK_EQUAL(messages_1[EMPTY_DIR_ERROR], 1);
        BOOST_CHECK_EQUAL(messages_2[EMPTY_DIR_ERROR], 1);

        // Entries from a context without a logging connection are not delivered anywhere, and a
        // connection that is not set on any context receives nothing.
        LogContextError(context_no_logger);
        BOOST_CHECK_EQUAL(messages_1[EMPTY_DIR_ERROR], 1);
        BOOST_CHECK_EQUAL(messages_2[EMPTY_DIR_ERROR], 1);
        BOOST_CHECK(messages_unused.empty());
        BOOST_CHECK_EQUAL(destroyed, 0);
    }
    // Each connection's user_data is destroyed exactly once.
    BOOST_CHECK_EQUAL(destroyed, 3);
    destroyed = 0;

    {
        // Context options can be destroyed before the contexts created with them. The connection has
        // to outlive both (destroying it earlier aborts, which is not tested here).
        std::map<std::string, int> messages;
        Logger logger{std::make_unique<CountingLog>(messages, destroyed)};
        auto options{std::make_unique<ContextOptions>()};
        options->SetLogger(logger);
        Context context{*options};
        options.reset();
        LogContextError(context);
        BOOST_CHECK_EQUAL(messages[EMPTY_DIR_ERROR], 1);
    }
    BOOST_CHECK_EQUAL(destroyed, 1);
}

//! Counts delivered entries, and runs an action from inside the first invocation.
class ActionLog
{
    std::function<void()> m_action;
    std::atomic<int>& m_entries;

public:
    ActionLog(std::function<void()> action, std::atomic<int>& entries) : m_action{std::move(action)}, m_entries{entries} {}

    void LogMessage(const LogEntry&)
    {
        if (m_entries++ == 0) m_action();
    }
};

//! A callback can log, and destroy kernel objects that log, from inside itself. Before callbacks ran
//! without the logger mutex held, this deadlocked: an entry logged from inside the callback waited
//! for the mutex its own thread held. A garbage collector running finalizers inside the callback can
//! do this, see https://github.com/bitcoin/bitcoin/pull/34775#issuecomment-6278257737.
BOOST_AUTO_TEST_CASE(logging_callback_reentry_tests)
{
    std::atomic<int> entries{0};
    std::optional<Context> context;
    Logger logger{std::make_unique<ActionLog>([&] {
        // Nested log on the same connection, then destroy the context from inside the callback.
        LogContextError(*context);
        context.reset();
    }, entries)};
    context.emplace(ContextWithLogger(logger));
    LogContextError(*context);
    BOOST_CHECK(!context);
    BOOST_CHECK_GE(entries, 2);
}

//! A callback can destroy a different connection from inside itself.
BOOST_AUTO_TEST_CASE(logging_callback_destroy_other_tests)
{
    std::map<std::string, int> messages;
    int destroyed{0};
    std::optional<Logger<CountingLog>> other;
    std::atomic<int> entries{0};
    Logger logger{std::make_unique<ActionLog>([&] { other.reset(); }, entries)};
    other.emplace(std::make_unique<CountingLog>(messages, destroyed));
    LogWith(logger);
    BOOST_CHECK_EQUAL(entries, 1);
    BOOST_CHECK_EQUAL(destroyed, 1);
}

//! Counts invocations of LogMessage(), and blocks each one until released, so that a test controls
//! when invocations return.
class BlockingLog
{
    std::atomic<int>& m_entered;
    std::atomic<bool>& m_released;
    std::atomic<bool>& m_destroyed;

public:
    BlockingLog(std::atomic<int>& entered, std::atomic<bool>& released, std::atomic<bool>& destroyed)
        : m_entered{entered}, m_released{released}, m_destroyed{destroyed} {}
    ~BlockingLog() { m_destroyed = true; }

    void LogMessage(const LogEntry&)
    {
        ++m_entered;
        m_entered.notify_all();
        m_released.wait(false);
    }
};

//! Invocations from different threads run at the same time, and destroying the connection waits for
//! them to return before it destroys user_data.
BOOST_AUTO_TEST_CASE(logging_callback_concurrency_tests)
{
    std::atomic<int> entered{0};
    std::atomic<bool> released{false};
    std::atomic<bool> destroyed{false};
    std::optional<Logger<BlockingLog>> logger;
    std::optional<Context> context;
    logger.emplace(std::make_unique<BlockingLog>(entered, released, destroyed));
    context.emplace(ContextWithLogger(*logger));

    std::thread log_1{[&] { LogContextError(*context); }};
    std::thread log_2{[&] { LogContextError(*context); }};
    for (int n; (n = entered) < 2;) {
        entered.wait(n);
    }

    // Drop the context before the connection (m_uses). In-flight callbacks keep user_data alive.
    context.reset();
    std::thread destroyer{[&] { logger.reset(); }};
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    BOOST_CHECK(!destroyed);

    released = true;
    released.notify_all();
    log_1.join();
    log_2.join();
    destroyer.join();
    BOOST_CHECK(destroyed);
}

BOOST_AUTO_TEST_CASE(btck_chainparams_tests)
{
    ChainParams params_signet{ChainType::SIGNET};
    ChainParams params_signet_challenge{hex_string_to_byte_vec("51")};
    CheckHandle(params_signet, params_signet_challenge);
}

BOOST_AUTO_TEST_CASE(btck_context_tests)
{
    { // test default context
        Context context{};
        Context context2{};
        CheckHandle(context, context2);
    }

    { // test with context options, but not options set
        ContextOptions options{};
        Context context{options};
    }

    { // test with context options
        ContextOptions options{};
        ChainParams params{ChainType::MAINNET};
        ChainParams regtest_params{ChainType::REGTEST};
        CheckHandle(params, regtest_params);
        options.SetChainParams(params);
        options.SetNotifications(std::make_shared<TestKernelNotifications>());
        Context context{options};
    }
}

// Same NotificationInterfaceCallbacks with user_data_destroy set on two
// context options must destroy user_data once.
BOOST_AUTO_TEST_CASE(btck_notification_callbacks_shared_options_destroy_once)
{
    int destroyed{0};
    btck_NotificationInterfaceCallbacks* notifications{btck_notification_interface_callbacks_create(
        &destroyed, +[](void* user_data) { ++*static_cast<int*>(user_data); })};

    btck_ContextOptions* opts_a{btck_context_options_create()};
    btck_ContextOptions* opts_b{btck_context_options_create()};
    btck_context_options_set_notifications(opts_a, notifications);
    btck_context_options_set_notifications(opts_b, notifications);
    btck_notification_interface_callbacks_destroy(notifications);
    btck_context_options_destroy(opts_a);
    btck_context_options_destroy(opts_b);

    BOOST_CHECK_EQUAL(destroyed, 1);
}

// Same ValidationInterfaceCallbacks with user_data_destroy set on two
// context options must destroy user_data once.
BOOST_AUTO_TEST_CASE(btck_validation_callbacks_shared_options_destroy_once)
{
    int destroyed{0};
    btck_ValidationInterfaceCallbacks* validation{btck_validation_interface_callbacks_create(
        &destroyed, +[](void* user_data) { ++*static_cast<int*>(user_data); })};

    btck_ContextOptions* opts_a{btck_context_options_create()};
    btck_ContextOptions* opts_b{btck_context_options_create()};
    btck_context_options_set_validation_interface(opts_a, validation);
    btck_context_options_set_validation_interface(opts_b, validation);
    btck_validation_interface_callbacks_destroy(validation);
    btck_context_options_destroy(opts_a);
    btck_context_options_destroy(opts_b);

    BOOST_CHECK_EQUAL(destroyed, 1);
}

BOOST_AUTO_TEST_CASE(btck_block_header_tests)
{
    // Block header format: version(4) + prev_hash(32) + merkle_root(32) + timestamp(4) + bits(4) + nonce(4) = 80 bytes
    BlockHeader header_0{hex_string_to_byte_vec("00e07a26beaaeee2e71d7eb19279545edbaf15de0999983626ec00000000000000000000579cf78b65229bfb93f4a11463af2eaa5ad91780f27f5d147a423bea5f7e4cdf2a47e268b4dd01173a9662ee")};
    auto merkle_root_0{header_0.MerkleRoot()};
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(header_0.Hash().ToBytes()), "00000000000000000000325c7e14a4ee3b4fcb2343089a839287308a0ddbee4f");
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(merkle_root_0), "df4c7e5fea3b427a145d7ff28017d95aaa2eaf6314a1f493fb9b22658bf79c57");
    BlockHeader header_1{hex_string_to_byte_vec("00c00020e7cb7b4de21d26d55bd384017b8bb9333ac3b2b55bed00000000000000000000d91b4484f801b99f03d36b9d26cfa83420b67f81da12d7e6c1e7f364e743c5ba9946e268b4dd011799c8533d")};
    CheckHandle(header_0, header_1);

    // Test all header field accessors using mainnet block 1
    auto mainnet_block_1_header = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299");
    BlockHeader header{mainnet_block_1_header};
    BOOST_CHECK_EQUAL(header.Version(), 1);
    BOOST_CHECK_EQUAL(header.Timestamp(), 1231469665);
    BOOST_CHECK_EQUAL(header.Bits(), 0x1d00ffff);
    BOOST_CHECK_EQUAL(header.Nonce(), 2573394689);
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(header.Hash().ToBytes()), "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");
    auto prev_hash = header.PrevHash();
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(prev_hash.ToBytes()), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    auto merkle_root = header.MerkleRoot();
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(merkle_root), "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098");

    // Test round-trip serialization of block header
    auto header_roundtrip{BlockHeader{header.ToBytes()}};
    check_equal(header_roundtrip.ToBytes(), mainnet_block_1_header);

    auto raw_block = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000");
    Block block{raw_block};
    BlockHeader block_header{block.GetHeader()};
    BOOST_CHECK_EQUAL(block_header.Version(), 1);
    BOOST_CHECK_EQUAL(block_header.Timestamp(), 1231469665);
    BOOST_CHECK_EQUAL(block_header.Bits(), 0x1d00ffff);
    BOOST_CHECK_EQUAL(block_header.Nonce(), 2573394689);
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(block_header.Hash().ToBytes()), "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");

    // Verify header from block serializes to first 80 bytes of raw block
    auto block_header_bytes = block_header.ToBytes();
    BOOST_CHECK_EQUAL(block_header_bytes.size(), 80);
    check_equal(block_header_bytes, std::span<const std::byte>(raw_block.data(), 80));
}

BOOST_AUTO_TEST_CASE(btck_block)
{
    Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Block block_100{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[100])};
    CheckHandle(block, block_100);
    Block block_tx{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[205])};
    CheckRange(block_tx.Transactions(), block_tx.CountTransactions());
    auto transactions{block_tx.Transactions()};
    auto transactions_copy{transactions};
    BOOST_CHECK(transactions.begin() == transactions_copy.begin());
    BOOST_CHECK(transactions.begin() == block_tx.Transactions().begin());
    auto transaction_it{transactions.begin()};
    BOOST_CHECK((*transaction_it).Txid() == block_tx.GetTransaction(0).Txid());
    auto invalid_data = hex_string_to_byte_vec("012300");
    BOOST_CHECK_THROW(Block{invalid_data}, std::runtime_error);
    auto empty_data = hex_string_to_byte_vec("");
    BOOST_CHECK_THROW(Block{empty_data}, std::runtime_error);
}

Context create_context(std::shared_ptr<TestKernelNotifications> notifications, ChainType chain_type, std::shared_ptr<TestValidationInterface> validation_interface = nullptr)
{
    ContextOptions options{};
    ChainParams params{chain_type};
    options.SetChainParams(params);
    options.SetNotifications(notifications);
    if (validation_interface) {
        options.SetValidationInterface(validation_interface);
    }
    auto context{Context{options}};
    return context;
}

BOOST_AUTO_TEST_CASE(btck_chainman_tests)
{
    Logger logger{std::make_unique<TestLog>()};
    auto test_directory{TestDirectory{"chainman_test_bitcoin_kernel"}};

    { // test with default context
        Context context{};
        BlockManager blockman{BlockManagerOptions{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")}};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};
        ChainMan chainman{context, chainman_opts, blockman};
    }

    { // test with default context options
        ContextOptions options{};
        Context context{options};
        BlockManager blockman{BlockManagerOptions{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")}};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};
        ChainMan chainman{context, chainman_opts, blockman};
    }
    { // null or empty data_directory or blocks_directory are not allowed
        Context context{};
        auto valid_dir{PathToString(test_directory.m_directory)};
        std::vector<std::pair<std::string_view, std::string_view>> illegal_cases{
            {"", valid_dir},
            {valid_dir, {nullptr, 0}},
            {"", ""},
            {{nullptr, 0}, {nullptr, 0}},
        };
        for (auto& [data_dir, blocks_dir] : illegal_cases) {
            BOOST_CHECK_THROW(BlockManagerOptions(context, data_dir, blocks_dir),
                              std::runtime_error);
        };
        BOOST_CHECK_THROW(ChainstateManagerOptions(context, ""), std::runtime_error);
        BOOST_CHECK_THROW(ChainstateManagerOptions(context, {nullptr, 0}), std::runtime_error);
    }
    {
        Context context{};
        BlockManager blockman{BlockManagerOptions{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")}};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};
        chainman_opts.SetAssumeValid(std::nullopt);
        ChainMan chainman{context, chainman_opts, blockman};
    }
    {
        Context context{};
        BlockManager blockman{BlockManagerOptions{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")}};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};
        std::array<std::byte, 32> test_hash;
        for (int i = 0; i < 32; ++i) {
            test_hash[i] = static_cast<std::byte>(i);
        }
        chainman_opts.SetAssumeValid(BlockHash{test_hash});
        ChainMan chainman{context, chainman_opts, blockman};
    }

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};

    BlockManagerOptions blockman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
    ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};
    chainman_opts.SetWorkerThreads(4);
    BOOST_CHECK(!chainman_opts.SetDatabaseCacheBytes(4_MiB - 1));
    if constexpr (sizeof(void*) == 4) BOOST_CHECK(!chainman_opts.SetDatabaseCacheBytes(2_GiB));
    BOOST_CHECK(chainman_opts.SetDatabaseCacheBytes(4_MiB));

    { // the block manager must use the same context as the chainstate manager options
        Context other_context{};
        BlockManager blockman{BlockManagerOptions{other_context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")}};
        BOOST_CHECK_THROW(ChainMan(context, chainman_opts, blockman), std::runtime_error);
    }

    BlockManager blockman{blockman_opts};
    ChainMan chainman{context, chainman_opts, blockman};
    // A block manager can only be passed to one chainstate manager
    BOOST_CHECK_THROW(ChainMan(context, chainman_opts, blockman), std::runtime_error);
    // Pruning is not enabled
    BOOST_CHECK(!blockman.PruneUpToHeight(1, nullptr));
    BOOST_CHECK(!blockman.PruneToTarget(0, nullptr));
}

BlockManager create_block_manager(TestDirectory& test_directory,
                                  bool reindex,
                                  Context& context)
{
    BlockManagerOptions blockman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};

    if (reindex) {
        blockman_opts.UpdateWipeBlockTreeDb(reindex);
    }

    return BlockManager{blockman_opts};
}

std::unique_ptr<ChainMan> create_chainman(TestDirectory& test_directory,
                                          bool wipe_chainstate,
                                          bool chainstate_db_in_memory,
                                          Context& context,
                                          BlockManager& block_manager)
{
    ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory)};

    if (wipe_chainstate) {
        chainman_opts.UpdateWipeChainstateDb(wipe_chainstate);
    }
    if (chainstate_db_in_memory) {
        chainman_opts.UpdateChainstateDbInMemory(chainstate_db_in_memory);
    }

    auto chainman{std::make_unique<ChainMan>(context, chainman_opts, block_manager)};
    return chainman;
}

void chainman_reindex_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/true, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};

    std::vector<std::string> import_files;
    BOOST_CHECK(chainman->ImportBlocks(import_files));

    // Sanity check some block retrievals
    auto chain{chainman->GetChain()};
    BOOST_CHECK_THROW(chain.GetByHeight(1000), std::runtime_error);
    auto genesis_index{chain.Entries().front()};
    BOOST_CHECK(!genesis_index.GetPrevious());
    auto genesis_block_raw{blockman.ReadBlock(genesis_index).value().ToBytes()};
    auto first_index{chain.GetByHeight(0)};
    auto first_block_raw{blockman.ReadBlock(genesis_index).value().ToBytes()};
    check_equal(genesis_block_raw, first_block_raw);
    auto height{first_index.GetHeight()};
    BOOST_CHECK_EQUAL(height, 0);

    auto next_index{chain.GetByHeight(first_index.GetHeight() + 1)};
    BOOST_CHECK(chain.Contains(next_index));
    auto next_block_data{blockman.ReadBlock(next_index).value().ToBytes()};
    auto tip_index{chain.Entries().back()};
    auto tip_block_data{blockman.ReadBlock(tip_index).value().ToBytes()};
    auto second_index{chain.GetByHeight(1)};
    auto second_block{blockman.ReadBlock(second_index).value()};
    auto second_block_data{second_block.ToBytes()};
    auto second_height{second_index.GetHeight()};
    BOOST_CHECK_EQUAL(second_height, 1);
    check_equal(next_block_data, tip_block_data);
    check_equal(next_block_data, second_block_data);

    auto second_hash{second_index.GetHash()};
    auto another_second_index{chainman->GetBlockTreeEntry(second_hash)};
    BOOST_CHECK(another_second_index);
    auto another_second_height{another_second_index->GetHeight()};
    auto second_block_hash{second_block.GetHash()};
    check_equal(second_block_hash.ToBytes(), second_hash.ToBytes());
    BOOST_CHECK_EQUAL(second_height, another_second_height);
}

void chainman_reindex_chainstate_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/true, /*chainstate_db_in_memory=*/false, context, blockman)};

    std::vector<std::string> import_files;
    import_files.push_back(PathToString(test_directory.m_directory / "blocks" / "blk00000.dat"));
    BOOST_CHECK(chainman->ImportBlocks(import_files));
}

void chainman_mainnet_validation_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto validation_interface{std::make_shared<TestValidationInterface>()};
    auto context{create_context(notifications, ChainType::MAINNET, validation_interface)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};

    // mainnet block 1
    auto raw_block = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000");
    Block block{raw_block};
    BlockHeader header{block.GetHeader()};
    TransactionView tx{block.GetTransaction(block.CountTransactions() - 1)};
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(tx.Txid().ToBytes()), "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098");
    BOOST_CHECK_EQUAL(header.Version(), 1);
    BOOST_CHECK_EQUAL(header.Timestamp(), 1231469665);
    BOOST_CHECK_EQUAL(header.Bits(), 0x1d00ffff);
    BOOST_CHECK_EQUAL(header.Nonce(), 2573394689);
    BOOST_CHECK_EQUAL(tx.CountInputs(), 1);
    Transaction tx2 = tx;
    BOOST_CHECK_EQUAL(tx2.CountInputs(), 1);
    for (auto transaction : block.Transactions()) {
        BOOST_CHECK_EQUAL(transaction.CountInputs(), 1);
    }
    auto output_counts = *(block.Transactions() | std::views::transform([](const auto& tx) {
                               return tx.CountOutputs();
                           })).begin();
    BOOST_CHECK_EQUAL(output_counts, 1);

    validation_interface->m_expected_valid_block.emplace(raw_block);
    auto ser_block{block.ToBytes()};
    check_equal(ser_block, raw_block);
    bool new_block = false;
    BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
    BOOST_CHECK(new_block);

    validation_interface->m_expected_valid_block = std::nullopt;
    new_block = false;
    Block invalid_block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 1])};
    BOOST_CHECK(!chainman->ProcessNewBlock(invalid_block, &new_block));
    BOOST_CHECK(!new_block);

    auto chain{chainman->GetChain()};
    BOOST_CHECK_EQUAL(chain.Height(), 1);
    auto tip{chain.Entries().back()};
    auto read_block{blockman.ReadBlock(tip)};
    BOOST_REQUIRE(read_block);
    check_equal(read_block.value().ToBytes(), raw_block);

    // Check that we can read the previous block
    BlockTreeEntry tip_2{*tip.GetPrevious()};
    Block read_block_2{*blockman.ReadBlock(tip_2)};
    BOOST_CHECK_EQUAL(blockman.ReadBlockSpentOutputs(tip_2).Count(), 0);
    BOOST_CHECK_EQUAL(blockman.ReadBlockSpentOutputs(tip).Count(), 0);

    // It should be an error if we go another block back, since the genesis has no ancestor
    BOOST_CHECK(!tip_2.GetPrevious());

    // If we try to validate it again, it should be a duplicate
    BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
    BOOST_CHECK(!new_block);
}

BOOST_AUTO_TEST_CASE(btck_check_block_context_free)
{
    constexpr size_t MERKLE_ROOT_OFFSET{4 + 32};
    constexpr size_t NBITS_OFFSET{4 + 32 + 32 + 4};
    constexpr size_t COINBASE_PREVOUT_N_OFFSET{4 + 32 + 32 + 4 + 4 + 4 + 1 + 4 + 1 + 32};

    // Mainnet block 1
    auto raw_block = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000");

    // Context-free block checks still need consensus params for the optional
    // proof-of-work validation path.
    ChainParams mainnet_params{ChainType::MAINNET};
    auto consensus_params = mainnet_params.GetConsensusParams();

    Block block{raw_block};
    BlockValidationState state;

    BOOST_CHECK(block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    BOOST_CHECK(block.Check(consensus_params, BlockCheckFlags::ALL, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);
    BOOST_CHECK(state.GetRejectReason().empty());

    auto bad_merkle_block_data = raw_block;
    bad_merkle_block_data[MERKLE_ROOT_OFFSET] ^= std::byte{0x01};
    Block bad_merkle_block{bad_merkle_block_data};

    BOOST_CHECK(!bad_merkle_block.Check(consensus_params, BlockCheckFlags::MERKLE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txnmrklroot");

    BOOST_CHECK(bad_merkle_block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    auto bad_pow_block_data = raw_block;
    bad_pow_block_data[NBITS_OFFSET + 3] = std::byte{0x1c};
    Block bad_pow_block{bad_pow_block_data};

    BOOST_CHECK(!bad_pow_block.Check(consensus_params, BlockCheckFlags::POW, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::INVALID_HEADER);

    BOOST_CHECK(bad_pow_block.Check(consensus_params, BlockCheckFlags::MERKLE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    auto bad_base_block_data = raw_block;
    bad_base_block_data[COINBASE_PREVOUT_N_OFFSET] = std::byte{0x00};
    Block bad_base_block{bad_base_block_data};

    BOOST_CHECK(!bad_base_block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::CONSENSUS);

    // Test with invalid truncated block data.
    auto truncated_block_data = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299");
    BOOST_CHECK_EXCEPTION(Block{truncated_block_data}, std::runtime_error,
                          HasReason{"failed to instantiate btck object"});
}

BOOST_AUTO_TEST_CASE(btck_chainman_mainnet_tests)
{
    auto test_directory{TestDirectory{"mainnet_test_bitcoin_kernel"}};
    chainman_mainnet_validation_test(test_directory);
    chainman_reindex_test(test_directory);
    chainman_reindex_chainstate_test(test_directory);
}

BOOST_AUTO_TEST_CASE(btck_block_hash_tests)
{
    std::array<std::byte, 32> test_hash;
    std::array<std::byte, 32> test_hash_2;
    for (int i = 0; i < 32; ++i) {
        test_hash[i] = static_cast<std::byte>(i);
        test_hash_2[i] = static_cast<std::byte>(i + 1);
    }
    BlockHash block_hash{test_hash};
    BlockHash block_hash_2{test_hash_2};
    BOOST_CHECK(block_hash != block_hash_2);
    BOOST_CHECK(block_hash == block_hash);
    CheckHandle(block_hash, block_hash_2);
}

BOOST_AUTO_TEST_CASE(btck_block_tree_entry_tests)
{
    auto test_directory{TestDirectory{"block_tree_entry_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};

    // Process a couple of blocks
    for (size_t i{0}; i < 3; i++) {
        Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        bool new_block{false};
        chainman->ProcessNewBlock(block, &new_block);
        BOOST_CHECK(new_block);
    }

    auto chain{chainman->GetChain()};
    auto entry_0{chain.GetByHeight(0)};
    auto entry_1{chain.GetByHeight(1)};
    auto entry_2{chain.GetByHeight(2)};

    // Test inequality
    BOOST_CHECK(entry_0 != entry_1);
    BOOST_CHECK(entry_1 != entry_2);
    BOOST_CHECK(entry_0 != entry_2);

    // Test equality with same entry
    BOOST_CHECK(entry_0 == chain.GetByHeight(0));
    BOOST_CHECK(entry_0 == BlockTreeEntry{entry_0});
    BOOST_CHECK(entry_1 == entry_1);

    // Test GetPrevious
    auto prev{entry_1.GetPrevious()};
    BOOST_CHECK(prev.has_value());
    BOOST_CHECK(prev.value() == entry_0);

    // Test GetAncestor
    BOOST_CHECK(entry_2.GetAncestor(2) == entry_2);
    BOOST_CHECK(entry_2.GetAncestor(1) == entry_1);
    BOOST_CHECK(entry_2.GetAncestor(0) == entry_0);
}

BOOST_AUTO_TEST_CASE(btck_chainman_in_memory_tests)
{
    auto in_memory_test_directory{TestDirectory{"in-memory_test_bitcoin_kernel"}};

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto blockman{create_block_manager(in_memory_test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        in_memory_test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};

    for (auto& raw_block : REGTEST_BLOCK_DATA) {
        Block block{hex_string_to_byte_vec(raw_block)};
        bool new_block{false};
        chainman->ProcessNewBlock(block, &new_block);
        BOOST_CHECK(new_block);
    }

    BOOST_CHECK(fs::exists(in_memory_test_directory.m_directory / "blocks"));
    BOOST_CHECK(fs::exists(in_memory_test_directory.m_directory / "blocks" / "index"));
    BOOST_CHECK(!fs::exists(in_memory_test_directory.m_directory / "chainstate"));

    BOOST_CHECK(context.interrupt());
}

BOOST_AUTO_TEST_CASE(btck_block_manager_tests)
{
    auto test_directory{TestDirectory{"block_manager_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};

    std::vector<BlockTreeEntry> entries;
    {
        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        for (size_t i{0}; i < 3; i++) {
            Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
            bool new_block{false};
            BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
            BOOST_CHECK(new_block);
        }
        auto chain{chainman->GetChain()};
        for (const auto entry : chain.Entries()) {
            entries.push_back(entry);
        }
    }

    // The block manager reads blocks and spent outputs after its chainstate manager is destroyed
    BOOST_REQUIRE_EQUAL(entries.size(), 4U);
    for (size_t i{1}; i < entries.size(); i++) {
        Block block{blockman.ReadBlock(entries[i]).value()};
        check_equal(block.ToBytes(), hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i - 1]));
        BOOST_CHECK_EQUAL(blockman.ReadBlockSpentOutputs(entries[i]).Count(), block.CountTransactions() - 1);
    }
}

BOOST_AUTO_TEST_CASE(btck_block_manager_destroy_order_tests)
{
    auto test_directory{TestDirectory{"block_manager_destroy_order_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    std::optional<Context> context{create_context(notifications, ChainType::REGTEST)};
    std::optional<BlockManager> blockman{create_block_manager(test_directory, /*reindex=*/false, *context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, *context, *blockman)};

    // The chainstate manager keeps its block manager and context after their handles are destroyed
    blockman.reset();
    context.reset();
    for (size_t i{0}; i < 3; i++) {
        Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        bool new_block{false};
        BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
        BOOST_CHECK(new_block);
    }
    BOOST_CHECK_EQUAL(chainman->GetChain().Height(), 3);
}

BOOST_AUTO_TEST_CASE(btck_block_manager_prune_tests)
{
    auto test_directory{TestDirectory{"prune_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    const auto create_pruning_block_manager{[&] {
        BlockManagerOptions blockman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
        blockman_opts.UpdatePrune(true);
        blockman_opts.UpdateFastPrune(true);
        return BlockManager{blockman_opts};
    }};

    int32_t tip_height;
    {
        auto blockman{create_pruning_block_manager()};
        // Pruning needs a chainstate manager to decide what may be deleted
        BOOST_CHECK(!blockman.PruneUpToHeight(1, nullptr));
        // Prune locks don't
        blockman.UpdatePruneLock("test", 1);
        BOOST_CHECK(blockman.DeletePruneLock("test"));

        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
        // Nothing to prune while the chain is at its genesis block
        BOOST_CHECK(blockman.PruneUpToHeight(1, nullptr));
        for (const auto& raw_block : REGTEST_BLOCK_DATA) {
            BOOST_REQUIRE(chainman->ProcessBlock(Block{hex_string_to_byte_vec(raw_block)}, nullptr));
        }
        const auto chain{chainman->GetChain()};
        BOOST_CHECK(blockman.PruneUpToHeight(0, nullptr));

        // The tip is in blk00001.dat, but blk00000.dat is kept: its blocks are within 288 of the tip.
        BOOST_REQUIRE(fs::exists(test_directory.m_directory / "blocks" / "blk00001.dat"));
        PruneStatus status;
        BOOST_CHECK(blockman.PruneUpToHeight(chain.Height(), &status));
        BOOST_CHECK(status == PruneStatus::OK);
        BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(1)));

        extend_regtest_chain(*chainman, 300);
        tip_height = chain.Height();

        // The chainstate on disk may still need these blocks
        BOOST_CHECK(blockman.PruneUpToHeight(tip_height - PRUNE_KEEP_BLOCKS, &status));
        BOOST_CHECK(status == PruneStatus::NEEDS_FLUSH);
        BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(1)));

        BOOST_REQUIRE(chainman->Flush());
        blockman.UpdatePruneLock("test", 100);
        BOOST_CHECK(blockman.PruneUpToHeight(tip_height - PRUNE_KEEP_BLOCKS, &status));
        BOOST_CHECK(status == PruneStatus::OK);
        BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(100)));

        BOOST_CHECK(blockman.DeletePruneLock("test"));
        BOOST_CHECK(!blockman.DeletePruneLock("test"));
        BOOST_CHECK(blockman.PruneUpToHeight(tip_height - PRUNE_KEEP_BLOCKS, &status));
        BOOST_CHECK(status == PruneStatus::OK);
        BOOST_CHECK(!blockman.ReadBlock(chain.GetByHeight(1)));
        BOOST_CHECK_THROW(blockman.ReadBlockSpentOutputs(chain.GetByHeight(1)), std::runtime_error);
        BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(tip_height - PRUNE_KEEP_BLOCKS + 1)));

        chainman.reset();
        BOOST_CHECK(!blockman.PruneUpToHeight(tip_height - PRUNE_KEEP_BLOCKS, nullptr));
    }

    { // A pruned data directory only opens with pruning set
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        BOOST_CHECK_THROW(create_chainman(test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman),
                          std::runtime_error);
    }
    auto blockman{create_pruning_block_manager()};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
    const auto chain{chainman->GetChain()};
    BOOST_CHECK_EQUAL(chain.Height(), tip_height);
    BOOST_CHECK(!blockman.ReadBlock(chain.GetByHeight(1)));
}

BOOST_AUTO_TEST_CASE(btck_block_manager_prune_reorg_tests)
{
    auto test_directory{TestDirectory{"prune_reorg_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    BlockManagerOptions blockman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
    blockman_opts.UpdatePrune(true);
    blockman_opts.UpdateFastPrune(true);
    BlockManager blockman{blockman_opts};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
    for (const auto& raw_block : REGTEST_BLOCK_DATA) {
        BOOST_REQUIRE(chainman->ProcessBlock(Block{hex_string_to_byte_vec(raw_block)}, nullptr));
    }
    BOOST_REQUIRE(chainman->Flush());

    constexpr int32_t fork_height{16};
    const auto chain{chainman->GetChain()};
    const int32_t flushed_height{chain.Height()};
    std::vector<BlockTreeEntry> flushed_branch;
    for (const auto entry : chain.Entries()) {
        if (entry.GetHeight() > fork_height) flushed_branch.push_back(entry);
    }

    // Reorg to a longer branch from below the flushed tip, without flushing
    auto prev_hash{Block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[fork_height - 1])}.GetHash().ToBytes()};
    auto time{Block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA.back())}.GetHeader().Timestamp()};
    for (int32_t height{fork_height + 1}; height <= flushed_height + PRUNE_KEEP_BLOCKS + 1; ++height) {
        Block block{create_regtest_block(prev_hash, height, ++time)};
        BOOST_REQUIRE(chainman->ProcessBlock(block, nullptr));
        prev_hash = block.GetHash().ToBytes();
    }
    BOOST_REQUIRE_EQUAL(chain.Height(), flushed_height + PRUNE_KEEP_BLOCKS + 1);
    BOOST_REQUIRE(!chain.Contains(flushed_branch.back()));

    // After an unclean shutdown the chainstate on disk is at the flushed tip.
    // Disconnecting it needs the blocks and spent outputs above the fork.
    PruneStatus status;
    BOOST_CHECK(blockman.PruneUpToHeight(chain.Height(), &status));
    BOOST_CHECK(status == PruneStatus::NEEDS_FLUSH);
    for (const auto& entry : flushed_branch) {
        BOOST_CHECK(blockman.ReadBlock(entry));
        BOOST_CHECK_NO_THROW(blockman.ReadBlockSpentOutputs(entry));
    }

    BOOST_REQUIRE(chainman->Flush());
    BOOST_CHECK(blockman.PruneUpToHeight(chain.Height(), &status));
    BOOST_CHECK(status == PruneStatus::OK);
    BOOST_CHECK(!blockman.ReadBlock(flushed_branch.front()));
}

BOOST_AUTO_TEST_CASE(btck_block_manager_prune_to_target_tests)
{
    auto test_directory{TestDirectory{"prune_to_target_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    BlockManagerOptions blockman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
    blockman_opts.UpdatePrune(true);
    blockman_opts.UpdateFastPrune(true);
    BlockManager blockman{blockman_opts};
    // Pruning needs a chainstate manager to decide what may be deleted
    BOOST_CHECK(!blockman.PruneToTarget(0, nullptr));

    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
    for (const auto& raw_block : REGTEST_BLOCK_DATA) {
        BOOST_REQUIRE(chainman->ProcessBlock(Block{hex_string_to_byte_vec(raw_block)}, nullptr));
    }
    extend_regtest_chain(*chainman, 300);
    const auto chain{chainman->GetChain()};

    // Usage is below the target, so no flush is needed
    PruneStatus status;
    BOOST_CHECK(blockman.PruneToTarget(std::numeric_limits<uint64_t>::max(), &status));
    BOOST_CHECK(status == PruneStatus::OK);
    // Usage is below this target too, but not with the room kept for the next allocation
    constexpr uint64_t target_bytes{16_MiB};
    // The chainstate on disk may still need these blocks
    BOOST_CHECK(blockman.PruneToTarget(target_bytes, &status));
    BOOST_CHECK(status == PruneStatus::NEEDS_FLUSH);
    BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(1)));

    BOOST_REQUIRE(chainman->Flush());
    blockman.UpdatePruneLock("test", 100);
    BOOST_CHECK(blockman.PruneToTarget(target_bytes, &status));
    BOOST_CHECK(status == PruneStatus::OK);
    BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(100)));

    BOOST_CHECK(blockman.DeletePruneLock("test"));
    BOOST_CHECK(blockman.PruneToTarget(std::numeric_limits<uint64_t>::max(), &status));
    BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(1)));
    BOOST_CHECK(blockman.PruneToTarget(target_bytes, &status));
    BOOST_CHECK(status == PruneStatus::OK);
    BOOST_CHECK(!blockman.ReadBlock(chain.GetByHeight(1)));
    BOOST_CHECK_THROW(blockman.ReadBlockSpentOutputs(chain.GetByHeight(1)), std::runtime_error);
    BOOST_CHECK(blockman.ReadBlock(chain.GetByHeight(chain.Height() - PRUNE_KEEP_BLOCKS + 1)));
}

CoinsDb MakeSpentCoinsDb(const Block& block, const BlockSpentOutputs& block_spent_outputs)
{
    CoinsDb coins_db;
    size_t undo_index{0};
    for (const auto transaction : block.Transactions()) {
        if (transaction.IsCoinbase()) continue;
        TransactionSpentOutputsView tx_undo{block_spent_outputs.GetTxSpentOutputs(undo_index)};
        ++undo_index;
        size_t input_index{0};
        for (const auto input : transaction.Inputs()) {
            BOOST_CHECK(coins_db.Add(input.OutPoint(), tx_undo.GetCoin(input_index)));
            ++input_index;
        }
    }
    return coins_db;
}

BOOST_AUTO_TEST_CASE(btck_chainman_regtest_tests)
{
    auto test_directory{TestDirectory{"regtest_test_bitcoin_kernel"}};

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    {
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
        for (const auto& data : REGTEST_BLOCK_DATA) {
            Block block{hex_string_to_byte_vec(data)};
            BlockHeader header = block.GetHeader();
            BlockValidationState state = chainman->AcceptHeader(header);
            BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);
            BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::UNSET);
            BlockTreeEntry entry{*chainman->GetBlockTreeEntry(header.Hash())};
            BOOST_CHECK(!chainman->GetChain().Contains(entry));
            BlockTreeEntry best_entry{chainman->GetBestEntry()};
            BlockHash hash{entry.GetHash()};
            BOOST_CHECK(hash == best_entry.GetHeader().Hash());
        }
    }

    // Validate 206 regtest blocks in total.
    // Stop halfway to check that it is possible to continue validating starting
    // from prior state.
    const size_t mid{REGTEST_BLOCK_DATA.size() / 2};

    {
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};
        for (size_t i{0}; i < mid; i++) {
            Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
            bool new_block{false};
            BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
            BOOST_CHECK(new_block);
        }
    }

    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman)};

    for (size_t i{mid}; i < REGTEST_BLOCK_DATA.size(); i++) {
        Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        bool new_block{false};
        BOOST_CHECK(chainman->ProcessNewBlock(block, &new_block));
        BOOST_CHECK(new_block);
    }

    auto chain = chainman->GetChain();
    auto tip = chain.Entries().back();
    auto read_block = blockman.ReadBlock(tip).value();
    check_equal(read_block.ToBytes(), hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 1]));

    auto tip_2 = tip.GetPrevious().value();
    auto read_block_2 = blockman.ReadBlock(tip_2).value();
    check_equal(read_block_2.ToBytes(), hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 2]));

    Txid txid = read_block.Transactions()[0].Txid();
    BOOST_CHECK(read_block.Transactions()[0].IsCoinbase());
    Txid txid_2 = read_block_2.Transactions()[0].Txid();
    BOOST_CHECK(txid != txid_2);
    BOOST_CHECK(txid == txid);
    CheckHandle(txid, txid_2);

    auto find_transaction = [&chainman, &blockman](const TxidView& target_txid) -> std::optional<Transaction> {
        auto chain = chainman->GetChain();
        for (const auto block_tree_entry : chain.Entries()) {
            auto block{blockman.ReadBlock(block_tree_entry)};
            for (const TransactionView transaction : block->Transactions()) {
                if (transaction.Txid() == target_txid) {
                    return Transaction{transaction};
                }
            }
        }
        return std::nullopt;
    };

    std::vector<std::pair<Block, BlockSpentOutputs>> blocks;

    for (const auto block_tree_entry : chain.Entries()) {
        if (block_tree_entry.GetHeight() == 0) continue;
        auto block{blockman.ReadBlock(block_tree_entry)};

        for (const auto transaction : block->Transactions()) {
            std::vector<TransactionInput> inputs;
            std::vector<TransactionOutput> spent_outputs;
            for (const auto input : transaction.Inputs()) {
                OutPointView point = input.OutPoint();
                if (point.index() == std::numeric_limits<uint32_t>::max()) {
                    continue;
                }
                inputs.emplace_back(input);
                BOOST_CHECK(point.Txid() != transaction.Txid());
                std::optional<Transaction> tx = find_transaction(point.Txid());
                BOOST_CHECK(tx.has_value());
                BOOST_CHECK(point.Txid() == tx->Txid());
                spent_outputs.emplace_back(tx->GetOutput(point.index()));
            }
            BOOST_CHECK(inputs.size() == spent_outputs.size());
            ScriptVerifyStatus status = ScriptVerifyStatus::OK;
            const PrecomputedTransactionData precomputed_txdata{transaction, spent_outputs};
            for (size_t i{0}; i < inputs.size(); ++i) {
                BOOST_CHECK(spent_outputs[i].GetScriptPubkey().Verify(spent_outputs[i].Amount(), transaction, &precomputed_txdata, i, ScriptVerificationFlags::ALL, status));
            }
        }

        BlockSpentOutputs block_spent_outputs{blockman.ReadBlockSpentOutputs(block_tree_entry)};
        CoinsDb coins_db{MakeSpentCoinsDb(*block, block_spent_outputs)};

        BlockValidationState state{};
        BOOST_CHECK(chainman->ValidateBlock(*block, block_tree_entry, coins_db, state));
        BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::VALID);
        BOOST_CHECK_EQUAL(state.GetBlockValidationResult(), BlockValidationResult::UNSET);

        blocks.emplace_back(std::move(*block), std::move(block_spent_outputs));
    }

    BOOST_REQUIRE_EQUAL(blocks.size(), REGTEST_BLOCK_DATA.size());

    // One ChainstateManager may own the process validation mutex.
    // Drop this manager before the fresh one. Reload it after that block.
    chainman.reset();

    // Validate every block with a fresh chainman by first processing its
    // header, then validating without the UTXO set.
    {
        auto test_directory2{TestDirectory{"regtest_test_bitcoin_kernel_fresh"}};
        auto notifications2{std::make_shared<TestKernelNotifications>()};
        auto context2{create_context(notifications2, ChainType::REGTEST)};
        auto blockman2{create_block_manager(test_directory2, /*reindex=*/false, context2)};
        auto chainman2{create_chainman(
            test_directory2, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context2, blockman2)};

        for (const auto& [block, block_spent_outputs] : blocks) {
            BlockValidationState header_state{chainman2->AcceptHeader(block.GetHeader())};
            BOOST_CHECK_EQUAL(header_state.GetValidationMode(), ValidationMode::VALID);
            BlockTreeEntry entry{*chainman2->GetBlockTreeEntry(block.GetHash())};

            CoinsDb coins_db{MakeSpentCoinsDb(block, block_spent_outputs)};
            BlockValidationState state;
            BOOST_CHECK(chainman2->ValidateBlock(block, entry, coins_db, state));
            BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::VALID);
            // Validate again to ensure there is no lingering state
            BOOST_CHECK(chainman2->ValidateBlock(block, entry, coins_db, state));
            BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::VALID);
        }

        {
            // Validate with no coins
            BlockValidationState state;
            BlockTreeEntry entry{*chainman2->GetBlockTreeEntry(blocks[205].first.GetHash())};
            CoinsDb empty_db;
            BOOST_CHECK(!chainman2->ValidateBlock(blocks[205].first, entry, empty_db, state));
            BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::INVALID);
            BOOST_CHECK_EQUAL(state.GetBlockValidationResult(), BlockValidationResult::CONSENSUS);
        }

        {
            // Validate with an incorrect set of coins
            CoinsDb wrong_db{MakeSpentCoinsDb(blocks[205].first, blocks[205].second)};
            BlockValidationState state;
            BlockTreeEntry entry{*chainman2->GetBlockTreeEntry(blocks[204].first.GetHash())};
            BOOST_CHECK(!chainman2->ValidateBlock(blocks[204].first, entry, wrong_db, state));
            BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::INVALID);
            BOOST_CHECK_EQUAL(state.GetBlockValidationResult(), BlockValidationResult::CONSENSUS);
        }
    }

    blockman = create_block_manager(test_directory, /*reindex=*/false, context);
    chainman = create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/false, context, blockman);
    chain = chainman->GetChain();
    tip = chain.Entries().back();
    tip_2 = tip.GetPrevious().value();

    // Read spent outputs for current tip and its previous block
    BlockSpentOutputs block_spent_outputs{blockman.ReadBlockSpentOutputs(tip)};
    BlockSpentOutputs block_spent_outputs_prev{blockman.ReadBlockSpentOutputs(*tip.GetPrevious())};
    CheckHandle(block_spent_outputs, block_spent_outputs_prev);
    CheckRange(block_spent_outputs_prev.TxsSpentOutputs(), block_spent_outputs_prev.Count());
    BOOST_CHECK_EQUAL(block_spent_outputs.Count(), 1);

    // Get transaction spent outputs from the last transaction in the two blocks
    TransactionSpentOutputsView transaction_spent_outputs{block_spent_outputs.GetTxSpentOutputs(block_spent_outputs.Count() - 1)};
    TransactionSpentOutputs owned_transaction_spent_outputs{transaction_spent_outputs};
    TransactionSpentOutputs owned_transaction_spent_outputs_prev{block_spent_outputs_prev.GetTxSpentOutputs(block_spent_outputs_prev.Count() - 1)};
    CheckHandle(owned_transaction_spent_outputs, owned_transaction_spent_outputs_prev);
    CheckRange(transaction_spent_outputs.Coins(), transaction_spent_outputs.Count());

    // Get the last coin from the transaction spent outputs
    CoinView coin{transaction_spent_outputs.GetCoin(transaction_spent_outputs.Count() - 1)};
    BOOST_CHECK(!coin.IsCoinbase());
    Coin owned_coin{coin};
    Coin owned_coin_prev{owned_transaction_spent_outputs_prev.GetCoin(owned_transaction_spent_outputs_prev.Count() - 1)};
    CheckHandle(owned_coin, owned_coin_prev);

    // Validate coin properties
    TransactionOutputView output = coin.GetOutput();
    uint32_t coin_height = coin.GetConfirmationHeight();
    BOOST_CHECK_EQUAL(coin_height, 143);
    BOOST_CHECK_EQUAL(output.Amount(), 3949990974);

    // Test script pubkey serialization
    auto script_pubkey = output.GetScriptPubkey();
    auto script_pubkey_bytes{script_pubkey.ToBytes()};
    BOOST_CHECK_EQUAL(script_pubkey_bytes.size(), 34);
    auto round_trip_script_pubkey{ScriptPubkey(script_pubkey_bytes)};
    BOOST_CHECK_EQUAL(round_trip_script_pubkey.ToBytes().size(), 34);

    for (const auto tx_spent_outputs : block_spent_outputs.TxsSpentOutputs()) {
        for (const auto coins : tx_spent_outputs.Coins()) {
            BOOST_CHECK_GT(coins.GetOutput().Amount(), 1);
        }
    }

    CheckRange(chain.Entries(), chain.CountEntries());

    for (const BlockTreeEntry entry : chain.Entries()) {
        std::optional<Block> block{blockman.ReadBlock(entry)};
        if (block) {
            for (const TransactionView transaction : block->Transactions()) {
                for (const TransactionOutputView output : transaction.Outputs()) {
                    // skip data carrier outputs
                    if ((unsigned char)output.GetScriptPubkey().ToBytes()[0] == 0x6a) {
                        continue;
                    }
                    BOOST_CHECK_GT(output.Amount(), 1);
                }
            }
        }
    }

    int32_t count{0};
    for (const auto entry : chain.Entries()) {
        BOOST_CHECK_EQUAL(entry.GetHeight(), count);
        ++count;
    }
    BOOST_CHECK_EQUAL(count, chain.CountEntries());


    fs::remove(test_directory.m_directory / "blocks" / "blk00000.dat");
    BOOST_CHECK(!blockman.ReadBlock(tip_2).has_value());
    fs::remove(test_directory.m_directory / "blocks" / "rev00000.dat");
    BOOST_CHECK_THROW(blockman.ReadBlockSpentOutputs(tip), std::runtime_error);
}

// -----------------------------------------------------------------------------
// CheckTransaction tests
//
// Transaction hex below is copied from src/test/data/tx_invalid.json (entries
// marked "BADTX") and tx_valid.json. CheckTransaction performs only basic context-free
// consensus checks and can only produce two outcomes:
//   - VALID  (ValidationMode::VALID, TxValidationResult::UNSET)
//   - INVALID (ValidationMode::INVALID, TxValidationResult::CONSENSUS)
// Other TxValidationResult values are set by higher-level validation and are
// not reachable through btck_transaction_check.
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(btck_transaction_check_tests)
{
    using namespace btck;

    constexpr std::string_view valid_tx_hex{
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006a473044022067288ea50aa799543a536ff9306f8e1cba05b9c6b10951175b92"
        "4f96732555ed022026d7b5265f38d21541519e4a1e55044d5b9e17e15cdbaf29ae3792e9"
        "9e883e7a012103ba8c8b86dea131c22ab967e6dd99bdae8eff7a1f75a2c35f1f944109e3"
        "fe5e22ffffffff010000000000000000015100000000"};
    constexpr std::string_view no_outputs_tx_hex{
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d483045022100f16703104aab4e4088317c862daec83440242411b039d14280e0"
        "3dd33b487ab802201318a7be236672c5c56083eb7a5a195bc57a40af7923ff8545016cd3b5"
        "71e2a601232103c40e5d339df3f30bf753e7e04450ae4ef76c9e45587d1d993bdc4cd06f06"
        "51c7acffffffff0000000000"};

    auto expect_valid = [](std::string_view hex) {
        Transaction tx{hex_string_to_byte_vec(hex)};
        TxValidationState st;
        BOOST_CHECK(CheckTransaction(tx, st));
        BOOST_CHECK(st.GetValidationMode() == ValidationMode::VALID);
        BOOST_CHECK(st.GetTxValidationResult() == TxValidationResult::UNSET);
        BOOST_CHECK(st.GetRejectReason().empty());
    };

    auto expect_invalid = [](std::string_view hex) {
        Transaction tx{hex_string_to_byte_vec(hex)};
        TxValidationState st;
        BOOST_CHECK(!CheckTransaction(tx, st));
        BOOST_CHECK(st.GetValidationMode() == ValidationMode::INVALID);
        BOOST_CHECK(st.GetTxValidationResult() == TxValidationResult::CONSENSUS);
    };

    // Valid: simple 1-in 1-out transaction (from tx_valid.json)
    expect_valid(valid_tx_hex);

    // Valid coinbase with scriptSig size 2 (from tx_valid.json)
    expect_valid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff025151ffffffff010000000000000000015100000000");

    // No outputs (BADTX from tx_invalid.json)
    expect_invalid(no_outputs_tx_hex);

    {
        Transaction valid_tx{hex_string_to_byte_vec(valid_tx_hex)};
        Transaction invalid_tx{hex_string_to_byte_vec(no_outputs_tx_hex)};
        TxValidationState state;

        BOOST_CHECK(btck_transaction_check(valid_tx.get(), state.get()) == 1);
        BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);
        BOOST_CHECK(state.GetTxValidationResult() == TxValidationResult::UNSET);

        BOOST_CHECK(btck_transaction_check(invalid_tx.get(), state.get()) == 0);
        BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
        BOOST_CHECK(state.GetTxValidationResult() == TxValidationResult::CONSENSUS);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-empty");
    }

    // Negative output (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d4830450220063222cbb128731fc09de0d7323746539166544d6c1df84d867cce"
        "a84bcc8903022100bf568e8552844de664cd41648a031554327aa8844af34b4f27397c65b9"
        "2c04de0123210243ec37dee0e2e053a9c976f43147e79bc7d9dc606ea51010af1ac80db6b0"
        "69e1acffffffff01ffffffffffffffff015100000000");

    // MAX_MONEY + 1 output (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006e493046022100e1eadba00d9296c743cb6ecc703fd9ddc9b3cd12906176a226ae"
        "4c18d6b00796022100a71aef7d2874deff681ba6080f1b278bac7bb99c61b08a85f4311970"
        "ffe7f63f012321030c0588dc44d92bdcbf8e72093466766fdc265ead8db64517b0c542275b"
        "70fffbacffffffff010140075af0750700015100000000");

    // MAX_MONEY output + 1 output: sum exceeds MAX_MONEY (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d483045022027deccc14aa6668e78a8c9da3484fbcd4f9dcc9bb7d1b85146314b"
        "21b9ae4d86022100d0b43dece8cfb07348de0ca8bc5b86276fa88f7f2138381128b7c36ab2"
        "e42264012321029bb13463ddd5d2cc05da6e84e37536cb9525703cfd8f43afdb414988987a"
        "92f6acffffffff020040075af075070001510001000000000000015100000000");

    // Duplicate inputs (BADTX)
    expect_invalid(
        "01000000020001000000000000000000000000000000000000000000000000000000000000"
        "000000006c47304402204bb1197053d0d7799bf1b30cd503c44b58d6240cccbdc85b6fe76d"
        "087980208f02204beeed78200178ffc6c74237bb74b3f276bbb4098b5605d814304fe128bf"
        "1431012321039e8815e15952a7c3fada1905f8cf55419837133bd7756c0ef14fc8dfe50c0d"
        "eaacffffffff0001000000000000000000000000000000000000000000000000000000000000"
        "000000006c47304402202306489afef52a6f62e90bf750bbcdf40c06f5c6b138286e6b6b8617"
        "6bb9341802200dba98486ea68380f47ebb19a7df173b99e6bc9c681d6ccf3bde31465d1f16"
        "b3012321039e8815e15952a7c3fada1905f8cf55419837133bd7756c0ef14fc8dfe50c0dea"
        "acffffffff010000000000000000015100000000");

    // Coinbase with scriptSig size 1: too small (BADTX)
    expect_invalid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff0151ffffffff010000000000000000015100000000");

    // Coinbase with scriptSig size 101: too large (BADTX)
    expect_invalid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff6551515151515151515151515151515151515151515151515151515151515151515151"
        "515151515151515151515151515151515151515151515151515151515151515151515151515151"
        "51515151515151515151515151515151515151515151515151515151ffffffff01000000000000"
        "0000015100000000");

    // Null prevout in non-coinbase: two inputs, one is null (BADTX)
    expect_invalid(
        "01000000020000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff00ffffffff000100000000000000000000000000000000000000000000000000000000"
        "00000000000000ffffffff010000000000000000015100000000");
}

class KernelMockTime
{
public:
    explicit KernelMockTime(std::chrono::seconds timestamp) { set(timestamp); }
    ~KernelMockTime()
    {
        set_mock_time(std::chrono::seconds{0});
    }

    KernelMockTime(const KernelMockTime&) = delete;
    KernelMockTime& operator=(const KernelMockTime&) = delete;

    void set(std::chrono::seconds timestamp) { set_mock_time(timestamp); }
};

BOOST_AUTO_TEST_CASE(btck_set_mock_time_tests)
{
    // Out-of-range timestamps throw
    BOOST_CHECK_EXCEPTION(set_mock_time(std::chrono::seconds{-1}), std::runtime_error, HasReason("timestamp out of range"));
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    BOOST_CHECK_EXCEPTION(set_mock_time(max_time + std::chrono::seconds{1}), std::runtime_error, HasReason("timestamp out of range"));

    // Confirm the mock time actually takes effect by exercising the header future-time check
    auto test_directory{TestDirectory{"set_mock_time_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};

    Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    BlockHeader header{block.GetHeader()};
    const std::chrono::seconds block_time{header.Timestamp()};

    // With the time set 3h before the header, the kernel must see the header as >2h in the future and reject it
    KernelMockTime mock_time{block_time - std::chrono::hours{3}};
    BlockValidationState future_state{chainman->AcceptHeader(header)};
    BOOST_CHECK(future_state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(future_state.GetBlockValidationResult() == BlockValidationResult::TIME_FUTURE);

    // At the upper bound the header is far in the past and must be accepted; this also
    // confirms the future-time check's "now + 2h" computation doesn't overflow when now is at its max.
    mock_time.set(max_time);
    BlockValidationState ok_state{chainman->AcceptHeader(header)};
    BOOST_CHECK(ok_state.GetValidationMode() == ValidationMode::VALID);
    BOOST_CHECK(ok_state.GetBlockValidationResult() == BlockValidationResult::UNSET);
}

BOOST_AUTO_TEST_CASE(btck_chainstate_manager_set_clock_time_tests)
{
    auto test_directory{TestDirectory{"set_clock_time_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};

    // Out-of-range timestamps are rejected
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    BOOST_CHECK_EXCEPTION(chainman->SetClockTime(std::chrono::seconds{-1}), std::runtime_error, HasReason("timestamp out of range"));
    BOOST_CHECK_EXCEPTION(chainman->SetClockTime(max_time + std::chrono::seconds{1}), std::runtime_error, HasReason("timestamp out of range"));

    Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    BlockHeader header{block.GetHeader()};
    const std::chrono::seconds block_time{header.Timestamp()};

    // With time set 3h before the header, it appears >2h in the future: rejected
    chainman->SetClockTime(block_time - std::chrono::hours{3});
    BlockValidationState future_state{chainman->AcceptHeader(header)};
    BOOST_CHECK(future_state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(future_state.GetBlockValidationResult() == BlockValidationResult::TIME_FUTURE);

    // With time at the uint32_t max, the header is far in the past: accepted.
    // Also confirms the future-time check doesn't overflow at the upper bound.
    chainman->SetClockTime(max_time);
    BlockValidationState ok_state{chainman->AcceptHeader(header)};
    BOOST_CHECK(ok_state.GetValidationMode() == ValidationMode::VALID);
    BOOST_CHECK(ok_state.GetBlockValidationResult() == BlockValidationResult::UNSET);

    // Restore real-time behavior
    chainman->SetClockTime(std::nullopt);
}

namespace {

std::string bytes_to_hex(std::span<const std::byte> bytes)
{
    std::ostringstream oss;
    for (auto b : bytes) {
        oss << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(static_cast<uint8_t>(b));
    }
    return oss.str();
}

const char* ModeName(ValidationMode mode)
{
    switch (mode) {
    case ValidationMode::VALID: return "VALID";
    case ValidationMode::INVALID: return "INVALID";
    case ValidationMode::INTERNAL_ERROR: return "INTERNAL_ERROR";
    }
    return "UNKNOWN";
}

const char* BlockResultName(BlockValidationResult result)
{
    switch (result) {
    case BlockValidationResult::UNSET: return "UNSET";
    case BlockValidationResult::CONSENSUS: return "CONSENSUS";
    case BlockValidationResult::CACHED_INVALID: return "CACHED_INVALID";
    case BlockValidationResult::INVALID_HEADER: return "INVALID_HEADER";
    case BlockValidationResult::MUTATED: return "MUTATED";
    case BlockValidationResult::MISSING_PREV: return "MISSING_PREV";
    case BlockValidationResult::INVALID_PREV: return "INVALID_PREV";
    case BlockValidationResult::TIME_FUTURE: return "TIME_FUTURE";
    case BlockValidationResult::HEADER_LOW_WORK: return "HEADER_LOW_WORK";
    }
    return "UNKNOWN";
}

std::string JsonEscape(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        default: out += c; break;
        }
    }
    return out;
}

struct DoorObs {
    bool accept;
    std::string mode;
    std::string result;
    std::string reject_reason;
    int32_t tip_height;
    std::string tip_hash_hex;
};

DoorObs ObserveAcceptHeader(ChainMan& chainman, const BlockHeader& header)
{
    BlockValidationState state{chainman.AcceptHeader(header)};
    DoorObs obs;
    obs.mode = ModeName(state.GetValidationMode());
    obs.result = BlockResultName(state.GetBlockValidationResult());
    obs.reject_reason = state.GetRejectReason();
    obs.accept = state.GetValidationMode() == ValidationMode::VALID;
    BlockTreeEntry best{chainman.GetBestEntry()};
    obs.tip_height = best.GetHeight();
    obs.tip_hash_hex = bytes_to_hex(best.GetHash().ToBytes());
    return obs;
}

void AppendCase(std::ostringstream& out, bool& first,
                std::string_view id, std::string_view comment,
                std::optional<int64_t> clock_seconds,
                const std::vector<std::string>& warmup_hex,
                std::string_view header_hex, const DoorObs& obs)
{
    if (!first) out << ",\n";
    first = false;
    out << "    {\n";
    out << "      \"id\": \"" << JsonEscape(id) << "\",\n";
    out << "      \"comment\": \"" << JsonEscape(comment) << "\",\n";
    out << "      \"context\": {\n";
    if (clock_seconds) {
        out << "        \"clock_seconds\": " << *clock_seconds << ",\n";
    } else {
        out << "        \"clock_seconds\": null,\n";
    }
    out << "        \"warmup_headers_hex\": [";
    for (size_t i{0}; i < warmup_hex.size(); ++i) {
        if (i) out << ", ";
        out << "\"" << warmup_hex[i] << "\"";
    }
    out << "]\n";
    out << "      },\n";
    out << "      \"header_hex\": \"" << header_hex << "\",\n";
    out << "      \"observation\": {\n";
    out << "        \"accept\": " << (obs.accept ? "true" : "false") << ",\n";
    out << "        \"mode\": \"" << obs.mode << "\",\n";
    out << "        \"result\": \"" << obs.result << "\",\n";
    out << "        \"reject_reason\": \"" << JsonEscape(obs.reject_reason) << "\",\n";
    out << "        \"tip_height\": " << obs.tip_height << ",\n";
    out << "        \"tip_hash_hex\": \"" << obs.tip_hash_hex << "\"\n";
    out << "      }\n";
    out << "    }";
}

bool DoorObsEqual(const DoorObs& a, const DoorObs& b)
{
    return a.accept == b.accept && a.mode == b.mode && a.result == b.result &&
           a.reject_reason == b.reject_reason && a.tip_height == b.tip_height &&
           a.tip_hash_hex == b.tip_hash_hex;
}

} // namespace

BOOST_AUTO_TEST_CASE(btck_chainstate_manager_reset_block_index_tests)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    Block block0{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    BlockHeader h0{block0.GetHeader()};
    Block block1{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[1])};
    BlockHeader h1{block1.GetHeader()};
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};

    // Fresh manager baseline (warmup h0 then subject h1). Destroy before the
    // reuse manager — sole validation mutex owner forbids two live CSMs.
    DoorObs baseline;
    {
        auto fresh_directory{TestDirectory{"reset_block_index_fresh"}};
        auto fresh_blockman{create_block_manager(fresh_directory, /*reindex=*/false, context)};
        auto fresh{create_chainman(
            fresh_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, fresh_blockman)};
        fresh->SetClockTime(max_time);
        BOOST_CHECK(ObserveAcceptHeader(*fresh, h0).accept);
        baseline = ObserveAcceptHeader(*fresh, h1);
        BOOST_CHECK(baseline.accept);
        BOOST_CHECK_EQUAL(fresh->GetBlockIndexSize(), 3);
    }

    // Live reuse. Accept the same sequence, reset, accept again.
    auto reuse_directory{TestDirectory{"reset_block_index_reuse"}};
    auto reuse_blockman{create_block_manager(reuse_directory, /*reindex=*/false, context)};
    auto reuse{create_chainman(
        reuse_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, reuse_blockman)};
    reuse->SetClockTime(max_time);
    BOOST_CHECK(ObserveAcceptHeader(*reuse, h0).accept);
    const DoorObs first{ObserveAcceptHeader(*reuse, h1)};
    BOOST_CHECK(DoorObsEqual(first, baseline));
    BOOST_CHECK_EQUAL(reuse->GetBlockIndexSize(), 3);

    BOOST_REQUIRE(reuse->ResetBlockIndex());
    BOOST_CHECK_EQUAL(reuse->GetBlockIndexSize(), 1);
    BOOST_CHECK_EQUAL(reuse->GetBestEntry().GetHeight(), 0);

    reuse->SetClockTime(max_time);
    BOOST_CHECK(ObserveAcceptHeader(*reuse, h0).accept);
    const DoorObs second{ObserveAcceptHeader(*reuse, h1)};
    BOOST_CHECK(DoorObsEqual(second, baseline));
    BOOST_CHECK_EQUAL(reuse->GetBlockIndexSize(), 3);

    // Idempotent on genesis-only.
    BOOST_REQUIRE(reuse->ResetBlockIndex());
    BOOST_CHECK_EQUAL(reuse->GetBlockIndexSize(), 1);
    BOOST_REQUIRE(reuse->ResetBlockIndex());
    BOOST_CHECK_EQUAL(reuse->GetBlockIndexSize(), 1);
}

// ValidateBlock caches script success under fJustCheck keyed only by
// wtxid+flags. Caller CoinsDb can change the spent scriptPubKey under the
// same spend tx; a second ValidateBlock must not inherit the first hit.
// Repro shape: funded OP_TRUE spend (bitcoinfuzz crash-6a47d127), then same
// block with OP_RESERVED coin.
BOOST_AUTO_TEST_CASE(validate_block_coinsdb_script_cache_isolation)
{
    // clang-format off
    const std::string block_hex{
        "0400000006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910ff97504f52a98b809c32363f640137c30575f9e37683d98ecf09cbdade8566adddbe5494dffff7f200000000002"
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff025100feffffff0100f2052a01000000015100000000"
        "010000000126b58a6c64450b3f6ba249515c5378c7ba7228c8d1420d82c808339fd8583a660000000000ffffffff0150c30000000000000000000000"};
    // clang-format on
    unsigned char prev_txid_bytes[32];
    {
        const auto raw{hex_string_to_byte_vec(
            "26b58a6c64450b3f6ba249515c5378c7ba7228c8d1420d82c808339fd8583a66")};
        BOOST_REQUIRE_EQUAL(raw.size(), 32U);
        std::memcpy(prev_txid_bytes, raw.data(), 32);
    }

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto test_directory{TestDirectory{"validate_block_script_cache"}};
    auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
    auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    chainman->SetClockTime(max_time);

    Block block{hex_string_to_byte_vec(block_hex)};
    BOOST_REQUIRE(ObserveAcceptHeader(*chainman, block.GetHeader()).accept);
    BlockTreeEntry entry{*chainman->GetBlockTreeEntry(block.GetHash())};

    const Txid prev_txid{prev_txid_bytes};
    const OutPoint outpoint{TxidView{prev_txid.get()}, /*index=*/0};
    constexpr int64_t coin_value{100'000};

    {
        ScriptPubkey spk{hex_string_to_byte_vec("51")}; // OP_TRUE
        TransactionOutput txout{spk, coin_value};
        Coin coin{txout, /*confirmation_height=*/0, /*is_coinbase=*/false};
        CoinsDb coins_db;
        BOOST_REQUIRE(coins_db.Add(OutPointView{outpoint.get()}, coin));
        BlockValidationState state;
        BOOST_REQUIRE(chainman->ValidateBlock(block, entry, coins_db, state));
        BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::VALID);
    }

    {
        ScriptPubkey spk{hex_string_to_byte_vec("50")}; // OP_RESERVED
        TransactionOutput txout{spk, coin_value};
        Coin coin{txout, /*confirmation_height=*/0, /*is_coinbase=*/false};
        CoinsDb coins_db;
        BOOST_REQUIRE(coins_db.Add(OutPointView{outpoint.get()}, coin));
        BlockValidationState state;
        BOOST_CHECK(!chainman->ValidateBlock(block, entry, coins_db, state));
        BOOST_CHECK_EQUAL(state.GetValidationMode(), ValidationMode::INVALID);
        BOOST_CHECK_EQUAL(state.GetBlockValidationResult(), BlockValidationResult::CONSENSUS);
        BOOST_CHECK(state.GetRejectReason().find("Opcode missing or not understood") != std::string::npos);
    }
}

// CoinsDb is an unspent UTXO map. nValue == -1 is the spent marker; inserting
// it made CoinsViewBlock::FetchCoinFromBase violate FetchCoin's !IsSpent()
// assert (bitcoinfuzz validate_block crash-b4a935a6).
BOOST_AUTO_TEST_CASE(coinsdb_rejects_spent_coin)
{
    ScriptPubkey spk{hex_string_to_byte_vec("51")};
    TransactionOutput spent_out{spk, /*amount=*/-1};
    Coin spent{spent_out, /*confirmation_height=*/0, /*is_coinbase=*/false};
    unsigned char txid_bytes[32]{};
    const Txid txid{txid_bytes};
    const OutPoint outpoint{TxidView{txid.get()}, /*index=*/0};
    CoinsDb coins_db;
    BOOST_CHECK(!coins_db.Add(OutPointView{outpoint.get()}, spent));
    BOOST_CHECK_EQUAL(coins_db.Count(), 0U);

    TransactionOutput live_out{spk, /*amount=*/1};
    Coin live{live_out, /*confirmation_height=*/0, /*is_coinbase=*/false};
    BOOST_CHECK(coins_db.Add(OutPointView{outpoint.get()}, live));
    BOOST_CHECK_EQUAL(coins_db.Count(), 1U);
}

BOOST_AUTO_TEST_CASE(kernel_door_vectors_accept_header_dump)
{
    const char* out_dir_env = std::getenv("KERNEL_DOOR_VECTORS_DUMP");
    if (!out_dir_env || !*out_dir_env) {
        BOOST_TEST_MESSAGE("KERNEL_DOOR_VECTORS_DUMP unset; skip dump write");
        return;
    }
    const fs::path out_dir{out_dir_env};
    fs::create_directories(out_dir);

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    Block block0{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Block block1{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[1])};
    BlockHeader h0{block0.GetHeader()};
    BlockHeader h1{block1.GetHeader()};
    const std::string h0_hex{bytes_to_hex(h0.ToBytes())};
    const std::string h1_hex{bytes_to_hex(h1.ToBytes())};
    const std::chrono::seconds block_time{h0.Timestamp()};
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema_version\": 1,\n";
    json << "  \"door\": \"accept_header\",\n";
    json << "  \"network\": \"regtest\",\n";
    json << "  \"cases\": [\n";
    bool first{true};

    {
        auto test_directory{TestDirectory{"kdv_accept_ok"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        DoorObs obs{ObserveAcceptHeader(*chainman, h0)};
        AppendCase(json, first, "regtest_h0_ok",
                   "First regtest header with clock at uint32 max",
                   max_time.count(), {}, h0_hex, obs);
    }

    {
        auto test_directory{TestDirectory{"kdv_accept_future"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        const int64_t clock{(block_time - std::chrono::hours{3}).count()};
        chainman->SetClockTime(std::chrono::seconds{clock});
        DoorObs obs{ObserveAcceptHeader(*chainman, h0)};
        AppendCase(json, first, "regtest_h0_time_future",
                   "Same header appears >2h in the future",
                   clock, {}, h0_hex, obs);
    }

    {
        // h1 has valid PoW linking to h0; without warming h0 the prev is missing.
        auto test_directory{TestDirectory{"kdv_accept_missing"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        DoorObs obs{ObserveAcceptHeader(*chainman, h1)};
        AppendCase(json, first, "missing_prev",
                   "h1 without prior h0: prev not in the header tree",
                   max_time.count(), {}, h1_hex, obs);
    }

    {
        auto test_directory{TestDirectory{"kdv_accept_h1"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        DoorObs warm{ObserveAcceptHeader(*chainman, h0)};
        BOOST_CHECK(warm.accept);
        DoorObs obs{ObserveAcceptHeader(*chainman, h1)};
        AppendCase(json, first, "regtest_h0_then_h1_ok",
                   "Warm up h0 then accept h1",
                   max_time.count(), {h0_hex}, h1_hex, obs);
    }

    json << "\n  ]\n}\n";

    const fs::path out_path{out_dir / "accept_header.json"};
    {
        std::ofstream ofs{PathToString(out_path)};
        BOOST_REQUIRE(ofs);
        ofs << json.str();
    }
    BOOST_TEST_MESSAGE("Wrote " << PathToString(out_path));
}

namespace {

DoorObs ObserveValidateBlock(ChainMan& chainman,
                             const Block& block,
                             const BlockTreeEntry& entry,
                             const CoinsDb& coins_db,
                             bool& return_ok)
{
    BlockValidationState state;
    return_ok = chainman.ValidateBlock(block, entry, coins_db, state);
    DoorObs obs;
    obs.mode = ModeName(state.GetValidationMode());
    obs.result = BlockResultName(state.GetBlockValidationResult());
    obs.reject_reason = state.GetRejectReason();
    obs.accept = state.GetValidationMode() == ValidationMode::VALID;
    // Dual-channel: int return must agree with mode.
    BOOST_CHECK_EQUAL(return_ok, obs.accept);
    BlockTreeEntry best{chainman.GetBestEntry()};
    obs.tip_height = best.GetHeight();
    obs.tip_hash_hex = bytes_to_hex(best.GetHash().ToBytes());
    return obs;
}

void AppendValidateCase(std::ostringstream& out, bool& first,
                        std::string_view id, std::string_view comment,
                        int64_t clock_seconds,
                        const std::vector<std::string>& warmup_hex,
                        std::string_view block_hex,
                        bool return_ok,
                        const DoorObs& obs)
{
    if (!first) out << ",\n";
    first = false;
    out << "    {\n";
    out << "      \"id\": \"" << JsonEscape(id) << "\",\n";
    out << "      \"comment\": \"" << JsonEscape(comment) << "\",\n";
    out << "      \"context\": {\n";
    out << "        \"clock_seconds\": " << clock_seconds << ",\n";
    out << "        \"warmup_headers_hex\": [";
    for (size_t i{0}; i < warmup_hex.size(); ++i) {
        if (i) out << ", ";
        out << "\"" << warmup_hex[i] << "\"";
    }
    out << "],\n";
    out << "        \"coins\": []\n";
    out << "      },\n";
    out << "      \"block_hex\": \"" << block_hex << "\",\n";
    out << "      \"observation\": {\n";
    out << "        \"return_ok\": " << (return_ok ? "true" : "false") << ",\n";
    out << "        \"accept\": " << (obs.accept ? "true" : "false") << ",\n";
    out << "        \"mode\": \"" << obs.mode << "\",\n";
    out << "        \"result\": \"" << obs.result << "\",\n";
    out << "        \"reject_reason\": \"" << JsonEscape(obs.reject_reason) << "\",\n";
    out << "        \"tip_height\": " << obs.tip_height << ",\n";
    out << "        \"tip_hash_hex\": \"" << obs.tip_hash_hex << "\"\n";
    out << "      }\n";
    out << "    }";
}

} // namespace

BOOST_AUTO_TEST_CASE(kernel_door_vectors_validate_block_dump)
{
    const char* out_dir_env = std::getenv("KERNEL_DOOR_VECTORS_DUMP");
    if (!out_dir_env || !*out_dir_env) {
        BOOST_TEST_MESSAGE("KERNEL_DOOR_VECTORS_DUMP unset; skip dump write");
        return;
    }
    const fs::path out_dir{out_dir_env};
    fs::create_directories(out_dir);

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};

    // Process the regtest corpus once so we can identify a spending block.
    std::vector<std::string> all_header_hex;
    all_header_hex.reserve(REGTEST_BLOCK_DATA.size());
    Block block0{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Block spend_block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    bool found_spend{false};
    {
        auto build_dir{TestDirectory{"kdv_validate_build"}};
        auto blockman{create_block_manager(build_dir, /*reindex=*/false, context)};
        auto chainman{create_chainman(
            build_dir, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        for (const auto& raw : REGTEST_BLOCK_DATA) {
            Block block{hex_string_to_byte_vec(raw)};
            all_header_hex.push_back(bytes_to_hex(block.GetHeader().ToBytes()));
            bool new_block{false};
            BOOST_REQUIRE(chainman->ProcessNewBlock(block, &new_block));
            BOOST_REQUIRE(new_block);
            if (!found_spend) {
                for (const auto tx : block.Transactions()) {
                    if (!tx.IsCoinbase()) {
                        spend_block = block;
                        found_spend = true;
                        break;
                    }
                }
            }
        }
    }
    BOOST_REQUIRE(found_spend);

    const std::string block0_hex{bytes_to_hex(block0.ToBytes())};
    const std::string spend_hex{bytes_to_hex(spend_block.ToBytes())};
    const std::string spend_header_hex{bytes_to_hex(spend_block.GetHeader().ToBytes())};

    // Warmup headers for the spending block: every header up to and including it.
    std::vector<std::string> spend_warmup;
    for (const auto& h : all_header_hex) {
        spend_warmup.push_back(h);
        if (h == spend_header_hex) break;
    }
    BOOST_REQUIRE(!spend_warmup.empty());

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema_version\": 1,\n";
    json << "  \"door\": \"validate_block\",\n";
    json << "  \"network\": \"regtest\",\n";
    json << "  \"cases\": [\n";
    bool first{true};

    {
        auto test_directory{TestDirectory{"kdv_validate_coinbase"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        BOOST_REQUIRE(ObserveAcceptHeader(*chainman, block0.GetHeader()).accept);
        BlockTreeEntry entry{*chainman->GetBlockTreeEntry(block0.GetHash())};
        CoinsDb empty{};
        bool return_ok{false};
        DoorObs obs{ObserveValidateBlock(*chainman, block0, entry, empty, return_ok)};
        AppendValidateCase(json, first, "regtest_b0_coinbase_ok",
                           "Coinbase-only block with empty coin fetcher",
                           max_time.count(), {all_header_hex[0]}, block0_hex,
                           return_ok, obs);
    }

    {
        auto test_directory{TestDirectory{"kdv_validate_empty_coins"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        for (const auto& hhex : spend_warmup) {
            BlockHeader header{hex_string_to_byte_vec(hhex)};
            BOOST_REQUIRE(ObserveAcceptHeader(*chainman, header).accept);
        }
        BlockTreeEntry entry{*chainman->GetBlockTreeEntry(spend_block.GetHash())};
        CoinsDb empty{};
        bool return_ok{false};
        DoorObs obs{ObserveValidateBlock(*chainman, spend_block, entry, empty, return_ok)};
        AppendValidateCase(json, first, "regtest_spend_empty_coins",
                           "Spending block with empty coin fetcher must fail consensus",
                           max_time.count(), spend_warmup, spend_hex,
                           return_ok, obs);
    }

    json << "\n  ]\n}\n";

    const fs::path out_path{out_dir / "validate_block.json"};
    {
        std::ofstream ofs{PathToString(out_path)};
        BOOST_REQUIRE(ofs);
        ofs << json.str();
    }
    BOOST_TEST_MESSAGE("Wrote " << PathToString(out_path));
}

namespace {

struct ProcessNewBlockObs {
    bool return_ok;
    bool new_block;
    bool block_checked;
    // Validity fields only meaningful when block_checked (else null in JSON).
    bool accept;
    std::string mode;
    std::string result;
    std::string reject_reason;
    int32_t tip_height;
    std::string tip_hash_hex;
};

ProcessNewBlockObs ObserveProcessNewBlock(
    ChainMan& chainman,
    TestValidationInterface& vi,
    const Block& block)
{
    vi.ClearBlockChecked();
    bool new_block{false};
    const bool return_ok{chainman.ProcessNewBlock(block, &new_block)};

    ProcessNewBlockObs obs;
    obs.return_ok = return_ok;
    obs.new_block = new_block;
    obs.block_checked = vi.m_block_checked;
    if (vi.m_block_checked) {
        obs.mode = ModeName(vi.m_last_mode);
        obs.result = BlockResultName(vi.m_last_result);
        obs.reject_reason = vi.m_last_reject_reason;
        obs.accept = vi.m_last_mode == ValidationMode::VALID;
    } else {
        // Duplicate / already-HAVE_DATA path: AcceptBlock returns true without
        // BlockChecked. Do not invent validity fields.
        obs.accept = false;
        obs.mode.clear();
        obs.result.clear();
        obs.reject_reason.clear();
    }
    obs.tip_height = chainman.GetTipHeight();
    const auto tip_hash{chainman.GetTipBlockHash()};
    BOOST_REQUIRE(tip_hash);
    obs.tip_hash_hex = bytes_to_hex(tip_hash->ToBytes());
    return obs;
}

void AppendProcessNewBlockCase(std::ostringstream& out, bool& first,
                               std::string_view id, std::string_view comment,
                               int64_t clock_seconds,
                               const std::vector<std::string>& warmup_blocks_hex,
                               std::string_view block_hex,
                               const ProcessNewBlockObs& obs)
{
    if (!first) out << ",\n";
    first = false;
    out << "    {\n";
    out << "      \"id\": \"" << JsonEscape(id) << "\",\n";
    out << "      \"comment\": \"" << JsonEscape(comment) << "\",\n";
    out << "      \"context\": {\n";
    out << "        \"clock_seconds\": " << clock_seconds << ",\n";
    out << "        \"warmup_blocks_hex\": [";
    for (size_t i{0}; i < warmup_blocks_hex.size(); ++i) {
        if (i) out << ", ";
        out << "\"" << warmup_blocks_hex[i] << "\"";
    }
    out << "]\n";
    out << "      },\n";
    out << "      \"block_hex\": \"" << block_hex << "\",\n";
    out << "      \"observation\": {\n";
    out << "        \"return_ok\": " << (obs.return_ok ? "true" : "false") << ",\n";
    out << "        \"new_block\": " << (obs.new_block ? "true" : "false") << ",\n";
    out << "        \"block_checked\": " << (obs.block_checked ? "true" : "false") << ",\n";
    if (obs.block_checked) {
        out << "        \"accept\": " << (obs.accept ? "true" : "false") << ",\n";
        out << "        \"mode\": \"" << obs.mode << "\",\n";
        out << "        \"result\": \"" << obs.result << "\",\n";
        out << "        \"reject_reason\": \"" << JsonEscape(obs.reject_reason) << "\",\n";
    } else {
        out << "        \"accept\": null,\n";
        out << "        \"mode\": null,\n";
        out << "        \"result\": null,\n";
        out << "        \"reject_reason\": null,\n";
    }
    out << "        \"tip_height\": " << obs.tip_height << ",\n";
    out << "        \"tip_hash_hex\": \"" << obs.tip_hash_hex << "\"\n";
    out << "      }\n";
    out << "    }";
}

} // namespace

BOOST_AUTO_TEST_CASE(kernel_door_vectors_process_new_block_dump)
{
    const char* out_dir_env = std::getenv("KERNEL_DOOR_VECTORS_DUMP");
    if (!out_dir_env || !*out_dir_env) {
        BOOST_TEST_MESSAGE("KERNEL_DOOR_VECTORS_DUMP unset; skip dump write");
        return;
    }
    const fs::path out_dir{out_dir_env};
    fs::create_directories(out_dir);

    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    Block block0{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Block block1{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[1])};
    const std::string block0_hex{bytes_to_hex(block0.ToBytes())};
    const std::string block1_hex{bytes_to_hex(block1.ToBytes())};

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema_version\": 1,\n";
    json << "  \"door\": \"process_new_block\",\n";
    json << "  \"network\": \"regtest\",\n";
    json << "  \"cases\": [\n";
    bool first{true};

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_ok"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block0)};
        AppendProcessNewBlockCase(json, first, "regtest_b0_ok",
                                  "First regtest block connects; new_block true",
                                  max_time.count(), {}, block0_hex, obs);
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_dup"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        ProcessNewBlockObs warm{ObserveProcessNewBlock(*chainman, *vi, block0)};
        BOOST_CHECK(warm.return_ok);
        BOOST_CHECK(warm.new_block);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block0)};
        AppendProcessNewBlockCase(json, first, "regtest_b0_duplicate",
                                  "Duplicate of connected block; return_ok true, new_block false",
                                  max_time.count(), {block0_hex}, block0_hex, obs);
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_missing"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block1)};
        AppendProcessNewBlockCase(json, first, "missing_prev",
                                  "Second regtest block without prior b0",
                                  max_time.count(), {}, block1_hex, obs);
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_b1"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        ProcessNewBlockObs warm{ObserveProcessNewBlock(*chainman, *vi, block0)};
        BOOST_CHECK(warm.return_ok);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block1)};
        AppendProcessNewBlockCase(json, first, "regtest_b1_after_b0",
                                  "Second regtest block connects after b0 warmup",
                                  max_time.count(), {block0_hex}, block1_hex, obs);
        BOOST_REQUIRE(obs.return_ok);
        BOOST_REQUIRE(obs.new_block);
    }

    // Connect-like CheckBlock reject: mutated merkle on first block.
    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_bad_merkle"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        auto bad_bytes = hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0]);
        // CBlockHeader: version(4) + prev(32) + merkle(32); flip first merkle byte.
        BOOST_REQUIRE(bad_bytes.size() > 36);
        bad_bytes[36] ^= std::byte{0x01};
        Block bad_merkle{bad_bytes};
        const std::string bad_merkle_hex{bytes_to_hex(bad_merkle.ToBytes())};
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, bad_merkle)};
        AppendProcessNewBlockCase(json, first, "regtest_b0_bad_merkle",
                                  "First regtest block with mutated merkle root",
                                  max_time.count(), {}, bad_merkle_hex, obs);
        BOOST_CHECK(!obs.return_ok);
        BOOST_CHECK(obs.block_checked);
    }

    // Deep tip at COINBASE_MATURITY depth using coinbase-only REGTEST_BLOCK_DATA.
    // Index 101 is a multi-tx block (Ideal connects; sus currently rejects with
    // bad-txns-inputs-missingorspent) — stop before it so door pins stay shared.
    constexpr size_t deep_tip_index{99};
    BOOST_REQUIRE(REGTEST_BLOCK_DATA.size() > deep_tip_index + 1);
    std::vector<std::string> deep_warmups;
    deep_warmups.reserve(deep_tip_index + 1);
    for (size_t i{0}; i <= deep_tip_index; ++i) {
        Block b{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        deep_warmups.push_back(bytes_to_hex(b.ToBytes()));
    }
    Block block_tip{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[deep_tip_index])};
    Block block_next{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[deep_tip_index + 1])};
    const std::string block_tip_hex{bytes_to_hex(block_tip.ToBytes())};
    const std::string block_next_hex{bytes_to_hex(block_next.ToBytes())};

    auto WarmDeepTip = [&](ChainMan& chainman, TestValidationInterface& vi) {
        for (size_t i{0}; i <= deep_tip_index; ++i) {
            Block b{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
            ProcessNewBlockObs warm{ObserveProcessNewBlock(chainman, vi, b)};
            BOOST_REQUIRE(warm.return_ok);
            BOOST_REQUIRE(warm.new_block);
        }
    };

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_deep_ok"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        WarmDeepTip(*chainman, *vi);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block_next)};
        AppendProcessNewBlockCase(json, first, "deep_tip_next_ok",
                                  "Block after 100-block coinbase-only tip connects",
                                  max_time.count(), deep_warmups, block_next_hex, obs);
        BOOST_REQUIRE(obs.return_ok);
        BOOST_REQUIRE(obs.new_block);
        BOOST_REQUIRE(obs.tip_height == static_cast<int32_t>(deep_tip_index + 2));
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_deep_dup"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        WarmDeepTip(*chainman, *vi);
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, block_tip)};
        AppendProcessNewBlockCase(json, first, "deep_tip_duplicate",
                                  "Duplicate of deep tip; HAVE_DATA skip BlockChecked",
                                  max_time.count(), deep_warmups, block_tip_hex, obs);
        BOOST_CHECK(obs.return_ok);
        BOOST_CHECK(!obs.new_block);
        BOOST_CHECK(!obs.block_checked);
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_pnb_deep_bad_merkle"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
            test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        WarmDeepTip(*chainman, *vi);
        auto bad_bytes = hex_string_to_byte_vec(REGTEST_BLOCK_DATA[deep_tip_index + 1]);
        BOOST_REQUIRE(bad_bytes.size() > 36);
        bad_bytes[36] ^= std::byte{0x01};
        Block bad_next{bad_bytes};
        const std::string bad_next_hex{bytes_to_hex(bad_next.ToBytes())};
        ProcessNewBlockObs obs{ObserveProcessNewBlock(*chainman, *vi, bad_next)};
        AppendProcessNewBlockCase(json, first, "deep_tip_next_bad_merkle",
                                  "Next block after deep tip with mutated merkle",
                                  max_time.count(), deep_warmups, bad_next_hex, obs);
        BOOST_CHECK(!obs.return_ok);
        BOOST_CHECK(obs.block_checked);
    }

    json << "\n  ]\n}\n";

    const fs::path out_path{out_dir / "process_new_block.json"};
    {
        std::ofstream ofs{PathToString(out_path)};
        BOOST_REQUIRE(ofs);
        ofs << json.str();
    }
    BOOST_TEST_MESSAGE("Wrote " << PathToString(out_path));
}

namespace {

const char* TxResultName(TxValidationResult result)
{
    switch (result) {
    case TxValidationResult::UNSET: return "UNSET";
    case TxValidationResult::CONSENSUS: return "CONSENSUS";
    case TxValidationResult::INPUTS_NOT_STANDARD: return "INPUTS_NOT_STANDARD";
    case TxValidationResult::NOT_STANDARD: return "NOT_STANDARD";
    case TxValidationResult::MISSING_INPUTS: return "MISSING_INPUTS";
    case TxValidationResult::PREMATURE_SPEND: return "PREMATURE_SPEND";
    case TxValidationResult::WITNESS_MUTATED: return "WITNESS_MUTATED";
    case TxValidationResult::WITNESS_STRIPPED: return "WITNESS_STRIPPED";
    case TxValidationResult::CONFLICT: return "CONFLICT";
    case TxValidationResult::MEMPOOL_POLICY: return "MEMPOOL_POLICY";
    case TxValidationResult::NO_MEMPOOL: return "NO_MEMPOOL";
    case TxValidationResult::RECONSIDERABLE: return "RECONSIDERABLE";
    case TxValidationResult::UNKNOWN: return "UNKNOWN";
    }
    return "UNKNOWN";
}

struct CheckTxObs {
    bool return_ok;
    bool accept;
    std::string mode;
    std::string result;
    std::string reject_reason;
    int32_t tip_height;
    std::string tip_hash_hex;
};

CheckTxObs ObserveCheckTxAtTip(ChainMan& chainman, const Transaction& tx)
{
    TxValidationState state;
    const bool return_ok{chainman.CheckTxAtTip(tx, state)};
    CheckTxObs obs;
    obs.return_ok = return_ok;
    obs.mode = ModeName(state.GetValidationMode());
    obs.result = TxResultName(state.GetTxValidationResult());
    obs.reject_reason = state.GetRejectReason();
    obs.accept = state.GetValidationMode() == ValidationMode::VALID;
    BOOST_CHECK_EQUAL(return_ok, obs.accept);
    obs.tip_height = chainman.GetTipHeight();
    const auto tip_hash{chainman.GetTipBlockHash()};
    BOOST_REQUIRE(tip_hash);
    obs.tip_hash_hex = bytes_to_hex(tip_hash->ToBytes());
    return obs;
}

void AppendCheckTxCase(std::ostringstream& out, bool& first,
                       std::string_view id, std::string_view comment,
                       int64_t clock_seconds,
                       const std::vector<std::string>& warmup_blocks_hex,
                       std::string_view tx_hex,
                       const CheckTxObs& obs)
{
    if (!first) out << ",\n";
    first = false;
    out << "    {\n";
    out << "      \"id\": \"" << JsonEscape(id) << "\",\n";
    out << "      \"comment\": \"" << JsonEscape(comment) << "\",\n";
    out << "      \"context\": {\n";
    out << "        \"clock_seconds\": " << clock_seconds << ",\n";
    out << "        \"warmup_blocks_hex\": [";
    for (size_t i{0}; i < warmup_blocks_hex.size(); ++i) {
        if (i) out << ", ";
        out << "\"" << warmup_blocks_hex[i] << "\"";
    }
    out << "]\n";
    out << "      },\n";
    out << "      \"tx_hex\": \"" << tx_hex << "\",\n";
    out << "      \"observation\": {\n";
    out << "        \"return_ok\": " << (obs.return_ok ? "true" : "false") << ",\n";
    out << "        \"accept\": " << (obs.accept ? "true" : "false") << ",\n";
    out << "        \"mode\": \"" << obs.mode << "\",\n";
    out << "        \"result\": \"" << obs.result << "\",\n";
    out << "        \"reject_reason\": \"" << JsonEscape(obs.reject_reason) << "\",\n";
    out << "        \"tip_height\": " << obs.tip_height << ",\n";
    out << "        \"tip_hash_hex\": \"" << obs.tip_hash_hex << "\"\n";
    out << "      }\n";
    out << "    }";
}

} // namespace

BOOST_AUTO_TEST_CASE(kernel_door_vectors_check_tx_at_tip_dump)
{
    const char* out_dir_env = std::getenv("KERNEL_DOOR_VECTORS_DUMP");
    if (!out_dir_env || !*out_dir_env) {
        BOOST_TEST_MESSAGE("KERNEL_DOOR_VECTORS_DUMP unset; skip dump write");
        return;
    }
    const fs::path out_dir{out_dir_env};
    fs::create_directories(out_dir);

    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    Block block0{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Transaction coinbase{block0.GetTransaction(0)};
    BOOST_REQUIRE(coinbase.IsCoinbase());
    const std::string coinbase_hex{bytes_to_hex(coinbase.ToBytes())};

    // Final (locktime 0, sequence max) non-coinbase spending a missing outpoint.
    // Corpus spend txs often fail CheckFinalTxAtTip first at height 0.
    Transaction missing_tx{hex_string_to_byte_vec(
        "02000000010000000000000000000000000000000000000000000000000000000000000000"
        "0000000000ffffffff0100e1f505000000000000000000")};
    BOOST_REQUIRE(!missing_tx.IsCoinbase());
    const std::string missing_hex{bytes_to_hex(missing_tx.ToBytes())};

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema_version\": 1,\n";
    json << "  \"door\": \"check_tx_at_tip\",\n";
    json << "  \"network\": \"regtest\",\n";
    json << "  \"cases\": [\n";
    bool first{true};

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto context{create_context(notifications, ChainType::REGTEST)};
        auto test_directory{TestDirectory{"kdv_check_tx_coinbase"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        CheckTxObs obs{ObserveCheckTxAtTip(*chainman, coinbase)};
        AppendCheckTxCase(json, first, "coinbase_rejected",
                          "Coinbase is never valid for check_tx_at_tip",
                          max_time.count(), {}, coinbase_hex, obs);
    }

    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto context{create_context(notifications, ChainType::REGTEST)};
        auto test_directory{TestDirectory{"kdv_check_tx_missing"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);
        CheckTxObs obs{ObserveCheckTxAtTip(*chainman, missing_tx)};
        AppendCheckTxCase(json, first, "missing_inputs",
                          "Final non-coinbase at genesis tip: inputs not in UTXO",
                          max_time.count(), {}, missing_hex, obs);
    }

    // Funded VALID: connect corpus until the first spending block, then check that
    // spend tx at the prior tip (inputs mature / present, block not yet connected).
    {
        auto notifications{std::make_shared<TestKernelNotifications>()};
        auto vi{std::make_shared<TestValidationInterface>()};
        auto context{create_context(notifications, ChainType::REGTEST, vi)};
        auto test_directory{TestDirectory{"kdv_check_tx_funded"}};
        auto blockman{create_block_manager(test_directory, /*reindex=*/false, context)};
        auto chainman{create_chainman(
        test_directory, /*wipe_chainstate=*/false, /*chainstate_db_in_memory=*/true, context, blockman)};
        chainman->SetClockTime(max_time);

        std::vector<std::string> warmup_hex;
        Block spend_block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
        Transaction spend_tx{block0.GetTransaction(0)};
        bool found_spend{false};
        for (const auto& raw : REGTEST_BLOCK_DATA) {
            Block block{hex_string_to_byte_vec(raw)};
            if (!found_spend) {
                for (const auto tx : block.Transactions()) {
                    if (!tx.IsCoinbase()) {
                        spend_block = block;
                        spend_tx = Transaction{tx};
                        found_spend = true;
                        break;
                    }
                }
                if (found_spend) {
                    break;
                }
            }
            bool new_block{false};
            BOOST_REQUIRE(chainman->ProcessNewBlock(block, &new_block));
            BOOST_REQUIRE(new_block);
            warmup_hex.push_back(bytes_to_hex(block.ToBytes()));
        }
        BOOST_REQUIRE(found_spend);
        BOOST_REQUIRE(!spend_tx.IsCoinbase());

        CheckTxObs obs{ObserveCheckTxAtTip(*chainman, spend_tx)};
        AppendCheckTxCase(json, first, "funded_spend_valid",
                          "Non-coinbase corpus spend at tip after prior blocks connected",
                          max_time.count(), warmup_hex,
                          bytes_to_hex(spend_tx.ToBytes()), obs);
        BOOST_REQUIRE(obs.accept);
    }

    json << "\n  ]\n}\n";

    const fs::path out_path{out_dir / "check_tx_at_tip.json"};
    {
        std::ofstream ofs{PathToString(out_path)};
        BOOST_REQUIRE(ofs);
        ofs << json.str();
    }
    BOOST_TEST_MESSAGE("Wrote " << PathToString(out_path));
}
