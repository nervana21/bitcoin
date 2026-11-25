// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_FUZZ_UTIL_CONNECT_BLOCK_H
#define BITCOIN_TEST_FUZZ_UTIL_CONNECT_BLOCK_H

#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <cstdint>
#include <memory>
#include <vector>

class CBlockIndex;
namespace kernel {
class Chainstate;
} // namespace kernel

/**
 * Shared tip fixture and spend-aware block/tx builders for connect_block and
 * process_new_block fuzz targets.
 */
struct ConnectBlockFuzzHarness {
    TestingSetup* setup{nullptr};
    /** Height-indexed blocks (genesis at 0). */
    std::vector<std::shared_ptr<CBlock>> blocks;
    /** Spend scripts for outs on the fixture chain (may be spent or immature). */
    std::vector<CTxIn> spend_candidate_txins;

    CScript p2sh_op_true;
    CScript p2sh_op_true_unlock;
    CScript taproot_op_true;
    std::vector<std::vector<uint8_t>> taproot_op_true_witness;

    uint256 fixture_tip_hash{};
    int fixture_tip_height{0};

    /** Build REGTEST tip (2*COINBASE_MATURITY + extras block). Call once per process. */
    void Initialize();

    /**
     * Restore active tip to the fixture after ProcessNewBlock mutations by
     * recreating chainman and replaying stored fixture blocks (no remine).
     */
    void EnsureFixtureTip();

    CTransactionRef ConsumeTransaction(FuzzedDataProvider& fuzzed_data_provider,
                                       std::vector<CTxIn>& additional_txins,
                                       bool coinbase = false,
                                       int target_height = 0);

    CBlock ConsumeBlock(FuzzedDataProvider& fuzzed_data_provider,
                        const CBlock& prev_block,
                        int target_height,
                        std::vector<CTxIn>& additional_txins);

private:
    void InitTaprootScript();
    void RecreateChainman();
    void MineInitialFixture();
    void ReplayFixtureBlocks();
    void LoadCurrentBlock(kernel::Chainstate& chainstate, CBlockIndex* current_block);
    void LoadCurrentChain();
    void AddExtraTxsToMempool();
    CTxIn GetSpendingScript(const CTransaction& tx, uint32_t vout_index) const;
    void MaybeAddSpendCandidate(std::vector<CTxIn>& pool, const CTransaction& tx, uint32_t vout_index) const;
};

/** Process-wide harness instance for FUZZ_TARGET init callbacks. */
ConnectBlockFuzzHarness& GetConnectBlockFuzzHarness();

#endif // BITCOIN_TEST_FUZZ_UTIL_CONNECT_BLOCK_H
