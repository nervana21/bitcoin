// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util/connect_block.h>
#include <test/util/time.h>
#include <util/check.h>
#include <validation.h>

#include <cstdint>
#include <vector>

namespace {

void initialize_connect_block()
{
    GetConnectBlockFuzzHarness().Initialize();
}

FUZZ_TARGET(connect_block, .init = initialize_connect_block)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    auto& harness = GetConnectBlockFuzzHarness();
    FakeNodeClock clock{harness.blocks.back()->Time() + 2s};

    LOCK(::cs_main);
    harness.setup->m_node.chainman->m_validation_cache.m_script_execution_cache.TestOnlyReset();
    Chainstate& active_chainstate = harness.setup->m_node.chainman->ActiveChainstate();
    CBlockIndex* active_tip = active_chainstate.m_chain.Tip();
    Assert(active_tip->GetBlockHash() == harness.blocks.back()->GetHash());
    CCoinsViewCache active_coins(&active_chainstate.CoinsTip());

    std::vector<CTxIn> additional_txins;
    CBlock block = harness.ConsumeBlock(fuzzed_data_provider, *harness.blocks.back(),
                                        active_tip->nHeight + 1, additional_txins);

    // Duplicate a transaction (not the coinbase) from the previous block
    // to hit the BIP30 check.
    if (fuzzed_data_provider.ConsumeBool()) {
        const auto& duplicates = harness.blocks.back()->vtx;
        block.vtx.push_back(duplicates[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, duplicates.size() - 1)]);
    }

    uint256 current_hash = block.GetHash();
    CBlockIndex new_index(block);
    new_index.pprev = active_tip;
    new_index.nHeight = active_tip->nHeight + 1;
    new_index.phashBlock = &current_hash;

    BlockValidationState state;
    auto connect_result = active_chainstate.ConnectBlock(block,
                                                         state,
                                                         &new_index,
                                                         active_coins,
                                                         /*fJustCheck=*/true);
    Assert(bool(connect_result) == state.IsValid());
}

} // namespace
