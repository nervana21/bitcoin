// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <kernel/chainstatemanager.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util/connect_block.h>
#include <test/util/time.h>
#include <util/check.h>
#include <validation.h>
#include <validationinterface.h>

#include <cstdint>
#include <memory>
#include <vector>

namespace {

/** Captures BlockChecked for door-faithful dual-channel checks. */
struct ProcessNewBlockChecked final : public CValidationInterface {
    bool fired{false};
    BlockValidationState state;

    void BlockChecked(const std::shared_ptr<const CBlock>&, const BlockValidationState& state_in) override
    {
        fired = true;
        state = state_in;
    }

    void Clear()
    {
        fired = false;
        state = BlockValidationState{};
    }
};

void initialize_process_new_block()
{
    GetConnectBlockFuzzHarness().Initialize();
}

FUZZ_TARGET(process_new_block, .init = initialize_process_new_block)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    auto& harness = GetConnectBlockFuzzHarness();

    // ProcessNewBlock mutates tip/index; restore fixture before each input.
    harness.EnsureFixtureTip();

    FakeNodeClock clock{harness.blocks.back()->Time() + 2s};

    CBlock block;
    int target_height{0};
    {
        LOCK(::cs_main);
        harness.setup->m_node.chainman->m_validation_cache.m_script_execution_cache.TestOnlyReset();
        Chainstate& active_chainstate = harness.setup->m_node.chainman->ActiveChainstate();
        CBlockIndex* active_tip = active_chainstate.m_chain.Tip();
        Assert(active_tip->GetBlockHash() == harness.blocks.back()->GetHash());
        target_height = active_tip->nHeight + 1;

        std::vector<CTxIn> additional_txins;
        block = harness.ConsumeBlock(fuzzed_data_provider, *harness.blocks.back(), target_height, additional_txins);

        // Duplicate a non-coinbase tx from the tip block (BIP30 path).
        if (fuzzed_data_provider.ConsumeBool()) {
            const auto& duplicates = harness.blocks.back()->vtx;
            block.vtx.push_back(duplicates[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, duplicates.size() - 1)]);
        }
    }

    auto vi = std::make_shared<ProcessNewBlockChecked>();
    harness.setup->m_node.validation_signals->RegisterSharedValidationInterface(vi);
    vi->Clear();

    auto block_ptr = std::make_shared<const CBlock>(block);
    bool new_block{false};
    kernel::FlushResult<void, kernel::AbortFailure> process_result;
    // Same flags as btck_process_new_block.
    const bool accepted = harness.setup->m_node.chainman->ProcessNewBlock(
        block_ptr, /*force_processing=*/true, /*min_pow_checked=*/true, &new_block, process_result);

    harness.setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
    harness.setup->m_node.validation_signals->UnregisterSharedValidationInterface(vi);

    // Door-faithful dual-channel: when BlockChecked fires, return agrees with
    // state.IsValid(). HAVE_DATA duplicates may skip BlockChecked (return_ok
    // true, new_block false) — do not invent a ConnectBlock-style assert then.
    if (vi->fired) {
        Assert(accepted == vi->state.IsValid());
    }
}

} // namespace
