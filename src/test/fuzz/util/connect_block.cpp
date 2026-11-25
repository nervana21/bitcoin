// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/fuzz/util/connect_block.h>

#include <addresstype.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <kernel/chainstatemanager.h>
#include <node/block_template_manager.h>
#include <node/kernel_notifications.h>
#include <node/mining_types.h>
#include <node/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <sync.h>
#include <test/fuzz/util.h>
#include <test/util/mining.h>
#include <test/util/script.h>
#include <test/util/time.h>
#include <txmempool.h>
#include <util/check.h>
#include <validation.h>

#include <algorithm>
#include <utility>

ConnectBlockFuzzHarness& GetConnectBlockFuzzHarness()
{
    static ConnectBlockFuzzHarness harness;
    return harness;
}

void ConnectBlockFuzzHarness::InitTaprootScript()
{
    p2sh_op_true = CScript() << OP_HASH160 << ToByteVector(ScriptHash(CScript() << OP_TRUE)) << OP_EQUAL;
    p2sh_op_true_unlock = CScript() << MakeUCharSpan(CScript() << OP_TRUE);

    uint256 merkle_tree_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, MakeUCharSpan(CScript() << OP_TRUE));
    uint256 internal_key{std::vector<uint8_t>(32, 1)};
    auto res = XOnlyPubKey(internal_key).CreateTapTweak(&merkle_tree_hash);
    Assert(res.has_value());
    auto control = ToByteVector(internal_key);
    control.insert(control.begin(), TAPROOT_LEAF_TAPSCRIPT | (res->second ? 1 : 0));

    taproot_op_true = CScript() << OP_1 << ToByteVector(res->first);
    taproot_op_true_witness.clear();
    taproot_op_true_witness.emplace_back(ToByteVector(CScript() << OP_TRUE));
    taproot_op_true_witness.emplace_back(std::move(control));
}

CTxIn ConnectBlockFuzzHarness::GetSpendingScript(const CTransaction& tx, uint32_t vout_index) const
{
    Assert(vout_index < tx.vout.size());
    const CTxOut& output = tx.vout[vout_index];

    CTxIn res{COutPoint(tx.GetHash(), vout_index)};
    if (output.scriptPubKey == P2WSH_OP_TRUE) {
        res.scriptSig = CScript();
        res.scriptWitness = CScriptWitness{{WITNESS_STACK_ELEM_OP_TRUE}};
    } else if (output.scriptPubKey == p2sh_op_true) {
        res.scriptSig = p2sh_op_true_unlock;
    } else if (output.scriptPubKey == CScript()) {
        res.scriptSig = CScript() << OP_TRUE;
    } else if (output.scriptPubKey == taproot_op_true) {
        res.scriptSig = CScript();
        res.scriptWitness = CScriptWitness{taproot_op_true_witness};
    }

    return res;
}

void ConnectBlockFuzzHarness::MaybeAddSpendCandidate(std::vector<CTxIn>& pool, const CTransaction& tx, uint32_t vout_index) const
{
    Assert(vout_index < tx.vout.size());
    if (tx.vout[vout_index].scriptPubKey.IsUnspendable()) return;
    pool.push_back(GetSpendingScript(tx, vout_index));
}

void ConnectBlockFuzzHarness::LoadCurrentBlock(kernel::Chainstate& chainstate, CBlockIndex* current_block)
{
    Assert(current_block->nHeight >= 0);
    if (blocks.size() <= (size_t)current_block->nHeight) {
        blocks.resize(current_block->nHeight + 1);
    }

    blocks[current_block->nHeight] = std::make_shared<CBlock>();
    Assert(chainstate.m_blockman.ReadBlock(*blocks[current_block->nHeight], *current_block));

    for (const auto& tx : blocks[current_block->nHeight]->vtx) {
        for (uint32_t vout_index{0}; vout_index < tx->vout.size(); ++vout_index) {
            MaybeAddSpendCandidate(spend_candidate_txins, *tx, vout_index);
        }
    }
}

void ConnectBlockFuzzHarness::LoadCurrentChain()
{
    blocks.clear();
    spend_candidate_txins.clear();

    {
        LOCK(::cs_main);
        auto& chainstate = Assert(setup->m_node.chainman)->ActiveChainstate();
        Assert(setup->m_node.mempool);

        auto current_block = chainstate.m_chain.Tip();
        while (current_block != nullptr) {
            LoadCurrentBlock(chainstate, current_block);
            current_block = current_block->pprev;
        }
    }

    std::reverse(spend_candidate_txins.begin(), spend_candidate_txins.end());
}

void ConnectBlockFuzzHarness::RecreateChainman()
{
    SetMockTime(setup->m_node.chainman->GetParams().GenesisBlock().Time());
    setup->m_node.block_template_manager.reset();
    setup->m_node.chainman.reset();
    setup->m_node.blockman.reset();
    setup->m_node.notifications->m_shutdown_on_fatal_error = false;
    setup->m_make_chainman();
    setup->CreateBlockTemplateManager();
    setup->LoadVerifyActivateChainstate();
}

void ConnectBlockFuzzHarness::MineInitialFixture()
{
    for (int i{0}; i < 2 * COINBASE_MATURITY; ++i) {
        node::BlockCreateOptions options;
        options.coinbase_output_script = P2WSH_OP_TRUE;
        MineBlock(setup->m_node, options);
    }
    setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

void ConnectBlockFuzzHarness::AddExtraTxsToMempool()
{
    Assert(setup->m_node.mempool->size() == 0);
    for (size_t i{1}; i <= 10; ++i) {
        CMutableTransaction ctx;
        ctx.version = CTransaction::CURRENT_VERSION;
        ctx.vin.resize(1);
        ctx.vin[0] = spend_candidate_txins[i];
        ctx.vout.resize(4);
        ctx.vout[0].nValue = CAmount(15 * COIN);
        ctx.vout[0].scriptPubKey = P2WSH_OP_TRUE;
        ctx.vout[1].nValue = CAmount(15 * COIN);
        ctx.vout[1].scriptPubKey = p2sh_op_true;
        ctx.vout[2].nValue = CAmount(10 * COIN);
        ctx.vout[2].scriptPubKey = taproot_op_true;
        ctx.vout[3].nValue = CAmount(10 * COIN);
        ctx.vout[3].scriptPubKey = CScript();

        auto [ctx_result, ctx_flush] = node::ProcessTransaction(MakeTransactionRef(ctx), setup->m_node);
        Assert(ctx_result.m_result_type == MempoolAcceptResult::ResultType::VALID);
        Assert(setup->m_node.mempool->size() == i);
        setup->m_node.mempool->PrioritiseTransaction(ctx.GetHash(), COIN);
    }
}

void ConnectBlockFuzzHarness::ReplayFixtureBlocks()
{
    Assert(!blocks.empty());
    // Height 0 is genesis (already active). Replay 1..tip.
    for (size_t h{1}; h < blocks.size(); ++h) {
        Assert(blocks[h]);
        auto block_ptr = std::make_shared<const CBlock>(*blocks[h]);
        bool new_block{false};
        kernel::FlushResult<void, kernel::AbortFailure> process_result;
        const bool ok = setup->m_node.chainman->ProcessNewBlock(
            block_ptr, /*force_processing=*/true, /*min_pow_checked=*/true, &new_block, process_result);
        Assert(ok);
        Assert(new_block);
    }
    setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
    {
        LOCK(::cs_main);
        Assert(setup->m_node.chainman->ActiveChain().Tip()->GetBlockHash() == fixture_tip_hash);
        Assert(setup->m_node.chainman->ActiveChain().Tip()->nHeight == fixture_tip_height);
    }
}

void ConnectBlockFuzzHarness::Initialize()
{
    if (setup && fixture_tip_height > 0) {
        return;
    }

    static auto testing_setup = MakeNoLogFileContext<TestingSetup>(
        /*chain_type=*/ChainType::REGTEST, TestOpts{
                                               .extra_args = {
                                                   "-minrelaytxfee=0",
                                                   "-acceptnonstdtxn",
                                               },
                                           });
    setup = testing_setup.get();

    InitTaprootScript();
    RecreateChainman();
    MineInitialFixture();
    LoadCurrentChain();
    AddExtraTxsToMempool();

    node::BlockCreateOptions options;
    options.coinbase_output_script = P2WSH_OP_TRUE;
    MineBlock(setup->m_node, options);
    Assert(setup->m_node.mempool->size() == 0);

    {
        LOCK(::cs_main);
        auto& chainstate = Assert(setup->m_node.chainman)->ActiveChainstate();
        auto* current_block = chainstate.m_chain.Tip();
        // Append tip outs only (chain outs already in spend_candidate_txins).
        LoadCurrentBlock(chainstate, current_block);
        fixture_tip_hash = current_block->GetBlockHash();
        fixture_tip_height = current_block->nHeight;
    }
}

void ConnectBlockFuzzHarness::EnsureFixtureTip()
{
    Assert(setup);
    Assert(!blocks.empty());
    {
        LOCK(::cs_main);
        const auto* tip = setup->m_node.chainman->ActiveChain().Tip();
        if (tip->GetBlockHash() == fixture_tip_hash && tip->nHeight == fixture_tip_height) {
            return;
        }
    }
    RecreateChainman();
    ReplayFixtureBlocks();
}

CTransactionRef ConnectBlockFuzzHarness::ConsumeTransaction(FuzzedDataProvider& fuzzed_data_provider,
                                                            std::vector<CTxIn>& additional_txins,
                                                            bool coinbase,
                                                            int target_height)
{
    CMutableTransaction tx;
    tx.version = fuzzed_data_provider.ConsumeBool() ?
                     CTransaction::CURRENT_VERSION :
                     fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    tx.nLockTime = fuzzed_data_provider.ConsumeBool() ?
                       0 :
                       fuzzed_data_provider.ConsumeIntegral<uint32_t>();

    if (coinbase) {
        tx.vin.resize(1);
        tx.vin[0].prevout.SetNull();
        if (fuzzed_data_provider.ConsumeBool()) {
            tx.vin[0].scriptSig = CScript() << target_height;
        } else {
            auto script_sig = ConsumeRandomLengthByteVector<unsigned char>(fuzzed_data_provider, 100);
            tx.vin[0].scriptSig.assign(script_sig.begin(), script_sig.end());
        }
    } else {
        LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 10) {
            auto& txin = tx.vin.emplace_back();
            uint32_t input_index = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(
                0, spend_candidate_txins.size() + additional_txins.size() - 1);
            if (input_index < spend_candidate_txins.size()) {
                txin = spend_candidate_txins[input_index];
            } else {
                Assert((input_index - spend_candidate_txins.size()) < additional_txins.size());
                txin = additional_txins[input_index - spend_candidate_txins.size()];
            }

            if (fuzzed_data_provider.ConsumeBool()) {
                txin.nSequence = ConsumeSequence(fuzzed_data_provider);
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                txin.prevout.n = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                txin.prevout.hash = Txid::FromUint256(ConsumeUInt256(fuzzed_data_provider));
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                txin.scriptSig = ConsumeScript(fuzzed_data_provider);
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                std::vector<std::vector<unsigned char>> stack;
                LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 10) {
                    stack.push_back(ConsumeRandomLengthByteVector<unsigned char>(fuzzed_data_provider, 100));
                }
                txin.scriptWitness = CScriptWitness{stack};
            }
        }
    }

    LIMITED_WHILE(tx.vout.empty() || fuzzed_data_provider.ConsumeBool(), 10) {
        auto& txout = tx.vout.emplace_back();
        txout.nValue = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(-10, 50 * COIN + 10);

        CallOneOf(
            fuzzed_data_provider,
            [&] {
                txout.scriptPubKey = P2WSH_OP_TRUE;
            },
            [&] {
                txout.scriptPubKey = p2sh_op_true;
            },
            [&] {
                txout.scriptPubKey = taproot_op_true;
            },
            [&] {
                txout.scriptPubKey = CScript();
            },
            [&] {
                txout.scriptPubKey = ConsumeScript(fuzzed_data_provider);
            });
    }

    auto res = MakeTransactionRef(tx);

    if (!coinbase) {
        for (uint32_t i{0}; i < res->vout.size(); ++i) {
            MaybeAddSpendCandidate(additional_txins, *res, i);
        }
    }

    return res;
}

CBlock ConnectBlockFuzzHarness::ConsumeBlock(FuzzedDataProvider& fuzzed_data_provider,
                                            const CBlock& prev_block,
                                            int target_height,
                                            std::vector<CTxIn>& additional_txins)
{
    CBlock block;

    block.nVersion = blocks.back()->nVersion;
    block.hashPrevBlock = prev_block.GetHash();
    block.nTime = blocks.back()->nTime + 2;
    block.nBits = blocks.back()->nBits;

    if (fuzzed_data_provider.ConsumeBool()) {
        block.nVersion = fuzzed_data_provider.ConsumeIntegral<int32_t>();
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        block.hashPrevBlock = ConsumeUInt256(fuzzed_data_provider);
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        block.nTime = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        block.nBits = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    }

    block.vtx.push_back(ConsumeTransaction(fuzzed_data_provider, additional_txins, true, target_height));

    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 5) {
        block.vtx.push_back(ConsumeTransaction(fuzzed_data_provider, additional_txins));
    }

    if (fuzzed_data_provider.ConsumeBool()) {
        setup->m_node.chainman->GenerateCoinbaseCommitment(block, nullptr);
    }

    block.hashMerkleRoot = BlockMerkleRoot(block);
    if (fuzzed_data_provider.ConsumeBool()) {
        block.hashMerkleRoot = ConsumeUInt256(fuzzed_data_provider);
    }

    block.nNonce = fuzzed_data_provider.ConsumeIntegral<uint32_t>();

    return block;
}
