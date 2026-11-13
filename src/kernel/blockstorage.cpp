// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blockstorage.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <crypto/hex_base.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/blockmanager_opts.h>
#include <kernel/blocktreestorage.h>
#include <kernel/chainparams.h>
#include <kernel/error.h>
#include <kernel/legacy_leveldb.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <kernel/types.h>
#include <logging/timer.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <signet.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/expected.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/log.h>
#include <util/obfuscation.h>
#include <util/overflow.h>
#include <util/result.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/syserror.h>
#include <util/translation.h>
#include <validation.h>

#include <cerrno>
#include <compare>
#include <cstddef>
#include <cstdio>
#include <exception>
#include <map>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <variant>

using kernel::AbortFailure;
using kernel::FlushResult;
using kernel::FlushStatus;
using kernel::Interrupted;
using kernel::InterruptResult;

#define LOG_REQUIRE_CONTEXT true

namespace kernel {

bool CBlockIndexWorkComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    // First sort by most total work, ...
    if (pa->nChainWork > pb->nChainWork) return false;
    if (pa->nChainWork < pb->nChainWork) return true;

    // ... then by earliest activatable time, ...
    if (pa->nSequenceId < pb->nSequenceId) return false;
    if (pa->nSequenceId > pb->nSequenceId) return true;

    // Use pointer address as tie breaker (should only happen with blocks
    // loaded from disk, as those share the same id: 0 for blocks on the
    // best chain, 1 for all others).
    if (pa < pb) return false;
    if (pa > pb) return true;

    // Identical blocks.
    return false;
}

bool CBlockIndexHeightOnlyComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    return pa->nHeight < pb->nHeight;
}

std::vector<CBlockIndex*> BlockManager::GetAllBlockIndices()
{
    LOCK(m_index_mutex);
    std::vector<CBlockIndex*> rv;
    rv.reserve(m_block_index.size());
    for (auto& [_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash)
{
    LOCK(m_index_mutex);
    BlockMap::iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash) const
{
    LOCK(m_index_mutex);
    BlockMap::const_iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

CBlockIndex* BlockManager::BestHeader() const
{
    LOCK(m_index_mutex);
    return m_best_header;
}

void BlockManager::SetBestHeader(CBlockIndex* header)
{
    LOCK(m_index_mutex);
    m_best_header = header;
}

void BlockManager::SeedBestHeader(CBlockIndex* tip)
{
    LOCK(m_index_mutex);
    if (m_best_header == nullptr) {
        m_best_header = tip;
    }
}

CBlockIndex* BlockManager::AddToBlockIndex(const CBlockHeader& block)
{
    AssertLockHeld(cs_main);
    LOCK(m_index_mutex);

    auto [mi, inserted] = m_block_index.try_emplace(block.GetHash(), block);
    if (!inserted) {
        return &mi->second;
    }
    CBlockIndex* pindexNew = &(*mi).second;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = SEQ_ID_INIT_FROM_DISK;

    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = m_block_index.find(block.hashPrevBlock);
    if (miPrev != m_block_index.end()) {
        pindexNew->pprev = &(*miPrev).second;
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof(*pindexNew);
    pindexNew->RaiseValidity(BLOCK_VALID_TREE);
    if (m_best_header == nullptr || m_best_header->nChainWork < pindexNew->nChainWork) {
        m_best_header = pindexNew;
    }

    m_dirty_blockindex.insert(pindexNew);

    return pindexNew;
}

void BlockManager::AddUnlinkedBlock(CBlockIndex* block)
{
    AssertLockHeld(cs_main);
    Assume(block != nullptr);
    Assume(block->nStatus & BLOCK_HAVE_DATA);
    auto range = m_blocks_unlinked.equal_range(block->pprev);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second == block) return;  // don't insert duplicates
    }
    m_blocks_unlinked.emplace(block->pprev, block);
}

void BlockManager::PruneOneBlockFileImpl(const int fileNumber)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_blockfile_mutex);
    LOCK(m_index_mutex);

    for (auto& entry : m_block_index) {
        CBlockIndex* pindex = &entry.second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            m_dirty_blockindex.insert(pindex);

            // Prune from m_blocks_unlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // m_blocks_unlinked or setBlockIndexCandidates.
            auto range = m_blocks_unlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    m_blocks_unlinked.erase(_it);
                }
            }
        }
    }

    m_blockfile_info.at(fileNumber) = CBlockFileInfo{};
    m_dirty_fileinfo.insert(fileNumber);
}

void BlockManager::FindFilesToPruneManual(
    std::set<int>& setFilesToPrune,
    int nManualPruneHeight,
    const Chainstate& chain)
{
    assert(IsPruneMode() && nManualPruneHeight > 0);

    LOCK(cs_main);
    LOCK(m_blockfile_mutex);
    if (chain.m_chain.Height() < 0) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chain.GetPruneRange(nManualPruneHeight);

    int count = 0;
    for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
        const auto& fileinfo = m_blockfile_info[fileNumber];
        if (fileinfo.nSize == 0 || fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
            continue;
        }

        PruneOneBlockFileImpl(fileNumber);
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogInfo(m_log, "[%s] Prune (Manual): prune_height=%d removed %d blk/rev pairs",
        chain.GetRole(), last_block_can_prune, count);
}

void BlockManager::FindFilesToPrune(
    std::set<int>& setFilesToPrune,
    int last_prune,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    LOCK2(cs_main, m_blockfile_mutex);
    // Compute `target` value with maximum size (in bytes) of blocks below the
    // `last_prune` height which should be preserved and not pruned. The
    // `target` value will be derived from the -prune preference provided by the
    // user. If there is a historical chainstate being used to populate indexes
    // and validate the snapshot, the target is divided by two so half of the
    // block storage will be reserved for the historical chainstate, and the
    // other half will be reserved for the most-work chainstate.
    const int num_chainstates{chainman.HistoricalChainstate() ? 2 : 1};
    const auto target = std::max(
        MIN_DISK_SPACE_FOR_BLOCK_FILES, GetPruneTarget() / num_chainstates);
    const uint64_t target_sync_height{static_cast<uint64_t>(WITH_LOCK(m_index_mutex, return m_best_header->nHeight))};

    if (chain.m_chain.Height() < 0 || target == 0) {
        return;
    }
    if (static_cast<uint64_t>(chain.m_chain.Height()) <= chainman.GetParams().PruneAfterHeight()) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chain.GetPruneRange(last_prune);

    uint64_t nCurrentUsage = CalculateCurrentUsageImpl();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count = 0;

    if (nCurrentUsage + nBuffer >= target) {
        // On a prune event, the chainstate DB is flushed.
        // To avoid excessive prune events negating the benefit of high dbcache
        // values, we should not prune too rapidly.
        // So when pruning in IBD, increase the buffer to avoid a re-prune too soon.
        const auto chain_tip_height = chain.m_chain.Height();
        if (chainman.IsInitialBlockDownload() && target_sync_height > (uint64_t)chain_tip_height) {
            // Since this is only relevant during IBD, we assume blocks are at least 1 MB on average
            static constexpr uint64_t average_block_size = 1000000;  /* 1 MB */
            const uint64_t remaining_blocks = target_sync_height - chain_tip_height;
            nBuffer += average_block_size * remaining_blocks;
        }

        for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
            const auto& fileinfo = m_blockfile_info[fileNumber];
            nBytesToPrune = fileinfo.nSize + fileinfo.nUndoSize;

            if (fileinfo.nSize == 0) {
                continue;
            }

            if (nCurrentUsage + nBuffer < target) { // are we below our target?
                break;
            }

            // don't prune files that could have a block that's not within the allowable
            // prune range for the chain being pruned.
            if (fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
                continue;
            }

            PruneOneBlockFileImpl(fileNumber);
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    const util::log::Context log_prune{BCLog::PRUNE, m_log.logger};
    LogDebug(log_prune, "[%s] target=%dMiB actual=%dMiB diff=%dMiB min_height=%d max_prune_height=%d removed %d blk/rev pairs\n",
             chain.GetRole(), target / 1_MiB, nCurrentUsage / 1_MiB,
             (int64_t(target) - int64_t(nCurrentUsage)) / int64_t(1_MiB),
             min_block_to_prune, last_block_can_prune, count);
}

void BlockManager::UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info) {
    AssertLockHeld(::cs_main);
    m_prune_locks[name] = lock_info;
}

bool BlockManager::DeletePruneLock(const std::string& name)
{
    AssertLockHeld(::cs_main);
    return m_prune_locks.erase(name) > 0;
}

int BlockManager::GetLastPrunableHeight(int last_prune) const
{
    AssertLockHeld(::cs_main);
    std::optional<std::string> limiting_lock; // prune lock that actually was the limiting factor, only used for logging

    for (const auto& prune_lock : m_prune_locks) {
        if (prune_lock.second.height_first == std::numeric_limits<int>::max()) continue;
        // Remove the buffer and one additional block here to get actual height that is outside of the buffer
        const int lock_height{prune_lock.second.height_first - PRUNE_LOCK_BUFFER - 1};
        last_prune = std::max(1, std::min(last_prune, lock_height));
        if (last_prune == lock_height) {
            limiting_lock = prune_lock.first;
        }
    }

    if (limiting_lock) {
        const util::log::Context log_prune{BCLog::PRUNE, m_log.logger};
        LogDebug(log_prune, "%s limited pruning to height %d\n", limiting_lock.value(), last_prune);
    }
    return last_prune;
}

void BlockManager::MovePruneLocksBack(int max_height_first)
{
    AssertLockHeld(::cs_main);
    const util::log::Context log_prune{BCLog::PRUNE, m_log.logger};
    for (auto& prune_lock : m_prune_locks) {
        if (prune_lock.second.height_first <= max_height_first) continue;

        prune_lock.second.height_first = max_height_first;
        LogDebug(log_prune, "%s prune lock moved back to %d\n", prune_lock.first, max_height_first);
    }
}

CBlockIndex* BlockManager::InsertBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    LOCK(m_index_mutex);

    if (hash.IsNull()) {
        return nullptr;
    }

    const auto [mi, inserted]{m_block_index.try_emplace(hash)};
    CBlockIndex* pindex = &(*mi).second;
    if (inserted) {
        pindex->phashBlock = &((*mi).first);
    }
    return pindex;
}

util::Result<InterruptResult, AbortFailure> BlockManager::LoadBlockIndexData(const std::optional<uint256>& snapshot_blockhash)
{
    if (!m_block_tree_db->LoadBlockIndexGuts(
            GetConsensus(), [this](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_index_mutex) { return this->InsertBlockIndex(hash); }, m_interrupt)) {
        if (m_interrupt) return Interrupted{};
        return util::Error{};
    }

    if (snapshot_blockhash) {
        const std::optional<AssumeutxoData> maybe_au_data = GetParams().AssumeutxoForBlockhash(*snapshot_blockhash);
        if (!maybe_au_data) {
            util::Result<InterruptResult, AbortFailure> fatal_result;
            RecordFatalAbort(/*state=*/nullptr, fatal_result, kernel::AssumeutxoDataNotFound{*snapshot_blockhash});
            NotifyFatalAbort(m_opts.notifications, fatal_result);
            return fatal_result;
        }
        const AssumeutxoData& au_data = *Assert(maybe_au_data);
        m_snapshot_height = au_data.height;
        CBlockIndex* base{LookupBlockIndex(*snapshot_blockhash)};

        // Since m_chain_tx_count (responsible for estimated progress) isn't persisted
        // to disk, we must bootstrap the value for assumedvalid chainstates
        // from the hardcoded assumeutxo chainparams.
        base->m_chain_tx_count = au_data.m_chain_tx_count;
        LogInfo(m_log, "[snapshot] set m_chain_tx_count=%d for %s", au_data.m_chain_tx_count, snapshot_blockhash->ToString());
    } else {
        // If this isn't called with a snapshot blockhash, make sure the cached snapshot height
        // is null. This is relevant during snapshot completion, when the blockman may be loaded
        // with a height that then needs to be cleared after the snapshot is fully validated.
        m_snapshot_height.reset();
    }

    Assert(m_snapshot_height.has_value() == snapshot_blockhash.has_value());

    // Calculate nChainWork
    std::vector<CBlockIndex*> vSortedByHeight{GetAllBlockIndices()};
    std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
              CBlockIndexHeightOnlyComparator());

    CBlockIndex* previous_index{nullptr};
    for (CBlockIndex* pindex : vSortedByHeight) {
        if (m_interrupt) return Interrupted{};
        if (previous_index && pindex->nHeight > previous_index->nHeight + 1) {
            auto error{Untranslated(strprintf("block index is non-contiguous, index of height %d missing", previous_index->nHeight + 1))};
            LogError(m_log, "%s: %s\n", __func__, error.original);
            return util::Error{std::move(error)};
        }
        previous_index = pindex;
        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof(*pindex);
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);

        // We can link the chain of blocks for which we've received transactions at some point, or
        // blocks that are assumed-valid on the basis of snapshot load (see
        // PopulateAndValidateSnapshot()).
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (m_snapshot_height && pindex->nHeight == *m_snapshot_height &&
                        pindex->GetBlockHash() == *snapshot_blockhash) {
                    // Should have been set above; don't disturb it with code below.
                    Assert(pindex->m_chain_tx_count > 0);
                } else if (pindex->pprev->m_chain_tx_count > 0) {
                    pindex->m_chain_tx_count = pindex->pprev->m_chain_tx_count + pindex->nTx;
                } else {
                    pindex->m_chain_tx_count = 0;
                    if (pindex->nStatus & BLOCK_HAVE_DATA) {
                        AddUnlinkedBlock(pindex);
                    }
                }
            } else {
                pindex->m_chain_tx_count = pindex->nTx;
            }
        }

        if (pindex->nStatus & BLOCK_FAILED_CHILD) {
            // BLOCK_FAILED_CHILD is deprecated, but may still exist on disk. Replace it with BLOCK_FAILED_VALID.
            pindex->nStatus.Transform([](uint32_t status) {
                return (status & ~BLOCK_FAILED_CHILD) | BLOCK_FAILED_VALID;
            });
            m_dirty_blockindex.insert(pindex);
        }
        if (!(pindex->nStatus & BLOCK_FAILED_VALID) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_VALID)) {
            // All descendants of invalid blocks are invalid too.
            pindex->nStatus |= BLOCK_FAILED_VALID;
            m_dirty_blockindex.insert(pindex);
        }

        if (pindex->pprev) {
            pindex->BuildSkip();
        }
        if (pindex->nStatus & BLOCK_FAILED_VALID && (!m_best_invalid || pindex->nChainWork > m_best_invalid->nChainWork)) {
            m_best_invalid = pindex;
        }
        {
            LOCK(m_index_mutex);
            if (pindex->IsValid(BLOCK_VALID_TREE) && (m_best_header == nullptr || CBlockIndexWorkComparator()(m_best_header, pindex))) {
                m_best_header = pindex;
            }
        }
    }

    return {};
}

void BlockManager::WriteBlockIndexDB()
{
    AssertLockHeld(::cs_main);
    LOCK(m_blockfile_mutex);
    std::vector<std::pair<int, const CBlockFileInfo*>> vFiles;
    vFiles.reserve(m_dirty_fileinfo.size());
    for (std::set<int>::iterator it = m_dirty_fileinfo.begin(); it != m_dirty_fileinfo.end();) {
        vFiles.emplace_back(*it, &m_blockfile_info[*it]);
        m_dirty_fileinfo.erase(it++);
    }
    std::vector<CBlockIndex*> vBlocks;
    vBlocks.reserve(m_dirty_blockindex.size());
    for (std::set<CBlockIndex*>::iterator it = m_dirty_blockindex.begin(); it != m_dirty_blockindex.end();) {
        vBlocks.push_back(*it);
        m_dirty_blockindex.erase(it++);
    }
    m_block_tree_db->WriteBatchSync(vFiles, vBlocks);
}

util::Result<InterruptResult, AbortFailure> BlockManager::LoadBlockIndexDB(const std::optional<uint256>& snapshot_blockhash)
{
    AssertLockHeld(::cs_main);
    auto result{LoadBlockIndexData(snapshot_blockhash)};
    if (!result || IsInterrupted(*result)) {
        return result;
    }
    int max_blockfile_num{0};

    LOCK(m_blockfile_mutex);

    // Load block file info
    m_block_tree_db->ReadLastBlockFile(max_blockfile_num);
    m_blockfile_info.resize(max_blockfile_num + 1);
    LogInfo(m_log, "Loading block index db: last block file = %i", max_blockfile_num);
    for (int nFile = 0; nFile <= max_blockfile_num; nFile++) {
        (void)m_block_tree_db->ReadBlockFileInfo(nFile, m_blockfile_info[nFile]);
    }
    LogInfo(m_log, "Loading block index db: last block file info: %s", m_blockfile_info[max_blockfile_num].ToString());

    // Check presence of blk files
    LogInfo(m_log, "Checking all blk files are present...");
    std::set<int> setBlkDataFiles;
    {
        LOCK(m_index_mutex);
        for (const auto& [_, block_index] : m_block_index) {
            if (block_index.nStatus & BLOCK_HAVE_DATA) {
                setBlkDataFiles.insert(block_index.nFile);
            }
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++) {
        FlatFilePos pos(*it, 0);
        if (!m_block_store->MakeBlockStorageReader(pos)->IsValid()) {
            result.update(util::Error{});
            return result;
        }
    }

    {
        // Initialize the blockfile cursors.
        for (size_t i = 0; i < m_blockfile_info.size(); ++i) {
            const auto last_height_in_file = m_blockfile_info[i].nHeightLast;
            m_blockfile_cursors[BlockfileTypeForHeight(last_height_in_file)] = {static_cast<int>(i), 0};
        }
    }

    // Check whether we have ever pruned block & undo files
    m_block_tree_db->ReadPruned(m_have_pruned);
    if (m_have_pruned) {
        LogInfo(m_log, "Loading block index db: Block files have previously been pruned");
    }

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    m_block_tree_db->ReadReindexing(fReindexing);
    if (fReindexing) m_blockfiles_indexed = false;

    return result;
}

void BlockManager::ScanAndUnlinkAlreadyPrunedFiles()
{
    AssertLockHeld(::cs_main);
    std::set<int> block_files_to_prune;
    { // scope for m_blockfile_mutex
    LOCK(m_blockfile_mutex);
    int max_blockfile = this->MaxBlockfileNum();
    if (!m_have_pruned) {
        return;
    }

    for (int file_number = 0; file_number < max_blockfile; file_number++) {
        if (m_blockfile_info[file_number].nSize == 0) {
            block_files_to_prune.insert(file_number);
        }
    }
    } // end of scope for m_blockfile_mutex

    UnlinkPrunedFiles(block_files_to_prune);
}

bool BlockManager::IsBlockPruned(const CBlockIndex& block) const
{
    return m_have_pruned && !(block.nStatus & BLOCK_HAVE_DATA) && (block.nTx > 0);
}

const CBlockIndex& BlockManager::GetFirstBlock(const CBlockIndex& upper_block, uint32_t status_mask, const CBlockIndex* lower_block) const
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* last_block = &upper_block;
    assert((last_block->nStatus & status_mask) == status_mask); // 'upper_block' must satisfy the status mask
    while (last_block->pprev && ((last_block->pprev->nStatus & status_mask) == status_mask)) {
        if (lower_block) {
            // Return if we reached the lower_block
            if (last_block == lower_block) return *lower_block;
            // if range was surpassed, means that 'lower_block' is not part of the 'upper_block' chain
            // and so far this is not allowed.
            assert(last_block->nHeight >= lower_block->nHeight);
        }
        last_block = last_block->pprev;
    }
    assert(last_block != nullptr);
    return *last_block;
}

bool BlockManager::CheckBlockDataAvailability(const CBlockIndex& upper_block, const CBlockIndex& lower_block, BlockStatus block_status)
{
    if (!(upper_block.nStatus & block_status)) return false;
    const auto& first_block = GetFirstBlock(upper_block, block_status, &lower_block);
    // Special case: the genesis block has no undo data
    if (block_status & BLOCK_HAVE_UNDO && lower_block.nHeight == 0 && first_block.nHeight == 1) {
        // This might indicate missing data, or it could simply reflect the expected absence of undo data for the genesis block.
        // To distinguish between the two, check if all required block data *except* undo is available up to the genesis block.
        BlockStatus flags{block_status & ~BLOCK_HAVE_UNDO};
        return first_block.pprev && first_block.pprev->nStatus & flags;
    }
    return &first_block == &lower_block;
}

// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that m_blockfile_info
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void BlockManager::CleanupBlockRevFiles() const
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogInfo(m_log, "Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune");
    for (fs::directory_iterator it(m_opts.blocks_dir); it != fs::directory_iterator(); it++) {
        const std::string path = fs::PathToString(it->path().filename());
        if (fs::is_regular_file(*it) &&
            path.length() == 12 &&
            path.ends_with(".dat"))
        {
            if (path.starts_with("blk")) {
                mapBlockFiles[path.substr(3, 5)] = it->path();
            } else if (path.starts_with("rev")) {
                remove(it->path());
            }
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<const std::string, fs::path>& item : mapBlockFiles) {
        if (LocaleIndependentAtoi<int>(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

CBlockFileInfo* BlockManager::GetBlockFileInfo(size_t n)
{
    AssertLockHeld(::cs_main);
    LOCK(m_blockfile_mutex);
    return &m_blockfile_info.at(n);
}

bool BlockManager::ReadBlockUndo(CBlockUndo& blockundo, const CBlockIndex& index) const
{
    const FlatFilePos pos{WITH_LOCK(::cs_main, return index.GetUndoPos())};

    // Open history file to read
    auto reader{PolymorphicReaderWrapper{m_undo_store->MakeBlockStorageReader(pos)}};
    if (!reader.IsValid()) {
        LogError(m_log, "OpenUndoFile failed for %s while reading block undo", pos.ToString());
        return false;
    }
    BufferedReader buffered_reader{std::move(reader)};

    try {
        // Read block
        HashVerifier verifier{buffered_reader}; // Use HashVerifier, as reserializing may lose data, c.f. commit d3424243

        verifier << index.pprev->GetBlockHash();
        verifier >> blockundo;

        uint256 hashChecksum;
        buffered_reader >> hashChecksum;

        // Verify checksum
        if (hashChecksum != verifier.GetHash()) {
            LogError(m_log, "Checksum mismatch at %s while reading block undo", pos.ToString());
            return false;
        }
    } catch (const std::exception& e) {
        LogError(m_log, "Deserialize or I/O error - %s at %s while reading block undo", e.what(), pos.ToString());
        return false;
    }

    return true;
}

FlushResult<> BlockManager::FlushUndoFile(int block_file, bool finalize)
{
    FlushResult<> result;
    FlatFilePos undo_pos_old(block_file, m_blockfile_info[block_file].nUndoSize);
    if (!m_undo_store->Flush(undo_pos_old, finalize)) {
        auto error{_("Flushing undo file to disk failed. This is likely the result of an I/O error.")};
        m_opts.notifications.flushError(kernel::FlushError::UNDO_FILE_FLUSH_FAILED);
        // Build failure in one Result. update(Error) then update(Info) clears the
        // error payload (Info builds a success Result) and leaves operator bool true.
        result.update(FlushResult<>{util::Error{std::move(error)}, util::Info{FlushStatus::FAILURE}});
    } else {
        result.update(util::Info{FlushStatus::SUCCESS});
    }
    return result;
}

FlushResult<> BlockManager::FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo)
{
    AssertLockHeld(m_blockfile_mutex);
    FlushResult<> result;

    // Skip when fileinfo is empty (chainstate init / MaybeRebalanceCaches flush
    // before LoadBlockIndexDB) or the caller passed a file_num past size.
    // FlushChainstateBlockFile repairs the cursor first, but FindNextBlockPos
    // and destroy ForceFlush can still hand an OOB index here — aborting the
    // process is worse than skipping a no-op flush of a missing file slot.
    if (blockfile_num < 0 ||
        static_cast<size_t>(blockfile_num) >= m_blockfile_info.size()) {
        return result;
    }

    FlatFilePos block_pos_old(blockfile_num, m_blockfile_info[blockfile_num].nSize);
    if (!m_block_store->Flush(block_pos_old, fFinalize)) {
        auto error{_("Flushing block file to disk failed. This is likely the result of an I/O error.")};
        m_opts.notifications.flushError(kernel::FlushError::BLOCK_FILE_FLUSH_FAILED);
        // Build failure in one Result. update(Error) then update(Info) clears the
        // error payload (Info builds a success Result) and leaves operator bool true.
        result.update(FlushResult<>{util::Error{std::move(error)}, util::Info{FlushStatus::FAILURE}});
    } else {
        result.update(util::Info{FlushStatus::SUCCESS});
    }
    // we do not always flush the undo file, as the chain tip may be lagging behind the incoming blocks,
    // e.g. during IBD or a sync after a node going offline
    if (!fFinalize || finalize_undo) {
        if (!(FlushUndoFile(blockfile_num, finalize_undo) >> result)) {
            result.update(util::Error{});
        }
    }
    return result;
}

BlockfileType BlockManager::BlockfileTypeForHeight(int height)
{
    if (!m_snapshot_height) {
        return BlockfileType::NORMAL;
    }
    return (height >= *m_snapshot_height) ? BlockfileType::ASSUMED : BlockfileType::NORMAL;
}

FlushResult<> BlockManager::FlushChainstateBlockFile(int tip_height)
{
    AssertLockHeld(::cs_main);
    LOCK(m_blockfile_mutex);
    auto& cursor = m_blockfile_cursors[BlockfileTypeForHeight(tip_height)];
    // If the cursor does not exist, it means an assumeutxo snapshot is loaded,
    // but no blocks past the snapshot height have been written yet, so there
    // is no data associated with the chainstate, and it is safe not to flush.
    if (!cursor) {
        return {};
    }
    // Default NORMAL cursor is file_num=0 before any m_blockfile_info load.
    // Also repair a cursor that was advanced before a failed resize (invariant:
    // file_num must be an index into m_blockfile_info).
    if (cursor->file_num < 0 ||
        static_cast<size_t>(cursor->file_num) >= m_blockfile_info.size()) {
        if (m_blockfile_info.empty()) {
            return {};
        }
        LogWarning(m_log,
                   "blockfile cursor file_num=%d past m_blockfile_info size=%zu; flushing last file and repairing cursor\n",
                   cursor->file_num, m_blockfile_info.size());
        const int last_file{static_cast<int>(m_blockfile_info.size()) - 1};
        cursor = BlockfileCursor{last_file, cursor->undo_height};
    }
    return FlushBlockFile(cursor->file_num, /*fFinalize=*/false, /*finalize_undo=*/false);
}

uint64_t BlockManager::CalculateCurrentUsageImpl()
{
    AssertLockHeld(m_blockfile_mutex);
    uint64_t retval = 0;
    for (const CBlockFileInfo& file : m_blockfile_info) {
        retval += file.nSize + file.nUndoSize;
    }
    return retval;
}

FlushResult<void, AbortFailure> BlockManager::WriteBlockStorage(
    int tip_height,
    const std::set<int>& files_to_prune)
{
    AssertLockHeld(::cs_main);
    FlushResult<void, AbortFailure> result;

    // Caller must mark files as pruned (upstream has SetHavePruned() on
    // BlockManager; tip still sets m_have_pruned in Chainstate::FlushStateToDisk
    // before this call). A later commit may fold that into SetHavePruned().
    Assume(files_to_prune.empty() || m_have_pruned);

    // Queue the selected pruned files alongside any left over from an earlier
    // failed WriteBlockStorage() call. m_files_to_unlink is guarded by
    // m_blockfile_mutex because WriteBlock / FindNextBlockPos can erase from
    // it without holding cs_main (AcceptBlock uses REVERSE_LOCK).
    if (!files_to_prune.empty()) {
        LOCK(m_blockfile_mutex);
        m_files_to_unlink.insert(files_to_prune.begin(), files_to_prune.end());
    }

    // Ensure we can write block index
    if (!CheckDiskSpace(m_opts.blocks_dir)) {
        RecordFatalAbort(/*state=*/nullptr, result, kernel::DiskSpaceTooLow{});
        return result;
    }
    {
        LOG_TIME_MILLIS_WITH_CATEGORY("write block and undo data to disk", BCLog::BENCH);

        // First make sure all block and undo data is flushed to disk.
        // FlushChainstateBlockFile() already reported the specific error through flushError().
        // Return before writing block-index metadata so the last-flushed marker and on-disk
        // coins tip stay at the previous successful flush.
        if (!(FlushChainstateBlockFile(tip_height) >> result)) {
            result.update(util::Error{Untranslated("Failed to flush block or undo file")});
            return result;
        }
    }

    // Take the pruned files with the dirty entries, which WriteBlockIndexDB() drops
    // even if it fails, so files are only deleted after the write that marks them pruned.
    const auto files_to_unlink{WITH_LOCK(m_blockfile_mutex, return std::exchange(m_files_to_unlink, {}))};
    // Then update all block file information (which may refer to block and undo files).
    {
        LOG_TIME_MILLIS_WITH_CATEGORY("write block index to disk", BCLog::BENCH);

        WriteBlockIndexDB();
    }
    // Finally remove any pruned files
    if (!files_to_unlink.empty()) {
        LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files", BCLog::BENCH);

        UnlinkPrunedFiles(files_to_unlink);
    }
    return result;
}

void BlockManager::UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const
{
    LOCK(m_blockfile_mutex);
    std::error_code ec;
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        FlatFilePos pos(*it, 0);
        const bool removed_blockfile{m_block_store->Remove(pos, ec)};
        const bool removed_undofile{m_undo_store->Remove(pos, ec)};
        if (removed_blockfile || removed_undofile) {
            LogDebug(m_log, "Prune: %s deleted blk/rev (%05u)\n", __func__, *it);
        }
    }
}

AutoFile BlockManager::OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return AutoFile{m_block_file_seq.Open(pos, fReadOnly), m_obfuscation};
}

fs::path BlockManager::GetBlockPosFilename(const FlatFilePos& pos) const
{
    return m_block_file_seq.FileName(pos);
}

FlushResult<FlatFilePos, AbortFailure> BlockManager::FindNextBlockPos(uint64_t nAddSize, unsigned int nHeight, uint64_t nTime)
{
    AssertLockHeld(m_blockfile_mutex);
    FlushResult<FlatFilePos, AbortFailure> result;
    const BlockfileType chain_type = BlockfileTypeForHeight(nHeight);

    if (!m_blockfile_cursors[chain_type]) {
        // If a snapshot is loaded during runtime, we may not have initialized this cursor yet.
        assert(chain_type == BlockfileType::ASSUMED);
        const int new_file{this->MaxBlockfileNum() + 1};
        // Grow fileinfo before publishing the cursor so a failed resize cannot
        // leave file_num past m_blockfile_info.size().
        if (static_cast<int>(m_blockfile_info.size()) <= new_file) {
            m_blockfile_info.resize(new_file + 1);
        }
        const auto new_cursor = BlockfileCursor{new_file};
        m_blockfile_cursors[chain_type] = new_cursor;
        LogDebug(m_log, "[%s] initializing blockfile cursor to %s\n", chain_type, new_cursor);
    }
    const int last_blockfile = m_blockfile_cursors[chain_type]->file_num;

    int nFile = last_blockfile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }

    bool finalize_undo = false;
    uint64_t max_blockfile_size{MAX_BLOCKFILE_SIZE};
    // Use smaller blockfiles in test-only -fastprune mode - but avoid
    // the possibility of having a block not fit into the block file.
    if (m_opts.fast_prune) {
        max_blockfile_size = 0x10000; // 64kiB
        if (nAddSize >= max_blockfile_size) {
            // dynamically adjust the blockfile size to be larger than the added size
            max_blockfile_size = nAddSize + 1;
        }
    }
    assert(nAddSize < max_blockfile_size);

    while (m_blockfile_info[nFile].nSize + nAddSize >= max_blockfile_size) {
        // when the undo file is keeping up with the block file, we want to flush it explicitly
        // when it is lagging behind (more blocks arrive than are being connected), we let the
        // undo block write case handle it
        finalize_undo = (static_cast<int>(m_blockfile_info[nFile].nHeightLast) ==
                         Assert(m_blockfile_cursors[chain_type])->undo_height);

        // Try the next unclaimed blockfile number
        nFile = this->MaxBlockfileNum() + 1;
        if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
            m_blockfile_info.resize(nFile + 1);
        }
        // Publish cursor only after fileinfo covers nFile.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }
    // Don't delete a pruned file that is about to hold a new block.
    m_files_to_unlink.erase(nFile);
    FlatFilePos pos;
    pos.nFile = nFile;
    pos.nPos = m_blockfile_info[nFile].nSize;

    if (nFile != last_blockfile) {
        LogDebug(m_log, "Leaving block file %i: %s (onto %i) (height %i)\n",
                 last_blockfile, m_blockfile_info[last_blockfile].ToString(), nFile, nHeight);

        // Do not propagate the return code. The flush concerns a previous block
        // and undo file that has already been written to. If a flush fails
        // here, and we crash, there is no expected additional block data
        // inconsistency arising from the flush failure here. However, the undo
        // data may be inconsistent after a crash if the flush is called during
        // a reindex. A flush error might also leave some of the data files
        // untrimmed.
        if (!(FlushBlockFile(last_blockfile, /*fFinalize=*/true, finalize_undo) >> result)) {
            auto warning{Untranslated(strprintf(
                          "Failed to flush previous block file %05i (finalize=1, finalize_undo=%i) before opening new block file %05i\n",
                          last_blockfile, finalize_undo, nFile))};
            LogWarning(m_log, "%s\n", warning.original);
            result.messages().warnings.push_back(std::move(warning));
        }
        // No undo data yet in the new file, so reset our undo-height tracking.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    m_blockfile_info[nFile].AddBlock(nHeight, nTime);
    m_blockfile_info[nFile].nSize += nAddSize;

    bool out_of_space;
    // Allocate through m_block_store (same FlatFileSeq WriteBlock and Flush use).
    // Do not use the legacy m_block_file_seq twin. Dual seq desyncs preallocate.
    uint64_t bytes_allocated{m_block_store->Allocate(pos, nAddSize, out_of_space)};
    if (out_of_space) {
        RecordFatalAbort(/*state=*/nullptr, result, kernel::DiskSpaceTooLow{});
        return result;
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    m_dirty_fileinfo.insert(nFile);
    result.update(pos);
    return result;
}

void BlockManager::UpdateBlockInfo(const CBlock& block, unsigned int nHeight, const FlatFilePos& pos)
{
    // Update the cursor so it points to the last file.
    const BlockfileType chain_type{BlockfileTypeForHeight(nHeight)};

    LOCK(m_blockfile_mutex);
    // Grow fileinfo before publishing the cursor so file_num never outruns size.
    const uint64_t added_size{::GetSerializeSize(TX_WITH_WITNESS(block))};
    const int nFile = pos.nFile;
    // The file holds block data again, so cancel a pending unlink from an earlier prune.
    // FindNextBlockPos() does the same when it hands out a file number.
    m_files_to_unlink.erase(nFile);
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }
    auto& cursor{m_blockfile_cursors[chain_type]};
    if (!cursor || cursor->file_num < nFile) {
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    // Update the file information with the current block.
    m_blockfile_info[nFile].AddBlock(nHeight, block.GetBlockTime());
    m_blockfile_info[nFile].nSize = std::max(pos.nPos + added_size, m_blockfile_info[nFile].nSize);
    m_dirty_fileinfo.insert(nFile);
}

util::Result<void, AbortFailure> BlockManager::FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, uint64_t nAddSize)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(m_blockfile_mutex);
    pos.nFile = nFile;

    pos.nPos = m_blockfile_info[nFile].nUndoSize;
    m_blockfile_info[nFile].nUndoSize += nAddSize;
    m_dirty_fileinfo.insert(nFile);

    bool out_of_space;
    uint64_t bytes_allocated{m_undo_store->Allocate(pos, nAddSize, out_of_space)};
    if (out_of_space) {
        util::Result<void, AbortFailure> fatal_result;
        RecordFatalAbort(&state, fatal_result, kernel::DiskSpaceTooLow{});
        return fatal_result;
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    return {};
}

FlushResult<void, AbortFailure> BlockManager::WriteBlockUndo(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
{
    FlushResult<void, AbortFailure> result;
    AssertLockHeld(::cs_main);
    const BlockfileType type = BlockfileTypeForHeight(block.nHeight);
    LOCK(m_blockfile_mutex);
    auto& cursor = *Assert(m_blockfile_cursors[type]);

    // Write undo information to disk
    if (block.GetUndoPos().IsNull()) {
        FlatFilePos pos;
        const auto blockundo_size{static_cast<uint32_t>(GetSerializeSize(blockundo))};
        if (!(FindUndoPos(state, block.nFile, pos, blockundo_size + UNDO_DATA_DISK_OVERHEAD) >> result)) {
            auto error{Untranslated(strprintf("FindUndoPos failed for %s while writing block undo", pos.ToString()))};
            LogError(m_log, "%s", error.original);
            result.update(util::Error{std::move(error)});
            return result;
        }

        // Open history file to append
        auto writer{PolymorphicWriterWrapper{m_undo_store->MakeBlockStorageWriter(pos)}};
        if (!writer.IsValid()) {
            LogError(m_log, "OpenUndoFile failed for %s while writing block undo", pos.ToString());
            RecordFatalAbort(state, result, kernel::UndoDataWriteFailed{});
            return result;
        }
        {
            BufferedWriter buffered_writer{writer};

            // Write index header
            buffered_writer << GetParams().MessageStart() << blockundo_size;
            pos.nPos += STORAGE_HEADER_BYTES;
            {
                // Calculate checksum
                HashWriter hasher{};
                hasher << block.pprev->GetBlockHash() << blockundo;
                // Write undo data & checksum
                buffered_writer << blockundo << hasher.GetHash();
            }
            // BufferedWriter will flush pending data to file when fileout goes out of scope.
        }

        // Make sure that the file is closed before we call `FlushUndoFile`.
        if (writer.close() != 0) {
            LogError(m_log, "Failed to close block undo file %s: %s", pos.ToString(), SysErrorString(errno));
            RecordFatalAbort(state, result, kernel::UndoFileCloseFailed{});
            return result;
        }

        // rev files are written in block height order, whereas blk files are written as blocks come in (often out of order)
        // we want to flush the rev (undo) file once we've written the last block, which is indicated by the last height
        // in the block file info as below; note that this does not catch the case where the undo writes are keeping up
        // with the block writes (usually when a synced up node is getting newly mined blocks) -- this case is caught in
        // the FindNextBlockPos function
        if (pos.nFile < cursor.file_num && static_cast<uint32_t>(block.nHeight) == m_blockfile_info[pos.nFile].nHeightLast) {
            // Do not propagate the return code, a failed flush here should not
            // be an indication for a failed write. If it were propagated here,
            // the caller would assume the undo data not to be written, when in
            // fact it is. Note though, that a failed flush might leave the data
            // file untrimmed.
            if (!(FlushUndoFile(pos.nFile, true) >> result)) {
                auto warning{Untranslated(strprintf("Failed to flush undo file %05i\n", pos.nFile))};
                LogWarning(m_log, "%s\n", warning.original);
                result.messages().warnings.push_back(std::move(warning));
            }
        } else if (pos.nFile == cursor.file_num && block.nHeight > cursor.undo_height) {
            cursor.undo_height = block.nHeight;
        }
        // update nUndoPos in block index
        block.nUndoPos = pos.nPos;
        block.nStatus |= BLOCK_HAVE_UNDO;
        m_dirty_blockindex.insert(&block);
    }

    return result;
}

bool BlockManager::ReadBlock(CBlock& block, const FlatFilePos& pos, const std::optional<uint256>& expected_hash) const
{
    block.SetNull();

    // Open history file to read
    const auto block_data{ReadRawBlock(pos)};
    if (!block_data) {
        return false;
    }

    try {
        // Read block
        SpanReader{*block_data} >> TX_WITH_WITNESS(block);
    } catch (const std::exception& e) {
        LogError(m_log, "Deserialize or I/O error - %s at %s while reading block", e.what(), pos.ToString());
        return false;
    }

    const auto block_hash{block.GetHash()};

    // Check the header
    if (!CheckProofOfWork(block_hash, block.nBits, GetConsensus())) {
        LogError(m_log, "Errors in block header at %s while reading block", pos.ToString());
        return false;
    }

    // Signet only: check block solution
    if (GetConsensus().signet_blocks && !CheckSignetBlockSolution(block, GetConsensus())) {
        LogError(m_log, "Errors in block solution at %s while reading block", pos.ToString());
        return false;
    }

    if (expected_hash && block_hash != *expected_hash) {
        LogError(m_log, "GetHash() doesn't match index at %s while reading block (%s != %s)",
                 pos.ToString(), block_hash.ToString(), expected_hash->ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadBlock(CBlock& block, const CBlockIndex& index) const
{
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return index.GetBlockPos())};
    return ReadBlock(block, block_pos, index.GetBlockHash());
}

BlockManager::ReadRawBlockResult BlockManager::ReadRawBlock(const FlatFilePos& pos, std::optional<std::pair<size_t, size_t>> block_part) const
{
    if (pos.nPos < STORAGE_HEADER_BYTES) {
        // If nPos is less than STORAGE_HEADER_BYTES, we can't read the header that precedes the block data
        // This would cause an unsigned integer underflow when trying to position the file cursor
        // This can happen after pruning or default constructed positions
        LogError(m_log, "Failed for %s while reading raw block storage header", pos.ToString());
        return util::Unexpected{ReadRawError::IO};
    }
    auto reader{m_block_store->MakeBlockStorageReader({pos.nFile, pos.nPos - STORAGE_HEADER_BYTES})};
    if (!reader->IsValid()) {
        LogError(m_log, "OpenBlockFile failed for %s while reading raw block", pos.ToString());
        return util::Unexpected{ReadRawError::IO};
    }

    try {
        MessageStartChars blk_start;
        unsigned int blk_size;

        *reader >> blk_start >> blk_size;

        if (blk_start != GetParams().MessageStart()) {
            LogError(m_log, "Block magic mismatch for %s: %s versus expected %s while reading raw block",
                pos.ToString(), HexStr(blk_start), HexStr(GetParams().MessageStart()));
            return util::Unexpected{ReadRawError::IO};
        }

        if (blk_size > MAX_SIZE) {
            LogError(m_log, "Block data is larger than maximum deserialization size for %s: %s versus %s while reading raw block",
                pos.ToString(), blk_size, MAX_SIZE);
            return util::Unexpected{ReadRawError::IO};
        }

        if (block_part) {
            const auto [offset, size]{*block_part};
            if (size == 0 || SaturatingAdd(offset, size) > blk_size) {
                return util::Unexpected{ReadRawError::BadPartRange}; // Avoid logging - offset/size come from untrusted REST input
            }
            reader->seek(offset, SEEK_CUR);
            blk_size = size;
        }

        std::vector<std::byte> data(blk_size); // Zeroing of memory is intentional here
        reader->read(data);
        return data;
    } catch (const std::exception& e) {
        LogError(m_log, "Read from block file failed: %s for %s while reading raw block", e.what(), pos.ToString());
        return util::Unexpected{ReadRawError::IO};
    }
}

FlushResult<FlatFilePos, AbortFailure> BlockManager::WriteBlock(const CBlock& block, int nHeight)
{
    const unsigned int block_size{static_cast<unsigned int>(GetSerializeSize(TX_WITH_WITNESS(block)))};
    LOCK(m_blockfile_mutex);
    auto result{FindNextBlockPos(block_size + STORAGE_HEADER_BYTES, nHeight, block.GetBlockTime())};
    if (!result || result->IsNull()) {
        auto error{Untranslated(strprintf("FindNextBlockPos failed for %s while writing block", (result ? *result : FlatFilePos{}).ToString()))};
        LogError(m_log, "%s", error.original);
        result.update(util::Error{std::move(error)});
        return result;
    }
    auto writer{PolymorphicWriterWrapper{m_block_store->MakeBlockStorageWriter(*result)}};
    if (!writer.IsValid()) {
        LogError(m_log, "OpenBlockFile failed for %s while writing block", result->ToString());
        RecordFatalAbort(/*state=*/nullptr, result, kernel::BlockWriteFailed{});
        return result;
    }
    {
        BufferedWriter fileout{writer};

        // Write index header
        fileout << GetParams().MessageStart() << block_size;
        result->nPos += STORAGE_HEADER_BYTES;
        // Write block
        fileout << TX_WITH_WITNESS(block);
    }

    if (writer.close() != 0) {
        LogError(m_log, "Failed to close block file %s: %s", result->ToString(), SysErrorString(errno));
        RecordFatalAbort(/*state=*/nullptr, result, kernel::BlockFileCloseFailed{});
        return result;
    }

    return result;
}

static auto InitBlocksdirXorKey(const util::log::Context& log, const BlockManager::Options& opts)
{
    // Bytes are serialized without length indicator, so this is also the exact
    // size of the XOR-key file.
    std::array<std::byte, Obfuscation::KEY_SIZE> obfuscation{};

    // Consider this to be the first run if the blocksdir contains only hidden
    // files (those which start with a .). Checking for a fully-empty dir would
    // be too aggressive as a .lock file may have already been written.
    bool first_run = true;
    for (const auto& entry : fs::directory_iterator(opts.blocks_dir)) {
        const std::string path = fs::PathToString(entry.path().filename());
        if (!entry.is_regular_file() || !path.starts_with('.')) {
            first_run = false;
            break;
        }
    }

    if (opts.use_xor && first_run) {
        // Only use random fresh key when the boolean option is set and on the
        // very first start of the program.
        FastRandomContext{}.fillrand(obfuscation);
    }

    const fs::path xor_key_path{opts.blocks_dir / "xor.dat"};
    if (fs::exists(xor_key_path)) {
        // A pre-existing xor key file has priority.
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path, "rb")};
        xor_key_file >> obfuscation;
    } else if (opts.read_only) {
        throw std::runtime_error{strprintf("Read-only block store is missing %s", fs::PathToString(xor_key_path))};
    } else {
        // Create initial or missing xor key file
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path, "wbx")};
        xor_key_file << obfuscation;
        if (xor_key_file.fclose() != 0) {
            throw std::runtime_error{strprintf("Error closing XOR key file %s: %s",
                                               fs::PathToString(xor_key_path),
                                               SysErrorString(errno))};
        }
    }
    // If the user disabled the key, it must be zero.
    if (!opts.use_xor && obfuscation != decltype(obfuscation){}) {
        throw std::runtime_error{
            strprintf("The blocksdir XOR-key can not be disabled when a random key was already stored! "
                      "Stored key: '%s', stored path: '%s'.",
                      HexStr(obfuscation), fs::PathToString(xor_key_path)),
        };
    }
    LogInfo(log, "Using obfuscation key for blocksdir *.dat files (%s): '%s'\n", fs::PathToString(opts.blocks_dir), HexStr(obfuscation));
    return Obfuscation{obfuscation};
}

std::unique_ptr<kernel::BlockTreeStore> BlockManager::OpenBlockTree()
{
    LOCK(::cs_main);

    using OpenMode = kernel::BlockTreeStore::OpenMode;
    const bool legacy{fs::exists(m_opts.block_tree_dir / "CURRENT")};
    if (m_opts.read_only) {
        if (m_opts.wipe_block_tree_data || legacy) {
            throw kernel::BlockTreeStoreError("Refusing to migrate or wipe a block tree opened read-only");
        }
        return std::make_unique<kernel::BlockTreeStore>(m_opts.block_tree_dir, OpenMode::READ);
    }

    const OpenMode open_mode{m_opts.wipe_block_tree_data ? OpenMode::WIPE : OpenMode::WRITE};
    if (!legacy) {
        return std::make_unique<kernel::BlockTreeStore>(m_opts.block_tree_dir, open_mode);
    }

    // -reindex / wipe: drop legacy LevelDB files without reading them. Content
    // migration of LevelDB indexes is node-only (MaybeMigrateLegacyBlockTree).
    if (m_opts.wipe_block_tree_data) {
        LogInfo(m_log, "Detected legacy leveldb block tree db - removing it");
        if (!kernel::RemoveLegacyLevelDBFiles(m_opts.block_tree_dir)) {
            throw kernel::BlockTreeStoreError(strprintf(
                "Failed to remove legacy leveldb block tree db at %s",
                fs::PathToString(m_opts.block_tree_dir)));
        }
        if (fs::exists(m_opts.block_tree_dir / "CURRENT")) {
            throw kernel::BlockTreeStoreError(strprintf(
                "Legacy leveldb block tree db marker still exists at %s",
                fs::PathToString(m_opts.block_tree_dir / "CURRENT")));
        }
        return std::make_unique<kernel::BlockTreeStore>(m_opts.block_tree_dir, open_mode);
    }

    throw kernel::BlockTreeStoreError(
        "Unsupported block tree database format found. "
        "Please restart with bitcoind to migrate the index, or with -reindex.");
}

BlockManager::BlockManager(util::log::Logger& logger, const util::SignalInterrupt& interrupt, Options opts)
    : m_log{BCLog::BLOCKSTORAGE, &logger},
      m_interrupt{interrupt},
      m_prune_mode{opts.prune_target > 0},
      m_obfuscation{InitBlocksdirXorKey(m_log, opts)},
      m_opts{std::move(opts)},
      m_block_file_seq{FlatFileSeq{logger, m_opts.blocks_dir, "blk", m_opts.fast_prune ? 0x4000 /* 16kB */ : BLOCKFILE_CHUNK_SIZE}},
      m_undo_store{std::make_unique<FileBlockStore>(logger, m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE, m_obfuscation)},
      m_block_store{std::make_unique<FileBlockStore>(logger, m_opts.blocks_dir, "blk", m_opts.fast_prune ? 0x4000 /* 16kB */ : BLOCKFILE_CHUNK_SIZE, m_obfuscation)}
{
    m_block_tree_db = OpenBlockTree();

    if (m_opts.wipe_block_tree_data) {
        m_block_tree_db->WriteReindexing(true);
        m_blockfiles_indexed = false;
        // If we're reindexing in prune mode, wipe away unusable block files and all undo data files
        if (m_prune_mode) {
            CleanupBlockRevFiles();
        }
    }
}

class ImportingNow
{
    std::atomic<bool>& m_importing;

public:
    ImportingNow(std::atomic<bool>& importing) : m_importing{importing}
    {
        assert(m_importing == false);
        m_importing = true;
    }
    ~ImportingNow()
    {
        assert(m_importing == true);
        m_importing = false;
    }
};

FlushResult<InterruptResult, AbortFailure> ImportBlocks(ChainstateManager& chainman, std::span<const fs::path> import_paths)
{
    FlushResult<InterruptResult, AbortFailure> result;
    ImportingNow imp{chainman.m_blockman.m_importing};
    const util::log::Context& log{chainman.m_blockman.m_log};

    // -reindex
    if (!chainman.m_blockman.m_blockfiles_indexed) {
        int total_files{0};
        while (chainman.m_blockman.m_block_store->Exists(FlatFilePos{total_files, 0})) {
            total_files++;
        }

        // Map of disk positions for blocks with unknown parent (only used for reindex);
        // parent hash -> child disk position, multiple children can have the same parent.
        std::multimap<uint256, FlatFilePos> blocks_with_unknown_parent;

        for (int nFile{0}; nFile < total_files; ++nFile) {
            FlatFilePos pos(nFile, 0);
            AutoFile file{chainman.m_blockman.OpenBlockFile(pos, /*fReadOnly=*/true)};
            if (file.IsNull()) {
                break; // This error is logged in OpenBlockFile
            }
            LogInfo(log, "Reindexing block file blk%05u.dat (%d%% complete)...", (unsigned int)nFile, nFile * 100 / total_files);
            // Propagate flush messages to result, but do not treat flush failure as an ImportBlocks failure.
            chainman.LoadExternalBlockFile(file, &pos, &blocks_with_unknown_parent) >> result;
            if (chainman.m_interrupt) {
                LogInfo(log, "Interrupt requested. Exit reindexing.");
                result.update(Interrupted{});
                return result;
            }
        }
        WITH_LOCK(::cs_main, chainman.m_blockman.m_block_tree_db->WriteReindexing(false));
        chainman.m_blockman.m_blockfiles_indexed = true;
        LogInfo(log, "Reindexing finished");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        // Propagate flush messages to result, but do not treat flush failure as an ImportBlocks failure.
        chainman.LoadGenesisBlock() >> result;
    }

    // -loadblock=
    for (const fs::path& path : import_paths) {
        AutoFile file{fsbridge::fopen(path, "rb")};
        if (!file.IsNull()) {
            LogInfo(log, "Importing blocks file %s...", fs::PathToString(path));
            // Propagate flush messages to result, but do not treat flush failure as an ImportBlocks failure.
            chainman.LoadExternalBlockFile(file) >> result;
            if (chainman.m_interrupt) {
                LogInfo(log, "Interrupt requested. Exit block importing.");
                result.update(Interrupted{});
                return result;
            }
        } else {
            LogWarning(log, "Could not open blocks file %s", fs::PathToString(path));
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain
    if (auto activate_result = chainman.ActivateBestChains(); !activate_result) {
        RecordFatalAbort(/*state=*/nullptr, result, kernel::ActivateBestChainsFailed{util::ErrorString(activate_result).original});
    }
    NotifyFatalAbort(chainman.GetNotifications(), result);
    // End scope of ImportingNow
    return result;
}

std::ostream& operator<<(std::ostream& os, const BlockfileType& type) {
    switch(type) {
        case BlockfileType::NORMAL: os << "normal"; break;
        case BlockfileType::ASSUMED: os << "assumed"; break;
        default: os.setstate(std::ios_base::failbit);
    }
    return os;
}

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor) {
    os << strprintf("BlockfileCursor(file_num=%d, undo_height=%d)", cursor.file_num, cursor.undo_height);
    return os;
}
} // namespace kernel
