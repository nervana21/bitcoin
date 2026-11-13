// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_CHAINSTATEMANAGER_H
#define BITCOIN_KERNEL_CHAINSTATEMANAGER_H

#include <arith_uint256.h>
#include <primitives/transaction.h>
#include <kernel/db_options.h>
#include <kernel/coins_view_opts.h>
#include <attributes.h>
#include <chain.h>
#include <checkqueue.h>
#include <crypto/sha256.h>
#include <cuckoocache.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <kernel/blockstorage.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/chainstatemanager_opts.h>
#include <kernel/cs_main.h>
#include <kernel/error.h>
#include <kernel/mempool_interface.h>
#include <kernel/notifications_interface.h>
#include <kernel/result.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/verify_flags.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/hasher.h>
#include <util/log.h>
#include <util/result.h>
#include <util/time.h>
#include <util/translation.h>
#include <versionbits.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <unordered_set>
#include <string>
#include <utility>
#include <vector>

struct CBlockLocator;
class CSHA256;
class ValidationSignals;
struct AssumeutxoData;
struct ChainTxData;
struct PrecomputedTransactionData;

namespace Consensus {
struct Params;
} // namespace Consensus
namespace util {
class SignalInterrupt;
} // namespace util

namespace kernel {
class SnapshotMetadata;

enum DisconnectResult
{
    DISCONNECT_OK,      // All good.
    DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
    DISCONNECT_FAILED   // Something else went wrong.
};

struct ConnectedBlock;

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction
 */
class CScriptCheck
{
private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    script_verify_flags m_flags;
    bool cacheStore;
    PrecomputedTransactionData *txdata;
    SignatureCache* m_signature_cache;

public:
    CScriptCheck(const CTxOut& outIn, const CTransaction& txToIn, SignatureCache& signature_cache, unsigned int nInIn, script_verify_flags flags, bool cacheIn, PrecomputedTransactionData* txdataIn) :
        m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), m_flags(flags), cacheStore(cacheIn), txdata(txdataIn), m_signature_cache(&signature_cache) { }

    CScriptCheck(const CScriptCheck&) = delete;
    CScriptCheck& operator=(const CScriptCheck&) = delete;
    CScriptCheck(CScriptCheck&&) = default;
    CScriptCheck& operator=(CScriptCheck&&) = default;

    std::optional<std::pair<ScriptError, std::string>> operator()();
};

// CScriptCheck is used a lot in std::vector, make sure that's efficient
static_assert(std::is_nothrow_move_assignable_v<CScriptCheck>);
static_assert(std::is_nothrow_move_constructible_v<CScriptCheck>);
static_assert(std::is_nothrow_destructible_v<CScriptCheck>);

/**
 * Convenience class for initializing and passing the script execution cache
 * and signature cache.
 */
class ValidationCache
{
private:
    //! Pre-initialized hasher to avoid having to recreate it for every hash calculation.
    CSHA256 m_script_execution_cache_hasher;

public:
    CuckooCache::cache<uint256, SignatureCacheHasher> m_script_execution_cache;
    SignatureCache m_signature_cache;

    ValidationCache(util::log::Logger& logger, size_t script_execution_cache_bytes, size_t signature_cache_bytes);

    ValidationCache(const ValidationCache&) = delete;
    ValidationCache& operator=(const ValidationCache&) = delete;

    //! Return a copy of the pre-initialized hasher.
    CSHA256 ScriptExecutionCacheHasher() const { return m_script_execution_cache_hasher; }
};

/** @see Chainstate::FlushStateToDisk */
inline constexpr std::array FlushStateModeNames{"NONE", "IF_NEEDED", "PERIODIC", "FORCE_FLUSH", "FORCE_SYNC"};
enum class FlushStateMode: uint8_t {
    NONE,
    IF_NEEDED,
    PERIODIC,
    FORCE_FLUSH,
    FORCE_SYNC,
};

/**
 * A convenience class for constructing the CCoinsView* hierarchy used
 * to facilitate access to the UTXO set.
 *
 * This class consists of an arrangement of layered CCoinsView objects,
 * preferring to store and retrieve coins in memory via `m_cacheview` but
 * ultimately falling back on cache misses to the canonical store of UTXOs on
 * disk, `m_dbview`.
 */
class CoinsViews {

public:
    util::log::Context m_log;

    //! The lowest level of the CoinsViews cache hierarchy sits in a leveldb database on disk.
    //! All unspent coins reside in this store.
    CCoinsViewDB m_dbview GUARDED_BY(cs_main);

    //! This view wraps access to the leveldb instance and handles read errors gracefully.
    CCoinsViewErrorCatcher m_catcherview GUARDED_BY(cs_main);

    //! This is the top layer of the cache hierarchy - it keeps as many coins in memory as
    //! can fit per the dbcache setting.
    std::unique_ptr<CCoinsViewCache> m_cacheview GUARDED_BY(cs_main);

    //! Reused CoinsViewOverlay layered on top of m_cacheview and passed to ConnectBlock().
    //! Reset between calls and flushed only on success, so invalid blocks don't pollute the underlying cache.
    std::unique_ptr<CoinsViewOverlay> m_connect_block_view GUARDED_BY(cs_main);

    //! This constructor initializes CCoinsViewDB and CCoinsViewErrorCatcher instances, but it
    //! *does not* create a CCoinsViewCache instance by default. This is done separately because the
    //! presence of the cache has implications on whether or not we're allowed to flush the cache's
    //! state to disk, which should not be done until the health of the database is verified.
    //!
    //! All arguments forwarded onto CCoinsViewDB.
    CoinsViews(util::log::Logger& logger, DBParams db_params, CoinsViewOptions options);

    //! Initialize the CCoinsViewCache member.
    void InitCache(int32_t prevoutfetch_threads) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

enum class CoinsCacheSizeState
{
    //! The coins cache is in immediate need of a flush.
    CRITICAL = 2,
    //! The cache is at >= 90% capacity.
    LARGE = 1,
    OK = 0
};

constexpr int64_t LargeCoinsCacheThreshold(int64_t total_space) noexcept
{
    // No periodic flush needed if at least this much space is free
    constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES{int64_t(10_MiB)};
    return std::max((total_space * 9) / 10,
                    total_space - MAX_BLOCK_COINSDB_USAGE_BYTES);
}

//! Chainstate assumeutxo validity.
enum class Assumeutxo {
    //! Every block in the chain has been validated.
    VALIDATED,
    //! Blocks after an assumeutxo snapshot have been validated but the snapshot itself has not been validated.
    UNVALIDATED,
    //! The assumeutxo snapshot failed validation.
    INVALID,
};


struct ChainStats
{
    //! Timers and counters used for benchmarking validation in both background
    //! and active chainstates.
    SteadyClock::duration GUARDED_BY(::cs_main) time_check{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_forks{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_verify{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_undo{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_index{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_total{};
    int64_t GUARDED_BY(::cs_main) num_blocks_total{0};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect_total{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_flush{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_chainstate{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_post_connect{};
};
/**
 * Chainstate stores and provides an API to update our local knowledge of the
 * current best chain.
 *
 * Eventually, the API here is targeted at being exposed externally as a
 * consumable library, so any functions added must only call
 * other class member functions, pure functions in other parts of the consensus
 * library, callbacks via the validation interface, or read/write-to-disk
 * functions (eventually this will also be via callbacks).
 *
 * Anything that is contingent on the current tip of the chain is stored here,
 * whereas block information and metadata independent of the current tip is
 * kept in `BlockManager`.
 */
class Chainstate
{
protected:
    /**
     * The ChainState Mutex
     * A lock that must be held when modifying this ChainState - held in ActivateBestChain() and
     * InvalidateBlock()
     */
    Mutex m_chainstate_mutex;

    //! Manages the UTXO set, which is a reflection of the contents of `m_chain`.
    std::unique_ptr<CoinsViews> m_coins_views;

    //! Cached result of LookupBlockIndex(*m_from_snapshot_blockhash)
    mutable std::atomic<const CBlockIndex*> m_cached_snapshot_base{nullptr};

    //! Target block for this chainstate. If this is not set, chainstate will
    //! target the most-work, valid block. If this is set, ChainstateManager
    //! considers this a "historical" chainstate since it will only contain old
    //! blocks up to the target block, not newer blocks.
    std::optional<uint256> m_target_blockhash GUARDED_BY(::cs_main);

    //! Cached result of LookupBlockIndex(*m_target_blockhash)
    mutable std::atomic<const CBlockIndex*> m_cached_target_block{nullptr};

    std::optional<const char*> m_last_script_check_reason_logged GUARDED_BY(::cs_main){};

    const fs::path& m_datadir;

    kernel::Notifications& m_notifications;

    ChainStats& m_chain_stats;

    ValidationSignals* m_signals;

    //! A queue for script verifications that have to be performed by worker threads.
    CCheckQueue<CScriptCheck>& m_script_check_queue;

    uint256 m_assumed_valid_block;

    arith_uint256 m_minimum_chain_work;

    //! Flush or sync the coins tip (disk-space check included).
    //! @returns whether a coins write ran (best block non-null).
    [[nodiscard]] kernel::FlushResult<bool, kernel::AbortFailure> FlushCoinsForWrite(
        BlockValidationState& state,
        bool empty_cache) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

public:
    const util::log::Context m_log;
    //! Reference to a BlockManager instance which itself is shared across all
    //! Chainstate instances.
    kernel::BlockManager& m_blockman;

    //! The chainstate manager that owns this chainstate. The reference is
    //! necessary so that this instance can check whether it is the active
    //! chainstate within deeply nested method calls.
    ChainstateManager& m_chainman;

    const util::SignalInterrupt& m_interrupt;

    const CChainParams& m_chainparams;

    ValidationCache& m_validation_cache;

    VersionBitsCache& m_versionbitscache;

    explicit Chainstate(
        kernel::BlockManager& blockman,
        ChainstateManager& chainman,
        std::optional<uint256> from_snapshot_blockhash = std::nullopt);

    //! Return path to chainstate leveldb directory.
    fs::path StoragePath() const;

    //! Return the current role of the chainstate. See `ChainstateManager`
    //! documentation for a description of the different types of chainstates.
    //!
    //! @sa ChainstateRole
    kernel::ChainstateRole GetRole() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Initialize the CoinsViews UTXO set database management data structures. The in-memory
     * cache is initialized separately.
     *
     * All parameters forwarded to CoinsViews.
     */
    void InitCoinsDB(
        size_t cache_size_bytes,
        bool in_memory,
        bool should_wipe,
        const DBOptions& coins_db,
        const CoinsViewOptions& coins_view);

    /** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip). */
    double GuessVerificationProgress(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Initialize the in-memory coins cache (to be done after the health of the on-disk database
    //! is verified).
    void InitCoinsCache(size_t cache_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns whether or not the CoinsViews object has been fully initialized and we can
    //!          safely flush this object to disk.
    bool CanFlushToDisk() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_coins_views && m_coins_views->m_cacheview;
    }

    //! The current chain of blockheaders we consult and build on.
    //! @see CChain, CBlockIndex.
    CChain m_chain;

    //! Assumeutxo state indicating whether all blocks in the chain were
    //! validated, or if the chainstate is based on an assumeutxo snapshot and
    //! the snapshot has not been validated.
    std::atomic<Assumeutxo> m_assumeutxo;

    /**
     * The blockhash which is the base of the snapshot this chainstate was created from.
     *
     * std::nullopt if this chainstate was not created from a snapshot.
     */
    const std::optional<uint256> m_from_snapshot_blockhash;

    //! Hash of the UTXO set at the target block, computed when the chainstate
    //! reaches the target block, and null before then.
    std::optional<AssumeutxoHash> m_target_utxohash GUARDED_BY(::cs_main);

    /**
     * The base of the snapshot this chainstate was created from.
     *
     * nullptr if this chainstate was not created from a snapshot.
     */
    const CBlockIndex* SnapshotBase() const;

    //! Return target block which chainstate tip is expected to reach, if this
    //! is a historic chainstate being used to validate a snapshot, or null if
    //! chainstate targets the most-work block. Requires the block index to be
    //! loaded, so prefer TargetBlockHash() when the block itself is not needed.
    const CBlockIndex* TargetBlock() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Published target pointer for peers. Null until SetTargetBlock or a
    //! TargetBlock() lookup under cs_main has run.
    const CBlockIndex* PublishedTargetBlock() const
    {
        return m_cached_target_block.load(std::memory_order_acquire);
    }
    //! Return hash of the target block, or nullopt if chainstate targets the
    //! most-work block. Unlike TargetBlock(), does not require the block index
    //! to be loaded.
    std::optional<uint256> TargetBlockHash() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_target_blockhash;
    }
    //! Set target block for this chainstate. If null, chainstate will target
    //! the most-work valid block. If non-null chainstate will be a historic
    //! chainstate and target the specified block.
    void SetTargetBlock(CBlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Set target block for this chainstate using just a block hash. Useful
    //! when the block database has not been loaded yet.
    void SetTargetBlockHash(uint256 block_hash) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return true if chainstate reached target block.
    bool ReachedTarget() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const CBlockIndex* target_block{TargetBlock()};
        assert(!target_block || target_block->GetAncestor(m_chain.Height()) == m_chain.Tip());
        return target_block && target_block == m_chain.Tip();
    }

    /**
     * The set of all CBlockIndex entries that have as much work as our current
     * tip or more, and transaction data needed to be validated (with
     * BLOCK_VALID_TRANSACTIONS for each block and its parents back to the
     * genesis block or an assumeutxo snapshot block). Entries may be failed,
     * though, and pruning nodes may be missing the data for the block.
     */
    std::set<CBlockIndex*, kernel::CBlockIndexWorkComparator> setBlockIndexCandidates;

    //! @returns A reference to the in-memory cache of the UTXO set.
    CCoinsViewCache& CoinsTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        Assert(m_coins_views);
        return *Assert(m_coins_views->m_cacheview);
    }

    //! @returns A reference to the on-disk UTXO set database.
    CCoinsViewDB& CoinsDB() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_dbview;
    }

    //! @returns A reference to a wrapped view of the in-memory UTXO set that
    //!     handles disk read errors gracefully.
    CCoinsViewErrorCatcher& CoinsErrorCatcher() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_catcherview;
    }

    //! Destructs all objects related to accessing the UTXO set.
    void ResetCoinsViews() { m_coins_views.reset(); }

    //! The cache size of the on-disk coins view.
    size_t m_coinsdb_cache_size_bytes{0};

    //! The cache size of the in-memory coins view.
    size_t m_coinstip_cache_size_bytes{0};

    //! Resize the CoinsViews caches dynamically and flush state to disk.
    //! @returns true unless an error occurred during the flush.
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Update the on-disk chain state.
     * The caches and indexes are flushed depending on the mode we're called with
     * if they're too large, if it's been a while since the last write,
     * or always and in all cases if we're in prune mode and are deleting files.
     *
     * If FlushStateMode::NONE is used, then FlushStateToDisk(...) won't do anything
     * besides checking if we need to prune.
     *
     * @returns true unless a system error occurred
     */
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> FlushStateToDisk(
        BlockValidationState& state,
        FlushStateMode mode,
        int nManualPruneHeight = 0);

    //! Flush all changes to disk.
    [[nodiscard]] kernel::FlushResult<> ForceFlushStateToDisk(bool wipe_cache = true);

    //! Prune blockfiles from the disk if necessary and then flush chainstate changes
    //! if we pruned.
    [[nodiscard]] kernel::FlushResult<> PruneAndFlush();

    /**
     * Find the best known block, and make it the tip of the block chain. The
     * result is either failure or an activated best chain. pblock is either
     * nullptr or a pointer to a block that is already loaded (to avoid loading
     * it again from disk).
     *
     * ActivateBestChain is split into steps (see ActivateBestChainStep) so that
     * we avoid holding cs_main for an extended period of time; the length of this
     * call may be quite long during reindexing or a substantial reorg.
     *
     * May not be called with cs_main held. May not be called in a
     * validationinterface callback.
     *
     * Note that if this is called while a snapshot chainstate is active, and if
     * it is called on a validated chainstate whose tip has reached the base
     * block of the snapshot, its execution will take *MINUTES* while it hashes
     * the UTXO set to verify the assumeutxo value the snapshot was activated
     * with. `cs_main` will be held during this time.
     *
     * @returns true unless a system error occurred
     */
    [[nodiscard]] kernel::FlushResult<> ActivateBestChain(
        BlockValidationState& state,
        std::shared_ptr<const CBlock> pblock = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    // Block (dis)connection on a given view:
    DisconnectResult DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                      CCoinsViewCache& view, bool fJustCheck = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Apply the effects of a block disconnection on the UTXO set.
    [[nodiscard]] kernel::FlushResult<> DisconnectTip(BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Mark a block as invalid. */
    [[nodiscard]] kernel::FlushResult<> InvalidateBlock(BlockValidationState& state, CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    /** Set invalidity status to all descendants of a block */
    void SetBlockFailureFlags(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Remove invalidity status from a block, its descendants and ancestors and reconsider them for activation */
    void ResetBlockFailureFlags(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Replay blocks that aren't fully applied to the database. */
    bool ReplayBlocks();

    /** Whether the chain state needs to be redownloaded due to lack of witness data */
    [[nodiscard]] bool NeedsRedownload() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Add a block to the candidate set if it has as much work as the current tip. */
    void TryAddBlockIndexCandidate(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void PruneBlockIndexCandidates();

    void ClearBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Populate the candidate set by calling TryAddBlockIndexCandidate on all valid block indices. */
    void PopulateBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Find the last common block of this chain and a locator. */
    const CBlockIndex* FindForkInGlobalIndex(const CBlockLocator& locator) const;

    /** Update the chain tip based on database information, i.e. CoinsTip()'s best block. */
    bool LoadChainTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Dictates whether we need to flush the cache to disk or not.
    //!
    //! @return the state of the size of the coins cache.
    CoinsCacheSizeState GetCoinsCacheSizeState() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CoinsCacheSizeState GetCoinsCacheSizeState(
        size_t max_coins_cache_size_bytes,
        size_t max_mempool_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    std::string ToString() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get the last block that was flushed to disk.
    const CBlockIndex* GetLastFlushedBlock() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return m_last_flushed_block; }

    //! Return the [start, end] (inclusive) of block heights we can prune.
    //!
    //! start > end is possible, meaning no blocks can be pruned.
    std::pair<int, int> GetPruneRange(int last_height_can_prune) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! If, due to invalidation / reconsideration of blocks, the previous
    //! best header is no longer valid / guaranteed to be the most-work
    //! header in our block-index not known to be invalid, recalculate it.
    void RecalculateBestHeader() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

protected:
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> ActivateBestChainStep(BlockValidationState& state, CBlockIndex& index_most_work, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, std::vector<ConnectedBlock>& connected_blocks) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> ConnectTip(
        BlockValidationState& state,
        CBlockIndex* pindexNew,
        std::shared_ptr<const CBlock> block_to_connect,
        std::vector<ConnectedBlock>& connected_blocks) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    CBlockIndex* FindMostWorkChain() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void CheckForkWarningConditions() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void InvalidChainFound(CBlockIndex* pindexNew) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Check warning conditions and do some notifications on new chain tip set. */
    void UpdateTip(const CBlockIndex* pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    NodeClock::time_point m_next_write{NodeClock::time_point::max()};
    const CBlockIndex* m_last_flushed_block GUARDED_BY(::cs_main){nullptr};

    /**
     * In case of an invalid snapshot, rename the coins leveldb directory so
     * that it can be examined for issue diagnosis. Returns the failure, or
     * std::nullopt on success.
     */
    [[nodiscard]] std::optional<kernel::CoinsDbRenameFailed> InvalidateCoinsDBOnDisk() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    friend ChainstateManager;
};

enum class SnapshotCompletionResult {
    SUCCESS,
    SKIPPED,

    // Expected assumeutxo configuration data is not found for the height of the
    // base block.
    MISSING_CHAINPARAMS,

    // Failed to generate UTXO statistics (to check UTXO set hash) for the
    // validated chainstate.
    STATS_FAILED,

    // The UTXO set hash of the validated chainstate does not match the one
    // expected by assumeutxo chainparams.
    HASH_MISMATCH,
};

/**
 * Interface for managing multiple \ref Chainstate objects, where each
 * chainstate is associated with chainstate* subdirectory in the data directory
 * and contains a database of UTXOs existing at a different point in history.
 * (See \ref Chainstate class for more information.)
 *
 * Normally there is exactly one Chainstate, which contains the UTXO set of
 * chain tip if syncing is completed, or the UTXO set the most recent validated
 * block if the initial sync is still in progress.
 *
 * However, if an assumeutxo snapshot is loaded before syncing is completed,
 * there will be two chainstates. The original fully validated chainstate will
 * continue to exist and download new blocks in the background. But the new
 * snapshot which is loaded will become a second chainstate. The second
 * chainstate will be used as the chain tip for the wallet and RPCs even though
 * it is only assumed to be valid. When the initial chainstate catches up to the
 * snapshot height and confirms that the assumeutxo snapshot is actually valid,
 * the second chainstate will be marked validated and become the only chainstate
 * again.
 */
class ChainstateManager
{
private:

    /**
     * Logical owner of the process validation mutex (`::cs_main`).
     * Same object as GetMutex() / LOCK(cs_main); sole manager per process.
     */
    RecursiveMutex& m_mutex;

    /** The last header for which a headerTip notification was issued. */
    CBlockIndex* m_last_notified_header GUARDED_BY(GetMutex()){nullptr};

    bool NotifyHeaderTip() LOCKS_EXCLUDED(GetMutex());

    //! Internal helper for ActivateSnapshot().
    //!
    //! De-serialization of a snapshot that is created with
    //! the dumptxoutset RPC.
    //! To reduce space the serialization format of the snapshot avoids
    //! duplication of tx hashes. The code takes advantage of the guarantee by
    //! leveldb that keys are lexicographically sorted.
    [[nodiscard]] util::Result<void> PopulateAndValidateSnapshot(
        Chainstate& snapshot_chainstate,
        AutoFile& coins_file,
        const kernel::SnapshotMetadata& metadata);

    /**
     * If a block header hasn't already been seen, call CheckBlockHeader on it, ensure
     * that it doesn't descend from an invalid block, and then add it to m_block_index.
     * Caller must set min_pow_checked=true in order to add a new header to the
     * block index (permanent memory storage), indicating that the header is
     * known to be part of a sufficiently high-work chain (anti-dos check).
     */
    bool AcceptBlockHeader(
        const CBlockHeader& block,
        BlockValidationState& state,
        CBlockIndex** ppindex,
        bool min_pow_checked) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend Chainstate;

    /** Most recent headers presync progress update, for rate-limiting. */
    MockableSteadyClock::time_point m_last_presync_update GUARDED_BY(GetMutex()){};

    /**
     * Hashes the caller asked to store even when not tip-candidates (import,
     * force_processing, getblockfrompeer / FetchBlock). AcceptBlock consumes
     * the mark when deciding store policy.
     */
    std::unordered_set<uint256, SaltedUint256Hasher> m_blocks_marked_for_storage GUARDED_BY(::cs_main);

    //! A queue for script verifications that have to be performed by worker threads.
    CCheckQueue<CScriptCheck> m_script_check_queue;

    ChainStats m_chain_stats{};

public:
    using Options = kernel::ChainstateManagerOpts;

    explicit ChainstateManager(util::log::Logger& logger, const util::SignalInterrupt& interrupt, Options options, kernel::BlockManager& blockman);

    const CChainParams& GetParams() const { return m_options.chainparams; }
    const Consensus::Params& GetConsensus() const { return m_options.chainparams.GetConsensus(); }
    bool ShouldCheckBlockIndex() const;

    /**
     * Return the current time for use in validation and IBD checks. Uses the
     * m_clock_now_seconds value if one has been set, otherwise uses NodeClock.
     * Prefer this over NodeClock::now() in all validation paths so that kernel
     * library users can control clock times used for validation.
     */
    NodeClock::time_point Now() const
    {
        const auto clock{m_clock_now_seconds.load(std::memory_order_relaxed)};
        return clock != std::chrono::seconds{0} ? NodeSeconds{clock} : NodeClock::_now_nondet();
    }

    const arith_uint256& MinimumChainWork() const { return *Assert(m_options.minimum_chain_work); }
    const uint256& AssumedValidBlock() const { return *Assert(m_options.assumed_valid_block); }
    kernel::Notifications& GetNotifications() const { return m_options.notifications; };
    kernel::Mempool& GetMempool() const { return m_options.mempool_interface; };

    /**
     * Make various assertions about the state of the block index.
     *
     * By default this only executes fully when using the Regtest chain; see: m_options.check_block_index.
     */
    void CheckBlockIndex() const;

    // Manual block validity manipulation:
    /** Mark a block as precious and reorganize.
     *
     * May not be called in a validationinterface callback.
     */
    [[nodiscard]] kernel::FlushResult<> PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
        LOCKS_EXCLUDED(::cs_main);

    /**
     * Validate a block against the passed in coins without using the
     * chainstate manager's coins.
     *
     * @param[in] block       The block to validate.
     * @param[in] block_index The block index entry corresponding to the block.
     * @param[in] coins       Contains the coins spent by the block. Its best block
     *                        hash must be set to the block's previous hash.
     */
    BlockValidationState ValidateBlock(
        const CBlock& block,
        const CBlockIndex& block_index,
        CCoinsViewCache& coins);

    /**
     * Validation mutex for this manager (same object as ::cs_main).
     * Should be used in new code. Methods of this class should be annotated to
     * require this mutex so call sites see the performance cost and hold time.
     */
    RecursiveMutex& GetMutex() const LOCK_RETURNED(::cs_main) { return m_mutex; }

    const util::log::Context m_log;
    const util::SignalInterrupt& m_interrupt;
    const Options m_options;
    //! A single BlockManager instance is shared across each constructed
    //! chainstate to avoid duplicating block metadata. It must outlive the
    //! ChainstateManager.
    kernel::BlockManager& m_blockman;

    /** Determine the potential consensus script flags for blocks in a chain */
    static script_verify_flags GetAllConsensusScriptFlags(const Consensus::Params& params);
    /** Store the potential consensus script flags for this manager's selected params */
    const script_verify_flags m_all_consensus_script_flags;

    ValidationCache m_validation_cache;

    /**
     * Whether initial block download (IBD) is ongoing.
     *
     * This value is used for lock-free IBD checks, and latches from true to
     * false once block loading has finished and the current chain tip has
     * enough work and is recent.
     */
    std::atomic_bool m_cached_is_ibd{true};

    /**
     * Clock time for validation, scoped to this chainstate manager.
     * Zero means use NodeClock; any other value is seconds since epoch.
     * Stored as an atomic so Now() can be called lock-free from any thread.
     */
    std::atomic<std::chrono::seconds> m_clock_now_seconds{};

    /**
     * Every received block is assigned a unique and increasing identifier, so we
     * know which one to give priority in case of a fork.
     */
    /** Blocks loaded from disk are assigned id SEQ_ID_INIT_FROM_DISK{1}
     * (SEQ_ID_BEST_CHAIN_FROM_DISK{0} if they belong to the best chain loaded from disk),
     * so start the counter after that. **/
    int32_t nBlockSequenceId GUARDED_BY(::cs_main) = SEQ_ID_INIT_FROM_DISK + 1;
    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;
    /** chainwork for the last block that preciousblock has been applied to. */
    arith_uint256 nLastPreciousChainwork = 0;

    // Reset the memory-only sequence counters we use to track block arrival
    // (used by tests to reset state)
    void ResetBlockSequenceCounters() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        nBlockSequenceId = SEQ_ID_INIT_FROM_DISK + 1;
        nBlockReverseSequenceId = -1;
    }

    //! The total number of bytes available for us to use across all in-memory
    //! coins caches. This will be split somehow across chainstates.
    size_t m_total_coinstip_cache{0};
    //
    //! The total number of bytes available for us to use across all leveldb
    //! coins databases. This will be split somehow across chainstates.
    size_t m_total_coinsdb_cache{0};

    /// Ensures a genesis block is in the block tree, possibly writing one to disk.
    [[nodiscard]] kernel::FlushResult<> LoadGenesisBlock();

    //! Instantiate a new chainstate.
    Chainstate& InitializeChainstate() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Construct and activate a Chainstate on the basis of UTXO snapshot data.
    //!
    //! Steps:
    //!
    //! - Initialize an unused Chainstate.
    //! - Load its `CoinsViews` contents from `coins_file`.
    //! - Verify that the hash of the resulting coinsdb matches the expected hash
    //!   per assumeutxo chain parameters.
    //! - Wait for our headers chain to include the base block of the snapshot.
    //! - "Fast forward" the tip of the new chainstate to the base of the snapshot.
    //! - Construct the new Chainstate and add it to m_chainstates.
    [[nodiscard]] kernel::FlushResult<CBlockIndex*, kernel::AbortFailure> ActivateSnapshot(
        AutoFile& coins_file, const kernel::SnapshotMetadata& metadata, bool in_memory);

    //! Try to validate an assumeutxo snapshot by using a validated historical
    //! chainstate targeted at the snapshot block. When the target block is
    //! reached, the UTXO hash is computed and saved to
    //! `validated_cs.m_target_utxohash`, and `unvalidated_cs.m_assumeutxo` will
    //! be updated from UNVALIDATED to either VALIDATED or INVALID depending on
    //! whether the hash matches. The INVALID case should not happen in practice
    //! because the software should refuse to load unrecognized snapshots, but
    //! if it does happen, it is a fatal error.
    //! May release cs_main while hashing the UTXO set (minutes). Callers must
    //! not hold cs_main. Early checks and completion run under cs_main.
    [[nodiscard]] SnapshotCompletionResult MaybeValidateSnapshot(Chainstate& validated_cs, Chainstate& unvalidated_cs, kernel::FlushResult<void, kernel::AbortFailure>& result) LOCKS_EXCLUDED(::cs_main);

    //! Return current chainstate targeting the most-work, network tip.
    Chainstate& CurrentChainstate() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex())
    {
        for (auto& cs : m_chainstates) {
            if (cs && cs->m_assumeutxo != Assumeutxo::INVALID && !cs->TargetBlockHash()) return *cs;
        }
        abort();
    }

    //! Return historical chainstate targeting a specific block, if any.
    Chainstate* HistoricalChainstate() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex())
    {
        for (auto& cs : m_chainstates) {
            if (cs && cs->m_assumeutxo != Assumeutxo::INVALID && cs->TargetBlockHash() && !cs->m_target_utxohash) return cs.get();
        }
        return nullptr;
    }

    //! Return fully validated chainstate that should be used for indexing, to
    //! support indexes that need to index blocks in order and can't start from
    //! the snapshot block.
    Chainstate& ValidatedChainstate() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex())
    {
        for (auto* cs : {&CurrentChainstate(), HistoricalChainstate()}) {
            if (cs && cs->m_assumeutxo == Assumeutxo::VALIDATED) return *cs;
        }
        abort();
    }

    //! Remove a chainstate.
    std::unique_ptr<Chainstate> RemoveChainstate(Chainstate& chainstate) EXCLUSIVE_LOCKS_REQUIRED(GetMutex())
    {
        auto it{std::find_if(m_chainstates.begin(), m_chainstates.end(), [&](auto& cs) { return cs.get() == &chainstate; })};
        if (it != m_chainstates.end()) {
            auto ret{std::move(*it)};
            m_chainstates.erase(it);
            PublishActiveChainstate();
            return ret;
        }
        return nullptr;
    }

    //! Alternatives to CurrentChainstate() used by older code to query latest
    //! chainstate information without locking cs_main. Newer code should avoid
    //! querying ChainstateManager and use Chainstate objects directly, or
    //! should use CurrentChainstate() instead.
    //! @{
    Chainstate& ActiveChainstate() const;
    /** Publish the chainstate CurrentChainstate() would return. Call after the set or its roles change. */
    void PublishActiveChainstate() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    CChain& ActiveChain() const { return ActiveChainstate().m_chain; }
    int ActiveHeight() const { return ActiveChain().Height(); }
    CBlockIndex* ActiveTip() const { return ActiveChain().Tip(); }
    //! @}

    /**
     * Update and possibly latch the IBD status.
     *
     * If block loading has finished and the current chain tip has enough work
     * and is recent, set `m_cached_is_ibd` to false. This function never sets
     * the flag back to true.
     *
     * This should be called after operations that may affect IBD exit
     * conditions (e.g. after updating the active chain tip, or after
     * `ImportBlocks()` finishes).
     */
    void UpdateIBDStatus() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    kernel::BlockMap& BlockIndex() EXCLUSIVE_LOCKS_REQUIRED(m_blockman.m_index_mutex)
    {
        AssertLockHeld(m_blockman.m_index_mutex);
        return m_blockman.m_block_index;
    }

    /**
     * Track versionbit status
     */
    mutable VersionBitsCache m_versionbitscache;

    /** Check whether we are doing an initial block download (synchronizing from disk or network) */
    bool IsInitialBlockDownload() const noexcept;

    /** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip).
    * This is also the case in the assumeutxo context, meaning that the progress reported for
    * the snapshot chainstate may suggest that all historical blocks have already been verified
    * even though that may not actually be the case. */
    double GuessVerificationProgress(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(GetMutex());

    /** Guess background verification progress in case assume-utxo was used (as a fraction between 0.0=genesis and 1.0=snapshot blocks). */
    double GetBackgroundVerificationProgress(const CBlockIndex& pindex) const EXCLUSIVE_LOCKS_REQUIRED(GetMutex());

    /**
     * Import blocks from an external file
     *
     * During reindexing, this function is called for each block file (datadir/blocks/blk?????.dat).
     * It reads all blocks contained in the given file and attempts to process them (add them to the
     * block index). The blocks may be out of order within each file and across files. Often this
     * function reads a block but finds that its parent hasn't been read yet, so the block can't be
     * processed yet. The function will add an entry to the blocks_with_unknown_parent map (which is
     * passed as an argument), so that when the block's parent is later read and processed, this
     * function can re-read the child block from disk and process it.
     *
     * Because a block's parent may be in a later file, not just later in the same file, the
     * blocks_with_unknown_parent map must be passed in and out with each call. It's a multimap,
     * rather than just a map, because multiple blocks may have the same parent (when chain splits
     * or stale blocks exist). It maps from parent-hash to child-disk-position.
     *
     * This function can also be used to read blocks from user-specified block files using the
     * -loadblock= option. There's no unknown-parent tracking, so the last two arguments are omitted.
     *
     *
     * @param[in]     file_in                       File containing blocks to read
     * @param[in]     dbp                           (optional) Disk block position (only for reindex)
     * @param[in,out] blocks_with_unknown_parent    (optional) Map of disk positions for blocks with
     *                                              unknown parent, key is parent block hash
     *                                              (only used for reindex)
     * */
    [[nodiscard]] kernel::FlushResult<kernel::InterruptResult, kernel::AbortFailure> LoadExternalBlockFile(
        AutoFile& file_in,
        FlatFilePos* dbp = nullptr,
        std::multimap<uint256, FlatFilePos>* blocks_with_unknown_parent = nullptr);

    /**
     * Process an incoming block. This only returns after the best known valid
     * block is made active. Note that it does not, however, guarantee that the
     * specific block passed to it has been checked for validity!
     *
     * If you want to *possibly* get feedback on whether block is valid, you must
     * install a CValidationInterface (see validationinterface.h) - this will have
     * its BlockChecked method called whenever *any* block completes validation.
     *
     * Note that we guarantee that either the proof-of-work is valid on block, or
     * (and possibly also) BlockChecked will have been called.
     *
     * May not be called in a validationinterface callback.
     *
     * @param[in]   block The block we want to process.
     * @param[in]   force_processing Process this block even if unrequested; used for non-network block sources.
     * @param[in]   min_pow_checked  True if proof-of-work anti-DoS checks have
     *                               been done by caller for headers chain
     *                               (note: only affects headers acceptance; if
     *                               block header is already present in block
     *                               index then this parameter has no effect)
     * @param[out]  new_block A boolean which is set to indicate if the block was first received via this call
     * @param[out]  result    Errors from saving or flushing the block.
     * @returns     If the block was processed, independently of block validity
     */
    [[nodiscard]] bool ProcessNewBlock(const std::shared_ptr<const CBlock>& block, bool force_processing, bool min_pow_checked, bool* new_block, kernel::FlushResult<void, kernel::AbortFailure>& result) LOCKS_EXCLUDED(cs_main);

    /**
     * Process incoming block headers.
     *
     * May not be called in a
     * validationinterface callback.
     *
     * @param[in]  headers The block headers themselves
     * @param[in]  min_pow_checked  True if proof-of-work anti-DoS checks have been done by caller for headers chain
     * @param[out] state This may be set to an Error state if any error occurred processing them
     * @param[out] ppindex If set, the pointer will be set to point to the last new block index object for the given headers
     * @returns false if AcceptBlockHeader fails on any of the headers, true otherwise (including if headers were already known)
     */
    bool ProcessNewBlockHeaders(std::span<const CBlockHeader> headers, bool min_pow_checked, BlockValidationState& state, const CBlockIndex** ppindex = nullptr) LOCKS_EXCLUDED(cs_main);

    /**
     * Reset the in-memory block index to genesis-only for tip-door reuse.
     *
     * Intended for AcceptHeader / ProcessNewBlockHeaders isolation without
     * destroying the ChainstateManager. Refuses if the active tip is not
     * genesis, if more than one chainstate is present, or if any non-genesis
     * index has block data (BLOCK_HAVE_DATA). Clears dirty index pointers
     * before erase so deleted entries are never flushed.
     *
     * Does not wipe the on-disk block tree database. Callers that Flush()
     * after accepting headers must wipe or replace the datadir before
     * recreating a manager on the same paths.
     *
     * Also clears the manager clock override (restores NodeClock) and the
     * IBD latch cache.
     *
     * @returns true on success, false if preconditions are not met
     */
    [[nodiscard]] bool ResetBlockIndex() LOCKS_EXCLUDED(cs_main);

    /**
     * Whether this header is worth storing as a tip-candidate: not already
     * pruned-processed, at least as much work as the active tip, within
     * MIN_BLOCKS_TO_KEEP of tip height, and above MinimumChainWork.
     *
     * AcceptBlock stores when IsTipCandidate or the hash was marked via
     * MarkBlockForStorage (import, force_processing, FetchBlock).
     */
    [[nodiscard]] bool IsTipCandidate(const CBlockIndex& index) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Ask AcceptBlock to store this hash even if it is not a tip-candidate.
     * Used for import, ProcessNewBlock(force_processing), and FetchBlock.
     */
    void MarkBlockForStorage(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Sufficiently validate a block for disk storage (and store on disk).
     * Does not flush or prune; callers use MaybePruneBlockFilesAfterAccept.
     * Store policy: already have data, else IsTipCandidate or marked for storage.
     */
    [[nodiscard]] bool AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, kernel::FlushResult<void, kernel::AbortFailure>& result, CBlockIndex** ppindex, const FlatFilePos* dbp, bool* fNewBlock, bool min_pow_checked) LOCKS_EXCLUDED(cs_main);

    //! Prune-oriented flush after AcceptBlock. Kept on ChainstateManager so
    //! AcceptBlock does not flush block + chainstate together.
    void MaybePruneBlockFilesAfterAccept(kernel::FlushResult<void, kernel::AbortFailure>& result) LOCKS_EXCLUDED(cs_main);

    //! Cache-pressure flush (IF_NEEDED). Decision lives on ChainstateManager so
    //! ConnectTip / DisconnectTip do not own FlushStateMode policy.
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> MaybeFlushChainstateIfNeeded(
        Chainstate& chainstate, BlockValidationState& state);

    //! Periodic schedule flush (PERIODIC). Decision lives on ChainstateManager so
    //! ActivateBestChain does not own FlushStateMode policy.
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> MaybeFlushChainstatePeriodic(
        Chainstate& chainstate, BlockValidationState& state);

    void ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Consensus-check one non-coinbase transaction against the active chain tip.
     *
     * Runs the same checks ConnectBlock applies before updating the UTXO set:
     * CheckTransaction, finality, input availability, BIP68 sequence locks,
     * Consensus::CheckTxInputs at the next height, and input scripts under the
     * tip's block script flags. Does not consult a mempool and does not write
     * the UTXO set.
     */
    [[nodiscard]] bool CheckTxAtTip(const CTransaction& tx, TxValidationState& state)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Load the block tree and coins database from disk, initializing state if we're running with -reindex
    [[nodiscard]] util::Result<kernel::InterruptResult, kernel::AbortFailure> LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_blockman.m_index_mutex);

    //! Check to see if caches are out of balance and if so, call
    //! ResizeCoinsCaches() as needed.
    [[nodiscard]] kernel::FlushResult<> MaybeRebalanceCaches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Update uncommitted block structures (currently: only the witness reserved
     * value). This is safe for submitted blocks as long as they honor
     * default_witness_commitment from the template.
     */
    void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev) const;

    /** Produce the necessary coinbase commitment for a block (modifies the hash, don't call for mined blocks). */
    void GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev) const;

    /** This is used by net_processing to report pre-synchronization progress of headers, as
     *  headers are not yet fed to validation during that time, but validation is (for now)
     *  responsible for logging and signalling through NotifyHeaderTip, so it needs this
     *  information. */
    void ReportHeadersPresync(int64_t height, int64_t timestamp);

    //! When starting up, search the datadir for a chainstate based on a UTXO
    //! snapshot that is in the process of being validated and load it if found.
    //! Return pointer to the Chainstate if it is loaded.
    Chainstate* LoadAssumeutxoChainstate() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Add new chainstate.
    Chainstate& AddChainstate(std::unique_ptr<Chainstate> chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    void ResetChainstates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Remove the chainstate and all on-disk artifacts.
    //! Used when reindex{-chainstate} is called during snapshot use.
    [[nodiscard]] bool DeleteChainstate(Chainstate& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! If we have validated a snapshot chain during this runtime, copy its
    //! chainstate directory over to the main `chainstate` location, completing
    //! validation of the snapshot.
    //!
    //! If the cleanup succeeds, the caller will need to ensure chainstates are
    //! reinitialized, since ResetChainstates() will be called before leveldb
    //! directories are moved or deleted.
    //!
    //! @sa node/chainstate:LoadChainstate()
    [[nodiscard]] util::Result<void, kernel::AbortFailure> ValidatedSnapshotCleanup(Chainstate& validated_cs, Chainstate& unvalidated_cs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get range of historical blocks to download. Reads the published
    //! historical chainstate; does not take cs_main.
    std::optional<std::pair<const CBlockIndex*, const CBlockIndex*>> GetHistoricalBlockRange() const;

    //! Call ActivateBestChain() on every chainstate.
    util::Result<void> ActivateBestChains() LOCKS_EXCLUDED(::cs_main);

    //! Returns how many blocks the best header is ahead of the current tip,
    //! or nullopt if the best header does not extend the tip.
    std::optional<int> BlocksAheadOfTip() const LOCKS_EXCLUDED(::cs_main);

    ~ChainstateManager();

    //! List of chainstates. Note: in general, it is not safe to delete
    //! Chainstate objects once they are added to this list because there is no
    //! mutex that can be locked to prevent Chainstate pointers from being used
    //! while they are deleted. (cs_main doesn't work because it is too narrow
    //! and is released in the middle of Chainstate::ActivateBestChain to let
    //! notifications be processed. m_chainstate_mutex doesn't work because it
    //! is not locked at other times when the chainstate is in use.)
    std::vector<std::unique_ptr<Chainstate>> m_chainstates GUARDED_BY(::cs_main);

    /** Chainstate returned by ActiveChainstate(). Published under cs_main, read without it. */
    mutable std::atomic<Chainstate*> m_active_chainstate{nullptr};
    /** HistoricalChainstate() result. Published under cs_main, read without it. */
    mutable std::atomic<Chainstate*> m_historical_chainstate{nullptr};
};

} // namespace kernel

#endif // BITCOIN_KERNEL_CHAINSTATEMANAGER_H
