// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKSTORAGE_H
#define BITCOIN_KERNEL_BLOCKSTORAGE_H

#include <attributes.h>
#include <chain.h>
#include <flatfile.h>
#include <kernel/blockmanager_opts.h>
#include <kernel/blocktreestorage.h>
#include <kernel/chainparams.h>
#include <kernel/cs_main.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <kernel/result.h>
#include <primitives/block.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/expected.h>
#include <util/fs.h>
#include <util/hasher.h>
#include <util/log.h>
#include <util/obfuscation.h>
#include <util/result.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

class BlockValidationState;
class CBlockUndo;
namespace kernel {
class Chainstate;
class ChainstateManager;
} // namespace kernel
namespace Consensus {
struct Params;
}
namespace util {
class SignalInterrupt;
} // namespace util

namespace kernel {

/** The pre-allocation chunk size for blk?????.dat files (since 0.8) */
inline constexpr uint64_t BLOCKFILE_CHUNK_SIZE{16_MiB};
/** The pre-allocation chunk size for rev?????.dat files (since 0.8) */
inline constexpr uint64_t UNDOFILE_CHUNK_SIZE{1_MiB};
/** Room kept below a prune target for the block and undo file allocations before the next prune */
inline constexpr uint64_t PRUNE_TARGET_BUFFER{BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE};
/** The maximum size of a blk?????.dat file (since 0.8) */
inline constexpr uint64_t MAX_BLOCKFILE_SIZE{128_MiB};

/** Size of header written by WriteBlock before a serialized CBlock (8 bytes) */
inline constexpr uint64_t STORAGE_HEADER_BYTES{std::tuple_size_v<MessageStartChars> + sizeof(uint32_t)};

/** Total overhead when writing undo data: header (8 bytes) plus checksum (32 bytes) */
inline constexpr uint64_t UNDO_DATA_DISK_OVERHEAD{STORAGE_HEADER_BYTES + uint256::size()};

// Because validation code takes pointers to the map's CBlockIndex objects, if
// we ever switch to another associative container, we need to either use a
// container that has stable addressing (true of all std associative
// containers), or make the key a `std::unique_ptr<CBlockIndex>`
using BlockMap = std::unordered_map<uint256, CBlockIndex, BlockHasher>;

struct CBlockIndexWorkComparator {
    bool operator()(const CBlockIndex* pa, const CBlockIndex* pb) const;
    using is_transparent = void;
};

struct CBlockIndexHeightOnlyComparator {
    /* Only compares the height of two block indices, doesn't try to tie-break */
    bool operator()(const CBlockIndex* pa, const CBlockIndex* pb) const;
};

struct PruneLockInfo {
    /// Height of earliest block that should be kept and not pruned
    int height_first{std::numeric_limits<int>::max()};
};

/** The number of blocks to keep below the deepest prune lock.
 *  There is nothing special about this number. It is higher than what we
 *  expect to see in regular mainnet reorgs, but not so high that it would
 *  noticeably interfere with the pruning mechanism. */
inline constexpr int PRUNE_LOCK_BUFFER{10};

/** Non-negative height range for a manual prune. */
struct ManualPruneLimits {
    int min_height; //!< Lowest height a pruned file may contain
    int max_height; //!< Highest height a pruned file may contain
};

/** Non-negative height range and sizes for pruning below a target. */
struct TargetPruneLimits {
    int min_height;       //!< Lowest height a pruned file may contain
    int max_height;       //!< Highest height a pruned file may contain
    uint64_t target;      //!< Blocks-dir usage target in bytes
    uint64_t extra_space; //!< Extra space to free below the target when pruning
};

enum BlockfileType {
    // Values used as array indexes - do not change carelessly.
    NORMAL = 0,
    ASSUMED = 1,
    NUM_TYPES = 2,
};

std::ostream& operator<<(std::ostream& os, const BlockfileType& type);

struct BlockfileCursor {
    // The latest blockfile number.
    int file_num{0};

    // Track the height of the highest block in file_num whose undo
    // data has been written. Block data is written to block files in download
    // order, but is written to undo files in validation order, which is
    // usually in order by height. To avoid wasting disk space, undo files will
    // be trimmed whenever the corresponding block file is finalized and
    // the height of the highest block written to the block file equals the
    // height of the highest block written to the undo file. This is a
    // heuristic and can sometimes preemptively trim undo files that will write
    // more data later, and sometimes fail to trim undo files that can't have
    // more data written later.
    int undo_height{0};
};

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor);

enum class ReadRawError {
    IO,
    BadPartRange,
};

class BlockStorageWriter
{
public:
    virtual ~BlockStorageWriter() = default;

    virtual void write(std::span<const std::byte> src) = 0;

    virtual void write_buffer(std::span<std::byte> src) = 0;

    virtual int close() = 0;

    virtual int64_t GetStreamPosition() = 0;

    virtual bool IsValid() = 0;

    template <typename S>
    BlockStorageWriter& operator<<(const S& obj)
    {
        ::Serialize(*this, obj);
        return *this;
    }
};

class FileBlockStorageWriter final: public BlockStorageWriter
{
private:
    AutoFile m_file;
public:
    FileBlockStorageWriter(const FlatFilePos& pos, FlatFileSeq undo_file_seq, const Obfuscation& obfuscation)
        : m_file{AutoFile{undo_file_seq.Open(pos, /*read_only*/ false), obfuscation}}
    {
    }

    void write(std::span<const std::byte> src) override
    {
        m_file.write(src);
    }

    void write_buffer(std::span<std::byte> src) override
    {
        m_file.write_buffer(src);
    }

    int close() override
    {
        return m_file.fclose();
    }

    int64_t GetStreamPosition() override
    {
        return m_file.tell();
    }

    bool IsValid() override
    {
        return !m_file.IsNull();
    }
};

class VecBlockStorageWriter final: public BlockStorageWriter
{
private:
    std::vector<std::vector<std::byte>>& m_data;
    FlatFilePos m_pos;
public:
    VecBlockStorageWriter(const FlatFilePos& pos, std::vector<std::vector<std::byte>>& data)
        : m_data{data}, m_pos{pos}
    {
        m_data.emplace_back();
    }

    void write(std::span<const std::byte> src) override
    {
        auto& page = m_data[m_pos.nFile];
        page.insert(page.end(), src.begin(), src.end());
        m_pos.nPos = m_pos.nPos + src.size();
    }

    void write_buffer(std::span<std::byte> src) override
    {
        write(src);
    }

    int close() override
    {
        return 0;
    }

    int64_t GetStreamPosition() override
    {
        return m_pos.nPos;
    }

    bool IsValid() override
    {
        return true;
    }
};

class BlockStorageReader
{
public:
    virtual ~BlockStorageReader() = default;

    virtual void read(std::span<std::byte> dst) = 0;

    virtual size_t detail_fread(std::span<std::byte> dst) = 0;

    virtual int64_t GetStreamPosition() = 0;

    virtual void seek(int64_t offset, int origin) = 0;

    virtual bool IsValid() = 0;

    template <typename S>
    BlockStorageReader& operator>>(S&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

class FileBlockStorageReader final: public BlockStorageReader
{
private:
    AutoFile m_file;
public:
    FileBlockStorageReader(const FlatFilePos& pos, FlatFileSeq undo_file_seq, const Obfuscation& obfuscation)
        : m_file{AutoFile{undo_file_seq.Open(pos, /*read_only*/ true), obfuscation}}
    {
    }

    int64_t GetStreamPosition() override
    {
        return m_file.tell();
    }

    void seek(int64_t offset, int origin) override
    {
        m_file.seek(offset, origin);
    }

    bool IsValid() override
    {
        return !m_file.IsNull();
    }

    void read(std::span<std::byte> dst) override
    {
        m_file.read(dst);
    }

    size_t detail_fread(std::span<std::byte> dst) override
    {
        return m_file.detail_fread(dst);
    }
};

class VecBlockStorageReader final: public BlockStorageReader
{
private:
    const std::vector<std::vector<std::byte>>& m_data;
    FlatFilePos m_pos;
public:
    VecBlockStorageReader(const FlatFilePos& pos, const std::vector<std::vector<std::byte>>& data)
        : m_data{data}, m_pos{pos}
    {
    }

    int64_t GetStreamPosition() override
    {
        return m_pos.nPos;
    }

    void seek(int64_t offset, int origin) override
    {
        m_pos.nPos += offset;
    }

    bool IsValid() override
    {
        return true;
    }

    void read(std::span<std::byte> dst) override
    {
        const auto& page = m_data[m_pos.nFile];
        std::copy_n(page.data() + m_pos.nPos, dst.size(), dst.begin());
        m_pos.nPos += dst.size();
    }

    size_t detail_fread(std::span<std::byte> dst) override
    {
        const auto& page = m_data[m_pos.nFile];
        size_t available = std::min(dst.size(), page.size() - static_cast<size_t>(m_pos.nPos));
        std::copy_n(page.data() + m_pos.nPos, available, dst.begin());
        m_pos.nPos += available;
        return available;
    }
};

class BlockStore {
public:
    virtual ~BlockStore() = default;

    virtual bool Flush(FlatFilePos& pos, bool finalize) = 0;

    virtual uint64_t Allocate(FlatFilePos& pos, uint64_t nAddSize, bool& out_of_space) = 0;

    virtual bool Remove(FlatFilePos& pos, std::error_code& ec) = 0;

    virtual bool Exists(const FlatFilePos& pos) = 0;

    virtual std::unique_ptr<BlockStorageWriter> MakeBlockStorageWriter(const FlatFilePos& pos) = 0;

    virtual std::unique_ptr<BlockStorageReader> MakeBlockStorageReader(const FlatFilePos& pos) = 0;
};

class FileBlockStore final: public BlockStore
{
private:
    FlatFileSeq m_flat_file_seq;
    const Obfuscation& m_obfuscation;

public:
    FileBlockStore(util::log::Logger& logger, const fs::path& blocks_dir, const char* prefix, const uint64_t blockfile_chunk_size, const Obfuscation& obfuscation)
        : m_flat_file_seq{FlatFileSeq(logger, blocks_dir, prefix, blockfile_chunk_size)},
        m_obfuscation{obfuscation}
    {
    }

    bool Flush(FlatFilePos& pos, bool finalize) override
    {
        return m_flat_file_seq.Flush(pos, finalize);
    }

    uint64_t Allocate(FlatFilePos& pos, uint64_t nAddSize, bool& out_of_space) override
    {
        return m_flat_file_seq.Allocate(pos, nAddSize, out_of_space);
    }

    bool Remove(FlatFilePos& pos, std::error_code& ec) override
    {
        return fs::remove(m_flat_file_seq.FileName(pos), ec);
    }

    bool Exists(const FlatFilePos& pos) override
    {
        return fs::exists(m_flat_file_seq.FileName(pos));
    }

    std::unique_ptr<BlockStorageWriter> MakeBlockStorageWriter(const FlatFilePos& pos) override
    {
        return std::make_unique<FileBlockStorageWriter>(pos, m_flat_file_seq, m_obfuscation);
    }

    std::unique_ptr<BlockStorageReader> MakeBlockStorageReader(const FlatFilePos& pos) override
    {
        return std::make_unique<FileBlockStorageReader>(pos, m_flat_file_seq, m_obfuscation);
    }
};

class VecBlockStore final: public BlockStore
{
private:
    std::vector<std::vector<std::byte>> m_data;

public:
    bool Flush(FlatFilePos& pos, bool finalize) override
    {
        return true;
    }

    uint64_t Allocate(FlatFilePos& pos, uint64_t nAddSize, bool& out_of_space) override
    {
        out_of_space = false;
        while (m_data.size() <= (size_t)pos.nFile) {
            m_data.emplace_back();
            auto& page = m_data.back();
            page.reserve(MAX_BLOCKFILE_SIZE);
        }
        return nAddSize;
    }

    bool Remove(FlatFilePos& pos, std::error_code& ec) override
    {
        return true;
    }

    bool Exists(const FlatFilePos& pos) override
    {
        return pos.nFile < static_cast<int64_t>(m_data.size());
    }

    std::unique_ptr<BlockStorageWriter> MakeBlockStorageWriter(const FlatFilePos& pos) override
    {
        return std::make_unique<VecBlockStorageWriter>(pos, m_data);
    }

    std::unique_ptr<BlockStorageReader> MakeBlockStorageReader(const FlatFilePos& pos) override
    {
        return std::make_unique<VecBlockStorageReader>(pos, m_data);
    }
};

struct PolymorphicReaderWrapper {
    std::unique_ptr<BlockStorageReader> m_reader;
    void read(std::span<std::byte> dst) { m_reader->read(dst); }
    bool IsValid() { return m_reader->IsValid(); }
    size_t detail_fread(std::span<std::byte> dst) { return m_reader->detail_fread(dst); }
};

struct PolymorphicWriterWrapper {
    std::unique_ptr<BlockStorageWriter> m_writer;
    void write(std::span<const std::byte> src) { m_writer->write(src); }
    void write_buffer(std::span<std::byte> src) { m_writer->write_buffer(src); }
    bool IsValid() { return m_writer->IsValid(); }
    int close() { return m_writer->close(); }
};

/**
 * Maintains a tree of blocks (stored in `m_block_index`) which is consulted
 * to determine where the most-work tip is.
 *
 * This data is used mostly in `Chainstate` - information about, e.g.,
 * candidate tips is not maintained here.
 */
class BlockManager
{
    friend Chainstate;
    friend ChainstateManager;

public:
    const util::log::Context m_log;
    const util::SignalInterrupt& m_interrupt;

private:
    const CChainParams& GetParams() const { return m_opts.chainparams; }
    const Consensus::Params& GetConsensus() const { return m_opts.chainparams.GetConsensus(); }
    /**
     * Load the blocktree off disk and into memory. Populate certain metadata
     * per index entry (nStatus, nChainWork, nTimeMax, etc.) as well as peripheral
     * collections like m_dirty_blockindex.
     */
    [[nodiscard]] util::Result<kernel::InterruptResult, kernel::AbortFailure> LoadBlockIndexData(const std::optional<uint256>& snapshot_blockhash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_index_mutex);

    /** Return false if block file or undo file flushing fails. */
    [[nodiscard]] kernel::FlushResult<> FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo) EXCLUSIVE_LOCKS_REQUIRED(m_blockfile_mutex);

    /** Return false if undo file flushing fails. */
    [[nodiscard]] kernel::FlushResult<> FlushUndoFile(int block_file, bool finalize = false) EXCLUSIVE_LOCKS_REQUIRED(m_blockfile_mutex);

    /**
     * Helper function performing various preparations before a block can be saved to disk:
     * Returns the correct position for the block to be saved, which may be in the current or a new
     * block file depending on nAddSize. May flush the previous blockfile to disk if full, updates
     * blockfile info, and checks if there is enough disk space to save the block.
     *
     * The nAddSize argument passed to this function should include not just the size of the serialized CBlock, but also the size of
     * separator fields (STORAGE_HEADER_BYTES).
     */
    [[nodiscard]] kernel::FlushResult<FlatFilePos, kernel::AbortFailure> FindNextBlockPos(uint64_t nAddSize, unsigned int nHeight, uint64_t nTime) EXCLUSIVE_LOCKS_REQUIRED(m_blockfile_mutex);
    [[nodiscard]] kernel::FlushResult<> FlushChainstateBlockFile(int tip_height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);
    [[nodiscard]] util::Result<void, kernel::AbortFailure> FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, uint64_t nAddSize) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_blockfile_mutex);

    mutable Mutex m_blockfile_mutex;
    //! Since assumedvalid chainstates may be syncing a range of the chain that is very
    //! far away from the normal/background validation process, we should segment blockfiles
    //! for assumed chainstates. Otherwise, we might have wildly different height ranges
    //! mixed into the same block files, which would impair our ability to prune
    //! effectively.
    //!
    //! This data structure maintains separate blockfile number cursors for each
    //! BlockfileType. The ASSUMED state is initialized, when necessary, in FindNextBlockPos().
    //!
    //! The first element is the NORMAL cursor, second is ASSUMED.
    std::array<std::optional<BlockfileCursor>, BlockfileType::NUM_TYPES>
        m_blockfile_cursors GUARDED_BY(m_blockfile_mutex) = {
            BlockfileCursor{},
            std::nullopt,
    };
    int MaxBlockfileNum() EXCLUSIVE_LOCKS_REQUIRED(m_blockfile_mutex)
    {
        AssertLockHeld(m_blockfile_mutex);
        static const BlockfileCursor empty_cursor;
        const auto& normal = m_blockfile_cursors[BlockfileType::NORMAL].value_or(empty_cursor);
        const auto& assumed = m_blockfile_cursors[BlockfileType::ASSUMED].value_or(empty_cursor);
        return std::max(normal.file_num, assumed.file_num);
    }

    uint64_t CalculateCurrentUsageImpl() EXCLUSIVE_LOCKS_REQUIRED(m_blockfile_mutex);

    void PruneOneBlockFileImpl(int fileNumber) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_blockfile_mutex, !m_index_mutex);

    /** Global flag to indicate we should check to see if there are
     *  block/undo files that should be deleted.  Set on startup
     *  or if we allocate more file space when we're in prune mode
     */
    bool m_check_for_pruning = false;

    const bool m_prune_mode;

    const Obfuscation m_obfuscation;

    /**
     * Map from external index name to oldest block that must not be pruned.
     *
     * @note Internally, only blocks at height (height_first - PRUNE_LOCK_BUFFER - 1) and
     * below will be pruned, but callers should avoid assuming any particular buffer size.
     */
    std::unordered_map<std::string, PruneLockInfo> m_prune_locks GUARDED_BY(::cs_main);

    BlockfileType BlockfileTypeForHeight(int height);

    //! Open BlockTreeStore. Wipe may delete leftover LevelDB files. Does not
    //! parse LevelDB; bitcoind migrates via MaybeMigrateLegacyBlockTree first.
    std::unique_ptr<kernel::BlockTreeStore> OpenBlockTree();

    const kernel::BlockManagerOpts m_opts;

    const FlatFileSeq m_block_file_seq;
    std::unique_ptr<BlockStore> m_undo_store;

protected:
    std::vector<CBlockFileInfo> m_blockfile_info GUARDED_BY(m_blockfile_mutex);

    /** Dirty block index entries. */
    std::set<CBlockIndex*> m_dirty_blockindex;

    /** Dirty block file entries. */
    std::set<int> m_dirty_fileinfo;

    std::set<int> m_files_to_unlink GUARDED_BY(m_blockfile_mutex);

public:
    using Options = kernel::BlockManagerOpts;
    using ReadRawBlockResult = util::Expected<std::vector<std::byte>, ReadRawError>;

    explicit BlockManager(util::log::Logger& logger, const util::SignalInterrupt& interrupt, Options opts);

    std::unique_ptr<BlockStore> m_block_store;

    std::atomic<bool> m_importing{false};

    /**
     * Whether all blockfiles have been added to the block tree database.
     * Normally true, but set to false when a reindex is requested and the
     * database is wiped. The value is persisted in the database across restarts
     * and will be false until reindexing completes.
     */
    std::atomic_bool m_blockfiles_indexed{true};

    mutable Mutex m_index_mutex;
    BlockMap m_block_index GUARDED_BY(m_index_mutex);

    /** Best header we've seen so far for which the block is not known to be invalid
        (used, among others, for getheaders queries' starting points).
        In case of multiple best headers with the same work, it could point to any
        because CBlockIndexWorkComparator tiebreaker rules are not applied. */
    CBlockIndex* m_best_header GUARDED_BY(m_index_mutex){nullptr};

    CBlockIndex* BestHeader() const EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);
    void SetBestHeader(CBlockIndex* header) EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);
    //! Publish tip as the best header only when none is set yet.
    void SeedBestHeader(CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);

    CBlockIndex* m_best_invalid GUARDED_BY(::cs_main){nullptr};

    /**
     * In order to efficiently track invalidity of headers, we keep the set of
     * blocks which we tried to connect and found to be invalid here (ie which
     * were set to BLOCK_FAILED_VALID since the last restart). We can then
     * walk this set and check if a new header is a descendant of something in
     * this set, preventing us from having to walk m_block_index when we try
     * to connect a bad block and fail.
     *
     * While this is more complicated than marking everything which descends
     * from an invalid block as invalid at the time we discover it to be
     * invalid, doing so would require walking all of m_block_index to find all
     * descendants. Since this case should be very rare, keeping track of all
     * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
     * well.
     *
     * Because we already walk m_block_index in height-order at startup, we go
     * ahead and mark descendants of invalid blocks as FAILED_CHILD at that time,
     * instead of putting things in this set.
     */
    std::set<CBlockIndex*> m_failed_blocks;

    /**
     * The height of the base block of an assumeutxo snapshot, if one is in use.
     *
     * This controls how blockfiles are segmented by chainstate type to avoid
     * comingling different height regions of the chain when an assumedvalid chainstate
     * is in use. If heights are drastically different in the same blockfile, pruning
     * suffers.
     *
     * This is set during ActivateSnapshot() or upon LoadBlockIndex() if a snapshot
     * had been previously loaded. After the snapshot is validated, this is unset to
     * restore normal LoadBlockIndex behavior.
     */
    std::optional<int> m_snapshot_height;

    std::vector<CBlockIndex*> GetAllBlockIndices() EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);

    //! Number of entries currently in the in-memory block index.
    size_t BlockIndexSize() const EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex)
    {
        LOCK(m_index_mutex);
        return m_block_index.size();
    }

    /**
     * All pairs A->B, where A (or one of its ancestors) misses transactions, but B has transactions.
     */
    std::multimap<CBlockIndex*, CBlockIndex*> m_blocks_unlinked;
    void AddUnlinkedBlock(CBlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    std::unique_ptr<kernel::BlockTreeStore> m_block_tree_db GUARDED_BY(::cs_main);

    void WriteBlockIndexDB() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);

    /**
     * Flush the block and undo file for `tip_height`, write the block index,
     * then delete `files_to_prune` and those left by earlier failed calls.
     * Fails, without writing the index or deleting files, if space is low or
     * the flush fails. Caller must have marked `files_to_prune` as pruned
     * (see Chainstate::FlushStateToDisk and later BlockManager::SetHavePruned).
     *
     * Returns a tip-style FlushResult carrying a typed AbortFailure on the
     * low-disk-space fatal, a plain Error on the flush failure, and an Info
     * (FlushStatus::SUCCESS/FAILURE) propagated from the inner block/undo
     * flush so the fatal/notification pathway in Chainstate stays intact.
     */
    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> WriteBlockStorage(
        int tip_height,
        const std::set<int>& files_to_prune) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);

    [[nodiscard]] util::Result<kernel::InterruptResult, kernel::AbortFailure> LoadBlockIndexDB(const std::optional<uint256>& snapshot_blockhash)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex, !m_index_mutex);

    /**
     * Remove any pruned block & undo files that are still on disk.
     * This could happen on some systems if the file was still being read while unlinked,
     * or if we crash before unlinking.
     */
    void ScanAndUnlinkAlreadyPrunedFiles() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);

    CBlockIndex* AddToBlockIndex(const CBlockHeader& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_index_mutex);
    /** Create a new block index entry for a given block hash */
    CBlockIndex* InsertBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_index_mutex);

    //! Mark one block file as pruned (modify associated database entries)
    void PruneOneBlockFile(int fileNumber) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_blockfile_mutex, !m_index_mutex)
    {
        LOCK(m_blockfile_mutex);
        return PruneOneBlockFileImpl(fileNumber);
    }

    CBlockIndex* LookupBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);
    const CBlockIndex* LookupBlockIndex(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!m_index_mutex);

    /** Get block file info entry for one block file */
    CBlockFileInfo* GetBlockFileInfo(size_t n) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);

    [[nodiscard]] kernel::FlushResult<void, kernel::AbortFailure> WriteBlockUndo(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex);

    /** Store block on disk and update block file statistics.
     *
     * @param[in]  block        the block to be stored
     * @param[in]  nHeight      the height of the block
     *
     * @returns in case of success, the position to which the block was written to
     *          in case of an error, an empty FlatFilePos
     */
    [[nodiscard]] kernel::FlushResult<FlatFilePos, kernel::AbortFailure> WriteBlock(const CBlock& block, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(!m_blockfile_mutex);

    /** Update blockfile info while processing a block during reindex. The block must be available on disk.
     *
     * @param[in]  block        the block being processed
     * @param[in]  nHeight      the height of the block
     * @param[in]  pos          the position of the serialized CBlock on disk
     */
    void UpdateBlockInfo(const CBlock& block, unsigned int nHeight, const FlatFilePos& pos) EXCLUSIVE_LOCKS_REQUIRED(!m_blockfile_mutex);

    /** Whether running in -prune mode. */
    [[nodiscard]] bool IsPruneMode() const { return m_prune_mode; }

    /** Attempt to stay below this number of bytes of block files. */
    [[nodiscard]] uint64_t GetPruneTarget() const { return m_opts.prune_target; }

    [[nodiscard]] bool IsReadOnly() const { return m_opts.read_only; }
    static constexpr auto PRUNE_TARGET_MANUAL{std::numeric_limits<uint64_t>::max()};

    [[nodiscard]] bool LoadingBlocks() const { return m_importing || !m_blockfiles_indexed; }

    /** Calculate the amount of disk space the block & undo files currently use */
    uint64_t CalculateCurrentUsage() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_blockfile_mutex)
    {
        LOCK(m_blockfile_mutex);
        return CalculateCurrentUsageImpl();
    }

    //! Check if all blocks in the [upper_block, lower_block] range have data available as
    //! defined by the status mask.
    //! The caller is responsible for ensuring that lower_block is an ancestor of upper_block
    //! (part of the same chain).
    bool CheckBlockDataAvailability(const CBlockIndex& upper_block, const CBlockIndex& lower_block, BlockStatus block_status = BLOCK_HAVE_DATA) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * @brief Returns the earliest block with specified `status_mask` flags set after
     * the latest block _not_ having those flags.
     *
     * This function starts from `upper_block`, which must have all
     * `status_mask` flags set, and iterates backwards through its ancestors. It
     * continues as long as each block has all `status_mask` flags set, until
     * reaching the oldest ancestor or `lower_block`.
     *
     * @pre `upper_block` must have all `status_mask` flags set.
     * @pre `lower_block` must be null or an ancestor of `upper_block`
     *
     * @param upper_block The starting block for the search, which must have all
     *                    `status_mask` flags set.
     * @param status_mask Bitmask specifying required status flags.
     * @param lower_block The earliest possible block to return. If null, the
     *                    search can extend to the genesis block.
     *
     * @return A reference to the earliest block between `upper_block`
     *         and `lower_block`, inclusive, such that every block between the
     *         returned block and `upper_block` has `status_mask` flags set.
     */
    const CBlockIndex& GetFirstBlock(
        const CBlockIndex& upper_block LIFETIMEBOUND,
        uint32_t status_mask,
        const CBlockIndex* lower_block LIFETIMEBOUND = nullptr
    ) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** True if any block files have ever been pruned. */
    bool m_have_pruned = false;

    //! Check whether the block associated with this index entry is pruned or not.
    bool IsBlockPruned(const CBlockIndex& block) const;

    //! Create or update a prune lock identified by its name
    void UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Delete a prune lock identified by its name. Returns true if the lock existed.
    bool DeletePruneLock(const std::string& name) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the last height a prune pass may touch given the current prune
    //! locks and a caller-supplied upper bound (typically the chain tip or
    //! a manually-requested prune height). Internally subtracts PRUNE_LOCK_BUFFER.
    int GetLastPrunableHeight(int last_prune) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the last height a manual prune may reach, or nullopt if pruning
    //! is off or the block files are not indexed yet.
    std::optional<int> BeginManualPrune(int tip_height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Like BeginManualPrune(), but only once a prune check was requested, which it clears.
    std::optional<int> BeginTargetPrune(int tip_height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Record on disk that block files have been pruned. Idempotent.
    void SetHavePruned() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Mark the files whose blocks all lie within `limits` as pruned. */
    void FindFilesToPruneManual(
        std::set<int>& setFilesToPrune,
        ManualPruneLimits limits) EXCLUSIVE_LOCKS_REQUIRED(!m_blockfile_mutex, !m_index_mutex);

    /**
     * Prune block and undo files (blk???.dat and rev???.dat) so that the disk space used is less than `limits.target`.
     * Block and undo files are deleted in lock-step (when blk00003.dat is deleted, so is rev00003.dat.)
     * The block index is updated by unsetting HAVE_DATA and HAVE_UNDO for any blocks that were stored in the deleted files.
     *
     * @param[out]   setFilesToPrune   The set of file indices that can be unlinked will be returned
     */
    void FindFilesToPrune(
        std::set<int>& setFilesToPrune,
        TargetPruneLimits limits) EXCLUSIVE_LOCKS_REQUIRED(!m_blockfile_mutex, !m_index_mutex);

    //! Clear the reindex flag on disk and mark block files as indexed.
    void SetBlockfilesIndexed() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Request a prune check on the next FlushStateToDisk NONE/IF_NEEDED path.
    void RequestPrune() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Mark a block index entry dirty for the next WriteBlockIndexDB.
    void MarkBlockIndexDirty(CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Move any prune locks whose height_first is above `max_height_first`
    //! back down to `max_height_first`. Used on reorg so disconnected
    //! blocks keep a chance to be re-connected.
    void MovePruneLocksBack(int max_height_first) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Open a block file (blk?????.dat) */
    AutoFile OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const;

    /** Translation to a filesystem path */
    fs::path GetBlockPosFilename(const FlatFilePos& pos) const;

    /**
     *  Actually unlink the specified files
     */
    void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const EXCLUSIVE_LOCKS_REQUIRED(!m_blockfile_mutex);

    /** Functions for disk access for blocks */
    bool ReadBlock(CBlock& block, const FlatFilePos& pos, const std::optional<uint256>& expected_hash) const;
    bool ReadBlock(CBlock& block, const CBlockIndex& index) const;
    ReadRawBlockResult ReadRawBlock(const FlatFilePos& pos, std::optional<std::pair<size_t, size_t>> block_part = std::nullopt) const;

    bool ReadBlockUndo(CBlockUndo& blockundo, const CBlockIndex& index) const;

    void CleanupBlockRevFiles() const;

    friend class BlockStorageReader;
    friend class BlockStorageWriter;
};

// Calls ActivateBestChain() even if no blocks are imported.
[[nodiscard]] kernel::FlushResult<kernel::InterruptResult, kernel::AbortFailure> ImportBlocks(ChainstateManager& chainman, std::span<const fs::path> import_paths);
} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKSTORAGE_H
