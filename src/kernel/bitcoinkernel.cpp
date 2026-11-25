// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOINKERNEL_BUILD
#define BITCOINKERNEL_BUILD
#endif

#include <kernel/bitcoinkernel.h>

#include <chain.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <kernel/caches.h>
#include <kernel/chainparams.h>
#include <kernel/checks.h>
#include <kernel/context.h>
#include <kernel/error.h>
#include <kernel/mempool_interface.h>
#include <kernel/notifications_interface.h>
#include <kernel/result.h>
#include <kernel/warning.h>
#include <node/blockstorage.h>
#include <kernel/chainstate.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/trace.h>
#include <script/verify_flags.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/hasher.h>
#include <util/log.h>
#include <util/overloaded.h>
#include <util/result.h>
#include <util/signalinterrupt.h>
#include <util/stdmutex.h>
#include <util/string.h>
#include <util/task_runner.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <atomic>
#include <cstddef>
#include <cstring>
#include <exception>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace Consensus {
struct Params;
} // namespace Consensus

using kernel::ChainstateRole;
using util::ImmediateTaskRunner;

// Define G_TRANSLATION_FUN symbol in libbitcoinkernel library so users of the
// library aren't required to export this symbol
extern const TranslateFn G_TRANSLATION_FUN{nullptr};

static const kernel::Context btck_context_static{};

namespace {

bool is_valid_flag_combination(script_verify_flags flags)
{
    if (flags & SCRIPT_VERIFY_CLEANSTACK && ~flags & (SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)) return false;
    if (flags & SCRIPT_VERIFY_WITNESS && ~flags & SCRIPT_VERIFY_P2SH) return false;
    return true;
}

class WriterStream
{
private:
    btck_WriteBytes m_writer;
    void* m_user_data;

public:
    WriterStream(btck_WriteBytes writer, void* user_data)
        : m_writer{writer}, m_user_data{user_data} {}

    //
    // Stream subset
    //
    void write(std::span<const std::byte> src)
    {
        if (m_writer(src.data(), src.size(), m_user_data) != 0) {
            throw std::runtime_error("Failed to write serialization data");
        }
    }

    template <typename T>
    WriterStream& operator<<(const T& obj)
    {
        ::Serialize(*this, obj);
        return *this;
    }
};

template <typename C, typename CPP>
struct Handle {
    static C* ref(CPP* cpp_type)
    {
        return reinterpret_cast<C*>(cpp_type);
    }

    static const C* ref(const CPP* cpp_type)
    {
        return reinterpret_cast<const C*>(cpp_type);
    }

    template <typename... Args>
    static C* create(Args&&... args)
    {
        auto cpp_obj{std::make_unique<CPP>(std::forward<Args>(args)...)};
        return ref(cpp_obj.release());
    }

    static C* copy(const C* ptr)
    {
        auto cpp_obj{std::make_unique<CPP>(get(ptr))};
        return ref(cpp_obj.release());
    }

    static const CPP& get(const C* ptr)
    {
        return *reinterpret_cast<const CPP*>(ptr);
    }

    static CPP& get(C* ptr)
    {
        return *reinterpret_cast<CPP*>(ptr);
    }

    static void operator delete(void* ptr)
    {
        delete reinterpret_cast<CPP*>(ptr);
    }
};

struct HeaderTipEvent {
    SynchronizationState state;
    int64_t height;
    int64_t timestamp;
    bool presync;
};

struct ProgressEvent {
    std::string_view title;
    int percent;
    bool resume_possible;
};

} // namespace

struct btck_BlockTreeEntry: Handle<btck_BlockTreeEntry, CBlockIndex> {};
struct btck_LogEntry : Handle<btck_LogEntry, util::log::Entry> {};
struct btck_HeaderTip : Handle<btck_HeaderTip, HeaderTipEvent> {};
struct btck_Progress : Handle<btck_Progress, ProgressEvent> {};
struct btck_Block : Handle<btck_Block, std::shared_ptr<const CBlock>> {};
struct btck_BlockValidationState : Handle<btck_BlockValidationState, BlockValidationState> {};
struct btck_TxValidationState : Handle<btck_TxValidationState, TxValidationState> {};

namespace {

constexpr util::log::Level to_util(btck_LogLevel level)
{
    switch (level) {
    case btck_LogLevel_TRACE: {
        return util::log::Level::Trace;
    }
    case btck_LogLevel_DEBUG: {
        return util::log::Level::Debug;
    }
    case btck_LogLevel_INFO: {
        return util::log::Level::Info;
    }
    case btck_LogLevel_WARNING: {
        return util::log::Level::Warning;
    }
    case btck_LogLevel_ERROR: {
        return util::log::Level::Error;
    }
    }
    AssertUnreachable();
}

btck_SynchronizationState cast_state(SynchronizationState state)
{
    switch (state) {
    case SynchronizationState::INIT_REINDEX:
        return btck_SynchronizationState_INIT_REINDEX;
    case SynchronizationState::INIT_DOWNLOAD:
        return btck_SynchronizationState_INIT_DOWNLOAD;
    case SynchronizationState::POST_INIT:
        return btck_SynchronizationState_POST_INIT;
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

btck_Warning cast_btck_warning(kernel::Warning warning)
{
    switch (warning) {
    case kernel::Warning::UNKNOWN_NEW_RULES_ACTIVATED:
        return btck_Warning_UNKNOWN_NEW_RULES_ACTIVATED;
    case kernel::Warning::LARGE_WORK_INVALID_CHAIN:
        return btck_Warning_LARGE_WORK_INVALID_CHAIN;
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

btck_ScriptTraceFrameKind cast_btck_trace_frame_kind(ScriptTraceFrameKind kind)
{
    switch (kind) {
    case ScriptTraceFrameKind::Begin:
        return btck_ScriptTraceFrameKind_BEGIN;
    case ScriptTraceFrameKind::Step:
        return btck_ScriptTraceFrameKind_STEP;
    case ScriptTraceFrameKind::End:
        return btck_ScriptTraceFrameKind_END;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

btck_SigVersion cast_btck_sig_version(SigVersion version)
{
    switch (version) {
    case SigVersion::BASE:
        return btck_SigVersion_BASE;
    case SigVersion::TAPSCRIPT:
        return btck_SigVersion_TAPSCRIPT;
    case SigVersion::TAPROOT:
        return btck_SigVersion_TAPROOT;
    case SigVersion::WITNESS_V0:
        return btck_SigVersion_WITNESS_V0;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

btck_FatalError cast_btck_fatal_error(const kernel::FatalError& error)
{
    return std::visit(util::Overloaded{
        [](const kernel::ActivateBestChainsFailed&) { return btck_FatalError_ACTIVATE_BEST_CHAINS_FAILED; },
        [](const kernel::AssumeutxoDataNotFound&) { return btck_FatalError_ASSUMEUTXO_DATA_NOT_FOUND; },
        [](const kernel::BlockDisconnectFailed&) { return btck_FatalError_BLOCK_DISCONNECT_FAILED; },
        [](const kernel::BlockFileCloseFailed&) { return btck_FatalError_BLOCK_FILE_CLOSE_FAILED; },
        [](const kernel::BlockReadFailed&) { return btck_FatalError_BLOCK_READ_FAILED; },
        [](const kernel::BlockWriteFailed&) { return btck_FatalError_BLOCK_WRITE_FAILED; },
        [](const kernel::CorruptBlockFound&) { return btck_FatalError_CORRUPT_BLOCK_FOUND; },
        [](const kernel::DiskSpaceTooLow&) { return btck_FatalError_DISK_SPACE_TOO_LOW; },
        [](const kernel::SnapshotChainstateDirRemovalFailed&) { return btck_FatalError_SNAPSHOT_CHAINSTATE_DIR_REMOVAL_FAILED; },
        [](const kernel::SnapshotChainstateRenameFailed&) { return btck_FatalError_SNAPSHOT_CHAINSTATE_RENAME_FAILED; },
        [](const kernel::SnapshotValidationFailed&) { return btck_FatalError_SNAPSHOT_VALIDATION_FAILED; },
        [](const kernel::SystemErrorWhileFlushing&) { return btck_FatalError_SYSTEM_ERROR_WHILE_FLUSHING; },
        [](const kernel::SystemErrorWhileLoadingExternalBlockFile&) { return btck_FatalError_SYSTEM_ERROR_WHILE_LOADING_EXTERNAL_BLOCK_FILE; },
        [](const kernel::SystemErrorWhileSavingBlock&) { return btck_FatalError_SYSTEM_ERROR_WHILE_SAVING_BLOCK; },
        [](const kernel::UndoDataWriteFailed&) { return btck_FatalError_UNDO_DATA_WRITE_FAILED; },
        [](const kernel::UndoFileCloseFailed&) { return btck_FatalError_UNDO_FILE_CLOSE_FAILED; },
    }, error);
}

btck_FlushError cast_btck_flush_error(kernel::FlushError error)
{
    switch (error) {
    case kernel::FlushError::BLOCK_FILE_FLUSH_FAILED:
        return btck_FlushError_BLOCK_FILE_FLUSH_FAILED;
    case kernel::FlushError::UNDO_FILE_FLUSH_FAILED:
        return btck_FlushError_UNDO_FILE_FLUSH_FAILED;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

constexpr btck_LogLevel to_btck(util::log::Level level)
{
    switch (level) {
    case util::log::Level::Trace: {
        return btck_LogLevel_TRACE;
    }
    case util::log::Level::Debug: {
        return btck_LogLevel_DEBUG;
    }
    case util::log::Level::Info: {
        return btck_LogLevel_INFO;
    }
    case util::log::Level::Warning: {
        return btck_LogLevel_WARNING;
    }
    case util::log::Level::Error: {
        return btck_LogLevel_ERROR;
    }
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

constexpr btck_StringView to_btck(std::string_view str)
{
    return {.data = str.data(), .len = str.size()};
}

constexpr btck_LogCategory to_btck(BCLog::LogFlags flag)
{
    switch (flag) {
    case BCLog::LogFlags::ALL: {
        return btck_LogCategory_NONE;
    }
    case BCLog::LogFlags::BENCH: {
        return btck_LogCategory_BENCH;
    }
    case BCLog::LogFlags::BLOCKSTORAGE: {
        return btck_LogCategory_BLOCKSTORAGE;
    }
    case BCLog::LogFlags::COINDB: {
        return btck_LogCategory_COINDB;
    }
    case BCLog::LogFlags::LEVELDB: {
        return btck_LogCategory_LEVELDB;
    }
#ifdef DEBUG_LOCKCONTENTION
    case BCLog::LogFlags::LOCK: {
        return btck_LogCategory_LOCK;
    }
#endif
    case BCLog::LogFlags::MEMPOOL: {
        return btck_LogCategory_MEMPOOL;
    }
    case BCLog::LogFlags::PRUNE: {
        return btck_LogCategory_PRUNE;
    }
    case BCLog::LogFlags::RAND: {
        return btck_LogCategory_RAND;
    }
    case BCLog::LogFlags::REINDEX: {
        return btck_LogCategory_REINDEX;
    }
    case BCLog::LogFlags::TXPACKAGES: {
        return btck_LogCategory_TXPACKAGES;
    }
    case BCLog::LogFlags::VALIDATION: {
        return btck_LogCategory_VALIDATION;
    }
    case BCLog::LogFlags::KERNEL: {
        return btck_LogCategory_KERNEL;
    }
    default: {
        // Every category the kernel library can emit must be mapped above. This cannot be enforced
        // at compile time, so abort in debug builds to catch it early, and deliver the entry as
        // uncategorized otherwise.
        Assume(false);
        return btck_LogCategory_NONE;
    }
    }
}

//! Shared by a callbacks object and every KernelNotifications or
//! KernelValidationInterface copied from it. user_data_destroy runs once the
//! last of them is destroyed.
std::shared_ptr<void> MakeUserData(void* user_data, btck_DestroyCallback user_data_destroy)
{
    return std::shared_ptr<void>{user_data, [user_data_destroy](void* ptr) {
                                     if (ptr && user_data_destroy) user_data_destroy(ptr);
                                 }};
}

struct NotificationCallbacks {
    std::shared_ptr<void> user_data;
    btck_NotifyBlockTip block_tip{nullptr};
    btck_NotifyHeaderTip header_tip{nullptr};
    btck_NotifyProgress progress{nullptr};
    btck_NotifyWarningSet warning_set{nullptr};
    btck_NotifyWarningUnset warning_unset{nullptr};
    btck_NotifyFlushError flush_error{nullptr};
    btck_NotifyFatalError fatal_error{nullptr};
};

struct ValidationInterfaceCallbacks {
    std::shared_ptr<void> user_data;
    btck_ValidationInterfaceBlockChecked block_checked{nullptr};
    btck_ValidationInterfacePoWValidBlock pow_valid_block{nullptr};
    btck_ValidationInterfaceBlockConnected block_connected{nullptr};
    btck_ValidationInterfaceBlockDisconnected block_disconnected{nullptr};
};

class KernelNotifications final : public kernel::Notifications
{
private:
    const NotificationCallbacks m_cbs;

public:
    explicit KernelNotifications(NotificationCallbacks cbs)
        : m_cbs{std::move(cbs)}
    {
    }

    kernel::InterruptResult blockTip(SynchronizationState state, const CBlockIndex& index, double verification_progress) override
    {
        if (m_cbs.block_tip) m_cbs.block_tip(m_cbs.user_data.get(), cast_state(state), btck_BlockTreeEntry::ref(&index), verification_progress);
        return {};
    }
    void headerTip(SynchronizationState state, int64_t height, int64_t timestamp, bool presync) override
    {
        if (!m_cbs.header_tip) return;
        const HeaderTipEvent event{.state = state, .height = height, .timestamp = timestamp, .presync = presync};
        m_cbs.header_tip(m_cbs.user_data.get(), btck_HeaderTip::ref(&event));
    }
    void progress(const bilingual_str& title, int progress_percent, bool resume_possible) override
    {
        if (!m_cbs.progress) return;
        const ProgressEvent event{.title = title.original, .percent = progress_percent, .resume_possible = resume_possible};
        m_cbs.progress(m_cbs.user_data.get(), btck_Progress::ref(&event));
    }
    void warningSet(kernel::Warning id, const bilingual_str& message) override
    {
        if (m_cbs.warning_set) m_cbs.warning_set(m_cbs.user_data.get(), cast_btck_warning(id), to_btck(message.original));
    }
    void warningUnset(kernel::Warning id) override
    {
        if (m_cbs.warning_unset) m_cbs.warning_unset(m_cbs.user_data.get(), cast_btck_warning(id));
    }
    void flushError(kernel::FlushError error) override
    {
        if (m_cbs.flush_error) m_cbs.flush_error(m_cbs.user_data.get(), cast_btck_flush_error(error));
    }
    void fatalError(const kernel::FatalError& error) override
    {
        if (m_cbs.fatal_error) m_cbs.fatal_error(m_cbs.user_data.get(), cast_btck_fatal_error(error));
    }
};

class KernelValidationInterface final : public CValidationInterface
{
private:
    const ValidationInterfaceCallbacks m_cbs;

public:
    explicit KernelValidationInterface(ValidationInterfaceCallbacks vi_cbs) : m_cbs{std::move(vi_cbs)} {}

protected:
    void BlockChecked(const std::shared_ptr<const CBlock>& block, const BlockValidationState& stateIn) override
    {
        if (m_cbs.block_checked) {
            m_cbs.block_checked(m_cbs.user_data.get(),
                                btck_Block::copy(btck_Block::ref(&block)),
                                btck_BlockValidationState::ref(&stateIn));
        }
    }

    void NewPoWValidBlock(const CBlockIndex* pindex, const std::shared_ptr<const CBlock>& block) override
    {
        if (m_cbs.pow_valid_block) {
            m_cbs.pow_valid_block(m_cbs.user_data.get(),
                                  btck_Block::copy(btck_Block::ref(&block)),
                                  btck_BlockTreeEntry::ref(pindex));
        }
    }

    void BlockConnected(const ChainstateRole& role, const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        if (m_cbs.block_connected) {
            m_cbs.block_connected(m_cbs.user_data.get(),
                                  btck_Block::copy(btck_Block::ref(&block)),
                                  btck_BlockTreeEntry::ref(pindex));
        }
    }

    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        if (m_cbs.block_disconnected) {
            m_cbs.block_disconnected(m_cbs.user_data.get(),
                                     btck_Block::copy(btck_Block::ref(&block)),
                                     btck_BlockTreeEntry::ref(pindex));
        }
    }
};

struct UserDataDeleter {
    btck_DestroyCallback destroy;
    void operator()(void* user_data) const
    {
        if (destroy) destroy(user_data);
    }
};
//! Owns a caller-provided user_data pointer and frees it with its destroy callback.
using UserData = std::unique_ptr<void, UserDataDeleter>;

//! A logging connection: delivers log entries to a btck_LogCallback. It is also the
//! util::log::Logger that the kernel objects of contexts using the connection log to, so each entry
//! only reaches the connection of the context it comes from. Every util::log::Logger passed to
//! kernel code by this library is a LogConnection (see the util::log::hooks definitions).
class LogConnection : public util::log::Logger
{
    const btck_LogCallback m_fn;
    const UserData m_user_data;
    //! Protects m_removed and m_in_flight bookkeeping. Not held while the callback runs.
    mutable StdMutex m_mutex;
    //! Entries below this level are not delivered.
    std::atomic<util::log::Level> m_min_level{util::log::Level::Info};
    //! Number of contexts using this connection.
    std::atomic<int> m_uses{0};
    //! Set under m_mutex when destruction starts, so that Log() starts no new invocations.
    bool m_removed GUARDED_BY(m_mutex){false};
    //! Number of running invocations, changed under m_mutex. Destruction waits for this to reach
    //! zero before destroying user_data, so Log() can call the callback without holding m_mutex.
    mutable std::atomic<int> m_in_flight{0};
    //! Connection whose callback is running on this thread, used to detect a callback destroying itself.
    static inline thread_local const LogConnection* t_running{nullptr};

public:
    //! Construct a connection without a callback, which discards all entries.
    LogConnection() : m_fn{nullptr}, m_user_data{nullptr, {nullptr}} {}
    //! Construct a connection that delivers entries to fn. Takes ownership of user_data.
    LogConnection(btck_LogCallback fn, UserData user_data) : m_fn{fn}, m_user_data{std::move(user_data)} {}
    ~LogConnection() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        // Contexts refer to the connection they use, so it must outlive them (see
        // btck_context_options_set_logger). Abort instead of leaving them with a dangling pointer.
        assert(m_uses == 0);
        // Destroying a connection from inside its own callback would wait below forever.
        assert(t_running != this);
        {
            STDLOCK(m_mutex);
            m_removed = true;
        }
        for (int n; (n = m_in_flight) != 0;) m_in_flight.wait(n);
        // Taking m_mutex waits for Log() to finish decrementing m_in_flight.
        STDLOCK(m_mutex);
    }
    LogConnection(const LogConnection&) = delete;
    LogConnection& operator=(const LogConnection&) = delete;

    void SetMinLevel(util::log::Level level) { m_min_level.store(level, std::memory_order_relaxed); }
    //! Count a context using this connection (delta 1), or no longer using it (delta -1).
    void AddUse(int delta) { m_uses += delta; }

    //! Whether an entry at this level would be delivered.
    bool ShouldLog(util::log::Level level) const
    {
        return m_fn && level >= m_min_level.load(std::memory_order_relaxed);
    }
    //! Deliver the entry to the callback if ShouldLog() passes for its level, without holding
    //! m_mutex while the callback runs. Exceptions from the callback are swallowed.
    void Log(const util::log::Entry& entry) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

struct ContextOptions {
    mutable Mutex m_mutex;
    LogConnection* m_log_connection GUARDED_BY(m_mutex){nullptr};
    std::unique_ptr<const CChainParams> m_chainparams GUARDED_BY(m_mutex);
    std::shared_ptr<KernelNotifications> m_notifications GUARDED_BY(m_mutex);
    std::shared_ptr<KernelValidationInterface> m_validation_interface GUARDED_BY(m_mutex);
};

class Context
{
public:
    std::unique_ptr<kernel::Context> m_context;

    std::shared_ptr<kernel::Mempool> m_mempool;

    std::shared_ptr<KernelNotifications> m_notifications;

    std::unique_ptr<util::SignalInterrupt> m_interrupt;

    std::unique_ptr<ValidationSignals> m_signals;

    std::unique_ptr<const CChainParams> m_chainparams;

    std::shared_ptr<KernelValidationInterface> m_validation_interface;

    //! Logging connection from the context options, if any. It must outlive the context.
    LogConnection* m_log_connection{nullptr};
    //! Discards log entries if the context was created without a logging connection.
    mutable LogConnection m_discard_logger;
    //! Log context for the C API functions operating on this context and objects created with it.
    util::log::Context m_log;

    //! Logger that the context's kernel objects log to.
    LogConnection& Logger() const { return m_log_connection ? *m_log_connection : m_discard_logger; }

    Context(const ContextOptions* options, bool& sane)
        : m_context{std::make_unique<kernel::Context>()},
          m_mempool{std::make_unique<kernel::Mempool>()},
          m_interrupt{std::make_unique<util::SignalInterrupt>()}
    {
        if (options) {
            LOCK(options->m_mutex);
            m_log_connection = options->m_log_connection;
            if (options->m_chainparams) {
                m_chainparams = std::make_unique<const CChainParams>(*options->m_chainparams);
            }
            if (options->m_notifications) {
                m_notifications = options->m_notifications;
            }
            if (options->m_validation_interface) {
                m_signals = std::make_unique<ValidationSignals>(std::make_unique<ImmediateTaskRunner>());
                m_validation_interface = options->m_validation_interface;
                m_signals->RegisterSharedValidationInterface(m_validation_interface);
            }
        }

        m_log = util::log::Context{BCLog::KERNEL, &Logger()};

        if (!m_chainparams) {
            m_chainparams = CChainParams::Main();
        }
        if (!m_notifications) {
            m_notifications = std::make_shared<KernelNotifications>(NotificationCallbacks{});
        }

        if (!kernel::SanityChecks(*m_context)) {
            sane = false;
        }

        // Last, so the destructor always undoes it.
        if (m_log_connection) m_log_connection->AddUse(1);
    }

    ~Context()
    {
        if (m_log_connection) m_log_connection->AddUse(-1);
        if (m_signals) {
            m_signals->UnregisterSharedValidationInterface(m_validation_interface);
        }
    }
};

//! Helper struct to wrap the BlockManager-related Options
struct BlockManagerOptions {
    mutable Mutex m_mutex;
    kernel::BlockManager::Options m_blockman_options GUARDED_BY(m_mutex);
    std::shared_ptr<const Context> m_context;

    BlockManagerOptions(const std::shared_ptr<const Context>& context, const fs::path& data_dir, const fs::path& blocks_dir)
        : m_blockman_options{kernel::BlockManager::Options{
              .chainparams = *context->m_chainparams,
              .blocks_dir = blocks_dir,
              .block_tree_dir = data_dir / "blocks" / "index",
              .notifications = *context->m_notifications,
          }},
          m_context{context}
    {
    }
};

//! Shared by a block manager handle and the chainstate manager it is passed to
struct BlockMan {
    std::shared_ptr<const Context> m_context;
    kernel::BlockManager m_blockman;
    const bool m_wipe_block_tree_db;
    //! Set by the first chainstate manager created with this block manager, which loads its block index
    std::atomic<bool> m_used{false};
    //! That chainstate manager while it exists. It decides what may be pruned.
    ChainstateManager* m_chainman GUARDED_BY(::cs_main){nullptr};

    BlockMan(std::shared_ptr<const Context> context, const kernel::BlockManager::Options& options)
        : m_context{std::move(context)},
          m_blockman{m_context->Logger(), *m_context->m_interrupt, options},
          m_wipe_block_tree_db{options.wipe_block_tree_data} {}
};

//! Helper struct to wrap the ChainstateManager-related Options
struct ChainstateManagerOptions {
    mutable Mutex m_mutex;
    ChainstateManager::Options m_chainman_options GUARDED_BY(m_mutex);
    std::shared_ptr<const Context> m_context;
    kernel::ChainstateLoadOptions m_chainstate_load_options GUARDED_BY(m_mutex);
    uint64_t m_db_cache_bytes GUARDED_BY(m_mutex){DEFAULT_KERNEL_CACHE};

    ChainstateManagerOptions(const std::shared_ptr<const Context>& context, const fs::path& data_dir)
        : m_chainman_options{ChainstateManager::Options{
              .chainparams = *context->m_chainparams,
              .datadir = data_dir,
              .mempool_interface = *context->m_mempool,
              .notifications = *context->m_notifications,
              .signals = context->m_signals.get()}},
          m_context{context},
          m_chainstate_load_options{kernel::ChainstateLoadOptions{}}
    {
    }
};

struct ChainMan {
    std::shared_ptr<BlockMan> m_blockman;
    std::unique_ptr<ChainstateManager> m_chainman;
    std::shared_ptr<const Context> m_context;

    ChainMan(std::shared_ptr<BlockMan> blockman, std::unique_ptr<ChainstateManager> chainman, std::shared_ptr<const Context> context)
        : m_blockman(std::move(blockman)), m_chainman(std::move(chainman)), m_context(std::move(context)) {}

    ~ChainMan()
    {
        // Both hold references into m_context
        m_chainman.reset();
        m_blockman.reset();
    }
};

void LogConnection::Log(const util::log::Entry& entry) const
{
    if (!ShouldLog(entry.level)) return;

    // Hold m_mutex only for bookkeeping. The callback runs without it, so a callback can log or
    // destroy other kernel objects without deadlocking.
    {
        STDLOCK(m_mutex);
        if (m_removed) return;
        ++m_in_flight;
    }
    const LogConnection* outer{std::exchange(t_running, this)};
    try {
        m_fn(m_user_data.get(), btck_LogEntry::ref(&entry));
    } catch (...) {
        // Can't log the error here because we're already inside the logging path.
    }
    t_running = outer;
    {
        STDLOCK(m_mutex);
        if (--m_in_flight == 0) m_in_flight.notify_all();
    }
}

} // namespace

struct btck_Transaction : Handle<btck_Transaction, std::shared_ptr<const CTransaction>> {};
struct btck_TransactionOutput : Handle<btck_TransactionOutput, CTxOut> {};
struct btck_ScriptPubkey : Handle<btck_ScriptPubkey, CScript> {};
struct btck_LoggingConnection : Handle<btck_LoggingConnection, LogConnection> {};
struct btck_NotificationInterfaceCallbacks : Handle<btck_NotificationInterfaceCallbacks, NotificationCallbacks> {};
struct btck_ValidationInterfaceCallbacks : Handle<btck_ValidationInterfaceCallbacks, ValidationInterfaceCallbacks> {};
struct btck_ContextOptions : Handle<btck_ContextOptions, ContextOptions> {};
struct btck_Context : Handle<btck_Context, std::shared_ptr<const Context>> {};
struct btck_ChainParameters : Handle<btck_ChainParameters, CChainParams> {};
struct btck_BlockManagerOptions : Handle<btck_BlockManagerOptions, BlockManagerOptions> {};
struct btck_BlockManager : Handle<btck_BlockManager, std::shared_ptr<BlockMan>> {};
struct btck_ChainstateManagerOptions : Handle<btck_ChainstateManagerOptions, ChainstateManagerOptions> {};
struct btck_ChainstateManager : Handle<btck_ChainstateManager, ChainMan> {};
struct btck_Chain : Handle<btck_Chain, CChain> {};
struct btck_BlockSpentOutputs : Handle<btck_BlockSpentOutputs, std::shared_ptr<CBlockUndo>> {};
struct btck_TransactionSpentOutputs : Handle<btck_TransactionSpentOutputs, CTxUndo> {};
struct btck_Coin : Handle<btck_Coin, Coin> {};
struct btck_CoinsDb : Handle<btck_CoinsDb, std::map<COutPoint, Coin>> {};
struct btck_BlockHash : Handle<btck_BlockHash, uint256> {};
struct btck_TransactionInput : Handle<btck_TransactionInput, CTxIn> {};
struct btck_WitnessStack : Handle<btck_WitnessStack, CScriptWitness> {};
struct btck_TransactionOutPoint: Handle<btck_TransactionOutPoint, COutPoint> {};
struct btck_Txid: Handle<btck_Txid, Txid> {};
struct btck_Wtxid: Handle<btck_Wtxid, Wtxid> {};
struct btck_PrecomputedTransactionData : Handle<btck_PrecomputedTransactionData, PrecomputedTransactionData> {};
struct btck_BlockHeader: Handle<btck_BlockHeader, CBlockHeader> {};
struct btck_ConsensusParams: Handle<btck_ConsensusParams, Consensus::Params> {};
struct btck_ScriptTraceFrame: Handle<btck_ScriptTraceFrame, ScriptTraceFrame> {};
struct btck_ScriptEvalStack : Handle<btck_ScriptEvalStack, std::span<const std::vector<unsigned char>>> {};
struct btck_ScriptEvalStackItem : Handle<btck_ScriptEvalStackItem, std::vector<unsigned char>> {};

//! Cache over a caller-filled btck_CoinsDb map. No copy of the map; FetchCoinFromBase
//! looks up by reference and skips spent markers. Intra-block outpoints are omitted
//! (BIP30 incomplete here).
class CoinsViewBlock : public CCoinsViewCache
{
private:
    const std::map<COutPoint, Coin>& m_coins;
    std::unordered_set<Txid, SaltedTxidHasher> m_block_txids;

    std::optional<Coin> FetchCoinFromBase(const COutPoint& outpoint) const override
    {
        if (m_block_txids.contains(outpoint.hash)) return std::nullopt;
        // Spent marker (nValue == -1) must not enter FetchCoin: Assert(!IsSpent()).
        if (auto it{m_coins.find(outpoint)}; it != m_coins.end() && !it->second.IsSpent()) {
            return it->second;
        }
        return std::nullopt;
    }

public:
    CoinsViewBlock(const CBlock& block, const std::map<COutPoint, Coin>& coins)
        : CCoinsViewCache(&CoinsViewEmpty::Get()),
          m_coins{coins}
    {
        SetBestBlock(block.hashPrevBlock);

        m_block_txids.reserve(block.vtx.size());
        for (const auto& tx : block.vtx) m_block_txids.insert(tx->GetHash());
    }
};

btck_Transaction* btck_transaction_create(const void* raw_transaction, size_t raw_transaction_len)
{
    assert(raw_transaction != nullptr || raw_transaction_len == 0);
    try {
        SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_transaction), raw_transaction_len}};
        return btck_Transaction::create(std::make_shared<const CTransaction>(deserialize, TX_WITH_WITNESS, stream));
    } catch (...) {
        return nullptr;
    }
}

size_t btck_transaction_count_outputs(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->vout.size();
}

const btck_TransactionOutput* btck_transaction_get_output_at(const btck_Transaction* transaction, size_t output_index)
{
    const CTransaction& tx = *btck_Transaction::get(transaction);
    assert(output_index < tx.vout.size());
    return btck_TransactionOutput::ref(&tx.vout[output_index]);
}

size_t btck_transaction_count_inputs(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->vin.size();
}

const btck_TransactionInput* btck_transaction_get_input_at(const btck_Transaction* transaction, size_t input_index)
{
    assert(input_index < btck_Transaction::get(transaction)->vin.size());
    return btck_TransactionInput::ref(&btck_Transaction::get(transaction)->vin[input_index]);
}

uint32_t btck_transaction_get_version(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->version;
}

uint32_t btck_transaction_get_locktime(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->nLockTime;
}

const btck_Txid* btck_transaction_get_txid(const btck_Transaction* transaction)
{
    return btck_Txid::ref(&btck_Transaction::get(transaction)->GetHash());
}

int btck_transaction_has_witness(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->HasWitness() ? 1 : 0;
}

const btck_Wtxid* btck_transaction_get_wtxid(const btck_Transaction* transaction)
{
    return btck_Wtxid::ref(&btck_Transaction::get(transaction)->GetWitnessHash());
}

int btck_transaction_is_coinbase(const btck_Transaction* transaction)
{
    return btck_Transaction::get(transaction)->IsCoinBase() ? 1 : 0;
}

btck_Transaction* btck_transaction_copy(const btck_Transaction* transaction)
{
    return btck_Transaction::copy(transaction);
}

int btck_transaction_to_bytes(const btck_Transaction* transaction, btck_WriteBytes writer, void* user_data)
{
    try {
        WriterStream ws{writer, user_data};
        ws << TX_WITH_WITNESS(btck_Transaction::get(transaction));
        return 0;
    } catch (...) {
        return -1;
    }
}

void btck_transaction_destroy(btck_Transaction* transaction)
{
    delete transaction;
}

btck_ScriptPubkey* btck_script_pubkey_create(const void* script_pubkey, size_t script_pubkey_len)
{
    assert(script_pubkey != nullptr || script_pubkey_len == 0);
    auto data = std::span{reinterpret_cast<const uint8_t*>(script_pubkey), script_pubkey_len};
    return btck_ScriptPubkey::create(data.begin(), data.end());
}

int btck_script_pubkey_to_bytes(const btck_ScriptPubkey* script_pubkey_, btck_WriteBytes writer, void* user_data)
{
    const auto& script_pubkey{btck_ScriptPubkey::get(script_pubkey_)};
    return writer(script_pubkey.data(), script_pubkey.size(), user_data);
}

btck_ScriptPubkey* btck_script_pubkey_copy(const btck_ScriptPubkey* script_pubkey)
{
    return btck_ScriptPubkey::copy(script_pubkey);
}

void btck_script_pubkey_destroy(btck_ScriptPubkey* script_pubkey)
{
    delete script_pubkey;
}

btck_TransactionOutput* btck_transaction_output_create(const btck_ScriptPubkey* script_pubkey, int64_t amount)
{
    return btck_TransactionOutput::create(amount, btck_ScriptPubkey::get(script_pubkey));
}

btck_TransactionOutput* btck_transaction_output_copy(const btck_TransactionOutput* output)
{
    return btck_TransactionOutput::copy(output);
}

const btck_ScriptPubkey* btck_transaction_output_get_script_pubkey(const btck_TransactionOutput* output)
{
    return btck_ScriptPubkey::ref(&btck_TransactionOutput::get(output).scriptPubKey);
}

int64_t btck_transaction_output_get_amount(const btck_TransactionOutput* output)
{
    return btck_TransactionOutput::get(output).nValue;
}

void btck_transaction_output_destroy(btck_TransactionOutput* output)
{
    delete output;
}

btck_PrecomputedTransactionData* btck_precomputed_transaction_data_create(
    const btck_Transaction* tx_to,
    const btck_TransactionOutput** spent_outputs_, size_t spent_outputs_len)
{
    try {
        const CTransaction& tx{*btck_Transaction::get(tx_to)};
        auto txdata{btck_PrecomputedTransactionData::create()};
        if (spent_outputs_ != nullptr && spent_outputs_len > 0) {
            assert(spent_outputs_len == tx.vin.size());
            std::vector<CTxOut> spent_outputs;
            spent_outputs.reserve(spent_outputs_len);
            for (size_t i = 0; i < spent_outputs_len; i++) {
                const CTxOut& tx_out{btck_TransactionOutput::get(spent_outputs_[i])};
                spent_outputs.push_back(tx_out);
            }
            btck_PrecomputedTransactionData::get(txdata).Init(tx, std::move(spent_outputs));
        } else {
            btck_PrecomputedTransactionData::get(txdata).Init(tx, {});
        }

        return txdata;
    } catch (...) {
        return nullptr;
    }
}

btck_PrecomputedTransactionData* btck_precomputed_transaction_data_copy(const btck_PrecomputedTransactionData* precomputed_txdata)
{
    return btck_PrecomputedTransactionData::copy(precomputed_txdata);
}

void btck_precomputed_transaction_data_destroy(btck_PrecomputedTransactionData* precomputed_txdata)
{
    delete precomputed_txdata;
}

int btck_script_pubkey_verify(const btck_ScriptPubkey* script_pubkey,
                              const int64_t amount,
                              const btck_Transaction* tx_to,
                              const btck_PrecomputedTransactionData* precomputed_txdata,
                              const unsigned int input_index,
                              const btck_ScriptVerificationFlags flags,
                              btck_ScriptVerifyStatus* status)
{
    // Assert that all specified flags are part of the interface before continuing
    assert((flags & ~btck_ScriptVerificationFlags_ALL) == 0);

    if (!is_valid_flag_combination(script_verify_flags::from_int(flags))) {
        if (status) *status = btck_ScriptVerifyStatus_ERROR_INVALID_FLAGS_COMBINATION;
        return 0;
    }

    const CTransaction& tx{*btck_Transaction::get(tx_to)};
    assert(input_index < tx.vin.size());

    const PrecomputedTransactionData& txdata{precomputed_txdata ? btck_PrecomputedTransactionData::get(precomputed_txdata) : PrecomputedTransactionData(tx)};

    if (flags & btck_ScriptVerificationFlags_TAPROOT && txdata.m_spent_outputs.empty()) {
        if (status) *status = btck_ScriptVerifyStatus_ERROR_SPENT_OUTPUTS_REQUIRED;
        return 0;
    }

    if (status) *status = btck_ScriptVerifyStatus_OK;
    ScriptError error = ScriptError::SCRIPT_ERR_OK;

    bool result = VerifyScript(tx.vin[input_index].scriptSig,
                               btck_ScriptPubkey::get(script_pubkey),
                               &tx.vin[input_index].scriptWitness,
                               script_verify_flags::from_int(flags),
                               TransactionSignatureChecker(&tx, input_index, amount, txdata, MissingDataBehavior::FAIL),
                               &error);
    return result ? 1 : 0;
}

btck_TransactionInput* btck_transaction_input_copy(const btck_TransactionInput* input)
{
    return btck_TransactionInput::copy(input);
}

const btck_TransactionOutPoint* btck_transaction_input_get_out_point(const btck_TransactionInput* input)
{
    return btck_TransactionOutPoint::ref(&btck_TransactionInput::get(input).prevout);
}

uint32_t btck_transaction_input_get_sequence(const btck_TransactionInput* input)
{
    return btck_TransactionInput::get(input).nSequence;
}

const btck_WitnessStack* btck_transaction_input_get_witness_stack(const btck_TransactionInput* input)
{
    return btck_WitnessStack::ref(&btck_TransactionInput::get(input).scriptWitness);
}

int btck_transaction_input_get_script_sig(const btck_TransactionInput* input, btck_WriteBytes writer, void* user_data)
{
    const auto& script_sig{btck_TransactionInput::get(input).scriptSig};
    return writer(script_sig.data(), script_sig.size(), user_data);
}

void btck_transaction_input_destroy(btck_TransactionInput* input)
{
    delete input;
}

size_t btck_witness_stack_count_items(const btck_WitnessStack* witness_stack)
{
    return btck_WitnessStack::get(witness_stack).size();
}

int btck_witness_stack_get_item_at(const btck_WitnessStack* witness_stack, size_t index, btck_WriteBytes writer, void* user_data)
{
    const auto& stack{btck_WitnessStack::get(witness_stack)};
    assert(index < stack.size());
    // Look up the element once.
    const auto element = stack[index];
    return writer(element.data(), element.size(), user_data);
}

btck_WitnessStack* btck_witness_stack_copy(const btck_WitnessStack* witness_stack)
{
    return btck_WitnessStack::copy(witness_stack);
}

void btck_witness_stack_destroy(btck_WitnessStack* witness_stack)
{
    delete witness_stack;
}

btck_TransactionOutPoint* btck_transaction_out_point_create(const btck_Txid* txid, uint32_t index)
{
    return btck_TransactionOutPoint::create(COutPoint{btck_Txid::get(txid), index});
}

btck_TransactionOutPoint* btck_transaction_out_point_copy(const btck_TransactionOutPoint* out_point)
{
    return btck_TransactionOutPoint::copy(out_point);
}

uint32_t btck_transaction_out_point_get_index(const btck_TransactionOutPoint* out_point)
{
    return btck_TransactionOutPoint::get(out_point).n;
}

const btck_Txid* btck_transaction_out_point_get_txid(const btck_TransactionOutPoint* out_point)
{
    return btck_Txid::ref(&btck_TransactionOutPoint::get(out_point).hash);
}

int btck_transaction_out_point_equals(const btck_TransactionOutPoint* out_point1, const btck_TransactionOutPoint* out_point2)
{
    return btck_TransactionOutPoint::get(out_point1) == btck_TransactionOutPoint::get(out_point2) ? 1 : 0;
}

void btck_transaction_out_point_destroy(btck_TransactionOutPoint* out_point)
{
    delete out_point;
}

btck_Txid* btck_txid_create(const unsigned char txid[32])
{
    return btck_Txid::create(Txid::FromUint256(uint256{std::span{txid, 32}}));
}

btck_Txid* btck_txid_copy(const btck_Txid* txid)
{
    return btck_Txid::copy(txid);
}

void btck_txid_to_bytes(const btck_Txid* txid, unsigned char output[32])
{
    std::memcpy(output, btck_Txid::get(txid).begin(), 32);
}

int btck_txid_equals(const btck_Txid* txid1, const btck_Txid* txid2)
{
    return btck_Txid::get(txid1) == btck_Txid::get(txid2);
}

void btck_txid_destroy(btck_Txid* txid)
{
    delete txid;
}

btck_Wtxid* btck_wtxid_copy(const btck_Wtxid* wtxid)
{
    return btck_Wtxid::copy(wtxid);
}

void btck_wtxid_to_bytes(const btck_Wtxid* wtxid, unsigned char output[32])
{
    std::memcpy(output, btck_Wtxid::get(wtxid).begin(), 32);
}

int btck_wtxid_equals(const btck_Wtxid* wtxid1, const btck_Wtxid* wtxid2)
{
    return btck_Wtxid::get(wtxid1) == btck_Wtxid::get(wtxid2);
}

void btck_wtxid_destroy(btck_Wtxid* wtxid)
{
    delete wtxid;
}

namespace util::log::hooks {
// Deliver each entry to the logging connection of the context it comes from, which is the logger
// argument, and drop entries logged without one, from code that isn't passed a log context. Every
// logger this library passes to kernel code is a LogConnection. Only the level is filtered; the
// category is delivered as part of the entry, so consumers can filter on it in their callback.
bool ShouldLog(Logger* logger, Category /*category*/, Level level)
{
    return logger && static_cast<const LogConnection*>(logger)->ShouldLog(level);
}

void Log(Logger* logger, const Options& /*options*/, Entry entry)
{
    if (logger) static_cast<const LogConnection*>(logger)->Log(entry);
}
} // namespace util::log::hooks

void btck_logging_set_min_level(btck_LoggingConnection* connection, btck_LogLevel level)
{
    btck_LoggingConnection::get(connection).SetMinLevel(to_util(level));
}

btck_LoggingConnection* btck_logging_connection_create(btck_LogCallback callback, void* user_data, btck_DestroyCallback user_data_destroy_callback)
{
    assert(callback);
    try {
        // Take ownership before anything can throw, so that user_data is always freed on error.
        UserData data{user_data, {user_data_destroy_callback}};
        return btck_LoggingConnection::create(callback, std::move(data));
    } catch (...) {
        return nullptr;
    }
}

void btck_logging_connection_destroy(btck_LoggingConnection* connection)
{
    delete connection;
}

btck_StringView btck_log_entry_get_message(const btck_LogEntry* entry)
{
    // Some log statements are manually suffixed with a newline.
    return to_btck(util::RemoveSuffixView(btck_LogEntry::get(entry).message, "\n"));
}

btck_StringView btck_log_entry_get_thread_name(const btck_LogEntry* entry)
{
    return to_btck(btck_LogEntry::get(entry).thread_name);
}

int64_t btck_log_entry_get_timestamp_ns(const btck_LogEntry* entry)
{
    return TicksSinceEpoch<std::chrono::nanoseconds>(btck_LogEntry::get(entry).timestamp);
}

int64_t btck_log_entry_get_mocktime_s(const btck_LogEntry* entry)
{
    return btck_LogEntry::get(entry).mocktime.count();
}

btck_StringView btck_log_entry_get_file_name(const btck_LogEntry* entry)
{
    return to_btck(btck_LogEntry::get(entry).source_loc.file_name());
}

btck_StringView btck_log_entry_get_function_name(const btck_LogEntry* entry)
{
    return to_btck(btck_LogEntry::get(entry).source_loc.function_name_short());
}

uint32_t btck_log_entry_get_line(const btck_LogEntry* entry)
{
    return btck_LogEntry::get(entry).source_loc.line();
}

btck_LogLevel btck_log_entry_get_level(const btck_LogEntry* entry)
{
    return to_btck(btck_LogEntry::get(entry).level);
}

btck_LogCategory btck_log_entry_get_category(const btck_LogEntry* entry)
{
    return to_btck(static_cast<BCLog::LogFlags>(btck_LogEntry::get(entry).category));
}

btck_SynchronizationState btck_header_tip_get_state(const btck_HeaderTip* header_tip)
{
    return cast_state(btck_HeaderTip::get(header_tip).state);
}

int64_t btck_header_tip_get_height(const btck_HeaderTip* header_tip)
{
    return btck_HeaderTip::get(header_tip).height;
}

int64_t btck_header_tip_get_timestamp(const btck_HeaderTip* header_tip)
{
    return btck_HeaderTip::get(header_tip).timestamp;
}

int btck_header_tip_get_presync(const btck_HeaderTip* header_tip)
{
    return btck_HeaderTip::get(header_tip).presync ? 1 : 0;
}

btck_StringView btck_progress_get_title(const btck_Progress* progress)
{
    return to_btck(btck_Progress::get(progress).title);
}

int btck_progress_get_percent(const btck_Progress* progress)
{
    return btck_Progress::get(progress).percent;
}

int btck_progress_get_resume_possible(const btck_Progress* progress)
{
    return btck_Progress::get(progress).resume_possible ? 1 : 0;
}

btck_ChainParameters* btck_chain_parameters_create(const btck_ChainType chain_type)
{
    switch (chain_type) {
    case btck_ChainType_MAINNET: {
        auto opts{CChainParams::MainNetOptions{}};
        opts.assumeutxo = MainAssumeutxo();
        return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::Main(opts).release()));
    }
    case btck_ChainType_TESTNET: {
        auto opts{CChainParams::TestNetOptions{}};
        opts.assumeutxo = TestNetAssumeutxo();
        return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::TestNet(opts).release()));
    }
    case btck_ChainType_TESTNET_4: {
        auto opts{CChainParams::TestNetOptions{}};
        opts.assumeutxo = TestNet4Assumeutxo();
        return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::TestNet4(opts).release()));
    }
    case btck_ChainType_SIGNET: {
        auto opts{CChainParams::SigNetOptions{}};
        opts.assumeutxo = SigNetAssumeutxo();
        return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::SigNet(opts).release()));
    }
    case btck_ChainType_REGTEST: {
        auto opts{CChainParams::RegTestOptions{}};
        opts.assumeutxo = RegTestAssumeutxo();
        return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::RegTest(opts).release()));
    }
    }
    AssertUnreachable();
}

btck_ChainParameters* btck_chain_parameters_create_signet(const void* challenge, size_t challenge_len)
{
    assert(challenge != nullptr || challenge_len == 0);
    const uint8_t* p = static_cast<const uint8_t*>(challenge);
    CChainParams::SigNetOptions options{
        .challenge = std::vector<uint8_t>{p, p + challenge_len},
    };
    return btck_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::SigNet(options).release()));
}

btck_ChainParameters* btck_chain_parameters_copy(const btck_ChainParameters* chain_parameters)
{
    return btck_ChainParameters::copy(chain_parameters);
}

const btck_ConsensusParams* btck_chain_parameters_get_consensus_params(const btck_ChainParameters* chain_parameters)
{
    return btck_ConsensusParams::ref(&btck_ChainParameters::get(chain_parameters).GetConsensus());
}

void btck_chain_parameters_destroy(btck_ChainParameters* chain_parameters)
{
    delete chain_parameters;
}

btck_NotificationInterfaceCallbacks* btck_notification_interface_callbacks_create(void* user_data, btck_DestroyCallback user_data_destroy)
{
    return btck_NotificationInterfaceCallbacks::create(NotificationCallbacks{.user_data = MakeUserData(user_data, user_data_destroy)});
}

void btck_notification_interface_callbacks_set_block_tip(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyBlockTip block_tip)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).block_tip = block_tip;
}

void btck_notification_interface_callbacks_set_header_tip(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyHeaderTip header_tip)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).header_tip = header_tip;
}

void btck_notification_interface_callbacks_set_progress(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyProgress progress)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).progress = progress;
}

void btck_notification_interface_callbacks_set_warning_set(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyWarningSet warning_set)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).warning_set = warning_set;
}

void btck_notification_interface_callbacks_set_warning_unset(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyWarningUnset warning_unset)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).warning_unset = warning_unset;
}

void btck_notification_interface_callbacks_set_flush_error(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyFlushError flush_error)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).flush_error = flush_error;
}

void btck_notification_interface_callbacks_set_fatal_error(btck_NotificationInterfaceCallbacks* callbacks, btck_NotifyFatalError fatal_error)
{
    btck_NotificationInterfaceCallbacks::get(callbacks).fatal_error = fatal_error;
}

void btck_notification_interface_callbacks_destroy(btck_NotificationInterfaceCallbacks* callbacks)
{
    delete callbacks;
}

btck_ValidationInterfaceCallbacks* btck_validation_interface_callbacks_create(void* user_data, btck_DestroyCallback user_data_destroy)
{
    return btck_ValidationInterfaceCallbacks::create(ValidationInterfaceCallbacks{.user_data = MakeUserData(user_data, user_data_destroy)});
}

void btck_validation_interface_callbacks_set_block_checked(btck_ValidationInterfaceCallbacks* callbacks, btck_ValidationInterfaceBlockChecked block_checked)
{
    btck_ValidationInterfaceCallbacks::get(callbacks).block_checked = block_checked;
}

void btck_validation_interface_callbacks_set_pow_valid_block(btck_ValidationInterfaceCallbacks* callbacks, btck_ValidationInterfacePoWValidBlock pow_valid_block)
{
    btck_ValidationInterfaceCallbacks::get(callbacks).pow_valid_block = pow_valid_block;
}

void btck_validation_interface_callbacks_set_block_connected(btck_ValidationInterfaceCallbacks* callbacks, btck_ValidationInterfaceBlockConnected block_connected)
{
    btck_ValidationInterfaceCallbacks::get(callbacks).block_connected = block_connected;
}

void btck_validation_interface_callbacks_set_block_disconnected(btck_ValidationInterfaceCallbacks* callbacks, btck_ValidationInterfaceBlockDisconnected block_disconnected)
{
    btck_ValidationInterfaceCallbacks::get(callbacks).block_disconnected = block_disconnected;
}

void btck_validation_interface_callbacks_destroy(btck_ValidationInterfaceCallbacks* callbacks)
{
    delete callbacks;
}

btck_ContextOptions* btck_context_options_create()
{
    return btck_ContextOptions::create();
}

void btck_context_options_set_chainparams(btck_ContextOptions* options, const btck_ChainParameters* chain_parameters)
{
    // Copy the chainparams, so the caller can free it again
    LOCK(btck_ContextOptions::get(options).m_mutex);
    btck_ContextOptions::get(options).m_chainparams = std::make_unique<const CChainParams>(btck_ChainParameters::get(chain_parameters));
}

void btck_context_options_set_logger(btck_ContextOptions* options, btck_LoggingConnection* logging_connection)
{
    LOCK(btck_ContextOptions::get(options).m_mutex);
    btck_ContextOptions::get(options).m_log_connection = &btck_LoggingConnection::get(logging_connection);
}

void btck_context_options_set_notifications(btck_ContextOptions* options, const btck_NotificationInterfaceCallbacks* notifications)
{
    // The callbacks are copied, so the caller can free them again.
    LOCK(btck_ContextOptions::get(options).m_mutex);
    btck_ContextOptions::get(options).m_notifications = std::make_shared<KernelNotifications>(btck_NotificationInterfaceCallbacks::get(notifications));
}

void btck_context_options_set_validation_interface(btck_ContextOptions* options, const btck_ValidationInterfaceCallbacks* vi_cbs)
{
    LOCK(btck_ContextOptions::get(options).m_mutex);
    btck_ContextOptions::get(options).m_validation_interface = std::make_shared<KernelValidationInterface>(btck_ValidationInterfaceCallbacks::get(vi_cbs));
}

void btck_context_options_destroy(btck_ContextOptions* options)
{
    delete options;
}

btck_Context* btck_context_create(const btck_ContextOptions* options)
{
    bool sane{true};
    const ContextOptions* opts = options ? &btck_ContextOptions::get(options) : nullptr;
    auto context{std::make_shared<const Context>(opts, sane)};
    if (!sane) {
        LogError(context->m_log, "Kernel context sanity check failed.");
        return nullptr;
    }
    return btck_Context::create(context);
}

btck_Context* btck_context_copy(const btck_Context* context)
{
    return btck_Context::copy(context);
}

int btck_context_interrupt(btck_Context* context)
{
    return (*btck_Context::get(context)->m_interrupt)() ? 0 : -1;
}

void btck_context_destroy(btck_Context* context)
{
    delete context;
}

const btck_BlockTreeEntry* btck_block_tree_entry_get_previous(const btck_BlockTreeEntry* entry)
{
    if (!btck_BlockTreeEntry::get(entry).pprev) {
        return nullptr;
    }

    return btck_BlockTreeEntry::ref(btck_BlockTreeEntry::get(entry).pprev);
}

const btck_BlockTreeEntry* btck_block_tree_entry_get_ancestor(const btck_BlockTreeEntry* block_tree_entry, int32_t height)
{
    const auto* ancestor{btck_BlockTreeEntry::get(block_tree_entry).GetAncestor(height)};
    assert(ancestor);
    return btck_BlockTreeEntry::ref(ancestor);
}

btck_BlockValidationState* btck_block_validation_state_create()
{
    return btck_BlockValidationState::create();
}

btck_BlockValidationState* btck_block_validation_state_copy(const btck_BlockValidationState* state)
{
    return btck_BlockValidationState::copy(state);
}

void btck_block_validation_state_destroy(btck_BlockValidationState* state)
{
    delete state;
}

btck_ValidationMode btck_block_validation_state_get_validation_mode(const btck_BlockValidationState* block_validation_state_)
{
    auto& block_validation_state = btck_BlockValidationState::get(block_validation_state_);
    if (block_validation_state.IsValid()) return btck_ValidationMode_VALID;
    if (block_validation_state.IsInvalid()) return btck_ValidationMode_INVALID;
    return btck_ValidationMode_INTERNAL_ERROR;
}

btck_BlockValidationResult btck_block_validation_state_get_block_validation_result(const btck_BlockValidationState* block_validation_state_)
{
    auto& block_validation_state = btck_BlockValidationState::get(block_validation_state_);
    switch (block_validation_state.GetResult()) {
    case BlockValidationResult::BLOCK_RESULT_UNSET:
        return btck_BlockValidationResult_UNSET;
    case BlockValidationResult::BLOCK_CONSENSUS:
        return btck_BlockValidationResult_CONSENSUS;
    case BlockValidationResult::BLOCK_CACHED_INVALID:
        return btck_BlockValidationResult_CACHED_INVALID;
    case BlockValidationResult::BLOCK_INVALID_HEADER:
        return btck_BlockValidationResult_INVALID_HEADER;
    case BlockValidationResult::BLOCK_MUTATED:
        return btck_BlockValidationResult_MUTATED;
    case BlockValidationResult::BLOCK_MISSING_PREV:
        return btck_BlockValidationResult_MISSING_PREV;
    case BlockValidationResult::BLOCK_INVALID_PREV:
        return btck_BlockValidationResult_INVALID_PREV;
    case BlockValidationResult::BLOCK_TIME_FUTURE:
        return btck_BlockValidationResult_TIME_FUTURE;
    case BlockValidationResult::BLOCK_HEADER_LOW_WORK:
        return btck_BlockValidationResult_HEADER_LOW_WORK;
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

static int copy_c_string(const std::string& value, char* output, size_t output_len, size_t* written)
{
    const size_t required{value.size() + 1};
    if (written != nullptr) {
        *written = required;
    }
    if (output == nullptr) {
        return 0;
    }
    if (output_len < required) {
        return -1;
    }
    std::memcpy(output, value.data(), value.size());
    output[value.size()] = '\0';
    return 0;
}

int btck_block_validation_state_get_reject_reason(const btck_BlockValidationState* block_validation_state, char* output, size_t output_len, size_t* written)
{
    return copy_c_string(btck_BlockValidationState::get(block_validation_state).GetRejectReason(), output, output_len, written);
}

btck_BlockManagerOptions* btck_block_manager_options_create(const btck_Context* context, const char* data_dir, size_t data_dir_len, const char* blocks_dir, size_t blocks_dir_len)
{
    assert(data_dir != nullptr || data_dir_len == 0);
    assert(blocks_dir != nullptr || blocks_dir_len == 0);
    if (data_dir_len == 0 || blocks_dir_len == 0) {
        LogError(btck_Context::get(context)->m_log, "Failed to create block manager options: dir must be non-null and non-empty");
        return nullptr;
    }
    try {
        fs::path abs_data_dir{fs::absolute(fs::PathFromString({data_dir, data_dir_len}))};
        fs::create_directories(abs_data_dir);
        fs::path abs_blocks_dir{fs::absolute(fs::PathFromString({blocks_dir, blocks_dir_len}))};
        fs::create_directories(abs_blocks_dir);
        return btck_BlockManagerOptions::create(btck_Context::get(context), abs_data_dir, abs_blocks_dir);
    } catch (const std::exception& e) {
        LogError(btck_Context::get(context)->m_log, "Failed to create block manager options: %s", e.what());
        return nullptr;
    }
}

int btck_block_manager_options_set_read_only(btck_BlockManagerOptions* blockman_opts, int read_only)
{
    auto& opts{btck_BlockManagerOptions::get(blockman_opts)};
    LOCK(opts.m_mutex);
    if (read_only == 1 && opts.m_blockman_options.wipe_block_tree_data) {
        LogError(opts.m_context->m_log, "Read-only block manager cannot wipe.");
        return -1;
    }
    opts.m_blockman_options.read_only = read_only == 1;
    return 0;
}

void btck_block_manager_options_update_wipe_block_tree_db(btck_BlockManagerOptions* blockman_opts, int wipe_block_tree_db)
{
    auto& opts{btck_BlockManagerOptions::get(blockman_opts)};
    LOCK(opts.m_mutex);
    if (wipe_block_tree_db == 1 && opts.m_blockman_options.read_only) {
        LogError(opts.m_context->m_log, "Read-only block manager cannot wipe.");
        return;
    }
    opts.m_blockman_options.wipe_block_tree_data = wipe_block_tree_db == 1;
}

void btck_block_manager_options_update_prune(btck_BlockManagerOptions* blockman_opts, int prune)
{
    auto& opts{btck_BlockManagerOptions::get(blockman_opts)};
    LOCK(opts.m_mutex);
    opts.m_blockman_options.prune_target = prune == 1 ? kernel::BlockManager::PRUNE_TARGET_MANUAL : 0;
}

void btck_block_manager_options_update_fast_prune(btck_BlockManagerOptions* blockman_opts, int fast_prune)
{
    auto& opts{btck_BlockManagerOptions::get(blockman_opts)};
    LOCK(opts.m_mutex);
    opts.m_blockman_options.fast_prune = fast_prune == 1;
}

void btck_block_manager_options_destroy(btck_BlockManagerOptions* options)
{
    delete options;
}

btck_BlockManager* btck_block_manager_create(const btck_BlockManagerOptions* blockman_opts)
{
    auto& opts{btck_BlockManagerOptions::get(blockman_opts)};
    try {
        LOCK(opts.m_mutex);
        return btck_BlockManager::create(std::make_shared<BlockMan>(opts.m_context, opts.m_blockman_options));
    } catch (const std::exception& e) {
        LogError(opts.m_context->m_log, "Failed to create block manager: %s", e.what());
        return nullptr;
    }
}

void btck_block_manager_destroy(btck_BlockManager* block_manager)
{
    delete block_manager;
}

namespace {
//! Prune up to a height, or until usage is below target_bytes if it is set.
int PruneBlockFiles(btck_BlockManager* block_manager, int32_t height, std::optional<uint64_t> target_bytes, btck_PruneStatus* status)
{
    if (status) *status = btck_PruneStatus_OK;
    auto& holder{*btck_BlockManager::get(block_manager)};
    kernel::BlockManager& blockman{holder.m_blockman};
    if (!blockman.IsPruneMode()) {
        LogError(holder.m_context->m_log, "Failed to prune: pruning is not enabled.");
        return -1;
    }

    LOCK(::cs_main);
    if (!holder.m_chainman) {
        LogError(holder.m_context->m_log, "Failed to prune: no chainstate manager uses this block manager.");
        return -1;
    }
    Chainstate& chainstate{holder.m_chainman->ActiveChainstate()};
    const auto last_prune{blockman.BeginManualPrune(chainstate.m_chain.Height())};
    if (!last_prune) return 0;
    const auto [min_height, max_height]{chainstate.GetPruneRange(std::min(height, *last_prune))};
    if (max_height < 1) return 0;

    // Pruning does not write the chainstate, so keep the blocks the chainstate
    // on disk may still need after an unclean shutdown, including those it
    // would disconnect if it was flushed on a chain that has since reorged.
    const CBlockIndex* flushed{chainstate.GetLastFlushedBlock()};
    const int flushed_height{flushed ? Assert(chainstate.m_chain.FindFork(*flushed))->nHeight : -1};
    const int prune_height{std::min(max_height, flushed_height)};

    std::set<int> files_to_prune;
    if (prune_height >= 1) {
        if (target_bytes) {
            blockman.FindFilesToPrune(files_to_prune, {.min_height = min_height, .max_height = prune_height, .target = *target_bytes, .extra_space = 0});
        } else {
            blockman.FindFilesToPruneManual(files_to_prune, {.min_height = min_height, .max_height = prune_height});
        }
    }
    if (flushed_height < max_height && (!target_bytes || blockman.CalculateCurrentUsage() + kernel::PRUNE_TARGET_BUFFER >= *target_bytes) && status) {
        *status = btck_PruneStatus_NEEDS_FLUSH;
    }
    if (files_to_prune.empty()) return 0;
    blockman.SetHavePruned();
    auto written{blockman.WriteBlockStorage(chainstate.m_chain.Height(), files_to_prune)};
    if (!written) {
        // LowDiskSpace is carried as AbortFailure; flush failures are plain Error.
        NotifyFatalAbort(holder.m_chainman->GetNotifications(), written);
        LogError(holder.m_context->m_log, "Failed to prune: writing block storage failed.");
        return -1;
    }
    return 0;
}
} // namespace

int btck_block_manager_prune_up_to_height(btck_BlockManager* block_manager, int32_t height, btck_PruneStatus* status)
{
    return PruneBlockFiles(block_manager, height, std::nullopt, status);
}

int btck_block_manager_prune_to_target(btck_BlockManager* block_manager, uint64_t target_bytes, btck_PruneStatus* status)
{
    return PruneBlockFiles(block_manager, std::numeric_limits<int32_t>::max(), target_bytes, status);
}

void btck_block_manager_update_prune_lock(btck_BlockManager* block_manager, const char* name, size_t name_len, int32_t height)
{
    assert(name != nullptr || name_len == 0);
    assert(height >= 0);
    LOCK(::cs_main);
    btck_BlockManager::get(block_manager)->m_blockman.UpdatePruneLock(std::string{name, name_len}, {.height_first = height});
}

int btck_block_manager_delete_prune_lock(btck_BlockManager* block_manager, const char* name, size_t name_len)
{
    assert(name != nullptr || name_len == 0);
    LOCK(::cs_main);
    return btck_BlockManager::get(block_manager)->m_blockman.DeletePruneLock(std::string{name, name_len}) ? 1 : 0;
}

btck_ChainstateManagerOptions* btck_chainstate_manager_options_create(const btck_Context* context, const char* data_dir, size_t data_dir_len)
{
    assert(data_dir != nullptr || data_dir_len == 0);
    if (data_dir_len == 0) {
        LogError(btck_Context::get(context)->m_log, "Failed to create chainstate manager options: dir must be non-null and non-empty");
        return nullptr;
    }
    try {
        fs::path abs_data_dir{fs::absolute(fs::PathFromString({data_dir, data_dir_len}))};
        fs::create_directories(abs_data_dir);
        return btck_ChainstateManagerOptions::create(btck_Context::get(context), abs_data_dir);
    } catch (const std::exception& e) {
        LogError(btck_Context::get(context)->m_log, "Failed to create chainstate manager options: %s", e.what());
        return nullptr;
    }
}

void btck_chainstate_manager_options_set_worker_threads_num(btck_ChainstateManagerOptions* opts, int worker_threads)
{
    LOCK(btck_ChainstateManagerOptions::get(opts).m_mutex);
    btck_ChainstateManagerOptions::get(opts).m_chainman_options.worker_threads_num = worker_threads;
}

int btck_chainstate_manager_options_set_database_cache_bytes(btck_ChainstateManagerOptions* chainman_opts, uint64_t database_cache_bytes)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    if (database_cache_bytes < MIN_DBCACHE_BYTES || database_cache_bytes > MAX_DBCACHE_BYTES) {
        LogError(opts.m_context->m_log, "Failed to set database cache: size is outside the supported range.");
        return -1;
    }

    LOCK(opts.m_mutex);
    opts.m_db_cache_bytes = database_cache_bytes;
    return 0;
}

void btck_chainstate_manager_options_destroy(btck_ChainstateManagerOptions* options)
{
    delete options;
}

int btck_chainstate_manager_options_set_read_only(btck_ChainstateManagerOptions* chainman_opts, int read_only)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    if (read_only == 1 && (opts.m_chainstate_load_options.wipe_chainstate_db || opts.m_chainstate_load_options.coins_db_in_memory)) {
        LogError(opts.m_context->m_log, "Read-only chainstate cannot wipe or use an in-memory coins database.");
        return -1;
    }
    opts.m_chainstate_load_options.read_only = read_only == 1;
    return 0;
}

void btck_chainstate_manager_options_update_wipe_chainstate_db(btck_ChainstateManagerOptions* chainman_opts, int wipe_chainstate_db)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    if (wipe_chainstate_db == 1 && opts.m_chainstate_load_options.read_only) {
        LogError(opts.m_context->m_log, "Read-only chainstate cannot wipe.");
        return;
    }
    opts.m_chainstate_load_options.wipe_chainstate_db = wipe_chainstate_db == 1;
}

void btck_chainstate_manager_options_update_chainstate_db_in_memory(
    btck_ChainstateManagerOptions* chainman_opts,
    int chainstate_db_in_memory)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    if (chainstate_db_in_memory == 1 && opts.m_chainstate_load_options.read_only) {
        LogError(opts.m_context->m_log, "Read-only chainstate cannot use an in-memory coins database.");
        return;
    }
    opts.m_chainstate_load_options.coins_db_in_memory = chainstate_db_in_memory == 1;
}

void btck_chainstate_manager_options_set_assumevalid_block(
    btck_ChainstateManagerOptions* chainman_opts,
    const btck_BlockHash* assumed_valid_block_hash) BITCOINKERNEL_ARG_NONNULL(1)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    if (assumed_valid_block_hash == nullptr) {
        opts.m_chainman_options.assumed_valid_block = std::nullopt;
    } else {
        opts.m_chainman_options.assumed_valid_block = btck_BlockHash::get(assumed_valid_block_hash);
    }
}

btck_ChainstateManager* btck_chainstate_manager_create(
    const btck_ChainstateManagerOptions* chainman_opts,
    btck_BlockManager* block_manager)
{
    auto& opts{btck_ChainstateManagerOptions::get(chainman_opts)};
    const auto& blockman{btck_BlockManager::get(block_manager)};
    auto chainstate_load_opts{WITH_LOCK(opts.m_mutex, return opts.m_chainstate_load_options)};
    // Wiping the block tree db without the chainstate db is unsupported
    if (blockman->m_wipe_block_tree_db) chainstate_load_opts.wipe_chainstate_db = true;
    if (blockman->m_blockman.IsReadOnly()) {
        if (chainstate_load_opts.wipe_chainstate_db || chainstate_load_opts.coins_db_in_memory) {
            LogError(opts.m_context->m_log, "Read-only block manager cannot wipe or use an in-memory coins database.");
            return nullptr;
        }
        chainstate_load_opts.read_only = true;
    }
    if (blockman->m_context != opts.m_context) {
        LogError(opts.m_context->m_log, "Failed to create chainstate manager: the block manager uses a different context.");
        return nullptr;
    }
    if (blockman->m_used.exchange(true)) {
        LogError(opts.m_context->m_log, "Failed to create chainstate manager: the block manager was already passed to another chainstate manager.");
        return nullptr;
    }

    std::unique_ptr<ChainstateManager> chainman;
    try {
        LOCK(opts.m_mutex);
        chainman = std::make_unique<ChainstateManager>(opts.m_context->Logger(), *opts.m_context->m_interrupt, opts.m_chainman_options, blockman->m_blockman);
    } catch (const std::exception& e) {
        LogError(opts.m_context->m_log, "Failed to create chainstate manager: %s", e.what());
        return nullptr;
    }

    try {
        const kernel::CacheSizes cache_sizes{WITH_LOCK(opts.m_mutex, return opts.m_db_cache_bytes)};
        auto load_result{kernel::LoadChainstate(*chainman, cache_sizes, chainstate_load_opts)};
        if (!load_result || IsInterrupted(*load_result)) {
            LogError(opts.m_context->m_log, "Failed to load chain state from your data directory: %s", util::ErrorString(load_result).original);
            return nullptr;
        }
        auto verify_result{kernel::VerifyLoadedChainstate(*chainman, chainstate_load_opts)};
        if (!verify_result || IsInterrupted(*verify_result)) {
            LogError(opts.m_context->m_log, "Failed to verify loaded chain state from your datadir: %s", util::ErrorString(load_result).original);
            return nullptr;
        }
        if (!chainstate_load_opts.read_only) {
            if (auto result = chainman->ActivateBestChains(); !result) {
                LogError(opts.m_context->m_log, "%s", util::ErrorString(result).original);
                return nullptr;
            }
        }
    } catch (const std::exception& e) {
        LogError(opts.m_context->m_log, "Failed to load chainstate: %s", e.what());
        return nullptr;
    }

    WITH_LOCK(::cs_main, blockman->m_chainman = chainman.get());
    return btck_ChainstateManager::create(blockman, std::move(chainman), opts.m_context);
}

const btck_BlockTreeEntry* btck_chainstate_manager_get_block_tree_entry_by_hash(const btck_ChainstateManager* chainman, const btck_BlockHash* block_hash)
{
    auto block_index = WITH_LOCK(btck_ChainstateManager::get(chainman).m_chainman->GetMutex(),
                                 return btck_ChainstateManager::get(chainman).m_chainman->m_blockman.LookupBlockIndex(btck_BlockHash::get(block_hash)));
    if (!block_index) {
        LogDebug(btck_ChainstateManager::get(chainman).m_context->m_log, "A block with the given hash is not indexed.");
        return nullptr;
    }
    return btck_BlockTreeEntry::ref(block_index);
}

const btck_BlockTreeEntry* btck_chainstate_manager_get_best_entry(const btck_ChainstateManager* chainstate_manager)
{
    auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
    return btck_BlockTreeEntry::ref(chainman.m_blockman.BestHeader());
}

size_t btck_chainstate_manager_get_block_index_size(const btck_ChainstateManager* chainstate_manager)
{
    auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
    return chainman.m_blockman.BlockIndexSize();
}

int32_t btck_chainstate_manager_get_tip_height(const btck_ChainstateManager* chainstate_manager)
{
    auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
    return WITH_LOCK(chainman.GetMutex(), return chainman.ActiveHeight());
}

btck_BlockHash* btck_chainstate_manager_get_tip_block_hash(const btck_ChainstateManager* chainstate_manager)
{
    auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
    LOCK(chainman.GetMutex());
    const CBlockIndex* tip{chainman.ActiveTip()};
    if (!tip) return nullptr;
    return btck_BlockHash::create(tip->GetBlockHash());
}

int btck_chainstate_manager_is_initial_block_download(const btck_ChainstateManager* chainstate_manager)
{
    auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
    return chainman.IsInitialBlockDownload() ? 1 : 0;
}

int btck_chainstate_manager_flush(btck_ChainstateManager* chainman)
{
    auto& manager{*btck_ChainstateManager::get(chainman).m_chainman};
    if (manager.m_blockman.IsReadOnly()) {
        LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "Refusing to flush a read-only chainstate.");
        return -1;
    }
    try {
        LOCK(manager.GetMutex());
        for (const auto& chainstate : manager.m_chainstates) {
            if (!chainstate->CanFlushToDisk()) continue;
            auto flush_result{chainstate->ForceFlushStateToDisk()};
            if (!flush_result) {
                LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "%s", util::ErrorString(flush_result).original);
                return -1;
            }
        }
    } catch (const std::exception& e) {
        LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "Failed to flush chainstate: %s", e.what());
        return -1;
    }
    return 0;
}

btck_Coin* btck_chainstate_manager_get_coin(const btck_ChainstateManager* chainman, const btck_TransactionOutPoint* out_point)
{
    const auto coin{WITH_LOCK(::cs_main, return btck_ChainstateManager::get(chainman).m_chainman->ActiveChainstate().CoinsTip().GetCoin(btck_TransactionOutPoint::get(out_point)))};
    if (!coin || coin->IsSpent()) {
        return nullptr;
    }
    return btck_Coin::create(coin->out, static_cast<uint32_t>(coin->nHeight), coin->IsCoinBase());
}

void btck_chainstate_manager_destroy(btck_ChainstateManager* chainman)
{
    {
        LOCK(btck_ChainstateManager::get(chainman).m_chainman->GetMutex());
        const bool read_only{btck_ChainstateManager::get(chainman).m_chainman->m_blockman.IsReadOnly()};
        for (const auto& chainstate : btck_ChainstateManager::get(chainman).m_chainman->m_chainstates) {
            if (!chainstate->CanFlushToDisk()) continue;
            if (!read_only) {
                auto flush_result{chainstate->ForceFlushStateToDisk()};
                if (!flush_result) LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "%s", util::ErrorString(flush_result).original);
            }
            chainstate->ResetCoinsViews();
        }
        btck_ChainstateManager::get(chainman).m_blockman->m_chainman = nullptr;
    }

    delete chainman;
}

int btck_chainstate_manager_import_blocks(btck_ChainstateManager* chainman, const btck_StringView* block_file_paths, size_t block_file_paths_len)
{
    assert(block_file_paths != nullptr || block_file_paths_len == 0);
    try {
        std::vector<fs::path> import_files;
        import_files.reserve(block_file_paths_len);
        for (size_t i{0}; i < block_file_paths_len; ++i) {
            if (block_file_paths[i].data != nullptr) {
                import_files.emplace_back(std::string{block_file_paths[i].data, block_file_paths[i].len}.c_str());
            }
        }
        auto& chainman_ref{*btck_ChainstateManager::get(chainman).m_chainman};
        auto result{kernel::ImportBlocks(chainman_ref, import_files)};
        if (!result) LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "%s", util::ErrorString(result).original);
        WITH_LOCK(::cs_main, chainman_ref.UpdateIBDStatus());
    } catch (const std::exception& e) {
        LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "Failed to import blocks: %s", e.what());
        return -1;
    }
    return 0;
}

btck_Block* btck_block_create(const void* raw_block, size_t raw_block_length)
{
    assert(raw_block != nullptr || raw_block_length == 0);
    auto block{std::make_shared<CBlock>()};

    SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_block), raw_block_length}};

    try {
        stream >> TX_WITH_WITNESS(*block);
    } catch (...) {
        return nullptr;
    }

    return btck_Block::create(block);
}

btck_Block* btck_block_copy(const btck_Block* block)
{
    return btck_Block::copy(block);
}

int btck_block_check(const btck_Block* block, const btck_ConsensusParams* consensus_params, btck_BlockCheckFlags flags, btck_BlockValidationState* validation_state)
{
    auto& state = btck_BlockValidationState::get(validation_state);
    state = BlockValidationState{};

    const bool check_pow    = (flags & btck_BlockCheckFlags_POW) != 0;
    const bool check_merkle = (flags & btck_BlockCheckFlags_MERKLE) != 0;

    const bool result = CheckBlock(*btck_Block::get(block), state, btck_ConsensusParams::get(consensus_params), /*fCheckPOW=*/check_pow, /*fCheckMerkleRoot=*/check_merkle);

    return result ? 1 : 0;
}

size_t btck_block_count_transactions(const btck_Block* block)
{
    return btck_Block::get(block)->vtx.size();
}

const btck_Transaction* btck_block_get_transaction_at(const btck_Block* block, size_t index)
{
    assert(index < btck_Block::get(block)->vtx.size());
    return btck_Transaction::ref(&btck_Block::get(block)->vtx[index]);
}

btck_BlockHeader* btck_block_get_header(const btck_Block* block)
{
    const auto& block_ptr = btck_Block::get(block);
    return btck_BlockHeader::create(static_cast<const CBlockHeader&>(*block_ptr));
}

int btck_block_to_bytes(const btck_Block* block, btck_WriteBytes writer, void* user_data)
{
    try {
        WriterStream ws{writer, user_data};
        ws << TX_WITH_WITNESS(*btck_Block::get(block));
        return 0;
    } catch (...) {
        return -1;
    }
}

btck_BlockHash* btck_block_get_hash(const btck_Block* block)
{
    return btck_BlockHash::create(btck_Block::get(block)->GetHash());
}

void btck_block_destroy(btck_Block* block)
{
    delete block;
}

btck_Block* btck_block_read(const btck_BlockManager* block_manager, const btck_BlockTreeEntry* entry)
{
    auto block{std::make_shared<CBlock>()};
    if (!btck_BlockManager::get(block_manager)->m_blockman.ReadBlock(*block, btck_BlockTreeEntry::get(entry))) {
        LogError(btck_BlockManager::get(block_manager)->m_context->m_log, "Failed to read block.");
        return nullptr;
    }
    return btck_Block::create(block);
}

btck_BlockHeader* btck_block_tree_entry_get_block_header(const btck_BlockTreeEntry* entry)
{
    return btck_BlockHeader::create(btck_BlockTreeEntry::get(entry).GetBlockHeader());
}

int32_t btck_block_tree_entry_get_height(const btck_BlockTreeEntry* entry)
{
    return btck_BlockTreeEntry::get(entry).nHeight;
}

const btck_BlockHash* btck_block_tree_entry_get_block_hash(const btck_BlockTreeEntry* entry)
{
    return btck_BlockHash::ref(btck_BlockTreeEntry::get(entry).phashBlock);
}

int btck_block_tree_entry_equals(const btck_BlockTreeEntry* entry1, const btck_BlockTreeEntry* entry2)
{
    return &btck_BlockTreeEntry::get(entry1) == &btck_BlockTreeEntry::get(entry2);
}

btck_BlockHash* btck_block_hash_create(const unsigned char block_hash[32])
{
    return btck_BlockHash::create(std::span<const unsigned char>{block_hash, 32});
}

btck_BlockHash* btck_block_hash_copy(const btck_BlockHash* block_hash)
{
    return btck_BlockHash::copy(block_hash);
}

void btck_block_hash_to_bytes(const btck_BlockHash* block_hash, unsigned char output[32])
{
    std::memcpy(output, btck_BlockHash::get(block_hash).begin(), 32);
}

int btck_block_hash_equals(const btck_BlockHash* hash1, const btck_BlockHash* hash2)
{
    return btck_BlockHash::get(hash1) == btck_BlockHash::get(hash2);
}

void btck_block_hash_destroy(btck_BlockHash* hash)
{
    delete hash;
}

btck_BlockSpentOutputs* btck_block_spent_outputs_read(const btck_BlockManager* block_manager, const btck_BlockTreeEntry* entry)
{
    auto block_undo{std::make_shared<CBlockUndo>()};
    if (btck_BlockTreeEntry::get(entry).nHeight < 1) {
        LogDebug(btck_BlockManager::get(block_manager)->m_context->m_log, "The genesis block does not have any spent outputs.");
        return btck_BlockSpentOutputs::create(block_undo);
    }
    if (!btck_BlockManager::get(block_manager)->m_blockman.ReadBlockUndo(*block_undo, btck_BlockTreeEntry::get(entry))) {
        LogError(btck_BlockManager::get(block_manager)->m_context->m_log, "Failed to read block spent outputs data.");
        return nullptr;
    }
    return btck_BlockSpentOutputs::create(block_undo);
}

btck_BlockSpentOutputs* btck_block_spent_outputs_copy(const btck_BlockSpentOutputs* block_spent_outputs)
{
    return btck_BlockSpentOutputs::copy(block_spent_outputs);
}

size_t btck_block_spent_outputs_count(const btck_BlockSpentOutputs* block_spent_outputs)
{
    return btck_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.size();
}

const btck_TransactionSpentOutputs* btck_block_spent_outputs_get_transaction_spent_outputs_at(const btck_BlockSpentOutputs* block_spent_outputs, size_t transaction_index)
{
    assert(transaction_index < btck_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.size());
    const auto* tx_undo{&btck_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.at(transaction_index)};
    return btck_TransactionSpentOutputs::ref(tx_undo);
}

void btck_block_spent_outputs_destroy(btck_BlockSpentOutputs* block_spent_outputs)
{
    delete block_spent_outputs;
}

btck_TransactionSpentOutputs* btck_transaction_spent_outputs_copy(const btck_TransactionSpentOutputs* transaction_spent_outputs)
{
    return btck_TransactionSpentOutputs::copy(transaction_spent_outputs);
}

size_t btck_transaction_spent_outputs_count(const btck_TransactionSpentOutputs* transaction_spent_outputs)
{
    return btck_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.size();
}

void btck_transaction_spent_outputs_destroy(btck_TransactionSpentOutputs* transaction_spent_outputs)
{
    delete transaction_spent_outputs;
}

const btck_Coin* btck_transaction_spent_outputs_get_coin_at(const btck_TransactionSpentOutputs* transaction_spent_outputs, size_t coin_index)
{
    assert(coin_index < btck_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.size());
    const Coin* coin{&btck_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.at(coin_index)};
    return btck_Coin::ref(coin);
}

btck_Coin* btck_coin_create(const btck_TransactionOutput* output, uint32_t height, int is_coinbase)
{
    if (height >> 31 != 0) return nullptr;
    return btck_Coin::create(btck_TransactionOutput::get(output), height, is_coinbase == 1);
}

btck_Coin* btck_coin_copy(const btck_Coin* coin)
{
    return btck_Coin::copy(coin);
}

uint32_t btck_coin_confirmation_height(const btck_Coin* coin)
{
    return btck_Coin::get(coin).nHeight;
}

int btck_coin_is_coinbase(const btck_Coin* coin)
{
    return btck_Coin::get(coin).IsCoinBase() ? 1 : 0;
}

const btck_TransactionOutput* btck_coin_get_output(const btck_Coin* coin)
{
    return btck_TransactionOutput::ref(&btck_Coin::get(coin).out);
}

void btck_coin_destroy(btck_Coin* coin)
{
    delete coin;
}

btck_CoinsDb* btck_coinsdb_create()
{
    return btck_CoinsDb::create();
}

int btck_coinsdb_add(btck_CoinsDb* coins_db, const btck_TransactionOutPoint* out_point, const btck_Coin* coin)
{
    const Coin& entry{btck_Coin::get(coin)};
    // CoinsDb holds unspent UTXOs only. A spent marker would break ValidateBlock
    // when CoinsViewBlock feeds FetchCoin (bitcoinfuzz crash-b4a935a6).
    if (entry.IsSpent()) return -1;
    auto& map{btck_CoinsDb::get(coins_db)};
    const auto& [it, inserted]{map.try_emplace(btck_TransactionOutPoint::get(out_point), entry)};
    (void)it;
    return inserted ? 0 : -1;
}

int btck_coinsdb_remove(btck_CoinsDb* coins_db, const btck_TransactionOutPoint* out_point)
{
    return btck_CoinsDb::get(coins_db).erase(btck_TransactionOutPoint::get(out_point)) == 1 ? 0 : -1;
}

btck_Coin* btck_coinsdb_lookup(const btck_CoinsDb* coins_db, const btck_TransactionOutPoint* out_point)
{
    const auto& map{btck_CoinsDb::get(coins_db)};
    auto it{map.find(btck_TransactionOutPoint::get(out_point))};
    if (it == map.end()) return nullptr;
    return btck_Coin::create(it->second);
}

size_t btck_coinsdb_count(const btck_CoinsDb* coins_db)
{
    return btck_CoinsDb::get(coins_db).size();
}

void btck_coinsdb_destroy(btck_CoinsDb* coins_db)
{
    delete coins_db;
}

int btck_process_new_block(
    btck_ChainstateManager* chainman,
    const btck_Block* block,
    int* _new_block)
{
    bool new_block;
    kernel::FlushResult<void, kernel::AbortFailure> process_result;
    bool accepted = btck_ChainstateManager::get(chainman).m_chainman->ProcessNewBlock(btck_Block::get(block), /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/&new_block, process_result);
    if (!process_result) LogError(btck_ChainstateManager::get(chainman).m_context->m_log, "%s", util::ErrorString(process_result).original);
    if (_new_block) {
        *_new_block = new_block ? 1 : 0;
    }
    return accepted ? 0 : -1;
}

int btck_check_tx_at_tip(
    btck_ChainstateManager* chainman,
    const btck_Transaction* tx,
    btck_TxValidationState* validation_state)
{
    auto& state = btck_TxValidationState::get(validation_state);
    const bool ok{WITH_LOCK(::cs_main, return btck_ChainstateManager::get(chainman).m_chainman->CheckTxAtTip(*btck_Transaction::get(tx), state))};
    return ok ? 1 : 0;
}

btck_BlockValidationState* btck_accept_header(
    btck_ChainstateManager* chainstate_manager,
    const btck_BlockHeader* header)
{
    try {
        auto& chainman = btck_ChainstateManager::get(chainstate_manager).m_chainman;

        auto state = btck_BlockValidationState::create();
        bool result{chainman->ProcessNewBlockHeaders({&btck_BlockHeader::get(header), 1}, /*min_pow_checked=*/true, btck_BlockValidationState::get(state))};
        assert(result == btck_BlockValidationState::get(state).IsValid());
        return state;
    } catch (const std::exception& e) {
        LogError(btck_ChainstateManager::get(chainstate_manager).m_context->m_log, "Failed to accept block header: %s", e.what());
        return nullptr;
    }
}

int btck_chainstate_manager_reset_block_index(btck_ChainstateManager* chainstate_manager)
{
    try {
        auto& chainman = *btck_ChainstateManager::get(chainstate_manager).m_chainman;
        return chainman.ResetBlockIndex() ? 0 : -1;
    } catch (const std::exception& e) {
        LogError(btck_ChainstateManager::get(chainstate_manager).m_context->m_log, "Failed to reset block index: %s", e.what());
        return -1;
    }
}

int btck_chainstate_manager_validate_block(
    btck_ChainstateManager* chainstate_manager,
    const btck_Block* _block,
    const btck_BlockTreeEntry* entry,
    const btck_CoinsDb* coins_db,
    btck_BlockValidationState* state)
{
    const CBlock& block{*btck_Block::get(_block)};

    try {
        CoinsViewBlock coins{block, btck_CoinsDb::get(coins_db)};
        auto& chainman{*btck_ChainstateManager::get(chainstate_manager).m_chainman};
        btck_BlockValidationState::get(state) = chainman.ValidateBlock(block, btck_BlockTreeEntry::get(entry), coins);
    } catch (const std::exception& e) {
        LogError(btck_ChainstateManager::get(chainstate_manager).m_context->m_log, "Failed to validate block: %s", e.what());
        btck_BlockValidationState::get(state).Error(strprintf("Exception in ValidateBlock: %s", e.what()));
    }
    return btck_BlockValidationState::get(state).IsValid() ? 0 : -1;
}

int btck_chainstate_manager_set_clock_time(btck_ChainstateManager* chainstate_manager, int64_t now_seconds)
{
    constexpr int64_t max_time{std::numeric_limits<uint32_t>::max()};
    if (now_seconds < 0 || now_seconds > max_time) return -1;
    auto& chainman = btck_ChainstateManager::get(chainstate_manager).m_chainman;
    chainman->m_clock_now_seconds.store(std::chrono::seconds{now_seconds}, std::memory_order_relaxed);
    return 0;
}
const btck_Chain* btck_chainstate_manager_get_active_chain(const btck_ChainstateManager* chainman)
{
    return btck_Chain::ref(&WITH_LOCK(btck_ChainstateManager::get(chainman).m_chainman->GetMutex(), return btck_ChainstateManager::get(chainman).m_chainman->ActiveChain()));
}

int32_t btck_chain_get_height(const btck_Chain* chain)
{
    LOCK(::cs_main);
    return btck_Chain::get(chain).Height();
}

const btck_BlockTreeEntry* btck_chain_get_by_height(const btck_Chain* chain, int32_t height)
{
    LOCK(::cs_main);
    return btck_BlockTreeEntry::ref(btck_Chain::get(chain)[height]);
}

int btck_chain_contains(const btck_Chain* chain, const btck_BlockTreeEntry* entry)
{
    LOCK(::cs_main);
    return btck_Chain::get(chain).Contains(btck_BlockTreeEntry::get(entry)) ? 1 : 0;
}

btck_BlockHeader* btck_block_header_create(const void* raw_block_header, size_t raw_block_header_len)
{
    assert(raw_block_header != nullptr && raw_block_header_len == 80);
    auto header{std::make_unique<CBlockHeader>()};
    SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_block_header), raw_block_header_len}};

    try {
        stream >> *header;
    } catch (...) {
        return nullptr;
    }

    return btck_BlockHeader::ref(header.release());
}

btck_BlockHeader* btck_block_header_copy(const btck_BlockHeader* header)
{
    return btck_BlockHeader::copy(header);
}

btck_BlockHash* btck_block_header_get_hash(const btck_BlockHeader* header)
{
    return btck_BlockHash::create(btck_BlockHeader::get(header).GetHash());
}

const btck_BlockHash* btck_block_header_get_prev_hash(const btck_BlockHeader* header)
{
    return btck_BlockHash::ref(&btck_BlockHeader::get(header).hashPrevBlock);
}

void btck_block_header_get_merkle_root(const btck_BlockHeader* header, unsigned char output[32])
{
    std::memcpy(output, btck_BlockHeader::get(header).hashMerkleRoot.begin(), 32);
}

uint32_t btck_block_header_get_timestamp(const btck_BlockHeader* header)
{
    return btck_BlockHeader::get(header).nTime;
}

uint32_t btck_block_header_get_bits(const btck_BlockHeader* header)
{
    return btck_BlockHeader::get(header).nBits;
}

int32_t btck_block_header_get_version(const btck_BlockHeader* header)
{
    return btck_BlockHeader::get(header).nVersion;
}

uint32_t btck_block_header_get_nonce(const btck_BlockHeader* header)
{
    return btck_BlockHeader::get(header).nNonce;
}

int btck_block_header_to_bytes(const btck_BlockHeader* header, unsigned char output[80])
{
    try {
        SpanWriter{std::as_writable_bytes(std::span{output, 80})} << btck_BlockHeader::get(header);
        return 0;
    } catch (...) {
        return -1;
    }
}

void btck_block_header_destroy(btck_BlockHeader* header)
{
    delete header;
}

btck_ValidationMode btck_tx_validation_state_get_validation_mode(const btck_TxValidationState* state_)
{
    const auto& state = btck_TxValidationState::get(state_);
    if (state.IsValid()) return btck_ValidationMode_VALID;
    if (state.IsInvalid()) return btck_ValidationMode_INVALID;
    return btck_ValidationMode_INTERNAL_ERROR;
}

btck_TxValidationState* btck_tx_validation_state_create()
{
    return btck_TxValidationState::create();
}

btck_TxValidationResult btck_tx_validation_state_get_tx_validation_result(const btck_TxValidationState* state_)
{
    switch (btck_TxValidationState::get(state_).GetResult()) {
    case TxValidationResult::TX_RESULT_UNSET:        return btck_TxValidationResult_UNSET;
    case TxValidationResult::TX_CONSENSUS:           return btck_TxValidationResult_CONSENSUS;
    case TxValidationResult::TX_INPUTS_NOT_STANDARD: return btck_TxValidationResult_INPUTS_NOT_STANDARD;
    case TxValidationResult::TX_NOT_STANDARD:        return btck_TxValidationResult_NOT_STANDARD;
    case TxValidationResult::TX_MISSING_INPUTS:      return btck_TxValidationResult_MISSING_INPUTS;
    case TxValidationResult::TX_PREMATURE_SPEND:     return btck_TxValidationResult_PREMATURE_SPEND;
    case TxValidationResult::TX_WITNESS_MUTATED:     return btck_TxValidationResult_WITNESS_MUTATED;
    case TxValidationResult::TX_WITNESS_STRIPPED:    return btck_TxValidationResult_WITNESS_STRIPPED;
    case TxValidationResult::TX_CONFLICT:            return btck_TxValidationResult_CONFLICT;
    case TxValidationResult::TX_MEMPOOL_POLICY:      return btck_TxValidationResult_MEMPOOL_POLICY;
    case TxValidationResult::TX_NO_MEMPOOL:          return btck_TxValidationResult_NO_MEMPOOL;
    case TxValidationResult::TX_RECONSIDERABLE:      return btck_TxValidationResult_RECONSIDERABLE;
    case TxValidationResult::TX_UNKNOWN:             return btck_TxValidationResult_UNKNOWN;
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

int btck_tx_validation_state_get_reject_reason(const btck_TxValidationState* state, char* output, size_t output_len, size_t* written)
{
    return copy_c_string(btck_TxValidationState::get(state).GetRejectReason(), output, output_len, written);
}

void btck_tx_validation_state_destroy(btck_TxValidationState* state)
{
    delete state;
}

int btck_transaction_check(const btck_Transaction* tx, btck_TxValidationState* validation_state)
{
    auto& state = btck_TxValidationState::get(validation_state);
    state = TxValidationState{};
    const bool ok = CheckTransaction(*btck_Transaction::get(tx), state);
    return ok ? 1 : 0;
}

int btck_set_mock_time(int64_t timestamp)
{
    constexpr int64_t max_time{std::numeric_limits<uint32_t>::max()};
    if (timestamp < 0 || timestamp > max_time) {
        return -1;
    }
    SetMockTime(std::chrono::seconds{timestamp});
    return 0;
}

int btck_script_trace_register_callback(btck_ScriptTraceCallback callback, void* user_data, btck_DestroyCallback user_data_destroy_callback)
{
#ifndef ENABLE_SCRIPT_TRACE
    (void)callback;
    if (user_data && user_data_destroy_callback) user_data_destroy_callback(user_data);
    return 1;
#else
    std::shared_ptr<void> owned_user_data{user_data, [user_data_destroy_callback](void* user_data) {
        if (user_data && user_data_destroy_callback) user_data_destroy_callback(user_data);
    }};

    auto wrapper = [owned_user_data, callback](const ScriptTraceFrame& frame) {
        callback(owned_user_data.get(), btck_ScriptTraceFrame::ref(&frame));
    };

    ScriptTraceRegisterCallback(std::move(wrapper));
    return 0;
#endif // ENABLE_SCRIPT_TRACE
}

btck_ScriptTraceFrameKind btck_script_trace_frame_get_kind(const btck_ScriptTraceFrame* frame)
{
    return cast_btck_trace_frame_kind(btck_ScriptTraceFrame::get(frame).kind);
}

const btck_ScriptEvalStack* btck_script_trace_frame_get_stack(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptEvalStack::ref(&btck_ScriptTraceFrame::get(frame).stack);
}

const btck_ScriptEvalStack* btck_script_trace_frame_get_altstack(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptEvalStack::ref(&btck_ScriptTraceFrame::get(frame).altstack);
}

size_t btck_script_eval_stack_count_items(const btck_ScriptEvalStack* stack)
{
    return btck_ScriptEvalStack::get(stack).size();
}

const btck_ScriptEvalStackItem* btck_script_eval_stack_get_item_at(const btck_ScriptEvalStack* stack, size_t index)
{
    const auto& items{btck_ScriptEvalStack::get(stack)};
    assert(index < items.size());
    return btck_ScriptEvalStackItem::ref(&items[index]);
}

int btck_script_eval_stack_item_to_bytes(const btck_ScriptEvalStackItem* item, btck_WriteBytes writer, void* user_data)
{
    const auto& bytes{btck_ScriptEvalStackItem::get(item)};
    return writer(bytes.data(), bytes.size(), user_data);
}

int btck_script_trace_frame_get_script(const btck_ScriptTraceFrame* frame, btck_WriteBytes writer, void* user_data)
{
    const CScript& script{btck_ScriptTraceFrame::get(frame).script};
    return writer(script.data(), script.size(), user_data);
}

uint32_t btck_script_trace_frame_get_opcode_pos(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptTraceFrame::get(frame).opcode_pos;
}

int btck_script_trace_frame_get_exec(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptTraceFrame::get(frame).exec ? 1 : 0;
}

uint8_t btck_script_trace_frame_get_opcode(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptTraceFrame::get(frame).opcode;
}

int btck_script_trace_frame_get_op_count(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptTraceFrame::get(frame).op_count;
}

btck_SigVersion btck_script_trace_frame_get_sig_version(const btck_ScriptTraceFrame* frame)
{
    return cast_btck_sig_version(static_cast<SigVersion>(btck_ScriptTraceFrame::get(frame).sig_version));
}

int btck_script_trace_frame_get_tapleaf_hash(const btck_ScriptTraceFrame* frame, unsigned char output[32])
{
    const auto* hash{btck_ScriptTraceFrame::get(frame).tapleaf_hash};
    if (!hash) return -1;
    std::memcpy(output, hash, 32);
    return 0;
}

uint32_t btck_script_trace_frame_get_codeseparator_pos(const btck_ScriptTraceFrame* frame)
{
    return btck_ScriptTraceFrame::get(frame).codeseparator_pos;
}

int32_t btck_script_trace_frame_get_script_error(const btck_ScriptTraceFrame* frame)
{
    const auto& script_error{btck_ScriptTraceFrame::get(frame).script_error};
    return script_error ? static_cast<int32_t>(*script_error) : -1;
}

void btck_script_trace_unregister_callback()
{
#ifdef ENABLE_SCRIPT_TRACE
    ScriptTraceRegisterCallback(nullptr);
#endif // ENABLE_SCRIPT_TRACE
}
