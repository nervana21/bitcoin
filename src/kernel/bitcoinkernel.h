// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BITCOINKERNEL_H
#define BITCOIN_KERNEL_BITCOINKERNEL_H

#ifndef __cplusplus
#include <stddef.h>
#include <stdint.h>
#else
#include <cstddef>
#include <cstdint>
#endif // __cplusplus

#ifndef BITCOINKERNEL_API
    #ifdef BITCOINKERNEL_BUILD
        #if defined(_WIN32)
            #define BITCOINKERNEL_API __declspec(dllexport)
        #else
            #define BITCOINKERNEL_API __attribute__((visibility("default")))
        #endif
    #else
        #if defined(_WIN32) && !defined(BITCOINKERNEL_STATIC)
            #define BITCOINKERNEL_API __declspec(dllimport)
        #else
            #define BITCOINKERNEL_API
        #endif
    #endif
#endif

/**
 * BITCOINKERNEL_WARN_UNUSED_RESULT is a compiler attribute used to indicate
 * that ignoring a function's return value is almost certainly a bug.
 *
 * It is used in cases such as a resource leak (e.g. an owning handle returned
 * by a *_create or *_copy function), or when the returned value is itself an
 * error/status code. It is not used merely because discarding the result is
 * wasteful, e.g. on getters or predicates.
 */
#if defined(__GNUC__)
    #define BITCOINKERNEL_WARN_UNUSED_RESULT __attribute__((__warn_unused_result__))
#else
    #define BITCOINKERNEL_WARN_UNUSED_RESULT
#endif

/**
 * BITCOINKERNEL_ARG_NONNULL is a compiler attribute used to indicate that
 * certain pointer arguments to a function are not expected to be null.
 *
 * Callers must not pass a null pointer for arguments marked with this attribute,
 * as doing so may result in undefined behavior. This attribute should only be
 * used for arguments where a null pointer is unambiguously a programmer error,
 * such as for opaque handles, and not for pointers to raw input data that might
 * validly be null (e.g., from an empty std::span or std::string).
 */
#if !defined(BITCOINKERNEL_BUILD) && defined(__GNUC__)
    #define BITCOINKERNEL_ARG_NONNULL(...) __attribute__((__nonnull__(__VA_ARGS__)))
#else
    #define BITCOINKERNEL_ARG_NONNULL(...)
#endif

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Public API version for libbitcoinkernel. Increment MAJOR for breaking ABI
 * changes, MINOR for compatible additions, PATCH for fixes. Not yet a
 * stability guarantee — breaking changes may still land before release.
 */
#define BITCOINKERNEL_API_VERSION_MAJOR 0
#define BITCOINKERNEL_API_VERSION_MINOR 2
#define BITCOINKERNEL_API_VERSION_PATCH 0
#define BITCOINKERNEL_API_VERSION \
    ((BITCOINKERNEL_API_VERSION_MAJOR * 10000) + \
     (BITCOINKERNEL_API_VERSION_MINOR * 100) + \
     (BITCOINKERNEL_API_VERSION_PATCH))

/**
 * @page remarks Remarks
 *
 * @section purpose Purpose
 *
 * This header currently exposes an API for interacting with parts of Bitcoin
 * Core's consensus code. Users can validate blocks, iterate the block index,
 * read block and undo data from disk, and validate scripts. Version macros
 * (`BITCOINKERNEL_API_VERSION_*`) track the C surface; the API is not yet
 * stable for production. Breaking changes may still land. Not yet included in
 * releases of Bitcoin Core.
 *
 * @section context Context
 *
 * The library provides a built-in static constant kernel context. This static
 * context offers only limited functionality. It detects and self-checks the
 * correct sha256 implementation, initializes the random number generator and
 * self-checks the secp256k1 static context. It is used internally for
 * otherwise "context-free" operations. This means that the user is not
 * required to initialize their own context before using the library.
 *
 * The user should create their own context for passing it to state-rich validation
 * functions and holding callbacks for kernel events.
 *
 * @section error Error handling
 *
 * Functions communicate an error through their return types, usually returning
 * a nullptr or a status code as documented by the returning function.
 * Additionally, verification functions, e.g. for scripts, may communicate more
 * detailed error information through status code out parameters.
 *
 * Fine-grained validation information is communicated through the validation
 * interface.
 *
 * The kernel notifications issue callbacks for errors. These are usually
 * indicative of a system error. If such an error is issued, it is recommended
 * to halt and tear down the existing kernel objects. Remediating the error may
 * require system intervention by the user.
 *
 * @section pointer Pointer and argument conventions
 *
 * The user is responsible for de-allocating the memory owned by pointers
 * returned by functions. Typically pointers returned by *_create(...) functions
 * can be de-allocated by corresponding *_destroy(...) functions.
 *
 * A function that takes pointer arguments makes no assumptions on their
 * lifetime, unless its documentation says otherwise. Once the function returns
 * the user can safely de-allocate the passed in arguments.
 *
 * Const pointers represent views, and do not transfer ownership. Lifetime
 * guarantees of these objects are described in the respective documentation.
 * Ownership of these resources may be taken by copying. They are typically
 * used for iteration with minimal overhead and require some care by the
 * programmer that their lifetime is not extended beyond that of the original
 * object. The same applies to btck_StringView.
 *
 * Array lengths follow the pointer argument they describe.
 *
 * @section types Type conventions
 *
 * Fixed-width integer types (e.g. int32_t, uint32_t) are used for data values
 * such as heights. Plain int and unsigned int are used for boolean-like values
 * and flags.
 */

/**
 * A non-owning view of a string. The string is not required to be
 * null-terminated, so always use len to determine its length.
 */
typedef struct {
    const char* data;
    size_t len;
} btck_StringView;

/**
 * Opaque data structure for holding a transaction.
 */
typedef struct btck_Transaction btck_Transaction;

/**
 * Opaque data structure for holding a script pubkey.
 */
typedef struct btck_ScriptPubkey btck_ScriptPubkey;

/**
 * Opaque data structure for holding a transaction output.
 */
typedef struct btck_TransactionOutput btck_TransactionOutput;

/**
 * Opaque data structure for holding a logging connection.
 *
 * A new connection receives no log entries. It receives entries from the
 * operations of contexts created with it as their logger (see
 * @ref btck_context_options_set_logger), at or above its own minimum level (see
 * @ref btck_logging_set_min_level). It must outlive the context options and
 * contexts it is set on.
 *
 * Entries logged by code that doesn't run on behalf of a context, such as
 * some low-level utility code, are not delivered to any connection.
 */
typedef struct btck_LoggingConnection btck_LoggingConnection;

/**
 * Opaque data structure for holding the chain parameters.
 *
 * These are eventually placed into a kernel context through the kernel context
 * options. The parameters describe the properties of a chain, and may be
 * instantiated for either mainnet, testnet, signet, or regtest.
 */
typedef struct btck_ChainParameters btck_ChainParameters;

/**
 * Opaque data structure for holding options for creating a new kernel context.
 *
 * Once a kernel context has been created from these options, they may be
 * destroyed. The options hold the notification and validation interface
 * callbacks as well as the selected chain type until they are passed to the
 * context. If no options are configured, the context will be instantiated with
 * no callbacks and for mainnet. Their content and scope can be expanded over
 * time.
 */
typedef struct btck_ContextOptions btck_ContextOptions;

/**
 * Opaque data structure for holding a kernel context.
 *
 * The kernel context is used to initialize internal state and hold the chain
 * parameters and callbacks for handling error and validation events. Once
 * other validation objects are instantiated from it, the context is kept in
 * memory for the duration of their lifetimes.
 *
 * The processing of validation events is done through an internal task runner
 * owned by the context. It passes events through the registered validation
 * interface callbacks.
 *
 * A constructed context can be safely used from multiple threads.
 */
typedef struct btck_Context btck_Context;

/**
 * Opaque data structure for holding a block tree entry.
 *
 * This is a pointer to an element in the block index currently in memory of
 * the block manager. It is valid for the lifetime of the block manager of the
 * chainstate manager it was retrieved from, which can be longer than that of
 * the chainstate manager itself. The entry is part of a tree-like structure
 * that is maintained internally. Every entry, besides the genesis, points to a
 * single parent. Multiple entries may share a parent, thus forming a tree.
 * Each entry corresponds to a single block and may be used to retrieve its
 * data and validation status.
 */
typedef struct btck_BlockTreeEntry btck_BlockTreeEntry;

/**
 * Opaque data structure for holding options for creating a new block manager.
 */
typedef struct btck_BlockManagerOptions btck_BlockManagerOptions;

/**
 * Opaque data structure for holding a block manager, which stores blocks and
 * their spent outputs. It is passed to the chainstate manager that validates
 * blocks into it.
 */
typedef struct btck_BlockManager btck_BlockManager;

/**
 * Opaque data structure for holding options for creating a new chainstate
 * manager.
 *
 * The chainstate manager options are used to set some parameters for the
 * chainstate manager.
 */
typedef struct btck_ChainstateManagerOptions btck_ChainstateManagerOptions;

/**
 * Opaque data structure for holding a chainstate manager.
 *
 * The chainstate manager is the central object for doing validation tasks as
 * well as retrieving data from the chain. Internally it is a complex data
 * structure with diverse functionality.
 *
 * More ChainstateManager surface is added as engine jobs are needed by
 * external apps (not policy). See @ref btck_chainstate_manager_get_block_index_size.
 */
typedef struct btck_ChainstateManager btck_ChainstateManager;

/**
 * Opaque data structure for holding a block.
 */
typedef struct btck_Block btck_Block;

/**
 * Opaque data structure for holding the state of a block during validation.
 *
 * Contains information indicating whether validation was successful, and if not
 * which step during block validation failed.
 */
typedef struct btck_BlockValidationState btck_BlockValidationState;

/**
 * Opaque data structure for holding the Consensus Params.
 */
typedef struct btck_ConsensusParams btck_ConsensusParams;

/**
 * Opaque data structure for holding the currently known best-chain associated
 * with a chainstate.
 */
typedef struct btck_Chain btck_Chain;

/**
 * Opaque data structure for holding the state of a transaction during validation.
 *
 * Contains information indicating whether validation was successful, and if not
 * which step during transaction validation failed.
 */
typedef struct btck_TxValidationState btck_TxValidationState;

/**
 * Opaque data structure for holding a block's spent outputs.
 *
 * Contains all the previous outputs consumed by all transactions in a specific
 * block. Internally it holds a nested vector. The top level vector has an
 * entry for each transaction in a block (in order of the actual transactions
 * of the block and without the coinbase transaction). This is exposed through
 * @ref btck_TransactionSpentOutputs. Each btck_TransactionSpentOutputs is in
 * turn a vector of all the previous outputs of a transaction (in order of
 * their corresponding inputs).
 */
typedef struct btck_BlockSpentOutputs btck_BlockSpentOutputs;

/**
 * Opaque data structure for holding a transaction's spent outputs.
 *
 * Holds the coins consumed by a certain transaction. Retrieved through the
 * @ref btck_BlockSpentOutputs. The coins are in the same order as the
 * transaction's inputs consuming them.
 */
typedef struct btck_TransactionSpentOutputs btck_TransactionSpentOutputs;

/**
 * Opaque data structure for holding a coin.
 *
 * Holds information on the @ref btck_TransactionOutput held within,
 * including the height it was spent at and whether it is a coinbase output.
 */
typedef struct btck_Coin btck_Coin;

/**
 * Opaque in-memory UTXO container for validating a block without a full
 * chainstate UTXO set.
 *
 * Holds outpoint to coin pairs owned by the kernel. Pass to
 * @ref btck_chainstate_manager_validate_block. Validation layers a cache on
 * this map and does not mutate the container (the cache is discarded after a
 * check-only connect).
 */
typedef struct btck_CoinsDb btck_CoinsDb;

/**
 * Opaque data structure for holding a block hash.
 *
 * This is a type-safe identifier for a block.
 */
typedef struct btck_BlockHash btck_BlockHash;

/**
 * Opaque data structure for holding a transaction input.
 *
 * Holds information on the @ref btck_TransactionOutPoint, @ref btck_WitnessStack and script_sig held within.
 */
typedef struct btck_TransactionInput btck_TransactionInput;

/**
 * Opaque data structure for holding a witness stack.
 *
 * Holds a sequence of witness stack items.
 */
typedef struct btck_WitnessStack btck_WitnessStack;

/**
 * Opaque data structure for holding a transaction out point.
 *
 * Holds the txid and output index it is pointing to.
 */
typedef struct btck_TransactionOutPoint btck_TransactionOutPoint;

/**
 * Opaque data structure for holding precomputed transaction data.
 *
 * Reusable when verifying multiple inputs of the same transaction.
 * This avoids recomputing transaction hashes for each input.
 *
 * Required when verifying a taproot input.
 */
typedef struct btck_PrecomputedTransactionData btck_PrecomputedTransactionData;

/**
 * Opaque data structure for holding a btck_Txid.
 *
 * This is a type-safe identifier for a transaction.
 */
typedef struct btck_Txid btck_Txid;

/**
 * Opaque data structure for holding a btck_Wtxid.
 *
 * This is a type-safe identifier for a transaction that commits to witness data.
 */
typedef struct btck_Wtxid btck_Wtxid;

/**
 * Opaque data structure for holding a btck_BlockHeader.
 */
typedef struct btck_BlockHeader btck_BlockHeader;

/**
 * Opaque data structure for holding a btck_ScriptTraceFrame.
 */
typedef struct btck_ScriptTraceFrame btck_ScriptTraceFrame;

/**
 * Opaque data structure for holding a view to a stack used in script evaluation.
 */
typedef struct btck_ScriptEvalStack btck_ScriptEvalStack;

/**
 * Opaque data structure for holding a view to an item in the stack used in script evaluation.
 */
typedef struct btck_ScriptEvalStackItem btck_ScriptEvalStackItem;

/** Current sync state passed to tip changed callbacks. */
typedef uint8_t btck_SynchronizationState;
#define btck_SynchronizationState_INIT_REINDEX ((btck_SynchronizationState)(0))
#define btck_SynchronizationState_INIT_DOWNLOAD ((btck_SynchronizationState)(1))
#define btck_SynchronizationState_POST_INIT ((btck_SynchronizationState)(2))

/** Possible warning types issued by validation. */
typedef uint8_t btck_Warning;
#define btck_Warning_UNKNOWN_NEW_RULES_ACTIVATED ((btck_Warning)(0))
#define btck_Warning_LARGE_WORK_INVALID_CHAIN ((btck_Warning)(1))

/**
 * A collection of logging categories that may be encountered by kernel code.
 */
typedef uint8_t btck_LogCategory;
#define btck_LogCategory_NONE ((btck_LogCategory)(0)) //!< Not tied to a specific category, e.g. most INFO, WARNING and ERROR entries.
#define btck_LogCategory_BENCH ((btck_LogCategory)(1))
#define btck_LogCategory_BLOCKSTORAGE ((btck_LogCategory)(2))
#define btck_LogCategory_COINDB ((btck_LogCategory)(3))
#define btck_LogCategory_LEVELDB ((btck_LogCategory)(4))
#define btck_LogCategory_MEMPOOL ((btck_LogCategory)(5))
#define btck_LogCategory_PRUNE ((btck_LogCategory)(6))
#define btck_LogCategory_RAND ((btck_LogCategory)(7))
#define btck_LogCategory_REINDEX ((btck_LogCategory)(8))
#define btck_LogCategory_VALIDATION ((btck_LogCategory)(9))
#define btck_LogCategory_KERNEL ((btck_LogCategory)(10))
#define btck_LogCategory_TXPACKAGES ((btck_LogCategory)(11))
#define btck_LogCategory_LOCK ((btck_LogCategory)(12))
#define btck_LogCategory_UNKNOWN ((btck_LogCategory)(13)) //!< Catch-all for categories not (yet) exposed through this API.

/**
 * The severity of a log statement.
 */
typedef uint8_t btck_LogLevel;
#define btck_LogLevel_TRACE ((btck_LogLevel)(0))
#define btck_LogLevel_DEBUG ((btck_LogLevel)(1))
#define btck_LogLevel_INFO ((btck_LogLevel)(2))
#define btck_LogLevel_WARNING ((btck_LogLevel)(3))
#define btck_LogLevel_ERROR ((btck_LogLevel)(4))

/**
 * Opaque data structure for holding a log entry.
 *
 * A log entry is passed to the logging callback and is only valid for the
 * duration of the callback. Its fields are read with the btck_log_entry_get_*
 * functions. Strings returned by these functions are only valid for the
 * lifetime of the btck_LogEntry.
 */
typedef struct btck_LogEntry btck_LogEntry;

/**
 * Possible fatal error types issued by the kernel library. The numeric values
 * are part of the API: new errors are appended, never inserted, so that
 * existing values keep their meaning.
 */
typedef uint8_t btck_FatalError;
#define btck_FatalError_ACTIVATE_BEST_CHAINS_FAILED ((btck_FatalError)(0))
#define btck_FatalError_ASSUMEUTXO_DATA_NOT_FOUND ((btck_FatalError)(1))
#define btck_FatalError_BLOCK_DISCONNECT_FAILED ((btck_FatalError)(2))
#define btck_FatalError_BLOCK_FILE_CLOSE_FAILED ((btck_FatalError)(3))
#define btck_FatalError_BLOCK_READ_FAILED ((btck_FatalError)(4))
#define btck_FatalError_BLOCK_WRITE_FAILED ((btck_FatalError)(5))
#define btck_FatalError_CORRUPT_BLOCK_FOUND ((btck_FatalError)(6))
#define btck_FatalError_DISK_SPACE_TOO_LOW ((btck_FatalError)(7))
#define btck_FatalError_SNAPSHOT_CHAINSTATE_DIR_REMOVAL_FAILED ((btck_FatalError)(8))
#define btck_FatalError_SNAPSHOT_CHAINSTATE_RENAME_FAILED ((btck_FatalError)(9))
#define btck_FatalError_SNAPSHOT_VALIDATION_FAILED ((btck_FatalError)(10))
#define btck_FatalError_SYSTEM_ERROR_WHILE_FLUSHING ((btck_FatalError)(11))
#define btck_FatalError_SYSTEM_ERROR_WHILE_LOADING_EXTERNAL_BLOCK_FILE ((btck_FatalError)(12))
#define btck_FatalError_SYSTEM_ERROR_WHILE_SAVING_BLOCK ((btck_FatalError)(13))
#define btck_FatalError_UNDO_DATA_WRITE_FAILED ((btck_FatalError)(14))
#define btck_FatalError_UNDO_FILE_CLOSE_FAILED ((btck_FatalError)(15))

/**
 * Possible flush error types issued by the kernel library. As with
 * btck_FatalError, new errors are appended rather than inserted.
 */
typedef uint8_t btck_FlushError;
#define btck_FlushError_BLOCK_FILE_FLUSH_FAILED ((btck_FlushError)(0))
#define btck_FlushError_UNDO_FILE_FLUSH_FAILED ((btck_FlushError)(1))

/**
 * Opaque data structure for holding a header tip notification.
 *
 * Passed to the header tip callback and only valid for the duration of the
 * callback. Its fields are read with the btck_header_tip_get_* functions.
 */
typedef struct btck_HeaderTip btck_HeaderTip;

/**
 * Opaque data structure for holding a progress notification.
 *
 * Passed to the progress callback and only valid for the duration of the
 * callback. Its fields are read with the btck_progress_get_* functions.
 * Strings returned by these functions are only valid for the lifetime of the
 * btck_Progress.
 */
typedef struct btck_Progress btck_Progress;

/** Callback function types */

/**
 * Function signature for a logging callback. Receives kernel log entries at or
 * above the minimum level (see @ref btck_logging_set_min_level) while its
 * btck_LoggingConnection exists.
 *
 * The callback may be invoked from any thread, and from multiple threads at the
 * same time, so it must be thread-safe. Entries logged on different threads
 * have no global order. Destroying a btck_LoggingConnection waits for running
 * invocations of its callback on other threads to return.
 *
 * No logging lock is held while the callback runs, so besides calling the
 * btck_log_entry_get_* functions on @p entry, it may call kernel API functions,
 * including ones that log, and ones that create or destroy other kernel
 * objects and logging connections. Entries logged from inside the callback are
 * delivered to it recursively. The callback must not destroy its own
 * btck_LoggingConnection (this aborts), the connection of a callback it was
 * called from on the same thread (this hangs), or the object whose function
 * call logged the entry. Kernel code may hold internal locks such as cs_main
 * while it logs, so the callback should return quickly, and must not wait for
 * another thread that calls into the kernel or destroys a logging connection.
 *
 * @param[in] user_data User-defined opaque structure.
 * @param[in] entry     Log entry. Valid only for the duration of the callback.
 */
typedef void (*btck_LogCallback)(void* user_data, const btck_LogEntry* entry);

/**
 * Function signature for freeing user data.
 */
typedef void (*btck_DestroyCallback)(void* user_data);

/**
 * Function signatures for the kernel notifications.
 */
typedef void (*btck_NotifyBlockTip)(void* user_data, btck_SynchronizationState state, const btck_BlockTreeEntry* entry, double verification_progress);
typedef void (*btck_NotifyHeaderTip)(void* user_data, const btck_HeaderTip* header_tip);
typedef void (*btck_NotifyProgress)(void* user_data, const btck_Progress* progress);
typedef void (*btck_NotifyWarningSet)(void* user_data, btck_Warning warning, btck_StringView message);
typedef void (*btck_NotifyWarningUnset)(void* user_data, btck_Warning warning);
typedef void (*btck_NotifyFlushError)(void* user_data, btck_FlushError error);
typedef void (*btck_NotifyFatalError)(void* user_data, btck_FatalError error);

/**
 * Function signatures for the validation interface.
 */
typedef void (*btck_ValidationInterfaceBlockChecked)(void* user_data, btck_Block* block, const btck_BlockValidationState* state);
typedef void (*btck_ValidationInterfacePoWValidBlock)(void* user_data, btck_Block* block, const btck_BlockTreeEntry* entry);
typedef void (*btck_ValidationInterfaceBlockConnected)(void* user_data, btck_Block* block, const btck_BlockTreeEntry* entry);
typedef void (*btck_ValidationInterfaceBlockDisconnected)(void* user_data, btck_Block* block, const btck_BlockTreeEntry* entry);

/**
 * Function signature for serializing data.
 *
 * @param[in] bytes    The data to write. Can be null if size is 0.
 * @param[in] size     The number of bytes in the data.
 * @param[in] userdata Holds the user-defined opaque structure that was given
 *                     with the writer.
 * @return             0 on success.
 */
typedef int (*btck_WriteBytes)(const void* bytes, size_t size, void* userdata);

/**
 * Whether a validated data structure is valid, invalid, or an error was
 * encountered during processing.
 */
typedef uint8_t btck_ValidationMode;
#define btck_ValidationMode_VALID ((btck_ValidationMode)(0))
#define btck_ValidationMode_INVALID ((btck_ValidationMode)(1))
#define btck_ValidationMode_INTERNAL_ERROR ((btck_ValidationMode)(2))

/**
 * A granular "reason" why a block was invalid.
 */
typedef uint32_t btck_BlockValidationResult;
#define btck_BlockValidationResult_UNSET ((btck_BlockValidationResult)(0))           //!< initial value. Block has not yet been rejected
#define btck_BlockValidationResult_CONSENSUS ((btck_BlockValidationResult)(1))       //!< invalid by consensus rules (excluding any below reasons)
#define btck_BlockValidationResult_CACHED_INVALID ((btck_BlockValidationResult)(2))  //!< this block was cached as being invalid and we didn't store the reason why
#define btck_BlockValidationResult_INVALID_HEADER ((btck_BlockValidationResult)(3))  //!< invalid proof of work or time too old
#define btck_BlockValidationResult_MUTATED ((btck_BlockValidationResult)(4))         //!< the block's data didn't match the data committed to by the PoW
#define btck_BlockValidationResult_MISSING_PREV ((btck_BlockValidationResult)(5))    //!< We don't have the previous block the checked one is built on
#define btck_BlockValidationResult_INVALID_PREV ((btck_BlockValidationResult)(6))    //!< A block this one builds on is invalid
#define btck_BlockValidationResult_TIME_FUTURE ((btck_BlockValidationResult)(7))     //!< block timestamp was > 2 hours in the future (or our clock is bad)
#define btck_BlockValidationResult_HEADER_LOW_WORK ((btck_BlockValidationResult)(8)) //!< the block header may be on a too-little-work chain

/**
 * Indicates the reason why a transaction failed validation. The subset of
 * values reachable depends on which validation function was used.
 */
typedef uint32_t btck_TxValidationResult;
#define btck_TxValidationResult_UNSET               ((btck_TxValidationResult)(0))  //!< initial value. Tx has not yet been rejected
#define btck_TxValidationResult_CONSENSUS           ((btck_TxValidationResult)(1))  //!< invalid by consensus rules
#define btck_TxValidationResult_INPUTS_NOT_STANDARD ((btck_TxValidationResult)(2))  //!< inputs (covered by txid) failed policy rules
#define btck_TxValidationResult_NOT_STANDARD        ((btck_TxValidationResult)(3))  //!< otherwise didn't meet local policy rules
#define btck_TxValidationResult_MISSING_INPUTS      ((btck_TxValidationResult)(4))  //!< transaction was missing some of its inputs
#define btck_TxValidationResult_PREMATURE_SPEND     ((btck_TxValidationResult)(5))  //!< transaction spends a coinbase too early, or violates locktime/sequence locks
#define btck_TxValidationResult_WITNESS_MUTATED     ((btck_TxValidationResult)(6))  //!< witness may have been malleated or is prior to SegWit activation
#define btck_TxValidationResult_WITNESS_STRIPPED    ((btck_TxValidationResult)(7))  //!< transaction is missing a witness
#define btck_TxValidationResult_CONFLICT            ((btck_TxValidationResult)(8))  //!< tx already in mempool or conflicts with a tx in the chain
#define btck_TxValidationResult_MEMPOOL_POLICY      ((btck_TxValidationResult)(9))  //!< violated mempool's fee/size/descendant/RBF/etc limits
#define btck_TxValidationResult_NO_MEMPOOL          ((btck_TxValidationResult)(10)) //!< this node does not have a mempool so can't validate the transaction
#define btck_TxValidationResult_RECONSIDERABLE      ((btck_TxValidationResult)(11)) //!< fails some policy, but might be acceptable if submitted in a (different) package
#define btck_TxValidationResult_UNKNOWN             ((btck_TxValidationResult)(12)) //!< transaction was not validated because package failed

/**
 * Opaque data structure for holding the validation interface callbacks. Note
 * that these callbacks block any further validation execution when they are
 * called.
 *
 * Created with a user data pointer that is passed to every callback. Each
 * callback is registered with its own btck_validation_interface_callbacks_set_*
 * function, and unset callbacks are not called. New callbacks can be added
 * over time without breaking the ABI.
 *
 * If user_data_destroy is provided, the kernel calls it once the callbacks
 * object, every context options and context it was set on, and every object
 * keeping such a context alive, e.g. a chainstate manager, have been
 * destroyed. It runs on the thread that releases the last of them.
 */
typedef struct btck_ValidationInterfaceCallbacks btck_ValidationInterfaceCallbacks;

/**
 * Opaque data structure for holding the kernel notification callbacks.
 *
 * Created with a user data pointer that is passed to every callback. Each
 * callback is registered with its own
 * btck_notification_interface_callbacks_set_* function, and unset callbacks
 * are not called. New callbacks can be added over time without breaking the
 * ABI.
 *
 * If user_data_destroy is provided, the kernel calls it once the callbacks
 * object, every context options and context it was set on, and every object
 * keeping such a context alive, e.g. a chainstate manager, have been
 * destroyed. It runs on the thread that releases the last of them. If
 * user_data_destroy is NULL, it is the user's responsibility to
 * ensure that the user_data outlives the kernel objects. Notifications can
 * occur even as kernel objects are deleted, so care has to be taken to ensure
 * safe unwinding.
 */
typedef struct btck_NotificationInterfaceCallbacks btck_NotificationInterfaceCallbacks;

/**
 * A collection of status codes that may be issued by the script verify function.
 */
typedef uint8_t btck_ScriptVerifyStatus;
#define btck_ScriptVerifyStatus_OK ((btck_ScriptVerifyStatus)(0))
#define btck_ScriptVerifyStatus_ERROR_INVALID_FLAGS_COMBINATION ((btck_ScriptVerifyStatus)(1)) //!< The flags were combined in an invalid way.
#define btck_ScriptVerifyStatus_ERROR_SPENT_OUTPUTS_REQUIRED ((btck_ScriptVerifyStatus)(2))    //!< The taproot flag was set, so valid spent_outputs have to be provided.

/**
 * Script verification flags that may be composed with each other.
 */
typedef uint32_t btck_ScriptVerificationFlags;
#define btck_ScriptVerificationFlags_NONE ((btck_ScriptVerificationFlags)(0))
#define btck_ScriptVerificationFlags_P2SH ((btck_ScriptVerificationFlags)(1U << 0))                 //!< evaluate P2SH (BIP16) subscripts
#define btck_ScriptVerificationFlags_DERSIG ((btck_ScriptVerificationFlags)(1U << 2))               //!< enforce strict DER (BIP66) compliance
#define btck_ScriptVerificationFlags_NULLDUMMY ((btck_ScriptVerificationFlags)(1U << 4))            //!< enforce NULLDUMMY (BIP147)
#define btck_ScriptVerificationFlags_CHECKLOCKTIMEVERIFY ((btck_ScriptVerificationFlags)(1U << 9))  //!< enable CHECKLOCKTIMEVERIFY (BIP65)
#define btck_ScriptVerificationFlags_CHECKSEQUENCEVERIFY ((btck_ScriptVerificationFlags)(1U << 10)) //!< enable CHECKSEQUENCEVERIFY (BIP112)
#define btck_ScriptVerificationFlags_WITNESS ((btck_ScriptVerificationFlags)(1U << 11))             //!< enable WITNESS (BIP141)
#define btck_ScriptVerificationFlags_TAPROOT ((btck_ScriptVerificationFlags)(1U << 17))             //!< enable TAPROOT (BIPs 341 & 342)
#define btck_ScriptVerificationFlags_ALL ((btck_ScriptVerificationFlags)(btck_ScriptVerificationFlags_P2SH |                \
                                                                         btck_ScriptVerificationFlags_DERSIG |              \
                                                                         btck_ScriptVerificationFlags_NULLDUMMY |           \
                                                                         btck_ScriptVerificationFlags_CHECKLOCKTIMEVERIFY | \
                                                                         btck_ScriptVerificationFlags_CHECKSEQUENCEVERIFY | \
                                                                         btck_ScriptVerificationFlags_WITNESS |             \
                                                                         btck_ScriptVerificationFlags_TAPROOT))

typedef uint8_t btck_ChainType;
#define btck_ChainType_MAINNET ((btck_ChainType)(0))
#define btck_ChainType_TESTNET ((btck_ChainType)(1))
#define btck_ChainType_TESTNET_4 ((btck_ChainType)(2))
#define btck_ChainType_SIGNET ((btck_ChainType)(3))
#define btck_ChainType_REGTEST ((btck_ChainType)(4))

/**
 * A collection of status codes that may be issued by the prune function.
 */
typedef uint8_t btck_PruneStatus;
#define btck_PruneStatus_OK ((btck_PruneStatus)(0))
#define btck_PruneStatus_NEEDS_FLUSH ((btck_PruneStatus)(1)) //!< Blocks were kept because the chainstate was not flushed past them.

/** @name TxValidationState
 *  Introspection for transaction validation state.
 */
///@{

/**
 * Create a new btck_TxValidationState.
 */
BITCOINKERNEL_API btck_TxValidationState* BITCOINKERNEL_WARN_UNUSED_RESULT btck_tx_validation_state_create();

/**
 * Returns the validation mode from an opaque btck_TxValidationState pointer.
 */
BITCOINKERNEL_API btck_ValidationMode btck_tx_validation_state_get_validation_mode(
    const btck_TxValidationState* state) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Returns the validation result from an opaque btck_TxValidationState pointer.
 *
 * btck_transaction_check currently produces only btck_TxValidationResult_UNSET
 * for valid transactions and btck_TxValidationResult_CONSENSUS for invalid
 * ones. Other values remain exposed for forward compatibility with higher-level
 * validation entry points.
 */
BITCOINKERNEL_API btck_TxValidationResult btck_tx_validation_state_get_tx_validation_result(
    const btck_TxValidationState* state) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy the reject reason into a caller buffer.
 *
 * Writes a NUL-terminated string. If output is null, only reports the
 * required size, including the NUL, through written and returns 0.
 * If output is non-null and output_len is smaller than that size, writes
 * nothing, sets written to the required size, and returns -1.
 *
 * @param[out] output     Nullable destination.
 * @param[in] output_len  Size of output in bytes.
 * @param[out] written    Non-null. Required size including the NUL.
 * @return                0 on success, -1 if the buffer is too small.
 */
BITCOINKERNEL_API int btck_tx_validation_state_get_reject_reason(
    const btck_TxValidationState* state,
    char* output,
    size_t output_len,
    size_t* written) BITCOINKERNEL_ARG_NONNULL(1, 4);

/**
 * Destroy the btck_TxValidationState.
 */
BITCOINKERNEL_API void btck_tx_validation_state_destroy(btck_TxValidationState* state);

///@}

/** @name Transaction
 * Functions for working with transactions.
 */
///@{

/**
 * @brief Create a new transaction from the serialized data.
 *
 * @param[in] raw_transaction     Serialized transaction.
 * @param[in] raw_transaction_len Length of the serialized transaction.
 * @return                        The transaction, or null on error.
 */
BITCOINKERNEL_API btck_Transaction* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_create(
    const void* raw_transaction, size_t raw_transaction_len);

/**
 * @brief Copy a transaction. Transactions are reference counted, so this just
 * increments the reference count.
 *
 * @param[in] transaction Non-null.
 * @return                The copied transaction.
 */
BITCOINKERNEL_API btck_Transaction* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_copy(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the transaction through the passed in callback to bytes.
 * This is consensus serialization that is also used for the P2P network.
 *
 * @param[in] transaction Non-null.
 * @param[in] writer      Non-null, callback to a write bytes function.
 * @param[in] user_data   Holds a user-defined opaque structure that will be
 *                        passed back through the writer callback.
 * @return                0 on success.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_to_bytes(
    const btck_Transaction* transaction,
    btck_WriteBytes writer,
    void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Get the number of outputs of a transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The number of outputs.
 */
BITCOINKERNEL_API size_t btck_transaction_count_outputs(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction outputs at the provided index. The returned
 * transaction output is not owned and depends on the lifetime of the
 * transaction.
 *
 * @param[in] transaction  Non-null.
 * @param[in] output_index The index of the transaction output to be retrieved.
 * @return                 The transaction output
 */
BITCOINKERNEL_API const btck_TransactionOutput* btck_transaction_get_output_at(
    const btck_Transaction* transaction, size_t output_index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction input at the provided index. The returned
 * transaction input is not owned and depends on the lifetime of the
 * transaction.
 *
 * @param[in] transaction Non-null.
 * @param[in] input_index The index of the transaction input to be retrieved.
 * @return                 The transaction input
 */
BITCOINKERNEL_API const btck_TransactionInput* btck_transaction_get_input_at(
    const btck_Transaction* transaction, size_t input_index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the number of inputs of a transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The number of inputs.
 */
BITCOINKERNEL_API size_t btck_transaction_count_inputs(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get a transaction's version.
 *
 * @param[in] transaction Non-null.
 * @return                The version.
 */
BITCOINKERNEL_API uint32_t btck_transaction_get_version(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get a transaction's nLockTime value.
 *
 * @param[in] transaction Non-null.
 * @return                The nLockTime value.
 */
BITCOINKERNEL_API uint32_t btck_transaction_get_locktime(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the txid of a transaction. The returned txid is not owned and
 * depends on the lifetime of the transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The txid.
 */
BITCOINKERNEL_API const btck_Txid* btck_transaction_get_txid(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check whether a transaction has witness data.
 *
 * @param[in] transaction Non-null.
 * @return                1 if the transaction has witness data, 0 if not.
 */
BITCOINKERNEL_API int btck_transaction_has_witness(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the wtxid of a transaction. The returned wtxid is not owned and
 * depends on the lifetime of the transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The wtxid.
 */
BITCOINKERNEL_API const btck_Wtxid* btck_transaction_get_wtxid(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Run context-free consensus validation on a btck_Transaction.
 *
 * Performs basic structural consensus checks (consensus/tx_check::CheckTransaction)
 * without requiring blockchain state.
 *
 * @param[in]  tx               Non-null, the transaction to validate.
 * @param[out] validation_state Non-null, previously created with
 *                              btck_tx_validation_state_create.
 *                              Overwritten in-place with the validation
 *                              result.
 * @return                      1 if valid, 0 if invalid.
 * @note                        Only btck_TxValidationResult_UNSET and
 *                              btck_TxValidationResult_CONSENSUS are
 *                              reachable via this function.
 */
BITCOINKERNEL_API int btck_transaction_check(
    const btck_Transaction* tx,
    btck_TxValidationState* validation_state) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Check if this is a coinbase transaction.
 *
 * @param[in] transaction Non-null.
 * @return                1 if it is coinbase, 0 if it is not.
 */
BITCOINKERNEL_API int btck_transaction_is_coinbase(
    const btck_Transaction* transaction) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction.
 */
BITCOINKERNEL_API void btck_transaction_destroy(btck_Transaction* transaction);

///@}

/** @name PrecomputedTransactionData
 * Functions for working with precomputed transaction data.
 */
///@{

/**
 * @brief Create precomputed transaction data for script verification.
 *
 * @param[in] tx_to             Non-null.
 * @param[in] spent_outputs     Nullable for non-taproot verification. Points to an array of
 *                              outputs spent by the transaction.
 * @param[in] spent_outputs_len Length of the spent_outputs array.
 * @return                      The precomputed data, or null on error.
 */
BITCOINKERNEL_API btck_PrecomputedTransactionData* BITCOINKERNEL_WARN_UNUSED_RESULT btck_precomputed_transaction_data_create(
    const btck_Transaction* tx_to,
    const btck_TransactionOutput** spent_outputs, size_t spent_outputs_len) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy precomputed transaction data.
 *
 * @param[in] precomputed_txdata Non-null.
 * @return                       The copied precomputed transaction data.
 */
BITCOINKERNEL_API btck_PrecomputedTransactionData* BITCOINKERNEL_WARN_UNUSED_RESULT btck_precomputed_transaction_data_copy(
    const btck_PrecomputedTransactionData* precomputed_txdata) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the precomputed transaction data.
 */
BITCOINKERNEL_API void btck_precomputed_transaction_data_destroy(btck_PrecomputedTransactionData* precomputed_txdata);

///@}

/** @name ScriptPubkey
 * Functions for working with script pubkeys.
 */
///@{

/**
 * @brief Create a script pubkey from serialized data.
 * @param[in] script_pubkey     Serialized script pubkey.
 * @param[in] script_pubkey_len Length of the script pubkey data.
 * @return                      The script pubkey.
 */
BITCOINKERNEL_API btck_ScriptPubkey* BITCOINKERNEL_WARN_UNUSED_RESULT btck_script_pubkey_create(
    const void* script_pubkey, size_t script_pubkey_len);

/**
 * @brief Copy a script pubkey.
 *
 * @param[in] script_pubkey Non-null.
 * @return                  The copied script pubkey.
 */
BITCOINKERNEL_API btck_ScriptPubkey* BITCOINKERNEL_WARN_UNUSED_RESULT btck_script_pubkey_copy(
    const btck_ScriptPubkey* script_pubkey) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Verify if the input at input_index of tx_to spends the script pubkey
 * under the constraints specified by flags. If the
 * `btck_ScriptVerificationFlags_WITNESS` flag is set in the flags bitfield, the
 * amount parameter is used. If the taproot flag is set, the precomputed data
 * must contain the spent outputs.
 *
 * @param[in] script_pubkey      Non-null, script pubkey to be spent.
 * @param[in] amount             Amount of the script pubkey's associated output. May be zero if
 *                               the witness flag is not set.
 * @param[in] tx_to              Non-null, transaction spending the script_pubkey.
 * @param[in] precomputed_txdata Nullable if the taproot flag is not set. Otherwise, precomputed data
 *                               for tx_to with the spent outputs must be provided.
 * @param[in] input_index        Index of the input in tx_to spending the script_pubkey.
 * @param[in] flags              Bitfield of btck_ScriptVerificationFlags controlling validation constraints.
 * @param[out] status            Nullable, will be set to an error code if the operation fails, or OK otherwise.
 * @return                       1 if the script is valid, 0 otherwise.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_script_pubkey_verify(
    const btck_ScriptPubkey* script_pubkey,
    int64_t amount,
    const btck_Transaction* tx_to,
    const btck_PrecomputedTransactionData* precomputed_txdata,
    unsigned int input_index,
    btck_ScriptVerificationFlags flags,
    btck_ScriptVerifyStatus* status) BITCOINKERNEL_ARG_NONNULL(1, 3);

/**
 * @brief Serializes the script pubkey through the passed in callback to bytes.
 *
 * @param[in] script_pubkey Non-null.
 * @param[in] writer        Non-null, callback to a write bytes function.
 * @param[in] user_data     Holds a user-defined opaque structure that will be
 *                          passed back through the writer callback.
 * @return                  0 on success.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_script_pubkey_to_bytes(
    const btck_ScriptPubkey* script_pubkey,
    btck_WriteBytes writer,
    void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the script pubkey.
 */
BITCOINKERNEL_API void btck_script_pubkey_destroy(btck_ScriptPubkey* script_pubkey);

///@}

/** @name TransactionOutput
 * Functions for working with transaction outputs.
 */
///@{

/**
 * @brief Create a transaction output from a script pubkey and an amount.
 *
 * @param[in] script_pubkey Non-null.
 * @param[in] amount        The amount associated with the script pubkey for this output.
 * @return                  The transaction output.
 */
BITCOINKERNEL_API btck_TransactionOutput* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_output_create(
    const btck_ScriptPubkey* script_pubkey,
    int64_t amount) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the script pubkey of the output. The returned
 * script pubkey is not owned and depends on the lifetime of the
 * transaction output.
 *
 * @param[in] transaction_output Non-null.
 * @return                       The script pubkey.
 */
BITCOINKERNEL_API const btck_ScriptPubkey* btck_transaction_output_get_script_pubkey(
    const btck_TransactionOutput* transaction_output) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the amount in the output.
 *
 * @param[in] transaction_output Non-null.
 * @return                       The amount.
 */
BITCOINKERNEL_API int64_t btck_transaction_output_get_amount(
    const btck_TransactionOutput* transaction_output) BITCOINKERNEL_ARG_NONNULL(1);

/**
 *  @brief Copy a transaction output.
 *
 *  @param[in] transaction_output Non-null.
 *  @return                       The copied transaction output.
 */
BITCOINKERNEL_API btck_TransactionOutput* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_output_copy(
    const btck_TransactionOutput* transaction_output) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction output.
 */
BITCOINKERNEL_API void btck_transaction_output_destroy(btck_TransactionOutput* transaction_output);

///@}

/** @name Logging
 * Logging-related functions.
 */
///@{

/**
 * @brief Set the minimum log level of a logging connection. Entries below this
 * level are not delivered to the connection's callback. Defaults to Info.
 *
 * Only this connection is affected. Other connections keep their own levels.
 *
 * @param[in] logging_connection Non-null.
 * @param[in] level              Minimum log level.
 */
BITCOINKERNEL_API void btck_logging_set_min_level(
    btck_LoggingConnection* logging_connection,
    btck_LogLevel level) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Create a logging connection that delivers log entries through the
 * provided callback. The connection receives no entries until it is set as the
 * logger of a context with @ref btck_context_options_set_logger.
 *
 * @param[in] log_callback               Non-null, function through which log entries will be delivered.
 * @param[in] user_data                  Nullable, holds a user-defined opaque structure. Is passed back
 *                                       to the user through the callback. If the user_data_destroy_callback
 *                                       is also defined it is assumed that ownership of the user_data is passed
 *                                       to the created logging connection.
 * @param[in] user_data_destroy_callback Nullable, function for freeing the user data. Not called
 *                                       if user_data is null.
 * @return                               A new kernel logging connection, or null on error. On error,
 *                                       user_data_destroy_callback is invoked if both it and user_data
 *                                       are non-null.
 */
BITCOINKERNEL_API btck_LoggingConnection* BITCOINKERNEL_WARN_UNUSED_RESULT btck_logging_connection_create(
    btck_LogCallback log_callback,
    void* user_data,
    btck_DestroyCallback user_data_destroy_callback) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Stop logging and destroy the logging connection. Blocks until running
 * invocations of its callback on other threads return, then destroys the user
 * data.
 */
BITCOINKERNEL_API void btck_logging_connection_destroy(btck_LoggingConnection* logging_connection);

/**
 * @brief Get the message text from a btck_LogEntry. The message is not escaped,
 * so it may contain newlines and other control characters.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Message text
 */
BITCOINKERNEL_API btck_StringView btck_log_entry_get_message(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the name of the thread that produced the log message.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Thread name
 */
BITCOINKERNEL_API btck_StringView btck_log_entry_get_thread_name(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the wall-clock time when the entry was logged.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Nanoseconds since the Unix epoch
 */
BITCOINKERNEL_API int64_t btck_log_entry_get_timestamp_ns(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the mock time in effect when the entry was logged.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Seconds since the Unix epoch, or 0 if no mock time is set
 *                  (see btck_set_mock_time)
 */
BITCOINKERNEL_API int64_t btck_log_entry_get_mocktime_s(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the name of the source file that produced the log statement.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          File name
 */
BITCOINKERNEL_API btck_StringView btck_log_entry_get_file_name(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the name of the function that produced the log statement.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Function name
 */
BITCOINKERNEL_API btck_StringView btck_log_entry_get_function_name(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the line number of the source code that produced the log statement.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Line number
 */
BITCOINKERNEL_API uint32_t btck_log_entry_get_line(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the severity level of the log entry.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Log level
 */
BITCOINKERNEL_API btck_LogLevel btck_log_entry_get_level(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the category of the log entry.
 *
 * @param[in] entry Non-null btck_LogEntry
 * @return          Log category
 */
BITCOINKERNEL_API btck_LogCategory btck_log_entry_get_category(
    const btck_LogEntry* entry) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name HeaderTip
 * Functions for reading a header tip notification.
 */
///@{

/**
 * @brief Get the synchronization state when the header was added.
 *
 * @param[in] header_tip Non-null btck_HeaderTip
 * @return               Synchronization state
 */
BITCOINKERNEL_API btck_SynchronizationState btck_header_tip_get_state(
    const btck_HeaderTip* header_tip) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the height of the new best block header.
 *
 * @param[in] header_tip Non-null btck_HeaderTip
 * @return               Block height
 */
BITCOINKERNEL_API int64_t btck_header_tip_get_height(
    const btck_HeaderTip* header_tip) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the timestamp of the new best block header.
 *
 * @param[in] header_tip Non-null btck_HeaderTip
 * @return               Block header time, in seconds since the Unix epoch
 */
BITCOINKERNEL_API int64_t btck_header_tip_get_timestamp(
    const btck_HeaderTip* header_tip) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get whether the header was added during headers presync.
 *
 * @param[in] header_tip Non-null btck_HeaderTip
 * @return               1 if added during presync, 0 otherwise
 */
BITCOINKERNEL_API int btck_header_tip_get_presync(
    const btck_HeaderTip* header_tip) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name Progress
 * Functions for reading a progress notification.
 */
///@{

/**
 * @brief Get the title of the operation in progress.
 *
 * @param[in] progress Non-null btck_Progress
 * @return             Title
 */
BITCOINKERNEL_API btck_StringView btck_progress_get_title(
    const btck_Progress* progress) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get how far the operation has progressed.
 *
 * @param[in] progress Non-null btck_Progress
 * @return             Percentage of completion
 */
BITCOINKERNEL_API int btck_progress_get_percent(
    const btck_Progress* progress) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get whether the operation can be resumed if interrupted.
 *
 * @param[in] progress Non-null btck_Progress
 * @return             1 if resumable, 0 otherwise
 */
BITCOINKERNEL_API int btck_progress_get_resume_possible(
    const btck_Progress* progress) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name ChainParameters
 * Functions for working with chain parameters.
 */
///@{

/**
 * @brief Creates a chain parameters struct with default parameters based on the
 * passed in chain type, including that chain's standard AssumeUTXO snapshots.
 *
 * @param[in] chain_type Controls the chain parameters type created.
 * @return               An allocated chain parameters opaque struct.
 */
BITCOINKERNEL_API btck_ChainParameters* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chain_parameters_create(
    btck_ChainType chain_type);

/**
 * @brief Create a signet chain parameters struct with a user-provided
 * challenge.
 *
 * @param[in] challenge     The signet challenge value. Blocks must satisfy it in
 *                          order to be valid.
 * @param[in] challenge_len The length of the signet challenge.
 * @return                  An allocated chain parameters opaque struct.
 */
BITCOINKERNEL_API btck_ChainParameters* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chain_parameters_create_signet(
    const void* challenge, size_t challenge_len);

/**
 * Copy the chain parameters.
 */
BITCOINKERNEL_API btck_ChainParameters* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chain_parameters_copy(
    const btck_ChainParameters* chain_parameters) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get btck_ConsensusParams from btck_ChainParameters. The returned
 * btck_ConsensusParams pointer is valid only for the lifetime of the
 * btck_ChainParameters object and must not be destroyed by the caller.
 *
 * @param[in] chain_parameters  Non-null.
 * @return                      The btck_ConsensusParams.
 */
BITCOINKERNEL_API const btck_ConsensusParams* btck_chain_parameters_get_consensus_params(
    const btck_ChainParameters* chain_parameters) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the chain parameters.
 */
BITCOINKERNEL_API void btck_chain_parameters_destroy(btck_ChainParameters* chain_parameters);

///@}

/** @name NotificationInterfaceCallbacks
 * Functions for working with kernel notification callbacks.
 */
///@{

/**
 * @brief Create an empty set of notification callbacks. No callback is
 * registered until it is set.
 *
 * @param[in] user_data         Nullable, passed to every notification callback.
 * @param[in] user_data_destroy Nullable, frees user_data once it is no longer used.
 * @return                      The notification callbacks.
 */
BITCOINKERNEL_API btck_NotificationInterfaceCallbacks* BITCOINKERNEL_WARN_UNUSED_RESULT btck_notification_interface_callbacks_create(
    void* user_data,
    btck_DestroyCallback user_data_destroy);

/**
 * @brief Set the callback for when the chain's tip was updated to the provided
 * block entry.
 *
 * @param[in] callbacks Non-null.
 * @param[in] block_tip Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_block_tip(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyBlockTip block_tip) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for when a new best block header was added.
 *
 * @param[in] callbacks  Non-null.
 * @param[in] header_tip Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_header_tip(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyHeaderTip header_tip) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback that reports on current block synchronization
 * progress.
 *
 * @param[in] callbacks Non-null.
 * @param[in] progress  Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_progress(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyProgress progress) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for a warning issued by the kernel library during
 * validation.
 *
 * @param[in] callbacks   Non-null.
 * @param[in] warning_set Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_warning_set(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyWarningSet warning_set) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for when a previous condition leading to the
 * issuance of a warning is no longer given.
 *
 * @param[in] callbacks     Non-null.
 * @param[in] warning_unset Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_warning_unset(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyWarningUnset warning_unset) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for an error encountered when flushing data to disk.
 *
 * @param[in] callbacks   Non-null.
 * @param[in] flush_error Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_flush_error(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyFlushError flush_error) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for an unrecoverable system error encountered by the
 * library.
 *
 * @param[in] callbacks   Non-null.
 * @param[in] fatal_error Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_set_fatal_error(
    btck_NotificationInterfaceCallbacks* callbacks,
    btck_NotifyFatalError fatal_error) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the notification callbacks. Context options and contexts they were
 * set on keep working.
 */
BITCOINKERNEL_API void btck_notification_interface_callbacks_destroy(btck_NotificationInterfaceCallbacks* callbacks);

///@}

/** @name ValidationInterfaceCallbacks
 * Functions for working with validation interface callbacks.
 */
///@{

/**
 * @brief Create an empty set of validation interface callbacks. No callback is
 * registered until it is set.
 *
 * @param[in] user_data         Nullable, passed to every validation interface callback.
 * @param[in] user_data_destroy Nullable, frees user_data once it is no longer used.
 * @return                      The validation interface callbacks.
 */
BITCOINKERNEL_API btck_ValidationInterfaceCallbacks* BITCOINKERNEL_WARN_UNUSED_RESULT btck_validation_interface_callbacks_create(
    void* user_data,
    btck_DestroyCallback user_data_destroy);

/**
 * @brief Set the callback for when a new block has been fully validated. It
 * receives the result of its validation.
 *
 * @param[in] callbacks     Non-null.
 * @param[in] block_checked Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_validation_interface_callbacks_set_block_checked(
    btck_ValidationInterfaceCallbacks* callbacks,
    btck_ValidationInterfaceBlockChecked block_checked) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for when a new block extends the header chain and
 * has a valid transaction and segwit merkle root.
 *
 * @param[in] callbacks       Non-null.
 * @param[in] pow_valid_block Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_validation_interface_callbacks_set_pow_valid_block(
    btck_ValidationInterfaceCallbacks* callbacks,
    btck_ValidationInterfacePoWValidBlock pow_valid_block) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for when a block is valid and has now been connected
 * to the best chain.
 *
 * @param[in] callbacks       Non-null.
 * @param[in] block_connected Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_validation_interface_callbacks_set_block_connected(
    btck_ValidationInterfaceCallbacks* callbacks,
    btck_ValidationInterfaceBlockConnected block_connected) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the callback for when a block has been removed from the best chain
 * during a re-org.
 *
 * @param[in] callbacks          Non-null.
 * @param[in] block_disconnected Nullable, unsets the callback if null.
 */
BITCOINKERNEL_API void btck_validation_interface_callbacks_set_block_disconnected(
    btck_ValidationInterfaceCallbacks* callbacks,
    btck_ValidationInterfaceBlockDisconnected block_disconnected) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the validation interface callbacks. Context options and contexts
 * they were set on keep working.
 */
BITCOINKERNEL_API void btck_validation_interface_callbacks_destroy(btck_ValidationInterfaceCallbacks* callbacks);

///@}

/** @name ContextOptions
 * Functions for working with context options.
 */
///@{

/**
 * Creates an empty context options.
 */
BITCOINKERNEL_API btck_ContextOptions* BITCOINKERNEL_WARN_UNUSED_RESULT btck_context_options_create();

/**
 * @brief Sets the chain params for the context options. The context created
 * with the options will be configured for these chain parameters.
 *
 * @param[in] context_options  Non-null, previously created by @ref btck_context_options_create.
 * @param[in] chain_parameters Is set to the context options.
 */
BITCOINKERNEL_API void btck_context_options_set_chainparams(
    btck_ContextOptions* context_options,
    const btck_ChainParameters* chain_parameters) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Set the logging connection for the context options. Log entries from
 * operations of the context created with the options are delivered to this
 * connection. Without a logging connection, the context's log entries are not
 * delivered to any connection.
 *
 * The logging connection must outlive the context options and every context
 * created with them. A context also stays alive while chainstate managers
 * created from it exist, so destroy those first. Destroying a logging
 * connection while a context created with it still exists aborts the program.
 *
 * @param[in] context_options    Non-null, previously created by @ref btck_context_options_create.
 * @param[in] logging_connection Non-null, must outlive the context options and contexts created with them.
 */
BITCOINKERNEL_API void btck_context_options_set_logger(
    btck_ContextOptions* context_options,
    btck_LoggingConnection* logging_connection) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Set the kernel notifications for the context options. The context
 * created with the options will be configured with these notifications. The
 * callbacks are copied, so later changes to @p notifications do not affect the
 * context options, and @p notifications may be destroyed afterwards.
 *
 * @param[in] context_options Non-null, previously created by @ref btck_context_options_create.
 * @param[in] notifications   Non-null, created by @ref btck_notification_interface_callbacks_create.
 */
BITCOINKERNEL_API void btck_context_options_set_notifications(
    btck_ContextOptions* context_options,
    const btck_NotificationInterfaceCallbacks* notifications) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Set the validation interface callbacks for the context options. The
 * context created with the options will be configured for these validation
 * interface callbacks. The callbacks will then be triggered from validation
 * events issued by the chainstate manager created from the same context. The
 * callbacks are copied, so later changes to @p validation_interface_callbacks
 * do not affect the context options, and it may be destroyed afterwards.
 *
 * @param[in] context_options                Non-null, previously created with btck_context_options_create.
 * @param[in] validation_interface_callbacks Non-null, created by @ref btck_validation_interface_callbacks_create.
 */
BITCOINKERNEL_API void btck_context_options_set_validation_interface(
    btck_ContextOptions* context_options,
    const btck_ValidationInterfaceCallbacks* validation_interface_callbacks) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the context options.
 */
BITCOINKERNEL_API void btck_context_options_destroy(btck_ContextOptions* context_options);

///@}

/** @name Context
 * Functions for working with contexts.
 */
///@{

/**
 * @brief Create a new kernel context. If the options have not been previously
 * set, their corresponding fields will be initialized to default values; the
 * context will assume mainnet chain parameters and won't attempt to call the
 * kernel notification callbacks.
 *
 * @param[in] context_options Nullable, created by @ref btck_context_options_create.
 * @return                    The allocated context, or null on error.
 */
BITCOINKERNEL_API btck_Context* BITCOINKERNEL_WARN_UNUSED_RESULT btck_context_create(
    const btck_ContextOptions* context_options);

/**
 * Copy the context.
 */
BITCOINKERNEL_API btck_Context* BITCOINKERNEL_WARN_UNUSED_RESULT btck_context_copy(
    const btck_Context* context) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Interrupt can be used to halt long-running validation functions like
 * when reindexing, importing or processing blocks.
 *
 * @param[in] context  Non-null.
 * @return             0 if the interrupt was successful, non-zero otherwise.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_context_interrupt(
    btck_Context* context) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the context.
 */
BITCOINKERNEL_API void btck_context_destroy(btck_Context* context);

///@}

/** @name BlockTreeEntry
 * Functions for working with block tree entries.
 */
///@{

/**
 * @brief Returns the previous block tree entry in the tree, or null if the current
 * block tree entry is the genesis block.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The previous block tree entry, or null on error or if the current block tree entry is the genesis block.
 */
BITCOINKERNEL_API const btck_BlockTreeEntry* btck_block_tree_entry_get_previous(
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the btck_BlockHeader associated with this entry.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     btck_BlockHeader.
 */
BITCOINKERNEL_API btck_BlockHeader* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_tree_entry_get_block_header(
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the height of a certain block tree entry.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The block height.
 */
BITCOINKERNEL_API int32_t btck_block_tree_entry_get_height(
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the block hash associated with a block tree entry.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The block hash.
 */
BITCOINKERNEL_API const btck_BlockHash* btck_block_tree_entry_get_block_hash(
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two block tree entries are equal. Two block tree entries are equal when they
 * point to the same block.
 *
 * @param[in] entry1 Non-null.
 * @param[in] entry2 Non-null.
 * @return           1 if the block tree entries are equal, 0 otherwise.
 */
BITCOINKERNEL_API int btck_block_tree_entry_equals(
    const btck_BlockTreeEntry* entry1, const btck_BlockTreeEntry* entry2) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Return the ancestor of a btck_BlockTreeEntry at the given height.
 *
 * @param[in] block_tree_entry Non-null.
 * @param[in] height           The height of the requested ancestor.
 * @return                     The ancestor at the given height.
 */
BITCOINKERNEL_API const btck_BlockTreeEntry* btck_block_tree_entry_get_ancestor(
    const btck_BlockTreeEntry* block_tree_entry,
    int32_t height) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name BlockManagerOptions
 * Functions for working with block manager options.
 */
///@{

/**
 * @brief Create options for the block manager.
 *
 * @param[in] context          Non-null, the created options and through it the block manager will
 *                             associate with this kernel context for the duration of their lifetimes.
 * @param[in] data_directory   Path string of the directory containing the block tree database in
 *                             blocks/index. If the directory does not exist yet, it will be created.
 * @param[in] blocks_directory Path string of the directory containing the block data. If the directory
 *                             does not exist yet, it will be created.
 * @return                     The allocated block manager options, or null on error (e.g. if a path is invalid).
 */
BITCOINKERNEL_API btck_BlockManagerOptions* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_manager_options_create(
    const btck_Context* context,
    const char* data_directory,
    size_t data_directory_len,
    const char* blocks_directory,
    size_t blocks_directory_len) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Open the block tree without taking its writer lock.
 *
 * Writes, wipes, and migration are refused. The option cannot be combined with
 * a wipe.
 *
 * @param[in] block_manager_options Non-null.
 * @param[in] read_only             1 to open read-only, 0 to open for write.
 * @return                          0 if the set was successful, non-zero if it conflicts.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_manager_options_set_read_only(
    btck_BlockManagerOptions* block_manager_options,
    int read_only) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets wipe block tree db in the options. The block tree db is wiped
 * when the block manager is created. The chainstate manager the block manager
 * is passed to then wipes its chainstate db too, and calling
 * @ref btck_chainstate_manager_import_blocks on it triggers a full reindex.
 *
 * @param[in] block_manager_options Non-null, created by @ref btck_block_manager_options_create.
 * @param[in] wipe_block_tree_db    Set wipe block tree db.
 */
BITCOINKERNEL_API void btck_block_manager_options_update_wipe_block_tree_db(
    btck_BlockManagerOptions* block_manager_options,
    int wipe_block_tree_db) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets pruning in the options. Blocks are then deleted by
 * @ref btck_block_manager_prune_up_to_height and
 * @ref btck_block_manager_prune_to_target. A pruned data directory only opens
 * with pruning set.
 *
 * @param[in] block_manager_options Non-null, created by @ref btck_block_manager_options_create.
 * @param[in] prune                 Set pruning.
 */
BITCOINKERNEL_API void btck_block_manager_options_update_prune(
    btck_BlockManagerOptions* block_manager_options,
    int prune) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the block manager options.
 */
BITCOINKERNEL_API void btck_block_manager_options_destroy(btck_BlockManagerOptions* block_manager_options);

///@}

/** @name BlockManager
 * Functions for block storage.
 */
///@{

/**
 * @brief Create a block manager, which opens the block tree database. Pass it
 * to @ref btck_chainstate_manager_create to load its block index.
 *
 * @param[in] block_manager_options Non-null, created by @ref btck_block_manager_options_create.
 * @return                          The allocated block manager, or null on error.
 */
BITCOINKERNEL_API btck_BlockManager* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_manager_create(
    const btck_BlockManagerOptions* block_manager_options) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the block manager. A chainstate manager created with it keeps using
 * it until that chainstate manager is destroyed too.
 */
BITCOINKERNEL_API void btck_block_manager_destroy(btck_BlockManager* block_manager);

/**
 * @brief Delete the blocks and spent outputs up to and including a height,
 * except the 288 most recent and those above the chainstate last flushed to
 * disk, which it may still need after an unclean shutdown. Files are deleted
 * whole and prune locks apply, so some blocks at or below the height may be
 * kept. Heights below 1 delete nothing. The chainstate manager created with
 * this block manager decides what may be deleted, so pruning fails without
 * one. If writing fails, the selected blocks can no longer be read and their
 * files are deleted the next time the chainstate is flushed, as it is when
 * the chainstate manager is destroyed.
 *
 * @param[in] block_manager Non-null.
 * @param[in] height        The highest height to delete.
 * @param[out] status       Nullable, set to btck_PruneStatus_NEEDS_FLUSH if blocks were kept
 *                          because the chainstate was not flushed past them, or
 *                          btck_PruneStatus_OK otherwise. After @ref btck_chainstate_manager_flush,
 *                          pruning again may delete them.
 * @return                  0 on success, non-zero if pruning is not enabled, no
 *                          chainstate manager uses the block manager, or
 *                          writing to disk failed.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_manager_prune_up_to_height(
    btck_BlockManager* block_manager,
    int32_t height,
    btck_PruneStatus* status) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Delete the oldest blocks and spent outputs until their usage on disk
 * is below a target, with room for the next block file allocation. It keeps
 * the same blocks as @ref btck_block_manager_prune_up_to_height, so usage can
 * be above the target afterwards, and handles a failed write the same way.
 * The target has no minimum, and pruning does not wait for the chain to reach
 * a minimum height.
 *
 * @param[in] block_manager Non-null.
 * @param[in] target_bytes  The target for blocks and spent outputs on disk, in bytes.
 * @param[out] status       Nullable, set to btck_PruneStatus_NEEDS_FLUSH if usage with that room
 *                          is not below the target and blocks were kept because the chainstate
 *                          was not flushed past them, or btck_PruneStatus_OK otherwise. After
 *                          @ref btck_chainstate_manager_flush, pruning again may delete them.
 * @return                  0 on success, non-zero if pruning is not enabled, no
 *                          chainstate manager uses the block manager, or
 *                          writing to disk failed.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_manager_prune_to_target(
    btck_BlockManager* block_manager,
    uint64_t target_bytes,
    btck_PruneStatus* status) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Keep the blocks and spent outputs at and above a height from being
 * pruned until the lock is updated or deleted. Locks are not saved across
 * restarts, so set them again before pruning.
 *
 * @param[in] block_manager Non-null.
 * @param[in] name          Identifies the lock. Can be null if name_len is 0.
 * @param[in] name_len      Length of name.
 * @param[in] height        The lowest height to keep. Must not be negative.
 */
BITCOINKERNEL_API void btck_block_manager_update_prune_lock(
    btck_BlockManager* block_manager,
    const char* name, size_t name_len,
    int32_t height) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Delete a lock set with @ref btck_block_manager_update_prune_lock.
 *
 * @param[in] block_manager Non-null.
 * @param[in] name          Identifies the lock. Can be null if name_len is 0.
 * @param[in] name_len      Length of name.
 * @return                  1 if the lock existed, 0 otherwise.
 */
BITCOINKERNEL_API int btck_block_manager_delete_prune_lock(
    btck_BlockManager* block_manager,
    const char* name, size_t name_len) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name ChainstateManagerOptions
 * Functions for working with chainstate manager options.
 */
///@{

/**
 * @brief Create options for the chainstate manager.
 *
 * @param[in] context        Non-null, the created options and through it the chainstate manager will
 *                           associate with this kernel context for the duration of their lifetimes.
 * @param[in] data_directory Path string of the directory containing the chainstate data. If the directory
 *                           does not exist yet, it will be created.
 * @return                   The allocated chainstate manager options, or null on error (e.g. if a path is invalid).
 */
BITCOINKERNEL_API btck_ChainstateManagerOptions* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_options_create(
    const btck_Context* context,
    const char* data_directory,
    size_t data_directory_len) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the number of available worker threads used during validation.
 *
 * @param[in] chainstate_manager_options Non-null, options to be set.
 * @param[in] worker_threads             The number of worker threads that should be spawned in the thread pool
 *                                       used for validation. When set to 0 no parallel verification is done.
 *                                       The value range is clamped internally between 0 and 15.
 */
BITCOINKERNEL_API void btck_chainstate_manager_options_set_worker_threads_num(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    int worker_threads) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the total database cache used by the chainstate manager.
 *
 * The total cache is split internally between the chainstate database and
 * in-memory coins cache. If this function is not called, the total cache
 * defaults to 450 MiB.
 *
 * @param[in] chainstate_manager_options Non-null, options to be set.
 * @param[in] database_cache_bytes       The total database cache size in bytes. Values below 4 MiB are rejected.
 *                                       On 32-bit systems, values above 1 GiB are also rejected.
 * @return                               0 if the set was successful, non-zero if the set failed.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_options_set_database_cache_bytes(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    uint64_t database_cache_bytes) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets wipe chainstate db in the options. In combination with calling
 * @ref btck_chainstate_manager_import_blocks this triggers a reindex of the
 * chainstate database. If the block manager wipes its block tree db, the
 * chainstate db is wiped regardless, see
 * @ref btck_block_manager_options_update_wipe_block_tree_db.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref btck_chainstate_manager_options_create.
 * @param[in] wipe_chainstate_db         Set wipe chainstate db.
 * @note                                 When a wipe is set, the caller must invoke @ref btck_chainstate_manager_import_blocks
 *                                       on the resulting chainstate manager before using it for anything else.
 */
BITCOINKERNEL_API void btck_chainstate_manager_options_update_wipe_chainstate_db(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    int wipe_chainstate_db) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Open the coins store without taking its writer lock.
 *
 * Writes, wipes, and genesis creation are refused. The option cannot be
 * combined with a wipe or an in-memory coins database. A read-only block
 * manager also forces chainstate load options to read-only.
 *
 * @param[in] chainstate_manager_options Non-null.
 * @param[in] read_only                  1 to open read-only, 0 to open for write.
 * @return                               0 if the set was successful, non-zero if it conflicts.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_options_set_read_only(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    int read_only) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets chainstate db in memory in the options.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref btck_chainstate_manager_options_create.
 * @param[in] chainstate_db_in_memory    Set chainstate db in memory.
 */
BITCOINKERNEL_API void btck_chainstate_manager_options_update_chainstate_db_in_memory(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    int chainstate_db_in_memory) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets the assumevalid hash in the options. Assumevalid skips
 * verification of a block's transaction's scripts up to a target block. If
 * this option is not set, assumevalid is off. The library does not apply a
 * built-in block hash. If the block hash is null, assumevalid is disabled.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref btck_chainstate_maanger_options_create.
 * @param[in] assumed_valid_block_hash  Nullable, the block hash of the block marking the assume valid point.
 */
BITCOINKERNEL_API void btck_chainstate_manager_options_set_assumevalid_block(
    btck_ChainstateManagerOptions* chainstate_manager_options,
    const btck_BlockHash* assumed_valid_block_hash) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the chainstate manager options.
 */
BITCOINKERNEL_API void btck_chainstate_manager_options_destroy(btck_ChainstateManagerOptions* chainstate_manager_options);

///@}

/** @name ChainstateManager
 * Functions for chainstate management.
 */
///@{

/**
 * @brief Create a chainstate manager. This is the main object for many
 * validation tasks as well as for retrieving data from the chain and
 * interacting with its chainstate and indexes.
 *
 * The chainstate manager loads the block index into the block manager and
 * keeps the block manager until it is destroyed itself, so the block manager
 * may be destroyed first. The block manager must use the same context as the
 * options. If it does, it can only be passed to one chainstate manager, even
 * if creating that chainstate manager fails.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref btck_chainstate_manager_options_create.
 * @param[in] block_manager              Non-null, created by @ref btck_block_manager_create.
 * @return                               The allocated chainstate manager, or null on error.
 */
BITCOINKERNEL_API btck_ChainstateManager* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_create(
    const btck_ChainstateManagerOptions* chainstate_manager_options,
    btck_BlockManager* block_manager) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Get the btck_BlockTreeEntry whose associated btck_BlockHeader has the most
 * known cumulative proof of work.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       The btck_BlockTreeEntry, or null if no block headers have been loaded.
 */
BITCOINKERNEL_API const btck_BlockTreeEntry* btck_chainstate_manager_get_best_entry(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Number of block-index entries currently held by the chainstate manager.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       Count of in-memory block tree entries.
 */
BITCOINKERNEL_API size_t btck_chainstate_manager_get_block_index_size(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Height of the active chain tip.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       Tip height, or -1 if the active chain has no tip.
 */
BITCOINKERNEL_API int32_t btck_chainstate_manager_get_tip_height(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Block hash of the active chain tip.
 *
 * The returned hash is owned by the caller and must be destroyed with
 * @ref btck_block_hash_destroy.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       Owned tip hash, or null if the active chain has no tip.
 */
BITCOINKERNEL_API btck_BlockHash* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_get_tip_block_hash(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Whether the chainstate manager is in initial block download.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       Non-zero if IBD is ongoing, zero otherwise.
 */
BITCOINKERNEL_API int btck_chainstate_manager_is_initial_block_download(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Accept a block header into the header index (no UTXO write).
 *
 * Time-sensitive checks (e.g. the future-time check) use the chainstate
 * manager's current time, which can be overridden via
 * @ref btck_chainstate_manager_set_clock_time.
 *
 * @param[in] chainstate_manager        Non-null.
 * @param[in] header                    Non-null btck_BlockHeader to be validated.
 * @return                              The btck_BlockValidationState containing validation result, or null on error.
 */
BITCOINKERNEL_API btck_BlockValidationState* BITCOINKERNEL_WARN_UNUSED_RESULT btck_accept_header(
    btck_ChainstateManager* chainstate_manager,
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1, 2);

/** Transitional alias while MAJOR=0; prefer @ref btck_accept_header. */
#define btck_chainstate_manager_process_block_header btck_accept_header

/**
 * @brief Reset the in-memory block index to genesis-only.
 *
 * Tip-door helper for reusing one chainstate manager across many
 * @ref btck_accept_header calls without destroying it. Refuses when the
 * active tip is not genesis, when more than one chainstate is loaded, or
 * when a non-genesis index has block body data.
 *
 * Does not wipe the on-disk block tree. After @ref btck_chainstate_manager_flush
 * of accepted headers, wipe or replace the datadir before recreating a
 * manager on the same paths.
 *
 * Also clears the clock override set by
 * @ref btck_chainstate_manager_set_clock_time.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       0 on success, non-zero if preconditions fail.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_reset_block_index(
    btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Validate the passed in block.
 *
 * This validates the block against coins in a @ref btck_CoinsDb without
 * requiring a full UTXO set or mutating the chainstate. The supplied coins
 * must be unspent. Coins created and consumed within the same block are
 * ignored. BIP-30 violating transactions cannot be detected through this
 * function. The coins database is not mutated.
 *
 * @param[in] chainstate_manager      Non-null.
 * @param[in] block                   Non-null.
 * @param[in] block_tree_entry        Non-null. The entry must be associated with the block.
 * @param[in] coins_db                Non-null. Kernel-owned coins used for spends in this block.
 * @param[out] block_validation_state The result of the block validation.
 * @return                            0 if the block is valid.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_validate_block(
    btck_ChainstateManager* chainstate_manager,
    const btck_Block* block,
    const btck_BlockTreeEntry* block_tree_entry,
    const btck_CoinsDb* coins_db,
    btck_BlockValidationState* block_validation_state) BITCOINKERNEL_ARG_NONNULL(1, 2, 3, 4, 5);

/**
 * @brief Override the current time used by this chainstate manager.
 *
 * Affects all time-sensitive operations scoped to this chainstate manager:
 * the block header future-time check, the IBD latch (IsTipRecent), header
 * sync progress estimates, and the verification progress value passed to
 * block tip callbacks.
 *
 * @param[in] chainstate_manager  Non-null.
 * @param[in] now_seconds         Unix epoch seconds in the range
 *                                [1, 4294967295], or 0 to restore the
 *                                system clock. The upper bound matches the
 *                                maximum value of a block header timestamp.
 * @return                        0 on success, non-zero if now_seconds is
 *                                negative or exceeds 4294967295.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_set_clock_time(
    btck_ChainstateManager* chainstate_manager,
    int64_t now_seconds) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Triggers the start of a reindex if the wipe options were previously
 * set for the chainstate manager. Can also import an array of existing block
 * files selected by the user.
 *
 * Do not call this while another btck_chainstate_manager_import_blocks call
 * on the same chainstate manager is in progress. The process aborts when this
 * is detected.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_file_paths   Nullable, array of block file paths. Entries with
 *                               a null data pointer are skipped. Must be non-null
 *                               when block_file_paths_len is non-zero.
 * @param[in] block_file_paths_len Length of the block_file_paths array.
 * @return                       0 if the import blocks call was completed successfully, non-zero otherwise.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_import_blocks(
    btck_ChainstateManager* chainstate_manager,
    const btck_StringView* block_file_paths,
    size_t block_file_paths_len) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Process a new block: checks, disk store, tip extension and UTXO write (or reject).
 *
 * First checks the block, and if these passed, saves it to disk. It then
 * validates the block against the utxo set. If it is valid, the chain is
 * extended with it. The return value is not indicative of the block's
 * validity. Detailed information on the validity of the block can be
 * retrieved by registering the `block_checked` callback in the validation
 * interface.
 *
 * Time-sensitive checks (e.g. the future-time check) and the IBD latch use
 * the chainstate manager's current time, which can be overridden
 * via @ref btck_chainstate_manager_set_clock_time.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block              Non-null, block to be validated.
 *
 * @param[out] new_block         Nullable, will be set to 1 if this block was not processed before. Note that this means it
 *                               might also not be 1 if processing was attempted before, but the block was found invalid
 *                               before its data was persisted.
 * @return                       0 if processing the block was successful. Will also return 0 for valid, but duplicate blocks.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_process_new_block(
    btck_ChainstateManager* chainstate_manager,
    const btck_Block* block,
    int* new_block) BITCOINKERNEL_ARG_NONNULL(1, 2, 3);

/** Transitional alias while MAJOR=0; prefer @ref btck_process_new_block. */
#define btck_chainstate_manager_process_block btck_process_new_block

/**
 * @brief Check one transaction at the active chainstate tip (no UTXO write).
 *
 * Runs the consensus checks a non-coinbase transaction must pass to be mined
 * on top of the current tip. Context-free structure, finality, input
 * availability, BIP68 sequence locks, input amounts, and input scripts. Does
 * not submit the transaction to a mempool and does not update the UTXO set.
 * Script flags are the flags of the current tip.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] tx                 Non-null.
 * @param[in,out] validation_state Non-null. Overwritten in place.
 * @return                       1 if the transaction is consensus-valid for
 *                               the next block, 0 if it is not.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_check_tx_at_tip(
    btck_ChainstateManager* chainstate_manager,
    const btck_Transaction* tx,
    btck_TxValidationState* validation_state) BITCOINKERNEL_ARG_NONNULL(1, 2, 3);

/** Transitional alias while MAJOR=0; prefer @ref btck_check_tx_at_tip. */
#define btck_chainstate_manager_check_tx btck_check_tx_at_tip

/**
 * @brief Returns the best known currently active chain. Its lifetime is
 * dependent on the chainstate manager. It can be thought of as a view on a
 * vector of block tree entries that form the best chain. The returned chain
 * reference always points to the currently active best chain. However, state
 * transitions within the chainstate manager (e.g., processing blocks) will
 * update the chain's contents. Data retrieved from this chain is only
 * consistent up to the point when new data is processed in the chainstate
 * manager. It is the user's responsibility to guard against these
 * inconsistencies.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       The chain.
 */
BITCOINKERNEL_API const btck_Chain* btck_chainstate_manager_get_active_chain(
    const btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Retrieve a block tree entry by its block hash.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_hash         Non-null.
 * @return                       The block tree entry of the block with the passed in hash, or null if
 *                               the block hash is not found.
 */
BITCOINKERNEL_API const btck_BlockTreeEntry* btck_chainstate_manager_get_block_tree_entry_by_hash(
    const btck_ChainstateManager* chainstate_manager,
    const btck_BlockHash* block_hash) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Flush the chainstate and block index to disk.
 *
 * The writer lock stays held. A read-only chainstate manager returns non-zero
 * and does not write.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       0 on success, non-zero on failure.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_flush(
    btck_ChainstateManager* chainstate_manager) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Look up a coin in the active chainstate.
 *
 * The returned coin is an owned copy. The caller destroys it with btck_coin_destroy.
 * A missing outpoint returns null.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] out_point          Non-null.
 * @return                       The coin, or null if the outpoint is not in the UTXO set.
 */
BITCOINKERNEL_API btck_Coin* BITCOINKERNEL_WARN_UNUSED_RESULT btck_chainstate_manager_get_coin(
    const btck_ChainstateManager* chainstate_manager,
    const btck_TransactionOutPoint* out_point) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the chainstate manager.
 */
BITCOINKERNEL_API void btck_chainstate_manager_destroy(btck_ChainstateManager* chainstate_manager);

///@}

/** @name Block
 * Functions for working with blocks.
 */
///@{

/**
 * @brief Reads the block the passed in block tree entry points to from disk and
 * returns it.
 *
 * @param[in] block_manager    Non-null.
 * @param[in] block_tree_entry Non-null, from the block index of block_manager.
 * @return                     The read out block, or null on error.
 */
BITCOINKERNEL_API btck_Block* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_read(
    const btck_BlockManager* block_manager,
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Parse a serialized raw block into a new block object.
 *
 * @param[in] raw_block     Serialized block.
 * @param[in] raw_block_len Length of the serialized block.
 * @return                  The allocated block, or null on error.
 */
BITCOINKERNEL_API btck_Block* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_create(
    const void* raw_block, size_t raw_block_len);

/**
 * @brief Copy a block. Blocks are reference counted, so this just increments
 * the reference count.
 *
 * @param[in] block Non-null.
 * @return          The copied block.
 */
BITCOINKERNEL_API btck_Block* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_copy(
    const btck_Block* block) BITCOINKERNEL_ARG_NONNULL(1);

/** Bitflags to control context-free block checks (optional). */
typedef uint32_t btck_BlockCheckFlags;
#define btck_BlockCheckFlags_BASE   ((btck_BlockCheckFlags)0)                                                        //!< run the base context-free block checks only
#define btck_BlockCheckFlags_POW    ((btck_BlockCheckFlags)(1U << 0))                                                //!< run CheckProofOfWork via CheckBlockHeader
#define btck_BlockCheckFlags_MERKLE ((btck_BlockCheckFlags)(1U << 1))                                                //!< verify merkle root (and mutation detection)
#define btck_BlockCheckFlags_ALL    ((btck_BlockCheckFlags)(btck_BlockCheckFlags_POW | btck_BlockCheckFlags_MERKLE)) //!< enable all optional context-free block checks

/**
 * @brief Perform context-free validation checks on a btck_Block.
 *
 * Runs the base context-free block checks (size limits, coinbase structure,
 * transaction checks, and sigop limits) using the supplied
 * btck_ConsensusParams. The proof-of-work and merkle-root checks are optional
 * and can be toggled via @p flags. Note that this does not include any
 * transaction script, timestamps, order, or other checks that may require more
 * context.
 *
 * @param[in]     block             Non-null, btck_Block to validate.
 * @param[in]     consensus_params  Non-null, btck_ConsensusParams for validation.
 * @param[in]     flags             Bitmask of btck_BlockCheckFlags controlling the
 *                                  optional POW and merkle-root checks. Use
 *                                  btck_BlockCheckFlags_BASE to run only the base
 *                                  checks.
 * @param[out]    validation_state  Non-null, previously created with
 *                                  btck_block_validation_state_create.
 *                                  Overwritten in-place with the validation
 *                                  result.
 * @return                          1 if the btck_Block passed the checks, 0 otherwise.
 */
BITCOINKERNEL_API int btck_block_check(
    const btck_Block* block,
    const btck_ConsensusParams* consensus_params,
    btck_BlockCheckFlags flags,
    btck_BlockValidationState* validation_state) BITCOINKERNEL_ARG_NONNULL(1, 2, 4);

/**
 * @brief Count the number of transactions contained in a block.
 *
 * @param[in] block Non-null.
 * @return          The number of transactions in the block.
 */
BITCOINKERNEL_API size_t btck_block_count_transactions(
    const btck_Block* block) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction at the provided index. The returned transaction
 * is not owned and depends on the lifetime of the block.
 *
 * @param[in] block             Non-null.
 * @param[in] transaction_index The index of the transaction to be retrieved.
 * @return                      The transaction.
 */
BITCOINKERNEL_API const btck_Transaction* btck_block_get_transaction_at(
    const btck_Block* block, size_t transaction_index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the btck_BlockHeader from the block.
 *
 * Creates a new btck_BlockHeader object from the block's header data.
 *
 * @param[in] block Non-null btck_Block
 * @return          btck_BlockHeader.
 */
BITCOINKERNEL_API btck_BlockHeader* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_get_header(
    const btck_Block* block) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Calculate and return the hash of a block.
 *
 * @param[in] block Non-null.
 * @return    The block hash.
 */
BITCOINKERNEL_API btck_BlockHash* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_get_hash(
    const btck_Block* block) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the block through the passed in callback to bytes.
 * This is consensus serialization that is also used for the P2P network.
 *
 * @param[in] block     Non-null.
 * @param[in] writer    Non-null, callback to a write bytes function.
 * @param[in] user_data Holds a user-defined opaque structure that will be
 *                      passed back through the writer callback.
 * @return              0 on success.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_to_bytes(
    const btck_Block* block,
    btck_WriteBytes writer,
    void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the block.
 */
BITCOINKERNEL_API void btck_block_destroy(btck_Block* block);

///@}

/** @name BlockValidationState
 * Functions for working with block validation states.
 */
///@{

/**
 * Create a new btck_BlockValidationState.
 */
BITCOINKERNEL_API btck_BlockValidationState* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_validation_state_create();

/**
 * Returns the validation mode from an opaque btck_BlockValidationState pointer.
 */
BITCOINKERNEL_API btck_ValidationMode btck_block_validation_state_get_validation_mode(
    const btck_BlockValidationState* block_validation_state) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Returns the validation result from an opaque btck_BlockValidationState pointer.
 */
BITCOINKERNEL_API btck_BlockValidationResult btck_block_validation_state_get_block_validation_result(
    const btck_BlockValidationState* block_validation_state) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy the reject reason into a caller buffer.
 *
 * Writes a NUL-terminated string. If output is null, only reports the
 * required size, including the NUL, through written and returns 0.
 * If output is non-null and output_len is smaller than that size, writes
 * nothing, sets written to the required size, and returns -1.
 *
 * @param[out] output     Nullable destination.
 * @param[in] output_len  Size of output in bytes.
 * @param[out] written    Non-null. Required size including the NUL.
 * @return                0 on success, -1 if the buffer is too small.
 */
BITCOINKERNEL_API int btck_block_validation_state_get_reject_reason(
    const btck_BlockValidationState* block_validation_state,
    char* output,
    size_t output_len,
    size_t* written) BITCOINKERNEL_ARG_NONNULL(1, 4);

/**
 * @brief Copies the btck_BlockValidationState.
 *
 * @param[in] block_validation_state Non-null.
 * @return                           The copied btck_BlockValidationState.
 */
BITCOINKERNEL_API btck_BlockValidationState* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_validation_state_copy(
    const btck_BlockValidationState* block_validation_state) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the btck_BlockValidationState.
 */
BITCOINKERNEL_API void btck_block_validation_state_destroy(
    btck_BlockValidationState* block_validation_state);

///@}

/** @name Chain
 * Functions for working with the chain
 */
///@{

/**
 * @brief Return the height of the tip of the chain.
 *
 * @param[in] chain Non-null.
 * @return          The current height.
 */
BITCOINKERNEL_API int32_t btck_chain_get_height(
    const btck_Chain* chain) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Retrieve a block tree entry by its height in the currently active chain.
 * Once retrieved there is no guarantee that it remains in the active chain.
 *
 * @param[in] chain        Non-null.
 * @param[in] block_height Height in the chain of the to be retrieved block tree entry.
 * @return                 The block tree entry at a certain height in the currently active chain, or null
 *                         if the height is out of bounds.
 */
BITCOINKERNEL_API const btck_BlockTreeEntry* btck_chain_get_by_height(
    const btck_Chain* chain,
    int32_t block_height) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Return true if the passed in chain contains the block tree entry.
 *
 * @param[in] chain            Non-null.
 * @param[in] block_tree_entry Non-null.
 * @return                     1 if the block_tree_entry is in the chain, 0 otherwise.
 *
 */
BITCOINKERNEL_API int btck_chain_contains(
    const btck_Chain* chain,
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1, 2);

///@}

/** @name BlockSpentOutputs
 * Functions for working with block spent outputs.
 */
///@{

/**
 * @brief Reads the block spent coins data the passed in block tree entry points to from
 * disk and returns it.
 *
 * @param[in] block_manager    Non-null.
 * @param[in] block_tree_entry Non-null, from the block index of block_manager.
 * @return                     The read out block spent outputs, or null on error.
 */
BITCOINKERNEL_API btck_BlockSpentOutputs* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_spent_outputs_read(
    const btck_BlockManager* block_manager,
    const btck_BlockTreeEntry* block_tree_entry) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Copy a block's spent outputs.
 *
 * @param[in] block_spent_outputs Non-null.
 * @return                        The copied block spent outputs.
 */
BITCOINKERNEL_API btck_BlockSpentOutputs* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_spent_outputs_copy(
    const btck_BlockSpentOutputs* block_spent_outputs) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the number of transaction spent outputs whose data is contained in
 * block spent outputs.
 *
 * @param[in] block_spent_outputs Non-null.
 * @return                        The number of transaction spent outputs data in the block spent outputs.
 */
BITCOINKERNEL_API size_t btck_block_spent_outputs_count(
    const btck_BlockSpentOutputs* block_spent_outputs) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns a transaction spent outputs contained in the block spent
 * outputs at a certain index. The returned pointer is unowned and only valid
 * for the lifetime of block_spent_outputs.
 *
 * @param[in] block_spent_outputs             Non-null.
 * @param[in] transaction_spent_outputs_index The index of the transaction spent outputs within the block spent outputs.
 * @return                                    A transaction spent outputs pointer.
 */
BITCOINKERNEL_API const btck_TransactionSpentOutputs* btck_block_spent_outputs_get_transaction_spent_outputs_at(
    const btck_BlockSpentOutputs* block_spent_outputs,
    size_t transaction_spent_outputs_index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the block spent outputs.
 */
BITCOINKERNEL_API void btck_block_spent_outputs_destroy(btck_BlockSpentOutputs* block_spent_outputs);

///@}

/** @name TransactionSpentOutputs
 * Functions for working with the spent coins of a transaction
 */
///@{

/**
 * @brief Copy a transaction's spent outputs.
 *
 * @param[in] transaction_spent_outputs Non-null.
 * @return                              The copied transaction spent outputs.
 */
BITCOINKERNEL_API btck_TransactionSpentOutputs* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_spent_outputs_copy(
    const btck_TransactionSpentOutputs* transaction_spent_outputs) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the number of previous transaction outputs contained in the
 * transaction spent outputs data.
 *
 * @param[in] transaction_spent_outputs Non-null
 * @return                              The number of spent transaction outputs for the transaction.
 */
BITCOINKERNEL_API size_t btck_transaction_spent_outputs_count(
    const btck_TransactionSpentOutputs* transaction_spent_outputs) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns a coin contained in the transaction spent outputs at a
 * certain index. The returned pointer is unowned and only valid for the
 * lifetime of transaction_spent_outputs.
 *
 * @param[in] transaction_spent_outputs Non-null.
 * @param[in] coin_index                The index of the to be retrieved coin within the
 *                                      transaction spent outputs.
 * @return                              A coin pointer.
 */
BITCOINKERNEL_API const btck_Coin* btck_transaction_spent_outputs_get_coin_at(
    const btck_TransactionSpentOutputs* transaction_spent_outputs,
    size_t coin_index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction spent outputs.
 */
BITCOINKERNEL_API void btck_transaction_spent_outputs_destroy(btck_TransactionSpentOutputs* transaction_spent_outputs);

///@}

/** @name Transaction Input
 * Functions for working with transaction inputs.
 */
///@{

/**
 * @brief Copy a transaction input.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The copied transaction input.
 */
BITCOINKERNEL_API btck_TransactionInput* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_input_copy(
    const btck_TransactionInput* transaction_input) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction out point. The returned transaction out point is
 * not owned and depends on the lifetime of the transaction.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The transaction out point.
 */
BITCOINKERNEL_API const btck_TransactionOutPoint* btck_transaction_input_get_out_point(
    const btck_TransactionInput* transaction_input) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get a transaction input's nSequence value.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The nSequence value.
 */
BITCOINKERNEL_API uint32_t btck_transaction_input_get_sequence(
    const btck_TransactionInput* transaction_input) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the witness stack of a transaction input. The returned witness
 * stack is not owned and depends on the lifetime of the transaction input.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The witness stack.
 */
BITCOINKERNEL_API const btck_WitnessStack* btck_transaction_input_get_witness_stack(
    const btck_TransactionInput* transaction_input) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serialize the script sig of a transaction input through the passed
 * in callback.
 *
 * @param[in] transaction_input Non-null.
 * @param[in] writer            Non-null, function pointer for writing bytes.
 * @param[in] user_data         Nullable, passed back through the writer callback.
 * @return                      The return value of the writer.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_input_get_script_sig(
    const btck_TransactionInput* transaction_input,
    btck_WriteBytes writer,
    void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the transaction input.
 */
BITCOINKERNEL_API void btck_transaction_input_destroy(btck_TransactionInput* transaction_input);

///@}

/** @name Witness Stack
 * Functions for working with witness stacks.
 */
///@{

/**
 * @brief Return the number of items in a witness stack.
 *
 * @param[in] witness_stack Non-null.
 * @return                  The number of witness stack items.
 */
BITCOINKERNEL_API size_t btck_witness_stack_count_items(
    const btck_WitnessStack* witness_stack) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serialize a witness stack item at a given index through the passed in
 * callback.
 *
 * @param[in] witness_stack Non-null.
 * @param[in] index         Index of the item in the witness stack.
 * @param[in] writer        Non-null, function pointer for writing bytes.
 * @param[in] user_data     Nullable, passed back through the writer callback.
 * @return                  The return value of the writer.
 * @pre                    index < btck_witness_stack_count_items(witness_stack)
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_witness_stack_get_item_at(
    const btck_WitnessStack* witness_stack,
    size_t index,
    btck_WriteBytes writer,
    void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 3);

/**
 * @brief Copy a witness stack.
 *
 * @param[in] witness_stack Non-null.
 * @return                  The copied witness stack.
 */
BITCOINKERNEL_API btck_WitnessStack* BITCOINKERNEL_WARN_UNUSED_RESULT btck_witness_stack_copy(
    const btck_WitnessStack* witness_stack) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the witness stack.
 */
BITCOINKERNEL_API void btck_witness_stack_destroy(btck_WitnessStack* witness_stack);

///@}

/** @name Transaction Out Point
 * Functions for working with transaction out points.
 */
///@{

/**
 * @brief Create a transaction out point from a txid and an output index.
 *
 * @param[in] txid  Non-null.
 * @param[in] index The output index.
 * @return          The allocated transaction out point. Must be freed with
 *                  btck_transaction_out_point_destroy.
 */
BITCOINKERNEL_API btck_TransactionOutPoint* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_out_point_create(
    const btck_Txid* txid, uint32_t index) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy a transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The copied transaction out point.
 */
BITCOINKERNEL_API btck_TransactionOutPoint* BITCOINKERNEL_WARN_UNUSED_RESULT btck_transaction_out_point_copy(
    const btck_TransactionOutPoint* transaction_out_point) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the output position from the transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The output index.
 */
BITCOINKERNEL_API uint32_t btck_transaction_out_point_get_index(
    const btck_TransactionOutPoint* transaction_out_point) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the txid from the transaction out point. The returned txid is
 * not owned and depends on the lifetime of the transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The txid.
 */
BITCOINKERNEL_API const btck_Txid* btck_transaction_out_point_get_txid(
    const btck_TransactionOutPoint* transaction_out_point) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two transaction out points are equal.
 *
 * @param[in] transaction_out_point1 Non-null.
 * @param[in] transaction_out_point2 Non-null.
 * @return                           0 if the transaction out points are not equal.
 */
BITCOINKERNEL_API int btck_transaction_out_point_equals(
    const btck_TransactionOutPoint* transaction_out_point1,
    const btck_TransactionOutPoint* transaction_out_point2) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the transaction out point.
 */
BITCOINKERNEL_API void btck_transaction_out_point_destroy(btck_TransactionOutPoint* transaction_out_point);

///@}

/** @name Txid
 * Functions for working with txids.
 */
///@{

/**
 * @brief Create a txid from its 32 raw bytes (internal byte order).
 *
 * @param[in] txid Non-null 32-byte txid.
 * @return         The allocated txid. Must be freed with btck_txid_destroy.
 */
BITCOINKERNEL_API btck_Txid* BITCOINKERNEL_WARN_UNUSED_RESULT btck_txid_create(
    const unsigned char txid[32]) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy a txid.
 *
 * @param[in] txid Non-null.
 * @return         The copied txid.
 */
BITCOINKERNEL_API btck_Txid* BITCOINKERNEL_WARN_UNUSED_RESULT btck_txid_copy(
    const btck_Txid* txid) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two txids are equal.
 *
 * @param[in] txid1 Non-null.
 * @param[in] txid2 Non-null.
 * @return          0 if the txid is not equal.
 */
BITCOINKERNEL_API int btck_txid_equals(
    const btck_Txid* txid1, const btck_Txid* txid2) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Serializes the txid to bytes.
 *
 * @param[in] txid    Non-null.
 * @param[out] output The serialized txid.
 */
BITCOINKERNEL_API void btck_txid_to_bytes(
    const btck_Txid* txid, unsigned char output[32]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the txid.
 */
BITCOINKERNEL_API void btck_txid_destroy(btck_Txid* txid);

///@}

/** @name Wtxid
 * Functions for working with wtxids.
 */
///@{

/**
 * @brief Copy a wtxid.
 *
 * @param[in] wtxid Non-null.
 * @return          The copied wtxid.
 */
BITCOINKERNEL_API btck_Wtxid* BITCOINKERNEL_WARN_UNUSED_RESULT btck_wtxid_copy(
    const btck_Wtxid* wtxid) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two wtxids are equal.
 *
 * @param[in] wtxid1 Non-null.
 * @param[in] wtxid2 Non-null.
 * @return           0 if the wtxid is not equal.
 */
BITCOINKERNEL_API int btck_wtxid_equals(
    const btck_Wtxid* wtxid1, const btck_Wtxid* wtxid2) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Serializes the wtxid to bytes.
 *
 * @param[in] wtxid    Non-null.
 * @param[out] output  The serialized wtxid.
 */
BITCOINKERNEL_API void btck_wtxid_to_bytes(
    const btck_Wtxid* wtxid, unsigned char output[32]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the wtxid.
 */
BITCOINKERNEL_API void btck_wtxid_destroy(btck_Wtxid* wtxid);

///@}

/** @name Coin
 * Functions for working with coins.
 */
///@{

/**
 * @brief Create a coin.
 *
 * @param[in] output              Non-null.
 * @param[in] confirmation_height The block height the coin was confirmed in. Heights are stored as 31-bit values, so it must fit in 31 bits.
 * @param[in] is_coinbase         Set to 1 if the coin is from a coinbase output, set to 0 otherwise.
 * @return                        The coin, or null if the height does not fit in a 31 bit value.
 */
BITCOINKERNEL_API btck_Coin* BITCOINKERNEL_WARN_UNUSED_RESULT btck_coin_create(
    const btck_TransactionOutput* output, uint32_t confirmation_height, int is_coinbase) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy a coin.
 *
 * @param[in] coin Non-null.
 * @return         The copied coin.
 */
BITCOINKERNEL_API btck_Coin* BITCOINKERNEL_WARN_UNUSED_RESULT btck_coin_copy(
    const btck_Coin* coin) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the block height where the transaction that
 * created this coin was included in.
 *
 * @param[in] coin Non-null.
 * @return         The block height of the coin.
 */
BITCOINKERNEL_API uint32_t btck_coin_confirmation_height(
    const btck_Coin* coin) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns whether the containing transaction was a coinbase.
 *
 * @param[in] coin Non-null.
 * @return         1 if the coin is a coinbase coin, 0 otherwise.
 */
BITCOINKERNEL_API int btck_coin_is_coinbase(
    const btck_Coin* coin) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the transaction output of a coin. The returned pointer is
 * unowned and only valid for the lifetime of the coin.
 *
 * @param[in] coin Non-null.
 * @return         A transaction output pointer.
 */
BITCOINKERNEL_API const btck_TransactionOutput* btck_coin_get_output(
    const btck_Coin* coin) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the coin.
 */
BITCOINKERNEL_API void btck_coin_destroy(btck_Coin* coin);

///@}

/** @name CoinsDb
 * In-memory outpoint to coin map for sans-UTXO-set block validation.
 */
///@{

/**
 * @brief Create an empty coins database.
 *
 * @return The coins database.
 */
BITCOINKERNEL_API btck_CoinsDb* BITCOINKERNEL_WARN_UNUSED_RESULT btck_coinsdb_create();

/**
 * @brief Insert a coin for an outpoint.
 *
 * @param[in] coins_db  Non-null.
 * @param[in] out_point Non-null.
 * @param[in] coin      Non-null. Copied into the database. Must be unspent
 *                      (output value not -1).
 * @return              0 on success, -1 if the outpoint is already present or
 *                      the coin is spent.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_coinsdb_add(
    btck_CoinsDb* coins_db,
    const btck_TransactionOutPoint* out_point,
    const btck_Coin* coin) BITCOINKERNEL_ARG_NONNULL(1, 2, 3);

/**
 * @brief Remove a coin by outpoint.
 *
 * @param[in] coins_db  Non-null.
 * @param[in] out_point Non-null.
 * @return              0 if a coin was removed, -1 if the outpoint was absent.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_coinsdb_remove(
    btck_CoinsDb* coins_db,
    const btck_TransactionOutPoint* out_point) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Look up a coin by outpoint.
 *
 * The returned coin is an owned copy. The caller destroys it with btck_coin_destroy.
 * A missing outpoint returns null.
 *
 * @param[in] coins_db  Non-null.
 * @param[in] out_point Non-null.
 * @return              The coin, or null if absent.
 */
BITCOINKERNEL_API btck_Coin* BITCOINKERNEL_WARN_UNUSED_RESULT btck_coinsdb_lookup(
    const btck_CoinsDb* coins_db,
    const btck_TransactionOutPoint* out_point) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Number of coins stored.
 *
 * @param[in] coins_db Non-null.
 * @return             The entry count.
 */
BITCOINKERNEL_API size_t btck_coinsdb_count(const btck_CoinsDb* coins_db) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * Destroy the coins database.
 */
BITCOINKERNEL_API void btck_coinsdb_destroy(btck_CoinsDb* coins_db);

///@}

/** @name BlockHash
 * Functions for working with block hashes.
 */
///@{

/**
 * @brief Create a block hash from its raw data.
 */
BITCOINKERNEL_API btck_BlockHash* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_hash_create(
    const unsigned char block_hash[32]) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two block hashes are equal.
 *
 * @param[in] hash1 Non-null.
 * @param[in] hash2 Non-null.
 * @return          0 if the block hashes are not equal.
 */
BITCOINKERNEL_API int btck_block_hash_equals(
    const btck_BlockHash* hash1, const btck_BlockHash* hash2) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Copy a block hash.
 *
 * @param[in] block_hash Non-null.
 * @return               The copied block hash.
 */
BITCOINKERNEL_API btck_BlockHash* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_hash_copy(
    const btck_BlockHash* block_hash) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the block hash to bytes.
 *
 * @param[in] block_hash     Non-null.
 * @param[out] output        The serialized block hash.
 */
BITCOINKERNEL_API void btck_block_hash_to_bytes(
    const btck_BlockHash* block_hash, unsigned char output[32]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the block hash.
 */
BITCOINKERNEL_API void btck_block_hash_destroy(btck_BlockHash* block_hash);

///@}

/**
 * @name Block Header
 * Functions for working with block headers.
 */
///@{

/**
 * @brief Create a btck_BlockHeader from serialized data.
 *
 * @param[in] raw_block_header      Non-null, serialized header data (80 bytes)
 * @param[in] raw_block_header_len  Length of serialized header (must be 80)
 * @return                          btck_BlockHeader, or null on error.
 */
BITCOINKERNEL_API btck_BlockHeader* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_header_create(
    const void* raw_block_header, size_t raw_block_header_len) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy a btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader.
 * @return              Copied btck_BlockHeader.
 */
BITCOINKERNEL_API btck_BlockHeader* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_header_copy(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the btck_BlockHash.
 *
 * @param[in] header    Non-null header
 * @return              btck_BlockHash.
 */
BITCOINKERNEL_API btck_BlockHash* BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_header_get_hash(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the previous btck_BlockHash from btck_BlockHeader. The returned hash
 * is unowned and only valid for the lifetime of the btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader
 * @return              Previous btck_BlockHash
 */
BITCOINKERNEL_API const btck_BlockHash* btck_block_header_get_prev_hash(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the Merkle root from btck_BlockHeader.
 *
 * @param[in] header Non-null btck_BlockHeader.
 * @param[out] output The 32-byte Merkle root.
 */
BITCOINKERNEL_API void btck_block_header_get_merkle_root(
    const btck_BlockHeader* header, unsigned char output[32]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Get the timestamp from btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader
 * @return              Block timestamp (Unix epoch seconds)
 */
BITCOINKERNEL_API uint32_t btck_block_header_get_timestamp(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the nBits difficulty target from btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader
 * @return              Difficulty target (compact format)
 */
BITCOINKERNEL_API uint32_t btck_block_header_get_bits(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the version from btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader
 * @return              Block version
 */
BITCOINKERNEL_API int32_t btck_block_header_get_version(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the nonce from btck_BlockHeader.
 *
 * @param[in] header    Non-null btck_BlockHeader
 * @return              Nonce
 */
BITCOINKERNEL_API uint32_t btck_block_header_get_nonce(
    const btck_BlockHeader* header) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the btck_BlockHeader to bytes.
 * This is consensus serialization that is also used for the P2P network.
 *
 * @param[in] header    Non-null.
 * @param[out] output   The serialized block header (80 bytes).
 * @return              0 on success.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_block_header_to_bytes(
    const btck_BlockHeader* header, unsigned char output[80]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the btck_BlockHeader.
 */
BITCOINKERNEL_API void btck_block_header_destroy(btck_BlockHeader* header);

///@}

/** @name Testing
 * Functions intended for testing purposes only.
 */
///@{

/**
 * @brief Override the current time with a fixed timestamp for testing.
 *
 * Affects all kernel time reads globally. The caller is responsible
 * for gating usage (e.g. restricting to regtest) if desired.
 *
 * The upper bound (4294967295) matches the maximum value of a block header
 * timestamp.
 *
 * @param[in] timestamp Unix epoch seconds, or 0 to restore the system clock.
 * @return              0 on success, non-zero if timestamp is outside the
 *                      valid [0, 4294967295] range.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_set_mock_time(int64_t timestamp);

/**
 * @brief Use small block files, so a test chain can be pruned.
 *
 * @param[in] block_manager_options Non-null, created by @ref btck_block_manager_options_create.
 * @param[in] fast_prune            Use small block files.
 */
BITCOINKERNEL_API void btck_block_manager_options_update_fast_prune(
    btck_BlockManagerOptions* block_manager_options,
    int fast_prune) BITCOINKERNEL_ARG_NONNULL(1);

///@}

/** @name ScriptTrace
 * Functions for script execution tracing.
 */
///@{

typedef uint8_t btck_ScriptTraceFrameKind;
#define btck_ScriptTraceFrameKind_BEGIN ((btck_ScriptTraceFrameKind)(0))
#define btck_ScriptTraceFrameKind_STEP  ((btck_ScriptTraceFrameKind)(1))
#define btck_ScriptTraceFrameKind_END   ((btck_ScriptTraceFrameKind)(2))

typedef uint8_t btck_SigVersion;
#define btck_SigVersion_BASE       ((btck_SigVersion)(0))
#define btck_SigVersion_WITNESS_V0 ((btck_SigVersion)(1))
#define btck_SigVersion_TAPROOT    ((btck_SigVersion)(2))
#define btck_SigVersion_TAPSCRIPT  ((btck_SigVersion)(3))

/**
 * Callback function type for script trace frames.
 *
 * Called during script execution with the current execution state.
 *
 * @param[in] user_data  User-defined opaque pointer passed through from registration.
 * @param[in] frame      Pointer to the current execution state snapshot. Data
 *                       in the struct is only valid for the duration of this callback.
 */
typedef void (*btck_ScriptTraceCallback)(
    void* user_data,
    const btck_ScriptTraceFrame* frame);

/// Whether this is a begin, step, or end frame.
BITCOINKERNEL_API btck_ScriptTraceFrameKind btck_script_trace_frame_get_kind(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The returned pointer is unowned and only valid for the lifetime of the frame.
BITCOINKERNEL_API const btck_ScriptEvalStack* btck_script_trace_frame_get_stack(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The returned pointer is unowned and only valid for the lifetime of the frame.
BITCOINKERNEL_API const btck_ScriptEvalStack* btck_script_trace_frame_get_altstack(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The script being evaluated
BITCOINKERNEL_API int btck_script_trace_frame_get_script(
    const btck_ScriptTraceFrame* frame, btck_WriteBytes writer, void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/// Index of the current opcode under evaluation (counting opcodes, not bytes)
BITCOINKERNEL_API uint32_t btck_script_trace_frame_get_opcode_pos(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// Non-zero if this opcode is evaluated. Zero if it is skipped in a conditional branch. Control-flow opcodes
/// (OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF) processed in an inactive branch also report 0. Only meaningful in step frames.
BITCOINKERNEL_API int btck_script_trace_frame_get_exec(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The current opcode under evaluation. Only meaningful in step frames.
BITCOINKERNEL_API uint8_t btck_script_trace_frame_get_opcode(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// Counter towards the ops script limit.
BITCOINKERNEL_API int btck_script_trace_frame_get_op_count(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The signature version.
BITCOINKERNEL_API btck_SigVersion btck_script_trace_frame_get_sig_version(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// Returns 0 and writes 32 bytes on success, non-zero if there is no tapleaf hash.
BITCOINKERNEL_API int btck_script_trace_frame_get_tapleaf_hash(
    const btck_ScriptTraceFrame* frame, unsigned char output[32]) BITCOINKERNEL_ARG_NONNULL(1, 2);

/// Opcode position of the last evaluated OP_CODESEPARATOR. 0xFFFFFFFF if none.
BITCOINKERNEL_API uint32_t btck_script_trace_frame_get_codeseparator_pos(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// Script error code. Only meaningful in end frames. -1 if the current script evaluation does not report errors.
BITCOINKERNEL_API int32_t btck_script_trace_frame_get_script_error(
    const btck_ScriptTraceFrame* frame) BITCOINKERNEL_ARG_NONNULL(1);

/// The number of items contained in the script evaluation stack.
BITCOINKERNEL_API size_t btck_script_eval_stack_count_items(
    const btck_ScriptEvalStack* stack) BITCOINKERNEL_ARG_NONNULL(1);

/// Get one of the items in the script evaluation stack.
BITCOINKERNEL_API const btck_ScriptEvalStackItem* btck_script_eval_stack_get_item_at(
    const btck_ScriptEvalStack* stack, size_t index) BITCOINKERNEL_ARG_NONNULL(1);

/// Write out bytes from one of the items in the script evaluation stack.
BITCOINKERNEL_API int btck_script_eval_stack_item_to_bytes(
    const btck_ScriptEvalStackItem* item, btck_WriteBytes writer, void* user_data) BITCOINKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Register a global script trace callback.
 *
 * Only one callback can be registered at a time. Registering a new callback
 * replaces the previous one. The callback fires on entry of the script
 * evaluator, on exit, and once per instruction - after the opcode is decoded
 * and before it is dispatched/executed.
 *
 * @param[in] callback                   The callback function to register.
 * @param[in] user_data                  User-defined opaque pointer passed to the callback.
 * @param[in] user_data_destroy_callback Nullable, function for freeing the user data.
 * @return                               0 if the script trace feature is available.
 */
BITCOINKERNEL_API int BITCOINKERNEL_WARN_UNUSED_RESULT btck_script_trace_register_callback(
    btck_ScriptTraceCallback callback,
    void* user_data,
    btck_DestroyCallback user_data_destroy_callback) BITCOINKERNEL_ARG_NONNULL(1);

/**
 * @brief Unregister the global script trace callback.
 *
 * Unregistration is not synchronized with callback execution. Script
 * evaluations already in progress complete with the previously registered
 * callback. Script evaluations started after this call won't invoke the
 * callback anymore.
 */
BITCOINKERNEL_API void btck_script_trace_unregister_callback();

///@}

#ifdef __cplusplus
} // extern "C"
#endif // __cplusplus

#endif // BITCOIN_KERNEL_BITCOINKERNEL_H
