#ifndef LIBRDB_API_H
#define LIBRDB_API_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _LIBRDB_API
#define _LIBRDB_API __attribute__((visibility("default")))
#endif


typedef char *RdbBulk;
typedef char *RdbBulkCopy;

/****************************************************************
 * Incomplete structures for compiler checks but opaque access
 ****************************************************************/
typedef struct RdbReader RdbReader;
typedef struct RdbParser RdbParser;
typedef struct RdbHandlers RdbHandlers;
typedef struct RdbMemAlloc RdbMemAlloc;

/****************************************************************
 * Enums & Typedefs
 ****************************************************************/

typedef enum RdbRes {

    RDB_OK=0,

    /* RDB_OK_DONT_PROPAGATE - allowed to be returned only by handlers
     * callbacks to prevent propagation of the data to the next
     * Handlers in-line (of the same callback type). It can be useful to
     * implement sets of Handlers as Filters. As reference, see
     * implementation RDBX_createHandlersFilterKey */
    RDB_OK_DONT_PROPAGATE,

    /* Handlers callbacks can indicate to cancel parsing immediately */
    RDB_ERR_CANCEL_PARSING,

    /*** error codes - reported by parser's blocks ***/

    RDB_ERR_GENERAL,

    RDB_ERR_FAIL_ALLOC,
    RDB_ERR_FAILED_OPEN_FILE,
    RDB_ERR_INVALID_CONFIGURATION,
    RDB_ERR_FAILED_CREATE_PARSER,
    RDB_ERR_FAILED_OPEN_LOG_FILE,
    RDB_ERR_FAILED_GET_FD_FLAGS,
    RDB_ERR_NONBLOCKING_FD,
    RDB_ERR_NONBLOCKING_READ_FD,
    RDB_ERR_FAILED_READ_RDB_FILE,
    RDB_ERR_FAILED_OPEN_RDB_FILE,
    RDB_ERR_WRONG_FILE_SIGNATURE,
    RDB_ERR_UNSUPPORTED_RDB_VERSION,
    RDB_ERR_FAILED_PARTIAL_READ_RDB_FILE,
    RDB_ERR_PARSER_RETURNED_INVALID_LIBRDB_STATUS,
    RDB_ERR_INVALID_LEN_ENCODING,
    RDB_ERR_INVALID_INT_ENCODING,
    RDB_ERR_STRING_INVALID_LZF_COMPRESSED,
    RDB_ERR_STRING_UNKNOWN_ENCODING_TYPE,
    RDB_ERR_NOT_SUPPORTED_RDB_ENCODING_TYPE,
    RDB_ERR_PRERELEASE_FUNC_FORMAT_NOT_SUPPORTED,
    RDB_ERR_UNKNOWN_RDB_ENCODING_TYPE,
    RDB_ERR_QUICK_LIST_INTEG_CHECK,
    RDB_ERR_LIST_ZL_INTEG_CHECK,
    RDB_ERR_SET_IS_INTEG_CHECK,
    RDB_ERR_SET_LP_INTEG_CHECK,
    RDB_ERR_ZSET_ZL_INTEG_CHECK,
    RDB_ERR_ZSET_LP_INTEG_CHECK,
    RDB_ERR_HASH_LP_INTEG_CHECK,
    RDB_ERR_HASH_ZM_INTEG_CHECK,
    RDB_ERR_STREAM_LP_INTEG_CHECK,
    RDB_ERR_SSTYPE_INTEG_CHECK,
    RDB_ERR_STRING_INVALID_STATE,
    RDB_ERR_PLAIN_HASH_INVALID_STATE,
    RDB_ERR_PLAIN_LIST_INVALID_STATE,
    RDB_ERR_PLAIN_SET_INVALID_STATE,
    RDB_ERR_PLAIN_ZSET_INVALID_STATE,
    RDB_ERR_QUICK_LIST_INVALID_STATE,
    RDB_ERR_SSTYPE_INVALID_STATE,
    RDB_ERR_MODULE_INVALID_STATE,
    RDB_ERR_STREAM_INVALID_STATE,
    RDB_ERR_INVALID_BULK_ALLOC_TYPE,
    RDB_ERR_INVALID_BULK_CLONE_REQUEST,
    RDB_ERR_INVALID_BULK_LENGTH_REQUEST,
    RDB_ERR_BULK_ALLOC_INVALID_TYPE,
    RDB_ERR_INVALID_IS_REF_BULK,
    RDB_ERR_EXP_EOF_BUT_PARSER_WAIT_MORE_DATA,
    RDB_ERR_EXP_WAIT_MORE_DATA_BUT_PARSER_EOF,
    RDB_ERR_CHECKSUM_FAILURE,
    RDB_ERR_PARSEBUF_AFTER_PAUSE_NOT_SAME_BUFF,
    RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
    RDB_ERR_EXCLUSIVE_RAW_HANDLERS,
    RDB_ERR_MODULE_INVALID_WHEN_OPCODE,
    RDB_ERR_ARRAY_INVALID_STATE,
    RDB_ERR_HASH_TMPL_INVLD,      /* Malformed hash-template record or REF payload (v15) */
    RDB_ERR_HASH_TMPL_UNKNOWN_ID,   /* REF-encoded hash references an unknown template id (v15) */
    RDB_ERR_SET_EXPIRE_INTEG_CHECK, /* Set member expiry out of range (v17) */
    RDB_ERR_BITMAP_INTEG_CHECK,   /* Malformed Roaring bitmap payload (v16) */
    RDB_ERR_BITMAP_INVALID_STATE, /* Internal: unexpected state while parsing a bitmap (v16) */

    /*** api-ext error codes (see file: rp-ext-api.h) ***/
    _RDB_ERR_EXTENSION_FIRST = 0x1000,

    /*** user-defined error codes - reported by user-defined handlers or reader ***/
    _RDB_ERR_USER_DEFINED_FIRST = 0x2000,

} RdbRes;

typedef enum RdbState {
    RDB_STATE_CONFIGURING=0,
    RDB_STATE_RUNNING,
    RDB_STATE_PAUSED,
    RDB_STATE_ENDED,
    RDB_STATE_ERROR,
} RdbState;

typedef enum RdbStatus {
    RDB_STATUS_OK = 0,
    RDB_STATUS_WAIT_MORE_DATA,
    RDB_STATUS_PAUSED,
    RDB_STATUS_ERROR
} RdbStatus;

typedef enum RdbHandlersLevel {
    RDB_LEVEL_RAW=0,  /* A set of handlers that get raw data */
    RDB_LEVEL_STRUCT, /* A set of handlers that get "low level" RDB data structures */
    RDB_LEVEL_DATA,   /* A set of handlers that get "high level" Redis data types */
    RDB_LEVEL_MAX,
} RdbHandlersLevel;

typedef enum RdbLogLevel {
    RDB_LOG_ERR,
    RDB_LOG_WRN,
    RDB_LOG_INF,
    RDB_LOG_DBG
} RdbLogLevel;

/* for explanation, read "Memory management" section below */
typedef enum RdbBulkAllocType {
    RDB_BULK_ALLOC_STACK,
    RDB_BULK_ALLOC_HEAP,
    RDB_BULK_ALLOC_EXTERN,
    RDB_BULK_ALLOC_EXTERN_OPT,
    RDB_BULK_ALLOC_MAX,
} RdbBulkAllocType;

typedef struct RdbKeyInfo {
    long long expiretime;   /* -1 if not set */
    long long lruIdle;      /* -1 if not set */
    int lfuFreq;            /* -1 if not set */
    int opcode;
    int dataType;           /* See enum RdbDataType */
    int numMeta;            /* number of metadata attached to the key */
    int noEvict;            /* 1 if the key is blessed NO-EVICT (Redis 8.12+, RDB v17), else 0 */
} RdbKeyInfo;

typedef struct RdbSlotInfo {
    uint64_t slot_id;
    uint64_t slot_size;
    uint64_t expires_slot_size;
} RdbSlotInfo;

typedef struct RdbStreamID {
    uint64_t ms;   /* Unix time in milliseconds. */
    uint64_t seq;  /* sequence number */
} RdbStreamID;

typedef struct RdbStreamMeta {
    uint64_t length;           /* Current number of elements inside this stream. */
    uint64_t entriesAdded;     /* All time count of elements added. */
    RdbStreamID firstID;
    RdbStreamID lastID;
    RdbStreamID maxDelEntryID; /* maximum deleted entry id */
} RdbStreamMeta;

typedef struct RdbStreamPendingEntry {
    RdbStreamID id;
    uint64_t deliveryTime;
    uint64_t deliveryCount;
} RdbStreamPendingEntry;

typedef struct RdbStreamGroupMeta {
    RdbStreamID lastId;
    int64_t entriesRead;
} RdbStreamGroupMeta;

typedef struct RdbStreamConsumerMeta {
    long long activeTime;
    long long seenTime;
} RdbStreamConsumerMeta;

typedef struct RdbStreamIdmpMeta {
    uint64_t duration;       /* IDMP duration in seconds (1-86400) */
    uint64_t maxEntries;     /* Max IIDs per producer (1-10000) */
    uint64_t numProducers;   /* Number of producers with active IDMP maps */
} RdbStreamIdmpMeta;

typedef struct RdbStreamIdmpProducer {
    RdbBulk pid;             /* Producer ID (binary/string, up to 36 bytes recommended) */
    uint64_t numEntries;     /* Number of (iid -> stream_id) entries for this producer */
} RdbStreamIdmpProducer;

typedef struct RdbStreamIdmpEntry {
    RdbBulk iid;             /* Idempotent ID (binary, typically 16 bytes for IDMPAUTO) */
    RdbStreamID streamId;    /* Associated stream entry ID */
} RdbStreamIdmpEntry;

/* Sentinel for RDB_TYPE_ARRAY metadata's insert_idx when the array was saved
 * with insert_idx_flag == 0 (no insert cursor). Mirrors AR_INSERT_IDX_NONE in
 * redis/src/sparsearray.h. */
#define RDB_ARRAY_INSERT_IDX_NONE UINT64_MAX

/* misc function pointer typedefs */
typedef RdbStatus (*RdbReaderFunc) (void *readerData, void *buf, size_t len);
typedef void (*RdbFreeFunc) (RdbParser *p, void *obj);
typedef void (*RdbLoggerCB) (RdbLogLevel l, const char *msg);

/****************************************************************
  * Common Callbacks for Registration (handlers Level 0/1/2)
  *
  *  Common Callbacks to all levels. If registered at different levels then all
  *  of them will be called, one by one, starting from handlers that are
  *  registered at the lowest level.
 ****************************************************************/

/* Definition of the common callback functions for handling various RDB parsing events */
#define HANDLERS_COMMON_CALLBACKS                                                                             \
    /* Callback once RDB header was parsed */                                                                 \
    RdbRes (*handleStartRdb)(RdbParser *p, void *userData, int rdbVersion);                                   \
    /* Callback to indicate the completion of the parsing process for the dump file */                        \
    RdbRes (*handleEndRdb)(RdbParser *p, void *userData);                                                     \
    /* Callback to indicate start parsing of database `dbnum` */                                              \
    RdbRes (*handleNewDb)(RdbParser *p, void *userData,  int dbnum);                                          \
    /* Callback per db before the keys, with the key count and the total voletaile key count */               \
    RdbRes (*handleDbSize)(RdbParser *p, void *userData, uint64_t db_size, uint64_t exp_size);                \
    /* Callback per cluster slot with related info */                                                         \
    RdbRes (*handleSlotInfo)(RdbParser *p, void *userData, RdbSlotInfo *info);                                \
    /* Callback in the beginning of the RDB with various keys and values. exists since redis 3.2 (RDB v7) */  \
    RdbRes (*handleAuxField)(RdbParser *p, void *userData, RdbBulk auxkey, RdbBulk auxval);                   \
    /* Callback on each new key along with additional info, such as, expire-time, LRU, etc. */                \
    RdbRes (*handleNewKey)(RdbParser *p, void *userData, RdbBulk key, RdbKeyInfo *info);                      \
    /* Callback on each completion of a key. Useful To finalize handled key. */                               \
    RdbRes (*handleEndKey)(RdbParser *p, void *userData);

/****************************************************************
  * Rdb raw Callbacks for Registration (handlers Level 0)
  *
  *  This level of callback registration is adequate mainly when it is required
  *  to RESTORE from RDB source and play it against live Redis server.
  ****************************************************************/

typedef struct RdbHandlersRawCallbacks {
    HANDLERS_COMMON_CALLBACKS
    /* Callback on start of serializing module aux data (alternative to handleBegin) */
    RdbRes (*handleBeginModuleAux)(RdbParser *p, void *userData, RdbBulk name, int encver, int when, size_t size);
    /* Callback on start of serializing value of a new key */
    RdbRes (*handleBegin)(RdbParser *p, void *userData, size_t size);
    /* Callback on one or more chunks of serialized value of a key */
    RdbRes (*handleFrag)(RdbParser *p, void *userData, RdbBulk frag);
    /* Callback on end of serializing value of a key */
    RdbRes (*handleEnd)(RdbParser *p, void *userData);
} RdbHandlersRawCallbacks;

/****************************************************************
 * Rdb data-structures Callbacks for Registration (handlers Level 1)
 *
 *  This level of callback registration is adequate mainly when it is required to
 *  analyze memory consumption, or other reason for inspection of "low-level"
 *  data structures of RDB file.
 ****************************************************************/

typedef struct RdbHandlersStructCallbacks {
    HANDLERS_COMMON_CALLBACKS
    /* Callback to handle a string value of a key */
    RdbRes (*handleString)(RdbParser *p, void *userData, RdbBulk str);

    /* Callback to handle an item from a plain-list. Or plain node of RDB_TYPE_LIST_QUICKLIST_2 */
    RdbRes (*handleListPlain)(RdbParser *p, void *userData, RdbBulk node);
    /* Callback to handle a ziplist-based list value */
    RdbRes (*handleListZL)(RdbParser *p, void *userData, RdbBulk ziplist);
    /* Callback to handle a listpack-based list value */
    RdbRes (*handleListLP)(RdbParser *p, void *userData, RdbBulk listpack);

    /* Callback to handle a field-value pair within a plain-hash. expireAt -1 if not set. */
    RdbRes (*handleHashPlain)(RdbParser *p, void *userData, RdbBulk field, RdbBulk value, int64_t expireAt);
    /* Callback to handle a ziplist-based hash value */
    RdbRes (*handleHashZL)(RdbParser *p, void *userData, RdbBulk ziplist);
    /* Callback to handle a listpack-based hash value */
    RdbRes (*handleHashLP)(RdbParser *p, void *userData, RdbBulk listpack);
    /* Callback to handle a listpackex-based hash (with expiry on fields) */
    RdbRes (*handleHashLPEx)(RdbParser *p, void *userData, RdbBulk listpackEx);
    /* Callback to handle a zipmap-based hash value */
    RdbRes (*handleHashZM)(RdbParser *p, void *userData, RdbBulk zipmap);

    /* Callback to handle an item from a plain-set. expireAt -1 if not set. */
    RdbRes (*handleSetPlain)(RdbParser *p, void *userData, RdbBulk item, int64_t expireAt);
    /* Callback to handle an intset-based set value */
    RdbRes (*handleSetIS)(RdbParser *p, void *userData, RdbBulk intset);
    /* Callback to handle a listpack-based set value */
    RdbRes (*handleSetLP)(RdbParser *p, void *userData, RdbBulk listpack);
    /* Callback to handle a listpackex-based set (with expiry on members) */
    RdbRes (*handleSetLPEx)(RdbParser *p, void *userData, RdbBulk listpackEx);

    /* Callback to handle an item from a plain sorted set */
    RdbRes (*handleZsetPlain)(RdbParser *p, void *userData, RdbBulk item, double score);
    /* Callback to handle a ziplist-based sorted set value */
    RdbRes (*handleZsetZL)(RdbParser *p, void *userData, RdbBulk ziplist);
    /* Callback to handle a listpack-based sorted set value */
    RdbRes (*handleZsetLP)(RdbParser *p, void *userData, RdbBulk listpack);

    /* Callback to handle function code */
    RdbRes (*handleFunction)(RdbParser *p, void *userData, RdbBulk func);
    /* Callback to handle module. Currently only reports about the name & size. */
    RdbRes (*handleModule)(RdbParser *p, void *userData, RdbBulk moduleName, size_t serializedSize);

    /* Callback to handle a stream key with listpack value */
    RdbRes (*handleStreamLP)(RdbParser *p, void *userData, RdbBulk nodekey, RdbBulk streamLP);

    /* Callback to handle a Roaring bitmap value (RDB_TYPE_BITMAP, v16+). `byteLen` is the
     * length in bytes of the equivalent plain string bitmap (what STRLEN returns), not
     * the size of the serialized data. `roaring` is the bitmap in the 64-bit portable
     * serialization format of Roaring (RoaringFormatSpec). */
    RdbRes (*handleBitmapRoaring)(RdbParser *p, void *userData, uint64_t byteLen, RdbBulk roaring);

} RdbHandlersStructCallbacks;

/****************************************************************
 * Redis Data Type Callbacks for Registration (handlers Level 2)
 *
 * This level of callback registration is adequate when the focus is solely on
 * the logical data types within the database, such as to export the data to
 * another framework or investigate the content of the data.
 ****************************************************************/

typedef struct RdbHandlersDataCallbacks {
    HANDLERS_COMMON_CALLBACKS
    /* Callback to handle the value of a string key */
    RdbRes (*handleStringValue)(RdbParser *p, void *userData, RdbBulk str);
    /* Callback to handle an item from a list */
    RdbRes (*handleListItem)(RdbParser *p, void *userData, RdbBulk item);
    /* Callback to handle a field-value pair within a hash */
    RdbRes (*handleHashField)(RdbParser *p, void *userData, RdbBulk field, RdbBulk value, int64_t expireAt);
    /* Callback to handle a member within a set. expireAt -1 if not set. */
    RdbRes (*handleSetMember)(RdbParser *p, void *userData, RdbBulk member, int64_t expireAt);
    /* Callback to handle a member within a sorted set along with its score */
    RdbRes (*handleZsetMember)(RdbParser *p, void *userData, RdbBulk member, double score);
    /* Callback to handle function code */
    RdbRes (*handleFunction)(RdbParser *p, void *userData, RdbBulk func);
    /* Callback to handle module. Currently only reports about the name & size */
    RdbRes (*handleModule)(RdbParser *p, void *userData, RdbBulk moduleName, size_t serializedSize);
    
    /****************************************************************
     * Stream cb - invoked in this order for each stream key. Indentation represent nesting.
     *   handleStreamMetadata(meta)
     *   handleStreamItem(id, field, value, itemsLeft)        [repeated per entry/field]
     *   handleStreamNewCGroup(grpName, meta)                 [per consumer group]
     *     handleStreamCGroupPendingEntry(entry)              [per group PEL entry]
     *     handleStreamNewConsumer(consName, meta)            [per consumer]
     *       handleStreamConsumerPendingEntry(id)             [per consumer PEL entry]
     *     handleStreamNackZoneEntry(id, itemsLeft)           [per NACKed entry, v14+]
     *   handleStreamIdmpMeta(meta)                           [once, if IDMP enabled]
     *     handleStreamIdmpProducer(producer)                 [per producer]
     *       handleStreamIdmpEntry(entry)                     [per IID mapping]
     ****************************************************************/
    /* Callback to handle metadata associated with a stream */
    RdbRes (*handleStreamMetadata)(RdbParser *p, void *userData, RdbStreamMeta *meta);
    /* Callback to handle an item within a stream along with its field and value */
    RdbRes (*handleStreamItem)(RdbParser *p, void *userData, RdbStreamID *id, RdbBulk field, RdbBulk value, int64_t itemsLeft);
    /* Callback to handle the creation of a new consumer group within a stream */
    RdbRes (*handleStreamNewCGroup)(RdbParser *p, void *userData, RdbBulk grpName, RdbStreamGroupMeta *meta);
    /* Callback to handle a pending entry within a consumer group */
    RdbRes (*handleStreamCGroupPendingEntry)(RdbParser *p, void *userData, RdbStreamPendingEntry *pendingEntry);
    /* Callback to handle the creation of a new consumer within a stream */
    RdbRes (*handleStreamNewConsumer)(RdbParser *p, void *userData, RdbBulk consName, RdbStreamConsumerMeta *meta);
    /* Callback to handle a pending entry within a consumer */
    RdbRes (*handleStreamConsumerPendingEntry)(RdbParser *p, void *userData, RdbStreamID *streamId);
    /* Callback to handle a NACK-zone entry (RDB_TYPE_STREAM_LISTPACKS_5, v14+) */
    RdbRes (*handleStreamNackZoneEntry)(RdbParser *p, void *userData, RdbStreamID *id, int64_t itemsLeft);
    /* Callback to handle IDMP (Idempotent Message Producer) metadata for a stream */
    RdbRes (*handleStreamIdmpMeta)(RdbParser *p, void *userData, RdbStreamIdmpMeta *meta);
    /* Callback to handle start of a new IDMP producer */
    RdbRes (*handleStreamIdmpProducer)(RdbParser *p, void *userData, RdbStreamIdmpProducer *producer);
    /* Callback to handle an IDMP entry (iid -> stream_id mapping) */
    RdbRes (*handleStreamIdmpEntry)(RdbParser *p, void *userData, RdbStreamIdmpEntry *entry);

    /****************************************************************
     * Array cb (RDB_TYPE_ARRAY, v14+) - invoked in this order per array key:
     *   handleArrayMetadata(count, insertIdx)              [once]
     *   handleArrayElement(idx, value)                     [repeated count times, ascending idx]
     *
     * insertIdx == RDB_ARRAY_INSERT_IDX_NONE means the array was saved with no
     * insert cursor. Otherwise it carries the persisted insert_idx value.
     ****************************************************************/
    /* Callback to handle metadata for an array */
    RdbRes (*handleArrayMetadata)(RdbParser *p, void *userData, uint64_t count, uint64_t insertIdx);
    /* Callback to handle a single array element */
    RdbRes (*handleArrayElement)(RdbParser *p, void *userData, uint64_t idx, RdbBulk value);

    /****************************************************************
     * Bitmap cb (RDB_TYPE_BITMAP, v16+) - invoked in this order per bitmap key:
     *   handleBitmapMetadata(byteLen, numChunks)           [once]
     *   handleBitmapChunk(offset, chunk)                   [repeated numChunks times, ascending offset]
     *
     * A Roaring bitmap is reported as the plain string bitmap it stands for,
     * without ever building that string: `byteLen` is its length in bytes and
     * each chunk carries the bytes of it that start at byte `offset`. There is
     * one chunk per Roaring container, of at most 8192 bytes, trimmed so that
     * its first and last bytes are not zero. Chunks don't overlap, and every
     * byte that no chunk covers is zero - including up to `byteLen`, which
     * may lie beyond the end of the last chunk.
     ****************************************************************/
    /* Callback to handle metadata for a bitmap */
    RdbRes (*handleBitmapMetadata)(RdbParser *p, void *userData, uint64_t byteLen, uint64_t numChunks);
    /* Callback to handle a chunk of consecutive bytes of a bitmap */
    RdbRes (*handleBitmapChunk)(RdbParser *p, void *userData, uint64_t offset, RdbBulk chunk);

} RdbHandlersDataCallbacks;

/****************************************************************
 * Parser creation and deletion
 ****************************************************************/
_LIBRDB_API RdbParser *RDB_createParserRdb(RdbMemAlloc *memAlloc);
_LIBRDB_API void RDB_deleteParser(RdbParser *p);

/****************************************************************
 * Execute parser
 ****************************************************************/
_LIBRDB_API RdbStatus RDB_parse(RdbParser *p);

/* parse in mem buffers without a reader */
_LIBRDB_API RdbStatus RDB_parseBuff(RdbParser *p,
                                    unsigned char *buff,
                                    size_t size, int isEOF);

/****************************************************************
 * Create Reader
 *
 * The built-in readers should be sufficient for most purposes. However, if they
 * do not meet your specific needs, you can use the `RDB_createReaderRdb()`
 * helper function to create a custom reader with its own reader function. The
 * built-in reader file (readerFile.c) can serve as a code reference for this
 * purpose.
 *
 * Used by:   RDBX_createReaderFile
 *           <user-defined-reader>
 *
 * TODO:     The parser only supports reading asynchrnously (non-blocking)
 *           through RDB_parseBuff() API. It is required to Extend parser for
 *           readers to support non-blocking mode as well. Currently the provided
 *           reader-function (RdbReaderFunc) can only:
 *           - Read the entire request and return RDB_STATUS_OK
 *           - Or, read none and return RDB_STATUS_WAIT_MORE_DATA
 *           - Or, return RDB_STATUS_ERROR
 ****************************************************************/
_LIBRDB_API RdbReader *RDB_createReaderRdb(RdbParser *p,
                                           RdbReaderFunc r,
                                           void *readerData,
                                           RdbFreeFunc freeReaderData);

/****************************************************************
 * Create Handlers
 *
 * Create set of handlers, at requested level (lvl), to be filled up with
 * callback handlers.
 *
 * Used by:  RDBX_createHandlersToJson
 *           RDBX_createHandlersFilterKey
 *           <user-defined-handlers>
 ****************************************************************/
_LIBRDB_API RdbHandlers *RDB_createHandlersRaw(RdbParser *p,
                                               RdbHandlersRawCallbacks *callbacks,
                                               void *userData,
                                               RdbFreeFunc freeUserData);

_LIBRDB_API RdbHandlers *RDB_createHandlersStruct(RdbParser *p,
                                                  RdbHandlersStructCallbacks *callbacks,
                                                  void *userData,
                                                  RdbFreeFunc freeUserData);

_LIBRDB_API RdbHandlers *RDB_createHandlersData(RdbParser *p,
                                                RdbHandlersDataCallbacks *callbacks,
                                                void *userData,
                                                RdbFreeFunc freeUserData);

/****************************************************************
 * Handlers prevent data propagation
 *
 * When Handlers is being called by the parser, it can decide not to propagate
 * the data to the next Handlers in-line. It can  be useful to implement sets of
 * Handlers as Filters. Use this function only from inside Handlers callbacks.
 * As reference, see implementation of RDBX_createHandlersFilterKey
 ****************************************************************/
_LIBRDB_API void RDB_dontPropagate(RdbParser *p);

/****************************************************************
 * Parser setters & getters
 ****************************************************************/

/* set deep integrity check */
_LIBRDB_API void RDB_setDeepIntegCheck(RdbParser *p, int deep);

/* get number of bytes processed so far */
_LIBRDB_API size_t RDB_getBytesProcessed(RdbParser *p);

/* get current state of the parser */
_LIBRDB_API RdbState RDB_getState(RdbParser *p);

/* get number of handlers registered at given level */
_LIBRDB_API int RDB_getNumHandlers(RdbParser *p, RdbHandlersLevel lvl);

/* To ignore on checksum error. Else parser return RDB_ERR_CHECKSUM_FAILURE */
_LIBRDB_API void RDB_IgnoreChecksum(RdbParser *p);

/* There could be relatively large strings stored within Redis, which are
 * subsequently also present in the RDB. This is especially true for collections
 * of strings. In situations like this, if the parser is configured to read
 * raw data (using RDB_createHandlersRaw), it could potentially lead to memory
 * problems in data path. By establishing a MaxRawSize threshold, the size of
 * raw data can be restricted, and if this threshold is exceeded, the parser will
 * terminate its operation. The default threshold is unlimited. Can be set by
 * several handlers, the lowest value is kept. */
_LIBRDB_API void RDB_setMaxRawSize(RdbParser *p, size_t maxSize);
_LIBRDB_API size_t RDB_getMaxRawSize(RdbParser *p); /* SIZE_MAX if not set */

/* RDB_setRawKeyRehandle - Re-handle at DATA level a key that exceeds RDB_setMaxRawSize(),
 * instead of failing the parsing. Once such key (aggregated for RAW handlers) exceeds the
 * max size, the parser hands it over to the DATA-level handlers without waiting for the
 * entire key to be read, so peak memory stays about the max size (plus one item, since
 * a key is handed over only between whole items). Exception: a hash-template key (RDB
 * v15) that is rewritten into self-contained form is handed over only once read entirely.
 *
 * Already-read bytes are replayed and the rest is read directly from the reader. RAW
 * handlers get no `handleBegin`, `handleFrag`, `handleEnd` or another `handleNewKey` for
 * such key. `handleEndKey` and the value callbacks go to the DATA handlers, which are
 * expected to share context with the RAW handlers.
 *
 * Optional `cb` is called (at most once per key) when the key exceeds the max size, right
 * before it is handed over. `sizeSoFar` is a lower bound of the final raw size of the key.
 * `canRehandle` is 0 if the key can't be handed over: a module key, a string (a command
 * sends it whole as well), a key with key-metadata (RDB v13+), or no DATA-level handlers.
 * Then `cb` decides: return an error to fail the key, or RDB_OK to let it stay RAW, above
 * the max size. Without `cb` the parsing fails.
 *
 * Can be called by several RAW handlers, all the callbacks are called (once).
 * Returns RDB_OK, or RDB_ERR_FAIL_ALLOC. */
typedef RdbRes (*RdbRehandleKeyCb)(RdbParser *p, void *userData, size_t sizeSoFar, int canRehandle);
_LIBRDB_API RdbRes RDB_setRawKeyRehandle(RdbParser *p, RdbRehandleKeyCb cb, void *userData);

/* Following function returns a hint for the total number of items in the current
 * parsed key context - to assist with memory allocation or other optimizations.
 * If hint is not available, then return -1. */
_LIBRDB_API int64_t RDB_getNumItemsHint(RdbParser *p);

/****************************************************************
 * Logger
 ****************************************************************/
/* Set the logging level for the parser */
_LIBRDB_API void RDB_setLogLevel(RdbParser *p, RdbLogLevel l);

/* Set a custom logger callback function */
_LIBRDB_API void RDB_setLogger(RdbParser *p, RdbLoggerCB f);

/* Log a message with the specified log level */
#ifdef __GNUC__
_LIBRDB_API void RDB_log(RdbParser *p, RdbLogLevel lvl, const char *format, ...)
                         __attribute__((format(printf, 3, 4)));
#else
_LIBRDB_API void RDB_log(RdbParser *p, RdbLogLevel lvl, const char *format, ...);
#endif

/* To hide keys in logs by printing first 8 hex digits of SHA256(key) instead of 
 * printing the key itself */
_LIBRDB_API void RDB_hideKeysInLog(RdbParser *p);

/****************************************************************
 * Pause the Parser
 *
 * the parser can be configured with a pause interval that specifies the number
 * of bytes to be processed before pausing. This means that each time the parser
 * is invoked, it will continue parsing until it has processed a number of bytes
 * equal to or greater than the configured interval, at which point it will
 * automatically pause and return 'RDB_STATUS_PAUSED' in order to allow the
 * application to perform other tasks. It is also possible to pause the parser
 * by the callbacks by calling RDB_pauseParser()
 ****************************************************************/
_LIBRDB_API void RDB_setPauseInterval(RdbParser *p, size_t interval);

_LIBRDB_API void RDB_pauseParser(RdbParser *p);

/****************************************************************
 * Error Handling
 *
 * If the parser, or attached built-in handlers or reader got failed, they will
 * make an internal call to `RDB_reportError` to keep the error. The way to the
 * app to retrieve the error is via `RDB_getErrorCode` and `RDB_getErrorMessage`.
 *
 * Likewise, if one of the app's callback handlers got failed, it should report
 * the error to the parser by function `RDB_reportError` and also can provide
 * description to the error. Either way, app's callbaack must return the error
 * code. (See RdbRes enum for valid range of user-defined error-code to app to
 * report).
 ****************************************************************/
_LIBRDB_API RdbRes RDB_getErrorCode(RdbParser *p);
_LIBRDB_API const char *RDB_getErrorMessage(RdbParser *p);
#ifdef __GNUC__
_LIBRDB_API void RDB_reportError(RdbParser *p, RdbRes e, const char *msg, ...)
                                        __attribute__((format(printf, 3, 4)));
#else
_LIBRDB_API void RDB_reportError(RdbParser *p, RdbRes e, const char *msg, ...);
#endif

/****************************************************************
 * Memory management
 *
 * User can configure his own set of malloc/free functions via structure
 * RdbMemAlloc
 *
 * If library is used in a multi-threaded application, then functions must be
 * thread safe. In that case, library is thread-safe as well.
 *
 * When functions are not set or set to NULL then, they are set to internal
 * routines that use the standard library functions malloc() and free()
 *
 * Optimizing Bulk Allocation
 *
 * On callback, sometimes the client application need to receive the processed
 * payload wrapped in specific structure, such as, with additional header. To
 * save the extra copy, the app can provide the parser its own allocator only
 * for RdbBulk (and specify that bulkAllocType is of type RDB_BULK_ALLOC_EXTERN).
 * In that case the parser will allocate with provided allocation function and
 * copy the plain payload along with '\0' termination (without any headers or
 * trailers). Note that actual allocation sometimes might be larger than than
 * RDB_bulkLen + 1 (Plus one for the termination character).
 *
 * On the other hand, if the parser heap allocation is sufficient, and the
 * client application doesn't care about the wrapping structure of RdbBulk,
 * then set bulkAllocType to RDB_BULK_ALLOC_HEAP. Note that `RDB_bulkClone` in
 * that case will only increment refcount.
 *
 * If the client app not going to use too much `RDB_bulkClone` (cloning bulks.
 * See below.) then it is better to set RDB_BULK_ALLOC_STACK, such that, when
 * possible allocation quickly be made on internal stack.
 *
 * As mentioned above, RDB_BULK_ALLOC_EXTERN can help to avoid redundant copies
 * of bulks. Yet, there are some cases that the parser can avoid bulk allocation
 * of any type because the data is already available in memory, either because
 * data prefetched, preceding in-memory decompress chunk of data, etc. If the
 * application wants to optimize those cases as well along with external
 * allocator, it can configure bulkAllocType to RDB_BULK_ALLOC_EXTERN_OPT. But
 * then not all the given RdbBulk to callbacks will be allocated by provided
 * allocation function and the app's callback cannot make any assumption about
 * RdbBulk allocation. To decide in this case if given RdbBulk is actually
 * allocated by configured external allocator or only reference another section
 * of memory, the callback will need to assist function `RDB_isRefBulk`.
 ****************************************************************/
struct RdbMemAlloc {
    void *(*malloc)(size_t size);
    void *(*realloc)(void *ptr, size_t size);
    void (*free)(void *ptr);

    RdbBulkAllocType bulkAllocType;

    /* appBulk is relevant only if bulkAllocType equals RDB_BULK_ALLOC_EXTERN or
     * RDB_BULK_ALLOC_EXTERN_OPT */
    struct {
        void *(*alloc)(size_t size);
        void *(*clone)(void *ptr, size_t size); /* prefer refcount than actual copy */
        void (*free)(void *ptr);
    } appBulk;
};

/* Memory allocation functions to be used by Reader & Handlers extensions */
void *RDB_alloc(RdbParser *p, size_t size);
void *RDB_realloc(RdbParser *p, void *ptr, size_t size);
void RDB_free(RdbParser *p, void *ptr);

/****************************************************************
 * RdbBulk - native c-string alike
 *
 * The purpose of RdbBulk is to give native c-string feeling, yet hiding whether
 * it actually allocated behind on stack, heap, reference another memory, or
 * externally allocated by user supplied RdbBulk allocation function.
 *
 * You can print RdbBulk with printf() as there is an implicit \0 at the
 * end of the string. However the string is binary safe and can contain
 * \0 characters in the middle. The length is stored out of bound and can be
 * queried by function RDB_bulkLen() only from the handlers callbacks.
 *
 * In order to process the string behind the current call-stack,  function
 * `RDB_bulkClone()` is the way to clone a string, within callback context only!
 * If bulk allocated on stack (default of bulkAllocType) or reference another
 * memory, then the function will malloc memory on heap and return a copy to the
 * user. If allocated on heap, then just a refcount will be incremented.
 *
 * IF configured external allocator, then corresponding clone callback will be
 * made, giving the opportunity to the application client to clone in its own
 * way. In that mode the parser will only copy afterward the plain payload along
 * with '\0' termination (It might seem like redundant to application to clone
 * something that it knows to work with natively, but it is still required for
 * 3rd party handlers that only familiar with the parser API).
 *
 * Note that the returned value of RDB_bulkClone has a distinct typedef, called
 * RdbBulkCopy, in order to differentiate the functions that are allowed to apply
 * on RdbBulk than the one allowed to apply on RdbBulkCopy.
 ****************************************************************/
_LIBRDB_API  RdbBulkCopy RDB_bulkClone(RdbParser *p, RdbBulk b);

_LIBRDB_API  RdbBulkCopy RDB_bulkCopyClone(RdbParser *p, RdbBulkCopy b, size_t len);

_LIBRDB_API  void RDB_bulkCopyFree(RdbParser *p, RdbBulkCopy b);

_LIBRDB_API  size_t RDB_bulkLen(RdbParser *p, RdbBulk b);

int RDB_isRefBulk(RdbParser *p, RdbBulk b);

/****************************************************************
 * Multiple levels registration
 * Some of the more advanced configuration might require parsing different data
 * types at different levels of the parser.
 *
 * The callbacks that are common to all levels (lookup HANDLERS_COMMON_CALLBACKS),
 * if registered at different levels then all of them will be called, one by one,
 * starting from level 0.
 *
 * As for the callbacks of RDB object types, each level has its own way to
 * handle the data with distinct set of callbacks interfaces. In case of multiple
 * levels registration, the application should configure for each RDB data type
 * at what level it is needed to get parsed by calling `RDB_handleByLevel()`.
 * Otherwise, the parser will resolve it by parsing and calling handlers that are
 * registered at lowest level.
 *****************************************************************/
typedef enum RdbDataType {
    RDB_DATA_TYPE_STRING=0,
    RDB_DATA_TYPE_LIST,
    RDB_DATA_TYPE_SET,
    RDB_DATA_TYPE_ZSET,
    RDB_DATA_TYPE_HASH,
    RDB_DATA_TYPE_MODULE,
    RDB_DATA_TYPE_STREAM,
    RDB_DATA_TYPE_FUNCTION,
    RDB_DATA_TYPE_ARRAY,   /* Sparse array (RDB v14+, RDB_TYPE_ARRAY) */
    RDB_DATA_TYPE_BITMAP,  /* Roaring bitmap (RDB v16+, RDB_TYPE_BITMAP) */
    RDB_DATA_TYPE_MAX
} RdbDataType;

/* Return 0 on success, 1 otherwise. Can be called at any point along parsing
 * (Useful after parsing source rdb version) */
_LIBRDB_API int RDB_handleByLevel(RdbParser *p,
                                  RdbDataType t,
                                  RdbHandlersLevel lvl);

/*****************************************************************
 * LIBRDB Versioning
 *
 * Follows the semantic semver versioning convention
 *****************************************************************/

_LIBRDB_API const char* RDB_getLibVersion(int* major, int* minor, int* patch);

_LIBRDB_API int RDB_getMaxSuppportRdbVersion(void);

#ifdef __cplusplus
}
#endif

#endif //LIBRDB_API_H
