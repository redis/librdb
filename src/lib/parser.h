#ifndef LIBRDB_PARSER_H
#define LIBRDB_PARSER_H

#include <stdio.h>
#include <stdlib.h>
#include "defines.h"
#include "../../api/librdb-api.h"
#include "../../deps/redis/listpack.h"


/* Max error message length. Chain one or more recorded error messages. */
#define MAX_ERROR_MSG 2048
/* When reaching configured offset, keep overwrite the last error message */
#define LAST_ERR_MSG_OFFSET 1600

#define MAX_APP_BULKS 2
#define NOP /*no-op*/
#define IF_NOT_OK_RETURN(cmd) do {RdbStatus s; s = cmd; if (unlikely(s!=RDB_STATUS_OK)) return s;} while (0)

/* parser internal status value. Not exposed at to the caller.
 * Saves us another stopping condition in main loop. */
#define RDB_STATUS_ENDED 999

/* parser internal status value. Not exposed at to the caller. Returned (via
 * aggregator) by a raw parsing-element that must be abandoned, since the key was
 * handed over from RAW to DATA level in the middle of it. Handled by main loop. */
#define RDB_STATUS_REHANDLE 998

#define RAW_AGG_FIRST_STATIC_BUFF_LEN (1024*32)

#define RDB_OPCODE_MAX 255

#define UNUSED(...) unused( (void *) NULL, __VA_ARGS__);
static inline void unused(void *dummy, ...) { (void)(dummy);}

/* Used by the parser to call all registered handlers, across levels */
#define CALL_COMMON_HANDLERS_CB(p, callback, ...)  \
    __CALL_COMMON_HANDLERS_CB(p, callback, h->userData, __VA_ARGS__)
#define CALL_COMMON_HANDLERS_CB_NO_ARGS(p, callback) \
    __CALL_COMMON_HANDLERS_CB(p, callback, h->userData)
#define __CALL_COMMON_HANDLERS_CB(p, callback, ...) \
  do { \
    for (RdbHandlers *h = p->firstHandlers; h ; h = h->next) { \
        if (h->h.common.callback) { \
            p->errorCode = h->h.common.callback(p, __VA_ARGS__); \
            if (unlikely(p->errorCode != RDB_OK)) { \
                if (p->errorCode == RDB_OK_DONT_PROPAGATE) { \
                    p->errorCode = RDB_OK; \
                    /* skip all handlers until next level */ \
                    RdbHandlersLevel currLevel = h->level; \
                    while ( (h->next) && (h->next->level == currLevel) ) h = h->next; \
                    continue; \
                } \
                return RDB_STATUS_ERROR; \
            } \
        } \
    } \
    p->appCbCtx.numBulks = 0; \
  } while (0)

/* Used by the parser to call all registered handlers, for given level */
#define CALL_HANDLERS_CB(p, finalize_cmd, lvl,level_and_callback, ...) \
    __CALL_HANDLERS_CB(p, finalize_cmd, lvl,level_and_callback, h->userData, __VA_ARGS__)
#define CALL_HANDLERS_CB_NO_ARGS(p, finalize_cmd, lvl,level_and_callback) \
    __CALL_HANDLERS_CB(p, finalize_cmd, lvl,level_and_callback, h->userData)
#define __CALL_HANDLERS_CB(p, finalize_cmd, lvl,level_and_callback, ...) \
  do { \
    RdbHandlers *h = p->handlers[lvl]; \
    for (int ii = 0 ; ii < p->numHandlers[lvl] ; ++ii) { \
        if (h->h.level_and_callback) { \
            p->errorCode = h->h.level_and_callback(p, __VA_ARGS__);\
            if (unlikely(p->errorCode != RDB_OK)) { \
                if (p->errorCode == RDB_OK_DONT_PROPAGATE) { \
                    p->errorCode = RDB_OK; \
                    break; /* Don't propagate to next handler */ \
                } \
                finalize_cmd; \
                return RDB_STATUS_ERROR; \
            } \
        } \
        h = h->next; \
    } \
    p->appCbCtx.numBulks = 0; \
    finalize_cmd; \
  } while (0)

typedef uint64_t (*CrcFunc)(uint64_t, const unsigned char *, uint64_t);

typedef enum BulkType {
    BULK_TYPE_STACK,    /* from stack bulk */
    BULK_TYPE_HEAP,     /* from heap bulk */
    BULK_TYPE_EXTERN,   /* from external allocator */
    BULK_TYPE_REF,      /* Reference another memory bulk */
    BULK_TYPE_MAX
} BulkType;

typedef struct BulkInfo {
    BulkType bulkType;
    void *ref;
    size_t len;    /* allocation size, not including '\0' at the end */
    size_t written;
    struct BulkInfo *next;
} BulkInfo;

/* Allocation requests from the parser to BulkPool */
typedef enum {
    /* Allocate for internal use of the parser */
    RQ_ALLOC, /* either alloc from internal stack or heap */
    RQ_ALLOC_REF, /*placement-new*/
    /* Allocate RdbBulk in order to pass it to app callbacks */
    RQ_ALLOC_APP_BULK,
    RQ_ALLOC_APP_BULK_REF,
    RQ_ALLOC_MAX
} AllocTypeRq;

/* Unmanaged allocation requests from the parser */
typedef enum {
    /* Allocate for internal use of the parser */
    UNMNG_RQ_ALLOC,
    UNMNG_RQ_ALLOC_REF,
    /* Allocate RdbBulk in order to pass it to app callbacks */
    UNMNG_RQ_ALLOC_APP_BULK,
    UNMNG_RQ_ALLOC_APP_BULK_REF,
    UNMNG_RQ_ALLOC_MAX
} AllocUnmngTypeRq;

typedef enum ParsingElementType {
    /* Common elements */
    PE_RDB_HEADER,
    PE_NEXT_RDB_TYPE,
    PE_AUX_FIELD,
    PE_SELECT_DB,
    PE_SLOT_INFO,
    PE_RESIZE_DB,
    PE_EXPIRETIME,
    PE_EXPIRETIMEMSEC,
    PE_FREQ,
    PE_IDLE,
    PE_KEY_NOEVICT,
    __PE_SLOT_NUM,
    __PE_RAM_LRU,  /* Redis Enterprise specific */

    PE_NEW_KEY,
    PE_END_KEY,

    /* parsing data types */
    PE_STRING,
    PE_LIST,
    PE_QUICKLIST,
    PE_LIST_ZL,
    PE_HASH,
    PE_HASH_META,
    PE_HASH_ZL,
    PE_HASH_LP,
    PE_HASH_LP_EX,
    PE_HASH_ZM,
    PE_SET,
    PE_SET_META,           /* RDB_TYPE_SET_METADATA (v17): plain set with member expiry */
    PE_SET_IS,
    PE_SET_LP,
    PE_SET_LP_EX,          /* RDB_TYPE_SET_LISTPACK_EX (v17): listpack set with member expiry */
    PE_ZSET,
    PE_ZSET_2,
    PE_ZSET_ZL,
    PE_ZSET_LP,
    PE_MODULE,
    PE_FUNCTION,
    PE_MODULE_AUX,
    PE_STREAM_LP,
    PE_ARRAY,
    PE_BITMAP,             /* RDB_TYPE_BITMAP (v16) */
    PE_HASH_TEMPLATE,      /* top-level RDB_OPCODE_HASH_TEMPLATE record (v15) */
    PE_HASH_TMPL_LP_REF,   /* RDB_TYPE_HASH_TMPL_LP_REF (v15) */
    PE_HASH_TMPL_ARRAY_REF,/* RDB_TYPE_HASH_TMPL_ARRAY_REF (v15) */
    PE_HASH_TMPL_SELF,     /* RDB_TYPE_HASH_TMPL_LP / _ARRAY, self-contained (v15) */

    /* parsing raw data types */
    PE_RAW_NEW_KEY,
    PE_RAW_END_KEY,
    PE_RAW_STRING,
    PE_RAW_LIST,
    PE_RAW_QUICKLIST,
    PE_RAW_LIST_ZL,
    PE_RAW_HASH,
    PE_RAW_HASH_META,
    PE_RAW_HASH_ZL,
    PE_RAW_HASH_LP,
    PE_RAW_HASH_LP_EX,
    PE_RAW_HASH_ZM,
    PE_RAW_SET,
    PE_RAW_SET_META,
    PE_RAW_SET_IS,
    PE_RAW_SET_LP,
    PE_RAW_SET_LP_EX,
    PE_RAW_ZSET,
    PE_RAW_ZSET_2,
    PE_RAW_ZSET_ZL,
    PE_RAW_ZSET_LP,
    PE_RAW_MODULE,
    PE_RAW_MODULE_AUX,
    PE_RAW_STREAM_LP,
    PE_RAW_KEY_META,
    PE_RAW_ARRAY,
    PE_RAW_BITMAP,              /* RDB_TYPE_BITMAP (v16) */
    PE_RAW_HASH_TMPL_LP_REF,    /* RDB_TYPE_HASH_TMPL_LP_REF -> self-contained RESTORE (v15) */
    PE_RAW_HASH_TMPL_ARRAY_REF, /* RDB_TYPE_HASH_TMPL_ARRAY_REF -> self-contained RESTORE (v15) */
    PE_RAW_HASH_TMPL_SELF,      /* RDB_TYPE_HASH_TMPL_LP / _ARRAY, self-contained (v15) */

    PE_END_OF_FILE,
    PE_MAX
} ParsingElementType;

typedef struct BulkPool BulkPool; /* fwd decl */

typedef RdbStatus (*ParsingElementFunc) (RdbParser *p);
typedef RdbStatus (*ReadRdbFunc)(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **out);

typedef struct ParsingElementInfo {
    ParsingElementFunc func;
    const char *funcname;
    const char *description;
} ParsingElementInfo;

typedef struct {
    uint64_t numNodes;
} ElementListCtx;

typedef struct {
    uint64_t count;        /* total elements */
    uint64_t elementsLeft; /* elements remaining to read */
} ElementArrayCtx;

typedef struct {
    uint64_t byteLen;      /* logical length of the bitmap, in bytes */
} ElementRawBitmapCtx;

typedef struct {
    uint64_t left;
    int64_t sexpireMinMsec; /* RDB_TYPE_SET_METADATA: min expiry, member TTLs are relative to it */
} ElementSetCtx;

typedef struct {
    uint64_t left;
} ElementZsetCtx;

typedef struct {
    uint64_t numFields;
    uint64_t visitingField;
    int64_t hexpireMinMsec;
} ElementHashCtx;

/* One hash template (v15): saved-id -> ordered field names. Field-name
 * buffers are owned by the registry and referenced by REF-encoded hashes. */
typedef struct {
    uint64_t fieldCount;     /* declared number of fields */
    uint64_t fieldsCap;      /* allocated slots of 'fields'/'fieldLens'. Grows as
                              * the fields are read, up to fieldCount */
    unsigned char **fields;  /* fieldsCap field-name buffers (NUL-terminated) */
    size_t *fieldLens;
} HashTemplate;

typedef struct {
    uint64_t numFields;
    uint64_t visitingField;
    HashTemplate *tmpl;      /* resolved template: a registry entry (REF forms) or
                              * &selfTmpl (self-contained forms) */
    HashTemplate selfTmpl;   /* self-contained forms (v15): inline template, not in
                              * the registry. Freed at end-of-key / parser delete. */
} ElementHashTmplCtx;

typedef struct {
    uint64_t moduleId;
    size_t startBytesRead; /* to evaluate how many bytes in total of current module */
} ElementModuleCtx;

typedef struct {
    uint64_t numListPacks;
    RdbStreamMeta streamMeta;
    uint64_t cgroupsLeft;
    uint64_t pelLeft; /* pending entry list */
    RdbStreamPendingEntry pel;
    uint64_t consumersLeft;
    struct {
        uint64_t pelLeft;
    } consumer; /* current processed consumer */
    uint64_t nackedLeft;  /* NACKs remaining (RDB_TYPE_STREAM_LISTPACKS_5, v14+). */
    /* IDMP (Idempotent Message Producer) fields for RDB_TYPE_STREAM_LISTPACKS_4 */
    uint64_t idmpProducersLeft;
    uint64_t idmpEntriesLeft;
    uint64_t idmpDuration;      /* IDMP duration in seconds */
    uint64_t idmpMaxEntries;    /* Max IIDs per producer */
    uint64_t idmpNumProducers;  /* Total number of producers (for meta callback) */
    RdbStreamID idmpEntryStreamId; /* Temp storage for entry stream ID across safe state */
} ElementStreamCtx;

typedef struct {
    RdbKeyInfo info;      /* key info (passed to app on handleNewKey cb) */
    ParsingElementType parsingElemType;
    RdbHandlersLevel handleByLevel;
    int64_t numItemsHint; /* hint for the total number of items in the current parsed key. -1 if unknown */
    /* key metadata fields */
    uint64_t metaClassesLeft; /* number of metadata classes remaining to parse */
} ElementKeyCtx;

typedef struct {
    unsigned char **buff;
    uint64_t len, clen, uclen, encoding;
    int isencoded;
} ElementRawStringCtx;

typedef struct {
    uint64_t numNodes;
    uint64_t container;
} ElementRawListCtx;

typedef struct {
    uint64_t numItems;
} ElementRawSetCtx;

typedef struct {
    uint64_t numItems;
} ElementRawZsetCtx;

typedef struct {
    uint64_t numFields;
    uint64_t  visitField;
} ElementRawHashCtx;

typedef struct {
    uint64_t moduleid;
    uint64_t when_opcode;
    uint64_t when;
} ElementRawModuleAux;

typedef struct {
    uint64_t lpLeft;
    uint64_t cgroupsLeft;
    uint64_t globPelLeft; /* global pending entries left to read */
    uint64_t consumersLeft;
    uint64_t consPelSize; /* number of pending IDs of current consumer */
    uint64_t nackedLeft; /* NACKs remaining (RDB_TYPE_STREAM_LISTPACKS_5, v14+). */
    /* IDMP (Idempotent Message Producer) fields for RDB_TYPE_STREAM_LISTPACKS_4 */
    uint64_t idmpProducersLeft;
    uint64_t idmpEntriesLeft;
} ElementRawStreamCtx;

typedef struct {
    uint64_t count;         /* total elements */
    uint64_t elementsLeft;  /* elements remaining to walk */
} ElementRawArrayCtx;

typedef struct ElementCtx {
    ElementKeyCtx key;
    ElementListCtx list;
    ElementSetCtx set;
    ElementZsetCtx zset;
    ElementHashCtx hash;
    ElementModuleCtx module;
    ElementStreamCtx stream;
    ElementArrayCtx array;
    ElementHashTmplCtx hashTmpl;

    /* raw elements context */
    ElementRawStringCtx rawString;
    ElementRawListCtx rawList;
    ElementRawSetCtx rawSet;
    ElementRawZsetCtx rawZset;
    ElementRawHashCtx rawHash;
    ElementRawModuleAux rawModAux;
    ElementRawStreamCtx rawStream;
    ElementRawArrayCtx rawArray;
    ElementRawBitmapCtx rawBitmap;

    int state;  /* parsing-element state */
} ElementCtx;

/* The parser can handle one level of nested parsing-elements (PE), whereby a PE
 * may be called by another PE and control is returned to the caller once the
 * parsing of sub-element is complete. Currently, this functionality is only
 * utilized to call raw string PE to parse individual string elements. */
typedef struct ParsingSubElement {

    /* let callee knows which element and state to callback once done */
    ParsingElementType callerElm;
    int stateToReturn;

    BulkInfo bulkResult;  /* unmanaged bulk (Callee alloc -> caller release) */
} ParsingSubElement;

typedef struct AppCallbackCtx {
    /* The array bulks[] keep RdbBulks metadata out of band and available by need
     * for operations by next callback, such as bulk length, or how to clone,
     * etc. Note that keeping bulks metadata out-of-band (i.e. not sequentially
     * in memory with a preceding header) is essential in case when bulkAllocType
     * is set to external since external allocations expect to receive only bare
     * data. It is also essential when referenced another memory in order to
     * avoid yet another allocation. */
    BulkInfo *bulks[MAX_APP_BULKS];
    int numBulks;  /* reset to 0 after each HANDLERS_CB */
} AppCallbackCtx;

/* Registered by RDB_setRawKeyRehandle() */
typedef struct RehandleNotifier {
    RdbRehandleKeyCb cb;
    void *userData;
    struct RehandleNotifier *next;
} RehandleNotifier;

typedef struct RawContext {

    /* aggType - The parser encounters difficulty determining the size of
     * certain types during their parsing because they lack a preceding header
     * that would indicate their size. This creates a problem when implementing
     * callback handlers for executing RESP2 RESTORE commands on a live server,
     * which requires the type's size to be sent at the beginning. To resolve
     * this issue, the parser gathers all payload data for these types and only
     * provides it to callback handlers once it reaches the end of the type and
     * knows its total size. However, for types like strings, whose sizes are
     * already known at the beginning, the parser will only partially aggregate
     * the payload, if it is large enough, and stream it to handleFrag callback. */
    enum {
        AGG_TYPE_UNINIT,
        AGG_TYPE_ENTIRE_DATA,
        AGG_TYPE_PARTIALLY
    } aggType;

    /* Offset in aggregated bytes where the value starts (right after the type byte) */
    size_t valueOffset;
    int rehandled;      /* Key was handed over to DATA level. RAW flow of key is over */
    size_t rehandleSize;  /* Raw size above which the callbacks of RDB_setRawKeyRehandle() are called for
                         * the key. SIZE_MAX if none, or already called */
    int rewritten;      /* Aggregated bytes are not verbatim copy of read bytes (hash-template) */
    size_t bytesReadAtValue; /* p->bytesRead when value started. To verify aggregation is verbatim */

    char staticBulk[RAW_AGG_FIRST_STATIC_BUFF_LEN];
    BulkInfo *bulkArray;  /* exp-growth */

    char *at;
    int curBulkIndex;
    size_t totalSize;
} RawContext;

struct RdbParser {

    RdbState state;                /* internal state */
    int currOpcode;                    /* current RDB opcode */
    ParsingElementType parsingElement; /* current PE (parsing element) */
    ParsingSubElement callSubElm;

    /*** parser handlers ***/
    /* Maintain a chain of Handlers to each level. Each Handlers embed in it pointer to `next` handlers */
    RdbHandlers *handlers[RDB_LEVEL_MAX];
    int numHandlers[RDB_LEVEL_MAX];
    int totalHandlers;
    RdbHandlers *firstHandlers;
    RdbHandlersLevel handleTypeObjByLevel[RDB_OPCODE_MAX];

    /*** configuration ***/
    RdbMemAlloc mem;
    int deepIntegCheck;
    int ignoreChecksum;
    CrcFunc crcFunc;
    RdbLoggerCB loggerCb;
    int hideKeysInLog;
    RdbLogLevel logLevel;
    size_t maxRawSize;

    /*** context ***/
    ElementCtx elmCtx;       /* parsing-element context */
    AppCallbackCtx appCbCtx; /* Trace bulks that will be given to next app cb. Cleared after each cb */
    RawContext rawCtx;
    int selectedDb;

    /* Hash templates (v15): saved-id -> field names, populated from the
     * RDB_OPCODE_HASH_TEMPLATE section and referenced by REF-encoded hashes.
     * The saver assigns dense ids, so the id indexes the array directly (see
     * RDB_HASH_TMPL_MAX_ID for the cap this imposes on a sparse id). */
    struct {
        HashTemplate *entries;  /* indexed by saved template id */
        uint64_t cap;
    } hashTmpls;

    /*** caching ***/
    BulkPool *cache;   /* Cleared after each parsing-element state change */

    /*** error reporting ***/
    RdbRes errorCode;

    char errorMsg[MAX_ERROR_MSG];
    int errorMsgAt;

    /*** read RDB from reader VS read RDB from buffer ***/

    int isParseFromBuff;     /* bool */
    size_t bytesRead;
    RdbReader *reader;
    struct {
        unsigned char *start;
        unsigned char *end;
        unsigned char *at;
        size_t size;
    } parsebuffCtx;

    /* points to: readRdbFromBuff / readRdbFromReader / readRdbWaitMoreDataDbg
     * (or readRdbRehandle while replaying aggregated bytes. See rehandleKeyRawToData) */
    ReadRdbFunc readRdbFunc;

    /* Re-handle at DATA level a key that exceeds maxRawSize (See RDB_setRawKeyRehandle) */
    struct {
        int enabled;                 /* RDB_setRawKeyRehandle() was called */
        RehandleNotifier *notifiers; /* callbacks of RDB_setRawKeyRehandle() */
        int dispatching;             /* rehandleKeyRawToData() is dispatching a key to DATA level */

        /* Replay of already-read bytes (aggregated raw bytes of the key) ahead of the
         * reader. Reads from rawCtx.bulkArray. */
        struct {
            ReadRdbFunc origFunc; /* non-NULL while active */
            int seg;              /* current bulk in rawCtx.bulkArray */
            size_t off;           /* offset in current bulk */
            size_t remaining;     /* bytes left to replay */
        } reader;
    } rehandle;

    /*** pause interval ***/
    /* pauseInterval - At least number of bytes to process before pausing. App can configure
     * it via RDB_setPauseInterval(). In addition, if handler's callback wishes to suspend
     * immediately because some condition has met, then it need to call RDB_pauseParser(). */
    size_t pauseInterval;
    size_t bytesToNextPause;

    /*** misc ***/
    int rdbversion;       /* keep aside RDB version */
    uint64_t checksum;

    /*** debug (if envvar LIBRDB_DEBUG_DATA=1) ***/
    int debugData;        /* print state machine transitions */
    char currKeyDbg[128]; /* Copy of current visited key by the parser for printing */
};

/* reader base struct */
struct RdbReader {
    void *readerData;
    RdbReaderFunc readFunc;
    RdbParser *parser;
    RdbFreeFunc destructor; /* destructor for "derived structs" of RdbReader */
};

typedef struct HandlersCommonCallbacks {
    HANDLERS_COMMON_CALLBACKS
} HandlersCommonCallbacks;

/* RDB Handlers base struct */
struct RdbHandlers {
    void *userData;

    RdbHandlers *next;   /* next handlers in the parser's stack (at level: level)  */
    RdbHandlersLevel level; /* handlers registered at what level of the parser (bluk/struct/data) */
    RdbFreeFunc destructor; /* destructor for derived structs of this struct */
    RdbParser *parser;

    union {
        HandlersCommonCallbacks common;

        RdbHandlersRawCallbacks rdbRaw;
        RdbHandlersStructCallbacks rdbStruct;
        RdbHandlersDataCallbacks rdbData;
    } h;
};

/*** inline functions ***/

/* before each handler's callback with RdbBulk, need to register its corresponding
 * BulkInfo (See comment at struct AppCallbackCtx) */
static inline void registerAppBulkForNextCb(RdbParser *p, BulkInfo *binfo) {
    assert(p->appCbCtx.numBulks < MAX_APP_BULKS);
    p->appCbCtx.bulks[p->appCbCtx.numBulks++] = binfo;
}

/****************************************************************
 * Update element state & cache flushing
 *
 * On each completion of element state, beside of updating the next state (or
 * next element) we need to flush the cache as well. By flushing the cache we
 * ensure that it won't hold outdated data from previous state so if the state
 * gets interrupted in the middle of read, the parser can later resume the same
 * interrupted element state with a relevant cache that reflects only the
 * interrupted state and not before (more description at bulkAlloc.h).
 *
 * Some of the flows are optimized to make short transition to the next state
 * without return back to the main loop. In that kind of on transition, it is
 * still required to update the state, and in turn flush the cache. See for example
 * state ST_LIST_HEADER which makes direct "fall-thru" to state ST_LIST_NEXT_NODE.
 *
 * Another pattern of short transition, is a state that iterates multiple times
 * without returning to the main loop. At the end of each iteration it is required
 * to update the state, i.e., flush the cache. See for example state
 * ST_LIST_NEXT_NODE which takes care at the end of iteration to update the state,
 * and flush the cache, even though at first glance it might look redundant.
 ****************************************************************/
static inline RdbStatus updateElementState(RdbParser *p, int newState, int noFlush);
static inline RdbStatus nextParsingElementState(RdbParser *p, ParsingElementType next, int st);
static inline RdbStatus nextParsingElement(RdbParser *p, ParsingElementType next);
extern void bulkPoolFlush(RdbParser *p); /* avoid cyclic headers inclusion */

/*** sub-element parsing ***/
RdbStatus subElementCall(RdbParser *p, ParsingElementType next, int returnState);
RdbStatus subElementReturn(RdbParser *p, BulkInfo *bulkResult);
void subElementCallEnd(RdbParser *p, RdbBulk *bulkResult, size_t *len);

/*** Loaders from RDB ***/
RdbStatus rdbLoadMillisecTime(RdbParser *p, int64_t *val);
RdbStatus rdbLoadFloatValue(RdbParser *p, float *val);
RdbStatus rdbLoadBinaryDoubleValue(RdbParser *p, double *val);
RdbStatus rdbLoadSignedInteger(RdbParser *p, int64_t *val);
RdbStatus rdbLoadDoubleValue(RdbParser *p, double *val);
RdbStatus rdbLoadDoubleValueToBuff(RdbParser *p, char *buff, int *written);
RdbStatus rdbLoadLen(RdbParser *p, int *isencoded, uint64_t *lenptr, unsigned char* outbuff, int *outbufflen);
RdbStatus rdbLoadInteger(RdbParser *p, int enctype, AllocTypeRq type, char *refBuf, BulkInfo **out);
RdbStatus rdbLoadString(RdbParser *p, AllocTypeRq type, char *refBuf, BulkInfo **out);
RdbStatus rdbLoadLzfString(RdbParser *p, AllocTypeRq type, char *refBuf, BulkInfo **out);

/*** Listpacks of RDB v14/15 (Redis 8.8 - 8.10, compact boundary backlen) ***/
RdbStatus rdbUpgradeListpack(RdbParser *p, BulkInfo **binfo);
int rdbLpValidateIntegrity(RdbParser *p, unsigned char *lp, size_t size, int deep,
                           listpackValidateEntryCB cb, void *cbArg);
static inline RdbStatus rdbLoad(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **out) {
    return p->readRdbFunc(p, len, type, refBuf, out);
}

/*** misc ***/
void moduleTypeNameByID(char *name, uint64_t moduleid);

RdbStatus allocFromCache(RdbParser *p,
                         size_t len,
                         AllocTypeRq type,
                         char *refBuf,
                         BulkInfo **binfo);

/*** raw data parsing ***/
void parserRawInit(RdbParser *p);
void parserRawRelease(RdbParser *p);
RdbStatus newRawKey(RdbParser *p);
RdbStatus clearKeyMetaFromAgg(RdbParser *p);
RdbStatus rehandleKeyRawToData(RdbParser *p);   /* switch current key from RAW to DATA level */
void rehandleReplayDone(RdbParser *p);    /* replay is over. Release aggregated bulks */

/*** Common Parsing Elements ***/
RdbStatus elementNewKey(RdbParser *p);
RdbStatus elementEndKey(RdbParser *p);
RdbStatus elementEndOfFile(RdbParser *p);
RdbStatus elementRdbHeader(RdbParser *p);
RdbStatus elementNextRdbType(RdbParser *p);
RdbStatus elementAuxField(RdbParser *p);
RdbStatus elementSelectDb(RdbParser *p);
RdbStatus elementSlotInfo(RdbParser *p);
RdbStatus elementResizeDb(RdbParser *p);
RdbStatus elementExpireTime(RdbParser *p);
RdbStatus elementExpireTimeMsec(RdbParser *p);
RdbStatus elementFreq(RdbParser *p);
RdbStatus elementIdle(RdbParser *p);
RdbStatus elementKeyNoEvict(RdbParser *p);
RdbStatus __elementSlotNum(RdbParser *p);
RdbStatus __elementRamLru(RdbParser *p);

/*** Struct/Data Parsing Elements ***/
RdbStatus elementString(RdbParser *p);
RdbStatus elementList(RdbParser *p);
RdbStatus elementQuickList(RdbParser *p);
RdbStatus elementListZL(RdbParser *p);
RdbStatus elementHash(RdbParser *p);
RdbStatus elementHashZL(RdbParser *p);
RdbStatus elementHashLP(RdbParser *p);
RdbStatus elementHashLPEx(RdbParser *p);
RdbStatus elementHashZM(RdbParser *p);
RdbStatus elementSet(RdbParser *p);
RdbStatus elementSetIS(RdbParser *p);
RdbStatus elementSetLP(RdbParser *p);
RdbStatus elementSetLPEx(RdbParser *p);
RdbStatus elementZset(RdbParser *p);
RdbStatus elementZsetZL(RdbParser *p);
RdbStatus elementZsetLP(RdbParser *p);
RdbStatus elementFunction(RdbParser *p);
RdbStatus elementModule(RdbParser *p);
RdbStatus elementStreamLP(RdbParser *p);
RdbStatus elementArray(RdbParser *p);
RdbStatus elementBitmap(RdbParser *p);
RdbStatus elementHashTemplate(RdbParser *p);
RdbStatus elementHashTmplLpRef(RdbParser *p);
RdbStatus elementHashTmplArrayRef(RdbParser *p);
RdbStatus elementHashTmplSelfContained(RdbParser *p);

/*** Raw Parsing Elements ***/
RdbStatus elementRawEndKey(RdbParser *p);
RdbStatus elementRawList(RdbParser *p);
RdbStatus elementRawQuickList(RdbParser *p);
RdbStatus elementRawString(RdbParser *p);
RdbStatus elementRawListZL(RdbParser *p);
RdbStatus elementRawHash(RdbParser *p);
RdbStatus elementRawHashZL(RdbParser *p);
RdbStatus elementRawHashLP(RdbParser *p);
RdbStatus elementRawHashLPEx(RdbParser *p);
RdbStatus elementRawHashZM(RdbParser *p);
RdbStatus elementRawSet(RdbParser *p);
RdbStatus elementRawSetIS(RdbParser *p);
RdbStatus elementRawSetLP(RdbParser *p);
RdbStatus elementRawSetLPEx(RdbParser *p);
RdbStatus elementRawZset(RdbParser *p);
RdbStatus elementRawZsetLP(RdbParser *p);
RdbStatus elementRawZsetZL(RdbParser *p);
RdbStatus elementRawModule(RdbParser *p);
RdbStatus elementRawStreamLP(RdbParser *p);
RdbStatus elementRawKeyMeta(RdbParser *p);
RdbStatus elementRawArray(RdbParser *p);
RdbStatus elementRawBitmap(RdbParser *p);
RdbStatus elementRawHashTmplLpRef(RdbParser *p);
RdbStatus elementRawHashTmplArrayRef(RdbParser *p);
RdbStatus elementRawHashTmplSelfContained(RdbParser *p);

/* Validate the value of RDB_TYPE_BITMAP (v16): 'roaring' is a well-formed
 * serialized Roaring bitmap and none of its set bits lies beyond 'byteLen'.
 * Reports RDB_ERR_BITMAP_INTEG_CHECK otherwise. If 'numContainers' is given,
 * record into it the number of containers. */
RdbStatus bitmapValidateIntegrity(RdbParser *p, const unsigned char *roaring, size_t len,
                                  uint64_t byteLen, uint64_t *numContainers);

/* Resolve a saved hash-template id to its registry entry (v15). Reports
 * RDB_ERR_HASH_TMPL_UNKNOWN_ID and returns NULL if unknown. */
HashTemplate *hashTemplateGetById(RdbParser *p, uint64_t id);

/* Reject a zero or over-large template field count (RDB_ERR_HASH_TMPL_INVLD).
 * If 'fieldCount' is given, record the validated count into it. */
RdbStatus hashTmplValidateFieldCount(RdbParser *p, uint64_t count, uint64_t *fieldCount);

/*** inline functions ***/

static inline RdbStatus updateElementState(RdbParser *p, int newState, int noFlush) {
    /* if state completed without allocating anything then
     * we can save few cpu cycles by avoid flushing the pool */
    if (!noFlush) bulkPoolFlush(p);

    p->elmCtx.state = newState;
    return RDB_STATUS_OK;
}

static inline RdbStatus nextParsingElementState(RdbParser *p, ParsingElementType next, int st) {
    bulkPoolFlush(p);
    p->elmCtx.state = st;
    p->parsingElement = next;
    return RDB_STATUS_OK;
}

static inline RdbStatus nextParsingElement(RdbParser *p, ParsingElementType next) {
    bulkPoolFlush(p);
    p->elmCtx.state = 0;
    p->parsingElement = next;
    return RDB_STATUS_OK;
}

#endif /*LIBRDB_PARSER_H*/
