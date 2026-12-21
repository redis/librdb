/* parser.c - implementation of core parser (LEVEL1/2) & API
 *
 * This file includes:
 * - implementation of most of the core API (librdb-api.h)
 * - Main parsing-elements loop of the parser. See parserMainLoop().
 * - Holds the parsing-element lookup table (peInfo[]) of the state machine.
 * - Parsing LEVEL1 (RDB data-structures) and LEVEL2 (Redis data-types).
 *   Parsing of LEVEL0 (raw data) is implemented at file parserRaw.c
 *   (Description of the 3 levels available in README.md.)
 *
 * It is recommended to read the "Parser implementation notes" section
 * in the README.md file as an introduction to this file implementation.
 */

#include <inttypes.h>
#include <assert.h>
#include <stdarg.h>
#include <string.h>
#include <arpa/inet.h>
#include <time.h>
#include <math.h>
#include "../../deps/redis/crc64.h"
#include "bulkAlloc.h"
#include "parser.h"
#include "defines.h"
#include "../version.h"
#include "../redisver.h"
#include "../../deps/redis/util.h"
#include "../../deps/redis/endianconv.h"
#include "../../deps/redis/listpack.h"
#include "../../deps/redis/ziplist.h"
#include "../../deps/redis/zipmap.h"
#include "../../deps/redis/intset.h"
#include "../../deps/redis/lzf.h"
#include "../../deps/redis/stream.h"
#include "../../deps/redis/t_zset.h"
#include "../../deps/redis/sha256.h"
#include "roaring.h"

#define DONE_FILL_BULK SIZE_MAX

/* Git commit hash. Defined by Makefile */
#ifndef LIBRDB_GIT_COMMIT
#define LIBRDB_GIT_COMMIT "unknown"
#endif

struct ParsingElementInfo peInfo[PE_MAX] = {
        [PE_RDB_HEADER]       = {elementRdbHeader, "elementRdbHeader", "Start parsing RDB header"},
        [PE_NEXT_RDB_TYPE]    = {elementNextRdbType, "elementNextRdbType", "Parsing next RDB type"},
        [PE_AUX_FIELD]        = {elementAuxField, "elementAuxField", "Parsing auxiliary field" },
        [PE_SLOT_INFO]        = {elementSlotInfo, "elementSlotInfo", "Parse cluster slot info"},
        [PE_SELECT_DB]        = {elementSelectDb, "elementSelectDb", "Parsing select-db"},
        [PE_RESIZE_DB]        = {elementResizeDb, "elementResizeDb", "Parsing resize-db"},
        [PE_EXPIRETIME]       = {elementExpireTime, "elementExpireTime", "Parsing expire-time"},
        [PE_EXPIRETIMEMSEC]   = {elementExpireTimeMsec, "elementExpireTimeMsec", "Parsing expire-time-msec"},
        [PE_FREQ]             = {elementFreq, "elementFreq", "Parsing LFU frequency"},
        [PE_IDLE]             = {elementIdle, "elementIdle", "Parsing LRU idle time"},
        [PE_KEY_NOEVICT]      = {elementKeyNoEvict, "elementKeyNoEvict", "Parsing key NO-EVICT attribute"},

        [PE_NEW_KEY]          = {elementNewKey, "elementNewKey", "Parsing new key-value"},
        [PE_END_KEY]          = {elementEndKey, "elementEndKey", "Parsing end key"},

        [PE_END_OF_FILE]      = {elementEndOfFile, "elementEndOfFile", "End parsing RDB file"},

        /*** parsing struct/data (RDB_LEVEL_STRUCT/RDB_LEVEL_DATA) ***/
        /* string */
        [PE_STRING]           = {elementString, "elementString", "Parsing string"},
        /* list */
        [PE_LIST]             = {elementList, "elementList", "Parsing list"},
        [PE_QUICKLIST]        = {elementQuickList, "elementQuickList", "Parsing list"},
        [PE_LIST_ZL]          = {elementListZL, "elementListZL", "Parsing Ziplist"},
        /* hash */
        [PE_HASH]             = {elementHash, "elementHash", "Parsing Hash"},
        [PE_HASH_META]        = {elementHash, "elementHashMeta", "Parsing Hash with expiry on fields"},
        [PE_HASH_ZL]          = {elementHashZL, "elementHashZL", "Parsing hash Ziplist"},
        [PE_HASH_LP]          = {elementHashLP, "elementHashLP", "Parsing hash Listpack"},
        [PE_HASH_LP_EX]       = {elementHashLPEx, "elementHashLPEx", "Parsing hash ListpackEx (with expiry)"},
        [PE_HASH_ZM]          = {elementHashZM, "elementHashZM", "Parsing hash Zipmap"},
        /* set */
        [PE_SET]              = {elementSet, "elementSet", "Parsing set"},
        [PE_SET_META]         = {elementSet, "elementSetMeta", "Parsing set with expiry on members"},
        [PE_SET_IS]           = {elementSetIS, "elementSetIS", "Parsing set Intset"},
        [PE_SET_LP]           = {elementSetLP, "elementSetLP", "Parsing set Listpack"},
        [PE_SET_LP_EX]        = {elementSetLPEx, "elementSetLPEx", "Parsing set ListpackEx (with expiry)"},
        /* zset */
        [PE_ZSET]             = {elementZset, "elementZset", "Parsing zset"},
        [PE_ZSET_2]           = {elementZset, "elementZset", "Parsing zset_2"},
        [PE_ZSET_ZL]          = {elementZsetZL, "elementZsetZL", "Parsing zset Ziplist"},
        [PE_ZSET_LP]          = {elementZsetLP, "elementZsetLP", "Parsing zset Listpack"},
        /* function */
        [PE_FUNCTION]         = {elementFunction, "elementFunction", "Parsing Function"},
        /* module */
        [PE_MODULE]           = {elementModule, "elementModule", "Parsing silently Module element"},
        [PE_MODULE_AUX]       = {elementModule, "elementModule(aux)", "Parsing silently Module Auxiliary data"},
        /* stream */
        [PE_STREAM_LP]        = {elementStreamLP, "elementStreamLP", "Parsing stream Listpack"},
        /* array (sparse-array, v14+) */
        [PE_ARRAY]            = {elementArray, "elementArray", "Parsing sparse array"},
        /* roaring bitmap (v16+) */
        [PE_BITMAP]           = {elementBitmap, "elementBitmap", "Parsing roaring bitmap"},
        /* hash templates (v15+) */
        [PE_HASH_TEMPLATE]      = {elementHashTemplate, "elementHashTemplate", "Parsing hash template record"},
        [PE_HASH_TMPL_LP_REF]   = {elementHashTmplLpRef, "elementHashTmplLpRef", "Parsing template hash (listpack ref)"},
        [PE_HASH_TMPL_ARRAY_REF]= {elementHashTmplArrayRef, "elementHashTmplArrayRef", "Parsing template hash (array ref)"},
        [PE_HASH_TMPL_SELF]     = {elementHashTmplSelfContained, "elementHashTmplSelfContained", "Parsing template hash (self-contained)"},

        /*** parsing raw data (RDB_LEVEL_RAW) ***/

        [PE_RAW_NEW_KEY]      = {elementNewKey, "elementNewKey", "Parsing new raw key-value"},
        [PE_RAW_END_KEY]      = {elementRawEndKey, "elementRawEndKey", "Parsing raw end key"},

        /* string */
        [PE_RAW_STRING]       = {elementRawString, "elementRawString", "Parsing raw string"},
        /* list */
        [PE_RAW_LIST]         = {elementRawList, "elementRawList", "Parsing raw list (legacy)"},
        [PE_RAW_QUICKLIST]    = {elementRawQuickList, "elementRawQuickList", "Parsing raw list"},
        [PE_RAW_LIST_ZL]      = {elementRawListZL, "elementRawListZL", "Parsing raw list ZL (zip list)"},
        /* hash */
        [PE_RAW_HASH]         = {elementRawHash, "elementRawHash", "Parsing raw Hash"},
        [PE_RAW_HASH_META]    = {elementRawHash, "elementRawHashMeta", "Parsing raw Hash with expiry"},
        [PE_RAW_HASH_ZL]      = {elementRawHashZL, "elementRawHashZL", "Parsing raw hash Ziplist"},
        [PE_RAW_HASH_LP]      = {elementRawHashLP, "elementRawHashLP", "Parsing raw hash Listpack"},
        [PE_RAW_HASH_LP_EX]   = {elementRawHashLPEx, "elementRawHashLPEx", "Parsing raw hash ListpackEx"},
        [PE_RAW_HASH_ZM]      = {elementRawHashZM, "elementRawHashZM", "Parsing raw hash Zipmap"},
        /* set */
        [PE_RAW_SET]          = {elementRawSet, "elementRawSet", "Parsing raw set"},
        [PE_RAW_SET_META]     = {elementRawSet, "elementRawSetMeta", "Parsing raw set with expiry"},
        [PE_RAW_SET_IS]       = {elementRawSetIS, "elementRawSetIS", "Parsing raw set Intset"},
        [PE_RAW_SET_LP]       = {elementRawSetLP, "elementRawSetLP", "Parsing raw set Listpack"},
        [PE_RAW_SET_LP_EX]    = {elementRawSetLPEx, "elementRawSetLPEx", "Parsing raw set ListpackEx"},
        /* zset */
        [PE_RAW_ZSET]         = {elementRawZset, "elementRawZset", "Parsing raw zset"},
        [PE_RAW_ZSET_2]       = {elementRawZset, "elementRawZset", "Parsing raw zset_2"},
        [PE_RAW_ZSET_ZL]      = {elementRawZsetZL, "elementRawZsetZL", "Parsing raw zset Ziplist"},
        [PE_RAW_ZSET_LP]      = {elementRawZsetLP, "elementRawZsetLP", "Parsing raw zset Listpack"},
        /* module */
        [PE_RAW_MODULE]       = {elementRawModule, "elementRawModule", "Parsing raw Module element"},
        [PE_RAW_MODULE_AUX]   = {elementRawModule, "elementRawModule(aux)", "Parsing Module Auxiliary data"},
        /* stream */
        [PE_RAW_STREAM_LP]    = {elementRawStreamLP, "elementRawStreamLP", "Parsing raw stream Listpack"},
        /* key metadata (RDB v13) */
        [PE_RAW_KEY_META]     = {elementRawKeyMeta, "elementRawKeyMeta", "Parsing raw key metadata"},
        /* sparse array (RDB v14) */
        [PE_RAW_ARRAY]        = {elementRawArray, "elementRawArray", "Parsing raw sparse array"},
        /* roaring bitmap (RDB v16) */
        [PE_RAW_BITMAP]       = {elementRawBitmap, "elementRawBitmap", "Parsing raw roaring bitmap"},
        /* hash templates (v15+) */
        [PE_RAW_HASH_TMPL_LP_REF]   = {elementRawHashTmplLpRef, "elementRawHashTmplLpRef", "Raw template hash (listpack ref)"},
        [PE_RAW_HASH_TMPL_ARRAY_REF]= {elementRawHashTmplArrayRef, "elementRawHashTmplArrayRef", "Raw template hash (array ref)"},
        [PE_RAW_HASH_TMPL_SELF]     = {elementRawHashTmplSelfContained, "elementRawHashTmplSelfContained", "Raw template hash (self-contained)"},

        /* Redis Enterprise only */
        [__PE_SLOT_NUM]         = {__elementSlotNum, "elementSlotNum", "Parse cluster slot number (Redis Ent.)"},
        [__PE_RAM_LRU]        = {__elementRamLru, "elementRamLru", "Parsing RAM LRU Opcode. Relevant only for Redis Ent."},

};

/* Strings in ziplist/listpacks are embedded without '\0' termination. To avoid
 * allocating a new memory just for passing it to CALL_HANDLERS_CB, we
 * can follow these steps:
 *
 * 1. Save the last character that comes after the end of the packed
 *    value in a temporary char (endCh). This is valid and not beyond
 *    the size of the allocation since in ZP/LP it is guaranteed to have
 *    a terminating byte at the end, which makes it safe.
 *
 * 2. Then allocate from cache `UNMNG_RQ_ALLOC_APP_BULK_REF` which will:
 *    - Set last character '\0' to terminate the value.
 *    - And mark the value as a referenced bulk allocation
 *      (if app expects APP_BULK, then it is not possible to return
 *      a reference and a new memory will be allocated instead with proper
 *      termination of '\0'. Inefficient but valid).
 *
 *      First two steps are achieved by calling function allocEmbeddedBulk()
 *
 * 3. It is the caller responsibility to restore original char right after
 *    calling CALL_HANDLERS_CB, simply by calling restoreEmbeddedBulk().
 *    Otherwise ZP/LP will be left corrupted!
 */
typedef struct {
    BulkInfo binfo;  /* unmanaged bulk info */
    unsigned char endCh;  /* stores value of last char that was overriden with '\0' */
    unsigned char *pEndCh; /* stores ref to last char that was overriden with '\0' */
} EmbeddedBulk;

/*** Environemnt Variables ***/
const char *ENV_VAR_SIM_WAIT_MORE_DATA = "LIBRDB_SIM_WAIT_MORE_DATA"; /* simulate RDB_STATUS_WAIT_MORE_DATA by RDB reader */
const char *ENV_VAR_DEBUG_DATA = "LIBRDB_DEBUG_DATA";  /* to print parsing-elements and theirs states */

/*** various static functions (declaration) ***/

/*** cache ***/
static inline void rollbackCache(RdbParser *p);

/*** release blocks on termination ***/
static void releaseReader(RdbParser *p);
static void releaseHandlers(RdbParser *p, RdbHandlers *h);

/*** parsing flow ***/
static RdbStatus finalizeConfig(RdbParser *p, int isParseFromBuff);
static RdbStatus parserMainLoop(RdbParser *p);

/*** misc ***/
static inline RdbDataType getDataType(int opcode);
static RdbHandlers *createHandlersCommon(RdbParser *p, void *userData, RdbFreeFunc f, RdbHandlersLevel level);
static void loggerCbDefault(RdbLogLevel l, const char *msg);
static inline RdbStatus updateStateAfterParse(RdbParser *p, RdbStatus status);
static void printParserState(RdbParser *p);
static uint64_t dummyCrcFunc(uint64_t crc, const unsigned char *s, uint64_t l);

static inline void restoreEmbeddedBulk(RdbParser *p, EmbeddedBulk *embeddedBulk);
static void *allocEmbeddedBulk(RdbParser *p,
                      unsigned char *str,
                      unsigned int slen,
                      long long sval,
                      EmbeddedBulk *embeddedBulk);

/*** RDB Reader function ***/
static RdbStatus readRdbFromReader(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo);
static RdbStatus readRdbFromBuff(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo);
static RdbStatus readRdbWaitMoreDataDbg(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo);
static RdbStatus dispatchOpcode(RdbParser *p);

/*** hidden LIB API function (not declared in librdb-api.h) ***/

_LIBRDB_API char *__RDB_key(RdbParser *p, char *key, char buf[9]) {
    if (!(p->hideKeysInLog)) return key;

    BYTE hash[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (unsigned char*) key, strlen(key));
    sha256_final(&ctx, hash);

    for (int i = 0; i < 4; i++)
        snprintf(buf + (i * 2), 3, "%02x", hash[i]);
    buf[8] = '\0';
    return buf;
}

/*** LIB API functions ***/

_LIBRDB_API RdbParser *RDB_createParserRdb(RdbMemAlloc *memAlloc) {
    RdbParser *p;

    /* init default memory allocation */
    RdbMemAlloc mem = {
            .malloc=malloc,
            .realloc=realloc,
            .free=free,
            .bulkAllocType=RDB_BULK_ALLOC_STACK
    };

    if (memAlloc) mem = *memAlloc;

    if ( (p = mem.malloc(sizeof(RdbParser))) == NULL)
        return NULL;

    memset(p, 0, sizeof(RdbParser) );

    p->state = RDB_STATE_CONFIGURING;

    p->callSubElm.callerElm = PE_MAX;
    p->callSubElm.bulkResult.ref = NULL;

    p->mem = mem;
    p->reader = NULL;
    p->cache = NULL;
    p->errorMsg[0] = '\0';
    p->errorMsgAt = 0;
    p->appCbCtx.numBulks = 0;
    p->loggerCb = loggerCbDefault;
    p->hideKeysInLog = 0;
    p->logLevel = RDB_LOG_DBG;
    p->maxRawSize = SIZE_MAX;
    p->rehandle.enabled = 0;
    p->rehandle.notifiers = NULL;
    p->errorCode = RDB_OK;
    p->handlers[RDB_LEVEL_RAW] = NULL;
    p->handlers[RDB_LEVEL_STRUCT] = NULL;
    p->handlers[RDB_LEVEL_DATA] = NULL;
    p->numHandlers[RDB_LEVEL_RAW] = 0;
    p->numHandlers[RDB_LEVEL_STRUCT] = 0;
    p->numHandlers[RDB_LEVEL_DATA] = 0;
    p->totalHandlers = 0;
    p->firstHandlers = NULL;

    for (int i = 0 ; i < RDB_OPCODE_MAX ; ++i) {
        p->handleTypeObjByLevel[i] = RDB_LEVEL_MAX;
    }

    p->elmCtx.state = 0;
    p->parsingElement = PE_RDB_HEADER;

    p->elmCtx.key.info.expiretime = -1;
    p->elmCtx.key.info.lruIdle = -1;
    p->elmCtx.key.info.lfuFreq = -1;
    p->elmCtx.key.info.noEvict = 0;
    p->elmCtx.key.numItemsHint = -1;

    p->currOpcode = UINT32_MAX;
    p->deepIntegCheck = 1;
    p->ignoreChecksum = 0;
    p->crcFunc = crc64;

    /*** RDB_parseBuff related data ***/
    p->isParseFromBuff = 0;
    p->bytesRead = 0;
    p->parsebuffCtx.start = NULL;
    p->parsebuffCtx.size = 0;
    p->parsebuffCtx.at = NULL;
    p->parsebuffCtx.end = NULL;


    p->pauseInterval = 0;
    p->bytesToNextPause = SIZE_MAX;

    p->checksum = 0;
    p->rdbversion = 0;

    p->hashTmpls.entries = NULL; /* grown on the first template record (v15) */
    p->hashTmpls.cap = 0;

    parserRawInit(p);

    return p;
}

/* Free a hash-template's field buffers (v15) and zero it. Null-safe for
 * partially-populated templates (an interrupted parse). */
static void hashTemplateFreeFields(RdbParser *p, HashTemplate *t) {
    if (t->fields) {
        for (uint64_t f = 0; f < t->fieldsCap; ++f)
            if (t->fields[f]) RDB_free(p, t->fields[f]);
        RDB_free(p, t->fields);
    }
    if (t->fieldLens) RDB_free(p, t->fieldLens);
    memset(t, 0, sizeof(*t));
}

/* Release the hash-template registry plus any in-flight self-contained
 * template (v15). */
static void hashTemplatesRelease(RdbParser *p) {
    hashTemplateFreeFields(p, &p->elmCtx.hashTmpl.selfTmpl);

    if (p->hashTmpls.entries == NULL) return;

    for (uint64_t i = 0; i < p->hashTmpls.cap; ++i)
        hashTemplateFreeFields(p, &p->hashTmpls.entries[i]);

    RDB_free(p, p->hashTmpls.entries);
    p->hashTmpls.entries = NULL;
    p->hashTmpls.cap = 0;
}

_LIBRDB_API void RDB_deleteParser(RdbParser *p) {
    BulkPool *pool = p->cache;

    bulkUnmanagedFree(p, &p->callSubElm.bulkResult);
    hashTemplatesRelease(p);

    parserRawRelease(p);

    /* release reader */
    releaseReader(p);

    /* release all handlers */
    releaseHandlers(p, p->firstHandlers);

    if (pool) bulkPoolRelease(p);
    p->mem.free(p);
}

_LIBRDB_API RdbStatus RDB_parse(RdbParser *p) {
    if (p->state == RDB_STATE_CONFIGURING) {
        IF_NOT_OK_RETURN(finalizeConfig(p, 0));
        p->state = RDB_STATE_RUNNING;
    }

    /* nothing special to do after pause */
    if (p->state == RDB_STATE_PAUSED)
        p->state = RDB_STATE_RUNNING;

    return parserMainLoop(p);
}

_LIBRDB_API RdbStatus RDB_parseBuff(RdbParser *p, unsigned char *buff, size_t size, int isEOF) {

    if (p->state == RDB_STATE_CONFIGURING) {
        IF_NOT_OK_RETURN(finalizeConfig(p, 1));
        p->state = RDB_STATE_RUNNING;
    }

    if (p->state != RDB_STATE_PAUSED)
    {
        /* track buffer consumption in parser context */
        p->parsebuffCtx.start = buff;
        p->parsebuffCtx.size = size;
        p->parsebuffCtx.at = buff;
        p->parsebuffCtx.end = buff + size;
    } else {
        /* after pause verify that given buff is exactly as before */
        if (buff != p->parsebuffCtx.start || p->parsebuffCtx.size != size) {
            RDB_reportError(p, RDB_ERR_PARSEBUF_AFTER_PAUSE_NOT_SAME_BUFF,
                            "RDB_parseBuff(): Expected to continue parse same buffer that was parsed before the pause.");
            return RDB_STATUS_ERROR;
        }

        p->state = RDB_STATE_RUNNING;
    }

    RdbStatus status = parserMainLoop(p);

    if (isEOF) {
        if (status == RDB_STATUS_WAIT_MORE_DATA) {
            RDB_reportError(p, RDB_ERR_EXP_EOF_BUT_PARSER_WAIT_MORE_DATA,
                            "RDB_parseBuff(): Expected EOF but parser return RDB_STATUS_WAIT_MORE_DATA");
            return RDB_STATUS_ERROR;
        }
    }

    return status;
}

_LIBRDB_API RdbReader *RDB_createReaderRdb(RdbParser *p, RdbReaderFunc r, void *readerData, RdbFreeFunc freeReaderData) {
    assert(p->state == RDB_STATE_CONFIGURING);

    /* if previously allocated reader, then release it first */
    releaseReader(p);

    /* alloc & register new reader in parser */
    p->reader = (RdbReader *) RDB_alloc(p, sizeof(RdbReader));
    memset(p->reader, 0, sizeof(RdbReader));
    p->reader->parser = p;
    p->reader->readFunc = r;
    p->reader->readerData = readerData;
    p->reader->destructor = freeReaderData;
    return p->reader;
}

_LIBRDB_API size_t RDB_bulkLen(RdbParser *p, RdbBulk b) {
    for (int i = 0 ; i < p->appCbCtx.numBulks ; ++i) {
        if (likely(p->appCbCtx.bulks[i]->ref == b))
            return p->appCbCtx.bulks[i]->len;
    }

    RDB_reportError(p, RDB_ERR_INVALID_BULK_LENGTH_REQUEST,
                    "Invalid RDB_bulkLen() request. Couldn't find application-bulk with address: %p", (void*)b);

    return 0;
}

/* if app configured RDB_BULK_ALLOC_EXTERN_OPT, then let's just return reference
 * bulk when possible. In this case the application callbacks cannot make any
 * assumption about the allocated memory layout of RdbBulk. It can assist function
 * RDB_isRefBulk to resolve whether given bulk was allocated by its external
 * allocator or optimized with reference bulk.
 */
_LIBRDB_API int RDB_isRefBulk(RdbParser *p, RdbBulk b) {
    for (int i = 0 ; i < p->appCbCtx.numBulks ; ++i) {
        if (likely(p->appCbCtx.bulks[i]->ref == b))
            return p->appCbCtx.bulks[i]->bulkType == BULK_TYPE_REF;
    }

    RDB_reportError(p, RDB_ERR_INVALID_IS_REF_BULK,
                    "Invalid RDB_isRefBulk() request. Couldn't find application-bulk with address: %p", (void*)b);
    return 0;
}

_LIBRDB_API RdbBulkCopy RDB_bulkClone(RdbParser *p, RdbBulk b) {

    for (int i = 0 ; i < p->appCbCtx.numBulks ; ++i) {
        if (likely(p->appCbCtx.bulks[i]->ref == b))
            return bulkClone(p, p->appCbCtx.bulks[i]);
    }

    RDB_reportError(p, RDB_ERR_INVALID_BULK_CLONE_REQUEST,
                    "Invalid RDB_bulkClone() request. Couldn't find application-bulk with address: %p", (void*)b);

    return NULL;
}

_LIBRDB_API void RDB_setPauseInterval(RdbParser *p, size_t interval) {
    p->pauseInterval = interval;
}

_LIBRDB_API void RDB_pauseParser(RdbParser *p) {
    p->bytesToNextPause = p->bytesRead;
}

_LIBRDB_API void RDB_setLogger(RdbParser *p, RdbLoggerCB f) {
    p->loggerCb = f;
}

_LIBRDB_API void RDB_IgnoreChecksum(RdbParser *p) {
    p->ignoreChecksum = 1;
    p->crcFunc = dummyCrcFunc;
}

_LIBRDB_API void RDB_setMaxRawSize(RdbParser *p, size_t size) {
    /* can be set by several handlers. Keep the lowest. */
    if (size < p->maxRawSize)
        p->maxRawSize = size;
}

_LIBRDB_API size_t RDB_getMaxRawSize(RdbParser *p) {
    return p->maxRawSize;
}

_LIBRDB_API RdbRes RDB_setRawKeyRehandle(RdbParser *p, RdbRehandleKeyCb cb, void *userData) {
    if (cb) {
        RehandleNotifier *n = (RehandleNotifier *) RDB_alloc(p, sizeof(RehandleNotifier));
        if (n == NULL) {
            RDB_reportError(p, RDB_ERR_FAIL_ALLOC, "RDB_setRawKeyRehandle(): failed to allocate");
            return RDB_ERR_FAIL_ALLOC;
        }

        n->cb = cb;
        n->userData = userData;
        n->next = p->rehandle.notifiers;
        p->rehandle.notifiers = n;
    }

    p->rehandle.enabled = 1;
    return RDB_OK;
}

_LIBRDB_API void RDB_log(RdbParser *p, RdbLogLevel lvl, const char *format, ...) {
    if (lvl <= p->logLevel)
    {
        va_list args;
        va_start (args, format);
        char buffer[1024] = {0};
        vsnprintf(buffer, sizeof(buffer), format, args);
        p->loggerCb(lvl, buffer);
        va_end(args);
        return;
    }
}

_LIBRDB_API int64_t RDB_getNumItemsHint(RdbParser *p) {
    return p->elmCtx.key.numItemsHint;
}

_LIBRDB_API void RDB_hideKeysInLog(RdbParser *p) {
    p->hideKeysInLog = 1;
}

_LIBRDB_API void RDB_setLogLevel(RdbParser *p, RdbLogLevel l) {
    p->logLevel = l;
}

_LIBRDB_API void RDB_setDeepIntegCheck(RdbParser *p, int deep) {
    p->deepIntegCheck = !!deep;
}

_LIBRDB_API size_t RDB_getBytesProcessed(RdbParser *p) {
    return p->bytesRead;
}

_LIBRDB_API int RDB_getRdbVersion(RdbParser *p) {
    return p->rdbversion;
}

_LIBRDB_API RdbState RDB_getState(RdbParser *p) {
    return p->state;
}

_LIBRDB_API int RDB_getNumHandlers(RdbParser *p, RdbHandlersLevel lvl) {
    return p->numHandlers[lvl];
}

_LIBRDB_API RdbRes RDB_getErrorCode(RdbParser *p) {
    return p->errorCode;
}

_LIBRDB_API void RDB_reportError(RdbParser *p, RdbRes e, const char *msg, ...) {
    /* Record errorCode only of the first error */
    if (p->errorCode == RDB_OK)
        p->errorCode = e;

    if (msg == NULL) {
        return;
    }

    /* RDB_OK & RDB_OK_DONT_PROPAGATE - not a real errors to report */
    assert (e != RDB_OK && e != RDB_OK_DONT_PROPAGATE);

    /* If error message is too long, then trim it in order to record this last message */
    if (p->errorMsgAt > LAST_ERR_MSG_OFFSET) {
        p->errorMsgAt = LAST_ERR_MSG_OFFSET;
        p->errorMsgAt += snprintf(p->errorMsg + p->errorMsgAt,
                                  MAX_ERROR_MSG - p->errorMsgAt,
                                  "\n... last recorded error message: ...\n");
    }
    p->errorMsgAt += snprintf(p->errorMsg + p->errorMsgAt, MAX_ERROR_MSG - p->errorMsgAt, "[errcode=%d] ", e);

    if (p->state == RDB_STATE_RUNNING) {
        p->errorMsgAt += snprintf(p->errorMsg + p->errorMsgAt,
                          MAX_ERROR_MSG - p->errorMsgAt, "[%s::State=%d] ",
                          peInfo[p->parsingElement].funcname,
                          p->elmCtx.state);
    }

    va_list args;
    va_start(args, msg);
    p->errorMsgAt += vsnprintf(p->errorMsg + p->errorMsgAt, MAX_ERROR_MSG - p->errorMsgAt, msg, args);
    va_end(args);

    if (p->errorMsgAt >= MAX_ERROR_MSG) return;
    p->errorMsgAt += snprintf(p->errorMsg + p->errorMsgAt, MAX_ERROR_MSG - p->errorMsgAt, "\n");

    RDB_log(p, RDB_LOG_ERR, "%s", p->errorMsg);
}

_LIBRDB_API const char *RDB_getErrorMessage(RdbParser *p) {
    return p->errorMsg;
}

_LIBRDB_API void *RDB_alloc(RdbParser *p, size_t size) {
    return p->mem.malloc((size));
}

_LIBRDB_API void *RDB_realloc(RdbParser *p, void *ptr, size_t size) {
    return p->mem.realloc(ptr, size);
}

_LIBRDB_API void RDB_free(RdbParser *p, void *ptr) {
    p->mem.free(ptr);
}

_LIBRDB_API RdbHandlers *RDB_createHandlersRaw(RdbParser *p,
                                               RdbHandlersRawCallbacks *callbacks,
                                               void *userData,
                                               RdbFreeFunc freeUserData) {
    RdbHandlers *hndl = createHandlersCommon(p, userData, freeUserData, RDB_LEVEL_RAW);
    hndl->h.rdbRaw = *callbacks;
    return hndl;
}

_LIBRDB_API RdbHandlers *RDB_createHandlersStruct(RdbParser *p,
                                                  RdbHandlersStructCallbacks *callbacks,
                                                  void *userData,
                                                  RdbFreeFunc freeUserData) {
    RdbHandlers *hndl = createHandlersCommon(p, userData, freeUserData, RDB_LEVEL_STRUCT);
    hndl->h.rdbStruct = *callbacks;
    return hndl;
}

_LIBRDB_API RdbHandlers *RDB_createHandlersData(RdbParser *p,
                                                RdbHandlersDataCallbacks *callbacks,
                                                void *userData,
                                                RdbFreeFunc freeUserData) {
    RdbHandlers *hndl = createHandlersCommon(p, userData, freeUserData, RDB_LEVEL_DATA);
    hndl->h.rdbData = *callbacks;
    return hndl;
}

_LIBRDB_API int RDB_handleByLevel(RdbParser *p, RdbDataType type, RdbHandlersLevel lvl) {
    switch (type) {
        case RDB_DATA_TYPE_STRING:
            p->handleTypeObjByLevel[RDB_TYPE_STRING] = lvl;
            break;
        case RDB_DATA_TYPE_LIST:
            p->handleTypeObjByLevel[RDB_TYPE_LIST] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_LIST_ZIPLIST] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_LIST_QUICKLIST] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_LIST_QUICKLIST_2] = lvl;
            break;
        case RDB_DATA_TYPE_SET:
            p->handleTypeObjByLevel[RDB_TYPE_SET] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_SET_INTSET] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_SET_LISTPACK] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_SET_LISTPACK_EX] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_SET_METADATA] = lvl;
            break;
        case RDB_DATA_TYPE_ZSET:
            p->handleTypeObjByLevel[RDB_TYPE_ZSET] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_ZSET_2] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_ZSET_ZIPLIST] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_ZSET_LISTPACK] = lvl;
            break;
        case RDB_DATA_TYPE_HASH:
            p->handleTypeObjByLevel[RDB_TYPE_HASH] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_METADATA_PRE_GA] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_METADATA] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_ZIPMAP] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_ZIPLIST] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_LISTPACK] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_LISTPACK_EX_PRE_GA] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_LISTPACK_EX] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_TMPL_LP_REF] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_TMPL_ARRAY_REF] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_TMPL_LP] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_HASH_TMPL_ARRAY] = lvl;
            break;
        case RDB_DATA_TYPE_MODULE:
            p->handleTypeObjByLevel[RDB_TYPE_MODULE_2] = lvl;
            p->handleTypeObjByLevel[RDB_OPCODE_MODULE_AUX] = lvl;
            break;
        case RDB_DATA_TYPE_STREAM:
            p->handleTypeObjByLevel[RDB_TYPE_STREAM_LISTPACKS] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_STREAM_LISTPACKS_2] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_STREAM_LISTPACKS_3] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_STREAM_LISTPACKS_4] = lvl;
            p->handleTypeObjByLevel[RDB_TYPE_STREAM_LISTPACKS_5] = lvl;
            break;
        case RDB_DATA_TYPE_FUNCTION:
            p->handleTypeObjByLevel[RDB_OPCODE_FUNCTION2] = lvl;
            break;
        case RDB_DATA_TYPE_ARRAY:
            p->handleTypeObjByLevel[RDB_TYPE_ARRAY] = lvl;
            break;
        case RDB_DATA_TYPE_BITMAP:
            p->handleTypeObjByLevel[RDB_TYPE_BITMAP] = lvl;
            break;
        default:
            return 1;
    }
    return 0;
}

_LIBRDB_API const char *RDB_getLibVersion(int *major, int *minor, int *patch) {
    if (major) *major = LIBRDB_MAJOR_VERSION;
    if (minor) *minor = LIBRDB_MINOR_VERSION;
    if (patch) *patch = LIBRDB_PATCH_VERSION;
    return LIBRDB_VERSION_STRING;
}

_LIBRDB_API int RDB_getMaxSuppportRdbVersion(void) {
    return LIBRDB_SUPPORT_MAX_RDB_VER;
}

/*** various functions ***/

static inline RdbDataType getDataType(int opcode) {
    switch (opcode) {
        case RDB_TYPE_STRING:
            return RDB_DATA_TYPE_STRING;
        case RDB_TYPE_LIST:
        case RDB_TYPE_LIST_ZIPLIST:
        case RDB_TYPE_LIST_QUICKLIST:
        case RDB_TYPE_LIST_QUICKLIST_2:
            return RDB_DATA_TYPE_LIST;

        case RDB_TYPE_SET:
        case RDB_TYPE_SET_INTSET:
        case RDB_TYPE_SET_LISTPACK:
        case RDB_TYPE_SET_LISTPACK_EX:
        case RDB_TYPE_SET_METADATA:
            return RDB_DATA_TYPE_SET;

        case RDB_TYPE_ZSET:
        case RDB_TYPE_ZSET_2:
        case RDB_TYPE_ZSET_ZIPLIST:
        case RDB_TYPE_ZSET_LISTPACK:
            return RDB_DATA_TYPE_ZSET;

        case RDB_TYPE_HASH:
        case RDB_TYPE_HASH_METADATA_PRE_GA:
        case RDB_TYPE_HASH_METADATA:
        case RDB_TYPE_HASH_ZIPMAP:
        case RDB_TYPE_HASH_ZIPLIST:
        case RDB_TYPE_HASH_LISTPACK:
        case RDB_TYPE_HASH_LISTPACK_EX_PRE_GA:
        case RDB_TYPE_HASH_LISTPACK_EX:
        case RDB_TYPE_HASH_TMPL_LP_REF:
        case RDB_TYPE_HASH_TMPL_ARRAY_REF:
        case RDB_TYPE_HASH_TMPL_LP:
        case RDB_TYPE_HASH_TMPL_ARRAY:
            return RDB_DATA_TYPE_HASH;

        case RDB_TYPE_MODULE_2:
        case RDB_OPCODE_MODULE_AUX:
            return RDB_DATA_TYPE_MODULE;

        case RDB_TYPE_STREAM_LISTPACKS:
        case RDB_TYPE_STREAM_LISTPACKS_2:
        case RDB_TYPE_STREAM_LISTPACKS_3:
        case RDB_TYPE_STREAM_LISTPACKS_4:
        case RDB_TYPE_STREAM_LISTPACKS_5:
            return RDB_DATA_TYPE_STREAM;

        case RDB_TYPE_ARRAY:
            return RDB_DATA_TYPE_ARRAY;

        case RDB_TYPE_BITMAP:
            return RDB_DATA_TYPE_BITMAP;
        default:
            return RDB_DATA_TYPE_MAX;
    }
}

static uint64_t dummyCrcFunc(uint64_t crc, const unsigned char *s, uint64_t l) {
    UNUSED(crc, s, l);
    return 0;
}

static const char *getStatusString(RdbStatus status) {
    switch ((int) status) {
        case RDB_STATUS_OK: return "OK";
        case RDB_STATUS_WAIT_MORE_DATA: return "WAIT_MORE_DATA";
        case RDB_STATUS_PAUSED: return "PAUSED";
        case RDB_STATUS_ERROR: return "ERROR";
        case RDB_STATUS_ENDED: return "(ENDED)";  /* internal state. (Not part of API) */
        default:
            assert(0);
            return "INVALID_STATUS!";
    }
}

static inline RdbStatus updateStateAfterParse(RdbParser *p, RdbStatus status) {
    /* update parser internal state according to returned status */
    switch ( (int)status) {
        case RDB_STATUS_PAUSED:
            rollbackCache(p);
            p->state = RDB_STATE_PAUSED;
            return RDB_STATUS_PAUSED;

        case RDB_STATUS_WAIT_MORE_DATA:
            rollbackCache(p);
            p->state = RDB_STATE_RUNNING;
            return RDB_STATUS_WAIT_MORE_DATA;

        case RDB_STATUS_ERROR:
            printParserState(p);
            p->state = RDB_STATE_ERROR;
            return RDB_STATUS_ERROR;

        case RDB_STATUS_ENDED:
            /* STATUS_ENDED is an internal value that is not exposed to the caller.
             * It saves us a condition in main loop. */

            /* fall-thru */
        case RDB_STATUS_OK:
            p->state = RDB_STATE_ENDED;
            RDB_log(p, RDB_LOG_INF, "Parser done");
            return RDB_STATUS_OK;

        default:

            RDB_reportError(p, RDB_ERR_PARSER_RETURNED_INVALID_LIBRDB_STATUS,
                            "updateStateAfterParse() Parser returned invalid status: %d", status);
            return RDB_STATUS_ERROR;
    }
}

static RdbStatus parserMainLoop(RdbParser *p) {
    RdbStatus status;
    assert(p->state == RDB_STATE_RUNNING);

    p->bytesToNextPause = (p->pauseInterval == 0) ? SIZE_MAX : p->bytesRead + p->pauseInterval ;

    if (unlikely(p->debugData)) {
        while (1) {
            char buff[512];

            int isNewOpcode = (p->parsingElement == PE_NEXT_RDB_TYPE) ? 1 : 0;
            int isNewDb = (p->parsingElement == PE_SELECT_DB) ? 1 : 0;

            size_t bytesReadBefore = p->bytesRead;
            const char *funcName = peInfo[p->parsingElement].funcname;
            int stateBefore = p->elmCtx.state;

            status = peInfo[p->parsingElement].func(p);

            /* element was abandoned. Key moved from RAW to DATA level (see parserRaw.c) */
            if (unlikely(status == RDB_STATUS_REHANDLE))
                status = rehandleKeyRawToData(p);

            int at = snprintf(buff, sizeof(buff)-1, "[0x%08zx] %s(State=%d)", bytesReadBefore, funcName, stateBefore);

            /* print important milestones in parsing */
            if (isNewOpcode)
                at += snprintf(buff+at, sizeof(buff)-1-at, " [Opcode=%03d]", p->currOpcode);
            if (isNewDb)
                at += snprintf(buff+at, sizeof(buff)-1-at, " [SelectDB=%d]", p->selectedDb);
            if(p->currKeyDbg[0] != '\0')
                at += snprintf(buff+at, sizeof(buff)-1-at, " [key=%s]", p->currKeyDbg);
            if (status != RDB_STATUS_OK)
                at += snprintf(buff+at, sizeof(buff)-1-at, " >>> [Status=%s]", getStatusString(status));

            RDB_log(p, RDB_LOG_DBG, "%s", buff);

            if (status != RDB_STATUS_OK) break;

            /* if RDB_STATUS_OK then the parser completed a state and the cache is empty */
            bulkPoolAssertFlushedDbg(p);
        }
    } else {
        /* Certain state transitions doesn't pass through the main loop. It is done
         * by flushing the cache via function updateElementState(), and then make
         * direct call or simply pass-through to next state */
        while (1) {
            while ((status = peInfo[p->parsingElement].func(p)) == RDB_STATUS_OK);

            /* element was abandoned. Key moved from RAW to DATA level (see parserRaw.c) */
            if (likely(status != RDB_STATUS_REHANDLE)) break;
            if ((status = rehandleKeyRawToData(p)) != RDB_STATUS_OK) break;
        }
    }
    return updateStateAfterParse(p, status);
}

static inline void rollbackCache(RdbParser *p) {
    bulkPoolRollback(p);
}

static inline RdbStatus nextParsingElementKeyValue(RdbParser *p,
                                                   ParsingElementType peRawValue,
                                                   ParsingElementType peValue) {
    /* Key already started at RAW level, and handed over to DATA level (see
     * RDB_setRawKeyRehandle). NEW_KEY was already delivered. Go straight to value. */
    if (unlikely(p->rehandle.dispatching)) {
        p->elmCtx.key.parsingElemType = peValue;
        return nextParsingElement(p, peValue);
    }

    p->elmCtx.key.handleByLevel = p->handleTypeObjByLevel[p->currOpcode];
    /* Which level should parse this element (raw or struct/data) */
    if (p->handleTypeObjByLevel[p->currOpcode] == RDB_LEVEL_RAW) {
        p->elmCtx.key.parsingElemType = peRawValue;
        return nextParsingElement(p, PE_RAW_NEW_KEY);
    } else {
        p->elmCtx.key.parsingElemType = peValue;
        return nextParsingElement(p, PE_NEW_KEY);
    }
}

static RdbRes handleNewKeyPrintDbg(RdbParser *p, void *userData, RdbBulk key, RdbKeyInfo *info) {
    UNUSED(p,userData,info);
    snprintf(p->currKeyDbg, sizeof(p->currKeyDbg)-1, "%s", key);
    return RDB_OK;
}

static RdbRes handleEndKeyPrintDbg(RdbParser *p, void *userData) {
    UNUSED(p,userData);
    p->currKeyDbg[0] = '\0';
    return RDB_OK;
}

static void chainHandlersAcrossLevels(RdbParser *p) {
    RdbHandlers *prev=NULL, *next;

    for (int lvl = 0; lvl < RDB_LEVEL_MAX ; ++lvl) {

        if (p->numHandlers[lvl] == 0)
            continue;

        p->totalHandlers += p->numHandlers[lvl];

        if (prev == NULL) {
            /* keep pointer to first handler in the chain */
            prev = p->firstHandlers = p->handlers[lvl];

            if(p->handlers[lvl]->next == NULL)
                continue;

            next = p->handlers[lvl]->next;
        } else {
            next = p->handlers[lvl];
        }

        /* found next handler in the chain. Connect it. And update before for next level iteration */
        prev->next = next;
        while (next->next != NULL) next=next->next;
        prev = next;
    }
}

static void resolveMultipleLevelsRegistration(RdbParser *p) {
    RDB_log(p, RDB_LOG_INF, "Number sets of handlers registered at level RAW/STRUCT/DATA: %d/%d/%d",
            p->numHandlers[RDB_LEVEL_RAW], p->numHandlers[RDB_LEVEL_STRUCT], p->numHandlers[RDB_LEVEL_DATA]);

    /* find the lowest level that handlers are registered */
    int lvl = (p->numHandlers[RDB_LEVEL_RAW]) ? RDB_LEVEL_RAW :
              (p->numHandlers[RDB_LEVEL_STRUCT]) ? RDB_LEVEL_STRUCT :
              RDB_LEVEL_DATA ;

    for (int i = 0 ; i < RDB_OPCODE_MAX ; ++i) {
        /* check if not configured already by app */
        if (p->handleTypeObjByLevel[i] == RDB_LEVEL_MAX)
            p->handleTypeObjByLevel[i] = lvl;
    }
}

static void attachDebugHandlers(RdbParser *p) {
    int registered = 0;
    RDB_setLogLevel(p, RDB_LOG_DBG);

    /* Register debug handlers at all levels where there are existing handlers */
    if (p->numHandlers[RDB_LEVEL_RAW]) {
        registered = 1;
        RdbHandlersRawCallbacks cb = {.handleNewKey = handleNewKeyPrintDbg, .handleEndKey = handleEndKeyPrintDbg};
        RDB_createHandlersRaw(p, &cb, NULL, NULL);
    }

    if (p->numHandlers[RDB_LEVEL_STRUCT]) {
        registered = 1;
        RdbHandlersStructCallbacks cb = {.handleNewKey = handleNewKeyPrintDbg, .handleEndKey = handleEndKeyPrintDbg};
        RDB_createHandlersStruct(p, &cb, NULL, NULL);
    }
    
    /* If registerd at DATA level or if no handlers are registered at any level */
    if ((p->numHandlers[RDB_LEVEL_DATA]) || (!registered)) {
        RdbHandlersDataCallbacks cb = {.handleNewKey = handleNewKeyPrintDbg, .handleEndKey = handleEndKeyPrintDbg};
        RDB_createHandlersData(p, &cb, NULL, NULL);
    }
}

static RdbStatus finalizeConfig(RdbParser *p, int isParseFromBuff) {
    assert(p->state == RDB_STATE_CONFIGURING);

    RDB_log(p, RDB_LOG_INF, "Finalizing parser configuration (commit: %s)", LIBRDB_GIT_COMMIT);

    crc64_init_thread_safe();

    /* debug handlers to further printout processed data */
    if ((p->debugData = getEnvVar(ENV_VAR_DEBUG_DATA, 0)) != 0)
        attachDebugHandlers(p);

    p->isParseFromBuff = isParseFromBuff;

    if (isParseFromBuff) {
        assert (p->reader == NULL);
        p->readRdbFunc = readRdbFromBuff;
    }
    else {
        assert (p->reader != NULL);
        if (getEnvVar(ENV_VAR_SIM_WAIT_MORE_DATA, 0))
            p->readRdbFunc = readRdbWaitMoreDataDbg;
        else
            p->readRdbFunc = readRdbFromReader;
    }

    p->cache = bulkPoolInit(&p->mem);

    chainHandlersAcrossLevels(p);

    resolveMultipleLevelsRegistration(p);

    RDB_log(p, RDB_LOG_INF, "Start processing RDB source");
    return RDB_STATUS_OK;
}

static void printParserState(RdbParser *p) {
    RDB_log(p, RDB_LOG_ERR, "Parser error code: %d", RDB_getErrorCode(p));
    RDB_log(p, RDB_LOG_ERR, "Parser element func name: %s(state=%d)",
                            peInfo[p->parsingElement].funcname, p->elmCtx.state);
    RDB_log(p, RDB_LOG_ERR, "Parsed opcode: %d", p->currOpcode);
    RDB_log(p, RDB_LOG_ERR, "Parser 'bytesRead': %zu", p->bytesRead);
}

static void loggerCbDefault(RdbLogLevel l, const char *msg) {
    static char *logLevelStr[] = {
            [RDB_LOG_ERR]  = ":: ERROR ::",
            [RDB_LOG_WRN]  = ":: WARN  ::",
            [RDB_LOG_INF]  = ":: INFO  ::",
            [RDB_LOG_DBG]  = ":: DEBUG ::",
    };
    printf("%s %s\n", logLevelStr[l], msg);
}

static void releaseReader(RdbParser *p) {
    RdbReader *r = p->reader;
    if (!r) return;
    if (r->destructor) r->destructor(p, r->readerData);
    RDB_free(p, r);
}

static void releaseHandlers(RdbParser *p, RdbHandlers *h) {
    while (h) {
        RdbHandlers *next = h->next;
        if (h->destructor && h->userData) h->destructor(p, h->userData);
        RDB_free(p, h);
        h = next;
    }
}

RdbStatus allocFromCache(RdbParser *p,
                                size_t len,
                                AllocTypeRq type,
                                char *refBuf,
                                BulkInfo **binfo)
{

    /* pool adds termination of '\0' */
    *binfo = bulkPoolAlloc(p, len, type, refBuf);

    if (unlikely( (*binfo)->ref == NULL)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "allocFromCache() failed allocating %llu bytes (allocation type=%d)",
                        (unsigned long long)len,
                        type);

        return RDB_STATUS_ERROR;
    }

    return RDB_STATUS_OK;
}

/*** Listpacks of RDB v14/15 (Redis 8.8 - 8.10) ***/

/* RDB versions that may hold the compact boundary backlen written by
 * Redis 8.8 - 8.10 (redis/redis#15151). See lpUpgradeCompactBacklen(). */
#define RDB_VERSION_COMPACT_BACKLEN_MIN 14
#define RDB_VERSION_COMPACT_BACKLEN_MAX 15

static inline int rdbMayHoldCompactBacklen(RdbParser *p) {
    return (p->rdbversion >= RDB_VERSION_COMPACT_BACKLEN_MIN &&
            p->rdbversion <= RDB_VERSION_COMPACT_BACKLEN_MAX);
}

/* A listpack just loaded from an RDB of version 14 or 15 may carry compact
 * backlens (Redis 8.8 - 8.10). If so, replace *binfo by a new app-bulk holding
 * the listpack rewritten in the historical width, the only one the bundled
 * listpack code (and every Redis other than 8.8 - 8.10) reads. Must run before
 * the integrity check and before anything else reads the listpack. The source
 * bulk stays valid until the pool is flushed, so a caller that must forward the
 * source bytes verbatim can keep a pointer to it.
 *
 * The rewrite itself is Redis' own lpUpgradeCompactBacklen() (8.12), which
 * returns a malloc'ed copy only when there is something to rewrite. That copy
 * is moved into the bulk pool: an extra memcpy on a rare path, in return for
 * keeping the bundled listpack code identical to upstream.
 *
 * Note: the transient copy comes from libc malloc (lp_malloc), not from the
 * application's RdbMemAlloc callbacks, and is released with lpFree() before
 * returning. It is the only allocation in the parser that bypasses the
 * configured allocator; accepted so the deps code stays verbatim. */
RdbStatus rdbUpgradeListpack(RdbParser *p, BulkInfo **binfo) {
    if (likely(!rdbMayHoldCompactBacklen(p))) return RDB_STATUS_OK;

    unsigned char *lp = (unsigned char *) (*binfo)->ref;
    size_t newsize = (*binfo)->len;
    unsigned char *rewritten = lpUpgradeCompactBacklen(lp, &newsize);
    if (likely(rewritten == lp)) return RDB_STATUS_OK;
    if (unlikely(rewritten == NULL)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
            "rdbUpgradeListpack(): Failed to allocate %zu bytes to rewrite listpack", newsize);
        return RDB_STATUS_ERROR;
    }

    BulkInfo *upgraded;
    RdbStatus res = allocFromCache(p, newsize, RQ_ALLOC_APP_BULK, NULL, &upgraded);
    if (res != RDB_STATUS_OK) {
        lpFree(rewritten);
        return res;
    }
    memcpy(upgraded->ref, rewritten, newsize);
    lpFree(rewritten);
    RDB_log(p, RDB_LOG_DBG, "Rewrote %zu compact listpack backlen(s) (RDB v%d)",
            newsize - (*binfo)->len, p->rdbversion);
    *binfo = upgraded;
    return RDB_STATUS_OK;
}

/* lpValidateIntegrity() for a listpack that is forwarded verbatim (RAW level,
 * RESTORE payload): if it carries compact backlens (see rdbUpgradeListpack())
 * validate an upgraded temporary copy instead. The destination reads the
 * forwarded bytes by the RDB version carried in the RESTORE payload footer. */
int rdbLpValidateIntegrity(RdbParser *p, unsigned char *lp, size_t size, int deep,
                           listpackValidateEntryCB cb, void *cbArg) {
    if (likely(!rdbMayHoldCompactBacklen(p))) return lpValidateIntegrity(lp, size, deep, cb, cbArg);

    size_t newsize = size;
    unsigned char *rewritten = lpUpgradeCompactBacklen(lp, &newsize);
    if (likely(rewritten == lp)) return lpValidateIntegrity(lp, size, deep, cb, cbArg);
    if (unlikely(rewritten == NULL)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
            "rdbLpValidateIntegrity(): Failed to allocate memory to validate listpack");
        return 0;
    }

    int ret = lpValidateIntegrity(rewritten, newsize, deep, cb, cbArg);
    lpFree(rewritten);
    return ret;
}

static inline RdbStatus unpackList(RdbParser *p, unsigned char *lp) {
    unsigned char *eptr, *item;
    unsigned int itemLen = 0;
    long long itemVal;

    eptr = lpFirst( lp);
    while (eptr) {
        EmbeddedBulk embBulk;

        item = lpGetValue(eptr, &itemLen, &itemVal);

        if (!allocEmbeddedBulk(p, item, itemLen, itemVal, &embBulk))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk.binfo);
        CALL_HANDLERS_CB(p,
                         restoreEmbeddedBulk(p, &embBulk), /*finalize*/
                         RDB_LEVEL_DATA,
                         rdbData.handleListItem,
                         embBulk.binfo.ref);

        eptr = lpNext( lp, eptr);
    }
    return RDB_STATUS_OK;
}

/* return either RDB_STATUS_OK or RDB_STATUS_ERROR */
static RdbStatus listListpackItem(RdbParser *p, BulkInfo *lpInfo) {

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, lpInfo);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleListLP, lpInfo->ref);
    } else {
        /* unpackList makes multiple callbacks. all data in ctx.lp */
        IF_NOT_OK_RETURN(unpackList(p, lpInfo->ref));
    }
    return RDB_STATUS_OK;
}

/* return either RDB_STATUS_OK or RDB_STATUS_ERROR */
static RdbStatus listZiplistItem(RdbParser *p, BulkInfo *ziplistBulk) {

    int ret = ziplistValidateIntegrity(ziplistBulk->ref, ziplistBulk->len, p->deepIntegCheck, NULL, NULL);

    if (unlikely(!ret)) {
        RDB_reportError(p, RDB_ERR_LIST_ZL_INTEG_CHECK, "listZiplistItem(): Ziplist integrity check failed");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, ziplistBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleListZL, ziplistBulk->ref);
        return RDB_STATUS_OK;
    }

    unsigned char *offsetZL = ziplistIndex(ziplistBulk->ref, 0);
    while (offsetZL != NULL) {
        unsigned char *item;
        unsigned int itemLen;
        long long itemVal;
        EmbeddedBulk embBulk;

        ziplistGet(offsetZL, &item, &itemLen, &itemVal);
        offsetZL = ziplistNext(ziplistBulk->ref, offsetZL);

        if (!allocEmbeddedBulk(p, item, itemLen, itemVal, &embBulk))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk.binfo);
        CALL_HANDLERS_CB(p,
                         restoreEmbeddedBulk(p, &embBulk);, /*finalize*/
                         RDB_LEVEL_DATA,
                         rdbData.handleListItem,
                         embBulk.binfo.ref);
    }
    return RDB_STATUS_OK;
}

/* Used by LP or ZL integrity check */
static int counterCallback(unsigned char *ptr, unsigned int head_count, void *userdata) {
    UNUSED(ptr, head_count)
    size_t *numElm = (size_t *) userdata;
    (*numElm)++;
    return 1;
}

static inline void restoreEmbeddedBulk(RdbParser *p, EmbeddedBulk *embeddedBulk) {
    *(embeddedBulk->pEndCh) = embeddedBulk->endCh;
    bulkUnmanagedFree(p, &embeddedBulk->binfo);
}

/* return 0 on failure */
static void *allocEmbeddedBulk(RdbParser *p,
                      unsigned char *str,
                      unsigned int slen,
                      long long sval,
                      EmbeddedBulk *embeddedBulk)
{
    /* The reason that a simplified unmanaged-bulk is used rather than allocating from
     * pool, is because this feature is only used from a safe state after all the
     * data prefetched (and for a momentary callback to the registered handlers) */
    if (str) {
        unsigned char *strEnd = str + slen;
        embeddedBulk->endCh = *strEnd;
        embeddedBulk->pEndCh = strEnd;
        bulkUnmanagedAlloc(p, slen, UNMNG_RQ_ALLOC_APP_BULK_REF, (char *) str, &embeddedBulk->binfo);
    } else {
        static unsigned char dummy;
        embeddedBulk->pEndCh = &dummy;
        int buflen = 32;
        bulkUnmanagedAlloc(p, buflen, UNMNG_RQ_ALLOC_APP_BULK, (char *) str, &embeddedBulk->binfo);
        if (!(embeddedBulk->binfo.ref)) return 0;
        embeddedBulk->binfo.len = ll2string(embeddedBulk->binfo.ref, buflen, sval);
    }
    return embeddedBulk->binfo.ref;
}

static RdbStatus hashZiplist(RdbParser *p, BulkInfo *ziplistBulk) {
    size_t items = 0;

    if (unlikely(0 == ziplistValidateIntegrity(ziplistBulk->ref, ziplistBulk->len, p->deepIntegCheck, counterCallback, &items))) {
        RDB_reportError(p, RDB_ERR_SSTYPE_INTEG_CHECK,
                        "hashZiplist(): Ziplist integrity check failed");
        return RDB_STATUS_ERROR;
    }

    if (unlikely((items & 1))) {
        RDB_reportError(p, RDB_ERR_SSTYPE_INTEG_CHECK,
                        "hashZiplist(): Ziplist integrity check failed. Uneven number of items.");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, ziplistBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleHashZL, ziplistBulk->ref);
        return RDB_STATUS_OK;
    }

    p->elmCtx.key.numItemsHint = items;
    unsigned char *iterZL = ziplistIndex(ziplistBulk->ref, 0);
    while (iterZL != NULL) {
        unsigned char *field, *value;
        unsigned int fieldLen, valueLen;
        long long fieldVal, valueVal;
        EmbeddedBulk embBulk1, embBulk2;

        ziplistGet(iterZL, &field, &fieldLen, &fieldVal);
        iterZL = ziplistNext(ziplistBulk->ref, iterZL);
        ziplistGet(iterZL, &value, &valueLen, &valueVal);
        iterZL = ziplistNext(ziplistBulk->ref, iterZL);

        if (!allocEmbeddedBulk(p, field, fieldLen, fieldVal, &embBulk1))
            return RDB_STATUS_ERROR;

        if (!allocEmbeddedBulk(p, value, valueLen, valueVal, &embBulk2))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk1.binfo);
        registerAppBulkForNextCb(p, &embBulk2.binfo);
        CALL_HANDLERS_CB(p,
                         {  /* Finalization (on either success or failure) */
                             restoreEmbeddedBulk(p, &embBulk1);
                             restoreEmbeddedBulk(p, &embBulk2);
                         },
                         RDB_LEVEL_DATA,
                         rdbData.handleHashField,
                         embBulk1.binfo.ref,
                         embBulk2.binfo.ref,
                         -1 /*no expiry*/);
    }
    return RDB_STATUS_OK;
}

static RdbStatus hashListPack(RdbParser *p, BulkInfo *lpBulk, int withExpiry) {
    size_t items = 0;

    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &lpBulk));

    if (unlikely(0 == lpValidateIntegrity(lpBulk->ref, lpBulk->len, p->deepIntegCheck, counterCallback, &items))) {
        RDB_reportError(p, RDB_ERR_HASH_LP_INTEG_CHECK,
                        "hashListPack(): Listpack integrity check failed");
        return RDB_STATUS_ERROR;
    }

    /* [field][value][expiry] vs [field][value] */
    int tupleSize = (withExpiry) ? 3 : 2;
    if (unlikely((items % tupleSize) != 0)) {
        RDB_reportError(p, RDB_ERR_HASH_LP_INTEG_CHECK,
                        "hashListPack(): listpack has unexpected number of items.");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, lpBulk);
        if (withExpiry)
            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleHashLPEx, lpBulk->ref);
        else
            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleHashLP, lpBulk->ref);
        return RDB_STATUS_OK;
    }

    p->elmCtx.key.numItemsHint = items;
    unsigned char *iterLP = lpFirst(lpBulk->ref);
    while (iterLP) {
        int64_t expiryVal = -1;
        unsigned char *field, *value;
        unsigned int fieldLen, valueLen;
        long long fieldVal, valueVal;
        EmbeddedBulk embBulk1, embBulk2;

        field = lpGetValue(iterLP, &fieldLen, &fieldVal);
        iterLP = lpNext(lpBulk->ref, iterLP);
        value = lpGetValue(iterLP, &valueLen, &valueVal);
        iterLP = lpNext(lpBulk->ref, iterLP);
        if (withExpiry) {
            if (lpGet(iterLP, &expiryVal, NULL) != NULL) {
                RDB_reportError(p, RDB_ERR_HASH_LP_INTEG_CHECK,
                                "hashListPack(): integrity check failed. Expiry is a string instead of value.");
                return RDB_STATUS_ERROR;
            }

            if (expiryVal == 0) expiryVal = -1; /* If expiry not set */
            iterLP = lpNext(lpBulk->ref, iterLP);
        }

        if (!allocEmbeddedBulk(p, field, fieldLen, fieldVal, &embBulk1))
            return RDB_STATUS_ERROR;

        if (!allocEmbeddedBulk(p, value, valueLen, valueVal, &embBulk2))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk1.binfo);
        registerAppBulkForNextCb(p, &embBulk2.binfo);
        CALL_HANDLERS_CB(p,
                         {  /* Finalization (on either success or failure) */
                             restoreEmbeddedBulk(p, &embBulk1);
                             restoreEmbeddedBulk(p, &embBulk2);
                         },
                         RDB_LEVEL_DATA,
                         rdbData.handleHashField,
                         embBulk1.binfo.ref,
                         embBulk2.binfo.ref,
                         expiryVal);
    }
    return RDB_STATUS_OK;
}

static RdbStatus hashZipMap(RdbParser *p, BulkInfo *zpBulk) {
    unsigned char *field, *value;
    unsigned int fieldLen, valueLen;

    if (unlikely(0 == zipmapValidateIntegrity(zpBulk->ref, zpBulk->len, p->deepIntegCheck))) {
        RDB_reportError(p, RDB_ERR_HASH_ZM_INTEG_CHECK,
                        "hashZipMap(): Zipmap integrity check failed");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, zpBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleHashZM, zpBulk->ref);
        return RDB_STATUS_OK;
    }

    unsigned char *zmIter = zipmapRewind(zpBulk->ref);
    p->elmCtx.key.numItemsHint = zipmapLen(zpBulk->ref);

    while ((zmIter = zipmapNext(zmIter, &field, &fieldLen, &value, &valueLen)) != NULL) {
        EmbeddedBulk embBulk1, embBulk2;

        if (!allocEmbeddedBulk(p, field, fieldLen, 0, &embBulk1))
            return RDB_STATUS_ERROR;

        if (!allocEmbeddedBulk(p, value, valueLen, 0, &embBulk2))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk1.binfo);
        registerAppBulkForNextCb(p, &embBulk2.binfo);
        CALL_HANDLERS_CB(p,
                         {  /* Finalization (on either success or failure) */
                             restoreEmbeddedBulk(p, &embBulk1);
                             restoreEmbeddedBulk(p, &embBulk2);
                         },
                         RDB_LEVEL_DATA,
                         rdbData.handleHashField,
                         embBulk1.binfo.ref,
                         embBulk2.binfo.ref,
                         -1 /*no expiry*/);
    }
    return RDB_STATUS_OK;
}

static RdbHandlers *createHandlersCommon(RdbParser *p,
                                         void *userData,
                                         RdbFreeFunc f,
                                         RdbHandlersLevel level) {
    assert(p->state == RDB_STATE_CONFIGURING);
    /* alloc & register empty handlers in parser */
    RdbHandlers *h = (RdbHandlers *) RDB_alloc(p, sizeof(RdbHandlers));
    memset(h, 0, sizeof(RdbHandlers));
    h->userData = userData;
    h->destructor = f;
    h->level = level;
    h->parser = p;
    h->next = p->handlers[level];

    p->handlers[level] = h;
    p->numHandlers[level] += 1;
    return h;
}

/* Turn module ID into a type name. For more information, lookup file module.c in Redis repo) */
void moduleTypeNameByID(char *name, uint64_t moduleid) {
    static const char *ModuleTypeNameCharSet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz"
            "0123456789-_";
    const char *cset = ModuleTypeNameCharSet;

    name[9] = '\0';
    char *p = name+8;
    moduleid >>= 10;
    for (int j = 0; j < 9; j++) {
        *p-- = cset[moduleid & 63];
        moduleid >>= 6;
    }
}

/* return either RDB_STATUS_OK or RDB_STATUS_ERROR */
static RdbStatus zsetZiplistItem(RdbParser *p, BulkInfo *ziplistBulk) {

    int ret = ziplistValidateIntegrity(ziplistBulk->ref, ziplistBulk->len, p->deepIntegCheck, NULL, NULL);

    if (unlikely(!ret)) {
        RDB_reportError(p, RDB_ERR_ZSET_ZL_INTEG_CHECK, "zsetZiplistItem(): Ziplist integrity check failed");
        return RDB_STATUS_ERROR;
    }

    /* [member][score] pairs */
    if (unlikely(ziplistLen(ziplistBulk->ref) & 1)) {
        RDB_reportError(p, RDB_ERR_ZSET_ZL_INTEG_CHECK,
                        "zsetZiplistItem(): Ziplist integrity check failed. Uneven number of items.");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, ziplistBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleZsetZL, ziplistBulk->ref);
        return RDB_STATUS_OK;
    }

    unsigned char *offsetZL = ziplistIndex(ziplistBulk->ref, 0);
    while (offsetZL != NULL) {
        unsigned char *item1, *item2;
        unsigned int item1Len, item2Len;
        long long item1Val, item2Val;
        double score;
        EmbeddedBulk embBulk;

        ziplistGet(offsetZL, &item1, &item1Len, &item1Val);
        offsetZL = ziplistNext(ziplistBulk->ref, offsetZL);

        ziplistGet(offsetZL, &item2, &item2Len, &item2Val);
        offsetZL = ziplistNext(ziplistBulk->ref, offsetZL);

        score = item2 ? zzlStrtod(item2, item2Len) : (double) item2Val;

        if (!allocEmbeddedBulk(p, item1, item1Len, item1Val, &embBulk))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk.binfo);
        CALL_HANDLERS_CB(p,
                         restoreEmbeddedBulk(p, &embBulk);, /*finalize*/
                         RDB_LEVEL_DATA,
                         rdbData.handleZsetMember,
                         embBulk.binfo.ref,
                         score);
    }
    return RDB_STATUS_OK;
}

static RdbStatus unzipStreamListpack(RdbParser *p, char *nodekey, unsigned char *lp) {
    UNUSED(nodekey);
    streamIterator si;
    streamIteratorStart(&si,nodekey,lp);
    RdbStreamID id;
    int64_t numfields;

    while(streamIteratorGetID(&si,(streamID *) &id,&numfields)) {
        while(numfields--) {

            unsigned char *field, *value;
            int64_t field_len, value_len;
            streamIteratorGetField(&si,&field,&value,&field_len,&value_len);

            EmbeddedBulk embField, embValue;
            if (!allocEmbeddedBulk(p, field, field_len, 0, &embField))
                return RDB_STATUS_ERROR;

            if (!allocEmbeddedBulk(p, value, value_len, 0, &embValue))
                return RDB_STATUS_ERROR;

            registerAppBulkForNextCb(p, &embField.binfo);
            registerAppBulkForNextCb(p, &embValue.binfo);
            CALL_HANDLERS_CB(p,
                             {  /* Finalization (on either success or failure) */
                                 restoreEmbeddedBulk(p, &embField);
                                 restoreEmbeddedBulk(p, &embValue);
                             },
                             RDB_LEVEL_DATA,
                             rdbData.handleStreamItem,
                             &id,
                             embField.binfo.ref,
                             embValue.binfo.ref,
                             numfields);
        }
    }
    return RDB_STATUS_OK;
}

/*** Parsing Common Elements ***/

RdbStatus elementRdbHeader(RdbParser *p) {
    BulkInfo *binfo;

    /* read REDIS signature and RDB version */
    IF_NOT_OK_RETURN(rdbLoad(p, 9, RQ_ALLOC, NULL, &binfo));

    /*** ENTER SAFE STATE ***/

    if (memcmp(binfo->ref, "REDIS", 5) != 0) {
        RDB_reportError(p, RDB_ERR_WRONG_FILE_SIGNATURE,
                        "Wrong signature trying to load DB from file");
        return RDB_STATUS_ERROR;
    }

    /* read rdb version */
    p->rdbversion = atoi(((char *) binfo->ref) + 5);
    if (p->rdbversion < 1 || p->rdbversion > LIBRDB_SUPPORT_MAX_RDB_VER) {
        RDB_reportError(p, RDB_ERR_UNSUPPORTED_RDB_VERSION,
                        "Can't handle RDB format version: %d", p->rdbversion);
        return RDB_STATUS_ERROR;
    }

    RDB_log(p, RDB_LOG_INF, "The parsed RDB file version is: %d", p->rdbversion);


    CALL_COMMON_HANDLERS_CB(p, handleStartRdb, p->rdbversion);

    RDB_log(p, RDB_LOG_INF, "rdbversion=%d", p->rdbversion);

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementAuxField(RdbParser *p) {
    BulkInfo *binfoAuxKey, *binfoAuxVal;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoAuxKey));
    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoAuxVal));

    /*** ENTER SAFE STATE ***/

    registerAppBulkForNextCb(p, binfoAuxKey);
    registerAppBulkForNextCb(p, binfoAuxVal);
    CALL_COMMON_HANDLERS_CB(p, handleAuxField, binfoAuxKey->ref, binfoAuxVal->ref);

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementSelectDb(RdbParser *p) {
    uint64_t dbid;

    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dbid, NULL, NULL));

    /*** ENTER SAFE STATE ***/
    p->selectedDb = (int) dbid;

    CALL_COMMON_HANDLERS_CB(p, handleNewDb, ((int) dbid));
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementSlotInfo(RdbParser *p) {
    RdbSlotInfo info;
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &info.slot_id, NULL, NULL));
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &info.slot_size, NULL, NULL));
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &info.expires_slot_size, NULL, NULL));

    /*** ENTER SAFE STATE ***/

    CALL_COMMON_HANDLERS_CB(p, handleSlotInfo, &info);

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementResizeDb(RdbParser *p) {
    /* RESIZEDB: Hint about the size of the keys in the currently
     * selected data base, in order to avoid useless rehashing. */
    uint64_t db_size, expires_size;

    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &db_size, NULL, NULL));
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &expires_size, NULL, NULL));

    /*** ENTER SAFE STATE ***/

    CALL_COMMON_HANDLERS_CB(p, handleDbSize, db_size, expires_size);

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementNewKey(RdbParser *p) {
    BulkInfo *binfoKey;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoKey));

    /*** ENTER SAFE STATE ***/

    p->elmCtx.key.info.opcode = p->currOpcode; /* tell cb what is current opcode */
    p->elmCtx.key.info.dataType = getDataType(p->currOpcode);
    /* p->elmCtx.key.info.numMeta = may have been set earlier by elementRawKeyMeta */

    registerAppBulkForNextCb(p, binfoKey);
    CALL_HANDLERS_CB(p, NOP, p->elmCtx.key.handleByLevel, common.handleNewKey, binfoKey->ref, &p->elmCtx.key.info);

    if (p->parsingElement == PE_RAW_NEW_KEY) {
        /* Init new raw key handling and start aggregating its raw bytes */
        IF_NOT_OK_RETURN(newRawKey(p));
    } else if (p->elmCtx.key.info.numMeta > 0) {
        /* Layout: [<KEY-METADATA>,]<TYPE>,<KEY>,<VALUE> */
        
        /* At struct/data level, discard previously aggregated key metadata 
         * bytes - they're only useful for raw level (RESTORE commands). */
        IF_NOT_OK_RETURN(clearKeyMetaFromAgg(p));
    }
    
    /* reset values for next key */
    p->elmCtx.key.info.numMeta = 0;    
    p->elmCtx.key.info.expiretime = -1;
    p->elmCtx.key.info.lruIdle = -1;
    p->elmCtx.key.info.lfuFreq = -1;
    p->elmCtx.key.info.noEvict = 0;
    p->elmCtx.key.numItemsHint = -1;
    /* Read value */
    return nextParsingElement(p, p->elmCtx.key.parsingElemType);
}

/* load an expire-time, associated with the next key to load. */
RdbStatus elementExpireTime(RdbParser *p) {
    BulkInfo *binfo;

    IF_NOT_OK_RETURN(rdbLoad(p, 4, RQ_ALLOC, NULL, &binfo));

    /*** ENTER SAFE STATE ***/

    p->elmCtx.key.info.expiretime =  ((time_t) *((int32_t *) binfo->ref)) * 1000;
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

/* This function loads a time from the RDB file. It gets the version of the
 * RDB because, unfortunately, before Redis 5 (RDB version 9), the function
 * failed to convert data to/from little endian, so RDB files with keys having
 * expires could not be shared between big endian and little endian systems
 * (because the expire time will be totally wrong). The fix for this is just
 * to call memrev64ifbe(), however if we fix this for all the RDB versions,
 * this call will introduce an incompatibility for big endian systems:
 * after upgrading to Redis version 5 they will no longer be able to load their
 * own old RDB files. Because of that, we instead fix the function only for new
 * RDB versions, and load older RDB versions as we used to do in the past,
 * allowing big endian systems to load their own old RDB files. */
RdbStatus elementExpireTimeMsec(RdbParser *p) {
    BulkInfo *binfo;

    IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &binfo));

    /*** ENTER SAFE STATE ***/

    if (p->rdbversion >= 9) /* Check the top comment of this function. */
        memrev64ifbe(((int64_t *) binfo->ref)); /* Convert in big endian if the system is BE. */

    p->elmCtx.key.info.expiretime = *((int64_t *) binfo->ref);
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementNextRdbType(RdbParser *p) {
    BulkInfo *biType;

    /* Load a "type" in RDB format, that is a one byte unsigned integer */
    IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &biType));

    /*** ENTER SAFE STATE ***/

    p->currOpcode = *((unsigned char *)biType->ref);
    return dispatchOpcode(p);
}

/* Select the parsing-element of p->currOpcode. Also used by rehandleKeyRawToData() */
static RdbStatus dispatchOpcode(RdbParser *p) {
    switch (p->currOpcode) {
        case RDB_OPCODE_EXPIRETIME:         return nextParsingElement(p, PE_EXPIRETIME);
        case RDB_OPCODE_EXPIRETIME_MS:      return nextParsingElement(p, PE_EXPIRETIMEMSEC);
        case RDB_OPCODE_AUX:                return nextParsingElement(p, PE_AUX_FIELD);
        case RDB_OPCODE_SELECTDB:           return nextParsingElement(p, PE_SELECT_DB);
        case RDB_OPCODE_SLOT_INFO:          return nextParsingElement(p, PE_SLOT_INFO);
        case RDB_OPCODE_RESIZEDB:           return nextParsingElement(p, PE_RESIZE_DB);
        case RDB_OPCODE_FREQ:               return nextParsingElement(p, PE_FREQ);
        case RDB_OPCODE_IDLE:               return nextParsingElement(p, PE_IDLE);
        case RDB_OPCODE_KEY_NOEVICT:        return nextParsingElement(p, PE_KEY_NOEVICT);
        case RDB_OPCODE_KEY_META:           return nextParsingElement(p, PE_RAW_KEY_META);

        /* Redis Enterprise only */
        case __RDB_OPCODE_RAM_LRU:          return nextParsingElement(p, __PE_RAM_LRU);
        case __RDB_OPCODE_SLOT_NUM:         return nextParsingElement(p, __PE_SLOT_NUM);

        /* string */
        case RDB_TYPE_STRING:               return nextParsingElementKeyValue(p, PE_RAW_STRING, PE_STRING);
        /* list */
        case RDB_TYPE_LIST:                 return nextParsingElementKeyValue(p, PE_RAW_LIST, PE_LIST);
        case RDB_TYPE_LIST_QUICKLIST:       return nextParsingElementKeyValue(p, PE_RAW_QUICKLIST, PE_QUICKLIST);
        case RDB_TYPE_LIST_QUICKLIST_2:     return nextParsingElementKeyValue(p, PE_RAW_QUICKLIST, PE_QUICKLIST);
        case RDB_TYPE_LIST_ZIPLIST:         return nextParsingElementKeyValue(p, PE_RAW_LIST_ZL, PE_LIST_ZL);
        /* hash */
        case RDB_TYPE_HASH:                 return nextParsingElementKeyValue(p, PE_RAW_HASH, PE_HASH);
        case RDB_TYPE_HASH_METADATA_PRE_GA: return nextParsingElementKeyValue(p, PE_RAW_HASH_META, PE_HASH_META);
        case RDB_TYPE_HASH_METADATA:        return nextParsingElementKeyValue(p, PE_RAW_HASH_META, PE_HASH_META);
        case RDB_TYPE_HASH_ZIPLIST:         return nextParsingElementKeyValue(p, PE_RAW_HASH_ZL, PE_HASH_ZL);
        case RDB_TYPE_HASH_LISTPACK:        return nextParsingElementKeyValue(p, PE_RAW_HASH_LP, PE_HASH_LP);
        case RDB_TYPE_HASH_LISTPACK_EX_PRE_GA:     return nextParsingElementKeyValue(p, PE_RAW_HASH_LP_EX, PE_HASH_LP_EX);
        case RDB_TYPE_HASH_LISTPACK_EX:     return nextParsingElementKeyValue(p, PE_RAW_HASH_LP_EX, PE_HASH_LP_EX);
        case RDB_TYPE_HASH_ZIPMAP:          return nextParsingElementKeyValue(p, PE_RAW_HASH_ZM, PE_HASH_ZM);
        /* set */
        case RDB_TYPE_SET:                  return nextParsingElementKeyValue(p, PE_RAW_SET, PE_SET);
        case RDB_TYPE_SET_LISTPACK:         return nextParsingElementKeyValue(p, PE_RAW_SET_LP, PE_SET_LP);
        case RDB_TYPE_SET_INTSET:           return nextParsingElementKeyValue(p, PE_RAW_SET_IS, PE_SET_IS);
        case RDB_TYPE_SET_METADATA:         return nextParsingElementKeyValue(p, PE_RAW_SET_META, PE_SET_META);
        case RDB_TYPE_SET_LISTPACK_EX:      return nextParsingElementKeyValue(p, PE_RAW_SET_LP_EX, PE_SET_LP_EX);
        /* zset */
        case RDB_TYPE_ZSET:                 return nextParsingElementKeyValue(p, PE_RAW_ZSET, PE_ZSET);
        case RDB_TYPE_ZSET_2:               return nextParsingElementKeyValue(p, PE_RAW_ZSET, PE_ZSET);
        case RDB_TYPE_ZSET_ZIPLIST:         return nextParsingElementKeyValue(p, PE_RAW_ZSET_ZL, PE_ZSET_ZL);
        case RDB_TYPE_ZSET_LISTPACK:        return nextParsingElementKeyValue(p, PE_RAW_ZSET_LP, PE_ZSET_LP);
        /* module */
        case RDB_TYPE_MODULE_2:             return nextParsingElementKeyValue(p, PE_RAW_MODULE, PE_MODULE);
        /* stream */
        case RDB_TYPE_STREAM_LISTPACKS:
        case RDB_TYPE_STREAM_LISTPACKS_2:
        case RDB_TYPE_STREAM_LISTPACKS_3:
        case RDB_TYPE_STREAM_LISTPACKS_4:
        case RDB_TYPE_STREAM_LISTPACKS_5:   return nextParsingElementKeyValue(p, PE_RAW_STREAM_LP, PE_STREAM_LP); /*(v14+)*/
        /* array */    
        case RDB_TYPE_ARRAY:                return nextParsingElementKeyValue(p, PE_RAW_ARRAY, PE_ARRAY); /*(v14+)*/
        /* roaring bitmap */
        case RDB_TYPE_BITMAP:               return nextParsingElementKeyValue(p, PE_RAW_BITMAP, PE_BITMAP); /*(v16+)*/

        /* hash templates (v15+)- REF forms resolve their field names
         * from the template registry populated by RDB_OPCODE_HASH_TEMPLATE. 
         *   - L1/L2 (DATA/STRUCT): emit ordinary field/value pairs (-> HSET).
         *   - L0 (support-restore): a REF payload references the out-of-band
         *     template section and can't be RESTORE'd as-is, so the raw handler
         *     synthesizes a self-contained payload of the matching form
         *     (_LP_REF -> TMPL_LP, _ARRAY_REF -> TMPL_ARRAY). */
        case RDB_TYPE_HASH_TMPL_LP_REF:     return nextParsingElementKeyValue(p, PE_RAW_HASH_TMPL_LP_REF, PE_HASH_TMPL_LP_REF);
        case RDB_TYPE_HASH_TMPL_ARRAY_REF:  return nextParsingElementKeyValue(p, PE_RAW_HASH_TMPL_ARRAY_REF, PE_HASH_TMPL_ARRAY_REF);
        /* Self-contained forms carry their field names inline (no template-section
         * reference), so they need no registry. Redis's SAVE never emits them into
         * a full RDB - only DUMP does - but its loader accepts them anywhere, so we
         * do too. Both LP and ARRAY route to the same element, which branches on
         * currOpcode for the value section. */
        case RDB_TYPE_HASH_TMPL_LP:
        case RDB_TYPE_HASH_TMPL_ARRAY:      return nextParsingElementKeyValue(p, PE_RAW_HASH_TMPL_SELF, PE_HASH_TMPL_SELF);

        case RDB_OPCODE_HASH_TEMPLATE:      return nextParsingElement(p, PE_HASH_TEMPLATE);

        case RDB_OPCODE_MODULE_AUX:         if (p->handleTypeObjByLevel[RDB_OPCODE_MODULE_AUX] == RDB_LEVEL_RAW)
                                                return nextParsingElement(p, PE_RAW_MODULE_AUX);
                                            else
                                                return nextParsingElement(p, PE_MODULE_AUX);
        /* function */
        case RDB_OPCODE_FUNCTION2:          return nextParsingElement(p, PE_FUNCTION);

        case RDB_OPCODE_EOF:                return nextParsingElement(p, PE_END_OF_FILE);

        case RDB_OPCODE_FUNCTION:
            RDB_reportError(p, RDB_ERR_PRERELEASE_FUNC_FORMAT_NOT_SUPPORTED,
                            "Pre-release function format not supported.");
            return RDB_STATUS_ERROR;

        default:
            RDB_reportError(p, RDB_ERR_UNKNOWN_RDB_ENCODING_TYPE, "Unknown RDB encoding type: %d", p->currOpcode);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementEndKey(RdbParser *p) {
    /*** ENTER SAFE STATE ***/

    /* A key handed over to DATA level must consume exactly the bytes replayed */
    if (unlikely(p->rehandle.reader.origFunc && p->rehandle.reader.remaining)) {
        RDB_reportError(p, RDB_ERR_GENERAL, "elementEndKey(): %zu replayed bytes left unparsed",
                        p->rehandle.reader.remaining);
        return RDB_STATUS_ERROR;
    }

    CALL_HANDLERS_CB_NO_ARGS(p, NOP, p->elmCtx.key.handleByLevel, common.handleEndKey);

    p->elmCtx.key.info.dataType = RDB_DATA_TYPE_MAX;

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementFreq(RdbParser *p) {
    BulkInfo *binfoFreq;
    IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &binfoFreq));

    /*** ENTER SAFE STATE ***/

    p->elmCtx.key.info.lfuFreq =  *((uint8_t *) binfoFreq->ref);
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus elementIdle(RdbParser *p) {
    uint64_t lruIdle;
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &lruIdle, NULL, NULL));
    /*** ENTER SAFE STATE ***/
    p->elmCtx.key.info.lruIdle = lruIdle;
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

/* RDB_OPCODE_KEY_NOEVICT (Redis 8.12, RDB v17): the next key is blessed
 * NO-EVICT. The opcode has no payload; its presence flags the key. */
RdbStatus elementKeyNoEvict(RdbParser *p) {
    p->elmCtx.key.info.noEvict = 1;
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus __elementSlotNum(RdbParser *p) {
    uint64_t slot;
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &slot, NULL, NULL));

    /*** ENTER SAFE STATE ***/

    /* Do nothing. Relevant only for Redis Ent. */
    
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

RdbStatus __elementRamLru(RdbParser *p) {
    uint64_t dummy;
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummy, NULL, NULL));

    /*** ENTER SAFE STATE ***/
    
    /* Do nothing. Relevant only for Redis Ent. */
    
    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

/*** Parsing data-types Elements ***/

RdbStatus elementString(RdbParser *p) {
    BulkInfo *binfoStr;
    RdbHandlersLevel lvl = p->elmCtx.key.handleByLevel;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoStr));

    /*** ENTER SAFE STATE ***/

    registerAppBulkForNextCb(p, binfoStr);
    if (lvl == RDB_LEVEL_STRUCT)
        CALL_HANDLERS_CB(p, NOP, lvl, rdbStruct.handleString, binfoStr->ref);
    else
        CALL_HANDLERS_CB(p, NOP, lvl, rdbData.handleStringValue, binfoStr->ref);

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementList(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum LIST_STATES {
        ST_LIST_HEADER=0, /*  Retrieve number of nodes */
        ST_LIST_NEXT_NODE /* Process next node and callback to app (Iterative) */
    } ;
    switch (ctx->state) {
        case ST_LIST_HEADER:
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(ctx->list.numNodes), NULL, NULL));

            /*** ENTER SAFE STATE ***/

            updateElementState(p, ST_LIST_NEXT_NODE, 0); /* fall-thru */

        case ST_LIST_NEXT_NODE:
            while (ctx->list.numNodes) {
                BulkInfo *binfoNode;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoNode));

                /*** ENTER SAFE STATE ***/

                --ctx->list.numNodes;

                registerAppBulkForNextCb(p, binfoNode);
                if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT)
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleListPlain, binfoNode->ref);
                else
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleListItem, binfoNode->ref);

                updateElementState(p, ST_LIST_NEXT_NODE, 0);
            }
            return nextParsingElement(p, PE_END_KEY);

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_LIST_INVALID_STATE,
                            "elementList() : invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementQuickList(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum LIST_STATES {
        ST_LIST_HEADER=0, /*  Retrieve number of nodes */
        ST_LIST_NEXT_NODE /* Process next node and callback to app (Iterative) */
    } ;

    switch (ctx->state) {
        case ST_LIST_HEADER:
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(ctx->list.numNodes), NULL, NULL));

            /*** ENTER SAFE STATE ***/

            updateElementState(p, ST_LIST_NEXT_NODE, 0); /* fall-thru */

        case ST_LIST_NEXT_NODE:
            while (ctx->list.numNodes) {
                uint64_t container = QUICKLIST_NODE_CONTAINER_PACKED;
                BulkInfo *binfoNode;

                if (p->currOpcode == RDB_TYPE_LIST_QUICKLIST_2) {
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &container, NULL, NULL));

                    if (container != QUICKLIST_NODE_CONTAINER_PACKED &&
                        container != QUICKLIST_NODE_CONTAINER_PLAIN) {
                        RDB_reportError(p, RDB_ERR_QUICK_LIST_INTEG_CHECK,
                                        "elementQuickList(1): Quicklist integrity check failed");
                        return RDB_STATUS_ERROR;
                    }
                }

                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoNode));

                /* ****************************** ENTER SAFE STATE *********************************
                 * STARTING FROM THIS POINT, UP-TO END OF STATE, WON'T BE ANY MORE READS FROM RDB, *
                 * SO IT IS SAFE NOW TO CALL HANDLERS CALLBACKS WITHOUT THE RISK OF ROLLBACK DUE   *
                 * TO `RDB_STATUS_WAIT_MORE_DATA` (WE CAN ADD LOCK VERIFICATION BY NEED).           *
                 ***********************************************************************************/

                ctx->list.numNodes--;

                if (container == QUICKLIST_NODE_CONTAINER_PLAIN) {
                    RdbHandlersLevel lvl = p->elmCtx.key.handleByLevel;

                    registerAppBulkForNextCb(p, binfoNode);
                    if (lvl == RDB_LEVEL_STRUCT)
                        CALL_HANDLERS_CB(p, NOP, lvl, rdbStruct.handleListPlain, binfoNode->ref);
                    else
                        CALL_HANDLERS_CB(p, NOP, lvl, rdbData.handleListItem, binfoNode->ref);

                } else {

                    if (p->currOpcode == RDB_TYPE_LIST_QUICKLIST_2) {
                        IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &binfoNode));
                        unsigned char *lp = (unsigned char *) binfoNode->ref;
                        if (!lpValidateIntegrity(lp, binfoNode->len, p->deepIntegCheck, NULL, NULL)) {
                            RDB_reportError(p, RDB_ERR_QUICK_LIST_INTEG_CHECK,
                                            "elementQuickList(2): Quicklist integrity check failed");
                            return RDB_STATUS_ERROR;
                        }
                        IF_NOT_OK_RETURN(listListpackItem(p, binfoNode));
                    } else {
                        if (RDB_STATUS_ERROR == listZiplistItem(p, binfoNode))
                            return RDB_STATUS_ERROR;
                    }
                }

                updateElementState(p, ST_LIST_NEXT_NODE, 0);
            }
            return nextParsingElement(p, PE_END_KEY);

        default:
            RDB_reportError(p, RDB_ERR_QUICK_LIST_INVALID_STATE,
                            "elementQuickList() : invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementListZL(RdbParser *p) {
    BulkInfo *ziplistBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &ziplistBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == listZiplistItem(p, ziplistBulk))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementHash(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum HASH_STATES {
        ST_HASH_HEADER=0, /* Retrieve number fields */
        ST_HASH_NEXT /* Process next field and callback to app (Iterative) */
    };

    switch (ctx->state) {
        case ST_HASH_HEADER:
            if (p->currOpcode == RDB_TYPE_HASH_METADATA)
                IF_NOT_OK_RETURN(rdbLoadMillisecTime(p, &ctx->hash.hexpireMinMsec));

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(ctx->hash.numFields), NULL, NULL));

            ctx->key.numItemsHint = ctx->hash.numFields;
            ctx->hash.visitingField = 0;

            /*** ENTER SAFE STATE ***/

            updateElementState(p, ST_HASH_NEXT, 0); /* fall-thru */

        case ST_HASH_NEXT: {
            BulkInfo *binfoField, *binfoValue;

            while(ctx->hash.visitingField < ctx->hash.numFields) {
                uint64_t val, expireAt = -1;

                /* If parsing a hash with metadata, read field's expiration time
                 * (Applicable for opcodes RDB_TYPE_HASH_METADATA and
                 * RDB_TYPE_HASH_METADATA_PRE_GA) */
                if (p->parsingElement == PE_HASH_META) {
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &val, NULL, NULL));
                    if (val != 0) {
                        if (p->currOpcode == RDB_TYPE_HASH_METADATA) {
                            /* Value is relative to minExpire (with +1 to avoid
                             * 0 which indicates no expiration) */
                            expireAt = val + ctx->hash.hexpireMinMsec - 1;
                        } else {
                            /* absolute expiration time */
                            expireAt = val;
                        }
                    }
                }
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoField));
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoValue));

                /*** ENTER SAFE STATE ***/

                registerAppBulkForNextCb(p, binfoField);
                registerAppBulkForNextCb(p, binfoValue);

                if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleHashPlain,
                                     binfoField->ref,
                                     binfoValue->ref,
                                     expireAt);
                }
                else {
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleHashField,
                                     binfoField->ref,
                                     binfoValue->ref,
                                     expireAt);
                }
                ++ctx->hash.visitingField;

                updateElementState(p, ST_HASH_NEXT, 0);
            }
            return nextParsingElement(p, PE_END_KEY);
        }

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_HASH_INVALID_STATE,
                            "elementHash() : invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementHashZL(RdbParser *p) {
    BulkInfo *ziplistBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &ziplistBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == hashZiplist(p, ziplistBulk))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementHashLPEx(RdbParser *p) {
    BulkInfo *listpackBulk;

    if (p->currOpcode != RDB_TYPE_HASH_LISTPACK_EX_PRE_GA) {
        /* digest min HFE expiration time. No need to pass it to handlers
           as each field will report its own expiration time anyway */
        BulkInfo *binfoExpire;
        IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &binfoExpire));
    }

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &listpackBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == hashListPack(p, listpackBulk, 1 /*withExpiry*/))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementHashLP(RdbParser *p) {
    BulkInfo *listpackBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &listpackBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == hashListPack(p, listpackBulk, 0 /*withExpiry*/))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementHashZM(RdbParser *p) {
    BulkInfo *zipmapBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &zipmapBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == hashZipMap(p, zipmapBulk))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementSet(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum SET_STATES {
        ST_SET_HEADER=0, /*  Retrieve number of nodes */
        ST_SET_NEXT_ITEM /* Process next node and callback to app (Iterative) */
    } ;
    switch (ctx->state) {
        case ST_SET_HEADER:
            /* RDB_TYPE_SET_METADATA (v17): earliest member expiry precedes the count.
             * Each member's TTL is then saved relative to it (see ST_SET_NEXT_ITEM). */
            if (p->currOpcode == RDB_TYPE_SET_METADATA)
                IF_NOT_OK_RETURN(rdbLoadMillisecTime(p, &ctx->set.sexpireMinMsec));

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, (uint64_t *) &(ctx->key.numItemsHint), NULL, NULL));

            /*** ENTER SAFE STATE ***/

            if (p->currOpcode == RDB_TYPE_SET_METADATA &&
                (uint64_t) ctx->set.sexpireMinMsec > RDB_EXPIRE_TIME_MAX) {
                RDB_reportError(p, RDB_ERR_SET_EXPIRE_INTEG_CHECK,
                                "elementSet(): min expiry out of range");
                return RDB_STATUS_ERROR;
            }

            ctx->set.left = ctx->key.numItemsHint;

            updateElementState(p, ST_SET_NEXT_ITEM, 0); /* fall-thru */

        case ST_SET_NEXT_ITEM:
            while(ctx->set.left) {
                BulkInfo *binfoItem;
                int64_t expireAt = -1;

                /* With member expirations (PE_SET_META), each member is preceded by
                 * its TTL: 0 means none, otherwise (expiry - minExpire + 1). */
                if (p->parsingElement == PE_SET_META) {
                    uint64_t val;
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &val, NULL, NULL));
                    if (val != 0) {
                        /* Same bounds as Redis. Also keeps the sum from overflowing */
                        if (val > RDB_EXPIRE_TIME_MAX ||
                            val + ctx->set.sexpireMinMsec - 1 > RDB_EXPIRE_TIME_MAX) {
                            RDB_reportError(p, RDB_ERR_SET_EXPIRE_INTEG_CHECK,
                                            "elementSet(): member expiry out of range");
                            return RDB_STATUS_ERROR;
                        }
                        expireAt = (int64_t) val + ctx->set.sexpireMinMsec - 1;
                    }
                }

                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoItem));

                /*** ENTER SAFE STATE ***/

                ctx->set.left--;

                registerAppBulkForNextCb(p, binfoItem);
                if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT)
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleSetPlain, binfoItem->ref, expireAt);
                else
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleSetMember, binfoItem->ref, expireAt);

                updateElementState(p, ST_SET_NEXT_ITEM, 0);
            }
            return nextParsingElement(p, PE_END_KEY);

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_SET_INVALID_STATE,
                            "elementSet() : invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementSetIS(RdbParser *p) {
    BulkInfo *intsetBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &intsetBulk));

    /*** ENTER SAFE STATE ***/

    if (unlikely(!intsetValidateIntegrity(intsetBulk->ref, intsetBulk->len, p->deepIntegCheck))) {
        RDB_reportError(p, RDB_ERR_SET_IS_INTEG_CHECK, "elementSetIS(): INTSET integrity check failed");
        return RDB_STATUS_ERROR;
    }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, intsetBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleSetIS, intsetBulk->ref);
    } else {
        p->elmCtx.key.numItemsHint = intsetLen((const intset *) intsetBulk->ref);
        int64_t intele;

        for (int iter = 0; intsetGet(intsetBulk->ref, iter, &intele) != 0; ++iter) {
            BulkInfo *bulkInt;
            int buflen = 32;
            IF_NOT_OK_RETURN(allocFromCache(p, buflen, RQ_ALLOC_APP_BULK, NULL, &bulkInt));

            bulkInt->len = ll2string(bulkInt->ref, buflen, intele);

            registerAppBulkForNextCb(p, bulkInt);
            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleSetMember, bulkInt->ref, (int64_t) -1);
        }
    }

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementSetLP(RdbParser *p) {
    unsigned char *iterator, *item;
    BulkInfo *listpackBulk;
    unsigned int itemLen;
    long long itemVal;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &listpackBulk));

    /*** ENTER SAFE STATE ***/

    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &listpackBulk));

    /* Doesn't check for duplication */
    if (!lpValidateIntegrity(listpackBulk->ref, listpackBulk->len, p->deepIntegCheck, NULL, 0)) {
        RDB_reportError(p, RDB_ERR_SET_LP_INTEG_CHECK, "elementSetLP(): LISTPACK integrity check failed");
        return RDB_STATUS_ERROR;
    }

    p->elmCtx.key.numItemsHint = lpLength(listpackBulk->ref);

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, listpackBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleSetLP, listpackBulk->ref);
    } else {
        iterator = lpFirst(listpackBulk->ref);
        while (iterator) {
            EmbeddedBulk embBulk;
            item = lpGetValue(iterator, &itemLen, &itemVal);

            if (!allocEmbeddedBulk(p, item, itemLen, itemVal, &embBulk))
                return RDB_STATUS_ERROR;

            registerAppBulkForNextCb(p, &embBulk.binfo);
            CALL_HANDLERS_CB(p,
                             restoreEmbeddedBulk(p, &embBulk), /*finalize*/
                             RDB_LEVEL_DATA,
                             rdbData.handleSetMember,
                             embBulk.binfo.ref,
                             (int64_t) -1);

            iterator = lpNext(listpackBulk->ref, iterator);
        }
    }
    return nextParsingElement(p, PE_END_KEY);
}

/* RDB_TYPE_SET_LISTPACK_EX (v17): [minExpire:8 bytes][listpack]. The listpack
 * holds (member, ttl) pairs ordered by ttl; ttl is an absolute unix time in
 * msec stored as an integer, 0 for a member without expiry (placed last). */
RdbStatus elementSetLPEx(RdbParser *p) {
    BulkInfo *listpackBulk, *binfoExpire;
    size_t items;

    /* digest min expiration time. No need to pass it to handlers as each
     * member reports its own expiration time anyway */
    IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &binfoExpire));

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &listpackBulk));

    /*** ENTER SAFE STATE ***/

    /* Doesn't check for duplication */
    if (!lpValidateIntegrity(listpackBulk->ref, listpackBulk->len, p->deepIntegCheck, NULL, 0)) {
        RDB_reportError(p, RDB_ERR_SET_LP_INTEG_CHECK, "elementSetLPEx(): LISTPACK integrity check failed");
        return RDB_STATUS_ERROR;
    }

    /* [member][ttl] pairs */
    items = lpLength(listpackBulk->ref);
    if (unlikely((items % 2) != 0)) {
        RDB_reportError(p, RDB_ERR_SET_LP_INTEG_CHECK,
                        "elementSetLPEx(): listpack has unexpected number of items.");
        return RDB_STATUS_ERROR;
    }

    p->elmCtx.key.numItemsHint = items / 2;

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, listpackBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleSetLPEx, listpackBulk->ref);
        return nextParsingElement(p, PE_END_KEY);
    }

    unsigned char *iterator = lpFirst(listpackBulk->ref);
    while (iterator) {
        EmbeddedBulk embBulk;
        unsigned char *member;
        unsigned int memberLen;
        long long memberVal;
        int64_t expiryVal = -1;

        member = lpGetValue(iterator, &memberLen, &memberVal);
        iterator = lpNext(listpackBulk->ref, iterator);

        if (lpGet(iterator, &expiryVal, NULL) != NULL) {
            RDB_reportError(p, RDB_ERR_SET_LP_INTEG_CHECK,
                            "elementSetLPEx(): integrity check failed. Expiry is a string instead of value.");
            return RDB_STATUS_ERROR;
        }
        if (expiryVal < 0 || (uint64_t) expiryVal > RDB_EXPIRE_TIME_MAX) {
            RDB_reportError(p, RDB_ERR_SET_EXPIRE_INTEG_CHECK,
                            "elementSetLPEx(): member expiry out of range");
            return RDB_STATUS_ERROR;
        }
        if (expiryVal == 0) expiryVal = -1; /* If expiry not set */
        iterator = lpNext(listpackBulk->ref, iterator);

        if (!allocEmbeddedBulk(p, member, memberLen, memberVal, &embBulk))
            return RDB_STATUS_ERROR;

        registerAppBulkForNextCb(p, &embBulk.binfo);
        CALL_HANDLERS_CB(p,
                         restoreEmbeddedBulk(p, &embBulk), /*finalize*/
                         RDB_LEVEL_DATA,
                         rdbData.handleSetMember,
                         embBulk.binfo.ref,
                         (int64_t) expiryVal);
    }
    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementZset(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum ZSET_STATES {
        ST_ZSET_HEADER=0, /*  Retrieve number of nodes */
        ST_ZSET_NEXT_ITEM /* Process next node and callback to app (Iterative) */
    };
    switch (ctx->state) {
        case ST_ZSET_HEADER:
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, (uint64_t *) &(ctx->key.numItemsHint), NULL, NULL));

            /*** ENTER SAFE STATE ***/

            ctx->zset.left = ctx->key.numItemsHint;

            updateElementState(p, ST_ZSET_NEXT_ITEM, 0); /* fall-thru */

        case ST_ZSET_NEXT_ITEM: {
            double score;
            BulkInfo *binfoItem;

            while (1) {
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoItem));

                if (p->currOpcode == RDB_TYPE_ZSET_2) {
                    IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, &score));
                } else {
                    IF_NOT_OK_RETURN(rdbLoadDoubleValue(p, &score));
                }

                /*** ENTER SAFE STATE ***/

                registerAppBulkForNextCb(p, binfoItem);
                if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT)
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleZsetPlain, binfoItem->ref, score);
                else
                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleZsetMember, binfoItem->ref, score);

                if ((--ctx->zset.left) == 0)
                    return nextParsingElement(p, PE_END_KEY);

                updateElementState(p, ST_ZSET_NEXT_ITEM, 0);
            }
        }
        default:
            RDB_reportError(p, RDB_ERR_PLAIN_ZSET_INVALID_STATE,
                            "elementZset(): invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementZsetZL(RdbParser *p) {
    BulkInfo *ziplistBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &ziplistBulk));

    /*** ENTER SAFE STATE ***/

    if (RDB_STATUS_ERROR == zsetZiplistItem(p, ziplistBulk))
        return RDB_STATUS_ERROR;

    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementZsetLP(RdbParser *p) {
    unsigned char *iterator, *item1, *item2;
    unsigned int item1Len, item2Len;
    long long item1Val, item2Val;
    BulkInfo *listpackBulk;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &listpackBulk));

    /*** ENTER SAFE STATE ***/

    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &listpackBulk));

    /* Doesn't check for duplication */
    if (!lpValidateIntegrity(listpackBulk->ref, listpackBulk->len, p->deepIntegCheck, NULL, 0)) {
        RDB_reportError(p, RDB_ERR_ZSET_LP_INTEG_CHECK, "elementZsetLP(): LISTPACK integrity check failed");
        return RDB_STATUS_ERROR;
    }

    /* [member][score] pairs */
    size_t items = lpLength(listpackBulk->ref);
    if (unlikely((items % 2) != 0)) {
        RDB_reportError(p, RDB_ERR_ZSET_LP_INTEG_CHECK,
                        "elementZsetLP(): listpack has unexpected number of items.");
        return RDB_STATUS_ERROR;
    }

    p->elmCtx.key.numItemsHint = items;

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, listpackBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleZsetLP, listpackBulk->ref);
    } else {
        iterator = lpFirst(listpackBulk->ref);
        while (iterator) {
            double score;
            EmbeddedBulk embBulk;

            item1 = lpGetValue(iterator, &item1Len, &item1Val);
            iterator = lpNext(listpackBulk->ref, iterator);
            item2 = lpGetValue(iterator, &item2Len, &item2Val);

            score = item2 ? zzlStrtod(item2, item2Len) : (double) item2Val;

            if (!allocEmbeddedBulk(p, item1, item1Len, item1Val, &embBulk))
                return RDB_STATUS_ERROR;

            registerAppBulkForNextCb(p, &embBulk.binfo);
            CALL_HANDLERS_CB(p,
                             restoreEmbeddedBulk(p, &embBulk);, /*finalize*/
                             RDB_LEVEL_DATA,
                             rdbData.handleZsetMember,
                             embBulk.binfo.ref,
                             score);

            iterator = lpNext(listpackBulk->ref, iterator);
        }
    }
    return nextParsingElement(p, PE_END_KEY);
}

RdbStatus elementEndOfFile(RdbParser *p) {
    /* Verify the checksum if RDB version is >= 5 */
    if (p->rdbversion >= 5) {
        BulkInfo *bulkInfo;
        uint64_t cksum;
        uint64_t evaluated = p->checksum;

        IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &bulkInfo));
        cksum = *((uint64_t *) bulkInfo->ref);

        if (!p->ignoreChecksum) {
            memrev64ifbe(&cksum);
            if (cksum == 0) {
                RDB_log(p, RDB_LOG_WRN, "RDB file was saved with checksum disabled: no check performed.");
            } else if (cksum != evaluated) {
                RDB_reportError(p, RDB_ERR_CHECKSUM_FAILURE, "Wrong RDB checksum checksum=%llx, evaluated=%llx",
                                (unsigned long long) cksum,
                                (unsigned long long) p->checksum);
                return RDB_STATUS_ERROR;
            }
        }
    }

    CALL_COMMON_HANDLERS_CB_NO_ARGS(p, handleEndRdb);
    return RDB_STATUS_ENDED; /* THE END */
}

/*** function ***/

RdbStatus elementFunction(RdbParser *p) {
    BulkInfo *binfoFunc;

    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoFunc));

    /*** ENTER SAFE STATE ***/

    registerAppBulkForNextCb(p, binfoFunc);
    if (p->handleTypeObjByLevel[p->currOpcode] == RDB_LEVEL_DATA)
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleFunction, binfoFunc->ref);
    else
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleFunction, binfoFunc->ref);

    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
}

/*** module ***/

/* Silently digest module or module-aux. Only level 0 propagates it to handlers */
RdbStatus elementModule(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum MODULE_STATES {
        ST_MODULE_START=0,
        /* Following enums are aligned to module-opcodes to save mapping. Static assert below. */
        ST_MODULE_OPCODE_SINT=RDB_MODULE_OPCODE_SINT,
        ST_MODULE_OPCODE_UINT=RDB_MODULE_OPCODE_UINT,
        ST_MODULE_OPCODE_FLOAT=RDB_MODULE_OPCODE_FLOAT,
        ST_MODULE_OPCODE_DOUBLE=RDB_MODULE_OPCODE_DOUBLE,
        ST_MODULE_OPCODE_STRING=RDB_MODULE_OPCODE_STRING,

        ST_MODULE_NEXT_OPCODE,
    };

    while (1)
    {
        switch (ctx->state) {
            case ST_MODULE_START: {
                int hdrSize = 9;  /* moduleid size 8+1 bytes (Take care to update ctx only in safe state) */
                uint64_t when_opcode, when;
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(ctx->module.moduleId), NULL, NULL));
                if (p->currOpcode == RDB_OPCODE_MODULE_AUX) {
                    hdrSize += 2; /* when_op and when are of size 1 byte each */
                    /* Load module data that is not related to the Redis key space. Such data can
                     * be potentially be stored both before and after the RDB keys-values section. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &when_opcode, NULL, NULL));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &when, NULL, NULL));
                    if (unlikely(when_opcode != RDB_MODULE_OPCODE_UINT)) {
                        RDB_reportError(p, RDB_ERR_MODULE_INVALID_WHEN_OPCODE,
                            "elementModule() : Invalid when opcode: %" PRIu64 ".", when_opcode);
                        return RDB_STATUS_ERROR;
                    }
                }
                /*** ENTER SAFE STATE ***/
                ctx->module.startBytesRead = p->bytesRead - hdrSize ;
                updateElementState(p, ST_MODULE_NEXT_OPCODE, 0);
                break;
            }
            case ST_MODULE_OPCODE_SINT:
            case ST_MODULE_OPCODE_UINT: {
                uint64_t val; /*UNUSED*/
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &val, NULL, NULL));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_MODULE_NEXT_OPCODE, 0);
                break;
            }
            case ST_MODULE_OPCODE_FLOAT: {
                float val; /*UNUSED*/
                IF_NOT_OK_RETURN(rdbLoadFloatValue(p, &val));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_MODULE_NEXT_OPCODE, 0);
                break;
            }
            case ST_MODULE_OPCODE_DOUBLE: {
                double val; /*UNUSED*/
                IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, &val));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_MODULE_NEXT_OPCODE, 0);
                break;
            }
            case ST_MODULE_OPCODE_STRING: {
                BulkInfo *bInfo; /*UNUSED*/
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC, NULL, &bInfo));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_MODULE_NEXT_OPCODE, 0);
                break;
            }
            case ST_MODULE_NEXT_OPCODE: {
                uint64_t opcode = 0;
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &opcode, NULL, NULL));

                /*** ENTER SAFE STATE ***/

                if ((int) opcode != RDB_MODULE_OPCODE_EOF) {
                    /* Valid cast. Took care to align opcode with module states */
                    updateElementState(p, (int) opcode, 0);
                    break;
                }

                /* EOF module/module-aux object */
                if (p->currOpcode == RDB_OPCODE_MODULE_AUX)
                    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
                else {
                    BulkInfo *bulkName;
                    IF_NOT_OK_RETURN(allocFromCache(p, 9, RQ_ALLOC_APP_BULK, NULL, &bulkName));

                    moduleTypeNameByID(bulkName->ref, p->elmCtx.module.moduleId);
                    size_t serializedSize = p->bytesRead - p->elmCtx.module.startBytesRead;

                    registerAppBulkForNextCb(p, bulkName);
                    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT)
                        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleModule,
                                         bulkName->ref, serializedSize);
                    else
                        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleModule,
                                         bulkName->ref, serializedSize);

                    return nextParsingElement(p, PE_END_KEY);
                }
            }
            default:
                /* if reached here, most probably because read invalid opcode from RDB */
                RDB_reportError(p, RDB_ERR_MODULE_INVALID_STATE,
                    "elementModule() : Invalid parsing element state: %d.", ctx->state);
                return RDB_STATUS_ERROR;
        }
    }
}

/*** stream ***/

/* The decoded ID will be stored
 * in the 'id' structure passed by reference. The buffer 'buf' must point
 * to a 128 bit big-endian encoded ID. */
void streamDecodeID(void *buf, RdbStreamID *id) {
    uint64_t e[2];
    memcpy(e,buf,sizeof(e));
    id->ms = ntohu64(e[0]);
    id->seq = ntohu64(e[1]);
}


RdbStatus elementStreamLP(RdbParser *p) {

    enum STREAM_STATES {              /* STATES FLOW: (Indentation represent conceptual nested loop among states) */
        ST_READ_NUM_LP=0,             /* Read number of LP (lpLeft) to load                                       */
        ST_LOAD_ALL_LP,               /* Load all listpack                                                        */
        ST_LOAD_METADATA,             /* Load Stream metadata                                                     */
        ST_LOAD_NEXT_CONS_GROUP,      /* While more consumer-groups to load                                       */
        ST_LOAD_GLOBAL_PEL,           /*   Load the global PEL for this consumer group                            */
        ST_LOAD_NUM_CONSUMERS,        /*   Load the number of consumers                                           */
        ST_LOAD_NEXT_CONSUMER,        /*   While more consumers to load                                           */
        ST_LOAD_NEXT_CONSUMER_PEL,    /*       Load the PEL about entries owned by next consumer                  */
        /* NACK zone states for RDB_TYPE_STREAM_LISTPACKS_5 (v14+) */
        ST_LOAD_NACK_ZONE_COUNT,      /*   Load NACK zone entry count (per CG)                                    */
        ST_LOAD_NACK_ZONE_ENTRY,      /*     Load each NACK zone stream ID                                        */
        /* IDMP states for RDB_TYPE_STREAM_LISTPACKS_4 */
        ST_LOAD_IDMP_CONFIG,          /* Load IDMP config (duration, max_entries, num_producers)                  */
        ST_LOAD_IDMP_NEXT_PRODUCER,   /*   Load producer PID and entries                                          */
        ST_LOAD_IDMP_ENTRY,           /*     Load IDMP entry (IID + stream ID)                                    */
        ST_LOAD_IDMP_STATS,           /* Load IDMP stats (iids_added, iids_duplicates)                            */
    };

    ElementCtx *ctx = &p->elmCtx;

    while (1) {
        switch (ctx->state) {
            case ST_READ_NUM_LP:
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.numListPacks, NULL, NULL));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_LOAD_ALL_LP, 0); /* fall-thru */

            case ST_LOAD_ALL_LP:
                while (ctx->stream.numListPacks > 0) {
                    BulkInfo *binfoNodekey, *binfoListPack;

                    /* Get the master ID, the one we'll use as key of the radix tree node: the
                       entries inside the listpack itself are delta-encoded relatively to this ID. */
                    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoNodekey));

                    if (binfoNodekey->len != sizeof(RdbStreamID)) {
                        RDB_reportError(p, RDB_ERR_STREAM_LP_INTEG_CHECK, "elementStreamLP(): Invalid node key entry");
                        return RDB_STATUS_ERROR;
                    }

                    /* Load the listpack. */
                    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoListPack));

                    /*** ENTER SAFE STATE ***/

                    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &binfoListPack));

                    if (unlikely(!lpValidateIntegrity(binfoListPack->ref, binfoListPack->len,
                                                      p->deepIntegCheck, NULL, 0)))
                    {
                        RDB_reportError(p, RDB_ERR_STREAM_LP_INTEG_CHECK,
                                        "elementStreamLP(): LISTPACK integrity check failed");
                        return RDB_STATUS_ERROR;
                    }

                    if (unlikely(lpFirst(binfoListPack->ref) == NULL)) {
                        /* Serialized listpacks should never be empty, since on deletion we should
                         * remove the radix tree key if the resulting listpack is empty. */
                        RDB_reportError(p, RDB_ERR_STREAM_LP_INTEG_CHECK,
                                        "elementStreamLP(): Empty listpack inside stream");
                        return RDB_STATUS_ERROR;
                    }

                    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT) {
                        registerAppBulkForNextCb(p, binfoListPack);
                        registerAppBulkForNextCb(p, binfoNodekey);
                        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleStreamLP, binfoNodekey->ref,
                                         binfoListPack->ref);
                    } else {
                        IF_NOT_OK_RETURN(unzipStreamListpack(p, binfoNodekey->ref, binfoListPack->ref));
                    }

                    ctx->stream.numListPacks--;

                    updateElementState(p, ST_LOAD_ALL_LP, 0);
                }
                updateElementState(p, ST_LOAD_METADATA, 1); /* fall-thru */

            case ST_LOAD_METADATA: {
                    RdbStreamMeta *streamMeta = &ctx->stream.streamMeta;
                    /* Load total number of items inside the stream. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->length, NULL, NULL));

                    /* Load the last entry ID. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->lastID.ms, NULL, NULL));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->lastID.seq, NULL, NULL));

                    if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_2) {
                        /* Load the first entry ID. */
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->firstID.ms, NULL, NULL));
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->firstID.seq, NULL, NULL));

                        /* Load the maximal deleted entry ID. */
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->maxDelEntryID.ms, NULL, NULL));
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->maxDelEntryID.seq, NULL, NULL));

                        /* Load entries added */
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamMeta->entriesAdded, NULL, NULL));

                    } else {
                        /* During migration the offset can be initialized to the stream's
                         * length. At this point, we also don't care about tombstones
                         * because CG offsets will be later initialized as well. */
                        streamMeta->firstID.ms = 0;
                        streamMeta->firstID.seq = 0;
                        streamMeta->maxDelEntryID.ms = 0;
                        streamMeta->maxDelEntryID.seq = 0;
                        streamMeta->entriesAdded = streamMeta->length;
                    }

                    /* Load total number of items inside the stream. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.cgroupsLeft, NULL, NULL)); /* fall-thru */

                    /*** ENTER SAFE STATE ***/

                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleStreamMetadata, streamMeta);
                }
                updateElementState(p, ST_LOAD_NEXT_CONS_GROUP, 0); /* fall-thru */

            case ST_LOAD_NEXT_CONS_GROUP: {
                    /* Get the consumer group name and ID. We can then create the consumer
                     * group ASAP and populate its structure as we read more data. */
                    RdbStreamGroupMeta cgMeta;
                    BulkInfo *binfoNameCG;

                    /* if not more consumer groups */
                    if (!(ctx->stream.cgroupsLeft)) {
                        /* Check for IDMP data in RDB_TYPE_STREAM_LISTPACKS_4 */
                        if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_4) {
                            updateElementState(p, ST_LOAD_IDMP_CONFIG, 1);
                            break;                            
                        }

                        /* Legacy stream format ends here */
                        return nextParsingElement(p, PE_END_KEY);
                    }

                    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoNameCG));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &cgMeta.lastId.ms, NULL, NULL));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &cgMeta.lastId.seq, NULL, NULL));

                    /* Load group offset. */
                    if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_2) {
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, (uint64_t *) &cgMeta.entriesRead,
                                                    NULL, NULL));
                    } else {
                        cgMeta.entriesRead = UNINIT_STREAM_ENTRIES_READ;
                    }

                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(p->elmCtx.stream.pelLeft), NULL, NULL));

                    /*** ENTER SAFE STATE ***/

                    registerAppBulkForNextCb(p, binfoNameCG);
                        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleStreamNewCGroup, binfoNameCG->ref, &cgMeta);

                        ctx->stream.cgroupsLeft--;
                }
                updateElementState(p, ST_LOAD_GLOBAL_PEL, 0); /* fall-thru */

            case ST_LOAD_GLOBAL_PEL:
                while (p->elmCtx.stream.pelLeft) {
                    BulkInfo *binfoStreamID;
                    RdbStreamPendingEntry *pel = &p->elmCtx.stream.pel;
                    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(RdbStreamID), RQ_ALLOC, NULL, &binfoStreamID));
                    IF_NOT_OK_RETURN(rdbLoadMillisecTime(p, (int64_t *) &pel->deliveryTime));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &pel->deliveryCount, NULL, NULL));

                    /*** ENTER SAFE STATE ***/

                    streamDecodeID(binfoStreamID->ref, &pel->id);

                    CALL_HANDLERS_CB(p,NOP, RDB_LEVEL_DATA, rdbData.handleStreamCGroupPendingEntry, pel);
                    p->elmCtx.stream.pelLeft--;
                    updateElementState(p, ST_LOAD_GLOBAL_PEL, 0);
                }
                updateElementState(p, ST_LOAD_NUM_CONSUMERS, 0); /* fall-thru */

            case ST_LOAD_NUM_CONSUMERS:
                /* Now that we loaded our global PEL, we need to load the consumers and their local PELs. */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(p->elmCtx.stream.consumersLeft), NULL, NULL));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_LOAD_NEXT_CONSUMER, 0); /* fall-thru */

            case ST_LOAD_NEXT_CONSUMER:
                if (p->elmCtx.stream.consumersLeft == 0) {
                    /* v14+: per-CG NACK zone follows the consumers section. */
                    if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_5)
                        updateElementState(p, ST_LOAD_NACK_ZONE_COUNT, 0);
                    else
                        updateElementState(p, ST_LOAD_NEXT_CONS_GROUP, 0);
                    break;
                }
                BulkInfo *bConsName;
                RdbStreamConsumerMeta consMeta;
                int64_t int64tmp;

                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &bConsName));
                IF_NOT_OK_RETURN(rdbLoadMillisecTime(p, &int64tmp));
                consMeta.seenTime = (long long) int64tmp;

                if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_3) {
                    IF_NOT_OK_RETURN(rdbLoadMillisecTime(p, &int64tmp));
                    consMeta.activeTime = (long long) int64tmp;
                } else {
                    /* That's the best estimate we got */
                    consMeta.activeTime = consMeta.seenTime;
                }

                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &(p->elmCtx.stream.consumer.pelLeft), NULL, NULL));

                /*** ENTER SAFE STATE ***/

                registerAppBulkForNextCb(p, bConsName);
                CALL_HANDLERS_CB(p,NOP, RDB_LEVEL_DATA, rdbData.handleStreamNewConsumer, bConsName->ref, &consMeta);

                p->elmCtx.stream.consumersLeft--;

                updateElementState(p, ST_LOAD_NEXT_CONSUMER_PEL, 0); /* fall-thru */

            case ST_LOAD_NEXT_CONSUMER_PEL:
                while (p->elmCtx.stream.consumer.pelLeft) {
                    BulkInfo *binfo;
                    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(RdbStreamID), RQ_ALLOC, NULL, &binfo));

                    /*** ENTER SAFE STATE ***/

                    streamDecodeID(binfo->ref, binfo->ref);

                    CALL_HANDLERS_CB(p,NOP, RDB_LEVEL_DATA, rdbData.handleStreamConsumerPendingEntry, (RdbStreamID *) binfo->ref);
                    p->elmCtx.stream.consumer.pelLeft--;
                    updateElementState(p, ST_LOAD_NEXT_CONSUMER_PEL, 0);
                }
                if (p->elmCtx.stream.consumersLeft)
                    updateElementState(p, ST_LOAD_NEXT_CONSUMER, 0);
                else if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_5)
                    updateElementState(p, ST_LOAD_NACK_ZONE_COUNT, 0);
                else
                    updateElementState(p, ST_LOAD_NEXT_CONS_GROUP, 0);
                break;

            /* NACK zone states for RDB_TYPE_STREAM_LISTPACKS_5 (v14+).
             * The NACK zone is per-CG: count + count * 16-byte stream
             * IDs. We surface each ID via handleStreamNackZoneEntry; handlers
             * that need delivery_count / delivery_time maintain their own map
             * keyed on the IDs already emitted via handleStreamCGroupPendingEntry. */
            case ST_LOAD_NACK_ZONE_COUNT:
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.nackedLeft, NULL, NULL));
                /*** ENTER SAFE STATE ***/
                updateElementState(p, ST_LOAD_NACK_ZONE_ENTRY, 0); /* fall-thru */

            case ST_LOAD_NACK_ZONE_ENTRY:
                while (ctx->stream.nackedLeft) {
                    BulkInfo *binfoStreamID;
                    RdbStreamID id;
                    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(RdbStreamID), RQ_ALLOC, NULL, &binfoStreamID));

                    /*** ENTER SAFE STATE ***/

                    streamDecodeID(binfoStreamID->ref, &id);

                    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA,
                                     rdbData.handleStreamNackZoneEntry,
                                     &id, (int64_t)(ctx->stream.nackedLeft - 1));
                    
                    ctx->stream.nackedLeft--;

                    updateElementState(p, ST_LOAD_NACK_ZONE_ENTRY, 0);
                }
                updateElementState(p, ST_LOAD_NEXT_CONS_GROUP, 0);
                break;

            /* IDMP (Idempotent Message Producer) states for RDB_TYPE_STREAM_LISTPACKS_4 */
            case ST_LOAD_IDMP_CONFIG: {
                /* Load IDMP duration (in seconds) */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpDuration, NULL, NULL));
                /* Load IDMP max entries */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpMaxEntries, NULL, NULL));
                /* Load number of producers */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpProducersLeft, NULL, NULL));
                ctx->stream.idmpNumProducers = ctx->stream.idmpProducersLeft;

                /*** ENTER SAFE STATE ***/

                /* Call handleStreamIdmpMeta first, before producers/entries */
                RdbStreamIdmpMeta idmpMeta = {
                    .duration = ctx->stream.idmpDuration,
                    .maxEntries = ctx->stream.idmpMaxEntries,
                    .numProducers = ctx->stream.idmpNumProducers,
                };
                CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleStreamIdmpMeta, &idmpMeta);

                if (ctx->stream.idmpProducersLeft == 0)
                    updateElementState(p, ST_LOAD_IDMP_STATS, 0);
                else 
                    updateElementState(p, ST_LOAD_IDMP_NEXT_PRODUCER, 0);
                break;
            }

            case ST_LOAD_IDMP_NEXT_PRODUCER: {
                BulkInfo *bPid;
                /* Load producer PID (raw string) */
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &bPid));
                /* Load number of entries for this producer */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpEntriesLeft, NULL, NULL));

                /*** ENTER SAFE STATE ***/
                
                RdbStreamIdmpProducer producer = {
                    .pid = bPid->ref,
                    .numEntries = ctx->stream.idmpEntriesLeft,
                };
                registerAppBulkForNextCb(p, bPid);
                CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleStreamIdmpProducer, &producer);

                if (ctx->stream.idmpEntriesLeft == 0) {
                    ctx->stream.idmpProducersLeft--;
                    if (ctx->stream.idmpProducersLeft == 0)
                        updateElementState(p, ST_LOAD_IDMP_STATS, 0);
                    else 
                        updateElementState(p, ST_LOAD_IDMP_NEXT_PRODUCER, 0);
                } else {
                    updateElementState(p, ST_LOAD_IDMP_ENTRY, 0);
                }
                break;
            }

            case ST_LOAD_IDMP_ENTRY: {
                BulkInfo *bIid;
                /* Load entry IID (raw string) */
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &bIid));
                /* Load the associated stream ID (ms + seq) - store in context for safe state */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpEntryStreamId.ms, NULL, NULL));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ctx->stream.idmpEntryStreamId.seq, NULL, NULL));

                /*** ENTER SAFE STATE ***/
                RdbStreamIdmpEntry entry = {
                    .iid = bIid->ref,
                    .streamId = ctx->stream.idmpEntryStreamId,
                };

                registerAppBulkForNextCb(p, bIid);
                CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleStreamIdmpEntry, &entry);

                ctx->stream.idmpEntriesLeft--;
                if (ctx->stream.idmpEntriesLeft > 0) {
                    updateElementState(p, ST_LOAD_IDMP_ENTRY, 0);
                } else {
                    ctx->stream.idmpProducersLeft--;
                    if (ctx->stream.idmpProducersLeft > 0)
                        updateElementState(p, ST_LOAD_IDMP_NEXT_PRODUCER, 0);
                    else 
                        updateElementState(p, ST_LOAD_IDMP_STATS, 0);                    
                }
                break;
            }

            case ST_LOAD_IDMP_STATS: {
                uint64_t iidsAddedDummy, iidsDupDummy;
                /* Load and discard IDMP stats (not exposed in API) */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &iidsAddedDummy, NULL, NULL));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &iidsDupDummy, NULL, NULL));

                /*** ENTER SAFE STATE ***/

                return nextParsingElement(p, PE_END_KEY);
            }

            default:
                RDB_reportError(p, RDB_ERR_STREAM_INVALID_STATE,
                                "elementStreamLP() : Invalid parsing element state: %d.", ctx->state);
                return RDB_STATUS_ERROR;
        }
    }
    return RDB_STATUS_OK;
}

RdbStatus elementArray(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum ARRAY_STATES {
        ST_ARRAY_HEADER = 0, /* Read count, insert_idx_flag, optional insert_idx */
        ST_ARRAY_NEXT_ELEMENT /* Read each (idx, type_tag, payload) tuple */
    };

    switch (ctx->state) {
        case ST_ARRAY_HEADER: {
            uint64_t count, insertFlag, insertIdx = RDB_ARRAY_INSERT_IDX_NONE;

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &count, NULL, NULL));
            if (count == 0) {
                RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                "elementArray(): array count == 0 is invalid");
                return RDB_STATUS_ERROR;
            }
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &insertFlag, NULL, NULL));
            if (unlikely(insertFlag > 1)) {
                RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                "elementArray(): invalid insert_idx_flag %llu",
                                (unsigned long long) insertFlag);
                return RDB_STATUS_ERROR;
            }
            if (insertFlag == 1) {
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &insertIdx, NULL, NULL));
            }

            /*** ENTER SAFE STATE ***/

            ctx->array.count = count;
            ctx->array.elementsLeft = count;
            ctx->key.numItemsHint = count;

            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA,
                             rdbData.handleArrayMetadata, count, insertIdx);

            updateElementState(p, ST_ARRAY_NEXT_ELEMENT, 0); /* fall-thru */
        }

        case ST_ARRAY_NEXT_ELEMENT:
            while (ctx->array.elementsLeft) {
                uint64_t idx, typeTag;
                int idxEncoded = 0;
                BulkInfo *binfoValue;

                IF_NOT_OK_RETURN(rdbLoadLen(p, &idxEncoded, &idx, NULL, NULL));
                if (idxEncoded || idx == ((uint64_t)~0ULL)) {
                    RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                    "elementArray(): invalid array index %llu (encoded=%d)",
                                    (unsigned long long) idx, idxEncoded);
                    return RDB_STATUS_ERROR;
                }
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &typeTag, NULL, NULL));

                switch (typeTag) {
                    case AR_RDB_TAG_INT: {
                        int64_t ival;
                        char buf[LONG_STR_SIZE];
                        int len;
                        IF_NOT_OK_RETURN(rdbLoadSignedInteger(p, &ival));
                        len = ll2string(buf, sizeof(buf), (long long) ival);
                        IF_NOT_OK_RETURN(allocFromCache(p, len, RQ_ALLOC_APP_BULK, NULL, &binfoValue));
                        memcpy(binfoValue->ref, buf, len);
                        break;
                    }
                    case AR_RDB_TAG_FLOAT: {
                        double dval;
                        char buf[MAX_D2STRING_CHARS];
                        int len;
                        IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, &dval));
                        len = d2string(buf, sizeof(buf), dval);
                        IF_NOT_OK_RETURN(allocFromCache(p, len, RQ_ALLOC_APP_BULK, NULL, &binfoValue));
                        memcpy(binfoValue->ref, buf, len);
                        break;
                    }
                    case AR_RDB_TAG_SDS:
                    case AR_RDB_TAG_SMALLSTR:
                        IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &binfoValue));
                        break;
                    default:
                        RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                        "elementArray(): unknown array element type_tag %llu",
                                        (unsigned long long) typeTag);
                        return RDB_STATUS_ERROR;
                }

                /*** ENTER SAFE STATE ***/

                registerAppBulkForNextCb(p, binfoValue);
                CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA,
                                 rdbData.handleArrayElement, idx, binfoValue->ref);

                ctx->array.elementsLeft--;
                updateElementState(p, ST_ARRAY_NEXT_ELEMENT, 0);
            }
            return nextParsingElement(p, PE_END_KEY);

        default:
            RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                            "elementArray(): invalid parsing element state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/*** roaring bitmap (v16) ***/

RdbStatus bitmapValidateIntegrity(RdbParser *p, const unsigned char *roaring, size_t len,
                                  uint64_t byteLen, uint64_t *numContainers) {
    RoaringReader reader;
    uint64_t high48, count = 0;
    uint32_t first, last;
    int res;

    if (byteLen > RDB_BITMAP_MAX_BYTES) {
        RDB_reportError(p, RDB_ERR_BITMAP_INTEG_CHECK, "Bitmap byte length %llu too large",
                        (unsigned long long) byteLen);
        return RDB_STATUS_ERROR;
    }

    roaringReaderInit(&reader, roaring, len);
    while ((res = roaringReaderNext(&reader, NULL, &high48, &first, &last)) == 1) {
        /* Trailing zero bytes extend the logical length without holding any set
         * bit, so it may lie beyond the last set bit, but never before it. */
        if (high48 * ROARING_CHUNK_BYTES + last >= byteLen) {
            RDB_reportError(p, RDB_ERR_BITMAP_INTEG_CHECK,
                            "Bitmap has a bit set beyond its byte length (%llu)",
                            (unsigned long long) byteLen);
            return RDB_STATUS_ERROR;
        }
        count++;
    }

    if (res != 0) {
        RDB_reportError(p, RDB_ERR_BITMAP_INTEG_CHECK, "Invalid Roaring bitmap payload");
        return RDB_STATUS_ERROR;
    }

    if (numContainers) *numContainers = count;
    return RDB_STATUS_OK;
}

/* RDB_TYPE_BITMAP: [byte_len][string: serialized 64-bit Roaring bitmap].
 *
 * At struct level the serialized bitmap is handed over as is. At data level it
 * is reported as the string bitmap it stands for, one chunk per container, so
 * the full (possibly huge and mostly zero) string never gets built. */
RdbStatus elementBitmap(RdbParser *p) {
    RdbHandlersLevel lvl = p->elmCtx.key.handleByLevel;
    BulkInfo *roaringBulk, *scratch;
    uint64_t byteLen, numChunks, high48;
    uint32_t first, last;
    RoaringReader reader;

    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &byteLen, NULL, NULL));
    IF_NOT_OK_RETURN(rdbLoadString(p, (lvl == RDB_LEVEL_STRUCT) ? RQ_ALLOC_APP_BULK : RQ_ALLOC,
                                   NULL, &roaringBulk));

    /*** ENTER SAFE STATE ***/

    /* Validate it all before reporting any of it */
    IF_NOT_OK_RETURN(bitmapValidateIntegrity(p, roaringBulk->ref, roaringBulk->len, byteLen, &numChunks));

    p->elmCtx.key.numItemsHint = numChunks;

    if (lvl == RDB_LEVEL_STRUCT) {
        registerAppBulkForNextCb(p, roaringBulk);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_STRUCT, rdbStruct.handleBitmapRoaring, byteLen, roaringBulk->ref);
        return nextParsingElement(p, PE_END_KEY);
    }

    CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_DATA, rdbData.handleBitmapMetadata, byteLen, numChunks);

    /* Containers are materialized one at a time into a single scratch buffer */
    IF_NOT_OK_RETURN(allocFromCache(p, ROARING_CHUNK_BYTES, RQ_ALLOC, NULL, &scratch));

    roaringReaderInit(&reader, roaringBulk->ref, roaringBulk->len);
    while (roaringReaderNext(&reader, scratch->ref, &high48, &first, &last) == 1) {
        BulkInfo chunk;

        /* Referenced rather than copied (unless the app has its own bulk
         * allocator). The '\0' termination that it adds lands within scratch. */
        bulkUnmanagedAlloc(p, last - first + 1, UNMNG_RQ_ALLOC_APP_BULK_REF,
                           ((char *) scratch->ref) + first, &chunk);
        if (chunk.ref == NULL) {
            RDB_reportError(p, RDB_ERR_FAIL_ALLOC, "elementBitmap(): failed to allocate bitmap chunk");
            return RDB_STATUS_ERROR;
        }

        registerAppBulkForNextCb(p, &chunk);
        CALL_HANDLERS_CB(p,
                         bulkUnmanagedFree(p, &chunk), /*finalize*/
                         RDB_LEVEL_DATA,
                         rdbData.handleBitmapChunk,
                         high48 * ROARING_CHUNK_BYTES + first,
                         chunk.ref);
    }
    return nextParsingElement(p, PE_END_KEY);
}

/*** hash templates (v15) ***/

/* The registry maps a saved template id to its field names, indexed by the id
 * (dense, as assigned by the saver). An id beyond RDB_HASH_TMPL_MAX_ID is
 * rejected rather than allowed to size an allocation off untrusted input.
 * Note growing the array invalidates entry pointers, so a resolved template
 * must not be held across template records - only within one key/record, which
 * is all any caller needs (and no realloc can happen mid-record). */
static RdbStatus hashTemplatesEnsureCap(RdbParser *p, uint64_t id) {
    if (id < p->hashTmpls.cap)
        return RDB_STATUS_OK;

    if (id >= RDB_HASH_TMPL_MAX_ID) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "Hash template id %llu exceeds the supported maximum (%llu)",
                        (unsigned long long) id, (unsigned long long) RDB_HASH_TMPL_MAX_ID);
        return RDB_STATUS_ERROR;
    }

    uint64_t newCap = p->hashTmpls.cap ? p->hashTmpls.cap : 16;
    while (newCap <= id) newCap *= 2;

    HashTemplate *arr = (HashTemplate *) RDB_realloc(p, p->hashTmpls.entries,
                                                     newCap * sizeof(HashTemplate));
    if (arr == NULL) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "hashTemplatesEnsureCap(): failed allocating %llu template slots",
                        (unsigned long long) newCap);
        return RDB_STATUS_ERROR;
    }
    memset(arr + p->hashTmpls.cap, 0, (newCap - p->hashTmpls.cap) * sizeof(HashTemplate));
    p->hashTmpls.entries = arr;
    p->hashTmpls.cap = newCap;
    return RDB_STATUS_OK;
}

/* Register a new template under the saved 'id' and hand back its zeroed slot.
 * Rejects a duplicate id, as Redis's loader does. The caller marks the slot
 * occupied by setting fieldCount (hashTmplValidateFieldCount), which it always does
 * before any state that could bring us back here. */
static RdbStatus hashTemplateRegister(RdbParser *p, uint64_t id, HashTemplate **tmpl) {
    IF_NOT_OK_RETURN(hashTemplatesEnsureCap(p, id));

    if (p->hashTmpls.entries[id].fieldCount != 0) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "Duplicate hash template id %llu", (unsigned long long) id);
        return RDB_STATUS_ERROR;
    }

    *tmpl = &p->hashTmpls.entries[id];
    return RDB_STATUS_OK;
}

/* Get template by id, or report the error and return NULL. Rejects an id that
 * was never registered, and one whose field names were not read in full. */
HashTemplate *hashTemplateGetById(RdbParser *p, uint64_t id) {
    HashTemplate *t = (id < p->hashTmpls.cap) ? &p->hashTmpls.entries[id] : NULL;
    if (t == NULL || t->fields == NULL || t->fieldsCap < t->fieldCount) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_UNKNOWN_ID,
                        "Template-encoded hash references unknown template id %llu",
                        (unsigned long long) id);
        return NULL;
    }
    return t;
}

/* Emit one (field, value) pair of a template-encoded hash. 'field' comes from
 * the resolved template. 'valueBulk' is the value to report, and 'valueEmb' is
 * non-NULL only when that bulk is embedded in a listpack and therefore has to be
 * restored right after the callback (see allocEmbeddedBulk()).*/
static RdbStatus hashTemplateEmitPair(RdbParser *p, const unsigned char *field,
                                      size_t fieldLen, BulkInfo *valueBulk,
                                      EmbeddedBulk *valueEmb) {
    /* The template owns the field name as a NUL-terminated buffer that outlives the
     * momentary callback, so it is handed over as a referenced bulk instead of
     * allocating and copying it for each pair (unlike the ZP/LP embedded strings, no
     * terminator has to be faked here). Only if the app configured
     * RDB_BULK_ALLOC_EXTERN a new buffer gets allocated and copied. */
    BulkInfo fieldBulk;
    bulkUnmanagedAlloc(p, fieldLen, UNMNG_RQ_ALLOC_APP_BULK_REF, (char *) field, &fieldBulk);
    if (unlikely(fieldBulk.ref == NULL)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "hashTemplateEmitPair(): failed allocating field of %zu bytes", fieldLen);
        return RDB_STATUS_ERROR;
    }

    registerAppBulkForNextCb(p, &fieldBulk);
    registerAppBulkForNextCb(p, valueBulk);

    /* Finalization (on either success or failure) */
    #define FINALIZE_PAIR { bulkUnmanagedFree(p, &fieldBulk);            \
                            if (valueEmb) restoreEmbeddedBulk(p, valueEmb); }

    if (p->elmCtx.key.handleByLevel == RDB_LEVEL_STRUCT)
        CALL_HANDLERS_CB(p, FINALIZE_PAIR, RDB_LEVEL_STRUCT, rdbStruct.handleHashPlain,
                         fieldBulk.ref, valueBulk->ref, (int64_t) -1);
    else
        CALL_HANDLERS_CB(p, FINALIZE_PAIR, RDB_LEVEL_DATA, rdbData.handleHashField,
                         fieldBulk.ref, valueBulk->ref, (int64_t) -1);
    #undef FINALIZE_PAIR

    return RDB_STATUS_OK;
}

/* Compare two template field names by Redis's sdscmplen() ordering: length
 * first, then bytes. Returns <0 / 0 / >0 like memcmp. The template field lookup
 * relies on this ordering. */
static int templateFieldCmp(const unsigned char *a, size_t alen,
                            const unsigned char *b, size_t blen) {
    if (alen != blen) return (alen < blen) ? -1 : 1;
    return memcmp(a, b, alen);
}

/* Reject a zero or over-large template field count. If 'fieldCount' is given,
 * record the validated count into it (raw-level callers validate only). The
 * template field-name arrays are grown as the fields are read (see
 * templateGrowFields) rather than pre-sized to this untrusted count. */
RdbStatus hashTmplValidateFieldCount(RdbParser *p, uint64_t count, uint64_t *fieldCount) {
    if (count == 0) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD, "Hash template has zero fields");
        return RDB_STATUS_ERROR;
    }
    if (count >= (SIZE_MAX / sizeof(unsigned char *))) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD, "Hash template field count %llu too large",
                        (unsigned long long) count);
        return RDB_STATUS_ERROR;
    }
    if (fieldCount) *fieldCount = count;
    return RDB_STATUS_OK;
}

/* Make slot 'i' of the template's field-name arrays available, growing them
 * geometrically (never beyond the declared fieldCount). Only slots below
 * fieldsCap are initialized, and only those are visited when freeing. */
static RdbStatus templateGrowFields(RdbParser *p, HashTemplate *t, uint64_t i) {
    if (i < t->fieldsCap)
        return RDB_STATUS_OK;

    uint64_t newCap = t->fieldsCap ? t->fieldsCap * 2 : 16;
    if (newCap > t->fieldCount) newCap = t->fieldCount;

    unsigned char **fields = (unsigned char **) RDB_realloc(p, t->fields,
                                                newCap * sizeof(unsigned char *));
    if (fields != NULL) t->fields = fields;
    size_t *fieldLens = (fields == NULL) ? NULL :
                        (size_t *) RDB_realloc(p, t->fieldLens, newCap * sizeof(size_t));
    if (fieldLens == NULL) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "templateGrowFields(): failed allocating %llu template fields",
                        (unsigned long long) newCap);
        return RDB_STATUS_ERROR;
    }
    t->fieldLens = fieldLens;
    memset(t->fields + t->fieldsCap, 0,
           (newCap - t->fieldsCap) * sizeof(unsigned char *));
    t->fieldsCap = newCap;
    return RDB_STATUS_OK;
}

/* Store field 'i' into template 't' (owns a NUL-terminated copy) and verify the
 * fields stay strictly ascending by templateFieldCmp() ordering. */
static RdbStatus templateStoreField(RdbParser *p, HashTemplate *t, uint64_t i,
                                    const unsigned char *field, size_t fieldLen) {
    IF_NOT_OK_RETURN(templateGrowFields(p, t, i));

    unsigned char *copy = (unsigned char *) RDB_alloc(p, fieldLen + 1);
    if (copy == NULL) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "templateStoreField(): failed allocating field of %zu bytes", fieldLen);
        return RDB_STATUS_ERROR;
    }
    memcpy(copy, field, fieldLen);
    copy[fieldLen] = '\0';
    t->fields[i] = copy;
    t->fieldLens[i] = fieldLen;

    if (i > 0 && templateFieldCmp(t->fields[i - 1], t->fieldLens[i - 1], copy, fieldLen) >= 0) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "Hash template fields not strictly sorted");
        return RDB_STATUS_ERROR;
    }
    return RDB_STATUS_OK;
}

/* Emit the (field,value) pairs of a values listpack whose first entry is the
 * template id and remaining entries are the values in field order. Caller has
 * already validated that 'lp' holds t->fieldCount+1 entries. The values are
 * passed to the callbacks embedded (referenced) within the listpack. */
static RdbStatus hashTemplateEmitLpValues(RdbParser *p, unsigned char *lp, HashTemplate *t) {
    unsigned char *iter; /* skip the leading template-id entry */
    unsigned int slen;
    long long v;
    /* NULL iters are unreachable under deep integrity check; guards a lying
     * header count (lpLength) when the app opted for a shallow check. */
    if ((iter = lpFirst(lp)) == NULL) goto err_lp_end; /* leading template-id entry */
    for (uint64_t i = 0; i < t->fieldCount; ++i) {
        if ((iter = lpNext(lp, iter)) == NULL) goto err_lp_end;
        unsigned char *vstr = lpGetValue(iter, &slen, &v);

        /* Pass the value as a bulk that references the listpack entry, with its
         * trailing char temporarily overridden by '\0'. hashTemplateEmitPair()
         * restores that char once the callback returns. */
        EmbeddedBulk valueEmb;
        if (!allocEmbeddedBulk(p, vstr, slen, v, &valueEmb))
            return RDB_STATUS_ERROR;

        IF_NOT_OK_RETURN(hashTemplateEmitPair(p, t->fields[i], t->fieldLens[i],
                                              &valueEmb.binfo, &valueEmb));
    }
    return RDB_STATUS_OK;
err_lp_end:
    RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                    "Hash template values listpack ended prematurely");
    return RDB_STATUS_ERROR;
}

/* Parse the FIELDS_LP field-name section (one listpack blob of field names) into
 * template 't', validating integrity and ordering. Integer entries decode to
 * their decimal string, matching Redis's loader. */
static RdbStatus hashTemplateParseFieldsLp(RdbParser *p, unsigned char *lp,
                                           size_t lpBytesLen, HashTemplate *t) {
    if (lpBytesLen == 0 || !lpValidateIntegrity(lp, lpBytesLen, p->deepIntegCheck, NULL, NULL)) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "Hash template field blob integrity check failed");
        return RDB_STATUS_ERROR;
    }

    uint64_t count = lpLength(lp);
    IF_NOT_OK_RETURN(hashTmplValidateFieldCount(p, count, &t->fieldCount));

    unsigned char *iter = lpFirst(lp);
    unsigned int slen;
    long long v;
    for (uint64_t i = 0; i < count; ++i) {
        /* Unreachable under deep integrity check. Guards a lying header count
         * (lpLength) when the app opted for a shallow check. */
        if (iter == NULL) {
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "Hash template fields listpack ended prematurely");
            return RDB_STATUS_ERROR;
        }
        unsigned char *fstr = lpGetValue(iter, &slen, &v);
        if (fstr != NULL) {
            IF_NOT_OK_RETURN(templateStoreField(p, t, i, fstr, slen));
        } else {
            char buf[LONG_STR_SIZE];
            int len = ll2string(buf, sizeof(buf), v);
            IF_NOT_OK_RETURN(templateStoreField(p, t, i, (unsigned char *) buf, len));
        }
        iter = lpNext(lp, iter);
    }
    return RDB_STATUS_OK;
}

/* Parse one top-level RDB_OPCODE_HASH_TEMPLATE record into the registry.
 * Record: [id][field_count][field_1]...[field_N]. Field names must be strictly
 * ascending (the REF forms rely only on the id->fields mapping, but we mirror
 * Redis's corruption checks). */
RdbStatus elementHashTemplate(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum { ST_TMPL_HDR = 0, ST_TMPL_FIELDS };

    switch (ctx->state) {
        case ST_TMPL_HDR: {
            uint64_t id, fieldCount;
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &id, NULL, NULL));
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &fieldCount, NULL, NULL));

            /*** ENTER SAFE STATE ***/

            HashTemplate *t;
            IF_NOT_OK_RETURN(hashTemplateRegister(p, id, &t));
            IF_NOT_OK_RETURN(hashTmplValidateFieldCount(p, fieldCount, &t->fieldCount));

            ctx->hashTmpl.tmpl = t;
            ctx->hashTmpl.numFields = fieldCount;
            ctx->hashTmpl.visitingField = 0;

            updateElementState(p, ST_TMPL_FIELDS, 0);
        }
        /* fall-thru */
        case ST_TMPL_FIELDS: {
            HashTemplate *t = ctx->hashTmpl.tmpl;
            while (ctx->hashTmpl.visitingField < ctx->hashTmpl.numFields) {
                BulkInfo *fieldBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &fieldBulk));

                /*** ENTER SAFE STATE ***/

                uint64_t i = ctx->hashTmpl.visitingField;
                IF_NOT_OK_RETURN(templateStoreField(p, t, i, fieldBulk->ref, fieldBulk->len));

                ctx->hashTmpl.visitingField++;
                updateElementState(p, ST_TMPL_FIELDS, 0);
            }
            return nextParsingElement(p, PE_NEXT_RDB_TYPE);
        }

        default:
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "elementHashTemplate(): invalid state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/* RDB_TYPE_HASH_TMPL_ARRAY_REF: [template_id][value_1]...[value_N]. Field names
 * come from the registry; values are raw strings in field order. */
RdbStatus elementHashTmplArrayRef(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum {
        ST_HDR = 0, /* Read template id */ 
        ST_NEXT     /* Read values and emit fields-values pairs */
    };

    switch (ctx->state) {
        case ST_HDR: {
            uint64_t id;
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &id, NULL, NULL));

            /*** ENTER SAFE STATE ***/

            HashTemplate *t = hashTemplateGetById(p, id);
            if (t == NULL) return RDB_STATUS_ERROR;

            ctx->hashTmpl.tmpl = t;
            ctx->hashTmpl.numFields = t->fieldCount;
            ctx->hashTmpl.visitingField = 0;
            ctx->key.numItemsHint = t->fieldCount;

            updateElementState(p, ST_NEXT, 0);
        }
        /* fall-thru */
        case ST_NEXT: {
            HashTemplate *t = ctx->hashTmpl.tmpl;
            while (ctx->hashTmpl.visitingField < ctx->hashTmpl.numFields) {
                BulkInfo *valueBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &valueBulk));

                /*** ENTER SAFE STATE ***/

                uint64_t i = ctx->hashTmpl.visitingField;
                IF_NOT_OK_RETURN(hashTemplateEmitPair(p, t->fields[i], t->fieldLens[i],
                                                      valueBulk, NULL /*not embedded*/));

                ctx->hashTmpl.visitingField++;
                updateElementState(p, ST_NEXT, 0);
            }
            return nextParsingElement(p, PE_END_KEY);
        }

        default:
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "elementHashTmplArrayRef(): invalid state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/* RDB_TYPE_HASH_TMPL_LP_REF: one listpack blob whose first entry is the saved
 * template id and remaining entries are the values in field order. */
RdbStatus elementHashTmplLpRef(RdbParser *p) {
    BulkInfo *lpBulk;
    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &lpBulk));

    /*** ENTER SAFE STATE ***/

    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &lpBulk));

    unsigned char *lp = (unsigned char *) lpBulk->ref;
    if (!lpValidateIntegrity(lp, lpBulk->len, p->deepIntegCheck, NULL, NULL)) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementHashTmplLpRef(): listpack integrity check failed");
        return RDB_STATUS_ERROR;
    }

    unsigned char *iter = lpFirst(lp);
    if (iter == NULL) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementHashTmplLpRef(): empty template listpack");
        return RDB_STATUS_ERROR;
    }

    /* First entry is the template id (must be an integer). */
    unsigned int slen;
    long long idVal;
    if (lpGetValue(iter, &slen, &idVal) != NULL || idVal < 0) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementHashTmplLpRef(): template id entry is not a non-negative integer");
        return RDB_STATUS_ERROR;
    }

    HashTemplate *t = hashTemplateGetById(p, (uint64_t) idVal);
    if (t == NULL) return RDB_STATUS_ERROR;
    p->elmCtx.key.numItemsHint = (int64_t) t->fieldCount;

    if (lpLength(lp) != t->fieldCount + 1) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementHashTmplLpRef(): listpack has %lu entries, expected %llu",
                        lpLength(lp), (unsigned long long) (t->fieldCount + 1));
        return RDB_STATUS_ERROR;
    }

    IF_NOT_OK_RETURN(hashTemplateEmitLpValues(p, lp, t));
    return nextParsingElement(p, PE_END_KEY);
}

/* RDB_TYPE_HASH_TMPL_LP / _ARRAY (self-contained, v15): the field names are
 * carried inline, so no template-section reference is needed. Layout:
 *   [fields_fmt][field names][values]
 * fields_fmt: 0 = FIELDS_LP (names as one listpack blob), 1 = FIELDS_RAW (a
 * count then that many strings). Values: TMPL_LP -> one values listpack blob
 * (leading id entry + values); TMPL_ARRAY -> fieldCount value strings. Emits
 * ordinary field/value pairs (-> HSET), like the REF forms. The inline template
 * lives in ctx->hashTmpl.selfTmpl and is freed once the key completes. */
RdbStatus elementHashTmplSelfContained(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    ElementHashTmplCtx *h = &ctx->hashTmpl;
    enum {
        ST_FIELDS = 0,      /* Read fields_fmt; parse a FIELDS_LP blob in one shot,
                             * or read the FIELDS_RAW count and go to the loop below */
        ST_FIELDS_RAW_LOOP, /* FIELDS_RAW only: load field names one at a time */
        ST_VALUES_ARRAY,    /* TMPL_ARRAY: load fieldCount value strings, emitting pairs */
        ST_VALUES_LP,       /* TMPL_LP: load the single values listpack blob */
    };

    switch (ctx->state) {
        case ST_FIELDS: {
            uint64_t fmt;
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &fmt, NULL, NULL));

            if (fmt == 0) {
                /* FIELDS_LP: field names as one listpack blob. */
                BulkInfo *blobBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &blobBulk));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &blobBulk));
                IF_NOT_OK_RETURN(hashTemplateParseFieldsLp(p, blobBulk->ref,
                                                           blobBulk->len, &h->selfTmpl));
            } else if (fmt == 1) {
                /* FIELDS_RAW: a field count then that many field-name strings. */
                uint64_t count;
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &count, NULL, NULL));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(hashTmplValidateFieldCount(p, count, &h->selfTmpl.fieldCount));
                h->numFields = count;
                h->visitingField = 0;
                return updateElementState(p, ST_FIELDS_RAW_LOOP, 0);
            } else {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "Unknown hash-template fields format %llu",
                                (unsigned long long) fmt);
                return RDB_STATUS_ERROR;
            }

            /* FIELDS_LP parsed in one shot -> move to the value section. */
            h->tmpl = &h->selfTmpl;
            h->numFields = h->selfTmpl.fieldCount;
            h->visitingField = 0;
            ctx->key.numItemsHint = (int64_t) h->selfTmpl.fieldCount;
            if (p->currOpcode == RDB_TYPE_HASH_TMPL_LP)
                return updateElementState(p, ST_VALUES_LP, 0);
            else
                return updateElementState(p, ST_VALUES_ARRAY, 0);
        }

        case ST_FIELDS_RAW_LOOP: {
            HashTemplate *t = &h->selfTmpl;
            while (h->visitingField < h->numFields) {
                BulkInfo *fieldBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &fieldBulk));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(templateStoreField(p, t, h->visitingField,
                                                    fieldBulk->ref, fieldBulk->len));
                h->visitingField++;
                updateElementState(p, ST_FIELDS_RAW_LOOP, 0);
            }
            h->tmpl = t;
            h->numFields = t->fieldCount;
            h->visitingField = 0;
            ctx->key.numItemsHint = (int64_t) t->fieldCount;
            if (p->currOpcode == RDB_TYPE_HASH_TMPL_LP)
                return updateElementState(p, ST_VALUES_LP, 0);
            else
                return updateElementState(p, ST_VALUES_ARRAY, 0);
        }

        case ST_VALUES_ARRAY: {
            HashTemplate *t = h->tmpl;
            while (h->visitingField < h->numFields) {
                BulkInfo *valueBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &valueBulk));

                /*** ENTER SAFE STATE ***/

                uint64_t i = h->visitingField;
                IF_NOT_OK_RETURN(hashTemplateEmitPair(p, t->fields[i], t->fieldLens[i],
                                                      valueBulk, NULL /*not embedded*/));
                h->visitingField++;
                updateElementState(p, ST_VALUES_ARRAY, 0);
            }
            hashTemplateFreeFields(p, &h->selfTmpl);
            return nextParsingElement(p, PE_END_KEY);
        }

        case ST_VALUES_LP: {
            BulkInfo *lpBulk;
            IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &lpBulk));

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &lpBulk));

            unsigned char *lp = (unsigned char *) lpBulk->ref;
            HashTemplate *t = h->tmpl;

            if (!lpValidateIntegrity(lp, lpBulk->len, p->deepIntegCheck, NULL, NULL)) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementHashTmplSelfContained(): values listpack integrity check failed");
                return RDB_STATUS_ERROR;
            }

            unsigned char *iter = lpFirst(lp);
            unsigned int slen;
            long long idVal;
            /* First entry is the (source) template id, ignored for self-contained
             * payloads, but it must be present and integer-encoded. */
            if (iter == NULL || lpGetValue(iter, &slen, &idVal) != NULL) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementHashTmplSelfContained(): missing/invalid values listpack id entry");
                return RDB_STATUS_ERROR;
            }
            if (lpLength(lp) != t->fieldCount + 1) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementHashTmplSelfContained(): listpack has %lu entries, expected %llu",
                                lpLength(lp), (unsigned long long) (t->fieldCount + 1));
                return RDB_STATUS_ERROR;
            }

            IF_NOT_OK_RETURN(hashTemplateEmitLpValues(p, lp, t));
            hashTemplateFreeFields(p, &h->selfTmpl);
            return nextParsingElement(p, PE_END_KEY);
        }

        default:
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "elementHashTmplSelfContained(): invalid state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/*** Loaders from RDB ***/

/* This function loads a time from the RDB file. The reason for conditional
 * conversion below is because before Redis 5 (RDB version 9), the function
 * failed to convert data to/from little endian, so RDB files with keys having
 * expires could not be shared between big endian and little endian systems
 * (because the expire time will be totally wrong). The fix for this is just
 * to call memrev64ifbe(), however if we fix this for all the RDB versions,
 * this call will introduce an incompatibility for big endian systems:
 * after upgrading to Redis version 5 they will no longer be able to load their
 * own old RDB files. Because of that, we instead fix the function only for new
 * RDB versions, and load older RDB versions as we used to do in the past,
 * allowing big endian systems to load their own old RDB files. */
RdbStatus rdbLoadMillisecTime(RdbParser *p, int64_t *val) {
    BulkInfo *binfo;
    IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &binfo));
    /*** ENTER SAFE STATE ***/
    *val = *((int64_t *) binfo->ref);
    if (p->rdbversion >= 9) /* see comment above */
        memrev64ifbe(val);
    return RDB_STATUS_OK;
}

RdbStatus rdbLoadFloatValue(RdbParser *p, float *val) {
    BulkInfo *binfo;
    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(*val), RQ_ALLOC, NULL, &binfo));
    *val = *((float*) binfo->ref);
    memrev32ifbe(val);
    return RDB_STATUS_OK;
}

RdbStatus rdbLoadBinaryDoubleValue(RdbParser *p, double *val) {
    BulkInfo *binfo;
    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(*val), RQ_ALLOC, NULL, &binfo));
    *val = *((double*) binfo->ref);
    memrev64ifbe(val);
    return RDB_STATUS_OK;
}

/* Read a signed 64-bit integer stored as 8 little-endian bytes. Mirrors
 * rdbLoadSignedInteger() in redis/src/rdb.c — same on-disk encoding as
 * rdbLoadBinaryDoubleValue (raw 8 bytes with endian swap on BE). Used by
 * RDB_TYPE_ARRAY (v14+) for AR_RDB_TAG_INT elements. */
RdbStatus rdbLoadSignedInteger(RdbParser *p, int64_t *val) {
    BulkInfo *binfo;
    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(*val), RQ_ALLOC, NULL, &binfo));
    *val = *((int64_t*) binfo->ref);
    memrev64ifbe(val);
    return RDB_STATUS_OK;
}

/*
 * For RDB_TYPE_ZSET, doubles are saved as strings prefixed by an unsigned
 * 8 bit integer specifying the length of the representation.
 * This 8 bit integer has special values in order to specify the following
 * conditions:
 * 253: not a number
 * 254: + inf
 * 255: - inf
 */
RdbStatus rdbLoadDoubleValue(RdbParser *p, double *val) {
    unsigned char len;
    BulkInfo *binfo;

    IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &binfo));
    len = *((unsigned char*)binfo->ref);

    switch (len) {
        case 255: *val = -INFINITY; return RDB_STATUS_OK;
        case 254: *val = INFINITY; return RDB_STATUS_OK;
        case 253: *val = NAN; return RDB_STATUS_OK;
        default:
            IF_NOT_OK_RETURN(rdbLoad(p, len, RQ_ALLOC, NULL, &binfo));
            if (sscanf(binfo->ref, "%lg", val) != 1)
                return RDB_STATUS_ERROR;

            return RDB_STATUS_OK;
    }
}

/* Try to read double value and then copy it to the destination including one
 * byte prefix. See rdbLoadDoubleValue() for details. */
RdbStatus rdbLoadDoubleValueToBuff(RdbParser *p, char *buff, int *written) {
    double val;
    unsigned char len;
    BulkInfo *binfo;

    IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &binfo));
    len = *((unsigned char*)binfo->ref);

    *buff++ = len;
    *written = 1;

    switch (len) {
        case 255:  /* -INFINITY */
        case 254:  /* INFINITY */
        case 253:  /* NAN */
            return RDB_STATUS_OK;
        default:
            IF_NOT_OK_RETURN(rdbLoad(p, len, RQ_ALLOC_REF, buff, &binfo));
            if (sscanf(buff, "%lg", &val) != 1)
                return RDB_STATUS_ERROR;

            *written += len;
            return RDB_STATUS_OK;
    }
}

RdbStatus rdbLoadInteger(RdbParser *p, int enctype, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    long long val;

    if (enctype == RDB_ENC_INT8) {
        IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, binfo));
        val = ((signed char *) (*binfo)->ref)[0];
    } else if (enctype == RDB_ENC_INT16) {
        uint16_t v;
        IF_NOT_OK_RETURN(rdbLoad(p, 2, RQ_ALLOC, NULL, binfo));
        v = ((uint32_t) ((unsigned char *) (*binfo)->ref)[0])|
            ((uint32_t)((unsigned char *) (*binfo)->ref)[1]<<8);
        val = (int16_t)v;
    } else if (enctype == RDB_ENC_INT32) {
        uint32_t v;
        IF_NOT_OK_RETURN(rdbLoad(p, 4, RQ_ALLOC, NULL, binfo));
        v = ((uint32_t)((unsigned char *) (*binfo)->ref)[0])|
            ((uint32_t)((unsigned char *) (*binfo)->ref)[1]<<8)|
            ((uint32_t)((unsigned char *) (*binfo)->ref)[2]<<16)|
            ((uint32_t)((unsigned char *) (*binfo)->ref)[3]<<24);
        val = (int32_t)v;
    } else {
        RDB_log(p, RDB_LOG_ERR, "Unknown RDB integer encoding type %d", enctype);
        RDB_reportError(p, RDB_ERR_INVALID_INT_ENCODING, NULL);
        return RDB_STATUS_ERROR;
    }

    char buf[LONG_STR_SIZE];
    int len = ll2string(buf,sizeof(buf),val);

    IF_NOT_OK_RETURN(allocFromCache(p, len, type, refBuf, binfo));
    memcpy((*binfo)->ref, buf, len);
    return RDB_STATUS_OK;
}

/* Load an encoded length. Read length is set to '*lenptr'. If instead the
 * loaded length describes a special encoding that follows, then '*isencoded'
 * is set to 1 and the encoding format is stored at '*lenptr'.
 *
 * outbuff is optional, in case you want the raw encoded data too, and should
 * have room for at least 9 bytes for worse case.
 * outbufflen should be pre-zeroed by the caller.
 *
 * The function returns -1 on error, 0 on success. */
RdbStatus rdbLoadLen(RdbParser *p, int *isencoded, uint64_t *lenptr, unsigned char* outbuff, int *outbufflen) {
    unsigned char buf[2];
    BulkInfo *binfo;
    int type;

    if (isencoded) *isencoded = 0;

    /* Load a "type" in RDB format, that is a one byte unsigned integer */
    IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &binfo));
    buf[0] = *((unsigned char *) binfo->ref);

    if (outbuff) outbuff[0] = buf[0], (*outbufflen)++;
    type = (buf[0]&0xC0)>>6;
    if (type == RDB_ENCVAL) {
        /* Read a 6 bit encoding type. */
        if (isencoded) *isencoded = 1;
        *lenptr = buf[0]&0x3F;
    } else if (type == RDB_6BITLEN) {
        /* Read a 6 bit len. */
        *lenptr = buf[0]&0x3F;
    } else if (type == RDB_14BITLEN) {
        /* Read a 14 bit len. */
        IF_NOT_OK_RETURN(rdbLoad(p, 1, RQ_ALLOC, NULL, &binfo));
        buf[1] = *((unsigned char *) binfo->ref);
        if (outbuff) outbuff[1] = buf[1], (*outbufflen)++;
        *lenptr = ((buf[0]&0x3F)<<8)|buf[1];
    } else if (buf[0] == RDB_32BITLEN) {
        /* Read a 32 bit len. */
        IF_NOT_OK_RETURN(rdbLoad(p, 4, RQ_ALLOC, NULL, &binfo));
        if (outbuff) memcpy(outbuff+1, binfo->ref, 4), (*outbufflen)+=4;
        *lenptr = ntohl( (*((uint32_t *)binfo->ref)));
    } else if (buf[0] == RDB_64BITLEN) {
        /* Read a 64 bit len. */
        IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC, NULL, &binfo));
        if (outbuff) memcpy(outbuff+1, binfo->ref, 8), (*outbufflen)+=8;
        *lenptr = ntohu64(*((uint64_t *)binfo->ref));
    } else {
        RDB_reportError(p, RDB_ERR_INVALID_LEN_ENCODING, "Unknown length encoding %d in rdbLoadLen()",type);
        return RDB_STATUS_ERROR;
    }
    return RDB_STATUS_OK;
}

/* A string length comes as is from the RDB file, up to 2^64-1. Refuse what
 * cannot be allocated before it is narrowed to size_t or reaches a reader */
static inline RdbStatus rdbCheckStringLen(RdbParser *p, uint64_t len, const char *what) {
    if (unlikely(len > BULK_MAX_LEN)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC, "Invalid %s length: %" PRIu64, what, len);
        return RDB_STATUS_ERROR;
    }
    return RDB_STATUS_OK;
}

RdbStatus rdbLoadLzfString(RdbParser *p, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    BulkInfo *binfoComp;
    uint64_t len, clen;

    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &clen, NULL, NULL));
    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &len, NULL, NULL));
    IF_NOT_OK_RETURN(rdbCheckStringLen(p, clen, "LZF compressed string"));
    IF_NOT_OK_RETURN(rdbCheckStringLen(p, len, "LZF uncompressed string"));

    /* Load the compressed representation */
    IF_NOT_OK_RETURN(rdbLoad(p, clen, RQ_ALLOC, NULL, &binfoComp));

    /* Allocate our target according to the uncompressed size. */
    IF_NOT_OK_RETURN(allocFromCache(p, len, type, refBuf, binfo));

    /*  and uncompress it to target */
    if (lzf_decompress(binfoComp->ref, clen, (*binfo)->ref, len) != len) {
        RDB_reportError(p, RDB_ERR_STRING_INVALID_LZF_COMPRESSED,
                        "rdbLoadLzfString(): Invalid LZF compressed string");
        return RDB_STATUS_ERROR;
    }

    return RDB_STATUS_OK;
}

/* eq. to redis fork: rdbGenericLoadStringObject() */
RdbStatus rdbLoadString(RdbParser *p, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    int isencoded;
    uint64_t len;

    IF_NOT_OK_RETURN(rdbLoadLen(p, &isencoded, &len, NULL, NULL));

    if (isencoded) {
        switch(len) {
            case RDB_ENC_INT8:
            case RDB_ENC_INT16:
            case RDB_ENC_INT32:
                return rdbLoadInteger(p, len, type, refBuf, binfo);

            case RDB_ENC_LZF:
                return rdbLoadLzfString(p, type, refBuf, binfo);
            default:
                RDB_reportError(p, RDB_ERR_STRING_UNKNOWN_ENCODING_TYPE,
                                "rdbLoadString(): Unknown RDB string encoding type: %"
                                PRIu64 " (0x%" PRIx64 ")", len, len);
                return RDB_STATUS_ERROR;
        }
    }

    IF_NOT_OK_RETURN(rdbCheckStringLen(p, len, "string"));
    return rdbLoad(p, len, type, refBuf, binfo);
}

/*** RDB Reader functions ***/

/* simulate WAIT_MORE_DATA for each new read from RDB reader */
static RdbStatus readRdbWaitMoreDataDbg(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    if (bulkPoolIsNewNextAllocDbg(p)) {
        static uint64_t waitMoreDataCounterDbg = 0;
        if (++waitMoreDataCounterDbg % 2) {
            return RDB_STATUS_WAIT_MORE_DATA;
        }
    }

    return readRdbFromReader(p, len, type, refBuf, binfo);
}

static RdbStatus readRdbFromReader(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    RdbStatus res;

    IF_NOT_OK_RETURN(allocFromCache(p, len, type, refBuf, binfo));

    /* if either first time to read, or filled only partially last time */
    if (likely(len > (*binfo)->written)) {
        size_t bytesToFill = len - (*binfo)->written;
        p->bytesRead += bytesToFill; /* likely */

        /* if needed to read less due to pause interval */
        if (unlikely(p->bytesRead > p->bytesToNextPause)) {
            /* correct the values */
            size_t overflow = p->bytesRead - p->bytesToNextPause;
            bytesToFill -= overflow;
            p->bytesRead -= overflow;

            /* Verify bigger than 0 (non-standard readers might fail on it) */
            if (likely(bytesToFill)) {
                res = p->reader->readFunc(p->reader->readerData,
                                          ((char *) (*binfo)->ref) + (*binfo)->written, bytesToFill);
                (*binfo)->written += bytesToFill;
                if (res != RDB_STATUS_OK) goto not_ok;
            }
            return RDB_STATUS_PAUSED;
        } else { /* fill up entire item */

            res = p->reader->readFunc(p->reader->readerData,
                                      ((char *) (*binfo)->ref) + (*binfo)->written, bytesToFill);
            if (unlikely(res != RDB_STATUS_OK)) {
                (*binfo)->written += bytesToFill;
                goto not_ok;
            }

            /* done read entirely. Eval crc of entire read */
            (*binfo)->written = DONE_FILL_BULK;
            p->checksum = p->crcFunc(p->checksum, (unsigned char *) (*binfo)->ref, len);
            return res;
        }
    } else {
        if (likely(len == (*binfo)->written)) {
            /* Got last time WAIT_MORE_DATA. assumed async read filled it up */

            /* After WAIT_MORE_DATA we cannot eval crc. Update it now. */
            p->checksum = p->crcFunc(p->checksum, (unsigned char *) (*binfo)->ref, len);
            (*binfo)->written = DONE_FILL_BULK;
        }
        return RDB_STATUS_OK;
    }

    not_ok:
    if (res == RDB_STATUS_ERROR) {
        /* verify reader reported an error. Otherwise set such one */
        if (p->errorCode == RDB_OK) {
            p->errorCode = RDB_ERR_FAILED_READ_RDB_FILE;
            RDB_log(p, RDB_LOG_WRN, "Reader returned error indication but didn't RDB_reportError()");
        }
    } else {
        /* reader can return only ok, wait-more-data or error */
        assert(res == RDB_STATUS_WAIT_MORE_DATA);
    }
    return res;
}

/* Reader that serves bytes already read (and aggregated by the raw level) ahead of
 * the real reader. Used when a key is handed over from RAW to DATA level.
 * Replayed bytes are not counted again in `bytesRead`/checksum (already done on
 * first read). The key is handed over only after RAW level read whole items, which are
 * the very items that DATA level reads, so an item never begins in the replayed bytes
 * and ends beyond them. */
static RdbStatus readRdbRehandle(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    BulkInfo *segs = p->rawCtx.bulkArray;

    if (p->rehandle.reader.remaining == 0) {
        /* done replay. Back to the real reader. Release the aggregated bytes */
        p->readRdbFunc = p->rehandle.reader.origFunc;
        p->rehandle.reader.origFunc = NULL;
        rehandleReplayDone(p);
        return p->readRdbFunc(p, len, type, refBuf, binfo);
    }

    IF_NOT_OK_RETURN(allocFromCache(p, len, type, refBuf, binfo));

    /* already filled (parser rollback) */
    if ((*binfo)->written == DONE_FILL_BULK)
        return RDB_STATUS_OK;

    if (unlikely(len > p->rehandle.reader.remaining)) {
        RDB_reportError(p, RDB_ERR_GENERAL, "readRdbRehandle(): item of %zu bytes exceeds the %zu replayed bytes left",
                        len, p->rehandle.reader.remaining);
        return RDB_STATUS_ERROR;
    }

    char *dst = (char *) (*binfo)->ref;
    size_t left = len;

    while (left) {
        BulkInfo *s = segs + p->rehandle.reader.seg;
        size_t avail = s->written - p->rehandle.reader.off;
        if (avail == 0) {
            ++p->rehandle.reader.seg;
            p->rehandle.reader.off = 0;
            continue;
        }
        size_t n = (avail < left) ? avail : left;
        memcpy(dst, (char *) s->ref + p->rehandle.reader.off, n);
        dst += n;
        left -= n;
        p->rehandle.reader.off += n;
        p->rehandle.reader.remaining -= n;
    }

    (*binfo)->written = DONE_FILL_BULK;
    return RDB_STATUS_OK;
}

/* Hand over the current key from RAW to DATA level (see RDB_setRawKeyRehandle).
 * Aggregated bytes [type][value...] are replayed (by readRdbRehandle) to DATA-level
 * parsing-element of the value. The type byte itself is skipped, as in plain flow,
 * it's not part of the value parsing. Aggregated bulks stay alive until entirely
 * replayed. */
RdbStatus rehandleKeyRawToData(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;
    BulkInfo *segs = ctx->bulkArray;
    size_t skip = ctx->valueOffset;

    assert(p->rehandle.reader.origFunc == NULL && skip <= ctx->totalSize);

    ctx->rehandled = 1;

    /* If switched in the middle of RAW parsing of the value, then abandon sub-element */
    p->callSubElm.callerElm = PE_MAX;

    /* Take the opcode from the first aggregated byte (no key-metadata ahead of it, such
     * key is not handed over) - REF forms of hash-templates are rewritten by the raw
     * level into self-contained form */
    p->currOpcode = ((unsigned char *) segs[0].ref)[0];
    p->elmCtx.key.handleByLevel = RDB_LEVEL_DATA;

    /* Start replaying the aggregated bytes, from the value */
    size_t seg = 0, off = 0, remaining = ctx->totalSize - skip;
    while (skip) {
        size_t avail = segs[seg].written - off;
        if (avail == 0) { ++seg; off = 0; continue; }
        size_t n = (avail < skip) ? avail : skip;
        off += n;
        skip -= n;
    }
    p->rehandle.reader.seg = seg;
    p->rehandle.reader.off = off;
    p->rehandle.reader.remaining = remaining;
    p->rehandle.reader.origFunc = p->readRdbFunc;
    p->readRdbFunc = readRdbRehandle;

    p->rehandle.dispatching = 1;
    RdbStatus st = dispatchOpcode(p);
    p->rehandle.dispatching = 0;
    return st;
}

static RdbStatus readRdbFromBuff(RdbParser *p, size_t len, AllocTypeRq type, char *refBuf, BulkInfo **binfo) {
    size_t toFillBeforePause, leftInBuff, leftToFillItem;

    IF_NOT_OK_RETURN(allocFromCache(p, len, type, refBuf, binfo));

    /* if bulk-info was already filled (due to parser rollback). Nothing to do. */
    if (unlikely((*binfo)->written >= len))
        return RDB_STATUS_OK;

    leftInBuff = p->parsebuffCtx.end - p->parsebuffCtx.at;
    leftToFillItem = len - (*binfo)->written;

    if  (likely(leftToFillItem <= leftInBuff)) { /* enough to fill item */
        p->bytesRead += leftToFillItem;

        /* if needed to read less due to pause interval */
        if (unlikely(p->bytesRead > p->bytesToNextPause)) {
            size_t overflow = p->bytesRead - p->bytesToNextPause;
            p->bytesRead -= overflow;
            toFillBeforePause = leftToFillItem - overflow;

            memcpy(((char *) (*binfo)->ref) + (*binfo)->written,
                   p->parsebuffCtx.at,
                   toFillBeforePause);
            p->parsebuffCtx.at += toFillBeforePause;
            (*binfo)->written += toFillBeforePause;
            return RDB_STATUS_PAUSED;
        } else {
            memcpy(((char *) (*binfo)->ref) + (*binfo)->written,
                   p->parsebuffCtx.at,
                   leftToFillItem);
            p->checksum = p->crcFunc(p->checksum, (*binfo)->ref, len);
            p->parsebuffCtx.at += leftToFillItem;

            (*binfo)->written = DONE_FILL_BULK;
            return RDB_STATUS_OK;
        }
    } else { /* not enough to fill item */
        p->bytesRead += leftInBuff;

        /* if needed to read less due to pause interval */
        if (unlikely(p->bytesRead > p->bytesToNextPause)) {
            size_t overflow = p->bytesRead - p->bytesToNextPause;
            p->bytesRead -= overflow;
            toFillBeforePause = leftInBuff - overflow;

            memcpy(((char *) (*binfo)->ref) + (*binfo)->written,
                   p->parsebuffCtx.at,
                   toFillBeforePause);
            p->parsebuffCtx.at += toFillBeforePause;
            (*binfo)->written += toFillBeforePause;
            return RDB_STATUS_PAUSED;
        } else {
            memcpy(((char *) (*binfo)->ref) + (*binfo)->written,
                   p->parsebuffCtx.at,
                   leftInBuff);
            p->parsebuffCtx.at += leftInBuff;
            (*binfo)->written += leftInBuff;
            return RDB_STATUS_WAIT_MORE_DATA;
        }
    }
}
