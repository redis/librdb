#include <string.h>
#include <assert.h>
#include <sys/uio.h>
#include <inttypes.h>
#include "extCommon.h"

#include "../../deps/redis/crc64.h"
#include "../../deps/redis/util.h"
#include "../../deps/redis/endianconv.h"
#include "../../deps/redis/rax.h"
#include "../redisver.h"

/* RDB opcode defines */
#define _RDB_TYPE_MODULE_2 7
#define _RDB_TYPE_STRING 0
#define _RDB_TYPE_STREAM_LISTPACKS_2 19
#define _RDB_TYPE_BITMAP 33
#define _REDISMODULE_AUX_BEFORE_RDB (1<<0)

#define KEY_CMD_ID_DBG  "_RDB_CLI_CMD_ID_"

/* Max IDs per XNACK batch; mirrors AOF_REWRITE_ITEMS_PER_CMD in redis2/src/aof.c. */
#define XNACK_BATCH_MAX 64

/* Max (idx, val) pairs per ARMSET batch. Same upstream rationale as XNACK —
 * AOF_REWRITE_ITEMS_PER_CMD = 64 in redis2/src/aof.c. */
#define ARMSET_BATCH_MAX 64

/* Small-string optimization threshold for ARMSET batch values. Values ≤ this size
 * use inline storage (vcache), avoiding heap allocation. Common for INT/FLOAT tags
 * (pre-stringified by the parser via ll2string / d2string, typically < 21 bytes). */
#define ARMSET_SSO_SIZE 16

/* Default of conf.maxBitmapSize. The longest string Redis accepts by default
 * (proto-max-bulk-len). */
#define BITMAP_MAX_SIZE_DEFAULT (512ULL * 1024 * 1024)

typedef enum DelKeyBeforeWrite {
    DEL_KEY_BEFORE_NONE,
    DEL_KEY_BEFORE_BY_DEL_CMD,
    DEL_KEY_BEFORE_BY_RESTORE_REPLACE, /* RESTORE supported */
} DelKeyBeforeWrite;

struct RdbxToResp {

    RdbxToRespConf conf;

    struct RdbxToRespDebug {

        size_t cmdNum;

        /* configuration */
#define RFLAG_WRITE_FROM_CMD_ID (1<<0)  /* Flag for writing commands from a specific command-id */
#define RFLAG_ENUM_CMD_ID       (1<<1)  /* Enumerate and trace commands by pushing debug command
                                         * of type "SET _RDB_CLI_CMD_ID_ <CMD-ID>" before each
                                         * RESP command */
        int flags;
        size_t writeFromCmdNum;
    } debug;

    int refcount; /* intrusive refcount - Init to 2. Attempted to be released two times on termination */

    RdbParser *parser;
    RdbxRespWriter respWriter;
    int respWriterConfigured;

    unsigned int targetRedisVerVal;  /* major << 8 | minor */

    struct {
        RdbBulkCopy key;
        size_t keyLen;
        RdbKeyInfo info;
        DelKeyBeforeWrite delBeforeWrite;
    } keyCtx;

    struct {
        int sentFirstFrag;
        size_t restoreSize;
        int isModuleAux;
        uint64_t crc;
        struct {
            char cmdPrefix[128];
            int cmdlen;
        } moduleAux;
    } restoreCtx;

    int srcRdbVer;
    int dstRdbVer;

    struct {
        /* +1 on start of XADD. Another +1 on end of XADD. Reset by toRespStreamMetaData() */
        long long xaddStartEndCounter;

        /* The radix tree representing pending entries for a consumer group is rebuilt
         * each time a new consumer group is visited (The tree is used exclusively
         * to map consumer IDs within this group to their respective  associated
         * delivery times, which are necessary for reconstructing XCLAIM commands). */
        rax *groupPel;

        RdbBulkCopy grpName, consName, idmpPid;
        int grpNameLen, consNameLen, idmpPidLen;

        /* v14 NACK zone batching (mirrors AOF_REWRITE_ITEMS_PER_CMD = 64).
         * Consecutive NACK-zone entries with the same delivery_count are
         * emitted as a single XNACK ... FAIL IDS ... RETRYCOUNT <dc> FORCE
         * command, matching the AOF rewrite emission in
         * redis2/src/aof.c:rioWriteStreamNackedEntries / rewriteStreamObject. */
        struct {
            RdbStreamID ids[XNACK_BATCH_MAX];
            int count;
            uint64_t deliveryCount;
        } nackBatch;

    } streamCtx;

    /* v14 array (RDB_TYPE_ARRAY) emission state. ARMSET is variadic:
     * elements are batched per-key (cap = ARMSET_BATCH_MAX, matching the AOF
     * rewrite chunking convention). ARSEEK, if needed, fires once per key on
     * end-of-key — *after* the final ARMSET flush. */
    struct {
        uint64_t insertIdx; /* if == RDB_ARRAY_INSERT_IDX_NONE means "don't emit ARSEEK" */
        uint64_t elementsLeft; /* countdown: elements remaining to process */
        int batchCount;                            /* current batch fill */
        struct {
            uint64_t idx;
            size_t valLen;
            union {
                char *heap;                   /* heap-alloc for valLen > ARMSET_SSO_SIZE */
                char vcache[ARMSET_SSO_SIZE]; /* inline storage for small values */
            } val;
        } batch[ARMSET_BATCH_MAX];
    } arrayCtx;
};

static RdbRes flushNackBatch(RdbxToResp *ctx);
static RdbRes emitArseekIfNeeded(RdbxToResp *ctx);

static void deletePendingEntriesList(RdbParser *p, rax **pel) {
    /* Free all entries in the Rax tree */
    raxIterator ri_cons;
    raxStart(&ri_cons,*pel);
    raxSeek(&ri_cons,"^",NULL,0);
    while(raxNext(&ri_cons)) {
        RdbStreamPendingEntry *entry = ri_cons.data;
        RDB_free(p, entry);
    }
    raxStop(&ri_cons);
    /* Free the entire Rax tree */
    raxFree(*pel);
    *pel = NULL;
}

static void deleteRdbToRespCtx(RdbParser *p, void *context) {
    RdbxToResp *ctx = (RdbxToResp *) context;

    if (!ctx) return;

    /* ignore the first release attempt */
    if (--ctx->refcount) return;

    RDB_bulkCopyFree(p, ctx->streamCtx.grpName);

    if(ctx->streamCtx.groupPel)
        deletePendingEntriesList(p, &ctx->streamCtx.groupPel);

    RDB_bulkCopyFree(p, ctx->keyCtx.key);

    RDB_bulkCopyFree(p, ctx->streamCtx.consName);

    RDB_bulkCopyFree(p, ctx->streamCtx.idmpPid);

    /* Free any outstanding ARMSET batch entries — e.g. if termination
     * happened mid-key without a flush. Only heap-allocated values need freeing. */
    for (int i = 0; i < ctx->arrayCtx.batchCount; i++) {
        if (ctx->arrayCtx.batch[i].valLen > ARMSET_SSO_SIZE)
            RDB_free(p, ctx->arrayCtx.batch[i].val.heap);
    }
    ctx->arrayCtx.batchCount = 0;

    /* destroy respWriter */
    if (ctx->respWriter.destroy)
        ctx->respWriter.destroy(ctx->respWriter.ctx);

    RDB_free(p, ctx);
}

static int setRdbVerFromDestRedisVer(RdbxToResp *ctx) {

    const char *ver = ctx->conf.dstRedisVersion;
    if (!ver) {
        RDB_log(ctx->parser, RDB_LOG_WRN, "Target Redis version is not configured! "
                                          "Set it to Redis version: %s", redisToRdbVersion[0].redisStr);

        ctx->targetRedisVerVal = redisToRdbVersion[0].redis;
        return redisToRdbVersion[0].rdb;
    }

    int mjr = 0, mnr, pch, pos1 = 0, pos2 = 0;
    int scanned = sscanf(ver, "%d.%d%n.%d%n", &mjr, &mnr, &pos1, &pch, &pos2);
    if ((scanned == 3 && pos2 == (int) strlen(ver)) ||
        (scanned == 2 && pos1 == (int) strlen(ver))) {

        ctx->targetRedisVerVal = VER_VAL(mjr, mnr);
        unsigned int i;
        for (i = 0; i < REDIS_TO_RDB_VERSION_COUNT ; i++)
            if (ctx->targetRedisVerVal >= redisToRdbVersion[i].redis) {
                return redisToRdbVersion[i].rdb;
            }
    }
    RDB_log(ctx->parser, RDB_LOG_WRN, "Configured Obsolete or invalid target version [%s]. Earliest is [2.4]", ver);
    return 0;
}

static RdbRes onKeySizeExceeded(RdbParser *p, void *userData, size_t sizeSoFar, int canRehandle);

/*
 * This function Resolves whether the parser can support RESTORE commands. That is, if
 * requested via configuration to support RESTORE, yet it is required to verify that
 * source version of RDB file is aligned with destination version of the Redis
 * target. If not, then RESTORE configuration won't be honored.
 */
static RdbRes resolveSupportRestore(RdbParser *p, RdbxToResp *ctx) {

    ctx->keyCtx.delBeforeWrite = (ctx->conf.delKeyBeforeWrite) ? DEL_KEY_BEFORE_BY_DEL_CMD : DEL_KEY_BEFORE_NONE;
    if (ctx->conf.supportRestore) {

        if (ctx->dstRdbVer < ctx->srcRdbVer) {
            RDB_log(p, RDB_LOG_WRN,
                    "Cannot support RESTORE. source RDB version (=%d) is higher than destination (=%d)",
                    ctx->srcRdbVer, ctx->dstRdbVer);
            ctx->conf.supportRestore = 0;
        } else {
            if (ctx->conf.delKeyBeforeWrite) {
                RDB_log(p, RDB_LOG_DBG, "Optimizing 'del-key-before-write' into single command of RESTORE-REPLACE.");
                ctx->keyCtx.delBeforeWrite = DEL_KEY_BEFORE_BY_RESTORE_REPLACE;
            }
        }
    }

    if (ctx->conf.supportRestore) {
        /* Max raw size, if set, is the max RESTORE payload (e.g. `proto-max-bulk-len`),
         * which is the raw value + 10 bytes (version & CRC) */
        size_t maxSize = RDB_getMaxRawSize(p);
        if (maxSize != SIZE_MAX)
            RDB_setMaxRawSize(p, (maxSize > 10) ? maxSize - 10 : 0);

        /* Hand over a key to commands as soon as it exceeds the max raw size, instead
         * of failing */
        IF_NOT_OK_RETURN(RDB_setRawKeyRehandle(p, onKeySizeExceeded, ctx));
    }

    /* Now that it is being decided whether to use RESTORE or not, configure accordingly
     * parsing level of the parser */
    RdbHandlersLevel lvl = (ctx->conf.supportRestore) ? RDB_LEVEL_RAW : RDB_LEVEL_DATA;
    for (int i = 0; i < RDB_DATA_TYPE_MAX; ++i) {
        /* No need to check return value of RDB_handleByLevel() since it is
         * guaranteed to succeed */
        RDB_handleByLevel(p, (RdbDataType) i, lvl);
    }

    /* Enforce RESTORE for modules. librdb cannot really parse high-level module object */
    RDB_handleByLevel(p, RDB_DATA_TYPE_MODULE, RDB_LEVEL_RAW);

    /* Roaring bitmap (RDB v16+). No command creates one, so a target that knows
     * the type gets it with RESTORE, same as modules, even if RESTORE is not
     * supported for the rest of the types. An older target can only hold it as
     * a plain string, so there it is decoded into SETRANGE commands. */
    RDB_handleByLevel(p, RDB_DATA_TYPE_BITMAP,
                      (ctx->targetRedisVerVal >= VER_VAL(8, 12)) ? RDB_LEVEL_RAW : RDB_LEVEL_DATA);

    /* To simplify implementation avoid FUNCTION RESTORE command. Always use
     * FUNCTION LOAD command instead (Expected that there won't be many functions
     * in the RDB file which requires optimization). */
    RDB_handleByLevel(p, RDB_DATA_TYPE_FUNCTION, RDB_LEVEL_DATA);

    return RDB_OK;
}

static inline RdbRes onWriteNewCmdDbg(RdbxToResp *ctx) {
    RdbxRespWriter *writer = &ctx->respWriter;
    size_t currCmdNum = ctx->debug.cmdNum++;

    /* Write only commands starting from given command number */
    if ((ctx->debug.flags & RFLAG_WRITE_FROM_CMD_ID) &&
        (currCmdNum < ctx->debug.writeFromCmdNum))
        return RDB_OK_DONT_PROPAGATE;

    /* enumerate and trace cmd-id by preceding each cmd with "SET _RDB_CLI_CMD_ID_ <CMD-ID>" */
    if (ctx->debug.flags & RFLAG_ENUM_CMD_ID) {
        char keyLenStr[32], cmdIdLenStr[32], cmdIdStr[32];

        RdbxRespWriterStartCmd startCmd = {"SET", KEY_CMD_ID_DBG, 0};

        struct iovec iov[7];
        /* write SET */
        IOV_CONST(&iov[0], "*3\r\n$3\r\nSET\r\n$");
        /* write key */
        IOV_VALUE(&iov[1], sizeof(KEY_CMD_ID_DBG)-1, keyLenStr);
        IOV_STRING(&iov[2], KEY_CMD_ID_DBG, sizeof(KEY_CMD_ID_DBG)-1);
        /* write cmd-id */
        IOV_CONST(&iov[3], "\r\n$");
        IOV_LEN_AND_VAL(&iov[4], currCmdNum, cmdIdLenStr, cmdIdStr);
        if (unlikely(writer->writev(writer->ctx, iov, 6, &startCmd, 1))) {
            RdbRes errCode = RDB_getErrorCode(ctx->parser);

            /* If failed to write RESP writer but no error reported, then write some general error */
            if (errCode == RDB_OK)
                RDB_reportError(ctx->parser, RDB_ERR_GENERAL, "Failed to writev() RESP");

            return RDB_getErrorCode(ctx->parser);
        }
    }
    return RDB_OK;
}

static inline RdbRes writevWrap(RdbxToResp *ctx, struct iovec *iov, int cnt,
                                RdbxRespWriterStartCmd *startCmd, int endCmd) {
    RdbRes res;
    RdbxRespWriter *writer = &ctx->respWriter;

    if (unlikely(ctx->debug.flags && startCmd)) {
        if ((res = onWriteNewCmdDbg(ctx)) != RDB_OK) {
            if (res == RDB_OK_DONT_PROPAGATE) return RDB_OK;
            return RDB_getErrorCode(ctx->parser);
        }
    }

    if (unlikely(writer->writev(writer->ctx, iov, cnt, startCmd, endCmd))) {
        res = RDB_getErrorCode(ctx->parser);

        /* If failed to write RESP writer but no error reported, then write some general error */
        if (res == RDB_OK)
            RDB_reportError(ctx->parser, RDB_ERR_GENERAL, "Failed to writev() RESP");

        return RDB_getErrorCode(ctx->parser);
    }

    return RDB_OK;
}

static inline RdbRes sendFirstRestoreFrag(RdbxToResp *ctx, RdbBulk frag, size_t fragLen) {
    long long expireTime = 0;
    char expireTimeStr[32], expireTimeLenStr[32], keyLenStr[32], lenStr[32];
    struct iovec iov[10];
    int extra_args = 0, iovs = 0;

    /* this logic must be exactly the same as in toRespRestoreFragEnd() */
    if (ctx->targetRedisVerVal >= VER_VAL(5, 0))
    {
        if (ctx->keyCtx.info.expiretime != -1) {
            expireTime = ctx->keyCtx.info.expiretime;
            extra_args++; /* ABSTTL */
        }

        if ((ctx->keyCtx.info.lfuFreq != -1) || (ctx->keyCtx.info.lruIdle != -1)) {
            extra_args += 2;
        }
    }

    if (ctx->keyCtx.delBeforeWrite == DEL_KEY_BEFORE_BY_RESTORE_REPLACE)
        extra_args++;

    RdbxRespWriterStartCmd startCmd = {"RESTORE", ctx->keyCtx.key, ctx->restoreCtx.restoreSize};

    /* writev RESTORE */
    char cmd[64];

    int len = snprintf(cmd, sizeof(cmd), "*%d\r\n$7\r\nRESTORE", 4+extra_args);

    IOV_STRING(&iov[iovs++], cmd, len);                             /* RESTORE */
    IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);         /* write key len */
    IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);  /* write key */

    if (expireTime) {
        IOV_LEN_AND_VAL(&iov[iovs], expireTime, expireTimeLenStr, expireTimeStr);
        iovs += 2;
        IOV_CONST(&iov[iovs++], "$");
    } else {
        IOV_CONST(&iov[iovs++], "\r\n$1\r\n0\r\n$");
    }

    IOV_VALUE(&iov[iovs++], ctx->restoreCtx.restoreSize + 10, lenStr); /* write restore len + trailer */
    IOV_STRING(&iov[iovs++], frag, fragLen);                           /* write first frag */
    return writevWrap(ctx, iov, iovs, &startCmd, 0);
}

static inline RdbRes sendFirstRestoreFragModuleAux(RdbxToResp *ctx, RdbBulk frag, size_t fragLen) {
    struct iovec iov[3];
    char lenStr[32];

    RdbxRespWriterStartCmd startCmd = {"RESTOREMODAUX", "", ctx->restoreCtx.restoreSize};

    /* writev RESTOREMODAUX */
    iov[0].iov_base = ctx->restoreCtx.moduleAux.cmdPrefix;
    iov[0].iov_len =  ctx->restoreCtx.moduleAux.cmdlen;
    IOV_LENGTH(&iov[1], ctx->restoreCtx.restoreSize + 10, lenStr); /* write restore len + trailer */
    IOV_STRING(&iov[2], frag, fragLen);                   /* write first frag */
    return writevWrap(ctx, iov, 3, &startCmd, 0);
}

/*** Handling common ***/

static RdbRes toRespNewDb(RdbParser *p, void *userData, int dbid) {
    UNUSED(p);

    struct iovec iov[10];
    char dbidStr[10], cntStr[10];

    RdbxToResp *ctx = userData;

    /* If configured singleDb then skip writing SELECT */
    if (ctx->conf.singleDb)
        return RDB_OK;

    int cnt = ll2string(dbidStr, sizeof(dbidStr), dbid);

    RdbxRespWriterStartCmd startCmd = {"SELECT", "", 0};

    IOV_CONST(&iov[0], "*2\r\n$6\r\nSELECT");
    IOV_LENGTH(&iov[1], cnt, cntStr);
    IOV_STRING(&iov[2], dbidStr, cnt);
    IOV_CONST(&iov[3], "\r\n");
    return writevWrap(ctx, iov, 4, &startCmd, 1);
}

static RdbRes toRespStartRdb(RdbParser *p, void *userData, int rdbVersion) {
    UNUSED(p);
    RdbxToResp *ctx = userData;

    /* If not configured respWriter then output it to STDOUT */
    assert (ctx->respWriterConfigured == 1);

    ctx->srcRdbVer = rdbVersion;
    ctx->dstRdbVer = setRdbVerFromDestRedisVer(ctx);

    return resolveSupportRestore(p, ctx);
}

/* Emit DEL <key> */
static RdbRes writeDelKey(RdbxToResp *ctx) {
    struct iovec iov[4];
    char keyLenStr[32];

    RdbxRespWriterStartCmd startCmd = {"DEL", ctx->keyCtx.key, 0};

    IOV_CONST(&iov[0], "*2\r\n$3\r\nDEL");
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    IOV_CONST(&iov[3], "\r\n");
    return writevWrap(ctx, iov, 4, &startCmd, 1);
}

static RdbRes toRespNewKey(RdbParser *p, void *userData, RdbBulk key, RdbKeyInfo *info) {
    UNUSED(info);
    RdbxToResp *ctx = userData;

    /* handling new key */
    ctx->keyCtx.info = *info;
    ctx->keyCtx.keyLen = RDB_bulkLen(p, key);
    if ((ctx->keyCtx.key = RDB_bulkClone(p, key)) == NULL)
        return RDB_ERR_FAIL_ALLOC;

    /* apply del-key-before-write if configured, unless it is 'SET' command where
     * the key is overridden if it already exists, without encountering any problems.
     * A bitmap that gets converted to a plain string deletes the key by itself,
     * once its length is known (see toRespBitmapMetadata()). */
    if ((ctx->keyCtx.delBeforeWrite == DEL_KEY_BEFORE_BY_DEL_CMD) &&
        (info->opcode != _RDB_TYPE_STRING) &&
        !(info->opcode == _RDB_TYPE_BITMAP && ctx->targetRedisVerVal < VER_VAL(8, 12)))
        return writeDelKey(ctx);
    return RDB_OK;
}

static RdbRes toRespEndKey(RdbParser *p, void *userData) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    RdbRes res = RDB_OK;

    /* key is in db. Set its expiration time */
    if (ctx->keyCtx.info.expiretime != -1) {
        struct iovec iov[6];
        RdbxRespWriterStartCmd startCmd = {"PEXPIREAT", ctx->keyCtx.key, 0};

        char keyLenStr[32], expireLenStr[32], expireStr[32];
        /* PEXPIREAT */
        IOV_CONST(&iov[0], "*3\r\n$9\r\nPEXPIREAT");

        /* KEY-LEN and KEY */
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_LEN_AND_VAL(iov+3, ctx->keyCtx.info.expiretime, expireLenStr, expireStr);
        res = writevWrap(ctx, iov, 5, &startCmd, 1);
        if (res != RDB_OK) goto done;
    }

    /* Key blessed NO-EVICT (RDB v17). Neither RESTORE nor the DUMP payload carry
     * the flag, so it is replayed as a command in both modes. Targets before
     * 8.12 don't know BLESS; the key is loaded without the flag. */
    if (ctx->keyCtx.info.noEvict && ctx->targetRedisVerVal >= VER_VAL(8, 12)) {
        struct iovec iov[4];
        RdbxRespWriterStartCmd startCmd = {"BLESS", ctx->keyCtx.key, 0};
        char keyLenStr[32];

        IOV_CONST(&iov[0], "*4\r\n$5\r\nBLESS\r\n$3\r\nSET");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_CONST(&iov[3], "\r\n$8\r\nNO-EVICT\r\n");
        res = writevWrap(ctx, iov, 4, &startCmd, 1);
    }

done:
    RDB_bulkCopyFree(p, ctx->keyCtx.key);
    ctx->keyCtx.key = NULL;

    return res;
}

/*** Handling data ***/

static RdbRes toRespString(RdbParser *p, void *userData, RdbBulk string) {
    RdbxToResp *ctx = userData;

    char keyLenStr[32], valLenStr[32];
    int valLen = RDB_bulkLen(p, string);

    /*** fillup iovec ***/

    struct iovec iov[7];

    RdbxRespWriterStartCmd startCmd = {"SET", ctx->keyCtx.key, 0};

    /* write SET */
    IOV_CONST(&iov[0], "*3\r\n$3\r\nSET");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write string */
    IOV_LENGTH(&iov[3], valLen, valLenStr);
    IOV_STRING(&iov[4], string, valLen);
    IOV_CONST(&iov[5], "\r\n");
    return writevWrap(ctx, iov, 6, &startCmd, 1);
}

static RdbRes toRespList(RdbParser *p, void *userData, RdbBulk item) {
    RdbxToResp *ctx = userData;
    struct iovec iov[7];

    /*** fillup iovec ***/

    char keyLenStr[32], valLenStr[32];
    int valLen = RDB_bulkLen(p, item);

    RdbxRespWriterStartCmd startCmd = {"RPUSH", ctx->keyCtx.key, 0};

    /* write RPUSH */
    IOV_CONST(&iov[0], "*3\r\n$5\r\nRPUSH");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write item */
    IOV_LENGTH(&iov[3], valLen, valLenStr);
    IOV_STRING(&iov[4], item, valLen);
    IOV_CONST(&iov[5], "\r\n");
    return writevWrap(ctx, iov, 6, &startCmd, 1);
}

static RdbRes toRespHash(RdbParser *p, void *userData, RdbBulk field, RdbBulk value, int64_t expireAt) {
    char expireTimeStr[32], expireTimeLenStr[32];
    struct iovec iov[10];
    RdbxToResp *ctx = userData;

    /*** fillup iovec ***/

    char keyLenStr[32], fieldLenStr[32], valueLenStr[32];
    int fieldLen = RDB_bulkLen(p, field);
    int valueLen = RDB_bulkLen(p, value);

    RdbxRespWriterStartCmd hsetCmd = {"HSET", ctx->keyCtx.key, 0};

    /* write RPUSH */
    IOV_CONST(&iov[0], "*4\r\n$4\r\nHSET");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write field */
    IOV_LENGTH(&iov[3], fieldLen, fieldLenStr);
    IOV_STRING(&iov[4], field, fieldLen);
    /* write value */
    IOV_LENGTH(&iov[5], valueLen, valueLenStr);
    IOV_STRING(&iov[6], value, valueLen);
    IOV_CONST(&iov[7], "\r\n");
    IF_NOT_OK_RETURN(writevWrap(ctx, iov, 8, &hsetCmd, 1));

    if (expireAt == -1) return RDB_OK;

    RdbxRespWriterStartCmd hpexpireatCmd = {"HPEXPIREAT", ctx->keyCtx.key, 0};

    /* write HPEXPIREAT */
    IOV_CONST(&iov[0], "*6\r\n$10\r\nHPEXPIREAT");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write expiration-time in msec */
    IOV_LEN_AND_VAL(&iov[3], expireAt, expireTimeLenStr, expireTimeStr);
    IOV_CONST(&iov[5], "$6\r\nFIELDS\r\n$1\r\n1");
    /* write field */
    IOV_LENGTH(&iov[6], fieldLen, fieldLenStr);
    IOV_STRING(&iov[7], field, fieldLen);
    IOV_CONST(&iov[8], "\r\n");
    return writevWrap(ctx, iov, 9, &hpexpireatCmd, 1);
}

static RdbRes toRespSet(RdbParser *p, void *userData, RdbBulk member, int64_t expireAt) {
    char expireTimeStr[32], expireTimeLenStr[32];
    struct iovec iov[10];
    RdbxToResp *ctx = userData;
    char keyLenStr[32], valLenStr[32];

    int valLen = RDB_bulkLen(p, member);

    RdbxRespWriterStartCmd startCmd = {"SADD", ctx->keyCtx.key, 0};

    /* write SADD */
    IOV_CONST(&iov[0], "*3\r\n$4\r\nSADD");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write member */
    IOV_LENGTH(&iov[3], valLen, valLenStr);
    IOV_STRING(&iov[4], member, valLen);
    IOV_CONST(&iov[5], "\r\n");
    IF_NOT_OK_RETURN(writevWrap(ctx, iov, 6, &startCmd, 1));

    if (expireAt == -1) return RDB_OK;

    /* Set member expiration landed in 8.12 (RDB v17). Older targets reject
     * SPEXPIREAT, so the member is loaded without its TTL. */
    if (ctx->targetRedisVerVal < VER_VAL(8, 12))
        return RDB_OK;

    RdbxRespWriterStartCmd spexpireatCmd = {"SPEXPIREAT", ctx->keyCtx.key, 0};

    /* write SPEXPIREAT */
    IOV_CONST(&iov[0], "*6\r\n$10\r\nSPEXPIREAT");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* write expiration-time in msec */
    IOV_LEN_AND_VAL(&iov[3], expireAt, expireTimeLenStr, expireTimeStr);
    IOV_CONST(&iov[5], "$7\r\nMEMBERS\r\n$1\r\n1");
    /* write member */
    IOV_LENGTH(&iov[6], valLen, valLenStr);
    IOV_STRING(&iov[7], member, valLen);
    IOV_CONST(&iov[8], "\r\n");
    return writevWrap(ctx, iov, 9, &spexpireatCmd, 1);
}

static RdbRes toRespZset(RdbParser *p, void *userData, RdbBulk member, double score) {
    struct iovec iov[10];
    RdbxToResp *ctx = userData;
    char keyLenStr[32], valLenStr[32], scoreLenStr[32];

    int valLen = RDB_bulkLen(p, member);

    RdbxRespWriterStartCmd startCmd = {"ZADD", ctx->keyCtx.key, 0};

    /* write ZADD */
    IOV_CONST(&iov[0], "*4\r\n$4\r\nZADD");
    /* write key */
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);

    /* write score */
    char score_str[MAX_D2STRING_CHARS];
    int len = d2string(score_str, sizeof(score_str), score);
    assert(len != 0);
    IOV_LENGTH(&iov[3], len, scoreLenStr);
    IOV_STRING(&iov[4], score_str, strlen(score_str));

    /* write member */
    IOV_LENGTH(&iov[5], valLen, valLenStr);
    IOV_STRING(&iov[6], member, valLen);
    IOV_CONST(&iov[7], "\r\n");
    return writevWrap(ctx, iov, 8, &startCmd, 1);
}

static RdbRes toRespEndRdb(RdbParser *p, void *userData) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    RdbxRespWriter *writer = &ctx->respWriter;
    if (likely(writer->flush(writer->ctx) == 0))
        return RDB_OK;

    if (RDB_getErrorCode(p) != RDB_OK)
        return RDB_getErrorCode(p);

    /* writer didn't take care to report an error */
    RDB_log(p, RDB_LOG_WRN, "Writer returned error indication but didn't RDB_reportError()");
    RDB_reportError(p, (RdbRes) RDBX_ERR_RESP_WRITE, "RESP writer returned error on flush()");
    return (RdbRes) RDBX_ERR_RESP_WRITE;
}

static RdbRes toRespFunction(RdbParser *p, void *userData, RdbBulk func) {
    char funcLenStr[32];
    struct iovec iov[4];
    RdbxToResp *ctx = userData;

    int funcLen = RDB_bulkLen(p, func);

    RdbxRespWriterStartCmd startCmd = {"FUNCTION", "", 0};

    if (ctx->conf.funcLibReplaceIfExist)
        IOV_CONST(&iov[0], "*4\r\n$8\r\nFUNCTION\r\n$4\r\nLOAD\r\n$7\r\nREPLACE");
    else
        IOV_CONST(&iov[0], "*3\r\n$8\r\nFUNCTION\r\n$4\r\nLOAD");

    /* write member */
    IOV_LENGTH(&iov[1], funcLen, funcLenStr);
    IOV_STRING(&iov[2], func, funcLen);
    IOV_CONST(&iov[3], "\r\n");
    return writevWrap( (RdbxToResp *) userData, iov, 4, &startCmd, 1);
}

static RdbRes toRespAuxScript(RdbParser *p, void *userData, RdbBulk script) {
    char scriptLenStr[32];
    struct iovec iov[4];
    RdbxToResp *ctx = userData;

    int scriptLen = RDB_bulkLen(p, script);

    RdbxRespWriterStartCmd startCmd = {"SCRIPT", "", 0};

    /* SCRIPT LOAD command format: *3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD\r\n */
    IOV_CONST(&iov[0], "*3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD");

    /* write script */
    IOV_LENGTH(&iov[1], scriptLen, scriptLenStr);
    IOV_STRING(&iov[2], script, scriptLen);
    IOV_CONST(&iov[3], "\r\n");
    return writevWrap(ctx, iov, 4, &startCmd, 1);
}

static RdbRes toRespAux(RdbParser *p, void *userData, RdbBulk auxkey, RdbBulk auxval) {
    RdbxToResp *ctx = userData;
    size_t keyLen = RDB_bulkLen(p, auxkey);

    /* Skip script processing unless scriptsInAux is enabled */
    if (!ctx->conf.scriptsInAux)
        return RDB_OK;

    /* Check if this is a lua script aux field */
    if (keyLen == 3 && memcmp(auxkey, "lua", 3) == 0) {
        return toRespAuxScript(p, userData, auxval);
    }

    /* Legacy: Check for RedisEnt pre-4.0.3 / RP 5.2 prefix/suffix format */
    static const char scriptKeyPrefix[] = "\xDB__lua_script__";
    static const char scriptKeySuffix[] = "__\xDB";
    
    const size_t prefixLen = sizeof(scriptKeyPrefix) - 1;
    const size_t suffixLen = sizeof(scriptKeySuffix) - 1;
    const size_t sha1Len = 40;  /* SHA1 hash length in hex */
    const size_t scriptKeyLen = prefixLen + sha1Len + suffixLen;

    if (keyLen == scriptKeyLen &&
        memcmp(auxkey, scriptKeyPrefix, prefixLen) == 0 &&
        memcmp((const char*)auxkey + (keyLen - suffixLen), scriptKeySuffix, suffixLen) == 0)
    {
        return toRespAuxScript(p, userData, auxval);
    }

    /* Not a script, ignore other aux fields */
    return RDB_OK;
}

static RdbRes toRespStreamMetaData(RdbParser *p, void *userData, RdbStreamMeta *meta) {

    UNUSED(p);
    char keyLenStr[32], idStr[100], idLenStr[32], maxDelEntryIdLenStr[64], maxDelEntryId[100], entriesLenStr[32], entriesStr[32];
    RdbxToResp *ctx = userData;
    struct iovec iov[15];

    if (ctx->streamCtx.xaddStartEndCounter == 0) {
        /* Use the XGROUP CREATE MKSTREAM + DESTROY trick to generate an empty stream if
         * the key we are serializing is an empty stream, which is possible
         * for the Stream type. (We don't use the MAXLEN 0 trick from aof.c
         * because of Redis Enterprise CRDT compatibility issues - Can't XSETID "back") */

        RdbxRespWriterStartCmd startCmd = {"XGROUP CREATE", ctx->keyCtx.key, 0};

        IOV_CONST(&iov[0], "*6\r\n$6\r\nXGROUP\r\n$6\r\nCREATE");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_CONST(&iov[3], "\r\n$7\r\ndummyCG\r\n$1\r\n$\r\n$8\r\nMKSTREAM\r\n");
        IF_NOT_OK_RETURN(writevWrap( (RdbxToResp *) userData, iov, 4, &startCmd, 1));

        /* another startCmd */
        startCmd.cmd = "XGROUP DESTROY";
        startCmd.key = ctx->keyCtx.key;

        IOV_CONST(&iov[0], "*4\r\n$6\r\nXGROUP\r\n$7\r\nDESTROY");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_CONST(&iov[3], "\r\n$7\r\ndummyCG\r\n");
        IF_NOT_OK_RETURN(writevWrap( (RdbxToResp *) userData, iov, 4, &startCmd, 1));
    }

    /* take care to reset it for next stream-item */
    ctx->streamCtx.xaddStartEndCounter = 0;

    int idLen = snprintf(idStr, sizeof(idStr), "%" PRIu64 "-%" PRIu64,meta->lastID.ms,meta->lastID.seq);
    int maxDelEntryIdLen = snprintf(maxDelEntryId, sizeof(maxDelEntryId), "%" PRIu64 "-%" PRIu64, meta->maxDelEntryID.ms, meta->maxDelEntryID.seq);

    RdbxRespWriterStartCmd startCmd = {"XSETID", ctx->keyCtx.key, 0};

    if ((ctx->keyCtx.info.opcode >= _RDB_TYPE_STREAM_LISTPACKS_2) && (ctx->targetRedisVerVal >= VER_VAL(7, 0))) {
        IOV_CONST(&iov[0], "*7\r\n$6\r\nXSETID");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_LENGTH(&iov[3], idLen, idLenStr);
        IOV_STRING(&iov[4], idStr, idLen);
        IOV_CONST(&iov[5], "\r\n$12\r\nENTRIESADDED");
        IOV_LEN_AND_VAL(&iov[6], meta->entriesAdded, entriesLenStr, entriesStr);
        IOV_CONST(&iov[8], "$12\r\nMAXDELETEDID");
        IOV_LENGTH(&iov[9], maxDelEntryIdLen, maxDelEntryIdLenStr);
        IOV_STRING(&iov[10], maxDelEntryId, maxDelEntryIdLen);
        IOV_CONST(&iov[11], "\r\n");
        return writevWrap( (RdbxToResp *) userData, iov, 12, &startCmd, 1);
    } else {
        IOV_CONST(&iov[0], "*3\r\n$6\r\nXSETID");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_LENGTH(&iov[3], idLen, idLenStr);
        IOV_STRING(&iov[4], idStr, idLen);
        IOV_CONST(&iov[5], "\r\n");
        return writevWrap( (RdbxToResp *) userData, iov, 6, &startCmd, 1);
    }
}

static RdbRes toRespStreamItem(RdbParser *p, void *userData, RdbStreamID *id, RdbBulk field, RdbBulk val, int64_t itemsLeft) {
    char cmd[64], idStr[100], idLenStr[64], keyLenStr[32], fieldLenStr[32], valLenStr[32];
    int iovs = 0, endCmd = 0;
    RdbxRespWriterStartCmd startCmd, *startCmdRef = NULL;
    struct iovec iov[15];
    RdbxToResp *ctx = userData;

    size_t fieldLen = RDB_bulkLen(p, field);
    size_t valLen = RDB_bulkLen(p, val);

    /* Start of (another) stream item? */
    if ((ctx->streamCtx.xaddStartEndCounter % 2) == 0) {
        startCmd = (RdbxRespWriterStartCmd) {"XADD", ctx->keyCtx.key, 0};
        startCmdRef = &startCmd;

        /* writev XADD */
        int cmdLen = snprintf(cmd, sizeof(cmd), "*%" PRIu64 "\r\n$4\r\nXADD", 3 + (itemsLeft + 1) * 2);
        IOV_STRING(&iov[iovs++], cmd, cmdLen);
        IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        int idLen = snprintf(idStr, sizeof(idStr), "%" PRIu64 "-%" PRIu64,id->ms,id->seq);
        IOV_LENGTH(&iov[iovs++], idLen, idLenStr);
        IOV_STRING(&iov[iovs++], idStr, idLen);

        ++ctx->streamCtx.xaddStartEndCounter;
    }

    IOV_LENGTH(&iov[iovs++], fieldLen, fieldLenStr);
    IOV_STRING(&iov[iovs++], field, fieldLen);
    IOV_LENGTH(&iov[iovs++], valLen, valLenStr);
    IOV_STRING(&iov[iovs++], val, valLen);

    /* if end of variadic command */
    if (!itemsLeft) {
        IOV_CONST(&iov[iovs++], "\r\n");
        endCmd = 1;
        ++ctx->streamCtx.xaddStartEndCounter;
    }

    return writevWrap( (RdbxToResp *) userData, iov, iovs, startCmdRef, endCmd);
}

/* Emit the XGROUP CREATE in order to create the group. */
static RdbRes toRespStreamNewCGroup(RdbParser *p, void *userData, RdbBulk grpName, RdbStreamGroupMeta *meta) {
    struct iovec iov[16];
    int iovs = 0;
    RdbxToResp *ctx = userData;
    char keyLenStr[32], gNameLenStr[32], idStr[100], idLenStr[32], entriesReadStr[32], entriesReadLenStr[32];

    /* (re)allocate mem to keep group name */
    RDB_bulkCopyFree(p, ctx->streamCtx.grpName);
    ctx->streamCtx.grpNameLen = RDB_bulkLen(p, grpName);
    if(!(ctx->streamCtx.grpName = RDB_bulkClone(p, grpName)))
        return RDB_ERR_FAIL_ALLOC;

    /* (re)allocate rax tree for group pel */
    if(ctx->streamCtx.groupPel)
        deletePendingEntriesList(p, &ctx->streamCtx.groupPel);
    if(!(ctx->streamCtx.groupPel = raxNew()))
        return RDB_ERR_FAIL_ALLOC;

    int idLen = snprintf(idStr, sizeof(idStr), "%" PRIu64 "-%" PRIu64,meta->lastId.ms,meta->lastId.seq);

    RdbxRespWriterStartCmd startCmd = { "XGROUP", ctx->keyCtx.key, 0};

    /* writev XGROUP */
    if ( (meta->entriesRead>=0) && (ctx->targetRedisVerVal >= VER_VAL(7, 0))) {
        /* XGROUP CREATE */
        IOV_CONST(&iov[iovs++], "*7\r\n$6\r\nXGROUP\r\n$6\r\nCREATE");
        /* key */
        IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        /* group name */
        IOV_LENGTH(&iov[iovs++], ctx->streamCtx.grpNameLen, gNameLenStr);
        IOV_STRING(&iov[iovs++], ctx->streamCtx.grpName, ctx->streamCtx.grpNameLen);
        /* last id */
        IOV_LENGTH(&iov[iovs++], idLen, idLenStr);
        IOV_STRING(&iov[iovs++], idStr, idLen);
        /* entries read */
        IOV_CONST(&iov[iovs++], "\r\n$11\r\nENTRIESREAD");
        IOV_LEN_AND_VAL(&iov[iovs], meta->entriesRead, entriesReadLenStr, entriesReadStr);
        iovs += 2;
    } else {
        /* XGROUP CREATE */
        IOV_CONST(&iov[iovs++], "*5\r\n$6\r\nXGROUP\r\n$6\r\nCREATE");
        /* key */
        IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        /* group name */
        IOV_LENGTH(&iov[iovs++], ctx->streamCtx.grpNameLen, gNameLenStr);
        IOV_STRING(&iov[iovs++], ctx->streamCtx.grpName, ctx->streamCtx.grpNameLen);
        /* last id */
        IOV_LENGTH(&iov[iovs++], idLen, idLenStr);
        IOV_STRING(&iov[iovs++], idStr, idLen);
        IOV_CONST(&iov[iovs++], "\r\n");
    }
    return writevWrap(ctx, iov, iovs, &startCmd, 1);
}

static RdbRes toRespStreamCGroupPendingEntry(RdbParser *p, void *userData, RdbStreamPendingEntry *pendingEntry) {
    RdbxToResp *ctx = userData;
    RdbStreamPendingEntry *pe;

    /* Make a copy pending entry */
    if ((pe = RDB_alloc(p, sizeof(RdbStreamPendingEntry))) == NULL)
        return RDB_ERR_FAIL_ALLOC;

    memcpy(pe, pendingEntry, sizeof(RdbStreamPendingEntry));

    if (!raxTryInsert(ctx->streamCtx.groupPel, (unsigned char *) &(pe->id), sizeof(pe->id), pe, NULL))
        return (RdbRes) RDBX_ERR_STREAM_DUPLICATE_PEL;

    return RDB_OK;
}

static RdbRes toRespStreamNewConsumer(RdbParser *p, void *userData, RdbBulk consName, RdbStreamConsumerMeta *meta) {
    UNUSED(meta);
    RdbxToResp *ctx = userData;

    /* (re)allocate mem to keep consumer name for potential XCLAIM commands */
    RDB_bulkCopyFree(p, ctx->streamCtx.consName);

    ctx->streamCtx.consNameLen = RDB_bulkLen(p, consName);
    if(!(ctx->streamCtx.consName = RDB_bulkClone(p, consName)))
        return RDB_ERR_FAIL_ALLOC;

    return RDB_OK;
}

/* Callback to handle a pending entry within a consumer 
 * 
 * Note that for a given consumer, if it doesn't have any pending entries, then 
 * this callback will not be called at all and the consumer will not be created.
 * This is intentional since consumers without pending entries are not needed.
 * This behavior is different from the `supportRestore` flow, which preserves ALL 
 * consumers blindly, including those without pending entries.
 */
static RdbRes toRespStreamConsumerPendingEntry(RdbParser *p, void *userData, RdbStreamID *streamId) {
    RdbStreamPendingEntry *pe;
    char cmdTrailer[256], idStr[100], keyLenStr[32], gNameLenStr[32], cNameLenStr[32], sentTime[32], sentCount[32];
    struct iovec iov[16];
    int iovs = 0;
    RdbxToResp *ctx = userData;

    if ((pe = raxFind(ctx->streamCtx.groupPel, (unsigned char *)streamId, sizeof(*streamId))) == raxNotFound) {
        RDB_reportError(p, (RdbRes) RDBX_ERR_STREAM_INTEG_CHECK,
                        "toRespStreamConsumerPendingEntry(): Cannot find consumer pending entry in group PEL");
        return (RdbRes) RDBX_ERR_STREAM_INTEG_CHECK;
    }

    RdbxRespWriterStartCmd startCmd = {"XCLAIM", ctx->keyCtx.key, 0};

    /* writev XCLAIM */
    IOV_CONST(&iov[iovs++], "*12\r\n$6\r\nXCLAIM");
    /* key */
    IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* group name */
    IOV_LENGTH(&iov[iovs++], ctx->streamCtx.grpNameLen, gNameLenStr);
    IOV_STRING(&iov[iovs++], ctx->streamCtx.grpName, ctx->streamCtx.grpNameLen);

    /* consumer name */
    IOV_LENGTH(&iov[iovs++], ctx->streamCtx.consNameLen, cNameLenStr);
    IOV_STRING(&iov[iovs++], ctx->streamCtx.consName, ctx->streamCtx.consNameLen);
    /* trailer of the command */
    int idLen = snprintf(idStr, sizeof(idStr), "%" PRIu64 "-%" PRIu64,streamId->ms, streamId->seq);
    int sentTimeLen = ll2string(sentTime, sizeof(sentTime), pe->deliveryTime);
    int sentCountLen = ll2string(sentCount, sizeof(sentCount), pe->deliveryCount);
    int cmdTrailerLen = snprintf(cmdTrailer, sizeof(cmdTrailer),
                                "\r\n$1\r\n0\r\n$%d\r\n%s\r\n$4\r\nTIME\r\n$%d\r\n%s\r\n$10\r\nRETRYCOUNT\r\n$%d\r\n%s\r\n$6\r\nJUSTID\r\n$5\r\nFORCE\r\n",
                                idLen, idStr, sentTimeLen, sentTime, sentCountLen, sentCount);
    /* max: 2 + 2 + 1 + 3 + 21*2+1 + 2 + 4 + 3 + 21 + 2 + 10 + 3 +21 +2 + 6 + 2 +5 + 2*16 */
    IOV_STRING(&iov[iovs++], cmdTrailer, cmdTrailerLen);
    return writevWrap(ctx, iov, iovs, &startCmd, 1);
}

/* Flush the accumulated XNACK batch as one
 *   XNACK <key> <group> FAIL IDS <n> <id1>..<idN> RETRYCOUNT <dc> FORCE
 * command. Token count is 6 (XNACK + key + group + FAIL + IDS + N) +
 * N (IDs) + 3 (RETRYCOUNT + dc + FORCE) = N+9, matching the AOF emission at
 * redis2/src/aof.c:rioWriteStreamNackedEntries. No-op when batch is empty. */
static RdbRes flushNackBatch(RdbxToResp *ctx) {
    if (ctx->streamCtx.nackBatch.count == 0)
        return RDB_OK;

    char cmdHdr[64], keyLenStr[32], gNameLenStr[32], numIdsLenStr[32], numIdsStr[32];
    char dcLenStr[32], dcStr[32];
    char idLenStr[XNACK_BATCH_MAX][32], idStr[XNACK_BATCH_MAX][100];
    int idLen[XNACK_BATCH_MAX];
    /* 8 header iovs (cmdHdr, keyLen, key, grpLen, grp, FAIL+IDS, nLen, n)
     * + 2 per id + 4 trailer iovs (RETRYCOUNT, dcLen, dc, FORCE) */
    struct iovec iov[8 + XNACK_BATCH_MAX*2 + 4];
    int iovs = 0;

    int n = ctx->streamCtx.nackBatch.count;
    int cmdHdrLen = snprintf(cmdHdr, sizeof(cmdHdr), "*%d\r\n$5\r\nXNACK", n + 9);
    IOV_STRING(&iov[iovs++], cmdHdr, cmdHdrLen);
    /* key */
    IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* group name */
    IOV_LENGTH(&iov[iovs++], ctx->streamCtx.grpNameLen, gNameLenStr);
    IOV_STRING(&iov[iovs++], ctx->streamCtx.grpName, ctx->streamCtx.grpNameLen);
    /* FAIL + IDS + numids */
    IOV_CONST(&iov[iovs++], "\r\n$4\r\nFAIL\r\n$3\r\nIDS");
    int numIdsValLen = ll2string(numIdsStr, sizeof(numIdsStr), n);
    IOV_LENGTH(&iov[iovs++], numIdsValLen, numIdsLenStr);
    IOV_STRING(&iov[iovs++], numIdsStr, numIdsValLen);
    /* ids */
    for (int i = 0; i < n; i++) {
        idLen[i] = snprintf(idStr[i], sizeof(idStr[i]), "%" PRIu64 "-%" PRIu64,
                            ctx->streamCtx.nackBatch.ids[i].ms,
                            ctx->streamCtx.nackBatch.ids[i].seq);
        IOV_LENGTH(&iov[iovs++], idLen[i], idLenStr[i]);
        IOV_STRING(&iov[iovs++], idStr[i], idLen[i]);
    }
    /* RETRYCOUNT + dc + FORCE */
    IOV_CONST(&iov[iovs++], "\r\n$10\r\nRETRYCOUNT");
    int dcValLen = ll2string(dcStr, sizeof(dcStr),
                             (long long) ctx->streamCtx.nackBatch.deliveryCount);
    IOV_LENGTH(&iov[iovs++], dcValLen, dcLenStr);
    IOV_STRING(&iov[iovs++], dcStr, dcValLen);
    IOV_CONST(&iov[iovs++], "\r\n$5\r\nFORCE\r\n");

    RdbxRespWriterStartCmd startCmd = {"XNACK", ctx->keyCtx.key, 0};
    ctx->streamCtx.nackBatch.count = 0;
    return writevWrap(ctx, iov, iovs, &startCmd, 1);
}

/* v14: emit XNACK FORCE batch for the per-CG NACK zone (unowned PEL entries).
 * Silently dropped on targets < 8.8 (NACK metadata is informational; the stream
 * still replays via XADD/XGROUP/XCLAIM for owned PEL entries). Consecutive IDs
 * with the same delivery_count are batched into a single XNACK command, matching
 * the AOF rewrite behavior at redis2/src/aof.c:2387-2422. */
static RdbRes toRespStreamNackZoneEntry(RdbParser *p, void *userData, RdbStreamID *id, int64_t itemsLeft) {
    RdbxToResp *ctx = userData;
    RdbStreamPendingEntry *pe;

    if (ctx->targetRedisVerVal < VER_VAL(8, 8)) /* XNACK landed in 8.8 */
        return RDB_OK;

    pe = raxFind(ctx->streamCtx.groupPel, (unsigned char *) id, sizeof(*id));
    if (pe == raxNotFound) {
        RDB_reportError(p, (RdbRes) RDBX_ERR_STREAM_INTEG_CHECK,
                        "toRespStreamNackZoneEntry(): NACK-zone ID not in group PEL");
        return (RdbRes) RDBX_ERR_STREAM_INTEG_CHECK;
    }

    /* Start new batch / flush on delivery_count change. */
    if (ctx->streamCtx.nackBatch.count == 0) {
        ctx->streamCtx.nackBatch.deliveryCount = pe->deliveryCount;
    } else if (pe->deliveryCount != ctx->streamCtx.nackBatch.deliveryCount) {
        IF_NOT_OK_RETURN(flushNackBatch(ctx));
        ctx->streamCtx.nackBatch.deliveryCount = pe->deliveryCount;
    }

    ctx->streamCtx.nackBatch.ids[ctx->streamCtx.nackBatch.count++] = *id;

    /* Flush when batch reaches AOF_REWRITE_ITEMS_PER_CMD or this is the last */
    if (ctx->streamCtx.nackBatch.count == XNACK_BATCH_MAX || itemsLeft == 0)
        return flushNackBatch(ctx);

    return RDB_OK;
}

/* Emit XCFGSET command to configure IDMP settings for the stream.
 * XCFGSET key IDMP-DURATION duration IDMP-MAXSIZE maxsize */
static RdbRes toRespStreamIdmpMeta(RdbParser *p, void *userData, RdbStreamIdmpMeta *meta) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    
    if (ctx->targetRedisVerVal < VER_VAL(8, 6)) /* Supported starting Redis 8.6+ */
        return RDB_OK;

    struct iovec iov[12];
    char keyLenStr[32], durationLenStr[32], durationStr[32], maxsizeLenStr[32], maxsizeStr[32];

    RdbxRespWriterStartCmd startCmd = {"XCFGSET", ctx->keyCtx.key, 0};

    /* XCFGSET key IDMP-DURATION duration IDMP-MAXSIZE maxsize */
    IOV_CONST(&iov[0], "*6\r\n$7\r\nXCFGSET");
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    IOV_CONST(&iov[3], "\r\n$13\r\nIDMP-DURATION");
    IOV_LEN_AND_VAL(&iov[4], meta->duration, durationLenStr, durationStr);
    IOV_CONST(&iov[6], "$12\r\nIDMP-MAXSIZE");
    IOV_LEN_AND_VAL(&iov[7], meta->maxEntries, maxsizeLenStr, maxsizeStr);
    return writevWrap(ctx, iov, 9, &startCmd, 1);
}

/* Store the producer ID for use in subsequent XIDMPRECORD commands */
static RdbRes toRespStreamIdmpProducer(RdbParser *p, void *userData, RdbStreamIdmpProducer *producer) {
    RdbxToResp *ctx = userData;

    if (ctx->targetRedisVerVal < VER_VAL(8, 6)) /* Supported starting Redis 8.6+ */
        return RDB_OK;

    /* Free previous producer ID if any */
    RDB_bulkCopyFree(p, ctx->streamCtx.idmpPid);

    /* Store the producer ID for use in handleStreamIdmpEntry */
    ctx->streamCtx.idmpPid = RDB_bulkClone(p, producer->pid);
    ctx->streamCtx.idmpPidLen = RDB_bulkLen(p, producer->pid);

    return RDB_OK;
}

/* Emit XIDMPRECORD command to record an IDMP entry.
 * XIDMPRECORD key pid iid stream-id */
static RdbRes toRespStreamIdmpEntry(RdbParser *p, void *userData, RdbStreamIdmpEntry *entry) {
    RdbxToResp *ctx = userData;

    if (ctx->targetRedisVerVal < VER_VAL(8, 6)) /* Supported starting Redis 8.6+ */
        return RDB_OK;

    struct iovec iov[12];
    char keyLenStr[32], pidLenStr[32], iidLenStr[32], streamIdStr[64], streamIdLenStr[32];
    int iidLen = RDB_bulkLen(p, entry->iid);

    RdbxRespWriterStartCmd startCmd = {"XIDMPRECORD", ctx->keyCtx.key, 0};

    /* Format stream ID as "ms-seq" */
    int streamIdLen = snprintf(streamIdStr, sizeof(streamIdStr), "%" PRIu64 "-%" PRIu64,
                               entry->streamId.ms, entry->streamId.seq);

    /* XIDMPRECORD key pid iid stream-id */
    IOV_CONST(&iov[0], "*5\r\n$11\r\nXIDMPRECORD");
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    IOV_LENGTH(&iov[3], ctx->streamCtx.idmpPidLen, pidLenStr);
    IOV_STRING(&iov[4], ctx->streamCtx.idmpPid, ctx->streamCtx.idmpPidLen);
    IOV_LENGTH(&iov[5], iidLen, iidLenStr);
    IOV_STRING(&iov[6], entry->iid, iidLen);
    IOV_LENGTH(&iov[7], streamIdLen, streamIdLenStr);
    IOV_STRING(&iov[8], streamIdStr, streamIdLen);
    IOV_CONST(&iov[9], "\r\n");
    return writevWrap(ctx, iov, 10, &startCmd, 1);
}

/*** v14 array (RDB_TYPE_ARRAY) ***/

/* Initialize array state. ARMSET batches are built by toRespArrayElement,
 * which emits ARSEEK (if insertIdx != NONE) after the final batch.
 * No version guard — best-effort; unsupported targets (< 8.8) fail naturally. */
static RdbRes toRespArrayMetadata(RdbParser *p, void *userData, uint64_t count, uint64_t insertIdx) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    ctx->arrayCtx.insertIdx = insertIdx;
    ctx->arrayCtx.elementsLeft = count;
    ctx->arrayCtx.batchCount = 0;
    return RDB_OK;
}

/* Batch one (idx, value) pair into the ARMSET payload. Value bytes are copied
 * because the underlying RdbBulk is only stable until the next callback.
 * Small-string optimization (SSO): values ≤ ARMSET_SSO_SIZE bytes use inline
 * vcache storage, avoiding heap allocation. Common for INT/FLOAT tags
 * (pre-stringified by the parser, typically < 21 bytes). Larger values fall
 * back to heap allocation.
 * Flush is triggered either when the batch is full OR when this is the last
 * element in the array (elementsLeft reaches 0), avoiding unnecessary end-of-key flush. */
static RdbRes toRespArrayElement(RdbParser *p, void *userData, uint64_t idx, RdbBulk value) {
    RdbxToResp *ctx = userData;
    size_t valLen = RDB_bulkLen(p, value);
    int i = ctx->arrayCtx.batchCount;   /* commit only after alloc succeeds */

    if (valLen <= ARMSET_SSO_SIZE) {
        /* Small value: copy directly into inline vcache */
        memcpy(ctx->arrayCtx.batch[i].val.vcache, value, valLen);
    } else {
        /* Large value: heap-allocate */
        char *valCopy = RDB_alloc(p, valLen);
        if (valCopy == NULL)
            return RDB_ERR_FAIL_ALLOC;
        memcpy(valCopy, value, valLen);
        ctx->arrayCtx.batch[i].val.heap = valCopy;
    }

    /* Commit the slot — both val and valLen are valid for this entry. */
    ctx->arrayCtx.batch[i].idx = idx;
    ctx->arrayCtx.batch[i].valLen = valLen;
    ctx->arrayCtx.batchCount++;
    ctx->arrayCtx.elementsLeft--;

    /* Flush when batch is full OR when this is the last element */
    if (ctx->arrayCtx.batchCount == ARMSET_BATCH_MAX || ctx->arrayCtx.elementsLeft == 0) {
        /* Emit ARMSET <key> <idx1> <val1> ... <idxN> <valN> command.
         * Token count is 2 (ARMSET + key) + 2N (pairs) = 2N+2. */
        int cnt = ctx->arrayCtx.batchCount;
        char cmdHdr[64], keyLenStr[32];
        char idxLenStr[ARMSET_BATCH_MAX][32], idxStr[ARMSET_BATCH_MAX][32];
        char valLenStr[ARMSET_BATCH_MAX][32];
        int  idxStrLen[ARMSET_BATCH_MAX];
        /* 3 header iovs (cmdHdr, keyLen, key) + 4 per pair (idxLen, idx, valLen, val) */
        struct iovec iov[3 + ARMSET_BATCH_MAX * 4 + 1];
        int iovs = 0;

        int cmdHdrLen = snprintf(cmdHdr, sizeof(cmdHdr), "*%d\r\n$6\r\nARMSET", 2 + cnt * 2);
        IOV_STRING(&iov[iovs++], cmdHdr, cmdHdrLen);
        /* key */
        IOV_LENGTH(&iov[iovs++], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[iovs++], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        /* (idx, val) pairs */
        for (int j = 0; j < cnt; j++) {
            /* idx is unsigned, so PRIu64 is correct */
            idxStrLen[j] = snprintf(idxStr[j], sizeof(idxStr[j]), "%" PRIu64, ctx->arrayCtx.batch[j].idx);
            IOV_LENGTH(&iov[iovs++], idxStrLen[j], idxLenStr[j]);
            IOV_STRING(&iov[iovs++], idxStr[j], idxStrLen[j]);
            IOV_LENGTH(&iov[iovs++], ctx->arrayCtx.batch[j].valLen, valLenStr[j]);
            /* Point to vcache for small values, heap for large */
            const char *valPtr = (ctx->arrayCtx.batch[j].valLen <= ARMSET_SSO_SIZE)
                                 ? ctx->arrayCtx.batch[j].val.vcache
                                 : ctx->arrayCtx.batch[j].val.heap;
            IOV_STRING(&iov[iovs++], valPtr, ctx->arrayCtx.batch[j].valLen);
        }
        IOV_CONST(&iov[iovs++], "\r\n");

        RdbxRespWriterStartCmd startCmd = {"ARMSET", ctx->keyCtx.key, 0};
        IF_NOT_OK_RETURN(writevWrap(ctx, iov, iovs, &startCmd, 1));

        /* Free heap-allocated values *after* writev (pointers are referenced by iov). */
        for (int j = 0; j < cnt; j++) {
            if (ctx->arrayCtx.batch[j].valLen > ARMSET_SSO_SIZE)
                RDB_free(p, ctx->arrayCtx.batch[j].val.heap);
        }
        ctx->arrayCtx.batchCount = 0;

        /* If this was the last element, emit ARSEEK immediately after the final ARMSET */
        if (ctx->arrayCtx.elementsLeft == 0)
            IF_NOT_OK_RETURN(emitArseekIfNeeded(ctx));
    }
    return RDB_OK;
}

/* Emit ARSEEK <key> <arseekArg> for the stashed insert_idx, if any. Per
 * arseekCommand() in redis2/src/t_array.c, ARSEEK sets insert_idx = arg - 1;
 * ARSEEK 0 clears the cursor to AR_INSERT_IDX_NONE. So to restore a stored
 * insert_idx of v we send arg = v + 1; the largest legal stored value
 * (UINT64_MAX - 1) is reached by arg = UINT64_MAX. The +1 happens to also
 * map "0 stored" to "ARSEEK 1" — but we won't reach this path with NONE
 * because the caller already guarded on insertIdx != RDB_ARRAY_INSERT_IDX_NONE. */
static RdbRes emitArseekIfNeeded(RdbxToResp *ctx) {
    if (ctx->arrayCtx.insertIdx == RDB_ARRAY_INSERT_IDX_NONE)
        return RDB_OK;

    uint64_t arg = ctx->arrayCtx.insertIdx + 1; /* wraps UINT64_MAX-1 → UINT64_MAX correctly */
    char keyLenStr[32], argLenStr[32], argStr[32];
    struct iovec iov[6];

    IOV_CONST(&iov[0], "*3\r\n$6\r\nARSEEK");
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    /* PRIu64 for uint64_t; IOV_LEN_AND_VAL uses signed */
    int argLen = snprintf(argStr, sizeof(argStr), "%" PRIu64, arg);
    IOV_LENGTH(&iov[3], argLen, argLenStr);
    IOV_STRING(&iov[4], argStr, argLen);
    IOV_CONST(&iov[5], "\r\n");

    RdbxRespWriterStartCmd startCmd = {"ARSEEK", ctx->keyCtx.key, 0};
    return writevWrap(ctx, iov, 6, &startCmd, 1);
}

/*** v16 Roaring bitmap (RDB_TYPE_BITMAP) ***/

/* Emit SETRANGE <key> <offset> <val> */
static RdbRes writeSetRange(RdbxToResp *ctx, uint64_t offset, const char *val, size_t valLen) {
    char keyLenStr[32], offsetLenStr[32], offsetStr[32], valLenStr[32];
    struct iovec iov[8];

    RdbxRespWriterStartCmd startCmd = {"SETRANGE", ctx->keyCtx.key, 0};

    IOV_CONST(&iov[0], "*4\r\n$8\r\nSETRANGE");
    IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
    IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
    int offsetLen = snprintf(offsetStr, sizeof(offsetStr), "%" PRIu64, offset);
    IOV_LENGTH(&iov[3], offsetLen, offsetLenStr);
    IOV_STRING(&iov[4], offsetStr, offsetLen);
    IOV_LENGTH(&iov[5], valLen, valLenStr);
    IOV_STRING(&iov[6], val, valLen);
    IOV_CONST(&iov[7], "\r\n");
    return writevWrap(ctx, iov, 8, &startCmd, 1);
}

/* Create the string at its logical length, all zeros, by writing its last byte.
 * Doing it ahead of the chunks lets the target allocate the string once rather
 * than grow it on every chunk that follows. It also covers the trailing zero
 * bytes, which hold no set bit, so no chunk reaches them, yet they are
 * observable through bitmap commands. */
static RdbRes writeBitmapLength(RdbxToResp *ctx, uint64_t byteLen) {
    if (byteLen == 0) {
        /* SETRANGE of an empty value doesn't create the key */
        char keyLenStr[32];
        struct iovec iov[4];
        RdbxRespWriterStartCmd startCmd = {"SET", ctx->keyCtx.key, 0};
        IOV_CONST(&iov[0], "*3\r\n$3\r\nSET");
        IOV_LENGTH(&iov[1], ctx->keyCtx.keyLen, keyLenStr);
        IOV_STRING(&iov[2], ctx->keyCtx.key, ctx->keyCtx.keyLen);
        IOV_CONST(&iov[3], "\r\n$0\r\n\r\n");
        return writevWrap(ctx, iov, 4, &startCmd, 1);
    }
    return writeSetRange(ctx, byteLen - 1, "\0", 1);
}

/* Reached if the target is older than 8.12 (see resolveSupportRestore()) and doesn't
 * know Roaring bitmaps, or if the RESTORE payload of the bitmap exceeds the max size
 * (see onKeySizeExceeded()). Then the bitmap is written as a plain string:
 * a SETRANGE that sets its length, then one SETRANGE per chunk. Neither side
 * builds the full string in one piece, but the target ends up holding all of
 * its logical length, which for a sparse bitmap can be far more than what it
 * takes in the RDB. Hence the size limit. */
static RdbRes toRespBitmapMetadata(RdbParser *p, void *userData, uint64_t byteLen, uint64_t numChunks) {
    UNUSED(numChunks);
    RdbxToResp *ctx = userData;
    uint64_t maxSize = ctx->conf.maxBitmapSize ? ctx->conf.maxBitmapSize : BITMAP_MAX_SIZE_DEFAULT;

    if (byteLen > maxSize) {
        RDB_reportError(p, (RdbRes) RDBX_ERR_RESP_BITMAP_TOO_LARGE,
                        "Cannot load bitmap key as a Roaring bitmap (target Redis version older than 8.12, "
                        "or RESTORE payload too large). It can only be converted to a plain string of "
                        "%" PRIu64 " bytes, which exceeds the configured "
                        "max bitmap size (%" PRIu64 " bytes)", byteLen, maxSize);
        return (RdbRes) RDBX_ERR_RESP_BITMAP_TOO_LARGE;
    }

    /* The bitmap becomes a plain string, and as such it must replace a key that
     * already exists, same as SET does, whereas SETRANGE writes into it. So
     * delete the key first, whether or not del-key-before-write is configured
     * (toRespNewKey() leaves it to here). A bitmap of zero length is written by
     * SET, which needs no DEL. */
    if (byteLen != 0)
        IF_NOT_OK_RETURN(writeDelKey(ctx));

    return writeBitmapLength(ctx, byteLen);
}

static RdbRes toRespBitmapChunk(RdbParser *p, void *userData, uint64_t offset, RdbBulk chunk) {
    RdbxToResp *ctx = userData;

    /* The string is already at its full length (see writeBitmapLength()) */
    return writeSetRange(ctx, offset, chunk, RDB_bulkLen(p, chunk));
}

/*** Handling raw (RESTORE) ***/
/* Callback on start of serializing module aux data (alternative to toRespRestoreBegin).
 * Following this call, one or more calls will be made to toRespRestoreFrag() to
 * stream fragments of the serialized data. And at the end toRespRestoreFragEnd()
 * will be called */
static RdbRes toRespRestoreBeginModuleAux(RdbParser *p, void *userData, RdbBulk name, int encver, int when, size_t rawSize) {
    char encstr[10];
    UNUSED(p);

    /* reset restoreCtx */
    RdbxToResp *ctx = userData;
    ctx->restoreCtx.restoreSize = rawSize;
    ctx->restoreCtx.sentFirstFrag = 0;
    ctx->restoreCtx.isModuleAux = 1;
    ctx->restoreCtx.crc = 0;

    /* if target doesn't support module-aux, then skip it */
    if (!ctx->conf.supportRestoreModuleAux)
        return RDB_OK;

    /* Build the cmd instead of keeping the values and build it later */
    size_t enclen = snprintf(encstr, sizeof(encstr), "%d", encver);
    const char* whenstr = (when==_REDISMODULE_AUX_BEFORE_RDB) ? "before" :"after";
    ctx->restoreCtx.moduleAux.cmdlen = snprintf(ctx->restoreCtx.moduleAux.cmdPrefix,
                                                sizeof(ctx->restoreCtx.moduleAux.cmdPrefix),
                                                "*5\r\n$13\r\nRESTOREMODAUX\r\n$%zu\r\n%s\r\n$%zu\r\n%s\r\n$%zu\r\n%s",
                                                strlen(name), name, enclen, encstr, strlen(whenstr), whenstr);
    return RDB_OK;
}

/* Callback as soon as the raw size of current key (not yet entirely read) exceeds
 * RDB_setMaxRawSize() (see resolveSupportRestore()). The RESTORE payload (value + 10
 * bytes of version & CRC) is then at least `sizeSoFar + 10` bytes. Nothing was written
 * yet for this key.
 *
 * If the parser hands the key over (`canRehandle`) then fall back to data-level commands
 * (as without RESTORE) for this key only: the parser replays the key's bytes to DATA-level
 * handlers (this ctx) and won't call toRespRestoreFrag/FragEnd. Otherwise (module key,
 * string, or key with attached key metadata that would be lost) fail. */
static RdbRes onKeySizeExceeded(RdbParser *p, void *userData, size_t sizeSoFar, int canRehandle) {
    RdbxToResp *ctx = userData;

    /* Key was filtered out. This handler didn't get it */
    if (ctx->keyCtx.key == NULL)
        return RDB_OK;

    char keyBuf[9]; /* key is printed as hash if RDB_hideKeysInLog() */
    char *key = __RDB_key(p, ctx->keyCtx.key, keyBuf);

    if (canRehandle) {
        RDB_log(p, RDB_LOG_WRN, "Key `%s`: RESTORE payload size (at least %zu bytes) exceeds the limit. "
                "Falling back to data-type commands.", key, sizeSoFar + 10);

        /* RESTORE-REPLACE was meant to clear the key. Now it needs explicit DEL. (A
         * bitmap, which becomes a plain string, deletes the key by itself. See
         * toRespBitmapMetadata()) */
        if (ctx->keyCtx.delBeforeWrite == DEL_KEY_BEFORE_BY_RESTORE_REPLACE &&
            ctx->keyCtx.info.opcode != _RDB_TYPE_BITMAP)
            return writeDelKey(ctx);
        return RDB_OK;
    }

    RDB_reportError(p, (RdbRes) RDBX_ERR_RESP_RESTORE_TOO_LARGE,
                    "Key `%s`: RESTORE payload size (at least %zu bytes) exceeds the limit. "
                    "This key (%s) cannot be loaded by data-type commands. Raise the limit "
                    "(--max-restore-size) if the target allows it (proto-max-bulk-len).",
                    key, sizeSoFar + 10,
                    (ctx->keyCtx.info.numMeta > 0) ? "has attached key-metadata (RDB v13+) that would be lost" :
                    (ctx->keyCtx.info.dataType == RDB_DATA_TYPE_MODULE) ? "module data" :
                    (ctx->keyCtx.info.dataType == RDB_DATA_TYPE_STRING) ? "string" : "not handed over");
    return (RdbRes) RDBX_ERR_RESP_RESTORE_TOO_LARGE;
}

/* Callback on start of serializing value of a key. Following this call, one
 * or more calls will be made to toRespRestoreFrag() to stream fragments of the
 * serialized data. And at the end toRespRestoreFragEnd() will be called */
static RdbRes toRespRestoreBegin(RdbParser *p, void *userData, size_t size) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    /* reset restoreCtx */
    ctx->restoreCtx.restoreSize = size;
    ctx->restoreCtx.sentFirstFrag = 0;
    ctx->restoreCtx.isModuleAux = 0;
    ctx->restoreCtx.crc = 0;
    return RDB_OK;
}

/* Callback for fragments of a serialized value associated with a new key or module
 * auxiliary data. This callback is invoked after toRespRestoreBegin() or
 * toRespRestoreBeginModuleAux(), and it may be called multiple times until the
 * serialization is complete. Finally, toRespRestoreFragEnd() will be called to signal
 * the registered handlers for the completion of the operation. */
static RdbRes toRespRestoreFrag(RdbParser *p, void *userData, RdbBulk frag) {
    UNUSED(p);
    RdbxToResp *ctx = userData;
    struct iovec iov[10];
    int iovs = 0;

    /* if processing module-aux but target doesn't support, then skip it */
    if ((ctx->restoreCtx.isModuleAux) && (!ctx->conf.supportRestoreModuleAux))
        return RDB_OK;

    size_t fragLen = RDB_bulkLen(p, frag);
    ctx->restoreCtx.crc = crc64(ctx->restoreCtx.crc, (unsigned char *) frag , fragLen);

    /* if first frag, handled differently */
    if (likely(!(ctx->restoreCtx.sentFirstFrag))) {
        ctx->restoreCtx.sentFirstFrag = 1;
        if (ctx->restoreCtx.isModuleAux)
            return sendFirstRestoreFragModuleAux(ctx, frag, fragLen);
        else
            return sendFirstRestoreFrag(ctx, frag, fragLen);
    }

    IOV_STRING(&iov[iovs++], frag, fragLen);
    return writevWrap(ctx, iov, iovs, NULL, 0);
}

/* This call will be followed one or more calls to toRespRestoreFrag() which indicates
 * for completion of streaming of fragments of serialized value of a new key or
 * module-aux data. */
static RdbRes toRespRestoreFragEnd(RdbParser *p, void *userData) {
    UNUSED(p);
    char cmd[1024]; /* degenerate usage of iov. All copied strings are small */
    RdbxToResp *ctx = userData;
    uint64_t *crc = &(ctx->restoreCtx.crc);

    /* if processing module-aux but target doesn't support, then skip it */
    if ((ctx->restoreCtx.isModuleAux) && (!ctx->conf.supportRestoreModuleAux))
        return RDB_OK;

    /* Add RDB version 2 bytes. If it is module  */

    if (ctx->restoreCtx.isModuleAux ||
        unlikely(ctx->keyCtx.info.opcode == _RDB_TYPE_MODULE_2) ||
        unlikely(ctx->keyCtx.info.opcode == _RDB_TYPE_BITMAP)) {
        /* Module object cannot forwarded to destination as a set of Redis commands.
         * (Function resolveSupportRestore() enforced the parser to use RESTORE in case
         * of modules) In order to avoid failure on downgrade when using RESTORE
         * command, we are using the target rdb version for it. Same goes for a
         * Roaring bitmap, which is RESTOREd to any target that knows the type. */
        int rdbVer = (ctx->srcRdbVer > ctx->dstRdbVer) ? ctx->dstRdbVer : ctx->srcRdbVer;
        cmd[0] = rdbVer & 0xff;
        cmd[1] = (rdbVer >> 8) & 0xff;
    } else {
        cmd[0] = ctx->srcRdbVer & 0xff;
        cmd[1] = (ctx->srcRdbVer >> 8) & 0xff;
    }

    /* Add CRC64 8 bytes */
    *crc = crc64(*crc, (unsigned char *) cmd, 2);
    memrev64ifbe(crc);
    memcpy(cmd + 2, crc, 8);

    int len = 10;

    /* if processing module-aux then we are done (no REPLACE, ABSTTL, IDLETIME or FREQ) */
    if (ctx->restoreCtx.isModuleAux) {
        len += snprintf(cmd+len, sizeof(cmd)-len, "\r\n");
        struct iovec iov = {cmd, len};
        return writevWrap(ctx, &iov, 1, NULL, 1);
    }

    /* Add REPLACE if needed */
    if (ctx->keyCtx.delBeforeWrite == DEL_KEY_BEFORE_BY_RESTORE_REPLACE)
        len += snprintf(cmd+len, sizeof(cmd)-len, "\r\n$7\r\nREPLACE\r\n");
    else
        len += snprintf(cmd+len, sizeof(cmd)-len, "\r\n");

    /* This logic must be exactly the same as in toRespRestoreFrag() */
    if (likely(ctx->targetRedisVerVal >= VER_VAL(5, 0))) {

        /* Add ABSTTL */
        if (ctx->keyCtx.info.expiretime != -1) {
            len += snprintf(cmd+len, sizeof(cmd)-len, "$6\r\nABSTTL\r\n");
            ctx->keyCtx.info.expiretime = -1; /* take care reset before reach toRespEndKey() */
        }

        /* Add IDLETIME or FREQ if needed */
        if (ctx->keyCtx.info.lruIdle != -1) {
            char buf[128];
            int l = snprintf(buf, sizeof(buf), "%lld", ctx->keyCtx.info.lruIdle);
            len += snprintf(cmd+len, sizeof(cmd)-len, "$8\r\nIDLETIME\r\n$%d\r\n%s\r\n", l, buf);
        } else if (ctx->keyCtx.info.lfuFreq != -1) {
            char buf[128];
            int l = snprintf(buf, sizeof(buf), "%d", ctx->keyCtx.info.lfuFreq);
            len += snprintf(cmd+len, sizeof(cmd)-len, "$4\r\nFREQ\r\n$%d\r\n%s\r\n", l, buf);
        }
    }

    struct iovec iov = {cmd, len};
    return writevWrap(ctx, &iov, 1, NULL, 1);
}

/*** LIB API functions ***/

_LIBRDB_API RdbxToResp *RDBX_createHandlersToResp(RdbParser *p, RdbxToRespConf *conf) {
    RdbxToResp *ctx;

    crc64_init_thread_safe();

    if ((ctx = RDB_alloc(p, sizeof(RdbxToResp))) == NULL)
        return NULL;

    memset(ctx, 0, sizeof(RdbxToResp));
    if (conf) ctx->conf = *conf;
    ctx->parser = p;
    ctx->refcount = 2;
    ctx->streamCtx.xaddStartEndCounter = 0;
    ctx->streamCtx.grpName = NULL;
    ctx->streamCtx.groupPel = NULL;

    static RdbHandlersDataCallbacks dataCb = {
            toRespStartRdb,                    /*handleStartRdb*/
            toRespEndRdb,                      /*handleEndRdb*/
            toRespNewDb,                       /*handleNewDb*/
            NULL,                              /*handleDbSize*/
            NULL,                              /*handleSlotInfo*/
            toRespAux,                              /*handleAuxField*/
            toRespNewKey,                      /*handleNewKey*/
            toRespEndKey,                      /*handleEndKey*/
            toRespString,                      /*handleStringValue*/
            toRespList,                        /*handleListItem*/
            toRespHash,                        /*handleHashField*/
            toRespSet,                         /*handleSetMember*/
            toRespZset,                        /*handleZsetMember*/
            toRespFunction,                    /*handleFunction*/
            NULL,                              /*handleModule*/

            /*stream:*/
            toRespStreamMetaData,                       /*handleStreamMetadata*/
            toRespStreamItem,                              /*handleStreamItem*/
            toRespStreamNewCGroup,                    /*handleStreamNewCGroup*/
            toRespStreamCGroupPendingEntry,     /*handleStreamCGroupPendingEntry*/
            toRespStreamNewConsumer,                /*handleStreamNewConsumer*/
            toRespStreamConsumerPendingEntry, /*handleStreamConsumerPendingEntry*/
            toRespStreamNackZoneEntry,         /*handleStreamNackZoneEntry*/
            toRespStreamIdmpMeta,                                         /*handleStreamIdmpMeta*/
            toRespStreamIdmpProducer,                                     /*handleStreamIdmpProducer*/
            toRespStreamIdmpEntry,                     /*handleStreamIdmpEntry*/
        
            toRespArrayMetadata,               /*(v14+) handleArrayMetadata*/
            toRespArrayElement,                /*(v14+) handleArrayElement*/

            toRespBitmapMetadata,              /*(v16+) handleBitmapMetadata*/
            toRespBitmapChunk,                 /*(v16+) handleBitmapChunk*/
    };
    RDB_createHandlersData(p, &dataCb, ctx, deleteRdbToRespCtx);



    static RdbHandlersRawCallbacks rawCb = {
            /* no need to register (twice) common cb. Already registered by dataCb */
            NULL,
            NULL,
            NULL,
            NULL,
            NULL,
            NULL,
            toRespNewKey,
            toRespEndKey,
            toRespRestoreBeginModuleAux,
            toRespRestoreBegin,
            toRespRestoreFrag,
            toRespRestoreFragEnd,
    };
    RDB_createHandlersRaw(p, &rawCb, ctx, deleteRdbToRespCtx);

    return ctx;
}

_LIBRDB_API void RDBX_attachRespWriter(RdbxToResp *rdbToResp, RdbxRespWriter *writer) {
    assert (rdbToResp->respWriterConfigured == 0);
    rdbToResp->respWriter = *writer;
    rdbToResp->respWriterConfigured = 1;
}

_LIBRDB_API void RDBX_enumerateCmds(RdbxToResp *rdbToResp) {
    rdbToResp->debug.flags |= RFLAG_ENUM_CMD_ID;
}

_LIBRDB_API void RDBX_writeFromCmdNumber(RdbxToResp *rdbToResp, size_t cmdNum) {
    rdbToResp->debug.flags |= RFLAG_WRITE_FROM_CMD_ID;
    rdbToResp->debug.writeFromCmdNum = cmdNum;
}
