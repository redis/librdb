/* parserRaw.c - implementation of core parser (LEVEL0)
 *
 * Whereas parsing-depth of file parser.c is LEVEL1 (RDB data-structures) and LEVEL2
 * (Redis data-types), this file parses LEVEL0 of raw data. The incentive to this
 * separation is that the similarity between LEVEL1 and LEVEL2 is higher which
 * expects structured data, whereas LEVEL0 is a dump of raw data that its main purpose
 * is to use it along with RESTORE command to play it against live Redis server.
 */
#include <inttypes.h>
#include <assert.h>
#include <string.h>
#include "../../deps/redis/lzf.h"
#include "bulkAlloc.h"
#include "parser.h"
#include "defines.h"
#include "../../deps/redis/util.h"
#include "../../deps/redis/listpack.h"
#include "../../deps/redis/ziplist.h"
#include "../../deps/redis/zipmap.h"
#include "../../deps/redis/intset.h"

#define MAX_STRING_WRITE_CHUNK (1024*63)
/* Upper bound for any single aggregated request or LZF uncompressed length. Leaves room
 * for the +1 terminator, bulk header and buffer growth without wrapping size_t. */
#define AGG_HARD_MAX (SIZE_MAX / 4)

/* Largest worst-case reservation made by aggMakeRoom() callers (headers, lengths) */
#define AGG_MAX_RESERVE 256
#define DATA_SIZE_UNKNOWN_AHEAD 0

#define RAW_AGG_MAX_NUM_BULKS 96
#define RAW_AGG_BULK_INDEX_UNINIT  -1
#define RAW_AGG_FIRST_EXTERN_BUFF_LEN (1024-1) /* minus one for additional '\0' */

static inline RdbStatus cbHandleBegin(RdbParser *p, size_t size);
static inline RdbStatus cbHandleFrag(RdbParser *p, BulkInfo *binfo);
static inline RdbStatus cbHandleEnd(RdbParser *p);

/* Aggregator of bulks for raw data until read entire key */
static RdbStatus aggWriteRawString(RdbParser *p, const unsigned char *s, size_t len);
static RdbStatus aggWriteTmplHeader(RdbParser *p, HashTemplate *t, int selfContainedType);
static inline RdbStatus aggReset(RdbParser *p); /* On new key or start of aux-module */
static inline void aggFlushBulks(RdbParser *p);
static inline RdbStatus aggAllocFirstBulk(RdbParser *p);
static RdbStatus aggMakeRoom(RdbParser *p, size_t numBytesRq);
static RdbStatus aggUpdateWritten(RdbParser *p, size_t bytesWritten);
static RdbStatus rehandleNotify(RdbParser *p, size_t size);
void printAggAraryDbg(RdbParser *p);

static int ziplistValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p);
static int listpackValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p);
static int zipmapValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p);
static int intsetValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p);
typedef int (*singleStringTypeValidateCb)(unsigned char* str, size_t size, RdbParser *p); // return 0 for error
static RdbStatus singleStringTypeHandling(RdbParser *p,
                                          singleStringTypeValidateCb validateCb,
                                          int digestHdrSize,
                                          char *callerName);
void moduleTypeNameByID(char *name, uint64_t moduleid);

/*** init & release ***/

void parserRawInit(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;
    ctx->bulkArray = (BulkInfo *) RDB_alloc(p, RAW_AGG_MAX_NUM_BULKS * sizeof(struct BulkInfo));
    ctx->curBulkIndex = RAW_AGG_BULK_INDEX_UNINIT;
}

void parserRawRelease(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;

    while (p->rehandle.notifiers) {
        RehandleNotifier *next = p->rehandle.notifiers->next;
        RDB_free(p, p->rehandle.notifiers);
        p->rehandle.notifiers = next;
    }

    if (!(ctx->bulkArray))
        return;

    if (ctx->curBulkIndex != RAW_AGG_BULK_INDEX_UNINIT) {
        for (int i = 0; i <= ctx->curBulkIndex; ++i)
            bulkUnmanagedFree(p, ctx->bulkArray + i);
    }
    RDB_free(p, ctx->bulkArray);
}

/****************************************************************
 * Sub-Element parsing
 *
 * The parser can handle one level of nested parsing-elements (PE), whereby a PE
 * may be called by another PE and control is returned to the caller once the
 * parsing of sub-element is complete.
 *
 * Currently, this functionality is only adapted and utilized by raw string element
 * which can also run as sub-element of other data-types. It takes care to write the
 * processed string to raw-aggregator, as part of RESTORE of current command.
 *
 * In addition it returns the string decoded by allocating bulkUnmanagedAlloc()
 * (The caller won't need to release returned data yet restrictd to use it within
 * its current parsing-element state).
 ****************************************************************/

RdbStatus subElementCall(RdbParser *p, ParsingElementType next, int returnState) {

    assert(p->callSubElm.callerElm == PE_MAX); /* prev sub-element flow ended */

    /* release bulk from previous flow of subElement */
    bulkUnmanagedFree(p, &p->callSubElm.bulkResult);

    p->callSubElm.callerElm = p->parsingElement;
    p->callSubElm.stateToReturn = returnState;
    return nextParsingElement(p, next);
}

RdbStatus subElementReturn(RdbParser *p, BulkInfo *bulkResult) {
    p->callSubElm.bulkResult = *bulkResult;
    return nextParsingElementState(p, p->callSubElm.callerElm, p->callSubElm.stateToReturn);
}

void subElementCallEnd(RdbParser *p, RdbBulk *bulkResult, size_t *len) {
    *bulkResult = p->callSubElm.bulkResult.ref;
    *len = p->callSubElm.bulkResult.len;
    p->callSubElm.callerElm = PE_MAX; /* mark as done */
}

RdbStatus newRawKey(RdbParser *p) {
    if (p->elmCtx.key.info.numMeta > 0) {
        /* Layout: [<KEY-METADATA>,]<TYPE>,<KEY>,<VALUE> 
         * <KEY-METADATA> already aggregated; append here <TYPE> byte only.
         * aggType stays AGG_TYPE_ENTIRE_DATA so cbHandleBegin is skipped
         * and total size (with metadata) is reported at cbHandleEnd. */
        IF_NOT_OK_RETURN(aggMakeRoom(p, 1));
        p->rawCtx.at[0] = p->currOpcode;
        IF_NOT_OK_RETURN(aggUpdateWritten(p, 1));
    } else {
        /* write type of 1 byte. No need to call aggMakeRoom(). First bulk is empty. */
        IF_NOT_OK_RETURN(aggReset(p));
        p->rawCtx.at[0] = p->currOpcode;
        IF_NOT_OK_RETURN(aggUpdateWritten(p, 1));
    }
    /* value starts right after the type byte (and after optional key-metadata) */
    p->rawCtx.valueOffset = p->rawCtx.totalSize;
    p->rawCtx.rehandled = 0;
    p->rawCtx.rewritten = 0;
    p->rawCtx.bytesReadAtValue = p->bytesRead;
    /* Re-arm the size notification, which fires once per key */
    p->rawCtx.rehandleSize = p->rehandle.enabled ? p->maxRawSize : SIZE_MAX;
    return RDB_STATUS_OK;
}

/* Only used by elementNewKey() when Key metadata already in agg to silently discard it */
RdbStatus clearKeyMetaFromAgg(RdbParser *p) {
    return aggReset(p);
}

/*** Parsing Elements ***/

RdbStatus elementRawEndKey(RdbParser *p) {
    /*** ENTER SAFE STATE (no rdb read) ***/

    IF_NOT_OK_RETURN(cbHandleEnd(p));

    /* If a handler asked to re-handle the key at DATA level, the parser already
     * moved on to the DATA-level parsing-element of the key's value. */
    if (unlikely(p->rawCtx.rehandled))
        return RDB_STATUS_OK;

    /* now call base implementation of end-key handling */
    return elementEndKey(p);
}

RdbStatus elementRawList(RdbParser *p) {
    enum RAW_LIST_STATES {
        ST_RAW_LIST_HEADER=0,             /* Retrieve number of nodes */
        ST_RAW_LIST_NEXT_NODE_CALL_STR,   /* Process next node. Call PE_RAW_STRING as sub-element */
        ST_RAW_LIST_NEXT_NODE_STR_RETURN, /* integ check of the returned string from PE_RAW_STRING */
                                          /* If more items, goto state #1, else next PE is END_KEY */
    } ;

    ElementRawListCtx *listCtx = &p->elmCtx.rawList;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_LIST_HEADER: {
            int headerLen = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* worse case 9 bytes for len */

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &listCtx->numNodes,
                (unsigned char *) rawCtx->at, &headerLen));

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));

        }

        updateElementState(p, ST_RAW_LIST_NEXT_NODE_CALL_STR, 0); /* fall-thru */

        case ST_RAW_LIST_NEXT_NODE_CALL_STR:
            return subElementCall(p, PE_RAW_STRING, ST_RAW_LIST_NEXT_NODE_STR_RETURN);

        case ST_RAW_LIST_NEXT_NODE_STR_RETURN: {

            /*** ENTER SAFE STATE (no rdb read)***/

            size_t len;
            unsigned char *encodedNode;

            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &encodedNode, &len);

            if (--listCtx->numNodes == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            return updateElementState(p, ST_RAW_LIST_NEXT_NODE_CALL_STR, 1);
        }

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_LIST_INVALID_STATE,
                            "elementRawList() : invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementRawQuickList(RdbParser *p) {

    enum RAW_LIST_STATES {
        ST_RAW_LIST_HEADER=0, /* Retrieve number of nodes */
        ST_RAW_LIST_NEXT_NODE_CALL_STR, /* Process next node. Call PE_RAW_STRING as sub-element */
        ST_RAW_LIST_NEXT_NODE_STR_RETURN, /* integ check of the returned string from PE_RAW_STRING */
    } ;

    ElementRawListCtx *listCtx = &p->elmCtx.rawList;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_LIST_HEADER: {
            int headerLen = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* worse case 9 bytes for len */

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &listCtx->numNodes,
                (unsigned char *) rawCtx->at, &headerLen));

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));

            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));

        }

            updateElementState(p, ST_RAW_LIST_NEXT_NODE_CALL_STR, 0); /* fall-thru */

        case ST_RAW_LIST_NEXT_NODE_CALL_STR: {
            listCtx->container = QUICKLIST_NODE_CONTAINER_PACKED;

            if (listCtx->numNodes == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            if (p->currOpcode == RDB_TYPE_LIST_QUICKLIST_2) {
                int headerLen = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* 9 bytes for len */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &listCtx->container,
                                           (unsigned char *) rawCtx->at, &headerLen));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));
            }

            /* call raw string as subelement */
            return subElementCall(p, PE_RAW_STRING, ST_RAW_LIST_NEXT_NODE_STR_RETURN);
        }

        case ST_RAW_LIST_NEXT_NODE_STR_RETURN: {

            /*** ENTER SAFE STATE (no rdb read)***/

            int ret;
            size_t len;
            unsigned char *encodedNode;

            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &encodedNode, &len);

            if (listCtx->container != QUICKLIST_NODE_CONTAINER_PLAIN) {
                if (p->currOpcode == RDB_TYPE_LIST_QUICKLIST_2)
                    ret = rdbLpValidateIntegrity(p, encodedNode, len, p->deepIntegCheck,
                                                 NULL, NULL);
                else
                    ret = ziplistValidateIntegrity(encodedNode, len, p->deepIntegCheck, NULL, NULL);

                if (!ret) {
                    RDB_reportError(p, RDB_ERR_QUICK_LIST_INTEG_CHECK,
                                   "elementRawQuickList(1): Quicklist integrity check failed");
                    return RDB_STATUS_ERROR;
                }
            }

            if (--listCtx->numNodes == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            return updateElementState(p, ST_RAW_LIST_NEXT_NODE_CALL_STR, 0);
        }

        default:
            RDB_reportError(p, RDB_ERR_QUICK_LIST_INVALID_STATE,
                           "elementRawQuickList() : invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

/* run either as element or as sub-element */
RdbStatus elementRawString(RdbParser *p) {

    enum RAW_STRING_STATES {
        ST_RAW_STRING_PASS_HEADER,
        ST_RAW_STRING_PASS_CHUNKS, /* no need to aggregate entire type. Stream it! */
        ST_RAW_STRING_PASS_AND_REPLY_CALLER, /* called on behalf another element */
    } ;

    ElementRawStringCtx *strCtx = &p->elmCtx.rawString;
    RawContext *rawCtx = &p->rawCtx;

    switch  (p->elmCtx.state) {

        case ST_RAW_STRING_PASS_HEADER: {
            int headerlen = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 16 * 3)); /* worse case, 1 byte type + (9 bytes for len) * 3 */

            IF_NOT_OK_RETURN(rdbLoadLen(p, &strCtx->isencoded, &strCtx->len,
                (unsigned char *) rawCtx->at + headerlen, &headerlen));

            if (strCtx->isencoded) {
                strCtx->encoding = strCtx->len;
                switch(strCtx->encoding) {
                    case RDB_ENC_INT8: strCtx->len = 1; break;
                    case RDB_ENC_INT16: strCtx->len = 2; break;
                    case RDB_ENC_INT32: strCtx->len = 4; break;
                    case RDB_ENC_LZF:
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &strCtx->len,
                                                    (unsigned char *) rawCtx->at + headerlen, &headerlen));
                        IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &strCtx->uclen,
                                                    (unsigned char *) rawCtx->at + headerlen, &headerlen));
                        break;
                    default:
                        RDB_reportError(p, RDB_ERR_STRING_UNKNOWN_ENCODING_TYPE,
                            "elementRawString(): Unknown RDB string encoding type: %"
                            PRIu64 " (0x%" PRIx64 ")", strCtx->len, strCtx->len);
                        return RDB_STATUS_ERROR;
                }
            }

            /* The length comes as is from the RDB file. Refuse it before it wraps the
             * sizes computed below */
            if (unlikely(strCtx->len > AGG_HARD_MAX)) {
                RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
                                "elementRawString(): Invalid string length: %" PRIu64, strCtx->len);
                return RDB_STATUS_ERROR;
            }

            /*** ENTER SAFE STATE ***/

            /* A string key is not aggregated, its size is known ahead. If it exceeds the
             * max size, notify (see RDB_setRawKeyRehandle). It cannot be re-handled. */
            if (unlikely(rawCtx->aggType == AGG_TYPE_UNINIT &&
                         rawCtx->totalSize + headerlen + strCtx->len > rawCtx->rehandleSize))
                IF_NOT_OK_RETURN(rehandleNotify(p, rawCtx->totalSize + headerlen + strCtx->len));

            IF_NOT_OK_RETURN(cbHandleBegin(p, 1 + headerlen + strCtx->len)); /*  type + hdr + string  */

            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerlen));

            if (p->callSubElm.callerElm != PE_MAX)
                return updateElementState(p, ST_RAW_STRING_PASS_AND_REPLY_CALLER, 0);
        }

            updateElementState(p, ST_RAW_STRING_PASS_CHUNKS, 0); /* fall-thru */

        case ST_RAW_STRING_PASS_CHUNKS: {

            while(1) {
                BulkInfo *binfo;

                size_t bulkLen = strCtx->len > MAX_STRING_WRITE_CHUNK ? MAX_STRING_WRITE_CHUNK : strCtx->len;

                /* Load ctx->bulkArray with data. Assist BULK_TYPE_REF to be
                 * resilient from wait-more-data (rollback) flow */


                /* Populate ctx->bulkArray with data and ensure that flow can handle
                 * wait-more-data (rollback) in the middle by assisting BULK_TYPE_REF */
                IF_NOT_OK_RETURN(aggMakeRoom(p, bulkLen));
                IF_NOT_OK_RETURN(rdbLoad(p, bulkLen, RQ_ALLOC_REF, rawCtx->at, &binfo));

                /*** ENTER SAFE STATE ***/

                /* now safe to update ctx and be ready for another iteration */
                IF_NOT_OK_RETURN(aggUpdateWritten(p, bulkLen));

                /* update context for next iteration */
                strCtx->len -= bulkLen;

                if (!(strCtx->len))   /* stop condition */
                    return nextParsingElement(p, PE_RAW_END_KEY);

                updateElementState(p, ST_RAW_STRING_PASS_CHUNKS, 0);
            }
        }

        case ST_RAW_STRING_PASS_AND_REPLY_CALLER: {
            BulkInfo *binfoEnc;
            BulkInfo binfoDec;

            /* Since String (sub)element is called on behalf another element. it loads the raw string
             * into the common aggregated buffers and optionally decompress the data via the returned value.
             * If `aggType` will only partially aggregate the data, then there is a chance that calling
             * aggUpdateWritten() will release aggregated data before it will reach back to the
             * caller element */
            assert(rawCtx->aggType == AGG_TYPE_ENTIRE_DATA);

            /* Populate ctx->bulkArray with data and ensure that flow can handle
             * wait-more-data (rollback) in the middle by assisting BULK_TYPE_REF */
            IF_NOT_OK_RETURN(aggMakeRoom(p, strCtx->len));
            IF_NOT_OK_RETURN(rdbLoad(p, strCtx->len, RQ_ALLOC_REF, rawCtx->at, &binfoEnc));
            char *encoded = rawCtx->at;

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(aggUpdateWritten(p, strCtx->len));

            if (!(strCtx->isencoded)) {
                BulkInfo binfoEncRef;
                bulkUnmanagedAlloc(p, binfoEnc->len, UNMNG_RQ_ALLOC_REF, binfoEnc->ref, &binfoEncRef);
                return subElementReturn(p, &binfoEncRef /* no decoding required */);
            }

            if (strCtx->encoding <= RDB_ENC_INT32) {
                char buf[LONG_STR_SIZE];
                long val = 0;
                if (strCtx->encoding == RDB_ENC_INT8)
                    val = (int8_t) (encoded[0]);
                else if (strCtx->encoding == RDB_ENC_INT16)
                    val = (int16_t) (encoded[0] | (encoded[1] << 8));
                else if (strCtx->encoding == RDB_ENC_INT32)
                    val = (int32_t) (encoded[0] | (encoded[1] << 8) | (encoded[2] << 16) | (encoded[3] << 24));

                int strLen = ll2string(buf, sizeof(buf), val);

                bulkUnmanagedAlloc(p, strLen, UNMNG_RQ_ALLOC, NULL, &binfoDec);
                if (unlikely(binfoDec.ref == NULL)) {
                    RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                                    "elementRawString(): failed allocating %d bytes", strLen);
                    return RDB_STATUS_ERROR;
                }
                memcpy(binfoDec.ref, buf, strLen);
                return subElementReturn(p, &binfoDec);
            }

            if (strCtx->encoding == RDB_ENC_LZF) {
                if (strCtx->uclen > AGG_HARD_MAX) {
                    RDB_reportError(p, RDB_ERR_STRING_INVALID_LZF_COMPRESSED,
                                    "elementRawString(): LZF uncompressed length too big");
                    return RDB_STATUS_ERROR;
                }
                bulkUnmanagedAlloc(p, strCtx->uclen, UNMNG_RQ_ALLOC, NULL, &binfoDec);
                if (unlikely(binfoDec.ref == NULL)) {
                    RDB_reportError(p, RDB_ERR_FAIL_ALLOC,
                        "elementRawString(): failed to allocate %" PRIu64 " bytes for LZF decompression",
                        (uint64_t) strCtx->uclen);
                    return RDB_STATUS_ERROR;
                }

                if (lzf_decompress(binfoEnc->ref, strCtx->len, binfoDec.ref, strCtx->uclen) != strCtx->uclen) {
                    bulkUnmanagedFree(p, &binfoDec);
                    RDB_reportError(p, RDB_ERR_STRING_INVALID_LZF_COMPRESSED,
                                   "elementRawString(): Invalid LZF compressed string");
                    return RDB_STATUS_ERROR;
                }
                return subElementReturn(p, &binfoDec);
            }

            RDB_reportError(p, RDB_ERR_STRING_UNKNOWN_ENCODING_TYPE,
                           "elementRawString(): Unknown RDB string encoding type: %"
                            PRIu64 " (0x%" PRIx64 ")", strCtx->encoding, strCtx->encoding);
            return RDB_STATUS_ERROR;
        }

        default: {
            RDB_reportError(p, RDB_ERR_STRING_INVALID_STATE,
                           "elementRawString() : invalid parsing element state");
            return RDB_STATUS_ERROR;
        }
    }
}

RdbStatus elementRawListZL(RdbParser *p) {
    return singleStringTypeHandling(p, ziplistValidateIntegrityCb, 0, "elementRawListZL");
}

RdbStatus elementRawHash(RdbParser *p) {
    BulkInfo *binfo;
    uint64_t expireAt;
    int offset, processedBytes;
    size_t len;
    unsigned char *unusedData;

    enum RAW_HASH_STATES {
        ST_RAW_HASH_HEADER=0,            /* Retrieve number of nodes */
        ST_RAW_HASH_READ_NEXT_EXPIRE,    /* Read hash-field expiry (if PE_RAW_HASH_META) */
        ST_RAW_HASH_READ_NEXT_FIELD_STR, /* Call sub-element to read field */
        ST_RAW_HASH_READ_NEXT_VALUE_STR, /* Returned from sub-element. Done reading field.
                                          * Call sub-element to read value */
        ST_RAW_HASH_DONE_READ_VALUE_STR  /* Return from sub-element. Done reading value */
    } ;

    ElementRawHashCtx *hashCtx = &p->elmCtx.rawHash;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_HASH_HEADER:
            offset = processedBytes = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 8 /*optional*/ + LONG_STR_SIZE));
            if (p->currOpcode == RDB_TYPE_HASH_METADATA) {
                /* Load min expiration time */
                IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC_REF, rawCtx->at, &binfo));
                offset = processedBytes = 8;
            }

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &hashCtx->numFields,
                                        (unsigned char *) rawCtx->at + offset, &processedBytes));

            /*** ENTER SAFE STATE ***/

            hashCtx->visitField = 0;

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, processedBytes));

            if (hashCtx->numFields == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* empty-key */

            updateElementState(p, ST_RAW_HASH_READ_NEXT_EXPIRE, 0); /* fall-thru */

        case ST_RAW_HASH_READ_NEXT_EXPIRE:
            if (p->parsingElement == PE_RAW_HASH_META) {
                processedBytes = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &expireAt,
                                            (unsigned char *) rawCtx->at,
                                            &processedBytes));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, processedBytes));
            }
            updateElementState(p, ST_RAW_HASH_READ_NEXT_FIELD_STR, 0); /* fall-thru */

        case ST_RAW_HASH_READ_NEXT_FIELD_STR:
            /*** ENTER SAFE STATE (no rdb read)***/
            return subElementCall(p, PE_RAW_STRING, ST_RAW_HASH_READ_NEXT_VALUE_STR);

        case ST_RAW_HASH_READ_NEXT_VALUE_STR:
            /*** ENTER SAFE STATE (no rdb read)***/
            /* returned from sub-element. Done reading field. */
            subElementCallEnd(p, (char **) &unusedData, &len);
            return subElementCall(p, PE_RAW_STRING, ST_RAW_HASH_DONE_READ_VALUE_STR);

        case ST_RAW_HASH_DONE_READ_VALUE_STR:
            /*** ENTER SAFE STATE (no rdb read)***/
            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &unusedData, &len);

            if (++hashCtx->visitField == hashCtx->numFields)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            /* More fields to read. Distinct between meta and plain hash */
            if (p->parsingElement == PE_RAW_HASH_META)
                return updateElementState(p, ST_RAW_HASH_READ_NEXT_EXPIRE, 0);
            else
                return updateElementState(p, ST_RAW_HASH_READ_NEXT_FIELD_STR, 0);

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_HASH_INVALID_STATE,
                            "elementRawHash() : invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementRawHashZL(RdbParser *p) {
    return singleStringTypeHandling(p, ziplistValidateIntegrityCb, 0, "elementRawHashZL");
}

RdbStatus elementRawHashLP(RdbParser *p) {
    return singleStringTypeHandling(p, listpackValidateIntegrityCb, 0, "elementRawHashLP");
}

RdbStatus elementRawHashLPEx(RdbParser *p) {
    int digestMinExpireSize = (p->currOpcode != RDB_TYPE_HASH_LISTPACK_EX_PRE_GA) ? 8 : 0;
    return singleStringTypeHandling(p, listpackValidateIntegrityCb, digestMinExpireSize, "elementRawHashLPEx");
}

RdbStatus elementRawHashZM(RdbParser *p) {
    return singleStringTypeHandling(p, zipmapValidateIntegrityCb, 0, "elementRawHashZM");
}

RdbStatus elementRawSetIS(RdbParser *p) {
    return singleStringTypeHandling(p, intsetValidateIntegrityCb, 0, "elementRawSetIS");
}

RdbStatus elementRawSetLP(RdbParser *p) {
    return singleStringTypeHandling(p, listpackValidateIntegrityCb, 0, "elementRawSetLP");
}

/* RDB_TYPE_SET_LISTPACK_EX (v17): 8 bytes min-expire header, then the listpack */
RdbStatus elementRawSetLPEx(RdbParser *p) {
    return singleStringTypeHandling(p, listpackValidateIntegrityCb, 8, "elementRawSetLPEx");
}

RdbStatus elementRawSet(RdbParser *p) {
    enum RAW_SET_STATES {
        ST_RAW_SET_HEADER=0,             /* Retrieve number of items */
        ST_RAW_SET_NEXT_ITEM_READ_EXPIRE,/* Read member expiry (if PE_RAW_SET_META) */
        ST_RAW_SET_NEXT_ITEM_CALL_STR,   /* Process next item. Call PE_RAW_STRING as sub-element */
        ST_RAW_SET_NEXT_ITEM_STR_RETURN, /* integ check of the returned string from PE_RAW_STRING */
        /* If more items, goto state #1, else next PE is END_KEY */
    } ;

    ElementRawSetCtx *setCtx = &p->elmCtx.rawSet;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_SET_HEADER: {
            int offset = 0, headerLen = 0;
            BulkInfo *binfo;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 8 /*optional*/ + 10)); /* worse case 9 bytes for len */

            if (p->currOpcode == RDB_TYPE_SET_METADATA) {
                /* Load min expiration time (RDB_TYPE_SET_METADATA, v17) */
                IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC_REF, rawCtx->at, &binfo));
                offset = headerLen = 8;
            }

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &setCtx->numItems,
                                        (unsigned char *) rawCtx->at + offset, &headerLen));

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));

            if (setCtx->numItems == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* empty-key */
        }
        updateElementState(p, ST_RAW_SET_NEXT_ITEM_READ_EXPIRE, 0); /* fall-thru */

        case ST_RAW_SET_NEXT_ITEM_READ_EXPIRE:
            if (p->parsingElement == PE_RAW_SET_META) {
                uint64_t expireAt;
                int processedBytes = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 10));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &expireAt,
                                            (unsigned char *) rawCtx->at,
                                            &processedBytes));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, processedBytes));
            }
            updateElementState(p, ST_RAW_SET_NEXT_ITEM_CALL_STR, 0); /* fall-thru */

        case ST_RAW_SET_NEXT_ITEM_CALL_STR:
            return subElementCall(p, PE_RAW_STRING, ST_RAW_SET_NEXT_ITEM_STR_RETURN);

        case ST_RAW_SET_NEXT_ITEM_STR_RETURN: {
            /*** ENTER SAFE STATE (no rdb read)***/

            size_t len;
            unsigned char *encodedItem;

            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &encodedItem, &len);

            if (--setCtx->numItems == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            return updateElementState(p, ST_RAW_SET_NEXT_ITEM_READ_EXPIRE, 1);
        }

        default:
            RDB_reportError(p, RDB_ERR_PLAIN_SET_INVALID_STATE,
                            "elementRawSet() : invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementRawZsetLP(RdbParser *p) {
    return singleStringTypeHandling(p, listpackValidateIntegrityCb, 0, "elementRawZsetLP");
}

RdbStatus elementRawZsetZL(RdbParser *p) {
    return singleStringTypeHandling(p, ziplistValidateIntegrityCb, 0, "elementRawZsetZL");
}

RdbStatus elementRawZset(RdbParser *p) {
    enum RAW_ZSET_STATES {
        ST_RAW_ZSET_HEADER=0,    /* Retrieve number of members */
        ST_RAW_ZSET_READ_MEMBER, /* Read next member string */
        ST_RAW_ZSET_READ_SCORE,  /* Read score of the member */
    };

    ElementRawZsetCtx *zsetCtx = &p->elmCtx.rawZset;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_ZSET_HEADER: {
            int headerLen = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* worse case 9 bytes for len */

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &zsetCtx->numItems,
                                        (unsigned char *) rawCtx->at, &headerLen));

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));
        }
            updateElementState(p, ST_RAW_ZSET_READ_MEMBER, 0); /* fall-thru */

        case ST_RAW_ZSET_READ_MEMBER:
            return subElementCall(p, PE_RAW_STRING, ST_RAW_ZSET_READ_SCORE);

        case ST_RAW_ZSET_READ_SCORE: {
            size_t len;
            unsigned char *encodedItem;

            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &encodedItem, &len);

            /* For RDB_TYPE_ZSET, worst case < 255 */
            IF_NOT_OK_RETURN(aggMakeRoom(p, 255));

            if (p->currOpcode == RDB_TYPE_ZSET_2) {
                IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, (double *) rawCtx->at));
                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(double)));
            } else {
                int written;
                IF_NOT_OK_RETURN(rdbLoadDoubleValueToBuff(p, rawCtx->at, &written));
                IF_NOT_OK_RETURN(aggUpdateWritten(p, written));
            }

            /*** ENTER SAFE STATE ***/


            if (--zsetCtx->numItems == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            return updateElementState(p, ST_RAW_ZSET_READ_MEMBER, 0);
        }
        default:
            RDB_reportError(p, RDB_ERR_PLAIN_ZSET_INVALID_STATE,
                            "elementRawZset(): invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

RdbStatus elementRawModule(RdbParser *p) {

    typedef enum RAW_MODULE_STATES {
        /* Start handling module or module-aux */
        ST_START=0,
        /* Following enums are aligned to module-opcodes */
        ST_OPCODE_SINT=RDB_MODULE_OPCODE_SINT,
        ST_OPCODE_UINT=RDB_MODULE_OPCODE_UINT,
        ST_OPCODE_FLOAT=RDB_MODULE_OPCODE_FLOAT,
        ST_OPCODE_DOUBLE=RDB_MODULE_OPCODE_DOUBLE,
        ST_OPCODE_STRING_CALL_STR=RDB_MODULE_OPCODE_STRING,

        ST_OPCODE_STRING_STR_RETURN, /* return from sub-element string parsing */
        ST_NEXT_OPCODE,
        ST_AUX_START,
    } RAW_MODULE_STATES;

    RawContext *rawCtx = &p->rawCtx;

    while (1) {
        switch (p->elmCtx.state) {

            case ST_START: {
                int len = 0;

                if (p->currOpcode == RDB_TYPE_MODULE_2) {
                    uint64_t moduleid;
                    IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &moduleid, (unsigned char *) rawCtx->at, &len));
                    /*** ENTER SAFE STATE ***/
                    IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
                    IF_NOT_OK_RETURN(aggUpdateWritten(p, len));
                    updateElementState(p, ST_NEXT_OPCODE, 0);
                    break;
                } else {
                    assert(p->currOpcode == RDB_OPCODE_MODULE_AUX);

                    /* Init Aggregator of bulks here since no new-key precedes module aux */
                    IF_NOT_OK_RETURN(aggReset(p));
                    updateElementState(p, ST_AUX_START, 0);
                }
            } /* fall-thru - only for of RDB_TYPE_MODULE_AUX */

            case ST_AUX_START: {
                int len = 0;
                ElementRawModuleAux *ma = &p->elmCtx.rawModAux;
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ma->moduleid, NULL, &len));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ma->when_opcode, NULL, NULL));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &ma->when, NULL, NULL));
                if (unlikely(ma->when_opcode != RDB_MODULE_OPCODE_UINT)) {
                    RDB_reportError(p, RDB_ERR_MODULE_INVALID_WHEN_OPCODE,
                                    "elementRawModule() : Invalid when opcode: %" PRIu64 ".", ma->when_opcode);
                    return RDB_STATUS_ERROR;
                }
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));
                updateElementState(p, ST_NEXT_OPCODE, 0);
                break;
            }

            case ST_OPCODE_SINT:
            case ST_OPCODE_UINT: {
                uint64_t val = 0;
                int len = 0;

                IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &val, (unsigned char *) rawCtx->at, &len));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));
                updateElementState(p, ST_NEXT_OPCODE, 0);
                break;
            }

            case ST_OPCODE_FLOAT: {
                IF_NOT_OK_RETURN(aggMakeRoom(p, sizeof(float)));
                IF_NOT_OK_RETURN(rdbLoadFloatValue(p, (float *) rawCtx->at));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(float)));
                updateElementState(p, ST_NEXT_OPCODE, 0);
                break;
            }

            case ST_OPCODE_DOUBLE: {
                IF_NOT_OK_RETURN(aggMakeRoom(p, sizeof(double)));
                IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, (double *) rawCtx->at));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(double)));
                updateElementState(p, ST_NEXT_OPCODE, 0);
                break;
            }

            case ST_OPCODE_STRING_CALL_STR: {
                /* call raw string as subelement */
                return subElementCall(p, PE_RAW_STRING, ST_OPCODE_STRING_STR_RETURN);
            }

            case ST_OPCODE_STRING_STR_RETURN: {
                /*** ENTER SAFE STATE (no rdb read)***/
                size_t len;
                char *dataRet;
                subElementCallEnd(p, &dataRet, &len);
                updateElementState(p, ST_NEXT_OPCODE, 1);
                break;
            }

            case ST_NEXT_OPCODE: {
                int len = 0;
                uint64_t opcode = 0;

                IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &opcode, (unsigned char *) rawCtx->at, &len));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));

                if ((int) opcode != RDB_MODULE_OPCODE_EOF) {
                    /* Valid cast. Took care to align opcode with module states */
                    updateElementState(p, (RAW_MODULE_STATES) opcode, 0);
                    break;
                }

                /* EOF module/module-aux object */
                if (p->currOpcode == RDB_OPCODE_MODULE_AUX) {
                    /* module-aux is not stored as a key, thus indicate to end restore
                     * command here and transition the parser to next rdb type */
                    IF_NOT_OK_RETURN(cbHandleEnd(p));
                    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
                } else {
                    return nextParsingElement(p, PE_RAW_END_KEY);
                }
            }

            default:
                /* if reached here, most probably because read invalid opcode from RDB */
                RDB_reportError(p, RDB_ERR_MODULE_INVALID_STATE,
                    "elementRawModule() : Invalid parsing element state: %d.", p->elmCtx.state);
                return RDB_STATUS_ERROR;
        }
    }
}

RdbStatus elementRawStreamLP(RdbParser *p) {

    enum RAW_STREAM_STATES {               /* STATES FLOW: (Indentation represent conceptual nested loop among states) */
        ST_READ_NUM_LP=0,                  /* Read number of LP (lpLeft) to load                                       */
        ST_LOAD_NEXT_LP_IS_MORE,           /* While more LP to load                                                    */
        ST_LOAD_NEXT_LP_STR1_RETURN,       /*   Complete loading node-key of next LP                                   */
        ST_LOAD_NEXT_LP_STR2_RETURN,       /*   Complete loading next LP                                               */
        ST_LOAD_METADATA,                  /* Load Stream metadata                                                     */
        ST_LOAD_NEXT_CG_IS_MORE,           /* While more CG (Consumer groups) to load                                  */
        ST_LOAD_NEXT_CG_STR_RETURN,        /*   Complete loading CG name                                               */
        ST_LOAD_GLOBAL_PEL,                /*   Load CG's global PEL (Pending Entries List)                            */
        ST_LOAD_NUM_CONSUMERS,             /*   Load number of consumers of current CG                                 */
        ST_LOAD_NEXT_CONSUMER,             /*     Load next consumer                                                   */
        ST_LOAD_NEXT_CONSUMER_STR_RETURN,  /*     Complete loading consumer name. Load consumer PEL size.              */
        ST_LOAD_CONSUMER_PEL,              /*     Load consumer PEL                                                    */
        /* NACK zone states for RDB_TYPE_STREAM_LISTPACKS_5 (v14+) */
        ST_LOAD_NACK_ZONE_COUNT,           /*   Load NACK zone entry count (per CG)                                    */
        ST_LOAD_NACK_ZONE_BODY,            /*     Load NACK zone body (count * 16 bytes)                               */
        /* IDMP states for RDB_TYPE_STREAM_LISTPACKS_4 */
        ST_LOAD_IDMP_CONFIG,               /* Load IDMP config (duration, max_entries, num_producers)                  */
        ST_LOAD_IDMP_NEXT_PRODUCER,        /*   Load next producer PID                                          */
        ST_LOAD_IDMP_PRODUCER_RETURN,      /*   Complete loading producer PID                                            */
        ST_LOAD_IDMP_NEXT_ENTRY,           /*     Load next IDMP entry                                                     */
        ST_LOAD_IDMP_ENTRY_IID_RETURN,     /*   Complete loading entry IID                                               */
        ST_LOAD_IDMP_STATS,                /* Load IDMP stats (iids_added, iids_duplicates)                            */
    } ;

    ElementRawStreamCtx *streamCtx = &p->elmCtx.rawStream;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_READ_NUM_LP: {
                int headerLen = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* worse case 9 bytes for written */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->lpLeft,
                                            (unsigned char *) rawCtx->at, &headerLen));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
                IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));
            }
            updateElementState(p, ST_LOAD_NEXT_LP_IS_MORE, 0); /* fall-thru */

        case ST_LOAD_NEXT_LP_IS_MORE:
            /*** ENTER SAFE STATE ***/
            if (unlikely(!(streamCtx->lpLeft))) {
                /* if no more listpacks to load, jump to load stream metadata */
                return updateElementState(p, ST_LOAD_METADATA, 1);
            }
            streamCtx->lpLeft--;
            /* call raw string as sub-element to read nodekey */
            return subElementCall(p, PE_RAW_STRING, ST_LOAD_NEXT_LP_STR1_RETURN);

        case ST_LOAD_NEXT_LP_STR1_RETURN: {
                size_t nodekeySize;
                unsigned char *nodekeyUnused;
                subElementCallEnd(p, (char **) &nodekeyUnused, &nodekeySize);
                /* call raw string as sub-element to read listpack */
                return subElementCall(p, PE_RAW_STRING, ST_LOAD_NEXT_LP_STR2_RETURN);
            }

        case ST_LOAD_NEXT_LP_STR2_RETURN: {
                size_t lpSize;
                unsigned char *lpUnused;
                /*** ENTER SAFE STATE (no rdb read)***/
                subElementCallEnd(p, (char **) &lpUnused, &lpSize);
                if (!rdbLpValidateIntegrity(p, lpUnused, lpSize, p->deepIntegCheck, NULL, 0)) {
                    RDB_reportError(p, RDB_ERR_STREAM_LP_INTEG_CHECK,
                                    "elementRawStreamLP(): LISTPACK integ check failed");
                    return RDB_STATUS_ERROR;
                }
            }
            return updateElementState(p, ST_LOAD_NEXT_LP_IS_MORE, 1);

        case ST_LOAD_METADATA: {
                uint64_t dummyVal;

                IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 9));

                /* Load total number of items inside the stream. */
                int written = 0;
                IF_NOT_OK_RETURN( rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written),
                                             &written)); /* meta->length */

                /* Load the last entry ID. */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));

                if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_2) {
                    /* Load the first entry ID. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));

                    /* Load the maximal deleted entry ID. */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));

                    /* Load entries added */
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                }

                /* Load total number of items inside the stream */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->cgroupsLeft,
                                            (unsigned char *) (rawCtx->at + written), &written));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, written));
            }
            updateElementState(p, ST_LOAD_NEXT_CG_IS_MORE, 0); /* fall-thru */

        case ST_LOAD_NEXT_CG_IS_MORE:
            /*** ENTER SAFE STATE (no rdb read)***/
            if (unlikely(!(streamCtx->cgroupsLeft))) {
                /* if no more consumer-groups to load, check for IDMP data
                 * (present in RDB_TYPE_STREAM_LISTPACKS_4 and above) */
                if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_4)
                    return updateElementState(p, ST_LOAD_IDMP_CONFIG, 1);

                /* Legacy stream format */
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */
            }
            streamCtx->cgroupsLeft--;
            /* call raw string as sub-element to read consumer-group name */
            return subElementCall(p, PE_RAW_STRING, ST_LOAD_NEXT_CG_STR_RETURN);

        case ST_LOAD_NEXT_CG_STR_RETURN: {
                int written = 0;
                size_t cgNameLen;
                uint64_t dummyVal;
                unsigned char *cgName;

                /* return from sub-element string parsing */
                subElementCallEnd(p, (char **) &cgName, &cgNameLen);
                IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 4));

                /* read consumer-group lastid */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                /* Load group offset. */
                if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_2) {
                    IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
                }
                IF_NOT_OK_RETURN(
                        rdbLoadLen(p, NULL, &streamCtx->globPelLeft, (unsigned char *) (rawCtx->at + written), &written));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

                if (!(streamCtx->globPelLeft))
                    return updateElementState(p, ST_LOAD_NUM_CONSUMERS, 0);
            }

            updateElementState(p, ST_LOAD_GLOBAL_PEL, 0); /* fall-thru */

        case ST_LOAD_GLOBAL_PEL:
            while (streamCtx->globPelLeft) {
                uint64_t dummyVal;
                BulkInfo *binfo;
                int pelLen = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 2 + sizeof(RdbStreamID)));
                /* load streamid */
                IF_NOT_OK_RETURN(rdbLoad(p, sizeof(RdbStreamID), RQ_ALLOC_REF, rawCtx->at, &binfo));
                pelLen += sizeof(RdbStreamID);
                /* load millisec */
                IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC_REF, rawCtx->at + pelLen, &binfo));
                pelLen += 8;
                /* load delivery count */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + pelLen), &pelLen));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, pelLen));

                streamCtx->globPelLeft--;
                updateElementState(p, ST_LOAD_GLOBAL_PEL, 0);
            }
            updateElementState(p, ST_LOAD_NUM_CONSUMERS, 0); /* fall-thru */

        case ST_LOAD_NUM_CONSUMERS: {
                int written = 0;
                IF_NOT_OK_RETURN(
                        rdbLoadLen(p, NULL, &streamCtx->consumersLeft, (unsigned char *) rawCtx->at, &written));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, written)); /* fall-thru */
            }
            updateElementState(p, ST_LOAD_NEXT_CONSUMER, 0); /* fall-thru */

        case ST_LOAD_NEXT_CONSUMER:
            /*** ENTER SAFE STATE (no rdb read) ***/
            if (streamCtx->consumersLeft) {
                streamCtx->consumersLeft--;
                /* call raw string as sub-element to read consumer name */
                return subElementCall(p, PE_RAW_STRING, ST_LOAD_NEXT_CONSUMER_STR_RETURN);
            } else if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_5) {
                /* v14+: per-CG NACK zone follows the consumers section. */
                return updateElementState(p, ST_LOAD_NACK_ZONE_COUNT, 0);
            } else {
                return updateElementState(p, ST_LOAD_NEXT_CG_IS_MORE, 0);
            }

        case ST_LOAD_NEXT_CONSUMER_STR_RETURN: {
            size_t consNameLen;
            unsigned char *consName;
            uint64_t consLen = 0;
            BulkInfo *binfo;
            int written = 0;

            subElementCallEnd(p, (char **) &consName, &consNameLen);

            IF_NOT_OK_RETURN(aggMakeRoom(p, 8*2 + LONG_STR_SIZE));

            /* load millisec */
            IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC_REF, rawCtx->at + consLen, &binfo));
            consLen += 8;
            if (p->currOpcode >= RDB_TYPE_STREAM_LISTPACKS_3) {
                IF_NOT_OK_RETURN(rdbLoad(p, 8, RQ_ALLOC_REF, rawCtx->at + consLen, &binfo));
                consLen += 8;
            }
            /* load consumer PEL consNameLen */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->consPelSize,
                                        (unsigned char *) rawCtx->at + consLen, &written));
            consLen += written;

            /*** ENTER SAFE STATE (no rdb read) ***/

            IF_NOT_OK_RETURN(aggUpdateWritten(p, consLen));

            /* Advance state before falling through. The header is aggregated by now,
             * so that the room made for the PEL is counted from where it is loaded */
            updateElementState(p, ST_LOAD_CONSUMER_PEL, 0);
        } /* fall-thru */

        case ST_LOAD_CONSUMER_PEL: {
            BulkInfo *binfo;
            size_t pelBytes;

            /* The PEL size comes as is from the RDB file. Refuse it before it wraps */
            if (unlikely(streamCtx->consPelSize > AGG_HARD_MAX / sizeof(RdbStreamID))) {
                RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
                                "elementRawStreamLP(): Invalid consumer PEL size: %" PRIu64,
                                streamCtx->consPelSize);
                return RDB_STATUS_ERROR;
            }
            pelBytes = (size_t) streamCtx->consPelSize * sizeof(RdbStreamID);

            if (pelBytes) {
                IF_NOT_OK_RETURN(aggMakeRoom(p, pelBytes));
                IF_NOT_OK_RETURN(rdbLoad(p, pelBytes, RQ_ALLOC_REF, rawCtx->at, &binfo));

                /*** ENTER SAFE STATE (no rdb read) ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, pelBytes));
            }
            return updateElementState(p, ST_LOAD_NEXT_CONSUMER, 0);
        }

        case ST_LOAD_NACK_ZONE_COUNT: { /* NACK zone for RDB_TYPE_STREAM_LISTPACKS_5 (v14+) */
            int written = 0;
            IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE));
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->nackedLeft,
                                        (unsigned char *) rawCtx->at, &written));
            /*** ENTER SAFE STATE ***/
            IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

            if (streamCtx->nackedLeft == 0)
                return updateElementState(p, ST_LOAD_NEXT_CG_IS_MORE, 0);

            /* Advance state before falling through, so that a WAIT_MORE_DATA
             * during the body doesn't bounce us back to the COUNT state on
             * retry (the length bytes are already consumed). */
            updateElementState(p, ST_LOAD_NACK_ZONE_BODY, 0);
        } /* fall-thru */

        case ST_LOAD_NACK_ZONE_BODY:
            while (streamCtx->nackedLeft) {
                BulkInfo *binfo;
                IF_NOT_OK_RETURN(aggMakeRoom(p, sizeof(RdbStreamID)));
                IF_NOT_OK_RETURN(rdbLoad(p, sizeof(RdbStreamID), RQ_ALLOC_REF, rawCtx->at, &binfo));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(RdbStreamID)));
                streamCtx->nackedLeft--;
                updateElementState(p, ST_LOAD_NACK_ZONE_BODY, 0);
            }
            return updateElementState(p, ST_LOAD_NEXT_CG_IS_MORE, 0);

        case ST_LOAD_IDMP_CONFIG: { /* IDMP states for RDB_TYPE_STREAM_LISTPACKS_4 */
            int written = 0;
            uint64_t dummyVal;
            IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 3));

            /* Load IDMP duration (in seconds) */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
            /* Load IDMP max entries */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
            /* Load number of producers */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->idmpProducersLeft,
                                        (unsigned char *) (rawCtx->at + written), &written));

            /*** ENTER SAFE STATE ***/
            IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

            if (streamCtx->idmpProducersLeft == 0) {
                return updateElementState(p, ST_LOAD_IDMP_STATS, 0);
            }
        } /* fall-thru */ 
        case ST_LOAD_IDMP_NEXT_PRODUCER:
            /* Load producer PID */
            return subElementCall(p, PE_RAW_STRING, ST_LOAD_IDMP_PRODUCER_RETURN);

        case ST_LOAD_IDMP_PRODUCER_RETURN: {
            size_t pidLen;
            unsigned char *pidUnused;
            int written = 0;

            subElementCallEnd(p, (char **) &pidUnused, &pidLen);
            IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE));

            /* Load number of entries for this producer */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &streamCtx->idmpEntriesLeft,
                                        (unsigned char *) (rawCtx->at), &written));

            /*** ENTER SAFE STATE ***/
            IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

            if (streamCtx->idmpEntriesLeft == 0) {
                streamCtx->idmpProducersLeft--;
                if (streamCtx->idmpProducersLeft == 0) {
                    return updateElementState(p, ST_LOAD_IDMP_STATS, 0);
                }
                /* Load next producer's PID */
                return updateElementState(p, ST_LOAD_IDMP_NEXT_PRODUCER, 0);
            }
        } /* fall-thru */
        case ST_LOAD_IDMP_NEXT_ENTRY:
            /* Load next entry's IID */
            return subElementCall(p, PE_RAW_STRING, ST_LOAD_IDMP_ENTRY_IID_RETURN);

        case ST_LOAD_IDMP_ENTRY_IID_RETURN: {
            size_t iidLenUnused;
            unsigned char *iidUnused;
            int written = 0;
            uint64_t dummyVal;

            subElementCallEnd(p, (char **) &iidUnused, &iidLenUnused);
            IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 2));

            /* Load the associated stream ID (ms + seq) */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));

            /*** ENTER SAFE STATE ***/
            IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

            streamCtx->idmpEntriesLeft--;
            /* if more entries, load next entry's IID */
            if (streamCtx->idmpEntriesLeft > 0)
                return updateElementState(p, ST_LOAD_IDMP_NEXT_ENTRY, 0);

            streamCtx->idmpProducersLeft--;
            /* if more producers, load next producer's PID */
            if (streamCtx->idmpProducersLeft > 0)
                return updateElementState(p, ST_LOAD_IDMP_NEXT_PRODUCER, 0);

            /* done with IDMP data. Load stats */
            return updateElementState(p, ST_LOAD_IDMP_STATS, 0);
        }

        case ST_LOAD_IDMP_STATS: {
            int written = 0;
            uint64_t dummyVal;
            IF_NOT_OK_RETURN(aggMakeRoom(p, LONG_STR_SIZE * 2));

            /* Load all-time count of IIDs added */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));
            /* Load all-time count of duplicate IIDs detected */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &dummyVal, (unsigned char *) (rawCtx->at + written), &written));

            /*** ENTER SAFE STATE ***/
            IF_NOT_OK_RETURN(aggUpdateWritten(p, written));

            return nextParsingElement(p, PE_RAW_END_KEY); /* done */
        }

        default:
            RDB_reportError(p, RDB_ERR_STREAM_INVALID_STATE,
                            "elementRawStreamLP() : Invalid parsing element state: %d.", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

/* Capture raw key metadata (RDB +v13) bytes using the bulk aggregator.
 * Format: opcode(243) + NUM_CLASSES + for each class: 4-byte CLASS_SPEC + VALUE + EOF marker.
 * The VALUE uses module opcodes (SINT, UINT, FLOAT, DOUBLE, STRING).
 * The aggregated data will be kept for raw level (prepended to key data) or
 * discarded for struct/data level (via aggReset in elementNewKey()). */
RdbStatus elementRawKeyMeta(RdbParser *p) {
    enum RAW_KEY_META_STATES {
        ST_RAW_KEY_META_OPCODE = 0,
        /* Following enums are aligned to module-opcodes to save mapping. */
        ST_RAW_KEY_META_OPCODE_SINT   = RDB_MODULE_OPCODE_SINT,
        ST_RAW_KEY_META_OPCODE_UINT   = RDB_MODULE_OPCODE_UINT,
        ST_RAW_KEY_META_OPCODE_FLOAT  = RDB_MODULE_OPCODE_FLOAT,
        ST_RAW_KEY_META_OPCODE_DOUBLE = RDB_MODULE_OPCODE_DOUBLE,
        ST_RAW_KEY_META_OPCODE_STRING_CALL_STR = RDB_MODULE_OPCODE_STRING,

        ST_RAW_KEY_META_OPCODE_STRING_STR_RETURN, /* return from sub-element string parsing */
        ST_RAW_KEY_META_NUM_CLASSES,
        ST_RAW_KEY_META_CLASS_SPEC,
        ST_RAW_KEY_META_NEXT_OPCODE
    };

    RawContext *rawCtx = &p->rawCtx;
    ElementKeyCtx *keyCtx = &p->elmCtx.key;

    while (1) {
        switch (p->elmCtx.state) {
            case ST_RAW_KEY_META_OPCODE: {
                /* Initialize aggregator and store the opcode byte (243).
                 * Note: We don't call cbHandleBegin here because key metadata
                 * is not a separate key - it will be prepended to the actual
                 * key's raw data when cbHandleBegin is called for that key.
                 * Set aggType to AGG_TYPE_ENTIRE_DATA so that sub-element calls
                 * to cbHandleBegin (e.g., from elementRawString) are ignored. */
                IF_NOT_OK_RETURN(aggReset(p));
                rawCtx->aggType = AGG_TYPE_ENTIRE_DATA;
                rawCtx->at[0] = (char) RDB_OPCODE_KEY_META;
                IF_NOT_OK_RETURN(aggUpdateWritten(p, 1));
                updateElementState(p, ST_RAW_KEY_META_NUM_CLASSES, 0); 
            } /* fall-thru */
            case ST_RAW_KEY_META_NUM_CLASSES: {
                uint64_t numClasses;
                int len = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 10)); /* numClasses<8, actually fits in 1 byte */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &numClasses, (unsigned char *) rawCtx->at, &len));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));

                keyCtx->metaClassesLeft = numClasses;
                p->elmCtx.key.info.numMeta = numClasses;
                
                if (numClasses == 0)
                    return nextParsingElement(p, PE_NEXT_RDB_TYPE);
                updateElementState(p, ST_RAW_KEY_META_CLASS_SPEC, 0); 
            } /* fall-thru */
            case ST_RAW_KEY_META_CLASS_SPEC: {
                BulkInfo *binfo;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 4));
                IF_NOT_OK_RETURN(rdbLoad(p, 4, RQ_ALLOC_REF, rawCtx->at, &binfo));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, 4));
                updateElementState(p, ST_RAW_KEY_META_NEXT_OPCODE, 0);
                break;
            }
            case ST_RAW_KEY_META_OPCODE_SINT:
            case ST_RAW_KEY_META_OPCODE_UINT: {
                uint64_t val;
                int len = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &val, (unsigned char *) rawCtx->at, &len));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));
                updateElementState(p, ST_RAW_KEY_META_NEXT_OPCODE, 0);
                break;
            }
            case ST_RAW_KEY_META_OPCODE_FLOAT: {
                IF_NOT_OK_RETURN(aggMakeRoom(p, sizeof(float)));
                IF_NOT_OK_RETURN(rdbLoadFloatValue(p, (float *) rawCtx->at));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(float)));
                updateElementState(p, ST_RAW_KEY_META_NEXT_OPCODE, 0);
                break;
            }
            case ST_RAW_KEY_META_OPCODE_DOUBLE: {
                IF_NOT_OK_RETURN(aggMakeRoom(p, sizeof(double)));
                IF_NOT_OK_RETURN(rdbLoadBinaryDoubleValue(p, (double *) rawCtx->at));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, sizeof(double)));
                updateElementState(p, ST_RAW_KEY_META_NEXT_OPCODE, 0);
                break;
            }
            case ST_RAW_KEY_META_OPCODE_STRING_CALL_STR: {
                /* call raw string as subelement */
                return subElementCall(p, PE_RAW_STRING, ST_RAW_KEY_META_OPCODE_STRING_STR_RETURN);
            }

            case ST_RAW_KEY_META_OPCODE_STRING_STR_RETURN: {
                /*** ENTER SAFE STATE (no rdb read)***/
                size_t len;
                char *dataRet;
                subElementCallEnd(p, &dataRet, &len);
                updateElementState(p, ST_RAW_KEY_META_NEXT_OPCODE, 1);
                break;
            }
            case ST_RAW_KEY_META_NEXT_OPCODE: {
                uint64_t opcode = 0;
                int len = 0;
                IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &opcode, (unsigned char *) rawCtx->at, &len));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, len));

                if ((int) opcode != RDB_MODULE_OPCODE_EOF) {
                    /* Valid cast. Took care to align opcode with states */
                    if (opcode >= RDB_MODULE_OPCODE_SINT && opcode <= RDB_MODULE_OPCODE_STRING) {
                        updateElementState(p, (int) opcode, 0);
                    } else {
                        RDB_reportError(p, RDB_ERR_MODULE_INVALID_STATE,
                            "elementRawKeyMeta(): Invalid module opcode: %llu", (unsigned long long)opcode);
                        return RDB_STATUS_ERROR;
                    }
                    break;
                }

                /* EOF for this class, check if more classes */
                keyCtx->metaClassesLeft--;
                if (keyCtx->metaClassesLeft > 0) {
                    updateElementState(p, ST_RAW_KEY_META_CLASS_SPEC, 0);
                    break;
                }
                
                /* All classes parsed. Transition to next rdb type */
                return nextParsingElement(p, PE_NEXT_RDB_TYPE);
            }
            default:
                RDB_reportError(p, RDB_ERR_MODULE_INVALID_STATE,
                    "elementRawKeyMeta(): Invalid parsing element state: %d.", p->elmCtx.state);
                return RDB_STATUS_ERROR;
        }
    }
}

/* Walk RDB_TYPE_ARRAY at raw level, aggregating every byte for RESTORE.
 *
 * The raw path doesn't interpret element values, but it still must read each
 * (idx, type_tag, payload) tuple because there is no aggregate length prefix
 * — only the per-element walk advances the byte counter to the end of the
 * key's value. */
RdbStatus elementRawArray(RdbParser *p) {
    enum RAW_ARRAY_STATES {
        ST_RAW_ARRAY_HEADER = 0,         /* read count + insert_idx_flag (+ optional insert_idx) */
        ST_RAW_ARRAY_NEXT_ELEMENT,       /* read idx + type_tag + (INT/FLOAT payload) or dispatch to sub-element */
        ST_RAW_ARRAY_STR_RETURN,         /* return from PE_RAW_STRING sub-element (SDS / SMALLSTR) */
    };

    ElementRawArrayCtx *arCtx = &p->elmCtx.rawArray;
    RawContext *rawCtx = &p->rawCtx;

    switch (p->elmCtx.state) {

        case ST_RAW_ARRAY_HEADER: {
            uint64_t count, insertFlag;
            int headerLen = 0;

            /* worst case: 3 * 9-byte length prefixes */
            IF_NOT_OK_RETURN(aggMakeRoom(p, 32));

            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &count,
                                        (unsigned char *) rawCtx->at, &headerLen));
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &insertFlag,
                                        (unsigned char *) rawCtx->at + headerLen, &headerLen));

            if (count == 0) {
                RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                "elementRawArray(): array count == 0 is invalid");
                return RDB_STATUS_ERROR;
            }
            if (insertFlag > 1) {
                RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                "elementRawArray(): invalid insert_idx_flag %llu",
                                (unsigned long long) insertFlag);
                return RDB_STATUS_ERROR;
            }

            if (insertFlag == 1) {
                uint64_t insertIdx;
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &insertIdx,
                                            (unsigned char *) rawCtx->at + headerLen, &headerLen));
            }

            /*** ENTER SAFE STATE ***/

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));

            arCtx->elementsLeft = count;
            updateElementState(p, ST_RAW_ARRAY_NEXT_ELEMENT, 0);
        } /* fall-thru */

        case ST_RAW_ARRAY_NEXT_ELEMENT: {
            uint64_t idx, typeTag;
            int idxEncoded = 0;
            int written = 0;

            if (arCtx->elementsLeft == 0)
                return nextParsingElement(p, PE_RAW_END_KEY); /* done */

            /* worst case: 2 * 9-byte length prefixes + 8-byte INT/FLOAT payload = 26 */
            IF_NOT_OK_RETURN(aggMakeRoom(p, 32));
            IF_NOT_OK_RETURN(rdbLoadLen(p, &idxEncoded, &idx,
                                        (unsigned char *) rawCtx->at, &written));
            if (idxEncoded || idx == ((uint64_t)~0ULL)) {
                RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                "elementRawArray(): invalid array index %llu (encoded=%d)",
                                (unsigned long long) idx, idxEncoded);
                return RDB_STATUS_ERROR;
            }
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &typeTag,
                                        (unsigned char *) rawCtx->at + written, &written));

            switch (typeTag) {
                case AR_RDB_TAG_INT:
                case AR_RDB_TAG_FLOAT: {
                    /* Both carry 8 raw bytes (int64 LE / IEEE 754 double).
                     * Read inline and defer aggUpdateWritten until both the
                     * idx+type_tag and the payload have been consumed — that
                     * way a WAIT_MORE_DATA during the 8-byte read replays the
                     * whole case (length-prefix reads come from the bulk-pool
                     * with the same data) and aggUpdateWritten fires exactly
                     * once on the successful path. */
                    BulkInfo *binfo;
                    IF_NOT_OK_RETURN(rdbLoad(p, sizeof(int64_t), RQ_ALLOC_REF,
                                             rawCtx->at + written, &binfo));
                    /*** ENTER SAFE STATE ***/
                    IF_NOT_OK_RETURN(aggUpdateWritten(p, written + sizeof(int64_t)));
                    arCtx->elementsLeft--;
                    return updateElementState(p, ST_RAW_ARRAY_NEXT_ELEMENT, 0);
                }
                case AR_RDB_TAG_SDS:
                case AR_RDB_TAG_SMALLSTR:
                    /*** ENTER SAFE STATE ***/
                    IF_NOT_OK_RETURN(aggUpdateWritten(p, written));
                    return subElementCall(p, PE_RAW_STRING, ST_RAW_ARRAY_STR_RETURN);
                default:
                    RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                                    "elementRawArray(): unknown array element type_tag %llu",
                                    (unsigned long long) typeTag);
                    return RDB_STATUS_ERROR;
            }
        }

        case ST_RAW_ARRAY_STR_RETURN: {
            /*** ENTER SAFE STATE (no rdb read) ***/
            size_t len;
            unsigned char *unused;
            subElementCallEnd(p, (char **) &unused, &len);
            arCtx->elementsLeft--;
            return updateElementState(p, ST_RAW_ARRAY_NEXT_ELEMENT, 1);
        }

        default:
            RDB_reportError(p, RDB_ERR_ARRAY_INVALID_STATE,
                            "elementRawArray(): invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

/*** hash templates (v15): raw -> self-contained RESTORE ***/

/* RDB_TYPE_BITMAP at raw level: [byte_len][string: serialized Roaring bitmap].
 * Passed through as is, after an integrity check. */
RdbStatus elementRawBitmap(RdbParser *p) {
    enum RAW_BITMAP_STATES {
        ST_RAW_BITMAP_HEADER = 0,   /* read byte_len, then call PE_RAW_STRING as sub-element */
        ST_RAW_BITMAP_STR_RETURN,   /* integ check of the returned string from PE_RAW_STRING */
    };

    ElementRawBitmapCtx *bmCtx = &p->elmCtx.rawBitmap;

    switch (p->elmCtx.state) {

        case ST_RAW_BITMAP_HEADER: {
            uint64_t byteLen;
            int headerLen = 0;

            IF_NOT_OK_RETURN(aggMakeRoom(p, 16)); /* worst case, 9 bytes length prefix */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &byteLen, (unsigned char *) p->rawCtx.at, &headerLen));

            /*** ENTER SAFE STATE ***/

            /* take care string won't propagate for having integrity check */
            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, headerLen));

            bmCtx->byteLen = byteLen;
            return subElementCall(p, PE_RAW_STRING, ST_RAW_BITMAP_STR_RETURN);
        }

        case ST_RAW_BITMAP_STR_RETURN: {
            size_t len;
            unsigned char *roaring;

            /*** ENTER SAFE STATE (no rdb read) ***/

            subElementCallEnd(p, (char **) &roaring, &len);
            IF_NOT_OK_RETURN(bitmapValidateIntegrity(p, roaring, len, bmCtx->byteLen, NULL));

            return nextParsingElement(p, PE_RAW_END_KEY); /* done */
        }

        default:
            RDB_reportError(p, RDB_ERR_BITMAP_INVALID_STATE,
                            "elementRawBitmap(): invalid parsing element state: %d", p->elmCtx.state);
            return RDB_STATUS_ERROR;
    }
}

/* RDB_TYPE_HASH_TMPL_ARRAY_REF at raw level: [id][value_1]...[value_N] ->
 * self-contained RDB_TYPE_HASH_TMPL_ARRAY payload for RESTORE. */
RdbStatus elementRawHashTmplArrayRef(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    enum { ST_HDR = 0, ST_NEXT };

    switch (ctx->state) {
        case ST_HDR: {
            uint64_t id;
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &id, NULL, NULL));

            /*** ENTER SAFE STATE ***/

            HashTemplate *t = hashTemplateGetById(p, id);
            if (t == NULL) return RDB_STATUS_ERROR;

            IF_NOT_OK_RETURN(aggWriteTmplHeader(p, t, RDB_TYPE_HASH_TMPL_ARRAY));
            ctx->hashTmpl.tmpl = t;
            ctx->hashTmpl.numFields = t->fieldCount;
            ctx->hashTmpl.visitingField = 0;
            updateElementState(p, ST_NEXT, 0);
        }
        /* fall-thru */
        case ST_NEXT: {
            while (ctx->hashTmpl.visitingField < ctx->hashTmpl.numFields) {
                BulkInfo *valueBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &valueBulk));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggWriteRawString(p, valueBulk->ref, valueBulk->len));
                ctx->hashTmpl.visitingField++;
                updateElementState(p, ST_NEXT, 0);
            }
            return nextParsingElement(p, PE_RAW_END_KEY);
        }
        default:
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "elementRawHashTmplArrayRef(): invalid state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/* RDB_TYPE_HASH_TMPL_LP_REF at raw level: listpack blob whose first entry is the
 * template id and the rest are values -> self-contained RDB_TYPE_HASH_TMPL_LP
 * payload for RESTORE. The self-contained LP values blob has the exact same
 * layout as the REF blob (leading id entry + values), so it is copied verbatim
 * after the field section - the LP encoding (and its memory cost) is preserved
 * on the destination. The whole blob loads in one shot, so a single pass. */
RdbStatus elementRawHashTmplLpRef(RdbParser *p) {
    BulkInfo *lpBulk, *srcBulk;
    IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &lpBulk));

    /*** ENTER SAFE STATE ***/

    /* Validate and read an upgraded copy if needed (RDB v14/15 compact backlen)
     * but forward the source bytes verbatim, as any other RAW listpack. */
    srcBulk = lpBulk;
    IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &lpBulk));

    unsigned char *lp = (unsigned char *) lpBulk->ref;
    if (!lpValidateIntegrity(lp, lpBulk->len, p->deepIntegCheck, NULL, NULL)) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementRawHashTmplLpRef(): listpack integrity check failed");
        return RDB_STATUS_ERROR;
    }

    unsigned char *iter = lpFirst(lp);
    unsigned int slen;
    long long idVal;
    if (iter == NULL || lpGetValue(iter, &slen, &idVal) != NULL || idVal < 0) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementRawHashTmplLpRef(): missing/invalid template id entry");
        return RDB_STATUS_ERROR;
    }

    HashTemplate *t = hashTemplateGetById(p, (uint64_t) idVal);
    if (t == NULL) return RDB_STATUS_ERROR;

    if (lpLength(lp) != t->fieldCount + 1) {
        RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                        "elementRawHashTmplLpRef(): listpack has %lu entries, expected %llu",
                        lpLength(lp), (unsigned long long) (t->fieldCount + 1));
        return RDB_STATUS_ERROR;
    }

    IF_NOT_OK_RETURN(aggWriteTmplHeader(p, t, RDB_TYPE_HASH_TMPL_LP));
    /* Emit the values listpack (id entry + values) verbatim. */
    IF_NOT_OK_RETURN(aggWriteRawString(p, srcBulk->ref, srcBulk->len));

    return nextParsingElement(p, PE_RAW_END_KEY);
}

/* RDB_TYPE_HASH_TMPL_LP / _ARRAY (self-contained) at raw level. The payload is
 * already self-contained (field names inline, no template-section reference), so
 * it is re-emitted structurally for RESTORE - the type byte and value encoding
 * are preserved. Layout walked: [fields_fmt][field names][values]. String length
 * prefixes are re-encoded canonically (as the REF raw handlers do). */
RdbStatus elementRawHashTmplSelfContained(RdbParser *p) {
    ElementCtx *ctx = &p->elmCtx;
    ElementHashTmplCtx *h = &ctx->hashTmpl;
    RawContext *rawCtx = &p->rawCtx;
    enum { ST_FMT = 0, ST_FIELDS_RAW_LOOP, ST_VALUES_ARRAY, ST_VALUES_LP };

    switch (ctx->state) {
        case ST_FMT: {
            uint64_t fmt, count = 0;
            int hdrLen = 0, cntLen = 0;

            /* Reserve room for both length words up front so the two reads stay
             * contiguous. */
            IF_NOT_OK_RETURN(aggMakeRoom(p, 18)); /* worst case 9 bytes each for fmt + count */
            IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &fmt, (unsigned char *) rawCtx->at, &hdrLen));

            if (fmt == 1) {
                /* FIELDS_RAW: [count] then count field-name strings. */
                IF_NOT_OK_RETURN(rdbLoadLen(p, NULL, &count,
                                            (unsigned char *) rawCtx->at + hdrLen, &cntLen));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(hashTmplValidateFieldCount(p, count, NULL));
                IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
                IF_NOT_OK_RETURN(aggUpdateWritten(p, hdrLen + cntLen));
                h->numFields = count;
                h->visitingField = 0;
                return updateElementState(p, ST_FIELDS_RAW_LOOP, 0);
            }

            if (fmt != 0) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "Unknown hash-template fields format %llu",
                                (unsigned long long) fmt);
                return RDB_STATUS_ERROR;
            }

            /* FIELDS_LP: one listpack blob of field names. Read it so we can
             * validate it and count the fields (needed for the ARRAY value
             * section). */
            BulkInfo *blobBulk, *srcBulk;
            IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &blobBulk));

            /*** ENTER SAFE STATE ***/

            /* Validate/read an upgraded copy if needed, forward source verbatim */
            srcBulk = blobBulk;
            IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &blobBulk));

            unsigned char *blob = (unsigned char *) blobBulk->ref;
            if (blobBulk->len == 0 ||
                !lpValidateIntegrity(blob, blobBulk->len, p->deepIntegCheck, NULL, NULL)) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementRawHashTmplSelfContained(): field blob integrity check failed");
                return RDB_STATUS_ERROR;
            }
            IF_NOT_OK_RETURN(hashTmplValidateFieldCount(p, lpLength(blob), NULL));

            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
            IF_NOT_OK_RETURN(aggUpdateWritten(p, hdrLen));  /* fields_fmt byte */
            IF_NOT_OK_RETURN(aggWriteRawString(p, srcBulk->ref, srcBulk->len));
            h->numFields = lpLength(blob);
            h->visitingField = 0;
            return updateElementState(p,
                (p->currOpcode == RDB_TYPE_HASH_TMPL_LP) ? ST_VALUES_LP : ST_VALUES_ARRAY, 0);
        }

        case ST_FIELDS_RAW_LOOP: {
            while (h->visitingField < h->numFields) {
                BulkInfo *fieldBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &fieldBulk));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggWriteRawString(p, fieldBulk->ref, fieldBulk->len));
                h->visitingField++;
                updateElementState(p, ST_FIELDS_RAW_LOOP, 0);
            }
            h->visitingField = 0;
            return updateElementState(p,
                (p->currOpcode == RDB_TYPE_HASH_TMPL_LP) ? ST_VALUES_LP : ST_VALUES_ARRAY, 0);
        }

        case ST_VALUES_ARRAY: {
            while (h->visitingField < h->numFields) {
                BulkInfo *valueBulk;
                IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &valueBulk));

                /*** ENTER SAFE STATE ***/

                IF_NOT_OK_RETURN(aggWriteRawString(p, valueBulk->ref, valueBulk->len));
                h->visitingField++;
                updateElementState(p, ST_VALUES_ARRAY, 0);
            }
            return nextParsingElement(p, PE_RAW_END_KEY);
        }

        case ST_VALUES_LP: {
            BulkInfo *lpBulk, *srcBulk;
            IF_NOT_OK_RETURN(rdbLoadString(p, RQ_ALLOC_APP_BULK, NULL, &lpBulk));

            /*** ENTER SAFE STATE ***/

            /* Validate/read an upgraded copy if needed, forward source verbatim */
            srcBulk = lpBulk;
            IF_NOT_OK_RETURN(rdbUpgradeListpack(p, &lpBulk));

            unsigned char *lp = (unsigned char *) lpBulk->ref;
            if (!lpValidateIntegrity(lp, lpBulk->len, p->deepIntegCheck, NULL, NULL)) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementRawHashTmplSelfContained(): values listpack integrity check failed");
                return RDB_STATUS_ERROR;
            }
            if (lpLength(lp) != h->numFields + 1) {
                RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                                "elementRawHashTmplSelfContained(): listpack has %lu entries, expected %llu",
                                lpLength(lp), (unsigned long long) (h->numFields + 1));
                return RDB_STATUS_ERROR;
            }
            IF_NOT_OK_RETURN(aggWriteRawString(p, srcBulk->ref, srcBulk->len));
            return nextParsingElement(p, PE_RAW_END_KEY);
        }

        default:
            RDB_reportError(p, RDB_ERR_HASH_TMPL_INVLD,
                            "elementRawHashTmplSelfContained(): invalid state: %d", ctx->state);
            return RDB_STATUS_ERROR;
    }
}

/*** various functions ***/

static inline RdbStatus cbHandleFrag(RdbParser *p, BulkInfo *binfo) {

    if (likely(binfo->written)) {
        /* Update current buffer len to be actual usage */
        binfo->len = binfo->written;
        ((char *)binfo->ref)[binfo->written] = '\0';

        registerAppBulkForNextCb(p, binfo);
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_RAW, rdbRaw.handleFrag, binfo->ref);
    }

    return RDB_STATUS_OK;
}

void rehandleReplayDone(RdbParser *p) {
    aggFlushBulks(p);
}

static inline RdbStatus cbHandleBegin(RdbParser *p, size_t size) {

    /* if aggType already initialized, then it is sub-element call. Ignore. */
    if (p->rawCtx.aggType != AGG_TYPE_UNINIT)
        return RDB_STATUS_OK;

    if (size == DATA_SIZE_UNKNOWN_AHEAD) {
        p->rawCtx.aggType = AGG_TYPE_ENTIRE_DATA;

        /* TODO: add configuration to avoid aggregation, in case app doens't need
         * to know ahead the size of payload, for example, when it only stores
         * the data to a file */
    } else {
        /* we know the total size of type. No need to aggregate it entirely */
        p->rawCtx.aggType = AGG_TYPE_PARTIALLY;
        CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_RAW, rdbRaw.handleBegin, size);
    }
    return RDB_STATUS_OK;
}

static inline RdbStatus cbHandleEnd(RdbParser *p) {
    /*** ENTER SAFE STATE (no rdb read) ***/
    ElementRawModuleAux *ma = &p->elmCtx.rawModAux;
    RawContext *ctx = &p->rawCtx;

    /* if aggregated entire type then only now parser knows to report totalSize */
    if (ctx->aggType == AGG_TYPE_ENTIRE_DATA) {

        /* if module-aux, then report special module-aux begin */
        if (p->currOpcode == RDB_OPCODE_MODULE_AUX) {
            BulkInfo *bulkName;
            IF_NOT_OK_RETURN(allocFromCache(p, 9, RQ_ALLOC_APP_BULK, NULL, &bulkName));
            moduleTypeNameByID(bulkName->ref,ma->moduleid);
            registerAppBulkForNextCb(p, bulkName);
            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_RAW, rdbRaw.handleBeginModuleAux,
                             bulkName->ref,
                             ma->moduleid&1023,
                             ma->when, ctx->totalSize);
        } else {
            /* Key exceeded the max size but was not handed over yet (aggregation was not
             * verbatim). Hand it over now, replaying the entire aggregated value to DATA level */
            if (unlikely(ctx->totalSize > ctx->rehandleSize)) {
                RdbStatus st = rehandleNotify(p, ctx->totalSize);
                if (st == RDB_STATUS_REHANDLE)
                    return rehandleKeyRawToData(p);
                if (st != RDB_STATUS_OK)
                    return st;
            }
            CALL_HANDLERS_CB(p, NOP, RDB_LEVEL_RAW, rdbRaw.handleBegin, ctx->totalSize);
        }
    }

    /* report entire/leftover to cb handlers */
    for(int j = 0 ; j <= ctx->curBulkIndex ; ++j)
        IF_NOT_OK_RETURN(cbHandleFrag(p, ctx->bulkArray + j));

    aggFlushBulks(p);

    CALL_HANDLERS_CB_NO_ARGS(p, NOP, RDB_LEVEL_RAW, rdbRaw.handleEnd);
    return RDB_STATUS_OK;
}

static int ziplistValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p) {
    UNUSED(p);
    return ziplistValidateIntegrity(str, size, 1 /*p->deepIntegCheck*/, NULL, NULL);
}

static int listpackValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p) {
    return rdbLpValidateIntegrity(p, str, size, 1 /*p->deepIntegCheck*/, NULL, NULL);
}

static int zipmapValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p) {
    UNUSED(p);
    return zipmapValidateIntegrity(str, size, 1 /*p->deepIntegCheck*/);
}

static int intsetValidateIntegrityCb(unsigned char* str, size_t size, RdbParser *p) {
    UNUSED(p);
    return intsetValidateIntegrity(str, size, 1);
}

static RdbStatus singleStringTypeHandling(RdbParser *p,
                                          singleStringTypeValidateCb validateCb,
                                          int digestHdrSize,
                                          char *callerName) {
    BulkInfo *binfo;
    enum RAW_SINGLE_STRING_TYPE_STATES {
        ST_RAW_SSTYPE_START=0,
        ST_RAW_SSTYPE_CALL_STR, /* Call PE_RAW_STRING as sub-element */
        ST_RAW_SSTYPE_RET_FROM_STR, /* integ check of the returned string from PE_RAW_STRING */
    };

    switch  (p->elmCtx.state) {
        case ST_RAW_SSTYPE_START:
            if (digestHdrSize) {
                IF_NOT_OK_RETURN(aggMakeRoom(p, digestHdrSize));
                IF_NOT_OK_RETURN(rdbLoad(p, digestHdrSize, RQ_ALLOC_REF, p->rawCtx.at, &binfo));
                /*** ENTER SAFE STATE ***/
                IF_NOT_OK_RETURN(aggUpdateWritten(p, digestHdrSize));
            }
            /* take care string won't propagate for having integrity check */
            IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));

            /* call raw string as subelement */
            return subElementCall(p, PE_RAW_STRING, ST_RAW_SSTYPE_RET_FROM_STR);

        case ST_RAW_SSTYPE_RET_FROM_STR: {
            size_t len;
            unsigned char *encodedNode;

            /*** ENTER SAFE STATE ***/

            /* return from sub-element string parsing */
            subElementCallEnd(p, (char **) &encodedNode, &len);

            if (!validateCb(((unsigned char*)encodedNode), len, p)) {
                RDB_reportError(p, RDB_ERR_SSTYPE_INTEG_CHECK, "%s() : integrity check failed", callerName);
                return RDB_STATUS_ERROR;
            }

            return nextParsingElement(p, PE_RAW_END_KEY); /* done */
        }

        default:
            RDB_reportError(p, RDB_ERR_SSTYPE_INVALID_STATE,
                            "%s() : invalid parsing element state: %d", callerName, p->elmCtx.state);
            return RDB_STATUS_ERROR;

    }
}

/*** raw aggregator of data ***/

/* Write an RDB length-encoded integer into the raw aggregation buffer. */
static RdbStatus aggWriteLen(RdbParser *p, uint64_t len) {
    unsigned char buf[9];
    int n;
    p->rawCtx.rewritten = 1; /* re-encoded. Aggregated bytes are no longer a copy of the bytes read */
    if (len < (1 << 6)) {
        buf[0] = (RDB_6BITLEN << 6) | (len & 0xFF);
        n = 1;
    } else if (len < (1 << 14)) {
        buf[0] = (RDB_14BITLEN << 6) | ((len >> 8) & 0xFF);
        buf[1] = len & 0xFF;
        n = 2;
    } else if (len <= UINT32_MAX) {
        buf[0] = RDB_32BITLEN;
        buf[1] = (len >> 24) & 0xFF; buf[2] = (len >> 16) & 0xFF;
        buf[3] = (len >> 8) & 0xFF;  buf[4] = len & 0xFF;
        n = 5;
    } else {
        buf[0] = RDB_64BITLEN;
        for (int i = 0; i < 8; i++) buf[1 + i] = (len >> (56 - 8 * i)) & 0xFF;
        n = 9;
    }
    IF_NOT_OK_RETURN(aggMakeRoom(p, n));
    memcpy(p->rawCtx.at, buf, n);
    return aggUpdateWritten(p, n);
}

/* Write an RDB string (length prefix + raw bytes) into the aggregation buffer. */
static RdbStatus aggWriteRawString(RdbParser *p, const unsigned char *s, size_t len) {
    IF_NOT_OK_RETURN(aggWriteLen(p, len));
    IF_NOT_OK_RETURN(aggMakeRoom(p, len));
    memcpy(p->rawCtx.at, s, len);
    return aggUpdateWritten(p, len);
}

/* Rewrite the already-aggregated REF type byte to 'selfContainedType' and
 * append the self-contained field section: [fields_fmt=1(FIELDS_RAW)][count]
 * [field_1]...[field_N]. Values are appended by the caller. The output form
 * matches the source REF form (LP_REF->LP, ARRAY_REF->ARRAY) so the destination
 * keeps the same memory encoding. */
static RdbStatus aggWriteTmplHeader(RdbParser *p, HashTemplate *t, int selfContainedType) {
    p->rawCtx.rewritten = 1; /* aggregated bytes are no longer a copy of the bytes read */
    p->rawCtx.at[-1] = (char) selfContainedType; /* was the *_REF type byte */
    IF_NOT_OK_RETURN(cbHandleBegin(p, DATA_SIZE_UNKNOWN_AHEAD));
    IF_NOT_OK_RETURN(aggWriteLen(p, 1));                /* fields_fmt = FIELDS_RAW */
    IF_NOT_OK_RETURN(aggWriteLen(p, t->fieldCount));
    for (uint64_t i = 0; i < t->fieldCount; i++)
        IF_NOT_OK_RETURN(aggWriteRawString(p, t->fields[i], t->fieldLens[i]));
    return RDB_STATUS_OK;
}

/* The aggregated raw size of a key exceeded RDB_setMaxRawSize() and RDB_setRawKeyRehandle()
 * was called. Call the callbacks (once per key), and tell them whether the key can be
 * re-handled at DATA level. If it can, return RDB_STATUS_REHANDLE (the aggregated bytes
 * are replayed there, see rehandleKeyRawToData()). Otherwise the callbacks decide whether to
 * fail the key. Without callbacks it fails. */
static RdbStatus rehandleNotify(RdbParser *p, size_t size) {
    RawContext *ctx = &p->rawCtx;

    /* Not for: module keys (cannot be parsed at DATA level), strings (nothing to gain,
     * a command sends it whole as well), key-metadata (RDB v13+) aggregated ahead of the
     * type byte (is not conveyed to DATA level, don't silently drop it), no DATA handlers */
    int canRehandle = (p->currOpcode != RDB_TYPE_MODULE_2) && (p->currOpcode != RDB_TYPE_STRING) &&
                      (p->numHandlers[RDB_LEVEL_DATA] != 0) && (ctx->valueOffset <= 1);

    ctx->rehandleSize = SIZE_MAX;
    for (RehandleNotifier *n = p->rehandle.notifiers; n ; n = n->next) {
        RdbRes res = n->cb(p, n->userData, size, canRehandle);
        if (unlikely(res != RDB_OK && res != RDB_OK_DONT_PROPAGATE)) {
            p->errorCode = res;
            return RDB_STATUS_ERROR;
        }
    }

    if (canRehandle)
        return RDB_STATUS_REHANDLE;

    if (p->rehandle.notifiers == NULL) {
        RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY, "Maximum raw length exceeded for key (len=%zu)",
                        size);
        return RDB_STATUS_ERROR;
    }
    return RDB_STATUS_OK;
}

static RdbStatus aggUpdateWritten(RdbParser *p, size_t bytesWritten) {
    RawContext *ctx = &p->rawCtx;

    p->rawCtx.at += bytesWritten;
    p->rawCtx.totalSize += bytesWritten;
    ctx->bulkArray[ctx->curBulkIndex].written += bytesWritten;

    /* maxRawSize is enforced here, on the bytes that were really written. aggMakeRoom()
     * cannot do it for small requests, which are worst-case reservations. */
    if (unlikely(ctx->totalSize > p->maxRawSize) &&
        !(p->rehandle.enabled && p->currOpcode != RDB_OPCODE_MODULE_AUX)) {
        RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
                        "Maximum raw length exceeded for key (len=%zu)", ctx->totalSize);
        return RDB_STATUS_ERROR;
    }

    /* Key (not entirely read) passed the max size. Notify, and if it is handed over then
     * abandon the current RAW parsing element (RDB_STATUS_REHANDLE is propagated to main
     * loop, that moves the key to DATA level, reading the rest of it directly from the
     * reader). Called at a safe state. Replay is possible only if aggregated bytes are
     * exactly the bytes that were read since the value started. Otherwise postpone the
     * decision to handleBegin. */
    if (unlikely(ctx->totalSize > ctx->rehandleSize) && (ctx->aggType == AGG_TYPE_ENTIRE_DATA)) {
        if (ctx->rewritten ||
            (p->bytesRead - ctx->bytesReadAtValue) != (ctx->totalSize - ctx->valueOffset))
            return RDB_STATUS_OK;
        return rehandleNotify(p, ctx->totalSize);
    }

    /* if filled-up at least first buffer, only then it worth to forward */
    if (unlikely(ctx->curBulkIndex > 0)) {
        /* If not required to agg entire type data then pass what aggregated so far */
        if (ctx->aggType == AGG_TYPE_PARTIALLY) {
            for (int i = 0 ; i <= ctx->curBulkIndex ; ++i) {
                IF_NOT_OK_RETURN(cbHandleFrag(p, ctx->bulkArray + i));
            }

            aggFlushBulks(p);
            IF_NOT_OK_RETURN(aggAllocFirstBulk(p));
        }
    }
    return RDB_STATUS_OK;
}

static RdbStatus aggMakeRoom(RdbParser *p, size_t numBytesRq) {
    RawContext *ctx = &p->rawCtx;
    BulkInfo *currBuff = ctx->bulkArray + ctx->curBulkIndex;
    size_t freeRoomLeft = currBuff->len - currBuff->written;

    /* Never expected. Otherwise `freeRoomLeft` wraps and any request looks satisfied */
    if (unlikely(currBuff->written > currBuff->len)) {
        RDB_reportError(p, RDB_ERR_GENERAL, "aggMakeRoom(): aggregated buffer overrun");
        return RDB_STATUS_ERROR;
    }

    /* Hard ceiling, regardless of maxRawSize and rehandle. A file-controlled length must
     * never wrap the arithmetic here, or in the allocators (len+1, header+len). */
    if (unlikely(ctx->totalSize > AGG_HARD_MAX || numBytesRq > AGG_HARD_MAX - ctx->totalSize)) {
        RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
                        "Maximum raw length exceeded for key (requested=%zu)", numBytesRq);
        return RDB_STATUS_ERROR;
    }

    /* If RDB_setRawKeyRehandle() was called, then a key isn't failed here. Once it exceeds
     * the max size it is re-handled or failed by rehandleNotify(). Subtraction form, no wrap.
     * A small request is a worst-case reservation (e.g. 9 bytes for a length that takes 1)
     * and must not fail a key that fits. For those aggUpdateWritten() enforces the limit. */
    if (unlikely(ctx->totalSize > p->maxRawSize ||
                 (numBytesRq > AGG_MAX_RESERVE && numBytesRq > p->maxRawSize - ctx->totalSize)) &&
        !(p->rehandle.enabled && p->currOpcode != RDB_OPCODE_MODULE_AUX)) {
        RDB_reportError(p, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY, "Maximum raw length exceeded for key (len=%zu)",
                        ctx->totalSize + numBytesRq);
        return RDB_STATUS_ERROR;
    }

    /* fill-up current buffer before attempting to allocate new one */
    if (likely(freeRoomLeft >= numBytesRq))
        return RDB_STATUS_OK;

    /* determine next buffer size to allocate. Factor x2 up-to 1mb, x1.5 upto
     * 256mb, or x1.2 above it. With 96 entries for bulkArray, it is sufficient
     * for at least 100TB */
    size_t len = (currBuff->len > numBytesRq) ? currBuff->len : numBytesRq;
    size_t nextBufSize = likely(len < (1<<20)) ? len * 2 : (len < (1<<28)) ? len + len / 2 : len + len / 5;
    if (nextBufSize < numBytesRq) nextBufSize = numBytesRq;

    ++(ctx->curBulkIndex);
    ++currBuff;

    bulkUnmanagedAlloc(p, nextBufSize, UNMNG_RQ_ALLOC_APP_BULK, NULL, currBuff);
    if (unlikely(currBuff->ref == NULL)) {
        --(ctx->curBulkIndex);
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC, "aggMakeRoom(): failed allocating %zu bytes", nextBufSize);
        return RDB_STATUS_ERROR;
    }
    ctx->at = ctx->bulkArray[ctx->curBulkIndex].ref;
    return RDB_STATUS_OK;
}

static inline RdbStatus aggReset(RdbParser *p) {
    /* Release bulks that are still aggregated. That is, key-metadata (RDB v13+) of a key
     * that is not handled at RAW level, or that was not followed by a key (corrupted) */
    aggFlushBulks(p);
    p->rawCtx.aggType = AGG_TYPE_UNINIT;
    p->rawCtx.rehandleSize = SIZE_MAX;
    return aggAllocFirstBulk(p);
}

static inline void aggFlushBulks(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;

    /* skip first static buffer */
    for (int i = 0; i <= ctx->curBulkIndex ; ++i)
        bulkUnmanagedFree(p, ctx->bulkArray + i);
}

static inline RdbStatus aggAllocFirstBulk(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;

    /* Allocate first bulk in bulkArray */
    if (p->mem.bulkAllocType == RDB_BULK_ALLOC_EXTERN) {
        /* If app configured explicitly to allocate RdbBulks by external allocation
         * function then it will be a waste to use "internal buffer" and then copy
         * it to "external buffer" (in order to pass RdbBulk to callbacks). Better
         * to allocate from start "external buffer". */
        bulkUnmanagedAlloc(p,
                           RAW_AGG_FIRST_EXTERN_BUFF_LEN,
                           UNMNG_RQ_ALLOC_APP_BULK,
                           NULL,
                           ctx->bulkArray);
    } else {
        /* If not configured explicitly to allocate RdbBulks by external allocation,
         * then only reference staticBulk for the first buffer. Will be bigger
         * buffer than the case that RDB_BULK_ALLOC_EXTERN is configured, because
         * the buffer is static and not really allocated each time. '-1' is because
         * the '\0' termination which is not counted.  */
        bulkUnmanagedAlloc(p,
                           RAW_AGG_FIRST_STATIC_BUFF_LEN - 1,
                           UNMNG_RQ_ALLOC_APP_BULK_REF,
                           ctx->staticBulk,
                           ctx->bulkArray);
    }

    ctx->at = ctx->bulkArray[0].ref;
    ctx->curBulkIndex = 0;
    ctx->totalSize = 0;

    /* Only an external allocation can fail. The static buffer is just referenced */
    if (unlikely(ctx->at == NULL)) {
        RDB_reportError(p, RDB_ERR_FAIL_ALLOC, "aggAllocFirstBulk(): failed allocating first buffer");
        return RDB_STATUS_ERROR;
    }
    return RDB_STATUS_OK;
}

void printAggAraryDbg(RdbParser *p) {
    RawContext *ctx = &p->rawCtx;
    for (int i = 0; i <= ctx->curBulkIndex ; ++i) {
        BulkInfo *b = ctx->bulkArray+i;
        printf("bulkArray[%d]: bulkType=%d ref=%p len=%zu written=%zu next=%p\n",
               i, b->bulkType, (void *)b->ref, b->len, b->written, (void *)b->next);
    }
}
