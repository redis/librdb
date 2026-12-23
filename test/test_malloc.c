#include <string.h>
#include <stdlib.h>
#include "test_common.h"

enum {
    CNT_CLONE_BULK,
    CNT_MALLOC_BULK,
    CNT_FREE_BULK,
    CNT_MALLOC_WRAPPER,
    CNT_REALLOC_WRAPPER,
    CNT_FREE_WRAPPER,
    CNT_MAX
};

int counters[CNT_MAX];

void *myCloneBulk(void *str, size_t len) {++counters[CNT_CLONE_BULK]; return xclone(str, len); }
void *myMallocBulk(size_t size) { ++counters[CNT_MALLOC_BULK]; return xmalloc(size); }
void myFreeBulk(void *ptr) { ++counters[CNT_FREE_BULK]; xfree(ptr); }

void *myMalloc (size_t size) { ++counters[CNT_MALLOC_WRAPPER]; return xmalloc(size); }
void *myRealloc (void *ptr, size_t size) { ++counters[CNT_REALLOC_WRAPPER]; return xrealloc(ptr, size); }
void myFree (void *ptr) { ++counters[CNT_FREE_WRAPPER]; xfree(ptr); }

static void test_extern_alloc(void **state) {
    UNUSED(state);
    RdbStatus  status;

    for (int bulkAllocType = 0 ; bulkAllocType < RDB_BULK_ALLOC_MAX ; ++bulkAllocType) {
        memset(counters, 0, sizeof(counters));

        RdbMemAlloc mem = {myMalloc, myRealloc, myFree,
                           bulkAllocType,   /* << change each iteration */
                           { myMallocBulk, myCloneBulk, myFreeBulk }
        };

        RdbParser *parser = RDB_createParserRdb(&mem);
        RDB_setLogLevel(parser, RDB_LOG_ERR);

        assert_non_null(RDBX_createReaderFile(parser, DUMP_FOLDER("single_key.rdb")));
        RdbxToJsonConf r2jConf = {
                .level = RDB_LEVEL_DATA,
                .encoding = RDBX_CONV_JSON_ENC_PLAIN,
                .includeAuxField = 1,
                .includeFunc = 0,
                .includeStreamMeta = 0,
                .flatten = 1,
        };
        assert_non_null(RDBX_createHandlersToJson(parser,
                                                  TMP_FOLDER("single_key.json"),
                                                  &r2jConf));
        while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
        assert_int_equal(status, RDB_STATUS_OK);
        RDB_deleteParser(parser);
        assert_json_equal(TMP_FOLDER("single_key.json"), DUMP_FOLDER("single_key_data.json"), 0);

        switch (bulkAllocType) {
            case RDB_BULK_ALLOC_STACK:
                assert_int_equal(0, counters[CNT_MALLOC_BULK]);
                assert_int_equal(0, counters[CNT_CLONE_BULK]);
                break;
            case RDB_BULK_ALLOC_HEAP:
                assert_int_equal(0, counters[CNT_MALLOC_BULK]);
                assert_int_equal(0, counters[CNT_CLONE_BULK]);
                break;
            case RDB_BULK_ALLOC_EXTERN:
            case RDB_BULK_ALLOC_EXTERN_OPT:
                /* Exactly 8 pairs of auxiliary fields and 1 pair of key-value should be created
                 * by provided "external" Bulk allocator. 18 calls in total */
                assert_int_equal(18, counters[CNT_MALLOC_BULK]);
                /* Exactly 1 key need to be cloned externally by rdb2json */
                assert_int_equal(1, counters[CNT_CLONE_BULK]);
                break;
        }

        assert_int_not_equal(0, counters[CNT_MALLOC_WRAPPER]);
        assert_int_not_equal(0, counters[CNT_FREE_WRAPPER]);
    }
}

/* Write RDB (v13) of `numKeys` string keys. Each has key-metadata attached (opcode 243),
 * of a single class that holds a string of `metaLen` bytes */
static void writeRdbWithKeyMeta(const char *filename, int numKeys, size_t metaLen) {
    static const unsigned char hdr[] = { 'R', 'E', 'D', 'I', 'S', '0', '0', '1', '3', 0xFE, 0x00 };
    static const unsigned char eof[] = { 0xFF, 0, 0, 0, 0, 0, 0, 0, 0 };
    /* opcode, numClasses, class-spec (4 bytes), module opcode STRING, string len (32bit) */
    unsigned char meta[] = { 0xF3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x80,
                             (metaLen >> 24) & 0xFF, (metaLen >> 16) & 0xFF,
                             (metaLen >> 8) & 0xFF, metaLen & 0xFF };

    FILE *fp = fopen(filename, "wb");
    assert_non_null(fp);
    fwrite(hdr, 1, sizeof(hdr), fp);
    for (int i = 0; i < numKeys; ++i) {
        unsigned char key[] = { 0x00, 0x02, 'k', '0' + i, 0x01, 'v' }; /* type, key, value */
        fwrite(meta, 1, sizeof(meta), fp);
        for (size_t j = 0; j < metaLen; ++j) fputc('m', fp);
        fputc(0x00, fp); /* module opcode EOF */
        fwrite(key, 1, sizeof(key), fp);
    }
    fwrite(eof, 1, sizeof(eof), fp);
    fclose(fp);
}

static RdbRes countKeysWithMeta(RdbParser *p, void *userData, RdbBulk key, RdbKeyInfo *info) {
    UNUSED(p, key);
    if (info->numMeta == 1) ++(*(int *) userData);
    return RDB_OK;
}

/* Key-metadata (RDB v13+) is aggregated ahead of its key, as raw bytes, before the level
 * that handles the key is known. If the key is not handled at RAW level, then it is
 * discarded. Verify it is released, for each level and bulk allocation type, including
 * metadata that is bigger than the first aggregation buffer. */
static void test_key_meta_no_leak(void **state) {
    UNUSED(state);
    const char *rdbFile = TMP_FOLDER("key_meta_no_leak.rdb");
    const int numKeys = 3;
    /* fits first buffer, exceeds the first one of RDB_BULK_ALLOC_EXTERN, exceeds any */
    const size_t metaLens[] = { 8, 2000, 40000 };
    RdbHandlersRawCallbacks rawCb;
    RdbHandlersStructCallbacks structCb;
    RdbHandlersDataCallbacks dataCb;
    RdbStatus status;

    memset(&rawCb, 0, sizeof(rawCb));
    memset(&structCb, 0, sizeof(structCb));
    memset(&dataCb, 0, sizeof(dataCb));
    rawCb.handleNewKey = structCb.handleNewKey = dataCb.handleNewKey = countKeysWithMeta;

    for (size_t i = 0; i < sizeof(metaLens) / sizeof(metaLens[0]); ++i) {
        writeRdbWithKeyMeta(rdbFile, numKeys, metaLens[i]);

        for (int bulkAllocType = 0; bulkAllocType < RDB_BULK_ALLOC_MAX; ++bulkAllocType) {
            for (int level = 0; level < RDB_LEVEL_MAX; ++level) {
                int keysWithMeta = 0;
                memset(counters, 0, sizeof(counters));

                RdbMemAlloc mem = {myMalloc, myRealloc, myFree,
                                   bulkAllocType,
                                   { myMallocBulk, myCloneBulk, myFreeBulk }
                };

                RdbParser *parser = RDB_createParserRdb(&mem);
                RDB_setLogLevel(parser, RDB_LOG_ERR);
                assert_non_null(RDBX_createReaderFile(parser, rdbFile));
                if (level == RDB_LEVEL_RAW)
                    assert_non_null(RDB_createHandlersRaw(parser, &rawCb, &keysWithMeta, NULL));
                else if (level == RDB_LEVEL_STRUCT)
                    assert_non_null(RDB_createHandlersStruct(parser, &structCb, &keysWithMeta, NULL));
                else
                    assert_non_null(RDB_createHandlersData(parser, &dataCb, &keysWithMeta, NULL));

                while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
                assert_int_equal(status, RDB_STATUS_OK);
                RDB_deleteParser(parser);

                assert_int_equal(keysWithMeta, numKeys);
                /* Whatever got allocated, by the app's bulk allocator or by the parser, is released */
                assert_int_equal(counters[CNT_MALLOC_BULK] + counters[CNT_CLONE_BULK], counters[CNT_FREE_BULK]);
                assert_int_equal(counters[CNT_MALLOC_WRAPPER], counters[CNT_FREE_WRAPPER]);
            }
        }
    }
}

/* Allocators that fail on big requests, as a real one does once the size is
 * beyond the available memory. Keeps the test independent of overcommit */
#define TEST_ALLOC_LIMIT (1024*1024)
static void *limMalloc(size_t size) { return (size > TEST_ALLOC_LIMIT) ? NULL : xmalloc(size); }
static void *limRealloc(void *ptr, size_t size) { return (size > TEST_ALLOC_LIMIT) ? NULL : xrealloc(ptr, size); }
static void *limClone(void *str, size_t len) { return (len > TEST_ALLOC_LIMIT) ? NULL : xclone(str, len); }

/* A string in RDB file can declare any length up to 2^64-1. Verify that a length
 * that overflows the size arithmetic of the bulk allocators, or that cannot be
 * allocated, fails the parsing rather than writing out of bounds. (hand-crafted) */
static void test_string_len_alloc_failure(void **state) {
    UNUSED(state);
    static const struct {
        const char *file;
        RdbRes rawErr;  /* A string value at raw level takes another path (aggregated
                         * buffers) and fails with another error. 0 to skip that level */
    } fixtures[] = {
        {"string_len_overflow_aux_key_v12.rdb",  RDB_ERR_FAIL_ALLOC}, /* aux key of 2^64-1 */
        {"string_len_overflow_aux_val_v12.rdb",  RDB_ERR_FAIL_ALLOC}, /* aux value of 2^64-1 */
        {"string_len_overflow_key_v12.rdb",      RDB_ERR_FAIL_ALLOC}, /* key of 2^64-1 */
        /* value of 2^64-1. Wraps on string termination */
        {"string_len_overflow_val_v12.rdb",      RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY},
        /* value of 2^64-2. Wraps on heap header */
        {"string_len_overflow_hdr_val_v12.rdb",  RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY},
        /* LZF compressed length of 2^64-1 */
        {"string_len_overflow_lzf_clen_v12.rdb", RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY},
        {"string_len_overflow_lzf_ulen_v12.rdb", 0}, /* LZF uncompressed length of 2^64-1 */
        {"string_len_huge_val_v12.rdb",          0}, /* value of 2^40. Allocator returns NULL */
        {"string_len_huge_lzf_ulen_v12.rdb",     0}, /* LZF uncompressed length of 2^40 */
    };

    for (unsigned i = 0 ; i < sizeof(fixtures)/sizeof(fixtures[0]) ; ++i) {
        char rdbfile[1024];
        size_t bufLen;
        snprintf(rdbfile, sizeof(rdbfile), "./test/dumps/%s", fixtures[i].file);
        unsigned char *buffer = (unsigned char *) readFile(rdbfile, &bufLen, NULL);

        for (int bulkAllocType = 0 ; bulkAllocType < RDB_BULK_ALLOC_MAX ; ++bulkAllocType) {
            for (int lvl = fixtures[i].rawErr ? RDB_LEVEL_RAW : RDB_LEVEL_STRUCT ; lvl <= RDB_LEVEL_DATA ; ++lvl) {
                RdbRes expErr = (lvl == RDB_LEVEL_RAW) ? fixtures[i].rawErr : RDB_ERR_FAIL_ALLOC;
                for (int useBuff = 0 ; useBuff <= 1 ; ++useBuff) {
                    RdbStatus status;
                    RdbMemAlloc mem = {limMalloc, limRealloc, xfree, bulkAllocType,
                                       {limMalloc, limClone, xfree}};
                    RdbxToJsonConf conf = {
                            .level = lvl,
                            .encoding = RDBX_CONV_JSON_ENC_PLAIN,
                            .includeAuxField = 1,
                            .flatten = 1,
                    };
                    RdbParser *p = RDB_createParserRdb(&mem);
                    RDB_setLogLevel(p, RDB_LOG_ERR);
                    RDB_setLogger(p, dummyLogger);
                    assert_non_null(RDBX_createHandlersToJson(p, TMP_FOLDER("string_len.json"), &conf));

                    if (useBuff) {
                        status = RDB_parseBuff(p, buffer, bufLen, 1);
                    } else {
                        assert_non_null(RDBX_createReaderFile(p, rdbfile));
                        while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
                    }

                    ASSERT_TRUE(status == RDB_STATUS_ERROR && RDB_getErrorCode(p) == expErr,
                                "%s (bulkAllocType=%d, level=%d, parseBuff=%d): status=%d, error=%d",
                                fixtures[i].file, bulkAllocType, lvl, useBuff, status, RDB_getErrorCode(p));
                    RDB_deleteParser(p);
                }
            }
        }
        free(buffer);
    }
}

/* Raw handlers that only count the payload */
static size_t rawPayloadLen;
static RdbRes rawFragCb(RdbParser *p, void *userData, RdbBulk frag) {
    UNUSED(userData);
    rawPayloadLen += RDB_bulkLen(p, frag);
    return RDB_OK;
}

/* Allocators that fail on a chosen call. Armed only around the parsing. The library
 * allocates bulks on the heap with the same malloc() that serves its internal structures,
 * and only failure of the former is handled. Tell them apart by size: the bulks of the
 * tested file are tiny */
#define TINY_BULK_MAX 8
static int failMallocAt, failBulkAt; /* fail the Nth call (0 = never) */
static int numMalloc, numBulk;
static void *nthMalloc(size_t size) {
    if (size > TINY_BULK_MAX) return xmalloc(size);
    return (++numMalloc == failMallocAt) ? NULL : xmalloc(size);
}
static void *nthBulkMalloc(size_t size) { return (++numBulk == failBulkAt) ? NULL : xmalloc(size); }

static RdbStatus parseRawNthAllocFails(const char *rdbfile, int bulkAllocType, int mallocAt, int bulkAt, RdbRes *err) {
    RdbHandlersRawCallbacks cb = { .handleFrag = rawFragCb };
    RdbMemAlloc mem = {nthMalloc, xrealloc, xfree, bulkAllocType, {nthBulkMalloc, xclone, xfree}};
    RdbStatus status;

    failMallocAt = failBulkAt = 0;
    RdbParser *p = RDB_createParserRdb(&mem);
    RDB_setLogLevel(p, RDB_LOG_ERR);
    RDB_setLogger(p, dummyLogger);
    assert_non_null(RDBX_createReaderFile(p, rdbfile));
    assert_non_null(RDB_createHandlersRaw(p, &cb, NULL, NULL));

    numMalloc = numBulk = 0;
    failMallocAt = mallocAt;
    failBulkAt = bulkAt;
    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    failMallocAt = failBulkAt = 0;

    *err = RDB_getErrorCode(p);
    RDB_deleteParser(p);
    return status;
}

/* A failure of a small allocation, of any of the bulks that raw level allocates along the
 * way (first aggregation buffer, decoded integer of a sub-element, ...), ends up with
 * an error rather than a NULL dereference */
static void test_raw_small_alloc_failure(void **state) {
    UNUSED(state);
    const char *rdbfile = "./test/dumps/list_int_enc_v12.rdb"; /* list with an integer encoded item */

    for (int bulkAllocType = 0 ; bulkAllocType < RDB_BULK_ALLOC_MAX ; ++bulkAllocType) {
        RdbRes err;
        int totalMalloc, totalBulk;

        /* count the allocations of a successful parsing */
        assert_int_equal(RDB_STATUS_OK, parseRawNthAllocFails(rdbfile, bulkAllocType, 0, 0, &err));
        totalMalloc = numMalloc;
        totalBulk = numBulk;

        for (int useBulk = 0 ; useBulk <= 1 ; ++useBulk) {
            for (int n = 1 ; n <= (useBulk ? totalBulk : totalMalloc) ; ++n) {
                RdbStatus status = parseRawNthAllocFails(rdbfile, bulkAllocType,
                                                         useBulk ? 0 : n, useBulk ? n : 0, &err);
                ASSERT_TRUE(status == RDB_STATUS_ERROR && err == RDB_ERR_FAIL_ALLOC,
                            "bulkAllocType=%d, %s #%d: status=%d, error=%d",
                            bulkAllocType, useBulk ? "bulk malloc" : "malloc", n, status, err);
            }
        }
    }
}

/* RDB_setMaxRawSize() counts the bytes of the key, not the worst-case room that the
 * parser reserves along the way for headers and lengths */
static void test_max_raw_size_exact(void **state) {
    UNUSED(state);
    const char *files[] = { "./test/dumps/stream_consumer_pel_boundary_v15.rdb",
                            "./test/dumps/list_int_enc_v12.rdb" };

    for (unsigned i = 0 ; i < sizeof(files)/sizeof(files[0]) ; ++i) {
        size_t rawLen = 0;
        /* first round without a limit, to learn the raw size of the (single) key */
        for (int round = 0 ; round < 3 ; ++round) {
            RdbHandlersRawCallbacks cb = { .handleFrag = rawFragCb };
            RdbStatus status;
            RdbParser *p = RDB_createParserRdb(NULL);
            RDB_setLogLevel(p, RDB_LOG_ERR);
            RDB_setLogger(p, dummyLogger);
            assert_non_null(RDBX_createReaderFile(p, files[i]));
            assert_non_null(RDB_createHandlersRaw(p, &cb, NULL, NULL));
            if (round == 1) RDB_setMaxRawSize(p, rawLen);     /* exact fit */
            if (round == 2) RDB_setMaxRawSize(p, rawLen - 1); /* one byte short */

            rawPayloadLen = 0;
            while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);

            if (round == 2) {
                ASSERT_TRUE(status == RDB_STATUS_ERROR &&
                            RDB_getErrorCode(p) == RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY,
                            "%s: limit=%zu status=%d, error=%d", files[i], rawLen - 1, status, RDB_getErrorCode(p));
            } else {
                ASSERT_TRUE(status == RDB_STATUS_OK, "%s: round=%d status=%d, error=%d",
                            files[i], round, status, RDB_getErrorCode(p));
                if (round == 0) rawLen = rawPayloadLen;
                assert_int_equal(rawLen, rawPayloadLen);
            }
            RDB_deleteParser(p);
        }
        assert_true(rawLen > 1);
    }
}

/*************************** group_rdb_to_json *******************************/
int group_mem_management(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_extern_alloc),
        cmocka_unit_test(test_key_meta_no_leak),
        cmocka_unit_test(test_string_len_alloc_failure),
        cmocka_unit_test(test_raw_small_alloc_failure),
        cmocka_unit_test(test_max_raw_size_exact),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
