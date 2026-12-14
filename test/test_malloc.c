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

/*************************** group_rdb_to_json *******************************/
int group_mem_management(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_extern_alloc),
        cmocka_unit_test(test_string_len_alloc_failure),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
