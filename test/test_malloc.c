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

/*************************** group_rdb_to_json *******************************/
int group_mem_management(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_extern_alloc),
        cmocka_unit_test(test_key_meta_no_leak),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
