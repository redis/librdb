#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "test_common.h"

 /* To enhance the clarity of our tests and keep expected outputs concise, a
  * filter is defined to remove the initial SELECT command that precedes all
  * RESP outputs when parsing RDB to RESP */
RdbRes dontPropHandleNewDb(RdbParser *p, void *userData,  int dbnum) {
    UNUSED(p, userData, dbnum);
    return RDB_OK_DONT_PROPAGATE;
}

RdbHandlersDataCallbacks filterSelectCmd = {.handleNewDb = dontPropHandleNewDb};

/* This group of tests only partially check the RESP protocol output of
 * the parser by comparing the prefix of the output rather than maintaining
 * hardcoded and non-readable payload in the test. It is sufficient because test
 * "test_rdb_to_loader" will parse RESP commands output as well, apply them to
 * a live Redis server, and ensure that the reconstructed database matches the
 * source RDB file.
 *
 * Note that checking the prefix of whether it is starting of RESTORE command
 * is important here because test "test_rdb_to_loader" can get the same result,
 * either by applying RESTORE or plain Redis RESP commands.
 */

/* Parse rdb file from ./test/dumps into RESP file 'respfile' and return the
 * status. If 'err' is given then a failure is expected: the error code is
 * returned through it and the error is not logged. */
static RdbStatus rdbToRespFile(const char *rdbfilename, RdbxToRespConf *conf,
                               const char *respfile, RdbRes *err)
{
    char rdbfile[1024];
    RdbStatus  status;
    RdbxToResp *rdbToResp;

    snprintf(rdbfile, sizeof(rdbfile), "./test/dumps/%s", rdbfilename);
    RdbParser *p = RDB_createParserRdb(NULL);
    RDB_setLogLevel(p, RDB_LOG_ERR);
    if (err) RDB_setLogger(p, dummyLogger);
    assert_non_null(RDBX_createReaderFile(p, rdbfile));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(p, conf));
    assert_non_null(RDBX_createRespToFileWriter(p, rdbToResp, respfile));
    assert_non_null(RDB_createHandlersData(p, &filterSelectCmd, NULL, NULL));

    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    if (err) *err = RDB_getErrorCode(p);
    RDB_deleteParser(p);
    return status;
}

static void testRdbToRespCommon(const char *rdbfilename,
                                RdbxToRespConf *conf,
                                char *expResp,
                                int expRespLen,
                                MatchType matchType,
                                int expMatch)
{
    static int outputs = 0;
    static char respfile[1024];

    snprintf(respfile, sizeof(respfile), "./test/tmp/out%d_%s.resp", ++outputs, rdbfilename);
    assert_int_equal(rdbToRespFile(rdbfilename, conf, respfile, NULL), RDB_STATUS_OK);
    assert_file_payload(respfile, expResp, expRespLen, matchType, expMatch);
}

static void runWithAndWithoutRestore(const char *rdbfile) {
    RdbxToRespConf r2rConf;

    unsigned char restorePrefix[] = {
            0x2a, 0x34, 0x0d, 0x0a,  // *, 4, \r, \n
            0x24, 0x37, 0x0d, 0x0a,  // $, 7, \r, \n
            0x52, 0x45, 0x53, 0x54,  // R, E, S, T
            0x4f, 0x52, 0x45, 0x0d,  // O, R, E, \r
            0x0a, 0x24,              // \n, $,
    };

    memset(&r2rConf, 0, sizeof(r2rConf));
    r2rConf.supportRestore = 1;
    r2rConf.delKeyBeforeWrite = 0;

    /* expect not use RESTORE */
    r2rConf.dstRedisVersion = "0.1";
    testRdbToRespCommon(rdbfile, &r2rConf, (char*)restorePrefix, sizeof(restorePrefix), M_PREFIX, 0);

    /* expect use RESTORE */
    r2rConf.dstRedisVersion = "45.67.89";
    testRdbToRespCommon(rdbfile, &r2rConf, (char*)restorePrefix, sizeof(restorePrefix), M_PREFIX, 1);
}

static void test_r2r_string_exact_match(void **state) {
    UNUSED(state);
    unsigned char expRespData[] = "*3\r\n$3\r\nSET\r\n$3\r\nxxx\r\n$3\r\n111\r\n";
    RdbxToRespConf r2rConf;

    memset(&r2rConf, 0, sizeof(r2rConf));
    /* Avoid RESTORE command because corresponding RDB ver. of given Redis ver. < source RDB ver. */
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.0";   /* resolved to rdb version 10 */
    testRdbToRespCommon("single_key.rdb", &r2rConf, (char *) expRespData, sizeof(expRespData) - 1, M_ENTIRE, 1);

    /* Configure not to use RESTORE command */
    r2rConf.supportRestore = 0;
    testRdbToRespCommon("single_key.rdb", &r2rConf, (char *) expRespData, sizeof(expRespData) - 1, M_ENTIRE, 1);

    /* Default configuration avoid RESTORE */
    r2rConf.supportRestore = 0;
    testRdbToRespCommon("single_key.rdb", NULL, (char *) expRespData, sizeof(expRespData) - 1, M_ENTIRE, 1);
}

static void test_r2r_del_before_write_restore_replace(void **state) {
    UNUSED(state);
    unsigned char expRespRestore[] = {
    0x2a, 0x35, 0x0d, 0x0a, 0x24, 0x37, 0x0d, 0x0a,    0x52, 0x45, 0x53, 0x54, 0x4f, 0x52, 0x45, 0x0d,  // *5..$7..  RESTORE.
    0x0a, 0x24, 0x33, 0x0d, 0x0a, 0x78, 0x78, 0x78,    0x0d, 0x0a, 0x24, 0x31, 0x0d, 0x0a, 0x30, 0x0d,  // .$3..xxx  ..$1..0.
    0x0a, 0x24, 0x31, 0x33, 0x0d, 0x0a, 0x00, 0xc0,    0x6f, 0x0b, 0x00, 0xa6, 0x11, 0x98, 0xb1, 0x42,  // .$13....  o......B
    0x3e, 0x16, 0x7d, 0x0d, 0x0a, 0x24, 0x37, 0x0d,    0x0a, 0x52, 0x45, 0x50, 0x4c, 0x41, 0x43, 0x45,  // >.}..$7.  .REPLACE
    0x0d, 0x0a,                                                                                         // ..
    };

    /* Expected to use RESTORE command because RDB version of file 'single_key.rdb'
     * is equal to target RDB version (inferred from dstRedisVersion) */
    RdbxToRespConf r2rConf = { 0 };
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.2";
    /* If `RESTORE` supported, the flag delKeyBeforeWrite will attach `REPLACE` to the
     * `RESTORE` command (rather than sending preceding DEL command) */
    r2rConf.delKeyBeforeWrite = 1;
    testRdbToRespCommon("single_key.rdb", &r2rConf, (char *) expRespRestore, sizeof(expRespRestore), M_ENTIRE, 1);
}

static void test_r2r_list_exact_match(void **state) {
    UNUSED(state);
    RdbxToRespConf r2rConf;

    char expResp[] = "*3\r\n$5\r\nRPUSH\r\n$6\r\nmylist\r\n$4\r\nval3\r\n"
                     "*3\r\n$5\r\nRPUSH\r\n$6\r\nmylist\r\n$4\r\nval2\r\n"
                     "*3\r\n$5\r\nRPUSH\r\n$6\r\nmylist\r\n$4\r\nval1\r\n";

    /* Won't use RESTORE command because target RDB ver. < source RDB ver. */
    memset(&r2rConf, 0, sizeof(r2rConf));
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.0";
    testRdbToRespCommon("quicklist2_v11.rdb", &r2rConf, expResp, sizeof(expResp) - 1, M_ENTIRE, 1);
}

static void test_r2r_policy_lfu(void **state) {
    UNUSED(state);
    RdbxToRespConf r2rConf;
    char expResp[] = "$4\r\nFREQ\r\n$1\r\n5\r\n";

    /* Use RESTORE command because target RDB ver. == source RDB ver. */
    memset(&r2rConf, 0, sizeof(r2rConf));
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.2";
    testRdbToRespCommon("mem_policy_lfu.rdb", &r2rConf, expResp, sizeof(expResp)-1, M_SUFFIX, 1);
}

static void test_r2r_policy_lru(void **state) {
    UNUSED(state);
    RdbxToRespConf r2rConf;
    char expResp[] = "$8\r\nIDLETIME\r\n$2\r\n24\r\n";

    /* Use RESTORE command because target RDB ver. == source RDB ver. */
    memset(&r2rConf, 0, sizeof(r2rConf));
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.2";
    testRdbToRespCommon("mem_policy_lru.rdb", &r2rConf, expResp, sizeof(expResp)-1, M_SUFFIX, 1);
}

static void test_r2r_plain_list(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("plain_list_v6.rdb");
}

static void test_r2r_quicklist(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("quicklist.rdb");
}

static void test_r2r_list_ziplist(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("ziplist_v3.rdb");
}

static void test_r2r_quicklist2_list(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("quicklist2_v11.rdb");
}

static void test_r2r_multiple_lists_and_strings(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("multiple_lists_strings.rdb");
}

static void test_r2r_hash(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_v3.rdb");
}

static void test_r2r_hash_zl(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_zl_v6.rdb");
}

static void test_r2r_hash_lp(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_lp_v11.rdb");
}

static void test_r2r_hash_zm(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_zm_v2.rdb");
}

static void test_r2r_plain_set(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("plain_set_v6.rdb");
}

static void test_r2r_set_is(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("set_is_v11.rdb");
}

static void test_r2r_set_lp(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("set_is_v11.rdb");
}

/* set with expiry on members (RDB v17). Supported since 8.12 */
static void test_r2r_set_ex(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("set_with_sexpire_v17.rdb");
}

/* set-listpack with expiry on members (RDB v17). Supported since 8.12 */
static void test_r2r_set_lp_ex(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("set_lp_with_sexpire_v17.rdb");
}

/* RDB v17 keys blessed NO-EVICT (Redis 8.12): replayed as `BLESS SET <key>
 * NO-EVICT` right after the key, in command mode and after RESTORE alike
 * (RESTORE has no such option and the DUMP payload doesn't carry the flag).
 * Targets before 8.12 don't know BLESS and get none. */
static void test_r2r_key_noevict_v17(void **state) {
    UNUSED(state);
    RdbxToRespConf r2rConf;
    char *bless = "$5\r\nBLESS\r\n$3\r\nSET\r\n$9\r\ns_noevict\r\n$8\r\nNO-EVICT\r\n";
    memset(&r2rConf, 0, sizeof(r2rConf));

    for (int restore = 0; restore <= 1; ++restore) {
        r2rConf.supportRestore = restore;
        r2rConf.dstRedisVersion = "8.12";
        testRdbToRespCommon("key_noevict_v17.rdb", &r2rConf, bless, strlen(bless), M_SUBSTR, 1);
        testRdbToRespCommon("key_noevict_v17.rdb", &r2rConf, "RESTORE", 7, M_SUBSTR, restore);
        r2rConf.dstRedisVersion = "8.10";
        testRdbToRespCommon("key_noevict_v17.rdb", &r2rConf, "BLESS", 5, M_SUBSTR, 0);
    }
}

/* RDB v14 listpacks with the compact boundary backlen of Redis 8.8 - 8.10: the
 * parser must both replay them as commands and forward them verbatim via RESTORE
 * (the payload footer carries the source RDB version, so the destination reads
 * them by that version). */
static void test_r2r_compact_backlen_v14(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("compact_backlen_v14.rdb");
}

/* Member TTLs become SPEXPIREAT against a 8.12+ target and are dropped
 * (SADD only) against an older one that doesn't know the command. */
static void test_r2r_set_ex_target_version(void **state) {
    UNUSED(state);
    RdbxToRespConf r2rConf;
    const char *spexpireat = "$10\r\nSPEXPIREAT\r\n";
    const char *files[] = {"set_with_sexpire_v17.rdb", "set_lp_with_sexpire_v17.rdb"};

    for (unsigned i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        memset(&r2rConf, 0, sizeof(r2rConf));
        r2rConf.supportRestore = 0;

        r2rConf.dstRedisVersion = "8.10";
        testRdbToRespCommon(files[i], &r2rConf, (char *) spexpireat, strlen(spexpireat), M_SUBSTR, 0);

        r2rConf.dstRedisVersion = "8.12";
        testRdbToRespCommon(files[i], &r2rConf, (char *) spexpireat, strlen(spexpireat), M_SUBSTR, 1);
    }
}

static void test_r2r_plain_zset(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("plain_zset_v6.rdb");
}

static void test_r2r_plain_zset_2(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("plain_zset_2_v11.rdb");
}

static void test_r2r_zset_lp(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("zset_lp_v11.rdb");
}

static void test_r2r_zset_zl(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("zset_zl_v6.rdb");
}

static void test_r2r_stream(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("stream_v11.rdb");
}

/* v14 stream fixture exercised through both data-level (no RESTORE) and
 * raw-level (with RESTORE) paths. The raw path exercises the new NACK-zone
 * byte walk in parserRaw.c — any miscount of count + count×16 bytes would
 * surface as a CRC mismatch when the RESTORE payload is reconstructed. */
static void test_r2r_stream_v14_xnack(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("stream_v14_xnack.rdb");
}

static void test_r2r_misc_with_stream(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("misc_with_stream.rdb");
}

/* Test cases for hash with expire */
static void test_r2r_hash_ex(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_with_expire_v12.rdb");
}

/* Test cases for hash-listpack with expire. Supported since 7.4 */
static void test_r2r_hash_lp_ex(void **state) {
    UNUSED(state);
    runWithAndWithoutRestore("hash_lp_with_hexpire_v12.rdb");
}


static void test_r2r_module(void **state) {
    UNUSED(state);
    unsigned char expRespData[] = {
    0x2a, 0x34, 0x0d, 0x0a, 0x24, 0x37, 0x0d, 0x0a,    0x52, 0x45, 0x53, 0x54, 0x4f, 0x52, 0x45, 0x0d,  // *4..$7..  RESTORE.
    0x0a, 0x24, 0x34, 0x0d, 0x0a, 0x6b, 0x65, 0x79,    0x31, 0x0d, 0x0a, 0x24, 0x31, 0x0d, 0x0a, 0x30,  // .$4..key  1..$1..0
    0x0d, 0x0a, 0x24, 0x32, 0x39, 0x0d, 0x0a, 0x07,    0x81, 0xb5, 0xeb, 0x2d, 0xff, 0xfa, 0xdd, 0x6c,  // ..$29...  ...-...l
    0x01, 0x05, 0x06, 0x76, 0x61, 0x6c, 0x75, 0x65,    0x31, 0x00, 0x0b, 0x00, 0x03, 0xb6, 0x8b, 0x8a,  // ...value  1.......
    0x58, 0x44, 0xb9, 0xff, 0x0d, 0x0a,                                                                 // XD....
    };

    RdbxToRespConf r2rConf;

    memset(&r2rConf, 0, sizeof(r2rConf));
    r2rConf.supportRestore = 1;
    r2rConf.dstRedisVersion = "7.2";   /* resolved to rdb version 11 */
    testRdbToRespCommon("module.rdb", &r2rConf, (char *) expRespData, sizeof(expRespData), M_ENTIRE, 1);
}

static void test_r2r_v11_stream_target_62_and_72(void **state) {
    size_t fileLen;
    UNUSED(state);
    RdbxToRespConf r2rConf1 = { .dstRedisVersion="6.2"};
    char *f1 = readFile(DUMP_FOLDER("stream_v11_target_ver_6.2.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v11.rdb", &r2rConf1, f1, fileLen, M_ENTIRE, 1);
    free(f1);

    RdbxToRespConf r2rConf = { .dstRedisVersion="7.2" };
    f1 = readFile(DUMP_FOLDER("stream_v11_target_ver_7.2.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v11.rdb", &r2rConf, f1, fileLen, M_ENTIRE, 1);
    free(f1);
}

static void test_r2r_v13_stream_target_86(void **state) {
    size_t fileLen;
    UNUSED(state);
    RdbxToRespConf r2rConf = { .dstRedisVersion="8.6" };
    char *f1 = readFile(DUMP_FOLDER("stream_v13_target_ver_8.6.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v13_idmp.rdb", &r2rConf, f1, fileLen, M_ENTIRE, 1);
    free(f1);
}

static void test_r2r_v13_stream_target_84(void **state) {
    size_t fileLen;
    UNUSED(state);
    /* Redis 8.4 doesn't support IDMP, so no XCFGSET/XIDMPRECORD commands */
    RdbxToRespConf r2rConf = { .dstRedisVersion="8.4" };
    char *f1 = readFile(DUMP_FOLDER("stream_v13_target_ver_8.4.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v13_idmp.rdb", &r2rConf, f1, fileLen, M_ENTIRE, 1);
    free(f1);
}

/* Target 8.6: the v14 NACK zone is silently dropped (XNACK landed in 8.8).
 * Stream contents (XADD/XSETID/XGROUP CREATE/XCLAIM for owned PEL entries) and
 * the IDMP XCFGSET (≥ 8.6) are still emitted intact. */
static void test_r2r_v14_stream_target_86(void **state) {
    size_t fileLen;
    UNUSED(state);
    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.6" };
    char *f1 = readFile(DUMP_FOLDER("stream_v14_xnack_target_ver_8.6.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v14_xnack.rdb", &r2rConf, f1, fileLen, M_ENTIRE, 1);
    free(f1);
}

/* Target 8.8: the v14 NACK zone is emitted as a single batched
 * XNACK <key> <group> FAIL IDS <n> <id..> RETRYCOUNT <dc> FORCE, mirroring
 * the AOF rewrite emission at redis2/src/aof.c:2200-2422. The fixture's two
 * NACK-zone entries share delivery_count = 1, so they collapse into one
 * XNACK call in pel_time_head..pel_nack_tail order. */
static void test_r2r_v14_stream_target_88(void **state) {
    size_t fileLen;
    UNUSED(state);
    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.8" };
    char *f1 = readFile(DUMP_FOLDER("stream_v14_xnack_target_ver_8.8.resp"), &fileLen, NULL);
    testRdbToRespCommon("stream_v14_xnack.rdb", &r2rConf, f1, fileLen, M_ENTIRE, 1);
    free(f1);
}

/* v14 RDB_TYPE_ARRAY at data level: ARMSET emits all (idx, val) pairs in a
 * single variadic command (≤ ARMSET_BATCH_MAX per batch). Verifies the exact
 * RESP shape for the mixed-types fixture, which carries one element of each
 * AR_RDB_TAG_* (INT/FLOAT/SDS/SMALLSTR) so INT/FLOAT canonicalization
 * (ll2string / d2string) is exercised. */
static void test_r2r_array_v14_target_88_data_level(void **state) {
    UNUSED(state);
    /* *10\r\n  (= 2 + 2 * 4 elements)
     * $6\r\nARMSET\r\n  $3\r\narr\r\n
     * $1\r\n0\r\n  $43\r\n<long SDS>\r\n
     * $1\r\n1\r\n  $2\r\n42\r\n
     * $1\r\n2\r\n  $3\r\n1.5\r\n
     * $1\r\n3\r\n  $3\r\nabc\r\n */
    char expResp[] =
        "*10\r\n$6\r\nARMSET\r\n$3\r\narr\r\n"
        "$1\r\n0\r\n$43\r\nthis_is_a_long_sds_string_value_long_enough\r\n"
        "$1\r\n1\r\n$2\r\n42\r\n"
        "$1\r\n2\r\n$3\r\n1.5\r\n"
        "$1\r\n3\r\n$3\r\nabc\r\n";

    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.8" };
    /* No --support-restore → data-level path, ARMSET emission. */
    testRdbToRespCommon("array_v14_mixed_types.rdb", &r2rConf,
                        expResp, sizeof(expResp) - 1, M_ENTIRE, 1);
}

/* v14 RDB_TYPE_ARRAY at raw level: with --support-restore and a matching
 * destination version, the parser emits RESTORE rather than ARMSET. The exact
 * payload bytes vary by fixture, so this test only asserts the RESTORE prefix
 * (same convention as runWithAndWithoutRestore for older types). */
static void test_r2r_array_v14_target_88_restore(void **state) {
    UNUSED(state);
    unsigned char restorePrefix[] = {
        0x2a, 0x34, 0x0d, 0x0a,  /* *4\r\n */
        0x24, 0x37, 0x0d, 0x0a,  /* $7\r\n */
        0x52, 0x45, 0x53, 0x54,  /* REST */
        0x4f, 0x52, 0x45, 0x0d,  /* ORE\r */
        0x0a,                    /* \n   */
    };
    RdbxToRespConf r2rConf = { .supportRestore = 1, .dstRedisVersion = "8.8" };
    testRdbToRespCommon("array_v14_basic.rdb", &r2rConf,
                        (char *) restorePrefix, sizeof(restorePrefix), M_PREFIX, 1);
}

/*** Roaring bitmap (RDB v16+, RDB_TYPE_BITMAP) ***/

/* A target older than 8.12 doesn't know Roaring bitmaps, so each one is written
 * as a plain string: a DEL, since a string replaces the key rather than merges
 * into it, a SETRANGE of a single zero byte at the end of the string, which
 * brings it to its full length at once, and then a SETRANGE per chunk.
 * 'bm_zero' has no chunks at all, and 'bm_small' carries a TTL. Asking for
 * RESTORE doesn't change that, since the target cannot read the source RDB
 * version. */
static void test_r2r_bitmap_roaring_target_810(void **state) {
    UNUSED(state);
    size_t expLen;
    char *exp = readFile(DUMP_FOLDER("bitmap_roaring_v17_target_ver_8.10.resp"), &expLen, NULL);

    for (int supportRestore = 0 ; supportRestore <= 1 ; ++supportRestore) {
        RdbxToRespConf r2rConf = { .dstRedisVersion = "8.10", .supportRestore = supportRestore };
        testRdbToRespCommon("bitmap_roaring_v17.rdb", &r2rConf, exp, (int) expLen, M_ENTIRE, 1);
    }
    free(exp);
}

/* A target that knows the type (8.12+) gets it with RESTORE, even if RESTORE
 * was not asked for, since no command creates a Roaring bitmap. */
static void test_r2r_bitmap_roaring_target_812(void **state) {
    UNUSED(state);
    /* first key in the file is 'bm_small'. It has a TTL, hence the 5th arg (ABSTTL) */
    char restorePrefix[] = "*5\r\n$7\r\nRESTORE\r\n$8\r\nbm_small\r\n";

    for (int supportRestore = 0 ; supportRestore <= 1 ; ++supportRestore) {
        RdbxToRespConf r2rConf = { .dstRedisVersion = "8.12", .supportRestore = supportRestore };
        testRdbToRespCommon("bitmap_roaring_v17.rdb", &r2rConf,
                            restorePrefix, sizeof(restorePrefix) - 1, M_PREFIX, 1);
        testRdbToRespCommon("bitmap_roaring_v17.rdb", &r2rConf, "SETRANGE", 8, M_SUBSTR, 0);
    }

    /* Without RESTORE support the key is deleted first by a DEL command */
    char delThenRestore[] = "*2\r\n$3\r\nDEL\r\n$8\r\nbm_small\r\n*5\r\n$7\r\nRESTORE\r\n$8\r\nbm_small\r\n";
    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.12", .delKeyBeforeWrite = 1 };
    testRdbToRespCommon("bitmap_roaring_v17.rdb", &r2rConf,
                        delThenRestore, sizeof(delThenRestore) - 1, M_PREFIX, 1);
}

/* The payload of RESTORE ends with a footer of RDB version (2 bytes, little
 * endian) and CRC64 (8 bytes). The bitmap is taken from the source as is, so
 * the footer carries the RDB version of the source if it is older than the one
 * of the target. Each of the fixtures holds a single key without TTL, so the
 * footer is followed only by the CRLF that ends the command. */
static void test_r2r_bitmap_roaring_restore_footer(void **state) {
    UNUSED(state);
    struct { const char *rdbfile; unsigned char rdbVer; } tests[] = {
        { "bitmap_roaring_edge_v16.rdb", 16 },
        { "bitmap_roaring_sparse_v17.rdb", 17 },
    };

    const char *respfile = TMP_FOLDER("bitmap_footer.resp");

    for (unsigned i = 0 ; i < sizeof(tests)/sizeof(tests[0]) ; ++i) {
        char *resp;
        size_t respLen;
        RdbxToRespConf r2rConf = { .dstRedisVersion = "8.12" };
        assert_int_equal(rdbToRespFile(tests[i].rdbfile, &r2rConf, respfile, NULL), RDB_STATUS_OK);
        resp = readFile(respfile, &respLen, NULL);
        assert_true(respLen > 12);
        assert_memory_equal(resp + respLen - 2, "\r\n", 2);
        assert_int_equal((unsigned char) resp[respLen - 12], tests[i].rdbVer);
        assert_int_equal((unsigned char) resp[respLen - 11], 0);
        free(resp);
    }
}

/* 'bm_sparse' has only two bits set, bit 5 and bit 3 of the byte at offset 1GB,
 * so as a plain string it takes 1GB + 1 bytes. That exceeds the default limit
 * (512MB), and by that fails the parsing before writing anything of the key.
 * With a higher limit it takes a SETRANGE that sets the length and one per chunk. */
static void test_r2r_bitmap_roaring_max_size(void **state) {
    UNUSED(state);
    RdbRes err;
    char *resp;
    size_t respLen;
    const char *respfile = TMP_FOLDER("bitmap_max_size.resp");

    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.10" };
    assert_int_equal(rdbToRespFile("bitmap_roaring_sparse_v17.rdb", &r2rConf, respfile, &err), RDB_STATUS_ERROR);
    assert_int_equal(err, RDBX_ERR_RESP_BITMAP_TOO_LARGE);
    resp = readFile(respfile, &respLen, NULL);
    assert_int_equal(respLen, 0);
    free(resp);

    /* one byte short of the bitmap */
    r2rConf.maxBitmapSize = 1024 * 1024 * 1024;
    assert_int_equal(rdbToRespFile("bitmap_roaring_sparse_v17.rdb", &r2rConf, respfile, &err), RDB_STATUS_ERROR);
    assert_int_equal(err, RDBX_ERR_RESP_BITMAP_TOO_LARGE);

    r2rConf.maxBitmapSize = 1024 * 1024 * 1024 + 1;
    char expResp[] =
        "*2\r\n$3\r\nDEL\r\n$9\r\nbm_sparse\r\n"
        "*4\r\n$8\r\nSETRANGE\r\n$9\r\nbm_sparse\r\n$10\r\n1073741824\r\n$1\r\n\x00\r\n"
        "*4\r\n$8\r\nSETRANGE\r\n$9\r\nbm_sparse\r\n$1\r\n0\r\n$1\r\n\x04\r\n"
        "*4\r\n$8\r\nSETRANGE\r\n$9\r\nbm_sparse\r\n$10\r\n1073741824\r\n$1\r\n\x10\r\n";
    testRdbToRespCommon("bitmap_roaring_sparse_v17.rdb", &r2rConf, expResp, sizeof(expResp) - 1, M_ENTIRE, 1);

    /* The limit is not relevant to a target that gets the bitmap with RESTORE */
    RdbxToRespConf r2rConf812 = { .dstRedisVersion = "8.12", .maxBitmapSize = 1 };
    testRdbToRespCommon("bitmap_roaring_sparse_v17.rdb", &r2rConf812, "RESTORE", 7, M_SUBSTR, 1);
}

/* A source that is not newer than the target lets del-key-before-write be
 * folded into RESTORE-REPLACE. The bitmap doesn't go through RESTORE on a
 * target older than 8.12, so it has to delete the key by itself, exactly once
 * whichever way del-key-before-write is applied. The fixture is hand-crafted:
 * 'bm' of a single byte with bit 0 set, in an RDB that declares version 12. */
static void test_r2r_bitmap_roaring_del_key_before_write(void **state) {
    UNUSED(state);
    char expResp[] =
        "*2\r\n$3\r\nDEL\r\n$2\r\nbm\r\n"
        "*4\r\n$8\r\nSETRANGE\r\n$2\r\nbm\r\n$1\r\n0\r\n$1\r\n\x00\r\n"
        "*4\r\n$8\r\nSETRANGE\r\n$2\r\nbm\r\n$1\r\n0\r\n$1\r\n\x80\r\n";

    for (int supportRestore = 0 ; supportRestore <= 1 ; ++supportRestore) {
        for (int delKeyBeforeWrite = 0 ; delKeyBeforeWrite <= 1 ; ++delKeyBeforeWrite) {
            RdbxToRespConf r2rConf = { .dstRedisVersion = "8.10", .supportRestore = supportRestore,
                                       .delKeyBeforeWrite = delKeyBeforeWrite };
            testRdbToRespCommon("bitmap_roaring_old_rdb_v12.rdb", &r2rConf,
                                expResp, sizeof(expResp) - 1, M_ENTIRE, 1);
        }
    }
}

/* A bitmap of zero length has nothing to SETRANGE. It is created by SET. */
static void test_r2r_bitmap_roaring_empty(void **state) {
    UNUSED(state);
    char expResp[] = "*3\r\n$3\r\nSET\r\n$8\r\nbm_empty\r\n$0\r\n\r\n";

    /* SET replaces a key that already exists, so del-key-before-write adds nothing */
    for (int delKeyBeforeWrite = 0 ; delKeyBeforeWrite <= 1 ; ++delKeyBeforeWrite) {
        RdbxToRespConf r2rConf = { .dstRedisVersion = "8.10", .delKeyBeforeWrite = delKeyBeforeWrite };
        testRdbToRespCommon("bitmap_roaring_empty_v16.rdb", &r2rConf,
                            expResp, sizeof(expResp) - 1, M_ENTIRE, 1);
    }
}

/* v14 ARSEEK boundary: stored insert_idx = UINT64_MAX - 1. arseekCommand sets
 * insert_idx = arg - 1, so to restore the stored value we send arg = UINT64_MAX
 * (18446744073709551615). Match-as-suffix to keep the test focused on the
 * ARSEEK tail and avoid coupling to the ARMSET portion. */
static void test_r2r_array_v14_insert_idx_boundary(void **state) {
    UNUSED(state);
    char expSuffix[] = "*3\r\n$6\r\nARSEEK\r\n$3\r\narr\r\n$20\r\n18446744073709551615\r\n";
    RdbxToRespConf r2rConf = { .dstRedisVersion = "8.8" };
    testRdbToRespCommon("array_v14_insert_idx_boundary.rdb", &r2rConf,
                        expSuffix, sizeof(expSuffix) - 1, M_SUFFIX, 1);
}

/* v15 hash templates (REF forms). A REF payload references the
 * out-of-band template section, so it can't be RESTORE'd as-is:
 *   - v15+ target + --support-restore: emit a synthesized self-contained
 *     RESTORE (preserves the template on the destination);
 *   - older target: fall back to plain HSET (portable to any version). */
static void checkTemplateResp(const char *fixture) {
    /* v15 target -> RESTORE, no HSET */
    RdbxToRespConf v15 = { .supportRestore = 1, .dstRedisVersion = "8.10" };
    testRdbToRespCommon(fixture, &v15, "RESTORE", 7, M_SUBSTR, 1);
    testRdbToRespCommon(fixture, &v15, "HSET", 4, M_SUBSTR, 0);
    /* older target -> HSET, no RESTORE (support-restore auto-disabled) */
    RdbxToRespConf old = { .supportRestore = 1, .dstRedisVersion = "8.0" };
    testRdbToRespCommon(fixture, &old, "HSET", 4, M_SUBSTR, 1);
    testRdbToRespCommon(fixture, &old, "RESTORE", 7, M_SUBSTR, 0);
}

static void test_r2r_hash_template_lp_ref_v15(void **state) {
    UNUSED(state);
    checkTemplateResp("hash_template_v15.rdb");
}

static void test_r2r_hash_template_array_ref_v15(void **state) {
    UNUSED(state);
    checkTemplateResp("hash_template_array_v15.rdb");
}

/* v15 self-contained forms (types 29/31). These are already self-contained, so
 * a v15+ target RESTOREs them directly (re-emitted structurally); an older
 * target falls back to HSET. Same target-driven behavior as the REF forms. */
static void test_r2r_hash_template_self_array_v15(void **state) {
    UNUSED(state);
    checkTemplateResp("hash_template_self_array_v15.rdb");
}

static void test_r2r_hash_template_self_lp_v15(void **state) {
    UNUSED(state);
    checkTemplateResp("hash_template_self_lp_v15.rdb");
}

/* v15 templates whose listpacks (values, and field names) hold the compact
 * boundary backlen of Redis 8.10 */
static void test_r2r_hash_template_compact_backlen_v15(void **state) {
    UNUSED(state);
    checkTemplateResp("compact_backlen_tmpl_v15.rdb");
    checkTemplateResp("compact_backlen_tmpl_self_v15.rdb");
}

/*************************** group_rdb_to_resp *******************************/
/* Count the keys that fell back to commands: the RESP handler logs a warning ("payload size
 * (at least N bytes) exceeds the limit ...") for each one it gets from the parser. */
static int numFallback = 0;
static void countFallbackLogger(RdbLogLevel l, const char *msg) {
    UNUSED(l);
    if (strstr(msg, "payload size (at least")) ++numFallback;
}

/* Run RDB -> RESP file. Returns parser status. Caller deletes the parser.
 * fromBuff: parse from a buffer fed one byte at a time (RDB_parseBuff), instead of a reader */
static RdbStatus runToResp(const char *rdbfilename, RdbxToRespConf *conf, size_t limit, const char *outfile,
                           int fromBuff, RdbParser **pOut) {
    char rdbfile[1024];
    RdbStatus status;
    RdbxToResp *rdbToResp;
    size_t bufLen = 0;
    unsigned char *buffer = NULL;

    if (strncmp(rdbfilename, "./", 2) == 0)
        snprintf(rdbfile, sizeof(rdbfile), "%s", rdbfilename);
    else
        snprintf(rdbfile, sizeof(rdbfile), "./test/dumps/%s", rdbfilename);
    RdbParser *p = RDB_createParserRdb(NULL);
    RDB_setLogger(p, countFallbackLogger);
    RDB_setLogLevel(p, RDB_LOG_WRN);
    if (limit) RDB_setMaxRawSize(p, limit); /* Max RESTORE payload */
    if (fromBuff)
        buffer = (unsigned char *) readFile(rdbfile, &bufLen, NULL);
    else
        assert_non_null(RDBX_createReaderFile(p, rdbfile));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(p, conf));
    assert_non_null(RDBX_createRespToFileWriter(p, rdbToResp, outfile));

    if (fromBuff) {
        status = RDB_STATUS_WAIT_MORE_DATA;
        for (size_t i = 0; i < bufLen && status == RDB_STATUS_WAIT_MORE_DATA; ++i)
            status = RDB_parseBuff(p, buffer + i, 1, (i == bufLen - 1));
        free(buffer);
    } else {
        while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    }
    *pOut = p;
    return status;
}

static RdbxToRespConf respConf(int restore, int delKey) {
    RdbxToRespConf c = { .supportRestore = restore, .dstRedisVersion = "45.67.89",
                         .delKeyBeforeWrite = delKey };
    return c;
}

/* Run RDB -> RESP file, expecting success */
static void runOk(const char *rdbfile, RdbxToRespConf *conf, const char *outfile) {
    RdbParser *p;
    assert_int_equal(runToResp(rdbfile, conf, 0, outfile, 0, &p), RDB_STATUS_OK);
    RDB_deleteParser(p);
}

static size_t countInFile(const char *file, const char *needle) {
    size_t len, n = 0, nl = strlen(needle);
    char *data = readFile(file, &len, NULL);
    for (size_t i = 0; i + nl <= len; ++i)
        if (memcmp(data + i, needle, nl) == 0) ++n;
    free(data);
    return n;
}

static int sameFile(const char *a, const char *b) {
    size_t la, lb;
    char *x = readFile(a, &la, NULL), *y = readFile(b, &lb, NULL);
    int same = (la == lb) && (memcmp(x, y, la) == 0);
    free(x);
    free(y);
    return same;
}

/* Two RESP handlers on the same parser (e.g. one for server and one for a file) both
 * get called when the key exceeds the limit. Both must get the key as commands,
 * including DEL instead of RESTORE-REPLACE. */
static void test_r2r_max_restore_size_fallback_two_handlers(void **state) {
    UNUSED(state);
    const char *f1 = "./test/tmp/max_restore_two1.resp", *f2 = "./test/tmp/max_restore_two2.resp";
    const char *expFile = "./test/tmp/max_restore_two_exp.resp";
    RdbxToRespConf fb = respConf(1, 1), cmds = respConf(0, 1);
    RdbxToResp *h1, *h2;
    RdbStatus status;

    runOk("quicklist2_v11.rdb", &cmds, expFile);

    RdbParser *p = RDB_createParserRdb(NULL);
    RDB_setLogLevel(p, RDB_LOG_ERR);
    RDB_setMaxRawSize(p, 1);
    assert_non_null(RDBX_createReaderFile(p, "./test/dumps/quicklist2_v11.rdb"));
    assert_non_null(h1 = RDBX_createHandlersToResp(p, &fb));
    assert_non_null(RDBX_createRespToFileWriter(p, h1, f1));
    assert_non_null(h2 = RDBX_createHandlersToResp(p, &fb));
    assert_non_null(RDBX_createRespToFileWriter(p, h2, f2));
    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_OK);
    RDB_deleteParser(p);

    assert_true(sameFile(f1, expFile));
    assert_true(sameFile(f2, expFile));
}

/* Module keys cannot be loaded by data-type commands: fail clearly, before
 * anything is written for the key. */
static void test_r2r_max_restore_size_module_fails(void **state) {
    UNUSED(state);
    const char *outFile = "./test/tmp/max_restore_module.resp";
    RdbxToRespConf conf = respConf(1, 0);
    RdbParser *p;

    assert_int_equal(runToResp("module.rdb", &conf, 1, outFile, 0, &p), RDB_STATUS_ERROR);
    assert_int_equal(RDB_getErrorCode(p), RDBX_ERR_RESP_RESTORE_TOO_LARGE);
    assert_non_null(strstr(RDB_getErrorMessage(p), "`key1`"));
    assert_non_null(strstr(RDB_getErrorMessage(p), "module data"));
    RDB_deleteParser(p);
    assert_int_equal(countInFile(outFile, "RESTORE"), 0);
}

/* A Roaring bitmap is sent by RESTORE to a target that knows the type. If it exceeds
 * the limit then it falls back to a plain string by SETRANGE, same output as for a
 * target that doesn't know the type. The key is deleted once (by the bitmap itself). */
static void test_r2r_max_restore_size_bitmap_fallback(void **state) {
    UNUSED(state);
    const char *outFile = "./test/tmp/max_restore_bitmap.resp";
    const char *expFile = "./test/tmp/max_restore_bitmap_exp.resp";

    for (int delKey = 0; delKey <= 1; ++delKey) {
        RdbxToRespConf conf = respConf(1, delKey), oldTarget = respConf(1, delKey);
        RdbParser *p;
        oldTarget.dstRedisVersion = "8.10";
        runOk("bitmap_roaring_v17.rdb", &oldTarget, expFile);
        assert_int_equal(countInFile(expFile, "RESTORE"), 0);

        assert_int_equal(runToResp("bitmap_roaring_v17.rdb", &conf, 20, outFile, 0, &p), RDB_STATUS_OK);
        RDB_deleteParser(p);
        assert_true(countInFile(outFile, "SETRANGE") > 0);
        assert_true(sameFile(outFile, expFile));
    }
}

/* A key is handed over to commands as soon as its raw size passes the limit, in the
 * middle of its RAW parsing, and the rest of the key is read directly from the reader.
 * For each possible limit (any cut point of each key) the output must be identical to
 * the output of RESTORE (key fits) or of data-type commands (key handed over). For
 * files of multiple keys the output can be a mix of both. With limit 1 no key fits, thus
 * all of them fall back to commands: byte-identical to a run without RESTORE. */
static void checkEarlySwitch(const char *rdbfile, size_t limit, int delKey, int fromBuff) {
    const char *early = "./test/tmp/max_restore_early.resp";
    const char *restore = "./test/tmp/max_restore_ref_restore.resp";
    const char *cmds = "./test/tmp/max_restore_ref_cmds.resp";
    RdbxToRespConf conf = respConf(1, delKey), cmdsConf = respConf(0, delKey);

    RdbParser *p;
    RdbStatus status = runToResp(rdbfile, &conf, limit, early, fromBuff, &p);
    RdbRes err = RDB_getErrorCode(p);
    RDB_deleteParser(p);
    runOk(rdbfile, &conf, restore);
    runOk(rdbfile, &cmdsConf, cmds);

    /* A string cannot be handed over. If it exceeds the limit then the parsing fails */
    if (status != RDB_STATUS_OK) {
        assert_int_equal(err, RDBX_ERR_RESP_RESTORE_TOO_LARGE);
        assert_true(countInFile(cmds, "$3\r\nSET\r\n") > 0);
        return;
    }

    if (!sameFile(early, restore) && !sameFile(early, cmds)) {
        size_t numKeys = countInFile(restore, "RESTORE");
        assert_true(numKeys > 1 && countInFile(early, "RESTORE") < numKeys);
    }
    if (limit == 1)
        assert_int_equal(countInFile(early, "RESTORE"), 0);
}

/* One file per encoding: list, set, zset, hash (incl. field TTL), stream, array, hash-template
 * (raw level rewrites REF -> self-contained) and multiple keys. Not strings: they cannot
 * be handed over, see string_fails. */
static void test_r2r_max_restore_size_early_switch(void **state) {
    UNUSED(state);
    const char *files[] = {
        "plain_list_v6.rdb", "quicklist2_v11.rdb", "ziplist_v3.rdb", "plain_set_v6.rdb", "set_is_v11.rdb",
        "set_lp_v11.rdb", "plain_zset_2_v11.rdb", "zset_lp_v11.rdb", "hash_v3.rdb", "hash_lp_v11.rdb",
        "hash_with_expire_v12.rdb", "hash_zm_v2.rdb", "stream_v11.rdb", "array_v14_mixed_types.rdb",
        "hash_template_v15.rdb", "hash_template_self_array_lzf_v15.rdb", "multiple_lists_strings.rdb",
    };
    const size_t numFiles = sizeof(files) / sizeof(files[0]);

    numFallback = 0;
    for (size_t i = 0; i < numFiles; ++i) {
        checkEarlySwitch(files[i], 1, 0, 0);
        checkEarlySwitch(files[i], 1, 1, 0); /* RESTORE-REPLACE -> DEL */

        for (size_t limit = 2; limit <= 128; ++limit) {
            checkEarlySwitch(files[i], limit, limit & 1, 0);

            /* async. RDB fed one byte at a time (the group also runs with simulated
             * WAIT_MORE_DATA). Replayed bytes and the rest read from RDB must be unaffected
             * by rollbacks. */
            if (limit % 3 == 0)
                checkEarlySwitch(files[i], limit, 0, 1);
        }
    }

    /* verify that the sweep indeed made many keys fall back (not only RESTORE) */
    assert_true(numFallback > 100);
}

/* A string is not handed over to commands (a command sends it whole as well). If it
 * exceeds the limit then it fails like a module key, before anything is written for it. */
static void test_r2r_max_restore_size_string_fails(void **state) {
    UNUSED(state);
    const char *outFile = "./test/tmp/max_restore_string.resp";
    RdbxToRespConf conf = respConf(1, 0);
    RdbParser *p;

    assert_int_equal(runToResp("single_key.rdb", &conf, 1, outFile, 0, &p), RDB_STATUS_ERROR);
    assert_int_equal(RDB_getErrorCode(p), RDBX_ERR_RESP_RESTORE_TOO_LARGE);
    assert_non_null(strstr(RDB_getErrorMessage(p), "`xxx`"));
    assert_non_null(strstr(RDB_getErrorMessage(p), "string"));
    RDB_deleteParser(p);
    assert_int_equal(countInFile(outFile, "RESTORE") + countInFile(outFile, "SET"), 0);

    /* RDB_hideKeysInLog(): the key must not be printed in the error message */
    RdbxToResp *rdbToResp;
    p = RDB_createParserRdb(NULL);
    RDB_setLogLevel(p, RDB_LOG_ERR);
    RDB_hideKeysInLog(p);
    RDB_setMaxRawSize(p, 1);
    assert_non_null(RDBX_createReaderFile(p, "./test/dumps/single_key.rdb"));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(p, &conf));
    assert_non_null(RDBX_createRespToFileWriter(p, rdbToResp, outFile));
    RdbStatus status;
    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_ERROR);
    assert_int_equal(RDB_getErrorCode(p), RDBX_ERR_RESP_RESTORE_TOO_LARGE);
    assert_null(strstr(RDB_getErrorMessage(p), "xxx"));
    RDB_deleteParser(p);
}

/* RDB_setMaxRawSize() with RDB_setRawKeyRehandle() without callback: the parser alone hands
 * over every key that exceeds the size to the DATA level (the RESP handler isn't aware of
 * the limit), as long as it is possible. A module key cannot, and fails the parsing. */
static RdbStatus runWithParserMaxKeySize(const char *rdbfilename, int restore, const char *outfile, RdbRes *err) {
    char rdbfile[1024];
    RdbxToResp *rdbToResp;
    RdbxToRespConf conf = respConf(restore, 0);
    RdbStatus status;

    snprintf(rdbfile, sizeof(rdbfile), "./test/dumps/%s", rdbfilename);
    RdbParser *p = RDB_createParserRdb(NULL);
    RDB_setLogLevel(p, RDB_LOG_ERR);
    assert_non_null(RDBX_createReaderFile(p, rdbfile));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(p, &conf));
    assert_non_null(RDBX_createRespToFileWriter(p, rdbToResp, outfile));
    RDB_setMaxRawSize(p, 1);
    assert_int_equal(RDB_setRawKeyRehandle(p, NULL, NULL), RDB_OK);
    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    *err = RDB_getErrorCode(p);
    RDB_deleteParser(p);
    return status;
}

static void test_r2r_parser_max_key_size(void **state) {
    UNUSED(state);
    const char *files[] = { "quicklist2_v11.rdb", "plain_set_v6.rdb", "hash_with_expire_v12.rdb", "stream_v11.rdb" };
    const char *expFile = "./test/tmp/parser_max_key_exp.resp";
    const char *gotFile = "./test/tmp/parser_max_key_got.resp";
    RdbxToRespConf cmds = respConf(0, 0);
    RdbRes err;

    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        runOk(files[i], &cmds, expFile);
        assert_int_equal(runWithParserMaxKeySize(files[i], 1, gotFile, &err), RDB_STATUS_OK);
        assert_true(sameFile(gotFile, expFile));
    }

    /* module key cannot be handed over. Without RESTORE the RESP handler registers no
     * callback to decide otherwise, so the parser fails it */
    assert_int_equal(runWithParserMaxKeySize("module.rdb", 0, gotFile, &err), RDB_STATUS_ERROR);
    assert_int_equal(err, RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY);
    assert_int_equal(runWithParserMaxKeySize("module.rdb", 1, gotFile, &err), RDB_STATUS_ERROR);
    assert_int_equal(err, RDBX_ERR_RESP_RESTORE_TOO_LARGE);
}

/* Write RDB (v13) with a single key that has key-metadata attached (opcode 243) */
static void writeRdbWithKeyMeta(const char *filename, int isList) {
    static const unsigned char hdr[] = { 'R', 'E', 'D', 'I', 'S', '0', '0', '1', '3', 0xFE, 0x00 };
    static const unsigned char meta[] = { 0xF3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x05, 0x00 };
    static const unsigned char list[] = { 0x01, 0x01, 'k', 0x02, 0x01, 'a', 0x01, 'b' };
    static const unsigned char str[] = { 0x00, 0x01, 'k', 0x01, 'v' };
    static const unsigned char eof[] = { 0xFF, 0, 0, 0, 0, 0, 0, 0, 0 };

    FILE *fp = fopen(filename, "wb");
    assert_non_null(fp);
    fwrite(hdr, 1, sizeof(hdr), fp);
    fwrite(meta, 1, sizeof(meta), fp);
    if (isList) fwrite(list, 1, sizeof(list), fp); else fwrite(str, 1, sizeof(str), fp);
    fwrite(eof, 1, sizeof(eof), fp);
    fclose(fp);
}

/* Key-metadata cannot be conveyed by commands. A key that has it attached and exceeds
 * the limit must fail with a clear error (not silently lose its metadata), before
 * anything is written for the key. Without exceeding, the key is sent by RESTORE. */
static void test_r2r_max_restore_size_key_meta_fails(void **state) {
    UNUSED(state);
    const char *rdbFile = "./test/tmp/max_restore_key_meta.rdb";
    const char *outFile = "./test/tmp/max_restore_key_meta.resp";
    RdbParser *p;

    for (int isList = 0; isList <= 1; ++isList) {
        writeRdbWithKeyMeta(rdbFile, isList);

        RdbxToRespConf conf = respConf(1, 0);
        runOk(rdbFile, &conf, outFile);
        assert_int_equal(countInFile(outFile, "RESTORE"), 1);

        /* RESTORE payload: list=25, string=22 bytes. Any cut point (before/after metadata) */
        for (size_t limit = 1; limit < (isList ? 25 : 22); ++limit) {
            assert_int_equal(runToResp(rdbFile, &conf, limit, outFile, 0, &p), RDB_STATUS_ERROR);
            assert_int_equal(RDB_getErrorCode(p), RDBX_ERR_RESP_RESTORE_TOO_LARGE);
            assert_non_null(strstr(RDB_getErrorMessage(p), "`k`"));
            assert_non_null(strstr(RDB_getErrorMessage(p), "key-metadata"));
            RDB_deleteParser(p);
            assert_int_equal(countInFile(outFile, "RESTORE") + countInFile(outFile, "RPUSH") +
                             countInFile(outFile, "SET"), 0);
        }
    }
}

/* Without RESTORE (data-level commands) nothing is aggregated, so the limit has no effect */
static void test_r2r_max_restore_size_ignored_without_restore(void **state) {
    UNUSED(state);
    const char *outFile = "./test/tmp/max_restore_ignored.resp";
    RdbxToRespConf conf = respConf(0, 0);
    RdbParser *p;
    assert_int_equal(runToResp("single_key.rdb", &conf, 1, outFile, 0, &p), RDB_STATUS_OK);
    RDB_deleteParser(p);
    assert_int_equal(countInFile(outFile, "SET"), 1);
}

int group_rdb_to_resp(void) {
    const struct CMUnitTest tests[] = {

            /* selected tests to verify entire payload. It is not really required,
             * since the generated RESP will be tested against live server as well */
            cmocka_unit_test(test_r2r_string_exact_match),
            cmocka_unit_test(test_r2r_list_exact_match),

            /*** verify only prefix of generated RESP ***/

            /* list */
            cmocka_unit_test(test_r2r_plain_list),
            cmocka_unit_test(test_r2r_quicklist),
            cmocka_unit_test(test_r2r_quicklist2_list),
            cmocka_unit_test(test_r2r_list_ziplist),
            /* hash */
            cmocka_unit_test(test_r2r_hash),
            cmocka_unit_test(test_r2r_hash_zl),
            cmocka_unit_test(test_r2r_hash_lp),
            cmocka_unit_test(test_r2r_hash_zm),
            cmocka_unit_test(test_r2r_hash_ex),
            cmocka_unit_test(test_r2r_hash_lp_ex),
            /* set */
            cmocka_unit_test(test_r2r_plain_set),
            cmocka_unit_test(test_r2r_set_is),
            cmocka_unit_test(test_r2r_set_lp),
            cmocka_unit_test(test_r2r_set_ex),
            cmocka_unit_test(test_r2r_set_lp_ex),
            cmocka_unit_test(test_r2r_key_noevict_v17),
            cmocka_unit_test(test_r2r_compact_backlen_v14),
            cmocka_unit_test(test_r2r_set_ex_target_version),
            /* zset */
            cmocka_unit_test(test_r2r_plain_zset),
            cmocka_unit_test(test_r2r_plain_zset_2),
            cmocka_unit_test(test_r2r_zset_lp),
            cmocka_unit_test(test_r2r_zset_zl),
            /* mem policy */
            cmocka_unit_test(test_r2r_policy_lfu),
            cmocka_unit_test(test_r2r_policy_lru),
            /* module*/
            cmocka_unit_test(test_r2r_module),
            /* stream */
            cmocka_unit_test(test_r2r_stream),
            cmocka_unit_test(test_r2r_stream_v14_xnack),
            cmocka_unit_test(test_r2r_v11_stream_target_62_and_72),
            cmocka_unit_test(test_r2r_v13_stream_target_86),
            cmocka_unit_test(test_r2r_v13_stream_target_84),
            cmocka_unit_test(test_r2r_v14_stream_target_86),
            cmocka_unit_test(test_r2r_v14_stream_target_88),
            /* array (RDB_TYPE_ARRAY, v14+) */
            cmocka_unit_test(test_r2r_array_v14_target_88_data_level),
            cmocka_unit_test(test_r2r_array_v14_target_88_restore),
            cmocka_unit_test(test_r2r_array_v14_insert_idx_boundary),
            /* roaring bitmap (RDB_TYPE_BITMAP, v16+) */
            cmocka_unit_test(test_r2r_bitmap_roaring_target_810),
            cmocka_unit_test(test_r2r_bitmap_roaring_target_812),
            cmocka_unit_test(test_r2r_bitmap_roaring_restore_footer),
            cmocka_unit_test(test_r2r_bitmap_roaring_max_size),
            cmocka_unit_test(test_r2r_bitmap_roaring_del_key_before_write),
            cmocka_unit_test(test_r2r_bitmap_roaring_empty),
            cmocka_unit_test(test_r2r_hash_template_lp_ref_v15),
            cmocka_unit_test(test_r2r_hash_template_array_ref_v15),
            cmocka_unit_test(test_r2r_hash_template_self_array_v15),
            cmocka_unit_test(test_r2r_hash_template_self_lp_v15),
            cmocka_unit_test(test_r2r_hash_template_compact_backlen_v15),
            /* misc */
            cmocka_unit_test(test_r2r_misc_with_stream),
            cmocka_unit_test(test_r2r_multiple_lists_and_strings),
            cmocka_unit_test(test_r2r_del_before_write_restore_replace),
            cmocka_unit_test(test_r2r_max_restore_size_fallback_two_handlers),
            cmocka_unit_test(test_r2r_max_restore_size_early_switch),
            cmocka_unit_test(test_r2r_parser_max_key_size),
            cmocka_unit_test(test_r2r_max_restore_size_key_meta_fails),
            cmocka_unit_test(test_r2r_max_restore_size_string_fails),
            cmocka_unit_test(test_r2r_max_restore_size_module_fails),
            cmocka_unit_test(test_r2r_max_restore_size_bitmap_fallback),
            cmocka_unit_test(test_r2r_max_restore_size_ignored_without_restore),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
