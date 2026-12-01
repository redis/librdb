#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <assert.h>
#include "test_common.h"

int serverMajorVer, serverMinorVer;

void dummyLogger(RdbLogLevel l, const char *msg) { UNUSED(l, msg); }

static int setupTest(void **state) {
    UNUSED(state);
    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);
    sendRedisCmd("SAVE", REDIS_REPLY_STATUS, NULL);

    /* FUNCTION FLUSH if redis version is 7.0 or higher */
    if (serverMajorVer >= 7) sendRedisCmd("FUNCTION FLUSH", REDIS_REPLY_STATUS, NULL);
    return 0;
}

/* If non-zero, applied as RDB_setMaxRawSize() (max RESTORE payload) by rdb_to_tcp() */
static size_t rdbToTcpMaxRestoreSize = 0;

void rdb_to_tcp(const char *rdbfile, int pipelineDepth, int isRestore, char *respFileName) {
    RdbxRespToRedisLoader *r2r;
    RdbxToResp *rdbToResp1, *rdbToResp2;
    RdbStatus status;

    RdbxToRespConf rdb2respConf = {
        .supportRestore = isRestore,
        .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
        .supportRestoreModuleAux = isSupportRestoreModuleAux()
    };

    RdbParser *parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_ERR);
    if (rdbToTcpMaxRestoreSize) RDB_setMaxRawSize(parser, rdbToTcpMaxRestoreSize);
    assert_non_null(RDBX_createReaderFile(parser, rdbfile));
    assert_non_null(rdbToResp1 = RDBX_createHandlersToResp(parser, &rdb2respConf));
    assert_non_null(r2r = RDBX_createRespToRedisTcp(parser, rdbToResp1, NULL, "127.0.0.1", getRedisPort(), NULL));
    if (respFileName) {
        assert_non_null(rdbToResp2 = RDBX_createHandlersToResp(parser, &rdb2respConf));
        assert_non_null(RDBX_createRespToFileWriter(parser, rdbToResp2, respFileName));
    }
    RDBX_setPipelineDepth(r2r, pipelineDepth);
    RDB_setLogLevel(parser, RDB_LOG_ERR);
    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_OK);
    RDB_deleteParser(parser);
}

static void rdb_to_json(const char *rdbfile, const char *outfile) {
    RdbStatus status;

    /* IDMP support available since Redis 8.6 */
    int supportIdmp = (serverMajorVer > 8) || ((serverMajorVer == 8) && (serverMinorVer >= 6));
    
    RdbxToJsonConf rdb2jsonConf = {
        .level = RDB_LEVEL_DATA,
        .encoding = RDBX_CONV_JSON_ENC_PLAIN,
        .includeAuxField = 0,
        .includeStreamIdmp = supportIdmp,
        .includeFunc = 1,
        .flatten = 1,
        .includeStreamMeta = 0, /* too messy nested to compare json */
    };

    RdbParser *parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_ERR);
    assert_non_null(RDBX_createReaderFile(parser, rdbfile));
    assert_non_null(RDBX_createHandlersToJson(parser, outfile, &rdb2jsonConf));
    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_OK);
    RDB_deleteParser(parser);
}

/* Is saving RDB, and librdb reload generates same digest
 *
 * isDigest - if set, compare DB digest before and after reload
 * isRestore - if set, use RESTORE command after reload. Otherwise, plain commands
 */
static void rdb_save_librdb_reload_eq(int isRestore, char *serverRdbFile) {
    char *res;
    const char *rdbfile = TMP_FOLDER("reload.rdb");
    char expectedSha[100];

    /* Calculate DB isDigest */
    res = sendRedisCmd("DEBUG DIGEST", REDIS_REPLY_STATUS, NULL);
    memcpy(expectedSha, res, strlen(res) + 1);

    /* Keep aside rdb file */
    sendRedisCmd("SAVE", REDIS_REPLY_STATUS, NULL);
    runSystemCmd("rm %s || true", rdbfile);
    runSystemCmd("cp %s %s > /dev/null", serverRdbFile, rdbfile);

    /* Flush Redis */
    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

    /* Reload the RDB file */
    rdb_to_tcp(rdbfile, 1, isRestore, NULL);

    sendRedisCmd("DEBUG DIGEST", REDIS_REPLY_STATUS, expectedSha);
}

/*
 * Testing RESP against live server:
 * 1. Convert RDB to Json (out1.json)
 * 2. Upload RDB against Redis and save DUMP-RDB
 * 3. From DUMP-RDB generate Json (out2.json)
 * 4. assert_json_equal(out1.json , out2.json)
 *
 * The test will run twice against:
 * A. old Redis target (no RESTORE)
 * B. new Redis target (RESTORE)
 *
 * Note: This test cannot tell if the parser really run RESTORE command in
 * the background. test_rdb_to_resp.c verifies that RESTORE command is used
 * only when it should.
 */
static void test_rdb_to_redis_common_mode(const char *rdbfile, int ignoreListOrder,
                                          char *expRespCmd, const char *expJsonFile,
                                          int isRestore) {
    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

    /* FUNCTION FLUSH */
    if (serverMajorVer >= 7)
        sendRedisCmd("FUNCTION FLUSH", REDIS_REPLY_STATUS, NULL);

    /* 1. Convert RDB to Json (out1.json) */
    rdb_to_json(rdbfile, TMP_FOLDER("out1.json"));

    /* 2. Upload RDB against Redis and save DUMP-RDB */
    rdb_to_tcp(rdbfile, 1, isRestore, TMP_FOLDER("cmd.resp"));
    sendRedisCmd("SAVE", REDIS_REPLY_STATUS, NULL);

    if (expRespCmd && !isRestore) {
        /* Verify corresponding RESP commands includes `expRespCmd` */
         assert_file_payload(TMP_FOLDER("cmd.resp"),
                             expRespCmd,
                             strlen(expRespCmd),
                             M_SUBSTR, 1);
    }

    /* 3. From DUMP-RDB generate Json (out2.json) */
    rdb_to_json(TMP_FOLDER("dump.rdb"), TMP_FOLDER("out2.json"));

    /* 4. Verify that dumped RDB and converted to json is as expected  */
    if (expJsonFile)
        assert_json_equal(expJsonFile, TMP_FOLDER("out2.json"), 0);
    else
        assert_json_equal(TMP_FOLDER("out1.json"), TMP_FOLDER("out2.json"), ignoreListOrder);
}

static void test_rdb_to_redis_common(const char *rdbfile, int ignoreListOrder, char *expRespCmd, const char *expJsonFile) {

    /* test one time without RESTORE, Playing against old version.
     * and one time with RESTORE, Playing against new version. */
    for (int isRestore = 0 ; isRestore <= 1 ; ++isRestore)
        test_rdb_to_redis_common_mode(rdbfile, ignoreListOrder, expRespCmd, expJsonFile, isRestore);
}

/* Keys whose RESTORE payload exceeds RDB_setMaxRawSize() are loaded by data-type
 * commands (RDB_setRawKeyRehandle), the others by RESTORE. Result must match the
 * source in either case. */
static void test_rdb_to_redis_max_restore_size_fallback(void **state) {
    UNUSED(state);
    const char *files[] = { "quicklist2_v11.rdb", "hash_v3.rdb", "plain_set_v6.rdb", "plain_zset_2_v11.rdb",
                            "stream_v11.rdb" };
    /* RDB v11 is restored only by Redis 7.2 and above */
    int restoreV11 = (serverMajorVer > 7) || ((serverMajorVer == 7) && (serverMinorVer >= 2));
    char path[256];

    /* Size 1: no key fits. All of them fall back to commands */
    rdbToTcpMaxRestoreSize = 1;
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        snprintf(path, sizeof(path), "%s%s", DUMP_FOLDER(""), files[i]);
        test_rdb_to_redis_common_mode(path, 0, NULL, NULL, 1);
        assert_file_payload(TMP_FOLDER("cmd.resp"), "RESTORE", 7, M_SUBSTR, 0);
    }

    /* Size 40: max RESTORE payload of 30, since each of the two RESP handlers of
     * rdb_to_tcp() lowers the size by 10. One list exceeds it and falls back, while
     * the other keys, strings included, are loaded by RESTORE */
    rdbToTcpMaxRestoreSize = 40;
    test_rdb_to_redis_common_mode(DUMP_FOLDER("multiple_lists_strings.rdb"), 0, NULL, NULL, 1);
    assert_file_payload(TMP_FOLDER("cmd.resp"), "RPUSH", 5, M_SUBSTR, 1);
    if (restoreV11)
        assert_file_payload(TMP_FOLDER("cmd.resp"), "RESTORE", 7, M_SUBSTR, 1);

    rdbToTcpMaxRestoreSize = 0;
}

static void test_rdb_to_redis_single_string(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("single_key.rdb"), 0, "SET", NULL);
}

static void test_rdb_to_redis_single_list(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("quicklist2_v11.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_multiple_lists_strings(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("multiple_lists_strings.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_multiple_lists_strings_pipeline_depth_1(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("multiple_lists_strings.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_plain_list(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("plain_list_v6.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_quicklist(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("quicklist.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_single_ziplist(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("ziplist_v3.rdb"), 0, "$5\r\nRPUSH", NULL);
}

static void test_rdb_to_redis_hash(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("hash_v3.rdb"), 0, "$4\r\nHSET", NULL);
}

static void test_rdb_to_redis_hash_with_expire(void **state) {
    UNUSED(state);
    const char* configs[] = {
        "CONFIG SET HASH-MAX-LISTPACK-ENTRIES 0",   /*HT*/
        "CONFIG SET HASH-MAX-LISTPACK-ENTRIES 512", /*listpack*/
    };

    /* hash-field-expiration available since 7.4 */
    if ((serverMajorVer<7) || ((serverMajorVer==7) && (serverMinorVer<4)))
        skip();

    setupRedisServer("--enable-debug-command yes --dbfilename expire.rdb", 0);
    for (int i = 0; i < 2; i++) {
        sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);
        sendRedisCmd(configs[i], REDIS_REPLY_STATUS, NULL);
        sendRedisCmd("HSET myhash f4 v1 f5 v2 f6 v3", REDIS_REPLY_INTEGER, "3");
        sendRedisCmd("HPEXPIREAT myhash 70368744177663 FIELDS 2 f4 f5",
                     REDIS_REPLY_ARRAY, "1 1");  /*time=0x3fffffffffff*/
        rdb_save_librdb_reload_eq(0 /*restore*/, TMP_FOLDER("expire.rdb"));
        rdb_save_librdb_reload_eq(1 /*restore*/, TMP_FOLDER("expire.rdb"));
        sendRedisCmd("HPEXPIRETIME myhash FIELDS 3 f4 f5 f6", REDIS_REPLY_ARRAY,
                     "70368744177663 70368744177663 -1"); /* verify expected output */
    }
    teardownRedisServer();
}

/* Hash templates (RDB v15) against a template-aware server: let the server
 * build both template encodings, save an RDB, and replay it through the parser in
 * RESTORE and non-RESTORE modes. Only a live v15 server can confirm that the RDB
 * bytes we parse are the ones Redis really writes, that it accepts the payload we
 * synthesize for RESTORE, and that the template survives on the destination.
 * Fixture-driven coverage of the same forms, portable to any target version, is in
 * test_rdb_to_redis_v15_hash_template below.
 *
 * Coverage:
 * - REF forms as written by SAVE (_LP_REF via template-listpack, _ARRAY_REF via
 *   template-array), both resolved against the RDB template section
 * - RESTORE mode (L0): the synthesized self-contained payload must keep the
 *   template encoding on the destination
 * - non-RESTORE mode (L1/L2): field/value pairs replayed as HSET
 * - keys of both forms sharing one template, plus a plain hash in the same RDB */
static void test_rdb_to_redis_hash_template(void **state) {
    UNUSED(state);

    /* Hash templates are supported since Redis 8.10 */
    if ((serverMajorVer<8) || ((serverMajorVer==8) && (serverMinorVer<10)))
        skip();

    setupRedisServer("--enable-debug-command yes", 0);

    /* Template-encode any hash of >=2 fields; >3 fields won't fit a listpack, so
     * it lands on template-array instead of template-listpack. */
    sendRedisCmd("CONFIG SET hash-min-template-entries 2", REDIS_REPLY_STATUS, NULL);
    sendRedisCmd("CONFIG SET hash-max-listpack-entries 3", REDIS_REPLY_STATUS, NULL);
    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

    /* Two keys sharing one template -> template-listpack (_LP_REF on save) */
    sendRedisCmd("HSET h_lp1 age 30 city nyc", REDIS_REPLY_INTEGER, "2");
    sendRedisCmd("HSET h_lp2 age 41 city sfo", REDIS_REPLY_INTEGER, "2");
    sendRedisCmd("OBJECT ENCODING h_lp1", REDIS_REPLY_STRING, "template-listpack");

    /* More fields than fit a listpack -> template-array (_ARRAY_REF on save) */
    sendRedisCmd("HSET h_arr f1 v1 f2 v2 f3 v3 f4 v4", REDIS_REPLY_INTEGER, "4");
    sendRedisCmd("OBJECT ENCODING h_arr", REDIS_REPLY_STRING, "template-array");

    /* A single-field hash stays a plain listpack (below the template threshold) */
    sendRedisCmd("HSET h_plain only 1", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("OBJECT ENCODING h_plain", REDIS_REPLY_STRING, "listpack");

    for (int isRestore = 0; isRestore <= 1; ++isRestore) {
        rdb_save_librdb_reload_eq(isRestore, TMP_FOLDER("dump.rdb"));

        /* Values are back either way. Only RESTORE carries the encoding over;
         * without it the replayed HSETs are re-templated by this server, so the
         * encoding is asserted for RESTORE mode alone. */
        sendRedisCmd("HGET h_lp2 city", REDIS_REPLY_STRING, "sfo");
        sendRedisCmd("HGET h_arr f4", REDIS_REPLY_STRING, "v4");
        if (isRestore) {
            sendRedisCmd("OBJECT ENCODING h_lp1", REDIS_REPLY_STRING, "template-listpack");
            sendRedisCmd("OBJECT ENCODING h_arr", REDIS_REPLY_STRING, "template-array");
        }
    }

    /* Which command carried the data (RESTORE vs a fallback to HSET) is pinned by
     * checkTemplateResp() in test_rdb_to_resp.c, per target version. */

    teardownRedisServer();
}

/* Same v15 template forms from ready-made fixtures instead of a live SAVE, so this
 * runs on any target. The fixture's data must come back unchanged: replay it, SAVE,
 * and compare the JSON of the saved RDB against the fixture's expected JSON.
 *
 * Covers the two REF forms, integer/empty/LZF value edges, and all four
 * self-contained combinations (FIELDS_LP / FIELDS_RAW x listpack / array values).
 *
 * The non-RESTORE pass (asserting HSET) runs everywhere. The RESTORE pass is added
 * only for a target that knows templates, since an older one would reject a v15
 * payload. */
static void test_rdb_to_redis_v15_hash_template(void **state) {
    UNUSED(state);

    /* The RESTORE pass requires a target that supports templates (Redis 8.10) */
    int maxMode = ((serverMajorVer>8) || ((serverMajorVer==8) && (serverMinorVer>=10))) ? 1 : 0;

    struct { const char *rdb; const char *json; } fixtures[] = {
        /* REF forms: field names come from the RDB template section */
        { DUMP_FOLDER("hash_template_v15.rdb"),
          DUMP_FOLDER("hash_template_v15.json") },
        { DUMP_FOLDER("hash_template_array_v15.rdb"),
          DUMP_FOLDER("hash_template_array_v15.json") },
        { DUMP_FOLDER("hash_template_values_v15.rdb"),
          DUMP_FOLDER("hash_template_values_v15.json") },
        /* Self-contained forms (types 29/31): field names inlined in the payload */
        { DUMP_FOLDER("hash_template_self_lp_v15.rdb"),
          DUMP_FOLDER("hash_template_self_3keys_v15.json") },
        { DUMP_FOLDER("hash_template_self_array_v15.rdb"),
          DUMP_FOLDER("hash_template_self_3keys_v15.json") },
        { DUMP_FOLDER("hash_template_self_lpraw_v15.rdb"),
          DUMP_FOLDER("hash_template_self_2keys_v15.json") },
        { DUMP_FOLDER("hash_template_self_arraylp_v15.rdb"),
          DUMP_FOLDER("hash_template_self_2keys_v15.json") },
    };

    for (unsigned i = 0 ; i < sizeof(fixtures)/sizeof(fixtures[0]) ; ++i)
        for (int isRestore = 0 ; isRestore <= maxMode ; ++isRestore)
            test_rdb_to_redis_common_mode(fixtures[i].rdb, 0, "$4\r\nHSET",
                                          fixtures[i].json, isRestore);
}

static void test_rdb_to_redis_hash_zl(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("hash_zl_v6.rdb"), 0, "$4\r\nHSET", NULL);
}

static void test_rdb_to_redis_hash_lp(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("hash_lp_v11.rdb"), 0, "$4\r\nHSET", NULL);
}

static void test_rdb_to_redis_hash_zm(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("hash_zm_v2.rdb"), 0, "$4\r\nHSET", NULL);
}

static void test_rdb_to_redis_plain_set(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("plain_set_v6.rdb"), 1, "$4\r\nSADD", NULL);
}

static void test_rdb_to_redis_set_is(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("set_is_v11.rdb"), 1, "$4\r\nSADD", NULL);
}

static void test_rdb_to_redis_set_lp(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("set_lp_v11.rdb"), 1, "$4\r\nSADD", NULL);
}

/* Live round-trip of set member expiration (RDB v17): let the server build both
 * encodings (hashtable -> RDB_TYPE_SET_METADATA, listpack -> RDB_TYPE_SET_LISTPACK_EX),
 * save, replay through librdb in plain and RESTORE modes, and verify the member
 * TTLs survive. */
static void test_rdb_to_redis_set_with_expire(void **state) {
    UNUSED(state);
    const char* configs[] = {
        "CONFIG SET SET-MAX-LISTPACK-ENTRIES 0",   /*HT*/
        "CONFIG SET SET-MAX-LISTPACK-ENTRIES 128", /*listpack*/
    };

    /* set-member-expiration available since 8.12 */
    if ((serverMajorVer<8) || ((serverMajorVer==8) && (serverMinorVer<12)))
        skip();

    setupRedisServer("--enable-debug-command yes --dbfilename expire.rdb", 0);
    for (int i = 0; i < 2; i++) {
        sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);
        sendRedisCmd(configs[i], REDIS_REPLY_STATUS, NULL);
        sendRedisCmd("SADD myset m4 m5 m6", REDIS_REPLY_INTEGER, "3");
        sendRedisCmd("SPEXPIREAT myset 70368744177663 MEMBERS 2 m4 m5",
                     REDIS_REPLY_ARRAY, "1 1");  /*time=0x3fffffffffff*/
        rdb_save_librdb_reload_eq(0 /*restore*/, TMP_FOLDER("expire.rdb"));
        rdb_save_librdb_reload_eq(1 /*restore*/, TMP_FOLDER("expire.rdb"));
        sendRedisCmd("SPEXPIRETIME myset MEMBERS 3 m4 m5 m6", REDIS_REPLY_ARRAY,
                     "70368744177663 70368744177663 -1"); /* verify expected output */
    }
    teardownRedisServer();
}

/* Fixture-driven coverage of the v17 set encodings, portable to any target
 * version: against < 8.12 the TTLs are dropped and the members load via SADD;
 * against 8.12+ they are re-applied with SPEXPIREAT. */
static void test_rdb_to_redis_set_ex(void **state) {
    UNUSED(state);
    int supportSetEx = (serverMajorVer > 8) || ((serverMajorVer == 8) && (serverMinorVer >= 12));
    char *expCmd = supportSetEx ? "$10\r\nSPEXPIREAT" : "$4\r\nSADD";
    test_rdb_to_redis_common(DUMP_FOLDER("set_with_sexpire_v17.rdb"), 1, expCmd, NULL);
}

static void test_rdb_to_redis_set_lp_ex(void **state) {
    UNUSED(state);
    int supportSetEx = (serverMajorVer > 8) || ((serverMajorVer == 8) && (serverMinorVer >= 12));
    char *expCmd = supportSetEx ? "$10\r\nSPEXPIREAT" : "$4\r\nSADD";
    test_rdb_to_redis_common(DUMP_FOLDER("set_lp_with_sexpire_v17.rdb"), 1, expCmd, NULL);
}

/* RDB v17 keys blessed NO-EVICT (Redis 8.12). Against 8.12+ the flag is replayed
 * as BLESS SET, after the key's commands or its RESTORE, and verified with
 * BLESS GET. Older targets load the keys without it. */
static void test_rdb_to_redis_key_noevict_v17(void **state) {
    UNUSED(state);
    int supportBless = (serverMajorVer > 8) || ((serverMajorVer == 8) && (serverMinorVer >= 12));
    if (!supportBless) {
        test_rdb_to_redis_common(DUMP_FOLDER("key_noevict_v17.rdb"), 0, "$3\r\nSET", NULL);
        return;
    }
    for (int isRestore = 0; isRestore <= 1; ++isRestore) {
        test_rdb_to_redis_common_mode(DUMP_FOLDER("key_noevict_v17.rdb"), 0, "$5\r\nBLESS", NULL, isRestore);
        sendRedisCmd("BLESS GET s_noevict", REDIS_REPLY_ARRAY, "NO-EVICT");
        sendRedisCmd("BLESS GET s_noevict_ttl", REDIS_REPLY_ARRAY, "NO-EVICT");
        sendRedisCmd("BLESS GET h_noevict", REDIS_REPLY_ARRAY, "NO-EVICT");
        assert_null(strstr(sendRedisCmd("BLESS GET s_plain", REDIS_REPLY_ARRAY, NULL), "NO-EVICT"));
        sendRedisCmd("PEXPIRETIME s_noevict_ttl", REDIS_REPLY_INTEGER, "4102444800000");
    }
}

/* Blessed keys whose TTL (or whose only member's TTL) passed since the dump:
 * the key is gone by the time BLESS reaches it. The "no such key" reply must
 * not fail the load. */
static void test_rdb_to_redis_key_noevict_expired_v17(void **state) {
    UNUSED(state);
    if ((serverMajorVer < 8) || ((serverMajorVer == 8) && (serverMinorVer < 12)))
        skip();
    for (int isRestore = 0; isRestore <= 1; ++isRestore) {
        sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);
        rdb_to_tcp(DUMP_FOLDER("key_noevict_expired_v17.rdb"), 1, isRestore, NULL);
        /* (via RESTORE the set lingers until its expired member is reclaimed) */
        sendRedisCmd("EXISTS s_noevict_expired", REDIS_REPLY_INTEGER, "0");
        sendRedisCmd("SISMEMBER set_noevict_expired m1", REDIS_REPLY_INTEGER, "0");
        sendRedisCmd("GET s_plain", REDIS_REPLY_STRING, "v3");
    }
}

/* Listpacks saved by Redis 8.8 - 8.10 (RDB v14) with the compact boundary
 * backlen: one 16378-byte entry per encoding (hash LP, hash LP with HFE, set LP,
 * zset LP, quicklist2 node, stream). Replayed as commands (parser rewrites the
 * listpacks) and via RESTORE (forwarded verbatim; destination reads them by the
 * source RDB version in the payload footer). The 16KB members leave the small
 * encodings on the destination, so set order is ignored. */
static void test_rdb_to_redis_compact_backlen_v14(void **state) {
    UNUSED(state);
    /* the fixture holds a hash with field expiry (HPEXPIREAT): targets before
     * 7.4 reject the command, as in test_rdb_to_redis_hash_with_expire */
    if ((serverMajorVer<7) || ((serverMajorVer==7) && (serverMinorVer<4)))
        skip();
    test_rdb_to_redis_common(DUMP_FOLDER("compact_backlen_v14.rdb"), 1, "$4\r\nHSET", NULL);
}

/* Same for v15 hash templates (Redis 8.10): REF form from an RDB save and the
 * self-contained (DUMP) form. RESTORE pass only against a template-aware target. */
static void test_rdb_to_redis_compact_backlen_tmpl_v15(void **state) {
    UNUSED(state);
    int maxMode = ((serverMajorVer>8) || ((serverMajorVer==8) && (serverMinorVer>=10))) ? 1 : 0;
    const char *fixtures[] = { DUMP_FOLDER("compact_backlen_tmpl_v15.rdb"),
                               DUMP_FOLDER("compact_backlen_tmpl_self_v15.rdb") };
    for (unsigned i = 0 ; i < sizeof(fixtures)/sizeof(fixtures[0]) ; ++i)
        for (int isRestore = 0 ; isRestore <= maxMode ; ++isRestore)
            test_rdb_to_redis_common_mode(fixtures[i], 0, "$4\r\nHSET", NULL, isRestore);
}

/* Roaring bitmaps (RDB v16+): array, run and bitset containers, a gap between
 * them, trailing zero bytes, a bitmap without any bit set and one with TTL.
 *
 * A target that knows the type (8.12+) gets them with RESTORE in both modes,
 * and saves them back just the same. An older target gets plain strings, built
 * by SETRANGE commands, so there the outcome is verified by commands. */
static void test_rdb_to_redis_bitmap_roaring(void **state) {
    UNUSED(state);
    const char *rdbfile = DUMP_FOLDER("bitmap_roaring_v17.rdb");

    if ((serverMajorVer > 8) || ((serverMajorVer == 8) && (serverMinorVer >= 12))) {
        for (int isRestore = 0 ; isRestore <= 1 ; ++isRestore) {
            test_rdb_to_redis_common_mode(rdbfile, 0, "$7\r\nRESTORE", NULL, isRestore);
            sendRedisCmd("TYPE bm_mixed", REDIS_REPLY_STATUS, "bitmap");
            sendRedisCmd("BITCOUNT bm_mixed", REDIS_REPLY_INTEGER, "8984");
            sendRedisCmd("PEXPIRETIME bm_small", REDIS_REPLY_INTEGER, "4102444800000");
        }
        return;
    }

    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);
    rdb_to_tcp(rdbfile, 1, 0, TMP_FOLDER("cmd.resp"));
    assert_file_payload(TMP_FOLDER("cmd.resp"), "$8\r\nSETRANGE", 12, M_SUBSTR, 1);

    sendRedisCmd("TYPE bm_mixed", REDIS_REPLY_STATUS, "string");
    sendRedisCmd("STRLEN bm_mixed", REDIS_REPLY_INTEGER, "32894");
    sendRedisCmd("BITCOUNT bm_mixed", REDIS_REPLY_INTEGER, "8984");
    sendRedisCmd("BITCOUNT bm_mixed 0 8191", REDIS_REPLY_INTEGER, "4");      /* array container */
    sendRedisCmd("BITCOUNT bm_mixed 8192 16383", REDIS_REPLY_INTEGER, "2980"); /* run container */
    sendRedisCmd("BITCOUNT bm_mixed 16384 24575", REDIS_REPLY_INTEGER, "0");   /* gap */
    sendRedisCmd("BITCOUNT bm_mixed 24576 32767", REDIS_REPLY_INTEGER, "6000"); /* bitset container */
    sendRedisCmd("GETBIT bm_mixed 4000", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_mixed 65555", REDIS_REPLY_INTEGER, "0");
    sendRedisCmd("GETBIT bm_mixed 65556", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_mixed 68535", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_mixed 68536", REDIS_REPLY_INTEGER, "0");
    sendRedisCmd("GETBIT bm_mixed 196613", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_mixed 196614", REDIS_REPLY_INTEGER, "0");

    sendRedisCmd("STRLEN bm_small", REDIS_REPLY_INTEGER, "13");
    sendRedisCmd("BITCOUNT bm_small", REDIS_REPLY_INTEGER, "3");
    sendRedisCmd("GETBIT bm_small 7", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_small 100", REDIS_REPLY_INTEGER, "1");
    sendRedisCmd("GETBIT bm_small 101", REDIS_REPLY_INTEGER, "1");
    assert_true(atoll(sendRedisCmd("PTTL bm_small", REDIS_REPLY_INTEGER, NULL)) > 0);

    sendRedisCmd("STRLEN bm_zero", REDIS_REPLY_INTEGER, "11");
    sendRedisCmd("BITCOUNT bm_zero", REDIS_REPLY_INTEGER, "0");
}

static void test_rdb_to_redis_plain_zset(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("plain_zset_v6.rdb"), 1, "$4\r\nZADD", NULL);
}

static void test_rdb_to_redis_plain_zset_2(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("plain_zset_2_v11.rdb"), 1, "$4\r\nZADD", NULL);
}

static void test_rdb_to_redis_zset_lp(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("zset_lp_v11.rdb"), 1, "$4\r\nZADD", NULL);
}

static void test_rdb_to_redis_zset_zl(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("zset_zl_v6.rdb"), 1, "$4\r\nZADD", NULL);
}

static void test_rdb_to_redis_multiple_dbs(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("multiple_dbs.rdb"), 1, NULL, NULL);
}

static void test_rdb_to_redis_set_expired(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("set_expired_v11.rdb"), 1, "$9\r\nPEXPIREAT",
                             DUMP_FOLDER("set_expired.json"));
}

static void test_rdb_to_redis_set_not_expired(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("set_not_expired_v11.rdb"), 1,"$9\r\nPEXPIREAT",
                             DUMP_FOLDER("set_not_expired.json"));
}

static void test_rdb_to_redis_policy_lfu(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("mem_policy_lfu.rdb"), 1, NULL,
                             DUMP_FOLDER("mem_policy_lfu.json"));
}

static void test_rdb_to_redis_policy_lru(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("mem_policy_lru.rdb"), 1, NULL,
                             DUMP_FOLDER("mem_policy_lru.json"));
}

static void test_rdb_to_redis_function(void **state) {
    UNUSED(state);
    /* function available since 7.0 */
    if (serverMajorVer < 7)
        skip();

    test_rdb_to_redis_common(DUMP_FOLDER("function.rdb"), 1, NULL, NULL);
    sendRedisCmd("FUNCTION LIST", REDIS_REPLY_ARRAY, "myfunc");
}

/* Test optional flag "scriptsInAux" to SCRIPT LOAD from aux field. 
 * It verifies the script is truly loaded with EVALSHA afterwards. */
static void test_rdb_to_redis_script_common(char *rdbfile) {

    /* Parse RDB file and play it against the server with scriptsInAux enabled */
    RdbxRespToRedisLoader *r2r;
    RdbxToResp *rdbToResp;
    RdbStatus status;

    RdbxToRespConf rdb2respConf = {
            .supportRestore = 0,
            .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
            .supportRestoreModuleAux = isSupportRestoreModuleAux(),
            .scriptsInAux = 1  /* Enable processing of scripts in auxiliary fields */
    };

    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

    RdbParser *parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_ERR);
    assert_non_null(RDBX_createReaderFile(parser, rdbfile));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser, &rdb2respConf));
    assert_non_null(r2r = RDBX_createRespToRedisTcp(parser, rdbToResp, NULL, "127.0.0.1", getRedisPort(), NULL));
    RDBX_setPipelineDepth(r2r, 1);

    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_OK);
    RDB_deleteParser(parser);

    /* Execute the script using EVALSHA - it should return "Hello from Lua!" */
    /* SHA1 of "return 'Hello from Lua!'" */
    const char *sha = "48c949b7bad3ffd14e1059100eb202831fc1b16c";

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "EVALSHA %s 0", sha);
    char *result = sendRedisCmd(cmd, REDIS_REPLY_STRING, NULL);
    assert_non_null(result);
    assert_string_equal(result, "Hello from Lua!");
}

static void test_rdb_to_redis_script(void **state) {
    UNUSED(state);
    test_rdb_to_redis_script_common(DUMP_FOLDER("script.rdb"));
}

static void test_rdb_to_redis_script_legacy(void **state) {
    UNUSED(state);
    test_rdb_to_redis_script_common(DUMP_FOLDER("script_legacy.rdb"));
}

/* test relied on rdbtest module within redis repo, if available */
static void test_rdb_to_redis_module(void **state) {
    UNUSED(state);

    /* Skip test if testrdb is not loaded */
    if (! strstr( sendRedisCmd("MODULE LIST", REDIS_REPLY_ARRAY, NULL), "testrdb" ) )
        skip();

    /* Apply testrdb SET module command on Redis */
    sendRedisCmd("testrdb.set.key key1 value1", REDIS_REPLY_INTEGER, NULL);
    sendRedisCmd("testrdb.set.key 123456 7890", REDIS_REPLY_INTEGER, NULL);

    /* Save rdb aside */
    sendRedisCmd("SAVE", REDIS_REPLY_STATUS, NULL);
    runSystemCmd("cp %s %s > /dev/null", TMP_FOLDER("dump.rdb"), TMP_FOLDER("test_rdb_to_redis_module.rdb"));

    /* Flushall Redis database */
    sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

    /* Run the parser against Redis and also let it output RESP to a file */
    rdb_to_tcp(TMP_FOLDER("test_rdb_to_redis_module.rdb"), 1, 1, TMP_FOLDER("rdb_to_tcp.resp"));

    /* Verify resp file contains "RESTOREMODAUX & RESTORE key1" */
    assert_file_payload(TMP_FOLDER("rdb_to_tcp.resp"), STR_AND_SIZE("RESTORE\r\n$4\r\nkey1"), M_SUBSTR, 1);

    /* For Redis enterprise only, verify module-aux data restored (RESTOREMODAUX) as expected */
    if (isSupportRestoreModuleAux())
        assert_file_payload(TMP_FOLDER("rdb_to_tcp.resp"), STR_AND_SIZE("RESTOREMODAUX"), M_SUBSTR, 1);

    /* Verify testrdb GET module command returns expected values from Redis */
    sendRedisCmd("testrdb.get.key key1", REDIS_REPLY_STRING, "value1");
    sendRedisCmd("testrdb.get.key 123456", REDIS_REPLY_STRING, "7890");
}

/*
 * Verify that librdb doesn't fail trying to load empty module
 *
 * In case of RDB was generated by a server with some module, but user didn't make
 * any use of that module. And now we try to load it to another server that was not
 * loaded with that module, the RDB parser will fail because the module always store
 * something in the AUX field, and the RDB parser will try to load it.
 *
 * In order to overcome this issue, A module that its AUX payload is less than
 * 15 Bytes (including RDB version and checksum) counted as AUX field of an empty
 * Module (not in use), then the parser, when restoring the empty module, it
 * should ignore returned error: "-ERR Module X not found..."
 *
 * Redis enterprise only
 */
static void test_rdb_to_redis_module_aux_empty(void **state) {
    UNUSED(state);

    if (!isSupportRestoreModuleAux())
        skip();

    rdb_to_tcp(DUMP_FOLDER("module_aux_empty.rdb"), 1, 1, NULL);
}

/* Test restoring module auxiliary data (Redis Ent. only) 
 * - Implicitly verify that downgrade of module aux data works as expected if 
 *   target Redis version is older than module aux data version. 
 */
static void test_rdb_to_redis_module_aux(void **state) {
    UNUSED(state);
    if (!isSupportRestoreModuleAux())
        skip();

    rdb_to_tcp(DUMP_FOLDER("module_aux_v12.rdb"), 1, 1, NULL);
}

static void test_rdb_to_redis_stream(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("stream_v11.rdb"), 1, NULL, NULL);
}

/* Test RDB v13 stream IDMP (Idempotent Message Producer) round-trip.
 * Requires Redis 8.6+ which introduced IDMP support for streams.
 *
 * This test verifies that stream and starting 8.6 IDMP metadata (producers, entries, iids)
 * is correctly parsed from RDB, restored to Redis, saved back to RDB, and re-parsed to
 * JSON. The flow is: stream_v13_idmp.rdb -> JSON (out1) -> Redis -> SAVE -> JSON (out2)
 * Then out1.json is compared with out2.json to ensure IDMP data survives round-trip.
 *
 * Coverage:
 * - Stream IDMP duration and maxEntries configuration
 * - Multiple IDMP producers with their entries
 * - IDMP entry iids (idempotency identifiers) and associated stream IDs
 * - Integration with stream metadata (consumer groups, pending entries)
 */
static void test_rdb_to_redis_idmp(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("stream_v13_idmp.rdb"), 1, NULL, NULL);
}

/* Live round-trip for the v14 stream fixture (NACK zone). Mirrors the v13
 * IDMP test: replay through live Redis, SAVE, re-parse, and compare JSON
 * against the source. The standard `rdb_to_json` config used here sets
 * includeStreamMeta=0 (PEL details are not part of the JSON comparison), so
 * delivery_count preservation is not directly asserted here — that invariant
 * is already covered at the unit level by `test_r2r_v14_stream_target_88` in
 * test_rdb_to_resp.c (byte-exact RESP comparison against a reference that
 * pins RETRYCOUNT). What this test adds: live confirmation that XADD /
 * XGROUP / XCLAIM / XCFGSET / XNACK are all accepted by the target without
 * errors, and stream entries round-trip cleanly via both data-level (no
 * RESTORE) and raw-level (RESTORE) paths. */
static void test_rdb_to_redis_v14_xnack(void **state) {
    UNUSED(state);
    test_rdb_to_redis_common(DUMP_FOLDER("stream_v14_xnack.rdb"), 1, NULL, NULL);
}

/* Live round-trip for the v14 RDB_TYPE_ARRAY fixture. Uses the mixed_types
 * fixture which carries one element of each AR_RDB_TAG_* (SDS, INT, FLOAT,
 * SMALLSTR), so this exercises the parser's ll2string / d2string canonicalization
 * end-to-end against a real server.
 *
 * Flow (inherited from test_rdb_to_redis_common): RDB → JSON (out1) → replay
 * via ARMSET against Redis → SAVE → RDB → JSON (out2) → assert out1 == out2.
 * Runs twice — data-level (ARMSET) and raw-level (RESTORE). The `expRespCmd`
 * substring assertion pins ARMSET on the data-level pass.
 *
 * ARMSET / the RDB_TYPE_ARRAY opcode are 8.8+; skip on older targets. */
static void test_rdb_to_redis_v14_array(void **state) {
    UNUSED(state);
    if ((serverMajorVer<8) || ((serverMajorVer==8) && (serverMinorVer<8)))
        skip();

    test_rdb_to_redis_common(DUMP_FOLDER("array_v14_mixed_types.rdb"),
        0, "$6\r\nARMSET", NULL);
    test_rdb_to_redis_common(DUMP_FOLDER("array_v14_insert_idx_boundary.rdb"),
        0, NULL,  DUMP_FOLDER("array_v14_insert_idx_boundary.json"));
    test_rdb_to_redis_common(DUMP_FOLDER("array_v14_basic.rdb"),
        0, NULL,  DUMP_FOLDER("array_v14_basic.json"));
    test_rdb_to_redis_common(DUMP_FOLDER("array_v14_with_insert_idx.rdb"),
        0, NULL,  DUMP_FOLDER("array_v14_with_insert_idx.json"));
    test_rdb_to_redis_common(DUMP_FOLDER("array_v14_insert_idx_none.rdb"),
         0, NULL,  DUMP_FOLDER("array_v14_insert_idx_none.json"));
}

/* Test RDB v13 key metadata (RDB_OPCODE_KEY_META) parsing.
 * This test relies on test_keymeta module within redis repo, if available.
 * The test creates keys with module metadata, saves RDB, then parses it.
 *
 * Coverage:
 * - Multiple keys with metadata attached
 * - Different key types: string, hash, list, set, zset
 * - Key without metadata (to ensure mixed RDB works)
 * - Both RESTORE mode (raw parsing) and non-RESTORE mode (data parsing)
 */
static void test_rdb_to_redis_key_meta(void **state) {
    UNUSED(state);
    
    if ((serverMajorVer<8) || ((serverMajorVer==8) && (serverMinorVer<6)))
        skip();

    /* Skip test if test_keymeta module is not loaded */
    if (! strstr( sendRedisCmd("MODULE LIST", REDIS_REPLY_ARRAY, NULL), "test_keymeta" ) )
        skip();

    /* setup redis server with debug command enabled */
    setupRedisServer("--enable-debug-command yes", 0);

    /* Authorize runtime registration. In a real module it must be registered via OnLoad */
    sendRedisCmd("DEBUG enable-keymeta-runtime-registration 1", -1, NULL);

    /* Register all 7 metadata classes once at the beginning. */
    for (int i = 0; i < 7; i++) {
        char regCmd[128];
        snprintf(regCmd, sizeof(regCmd),
                 "keymeta.register KMT%d %d KEEPONCOPY:ALLOWIGNORE:RDBLOAD:RDBSAVE", i, i);
        sendRedisCmd(regCmd, REDIS_REPLY_INTEGER, NULL);
    }

    /* Test with 1 to 7 metadata classes attached to a key */
    for (int numMeta = 1; numMeta <= 7; numMeta++) {
        /* Flushall Redis database to start fresh for each iteration */
        sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

        /* Create a string key with metadata */
        sendRedisCmd("SET str_key str_value", REDIS_REPLY_STATUS, NULL);

        /* Attach metadata from numMeta registered classes */
        for (int i = 0; i < numMeta; i++) {
            char setCmd[128], getCmd[128], metaVal[32];
            snprintf(setCmd, sizeof(setCmd), "keymeta.set KMT%d str_key meta%d", i, i);
            snprintf(getCmd, sizeof(getCmd), "keymeta.get KMT%d str_key", i);
            snprintf(metaVal, sizeof(metaVal), "meta%d", i);
            sendRedisCmd(setCmd, REDIS_REPLY_STATUS, NULL);
            sendRedisCmd(getCmd, REDIS_REPLY_STRING, metaVal);
        }

        /* Save rdb aside */
        sendRedisCmd("SAVE", REDIS_REPLY_STATUS, NULL);
        runSystemCmd("cp %s %s > /dev/null", TMP_FOLDER("dump.rdb"), TMP_FOLDER("test_rdb_to_redis_key_meta.rdb"));

        /* Test both non-RESTORE mode (data level parsing) and RESTORE mode (raw level parsing) */
        for (int isRestore = 0; isRestore <= 1; isRestore++) {
            /* Flushall Redis database */
            sendRedisCmd("FLUSHALL", REDIS_REPLY_STATUS, NULL);

            /* Run the parser against Redis */
            rdb_to_tcp(TMP_FOLDER("test_rdb_to_redis_key_meta.rdb"), 1, isRestore,
                       TMP_FOLDER("rdb_to_tcp_keymeta.resp"));

            /* Verify key was restored correctly */
            sendRedisCmd("GET str_key", REDIS_REPLY_STRING, "str_value");

            /* Verify metadata was restored (only works with RESTORE mode since
             * metadata is included in raw RDB payload) */
            if (!isRestore) continue;

            for (int i = 0; i < numMeta; i++) {
                char getCmd[128], metaVal[32];
                snprintf(getCmd, sizeof(getCmd), "keymeta.get KMT%d str_key", i);
                snprintf(metaVal, sizeof(metaVal), "meta%d", i);
                sendRedisCmd(getCmd, REDIS_REPLY_STRING, metaVal);
            }
        }
    }

    teardownRedisServer();
}

/* iff 'delKeyBeforeWrite' is not set, then the parser will return an error on
 * loading 100_lists.rdb ("mylist1 mylist2 ... mylist100") on key 'mylist62'
 * Because key `mylist62` created earlier with a string value.  */
static void test_rdb_to_redis_del_before_write(void **state) {
    UNUSED(state);
    RdbParser *parser;
    RdbStatus status;
    for (int delKeyBeforeWrite = 0 ; delKeyBeforeWrite <= 1 ; ++delKeyBeforeWrite) {
        RdbxToRespConf rdb2respConf = {
                .delKeyBeforeWrite = delKeyBeforeWrite,
                .funcLibReplaceIfExist=0,
                .supportRestore = 1,
                .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
        };

        /* create key `mylist62` that goanna appear as well in the RDB file */
        sendRedisCmd("set mylist62 1", REDIS_REPLY_STATUS, NULL);

        /* RDB to TCP */
        RdbxToResp *rdbToResp;
        parser = RDB_createParserRdb(NULL);

        /* set dummy logger. Goanna have expected error */
        RDB_setLogger(parser, dummyLogger);

        assert_non_null(RDBX_createReaderFile(parser, DUMP_FOLDER("100_lists.rdb")));
        assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser, &rdb2respConf));

        assert_non_null(RDBX_createRespToRedisTcp(parser,
                                                  rdbToResp,
                                                  NULL,
                                                  "127.0.0.1",
                                                  getRedisPort(),
                                                  NULL));

        while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);

        if (status == RDB_STATUS_OK)
            assert_int_equal(delKeyBeforeWrite, 1);
        else {
            assert_int_equal(delKeyBeforeWrite, 0);
            /* verify returned error code. Verify error message. */
            RdbRes err = RDB_getErrorCode(parser);
            assert_int_equal(err, RDBX_ERR_RESP_WRITE);
            assert_non_null(strstr(RDB_getErrorMessage(parser), "mylist62"));
        }

        RDB_deleteParser(parser);
    }
}

/* This test verifies the behavior of the RDB parser when the `hideKeysInLog`
 * option is set. Specifically, it ensures that keys in error messages are
 * replaced with the first 8 hex digits of their SHA256 hash, rather than being
 * logged directly.
 */
static void test_rdb_to_redis_hide_keys_in_log(void **state) {
    UNUSED(state);
    RdbParser *p;
    RdbStatus status;

    RdbxToRespConf rdb2respConf = {
            .delKeyBeforeWrite = 0,
            .funcLibReplaceIfExist=0,
            .supportRestore = 1,
            .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
    };

    /* create key that goanna appear as well in the RDB file */
    sendRedisCmd("set mylist27 1", REDIS_REPLY_STATUS, NULL);

    /* RDB to TCP */
    RdbxToResp *rdbToResp;
    p = RDB_createParserRdb(NULL);

    /* hide keys in log */
    RDB_hideKeysInLog(p);

    RDB_setLogger(p, dummyLogger);
    assert_non_null(RDBX_createReaderFile(p, DUMP_FOLDER("100_lists.rdb")));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(p, &rdb2respConf));

    assert_non_null(RDBX_createRespToRedisTcp(p,
                                              rdbToResp,
                                              NULL,
                                              "127.0.0.1",
                                              getRedisPort(),
                                              NULL));

    while ((status = RDB_parse(p)) == RDB_STATUS_WAIT_MORE_DATA);
    
    /* verify returned error code. Verify error message. */
    assert_int_equal(status, RDB_STATUS_ERROR);
    assert_int_equal(RDB_getErrorCode(p), RDBX_ERR_RESP_WRITE);
    
    /* Expected to print first 8 hex digits of SHA256(key) instead of the key 
     * itself. To eval via bash apply:
     * > echo -n "mylist27" | sha256sum | cut -c 1-8 
     */
    assert_non_null(strstr(RDB_getErrorMessage(p), "0bdab52c")); /* sha256("mylist27") */
    
    /* Verify that the key is not in the log */
    assert_null(strstr(RDB_getErrorMessage(p), "mylist27"));    
    
    RDB_deleteParser(p);
}

/* Load "function.rdb" more than once. If 'funcLibReplaceIfExist' is not set, then
 * expected to fail */
static void test_rdb_to_redis_func_lib_replace_if_exist(void **state) {
    UNUSED(state);
    int funcLibReplaceIfExistArr[] = {0, 0, 1};
    int expectedStatus[] = {RDB_STATUS_OK, RDB_STATUS_ERROR, RDB_STATUS_OK};

    /* function available since 7.0 */
    if (serverMajorVer < 7)
        skip();

    for (int i = 0 ; i < 3 ; i++) {
        RdbStatus status;
        RdbxToRespConf rdb2respConf = {
                .delKeyBeforeWrite = 0,
                .funcLibReplaceIfExist = funcLibReplaceIfExistArr[i],
                .supportRestore = 1,
                .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
        };

        /* RDB to TCP */
        RdbxToResp *rdbToResp;
        RdbParser *parser = RDB_createParserRdb(NULL);
        RDB_setLogger(parser, dummyLogger);
        assert_non_null(
                RDBX_createReaderFile(parser, DUMP_FOLDER("function.rdb")));
        assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser,
                                                              &rdb2respConf));
        assert_non_null(RDBX_createRespToRedisTcp(parser,
                                                  rdbToResp,
                                                  NULL,
                                                  "127.0.0.1",
                                                  getRedisPort(),
                                                  NULL));

        while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);


        /* Verify myfunc is loaded (either succeeded or not) */
        sendRedisCmd("FUNCTION LIST", REDIS_REPLY_ARRAY, "myfunc");

        assert_int_equal(expectedStatus[i], status);

        if (status != RDB_STATUS_OK) {
            /* verify returned error code. Verify error message. */
            RdbRes err = RDB_getErrorCode(parser);
            assert_int_equal(err, RDBX_ERR_RESP_WRITE);
            assert_non_null(strstr(RDB_getErrorMessage(parser), "mylib"));
        }
        RDB_deleteParser(parser);
    }
}

/* Create dummy TCP server that doesn't respond to the client and verify that
 * the parser retries after TIMEOUT_SECONDS. Not part of CI since it takes to long */
int countdownRetries;
RdbParser *parser;

/* Start a dummy TCP server on 127.0.0.1; returns the listening fd and fills
 * *port. rcvbuf>0 shrinks SO_RCVBUF (so a writer blocks quickly). */
static int startDummyServer(int *port, int rcvbuf) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert_true(fd >= 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (rcvbuf > 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_in a = { .sin_family = AF_INET,
                             .sin_addr.s_addr = inet_addr("127.0.0.1"),
                             .sin_port = htons(0) };
    assert_int_equal(bind(fd, (struct sockaddr *)&a, sizeof(a)), 0);
    socklen_t len = sizeof(a);
    assert_int_equal(getsockname(fd, (struct sockaddr *)&a, &len), 0);
    *port = ntohs(a.sin_port);
    assert_int_equal(listen(fd, 1), 0);
    printf("Dummy TCP server started on port %d\n", *port);
    return fd;
}

/* Shared by the recv-side (test_rdb_tcp_timeout) and send-side
 * (test_rdb_tcp_write_timeout) tests; each emits only its own retry message. */
void dummyTcpTimeoutLogger(RdbLogLevel l, const char *msg) {
    UNUSED(l);
    if (strstr(msg, "No reply from redis-server for") != NULL ||
        strstr(msg, "Redis server not accepting writes for") != NULL)
        if (--countdownRetries == 0)
            RDB_reportError(parser, (RdbRes)12345678, "Inject error to end the test");
}
void test_rdb_tcp_timeout(void **state) {
    UNUSED(state);
    if (!isRunSlowTests()) skip(); /* long-running; enable with --slow-tests */
    const int RECV_TIMEOUT_SECONDS = 10; /* socket retry timeout */
    int test_retries = 3; /* limit test to finite number of retries */
    int client_fd;
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);

    /* expected to retry 3 times before ending the test */
    countdownRetries = test_retries;

    /* Dummy TCP server that only receives messages but does not respond */
    int assigned_port;
    int server_fd = startDummyServer(&assigned_port, 0);

    parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_INF);
    RDB_setLogger(parser, dummyTcpTimeoutLogger);
    assert_non_null(RDBX_createReaderFile(parser, DUMP_FOLDER("single_key.rdb")));

    RdbxToRespConf rdb2respConf = {
            .supportRestore = 1,
            .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
            .supportRestoreModuleAux = isSupportRestoreModuleAux()
    };

    RdbxToResp *rdbToResp;
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser, &rdb2respConf));
    assert_non_null(RDBX_createRespToRedisTcp(parser, rdbToResp, NULL, "127.0.0.1", assigned_port, NULL));

    client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
    assert_true(client_fd >= 0);

    /* Start the timer to measure timeout and run parser */
    time_t start_time = time(NULL);
    RdbStatus status;
    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);

    /* Verify dummy error code */
    assert_int_equal(RDB_getErrorCode(parser), 12345678);

    /* Measure elapsed time and verify it's within the expected range */
    time_t elapsedTime = time(NULL) - start_time;
    int expectedTime = RECV_TIMEOUT_SECONDS * test_retries;
    printf("Elapsed time: %ld, expected time: %d\n", elapsedTime, expectedTime);
    assert_in_range(elapsedTime, expectedTime - 2, expectedTime + 2);

    RDB_deleteParser(parser);
    close(client_fd);
    close(server_fd);
}

/* Create dummy TCP server that accepts a connection but never reads from it, so
 * the client's send buffer fills and send() keeps timing out on SO_SNDTIMEO.
 * Verify that redisLoaderWritev() retries on the stall (mirror of the recv side
 * tested by test_rdb_tcp_timeout). Both the client send buffer and the server
 * receive buffer are shrunk so a moderate key is enough to block the writer.
 * Not part of CI since it takes too long. */
void test_rdb_tcp_write_timeout(void **state) {
    UNUSED(state);
    if (!isRunSlowTests()) skip(); /* long-running; enable with --slow-tests */
    int test_retries = 3; /* end via injected error before MAX_WRITE_STALL_RETRY (12) */
    int client_fd, conn_fd;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);

    /* expected to retry 3 times before ending the test */
    countdownRetries = test_retries;

    /* Dummy TCP server that accepts the connection but never reads from it.
     * Shrink its receive buffer so the writer blocks quickly. */
    int assigned_port;
    int server_fd = startDummyServer(&assigned_port, 1024);

    /* Client socket with a tiny send buffer, connected ourselves so we control
     * the buffer size, then handed to librdb via RDBX_createRespToRedisFd(). */
    conn_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert_true(conn_fd >= 0);
    int sndbuf = 1024;
    setsockopt(conn_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    server_addr.sin_port = htons(assigned_port);
    assert_int_equal(connect(conn_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)), 0);

    client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
    assert_true(client_fd >= 0);
    /* Intentionally never recv() from client_fd */

    parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_INF);
    RDB_setLogger(parser, dummyTcpTimeoutLogger);
    /* A key big enough to overflow the socket buffers and block the writer */
    assert_non_null(RDBX_createReaderFile(parser, DUMP_FOLDER("100_lists.rdb")));

    RdbxToRespConf rdb2respConf = {
            .supportRestore = 1,
            .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
            .supportRestoreModuleAux = isSupportRestoreModuleAux()
    };

    RdbxToResp *rdbToResp;
    RdbxRespToRedisLoader *r2r;
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser, &rdb2respConf));
    assert_non_null(r2r = RDBX_createRespToRedisFd(parser, rdbToResp, NULL, conn_fd));

    /* Avoid reading replies mid-stream so the writer is the one that stalls */
    RDBX_setPipelineDepth(r2r, 1000);

    /* Run parser. Expected to hit SO_SNDTIMEO and retry the write test_retries
     * times, logging each time, before the logger injects an error to stop it. */
    RdbStatus status;
    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);

    /* Error code is only set after test_retries write-timeout retries, so this
     * proves the writer retried instead of aborting on the first EAGAIN. */
    assert_int_equal(RDB_getErrorCode(parser), 12345678);

    RDB_deleteParser(parser);
    close(client_fd);
    close(server_fd);
}

/* Test IPv6 connectivity using ::1 (localhost) */
static void test_rdb_to_redis_ipv6_localhost(void **state) {
    UNUSED(state);

    RdbxRespToRedisLoader *r2r;
    RdbxToResp *rdbToResp;
    RdbStatus status;

    RdbxToRespConf rdb2respConf = {
        .supportRestore = 0,
        .dstRedisVersion = getTargetRedisVersion(NULL, NULL),
        .supportRestoreModuleAux = isSupportRestoreModuleAux()
    };

    RdbParser *parser = RDB_createParserRdb(NULL);
    RDB_setLogLevel(parser, RDB_LOG_ERR);
    assert_non_null(RDBX_createReaderFile(parser, DUMP_FOLDER("single_key.rdb")));
    assert_non_null(rdbToResp = RDBX_createHandlersToResp(parser, &rdb2respConf));

    /* Connect using IPv6 localhost address ::1 */
    assert_non_null(r2r = RDBX_createRespToRedisTcp(parser, rdbToResp, NULL, "::1", getRedisPort(), NULL));

    while ((status = RDB_parse(parser)) == RDB_STATUS_WAIT_MORE_DATA);
    assert_int_equal(status, RDB_STATUS_OK);
    RDB_deleteParser(parser);

    /* Verify data was written - the RDB file contains key "xxx" with value "111" */
    sendRedisCmd("GET xxx", REDIS_REPLY_STRING, "111");
}

/*************************** group_rdb_to_redis *******************************/
int group_rdb_to_redis(void) {

    if (!isSetRedisServer()) {
        printf("[  SKIPPED ] (Redis installation folder is not configured)\n");
        return 0;
    }

    getTargetRedisVersion(&serverMajorVer, &serverMinorVer);

    const struct CMUnitTest tests[] = {
            /* string */
            cmocka_unit_test_setup(test_rdb_to_redis_single_string, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_max_restore_size_fallback, setupTest),
            /* list */
            cmocka_unit_test_setup(test_rdb_to_redis_single_list, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_plain_list, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_quicklist, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_single_ziplist, setupTest),
            /* hash */
            cmocka_unit_test_setup(test_rdb_to_redis_hash, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hash_with_expire, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hash_template, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_v15_hash_template, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hash_zl, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hash_lp, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hash_zm, setupTest),
            /* set */
            cmocka_unit_test_setup(test_rdb_to_redis_plain_set, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_is, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_lp, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_with_expire, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_ex, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_lp_ex, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_key_noevict_v17, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_key_noevict_expired_v17, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_compact_backlen_v14, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_compact_backlen_tmpl_v15, setupTest),
            /* roaring bitmap */
            cmocka_unit_test_setup(test_rdb_to_redis_bitmap_roaring, setupTest),
            /* zset */
            cmocka_unit_test_setup(test_rdb_to_redis_plain_zset, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_plain_zset_2, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_zset_lp, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_zset_zl, setupTest),

            /* module */
            cmocka_unit_test_setup(test_rdb_to_redis_module, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_module_aux_empty, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_module_aux, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_key_meta, setupTest),

            /* stream */
            cmocka_unit_test_setup(test_rdb_to_redis_stream, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_idmp, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_v14_xnack, setupTest),

            /* array (v14+) */
            cmocka_unit_test_setup(test_rdb_to_redis_v14_array, setupTest),

            /* expired keys */
            cmocka_unit_test_setup(test_rdb_to_redis_set_expired, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_set_not_expired, setupTest),

            /* mem policy */
            cmocka_unit_test_setup(test_rdb_to_redis_policy_lfu, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_policy_lru, setupTest),

            /* misc */
            cmocka_unit_test_setup(test_rdb_to_redis_multiple_lists_strings, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_multiple_lists_strings_pipeline_depth_1, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_del_before_write, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_hide_keys_in_log, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_multiple_dbs, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_function, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_func_lib_replace_if_exist, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_script, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_script_legacy, setupTest),
            cmocka_unit_test_setup(test_rdb_to_redis_ipv6_localhost, setupTest),
            cmocka_unit_test_setup(test_rdb_tcp_timeout, setupTest),      /* slow; --slow-tests */
            cmocka_unit_test_setup(test_rdb_tcp_write_timeout, setupTest),/* slow; --slow-tests */
    };

    int res = cmocka_run_group_tests(tests, NULL, NULL);
    return res;
}
