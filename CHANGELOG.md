## [3.0.1] - 2026-12-29

### Bug Fixes
- **Out-of-bounds write on oversized string lengths**: a malformed file could
  declare a string length that wraps the size arithmetic of the bulk allocators
  or of the raw aggregation buffer, so that a small buffer was written past its
  end, and a failed allocation was dereferenced. Such files now fail with
  `RDB_ERR_FAIL_ALLOC`, `RDB_ERR_MAX_RAW_LEN_EXCEEDED_FOR_KEY` or
  `RDB_ERR_STRING_INVALID_LZF_COMPRESSED`. A raw stream consumer PEL could also
  end beyond the aggregation buffer, even for a valid stream. (#116)
- **Memory leak of key metadata at STRUCT and DATA levels**: metadata of a key
  that isn't handled at RAW level was dropped without releasing its buffers.
  With `RDB_BULK_ALLOC_EXTERN` every key with metadata leaked, otherwise only
  metadata larger than 32 KB. (#118)
- **Crash on a corrupt sorted set of an odd number of items**: a listpack or
  ziplist encoded sorted set is saved as `[member][score]` pairs. One whose last
  member has no score passed the integrity check, and parsing it at DATA level
  read a score that isn't there: an assertion failure for a listpack, a
  segmentation fault for a ziplist. Such a key now fails at STRUCT and DATA levels
  with `RDB_ERR_ZSET_LP_INTEG_CHECK` or `RDB_ERR_ZSET_ZL_INTEG_CHECK`, the way a
  hash of an uneven number of items already does. (#117)

## [3.0.0] - 2026-12-01

### Breaking Changes
- **Set callbacks carry member expiry**: `handleSetMember` (DATA level) and
  `handleSetPlain` (STRUCT level) take a trailing `int64_t expireAt` (-1 when the
  member has no TTL), mirroring `handleHashField`/`handleHashPlain`. New STRUCT
  callback `handleSetLPEx` for the listpack-with-expiry encoding. Positional
  initializers of `RdbHandlersStructCallbacks` must account for the new slot
  after `handleSetLP`.
- **Bitmap callbacks appended**: `handleBitmapRoaring` at the end of
  `RdbHandlersStructCallbacks`, `handleBitmapMetadata` and `handleBitmapChunk`
  at the end of `RdbHandlersDataCallbacks`, and `maxBitmapSize` at the end of
  `RdbxToRespConf`. Applications must be recompiled.
- **SSL/TLS error codes renumbered**: `RDBX_ERR_SSL_*` now start at an explicit
  base (`_RDB_ERR_EXTENSION_FIRST + 0x100`), so that codes added before them no
  longer shift their values. All other error codes keep their values.

### New Features
- **RESTORE payload limit with per-key fallback to commands**: with RESTORE, a key
  whose payload exceeds `RDB_setMaxRawSize()` (rdb-cli `--max-restore-size`, default
  no limit; Redis `proto-max-bulk-len` is 512MB) is emitted with data-type commands
  instead of failing. Module keys, strings and keys with key-metadata can't, and fail with
  `RDBX_ERR_RESP_RESTORE_TOO_LARGE`. New parser API `RDB_setRawKeyRehandle()` and
  `RDB_getMaxRawSize()`; `RDB_setMaxRawSize()` now keeps the lowest value set.
- **RDB v17 Support (Redis 8.12), part 1 - set member expiration**: accept format
  version 17 and parse the two new set encodings, `RDB_TYPE_SET_METADATA`
  (hashtable, min-expiry header + per-member relative TTL) and
  `RDB_TYPE_SET_LISTPACK_EX` (min-expiry header + listpack of `[member][ttl]`
  pairs). Member TTLs surface through the set callbacks' new `expireAt`.
  - RESP/redis targets: `SADD` followed by `SPEXPIREAT <key> <ms> MEMBERS 1 <member>`
    against Redis 8.12+. Older targets don't know the command, so the member is
    loaded without its TTL. `--support-restore` passes the payload through as-is
    when the destination is 8.12+.
  - `rdbversion` 17 fixtures under `test/dumps/` (`set_with_sexpire_v17.rdb`,
    `set_lp_with_sexpire_v17.rdb`).
- **RDB v17 Support (Redis 8.12), part 2 - keys blessed NO-EVICT**: parse
  `RDB_OPCODE_KEY_NOEVICT` (241, no payload), written before a key that was
  blessed with `BLESS SET <key> NO-EVICT`. The flag surfaces as the new field
  `RdbKeyInfo.noEvict` (appended to the struct, passed to `handleNewKey`) and as
  `%b` in `rdb-cli print`.
  - RESP/redis targets 8.12+: `BLESS SET <key> NO-EVICT` is emitted after the
    key, in command mode and after `RESTORE` alike (RESTORE has no such option
    and the DUMP payload doesn't carry the flag). Older targets load the key
    without it.
  - Expired keys: if the RDB holds a blessed key whose TTL has already passed,
    the target deletes it as soon as it is loaded, and the `BLESS` that follows
    gets `ERR no such key`. The loader ignores that reply instead of stopping.
  - Fixtures `key_noevict_v17.rdb`, `key_noevict_expired_v17.rdb`.
- **RDB v17 limitations**:
  - `delKeyBeforeWrite` (`--del-before-write`): Redis keeps the NO-EVICT flag
    of an existing key across `SET` and `RESTORE ... REPLACE`. A key that
    overwrites a blessed key on the target this way stays blessed, even if it
    is not blessed in the RDB.
  - Set member TTLs out of range (above 2^48-1, as Redis enforces) are
    reported as corruption with the new `RDB_ERR_SET_EXPIRE_INTEG_CHECK`.

- **RDB v17 Support (Redis 8.12), part 3 - Roaring bitmaps**: parse
  `RDB_TYPE_BITMAP` (33, added by RDB v16) with a built-in reader of the
  Roaring serialization. No dependency on CRoaring.
  - New data type `RDB_DATA_TYPE_BITMAP` (`rdb-cli --type bitmap`).
  - DATA level: `handleBitmapMetadata` and `handleBitmapChunk` report the bitmap
    as a plain string bitmap, in chunks, without building the full string.
  - STRUCT level: `handleBitmapRoaring` gets the serialized bitmap as is.
  - RESP/redis targets 8.12+: always `RESTORE`, also without `--support-restore`.
  - RESP/redis targets before 8.12: converted to a plain string by `SETRANGE`
    commands. Fails with `RDBX_ERR_RESP_BITMAP_TOO_LARGE` on a bitmap longer
    than `RdbxToRespConf.maxBitmapSize` (`--max-bitmap-size`), 512MB by default.

### Bug Fixes
- **Redis loader error attribution with deep pipelines**: the ring that records
  in-flight commands (key, command name, RESTORE size) held 400 entries while
  `RDBX_setPipelineDepth()` allows up to 1000. With more than 400 commands in
  flight, entries were overwritten, so an error reply could name the wrong key or
  command, and the masking of `RESTOREMODAUX` / `BLESS` "no such key" errors could
  apply to the wrong command. The ring is now sized by `PIPELINE_DEPTH_MAX`.
- **Listpacks saved by Redis 8.8 - 8.10 (RDB v14/v15)**: those versions wrote
  the backlen of listpack entries whose encoded length is exactly 16383, 2097151
  or 268435455 one byte shorter than every other Redis version (redis/redis#15151,
  reverted in 8.12 by redis/redis#16099). Such entries (e.g. a 16378-byte hash
  value, set/zset member, list element or stream field value) failed the parser's
  listpack integrity check. The parser now rewrites these listpacks in the
  historical width on load, as Redis 8.12 does, for every listpack-backed
  encoding (hash, hash with HFE, set, zset, quicklist, stream, hash templates).
  The rewrite is Redis 8.12's own `lpUpgradeCompactBacklen()`, backported into
  the bundled `deps/redis/listpack.c` (now documented in `deps/redis/README.md`).
  STRUCT-level callbacks (`handleHashLP`, `handleSetLP`, ...) receive the
  rewritten listpack. `--support-restore` still forwards the source bytes
  verbatim: the RESTORE payload footer carries the source RDB version, by which
  the destination reads them (8.8 - 8.10 natively, 8.12+ rewriting them itself).
  Fixtures: `compact_backlen_v14.rdb`, `compact_backlen_tmpl_v15.rdb`,
  `compact_backlen_tmpl_self_v15.rdb`.

## [2.4.0] - 2026-10-05

### New Features
- **RDB v15 Support (Redis 8.10)**: accept format version 15 and parse the new
  hinted hash templates, where a hash's field names are stored once per
  template — either in a top-level `RDB_OPCODE_HASH_TEMPLATE` section referenced
  by `RDB_TYPE_HASH_TMPL_LP_REF`/`_ARRAY_REF` (written by RDB save), or inlined
  in the payload by `RDB_TYPE_HASH_TMPL_LP`/`_ARRAY` (written by `DUMP`, and
  accepted from an RDB file as Redis's own loader does). Either form surfaces
  through the existing hash callbacks (`handleHashField` at DATA level,
  `handleHashPlain` at STRUCT level) — no new API.
  - `--support-restore`: a REF-encoded hash points at the out-of-band template
    section, so its bytes can't be RESTORE'd as-is. Against a v15+ target the
    parser inlines the field names into a self-contained payload and emits
    `RESTORE`, preserving the source encoding (`_LP_REF` → `_LP` with the values
    listpack copied verbatim, `_ARRAY_REF` → `_ARRAY`) so the destination keeps
    the same memory layout. Against an older target it falls back to `HSET`.
  - New error codes `RDB_ERR_HASH_TMPL_INVLD`, `RDB_ERR_HASH_TMPL_UNKNOWN_ID`.
    Template ids and declared field counts read off the wire no longer size
    allocations, so a hand-crafted RDB can't crash the parser.
- **JSON UTF-8 Encoding**: Add opt-in UTF-8 output encoding for JSON conversion (#102)
  - New `RDBX_CONV_JSON_ENC_UTF8` value for `RdbxToJsonConf.encoding`; CLI
    `-e/--encoding {plain|utf8}`. Well-formed UTF-8 sequences pass through
    verbatim, any other byte still escapes as `\u00XX`, so binary values
    remain valid, lossless JSON. Default stays `plain`.

### Bug Fixes
- **Networking**: Retry RESP loader socket writes on send timeout (#104)
  - Mirrors the recv() side: set `SO_SNDTIMEO`, retry `EAGAIN` while the
    transfer makes progress, and fail only after consecutive zero-progress
    windows. Fixes multi-GB `RESTORE` syncs aborting when the destination
    briefly stops draining the socket.
- **JSON Output**: Fix stream consumer-group emission when the pending-entries
  list is empty, and replace hand-counted closing brackets with a container
  stack so nesting balances by construction (#105)
- **JSON Output**: Fix undefined behaviour in the plain encoding path where a
  possibly-negative `char` was passed to `isprint()` (#102)

## [2.3.0] - 2026-06-03

### New Features
- **RDB v14 Support — Stream XNACK (`RDB_TYPE_STREAM_LISTPACKS_5`)**:
  parse and emit the per-consumer-group NACK zone added in Redis 8.8.
  - New callback `handleStreamNackZoneEntry` on
    `RdbHandlersDataCallbacks`, fired once per NACKed stream ID after
    the consumers section of each consumer group.
- **RDB v14 Support — Array (`RDB_TYPE_ARRAY`)**: parse and emit the
  new top-level type added in Redis 8.8.
  - API additions (all additive, ABI-compatible):
    `RDB_DATA_TYPE_ARRAY` enum value, `handleArrayMetadata` /
    `handleArrayElement` callbacks on `RdbHandlersDataCallbacks`,
    `RDB_ARRAY_INSERT_IDX_NONE` sentinel (= `UINT64_MAX`), and
    `RDB_ERR_ARRAY_INVALID_STATE` error code.

---

## [2.2.0] - 2026-03-01

### New Features
- **RDB v13 Support**: Add support for RDB version 13 (#93)
  - Ensures compatibility with latest Redis RDB format, specifically key-metadata and stream IDMP
- **RESTOREMODAUX Downgrading**: Support downgrading RESTOREMODAUX commands (#92)
  - Enables compatibility when restoring to older Redis versions
- **Redis Enterprise Support**: Skip new Redis Enterprise RDB_OPCODE_SLOT_NUM opcode (#91)
  - Improves compatibility with Redis Enterprise RDB files
- **Authentication**: Add LIBRDB_AUTH environment variable support for password authentication
  - Simplifies authentication configuration in automated environments

### Bug Fixes
- **Error Handling**: Add goto cleanup on rdb-cli return error
  - Ensures proper resource cleanup on error conditions

---

## [2.1.0] - 2025-12-11

### New Features
- **TLS/SSL Support**: Add comprehensive TLS/SSL connection support (#88, closes #39, #59)
  - Server certificate verification with CA certificates
  - Mutual TLS authentication with client certificates
  - Flexible configuration: custom ciphers, SNI support
  - New API: `RdbxSSLConfig` structure for TLS configuration
  - Extended `RDBX_createRespToRedisTcp()` with optional SSL config parameter
  - SSL wrapper around socket I/O operations
  - New error codes for TLS-specific failures
- **Enhanced Networking**: Improved hostname resolution with IPv4/IPv6 support (#88)
  - Better compatibility across different network configurations
- **CLI Enhancements**: Add TLS-related command-line flags (#88)
  - `--tls`: Enable TLS/SSL connection
  - `--cacert`: Specify CA certificate file
  - `--cert`: Specify client certificate file
  - `--key`: Specify client private key file
  - Additional TLS configuration options

---

## [2.0.0] - 2025-12-02

### Breaking Changes
- **C++ Compatibility**: Renamed functions and struct members containing the reserved C++ keyword `delete` to `destroy` (#85)
  - `RdbxRespWriter.delete` → `RdbxRespWriter.destroy`
  - `respFileWriteDelete()` → `respFileWriteDestroy()`
  - `redisLoaderDelete()` → `redisLoaderDestroy()`
  - The new name `destroy` more accurately describes the operation (cleanup + memory deallocation)

### New Features
- **Script Loading**: Add option to `SCRIPT LOAD` from RDB auxiliary section (#82)
  - Enables loading Lua scripts stored in RDB auxiliary data
- **Key Privacy**: Add option to hide keys in log and print sha256(key) instead (#66)
  - RDB2PRINT: Add `%h` format specifier to output sha256(key) (#79)
  - Useful for privacy-sensitive environments
- **Redis Enterprise Support**: Add parsing support for `RDB_OPCODE_RAM_LRU` opcode (No-op) (#67)
  - Improves compatibility with Redis Enterprise RDB files
- **Redis 8.x Support**: Add Redis 8.0 and 8.2 to CI testing (#78)
  - Ensures compatibility with latest Redis versions

### Bug Fixes
- **Memory Safety**: Fix double-free segmentation fault in filter handlers cleanup (#77)
- **Networking**: Fix recv() 120s timeout on EAGAIN by retrying indefinitely (#69)
  - Prevents premature connection failures on slow networks
- **Parsing**: Fix LFU parsing for values larger than 127 (#62)
  - Corrects handling of Least Frequently Used eviction policy metadata
- **Command Filtering**: Fix `RDBX_writeFromCmdNumber()` option and filtering (#80)
  - Ensures proper command number filtering in RESP output

### Platform Support
- **macOS**: Add macOS/OSX support (#65)
  - Fix installation on macOS without GNU Coreutils (#75)
  - Fix soft-links installation on non-Darwin kernels (#83)
- **Cross-Platform**: Fix installation to custom directories (#74)
  - Improves portability across different Unix-like systems

### Documentation
- Update CHANGELOG.md with comprehensive release notes

---

## [1.0.0] - Initial Release

First stable release of librdb.