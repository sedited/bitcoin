# Coins database: design as built

Branch `utxo-coins-db` (worktree `/work/bitcoin/.claude/worktrees/utxo-coins-db`), eighteen commits on
top of the series tip 53f92ff3a3. The plan this follows is `coins-db-plan-2026-11-28.md` in this
directory. This document describes what the code does, what was measured, the constants and what
they rest on, where the code departs from the plan, and what is open.

## 1. What it is

The coins on disk are a map from (transaction id, output index) to bytes, kept in files of
fixed-size pages that the node writes once and never changes. `CCoinsViewDB` keeps the coins in it
by default; `-coinsdbleveldb` keeps them in LevelDB as before, and a LevelDB coins database found
at start is taken over. Blocks' index, the transaction index and every other database stay in
LevelDB.

- **64 partitions.** A key's partition is the top six bits of SipHash of its transaction id under a
  salt the database draws when it is created, so a transaction's outputs are in one partition.
  Inside a partition keys are ordered by the 32 bytes of the transaction id as stored, then by the
  output index.
- **A partition is a base and the deltas above it.** A base file is one section: the whole of a
  partition at some point, sorted, no filter, no erasures. A delta file is what one write call
  changed: a section for every partition the call touched, with erasures as records and a blocked
  Bloom filter beside each section.
- **A lookup** asks the filters of the partition's delta sections, newest first, and reads one page:
  the page index of a section (twelve bytes a page, in memory) names the page. Memory beside the
  node's cache is the page indexes and the filters, nothing else; there is no page cache in the
  engine.
- **What the database is on disk is what its superblock lists.** Two slot files hold the last two
  superblocks; the one with the higher valid generation is the database. A run of write calls is
  listed as a whole by its last call, so a power cut leaves the database at the end of a run, with
  the heads that run named, and never inside one.
- **Merges keep a partition's stack short.** Delta sections of similar size are merged into one,
  and once a partition's deltas are a fraction of its base, base and deltas are written again as a
  new base. A merge takes only sections the durable superblock lists and replaces them in one
  superblock.
- **Seven file operations** are all the engine asks of a system: create, append, sync, positional
  read, sync of the directory, remove, list. It starts no thread; merges are tasks handed to a
  runner the embedder passes.

## 2. Where it lives

| File | What |
|---|---|
| `src/coinsdb/format.{h,cpp}` | The bytes: pages, page indexes, filters, footer, superblock. Pure functions over bytes in memory; no file, no lock, no coin. |
| `src/coinsdb/files.h` | The file interface (`Files`, `ReadFile`, `AppendFile`, `FileError`). |
| `src/coinsdb/files_memory.{h,cpp}` | The interface in memory, with power cuts (unsynced lost, last append torn, nothing lost). Also a database that lives in memory only. |
| `src/coinsdb/files_node.{h,cpp}` | The interface over the node's file helpers. The one platform split of the branch is the positional read here. |
| `src/coinsdb/table.{h,cpp}` | A file of sections: written once (`TableWriter`), then read (`Table`). |
| `src/coinsdb/set.{h,cpp}` | The immutable set of files a reader holds: lookup across a stack, merged cursor. |
| `src/coinsdb/machines.h` | The transition tables: publish, recover, merge, retire. |
| `src/coinsdb/engine.{h,cpp}` | The engine: write calls, publish, open, merges, retirement, the cap. |
| `src/txdb_backend.h` | `CoinsDbBackend`: what `CCoinsViewDB` keeps the coins in. |
| `src/txdb.cpp` | LevelDB behind that interface, as before. |
| `src/txdb_engine.cpp` | The engine behind that interface; the take-over of a LevelDB coins database. |
| `src/bench/coinsdb.cpp` | Level A: the engine against the coins view over LevelDB. |

Nothing under `src/coinsdb/` includes `coins.h`: a key is 32 bytes and an index, a value is bytes.
`CCoinsViewDB` serializes coins.

## 3. The bytes

```
page:    | crc32c | groups | body end | group ... group | free | offset of group n-1 ... 0 |
group:   | txid (32) | record ... record |
record:  | varint output index | varint (length << 2 | kind) | value, or blob offset and crc |
file:    | pages of section 0 | ... | blobs | page indexes | filters | footer | trailer |
```

- A page is 4,096 bytes (a database keeps the size it was created with; 128 to 32,768, a power of
  two). Its header is eight bytes: CRC32C, group count, body end. A group stores a transaction id
  once, then its outputs' records. A directory of 16-bit group offsets grows from the page's end.
  The checksum starts from the page's place (file number, page number), so a page read from another
  place fails it. Pages are stored under the database's obfuscation key.
- Record kinds: value, erased (delta sections only), blob. A value longer than a quarter page lies
  in the file's blob area with its own checksum; a lookup of it is a second read. The quarter page
  bounds what a page can lose to a record that no longer fits.
- The page index of a section is twelve bytes a page: the first eight bytes of the page's first
  transaction id and that key's output index. Where eight bytes do not decide between two pages,
  the lookup reads the candidate page and steps.
- The filter of a delta section is a blocked Bloom filter over the keyed hashes of its keys: a
  hash picks one block of 64 bytes and six bits in it, 10 bits a key. A false positive costs at
  most one page, none if the key sorts below the section's first page.
- A file ends with a footer (file number, page size, a `SectionInfo` per section: partition, first
  page, pages, records, erasures, where blobs, index and filter lie, their checksums) and a fixed
  trailer of sixteen bytes (footer length, its checksum, a magic number). A reader opens a file from
  its tail.
- Names are exact: `delta.<at least twelve digits>`, `base.<two digits>.<at least twelve digits>`,
  `superblock.0`, `superblock.1`. Anything else in the directory is not the database's and is left
  alone.
- The superblock: format version, generation, salt, obfuscation key, page size, the best block or
  the pair of heads, and the listed files (a base with its partition; a delta with a bit per
  partition whose section is still live). A slot is its superblock and nothing else: a decoded
  length that is not the slot's size is no superblock.

## 4. The engine

**Write calls.** `WriteRun(changes, values, new head, old head, final)` is one call of a run;
`WriteCoins(changes, values)` writes outside a run. A call sorts its changes by (partition, txid,
output index), of a key changed twice the later change counts, and writes one delta file, which
its writer syncs before it returns. What is sorted is a slot of sixteen bytes a change (the
partition and the first 58 bits of the txid, the output index, where the change is), so the sort
goes to no change; keys are compared only where two txids share those bits. The changes and their
values are then fetched from the caller's batch 64 at a time and written (section 7.4). So the syncs of a run's files happen on the callers' threads
side by side (the node's flush workers). Blobs, page indexes and filter hashes of a file being
written stay in memory until its end.

**Publish.** The last call of a run lists the run's files in one superblock: sync the directory
(the data files' names), write the superblock into the other slot, sync it. Both slots exist from
the first open on, so a superblock write never makes a directory entry. A run's files stay
unlisted, in their place in the list, until then; a standalone `WriteCoins()` lists its own file
alone and leaves a run in flight unlisted. A publish that would list nothing new and name the
heads the disk already names writes nothing.

**Open.** `Start --ReadSlots--> SlotsRead --Choose/Create--> Chosen --OpenFiles--> Checked
--Clean--> Open`. No superblock and no data files creates a database. No valid superblock beside
data files is corruption. Otherwise the newest valid generation wins; the files it lists are
opened and checked first, and only when all of them hold are the files of coins it does not list
removed (files that only the older valid slot lists are kept as retired). An open that fails
therefore leaves the directory as it found it.

**Locks.** A state mutex guards the list of files and is never held across a file operation, with
one exception noted under limits. A publish mutex serialises superblock writes (publishes and
merge commits) and is held across them. The set a reader holds is derived from the list and
replaced as a whole; a reader that keeps a set sees none of what is written later, and the files
it names stay for as long as it does. A lookup writes no memory another thread's lookup writes:
counters and the set's reference are per reader slot.

**Merges.** A merge is of one partition and of neighbours in its stack, all listed by the durable
superblock; one merge a partition at a time. Its output is a file of one section placed right
after its newest input: a base if the merge reaches the bottom of the stack (erasures dropped, no
filter), else a delta of one section. What is merged next, in this order:

1. a full merge that was asked for (`RequestFullMerge()`);
2. past the ceiling on delta files, the partitions that hold a section of the oldest listed delta
   file, each with all its listed neighbours;
3. over the cap on listed delta bytes, the partition with the most, to its base;
4. otherwise by sizes, round robin over the partitions: base and deltas into a new base once the
   deltas reach `rewrite_percent` of the base, else the newest sections of similar size once there
   are `tier_width` of them.

The order of a merge: write the file (synced by its writer), sync the directory, write the
superblock into the other slot, retire the inputs. The superblock is built under the publish mutex
from the durable one (inputs out, output in, generation up), so heads and files that write calls
listed meanwhile stay as they are.

**Retirement.** A file with no live section leaves the list and is kept until a superblock newer
than the first that left it out is durable (so neither slot lists it) and no reader's set names
it. Then it is removed. A merge never removes its own inputs; the next superblock's sweep does.

**The cap.** The cap on the listed delta bytes is `delta_cap`, or `cap_percent` percent of the live
bases where that is more, so that it stays above what the size rule lets the deltas come to
(section 7.4). A write call with changes waits at its start only while the listed delta bytes are
over the cap and a merge task is out. A run's own files are unlisted until its end and are
neither counted nor merged.

**Tasks.** A call that wrote a superblock hands at most `merge_tasks` tasks to the runner; a task
merges and sweeps until nothing is due. The destructor does no file operation: a task run later
does nothing, a merge under way gives up at its next thousand records, and the destructor waits
only for tasks inside the engine. A merge that fails in a task is recorded and thrown by the next
write call with changes. A given-up or failed merge leaves an unlisted file that the next open
removes.

**What a crash inside a write-out leaves.** A run that did not end is not listed, and the next
open removes its files: the database is where the run before left it. If that run wrote up to the
tip there are no heads, and the node connects the blocks above the database's block again, with
their checks, as after any unclean stop. Blocks are replayed without checks only when the last run
that ended was a lag run, which leaves the pair of heads. LevelDB keeps the batches a crashed
write got through, so there every crash inside a write is followed by a replay. The coins and the
tip after the restart are the same either way.

## 5. The node on it

- **`CoinsDbBackend`** (`txdb_backend.h`): coin, best block, head blocks, a write call of a run, a
  write of coins outside a run, cursor, size, compaction, properties, the shard salt, the upgrade
  test. `CCoinsViewDB` holds one; LevelDB behind it behaves as before.
- **The engine as backend** (`txdb_engine.cpp`): keys are (txid, n), values the coin's
  serialization. The cursor walks the partitions merged by txid and gives a transaction's outputs
  in the order of LevelDB's keys (`VARINT(n)` bytewise, which differs from numeric order from
  n = 16512 on), so `gettxoutsetinfo`'s serialized hash and a snapshot are byte-equal across the
  two backends. Merges run on a pool of the backend (two threads). A streamed write-out's chunks
  and a forced flush's batches are non-final calls of one run; the run is listed with its last
  call.
- **The store's shards** are picked by the hash the database keeps the coins by (the top bits of
  SipHash of the txid under the database's salt) when the backend tells a salt, so a shard's batch
  falls into few partitions. Over LevelDB the prefix pick and sorted writes remain: the tip with
  `-coinsdbleveldb` behaves as the series does.
- **A run's chunks on workers.** Over LevelDB a streamed write-out collects and writes its chunks
  from one thread, each written before the next is collected, since LevelDB takes one batch at a
  time. Over the engine every write call makes a file of its own and the calls of a run need no
  order among them: nothing of a run is listed before its closing call. A run of several chunks
  therefore has up to four workers, the calling thread and tasks of the flush helpers' pool as in
  a forced flush, each with a range of the database's 64 partitions (`CCoinsViewDB::ShardParts()`,
  four of the store's shards each). The workers' chunks are one chunk's size between them, so the
  run holds no more in flight than a run of one thread, and a chunk that is half full ends where
  a partition ends, so that a partition's changes come in few files. A worker whose write fails
  ends the run for all of them and its error reaches the caller. A run of one chunk, and any run
  over LevelDB, is written as before.
- **The calls of a run are bounded.** Every chunk is a delta file that stays open and unmerged
  until the run ends, and workers' chunks are smaller and so more. The engine states the write
  calls of one run it has room for (`CCoinsViewDB::RunCalls()`, 320) and `SetBaseWrites()` takes
  the figure. The store reckons the calls a run would make with its workers from its dirty count
  and gives it fewer workers where they would pass the figure, down to one, which is the run as
  it was. The dirty count includes the changes above the run's height, so the reckoning errs
  towards fewer workers (section 7.5).
- **Descriptors.** The node's own minimum is unchanged; init asks for 1,024 more per coins database
  (the chainstate's and a snapshot's), serves the coins databases first and gives LevelDB's tables
  the rest. A backend's file ceiling is what it is granted less 512, between 16 and 512.
- **Default and take-over.** The engine is the default. Opened on a directory with LevelDB's files
  and none of its own coins, it opens LevelDB, copies the coins by one cursor pass as one run
  (calls of four write batches), ends the run with LevelDB's best block or its pair of heads, asks
  for a full merge and removes LevelDB's files. The run is listed by its last call only: a death
  before it leaves LevelDB whole and the engine empty, a death after it leaves LevelDB files
  beside a non-empty engine, which the next open removes. A pre-0.15 database is refused as
  before. One database per directory: LevelDB refuses a directory with engine files (and removes
  them when it wipes), the engine wipes both, `DestroyCoinsDB()` removes either.
- **`-coinsdbleveldb`** (debug option) keeps the coins in LevelDB.
- **Log lines** under `-debug=coindb`: "Writing open/closing/final run batch of ... MiB",
  "Committed a run of N changed transaction outputs (M erased) to coin database, heads ... -> ...",
  "Opened the coins database: generation, base files, delta files, merged down to", "Taking over
  the coins of the LevelDB database".

## 6. Tests

Unit suites added (51 cases):

- `coinsdb_format_tests` (12): pages, groups, records of every kind, the page index and its
  stepping, filters, footer and trailer, superblock, damaged bytes of each.
- `coinsdb_files_tests` (5): the memory files and the node's files against the same script; power
  cuts.
- `coinsdb_reader_tests` (5): a file of sections written and read; lookup across a stack; the
  merged cursor; pages per lookup.
- `coinsdb_engine_tests` (22):
  - Write calls of every kind, merges and reopens at random, every step compared with a model (six
    rounds: without and with the inline runner, 3 and 64 partitions, a small cap, a ceiling of 3).
  - The crash matrix: a workload of runs of every kind (ended by a final call without writes,
    ended between two blocks, last call with writes and final, one call, no writes, a write
    outside a run alone and inside a run in flight) and of merges of every kind, the power cut at
    each of its file operations, creation included, under three losses (unsynced lost, last append
    torn, nothing lost), without and with tasks. Each reopen is the database of the last ended run
    or of the call under way; under "unsynced lost" always the former. Then one more run and a
    reopen.
  - A 257-file superblock (over 4 KiB) torn at each sixteenth; an abandoned run; a damaged newest
    slot (falls back a generation, the newer files go); both slots damaged beside data files and a
    listed file missing (corruption); the older slot opened after the newer was damaged, at every
    prefix of the merge workload.
  - A set and a cursor held across a full rewrite; four writers with two readers and a pool of
    two, closed with merges under way; a run of eight files beside listed deltas at the cap (no
    wait, no merge until its end); a call that waits over the cap; the cap growing with the bases
    (deltas over its bytes left alone under its share of the bases, folded over it); a call whose
    txids share their first eight bytes within a partition, outputs in no order and some changed
    twice (without the comparison of keys there the writer's order check aborts); a quiet partition pinning a
    file until the ceiling; write calls made from inside a merge; a merge that fails; tasks left
    at the runner; a full merge (one page a lookup, no filter asked).
  - Mutation checks made by hand while writing them: without the directory sync of a publish the
    matrix fails (listed file missing); files removed without waiting for the second superblock
    fail the older-slot test; a merge without its directory sync fails eight cases.
- `txdb_engine_tests` (7): the cursor in LevelDB's order; a run on disk at its end; a batch write
  in calls; delta files by the descriptors; a LevelDB database taken over; one database in the
  directory; a pre-0.15 LevelDB database left alone.
- `coinsstore_tests`: a case for the hashed shard pick, and three for a run on workers: a run of
  several chunks is written by several threads and leaves the database equal to the store; a
  worker whose write fails ends the run and the caller has the error; a run that would pass the
  calls the base has room for is written by the calling thread alone, within the bound, where
  the same run over a base with room for any number makes more calls.

Existing tests changed, all for what is on disk or in the log:

- `coins_tests.cpp` (one line): the case that reads LevelDB's key layout selects LevelDB.
- `rpc_blockchain.py` allows `gettxoutsetinfo`'s `disk_size` up to 640,000 bytes (a small database
  is a 4 KiB page per partition section: 200 regtest blocks are about 280 KB).
- `feature_init.py` deletes and damages the database's files by their new names.
- `feature_utxo_abort_on_error.py` runs its node with `-coinsdbleveldb`, since it edits an entry
  with plyvel.
- `feature_coins_lag_prune.py` and `feature_coins_lag.py`: both named the replay after a crash
  inside a write-out (section 4, last paragraph). The first now waits for the tip in its first
  part; the second adds a second burst of transactions and a block in every round, so that a lag
  run ends before the write that is interrupted, and runs rounds until a restart has replayed.
- New: `feature_coinsdb_takeover.py` (LevelDB, taken over, the way back by `-reindex-chainstate`,
  taken over again, the UTXO set hashes equal throughout).

Runs at the tip (`build-clang`, RelWithDebInfo with `ABORT_ON_FAILED_ASSUME` and
`DEBUG_LOCKORDER`), engine default:

- Unit: `txdb_engine_tests, coinsstore_tests, coins_tests, coinsdb_{engine,reader,format,files}_tests,
  chainstate_write_tests, validation_chainstate_tests, validation_chainstatemanager_tests,
  validation_flush_tests, coinstatsindex_tests, coinsviewoverlay_tests, window_inputs_tests,
  dbwrapper_tests`: no errors.
- Functional, 22 passed: feature_abortnode, feature_assumeutxo, feature_coins_lag,
  feature_coins_lag_reorg, feature_coins_lag_prune, feature_coinsdb_takeover,
  feature_coinstatsindex, feature_dirsymlinks, feature_fastprune, feature_index_prune,
  feature_init, feature_reindex, feature_reindex_init, feature_reindex_readonly,
  feature_remove_pruned_files_on_startup, feature_utxo_set_hash, rpc_blockchain (both transports),
  rpc_dumptxoutset, tool_utxo_to_sqlite, wallet_assumeutxo, wallet_reindex. `feature_coins_lag.py`
  ten times side by side: passed, 2 to 14 replays each.
- With the run on workers (18bd0d9b92): the unit suites above again, no errors; functional, 9
  passed: feature_assumeutxo, feature_coins_lag, feature_coins_lag_prune, feature_coins_lag_reorg,
  feature_coinsdb_takeover, feature_init, feature_reindex, feature_utxo_set_hash,
  rpc_dumptxoutset. A regtest run is one chunk, so the workers are exercised by the unit cases
  and the harness, not by these.
- With GCC 16.0.1 (2fef5fbb9c, `build-gcc16`, the same build type and defines): every target builds,
  no warning in the branch's files, and the unit tests pass (408 of 408). The check builds had
  all been clang's; GCC took neither a reference capture initialised with braces (three in the
  series' `validation.cpp`, now `&x = y`) nor, without a warning, a `static constexpr` constant
  in a header that the header does not use (`COINSDB_RUN_CALLS`; both constants of `txdb.h` are
  `inline constexpr` now, as master's are).
- Not runnable on this host: `feature_utxo_abort_on_error.py` (no plyvel) and
  `feature_unsupported_utxo_db.py` (no previous releases). Not run by rule: the full functional
  suite, `feature_dbcrash.py`, TSan.
- A real LevelDB chainstate taken over (chain DX's, 246,143 coins; inside the level C chain
  builder): serialized hash, MuHash and coin count equal before and after.

## 7. Measurements

All binaries from `build-bench`; rounds alternate; foreign load is the cores of 16 that other work
on the shared host kept busy during the run. Under 3% is no difference. The host cannot limit
memory, so every figure here has the database in the page cache, but for the rows of 7.4 that
drop it; none is a network sync, and a performance call rests on one.

### 7.1 Level A: the engine against the coins view over LevelDB

`bench/coinsdb.cpp` driven by `/work/utxo-coins-db-harness/level_a.py`. 16M coins, one round,
foreign load 0.21-0.81 cores:

| case | engine | LevelDB | ratio |
|---|---|---|---|
| load (sorted runs of changes, to the settled state) | 13.16 s | 51.9 s | 3.9x |
| bytes on disk after the load | 823 MB | 957 MB | 0.86 |
| open | 0.023 s | 0.029 s | - |
| cold lookup, first pass of 20,000 | 1.166 ms, 77.7 MB read | 1.220 ms, 193.9 MB read | 2.5x fewer device bytes |
| warm lookup, 1 thread | 3.97 us | 9.30 us | 2.35x |
| warm lookup, 16 threads (thread time each) | 4.23 us | 17.43 us | 4.1x |
| lookups a second at 16 threads | 3.78M | 0.92M | 4.1x |
| missing key, 1 thread | 3.60 us | 3.82 us | 1.06x |
| cursor over everything, cold, per coin | 394 ns | 640 ns | 1.6x |
| churn, 8 rounds of 2M changes | 10.5 s | 71.3 s | 6.8x |
| churn, longest write call | 0.49 s | 12.9 s | 26x |
| churn, bytes written per byte handed | 1.85 | 7.5 | 4.1x |
| lookup right after the churn | 17.2 us | 91.2 us | 5.3x |
| lookup once settled | 4.14 us | 8.51 us | 2.06x |

The design's counts: a found lookup reads 1.002 pages, asks 0.218 filters, of which 0.029 pass,
and reads 0.001 blobs. The engine's memory was 3.79 MB at 16M coins (page indexes and filters),
5.8 MB at the churn's peak. No case is lost to LevelDB.

One change came out of level A: a lookup wrote counters and the set's reference into memory that
other threads' lookups write. With a slot per reader, sixteen threads at 4M coins went from 1.86M
lookups a second to 3.6M-4.67M.

### 7.2 Level B: chain DX, `-reindex-chainstate`

Sixteen workers, `-test=bip30_off`, blocks a second over the heavy section. Three configurations of
the same tip: LevelDB (`-coinsdbleveldb`, which is the series' behaviour), the engine, and the
engine with the store's shards picked by prefix (a build that does not tell the store the salt).

| dbcache | LevelDB | engine | engine, prefix pick | engine / LevelDB | prefix / LevelDB | engine / prefix |
|---|---|---|---|---|---|---|
| 1024, n=5 | 628.5 (625.1-688.0) | 627.3 (592.4-651.7) | 633.5 (607.4-645.7) | 0.998 | 1.008 | 0.990 |
| 30 (`-maxmempool=5`), n=7 | 424.6 (417.9-440.1) | 414.2 (389.9-426.9) | 429.1 (422.9-449.0) | 0.976 | 1.011 | 0.965 |

Medians, ranges in brackets. Foreign load 0.8-1.1 cores of 16 at 1024 and 0.9-1.1 at the floor;
the host was 96.6-99.1% idle before each run. CPU 37.1-42.5 s a run at 1024; at the floor 38.5-40.6
(LevelDB), 39.4-41.9 (engine), 37.9-40.7 (prefix).

- The engine is not slower than LevelDB on chain DX at either size (0.998 and 0.976, both inside
  3%).
- **Chain DX at the floor no longer has a write-out run before the stop, on either backend.** The
  plan took level B's floor as 84 runs and so as the measure of a publish per run. At this tip the
  only write is the stop's (eight batches of about 31,000 coins, about 246,000 coins in all), so
  level B says nothing about the cost of a publish. Why the tip no longer reaches the limit there
  was not established. The cost of runs is measured at level C instead.
- **The shard pick by itself.** With a database that stays empty until the stop, the hashed pick
  shows only its cost, the SipHash-2-4 of the txid that picks the shard, computed beside the
  map's own hash on every store access (section 7.5 on the two): 0.990 at 1024 (no difference), 0.965 at
  the floor (just past the line, the ranges barely apart). With LevelDB behind, stage 7 had
  measured 0.95 at 1024 (four rounds, 658.4 against 693.2, foreign load 0.9-1.6 cores), where
  LevelDB's batches no longer being disjoint key ranges adds to it. What the pick buys, a shard's
  batch falling into few partitions, can only show where the database is written and read during
  the run: level C.

### 7.3 Level C: the extended chain

The extended chain (`/work/utxo-partial-order-harness/chains/chainDXL`, built by
`build_chain_dxl.py` beside it) is chain DX with three sections on top: a growth section to height
7,697 (1,314 blocks of 4,000 transactions of one input and four outputs, the set growing to 16.0
million coins), a spend section to height 8,297 (600 blocks of 3,000 transactions of two inputs and
two outputs; 60% of the inputs are coins of the growth section picked at random, 30% coins of the
last blocks, 10% of the same block), and 2,100 empty blocks. Two chainstates prepared at the spend
section's start, one per engine, are in `chains/chainDXL-templates` (LevelDB 1,450 MiB in 54
files; the engine 975 MiB in 75 files: 64 bases of about 12.5 MiB, nine delta files, two
superblocks).

**The UTXO set is equal between the engines** at the spend section's start (16,015,457 outputs,
`hash_serialized_3` 170954e8...b452, MuHash 40bb5c0f...509c) and at the chain's end, after the
section (16,018,157 outputs, `hash_serialized_3` 40830557...9198, MuHash 76b570e9...19c2).

**The spend section from the prepared chainstate.** Each run copies its template, starts the node
on it and connects to the tip; blocks a second over the section's 600 blocks, sixteen workers,
`-test=bip30_off`. The same three configurations as level B.

These runs are of the tip's path and not of the window (found on 29 November, section 7.7): the
chain was built that day, so its top is under a day old, the node leaves initial block download
when it loads the chain, and each block is connected alone with its inputs fetched ahead by the
pool. That holds for every node figure on the spend section in this section, in 7.4 and in 7.5;
the re-indexed growth section is connected through the window (`-reindex-chainstate`). The two
databases are compared under the same path in each table, so the ratios between them stand as
ratios of that path.

| dbcache | LevelDB | engine | engine, prefix pick | engine / LevelDB | prefix / LevelDB | engine / prefix | runs in the section |
|---|---|---|---|---|---|---|---|
| 450, n=5 | 34.1 (30.5-37.9) | 42.9 (41.8-43.7) | 44.7 (43.8-45.1) | 1.26 | 1.31 | 0.960 | 0 |
| 1024, n=5 | 33.5 (32.3-36.1) | 43.6 (43.5-45.2) | 45.4 (43.5-46.9) | 1.30 | 1.36 | 0.960 | 0 |
| 30 (`-maxmempool=5`), n=5 | 26.9 (26.0-27.1) | 33.8 (31.8-35.3) | 31.8 (29.3-33.3) | 1.26 | 1.18 | 1.06 | 25 |

Medians, ranges in brackets. Foreign load 1.5-1.8 cores of 16 at 450, 1.4-1.6 at 1024, 1.2-1.4 at
the floor; the host was 91.8-98.7% idle before each run but one (83.1%, a prefix run at the
floor).

- CPU a run at 450 and 1024: LevelDB 72.7-117.5 s, of which 39.2-83.2 s system time; the engine
  24.3-27.5 s (8.8-11.7 s system); the prefix pick 23.4-27.4 s. At the floor: LevelDB 113.4-126.8
  s, the engine 32.2-40.0 s, the prefix pick 33.4-43.2 s. The engine takes between a quarter and a
  third of LevelDB's CPU for the same blocks.
- Resident memory at 450 and 1024: LevelDB 441-454 MiB, both engine configurations 416-421 MiB.
  At the floor: LevelDB 300-306, the engine 227-250, the prefix pick 243-246.
- The database at the end: LevelDB 1,288-1,296 MiB, the engine 1,174-1,181 MiB (at the floor
  1,124-1,162 against 973-996).
- The stop, which at 450 and 1024 is the section's only write: LevelDB 2.1-2.3 s, the engine
  1.7-1.9 s, the prefix pick 2.0-2.2 s.
- LevelDB's rate at 450 fell over the five rounds (35.8, 37.9, 34.1, 32.4, 30.5) while its CPU
  rose (80.6 to 117.5 s). A sixth round after other files had been dropped from the page cache
  gave 32.8 (the engine 45.0), and the 1024 rounds that followed gave 32.3-36.1 without a trend.
  The cause was not established; the engine's rate has no such movement.

**The growth section re-indexed** (`-reindex-chainstate` over the block files as they were at the
section's end, the database empty at the start and written run after run); blocks a second over
the section's 1,314 blocks, n=3. The plan had no such case; it is here because the spend section
at 450 and 1024 has no run inside it.

| dbcache | LevelDB | engine | engine, prefix pick | engine / LevelDB | prefix / LevelDB | engine / prefix | runs |
|---|---|---|---|---|---|---|---|
| 450 | 23.3 (23.0-23.5) | 24.2 (24.2-24.3) | 23.7 (23.7-24.0) | 1.04 | 1.02 | 1.02 | 3, in 32 write calls |
| 30 (`-maxmempool=5`) | 12.6 (12.5-12.8) | 15.7 (15.1-16.5) | 14.8 (14.7-14.9) | 1.25 | 1.17 | 1.06 | 184-200 |

Foreign load 0.7-0.9 cores of 16; the host 95.2-98.2% idle before each run but one (85.5%, the
first LevelDB run at the floor). At 450 the run is bound by CPU in the connect itself (601-632 s
of CPU in about 60 s of wall, under 15 s of it system time) and the backend moves it by 4%. At the
floor: CPU 852-917 s (LevelDB), 663-675 (engine), 666-688 (prefix pick); resident memory 541-572,
417-421, 445-463 MiB; the database 1,101-1,263, 839-852, 833-847 MiB.

What level C says:

- **The engine is faster than LevelDB wherever the database is read or written during the run**:
  1.26 to 1.30 on the spend section at every size, 1.25 on the growth section at the floor, and
  no slower where the connect's own CPU bounds the run (1.04). Together with level B (0.998 and
  0.976 on a chain that does not touch the database before the stop) the engine is below LevelDB
  nowhere by more than the 3% line.
- **The shard pick cuts both ways.** Where no run happens inside the measured section the hashed
  pick is only its own hash and costs 4% (0.960 at 450 and at 1024, ranges apart at 450;
  0.965 at level B's floor). Where runs are dense it gains 6% (1.06 on the spend section at the
  floor with ranges overlapping, 1.06 on the growth section at the floor with ranges apart), and
  with three runs it is no difference (1.02). The pick is kept as the plan has it: a mainnet sync
  with a cache below the set's size is a sync with runs, which is the side it gains on, and the
  cost side is the pick's hash, which computing it once per outpoint did not bring down
  measurably (section 7.5). Which side a mainnet sync at 1 to
  4 GB falls on is not shown here; the prefix build differs from the tip in one argument
  (`Chainstate` not handing `CCoinsViewDB::ShardSalt()` to the store), should the comparison be
  wanted there.

### 7.4 Cold reads and write-outs

What the database is to be good at is a lookup that has to go to the device and a write-out that
validation waits for. Both are judged on the design's counts first (device requests a lookup,
bytes a request, bytes written per byte handed, what a write call waits for) and on the node's
rate second. Single runs or two alternating rounds, so pointers and not ratios to rest on. The
write-out figures called "now" are of tip 3c37fae070, "before" of 6dbd50c84d.

**Cold reads.** Level A, lookups after the database's files were dropped from the page cache, one
thread, on the network volume: 1.166 ms a lookup against LevelDB's 1.220 ms, which is the volume's
latency for one read on both; the engine reads 3.9 KB from the device per lookup (one page),
LevelDB 9.7 KB.

In the node, the spend section at 450 with the chainstate dropped from the page cache before the
start (first touch only: the host has memory for the whole database, so each page is read from
the device once), two rounds, foreign load 1.2-1.4 cores of 16:

| | LevelDB | engine | engine / LevelDB |
|---|---|---|---|
| warm (7.3), median | 34.1 | 42.9 | 1.26 |
| dropped at the start | 31.0, 33.6 | 35.2, 34.7 | 1.08 |
| dropped / warm | 0.95 | 0.81 | |

The engine stays ahead but gives up more of its warm rate than LevelDB does: about three seconds
more over the section against about one. The cause was not established; the lookup path takes no
lock around its read.

A cache smaller than the database cannot be had on this host by a limit. It was stood in for by
dropping the chainstate's files from the page cache every 50 ms while the node runs, so that
nearly every lookup of the section goes to the device. The spend section at 450, one round:

| | LevelDB | engine | engine / LevelDB |
|---|---|---|---|
| blocks a second, 16 input fetch threads | 7.5 | 8.2 | 1.09 |
| blocks a second, 64 input fetch threads | 10.7 | 11.8 (11.7 with 32) | 1.10 |
| reads the node asked for | 2.07M | 2.17M | |
| device requests | 2,063,748 | 2,065,056 | 1.00 |
| bytes a device request | 8.3 KB | 4.2 KB | 0.51 |
| read from the device | 16,252 MiB | 8,215 MiB | 0.51 |
| CPU | 129.8 s | 89.3 s | 0.69 |

Both databases are at one device request a lookup, which is the least a coin that is not in
memory can cost, and the engine's request is one page where LevelDB's is a block of twice that.
On this volume a request costs its latency whatever its size, so half the bytes come out as
1.09, and the rate rises with the number of requests in flight on both (16 to 64 threads). There is
no count left to lower on the read side: a lookup is one page, and section 8 has what a larger
page would cost. What a device that is paid by the byte, or a page cache that is short, makes of
half the bytes is what the capped run on the maintainer's machine shows.

**Write-outs: the bench.** The churn case on the loaded 16 million coins, 60 write-outs of 580,000
changed coins each, the changes handed over as the store hands them (in no order within a shard;
the rows of 7.1 were measured with them handed over transaction by transaction). "Paced" lets the
merges, or LevelDB's compactions, finish after each write-out, as a node that validates between
its write-outs does; the paced rows were measured before the hand-over was shuffled.

| | LevelDB | engine | |
|---|---|---|---|
| back to back: bytes written per byte handed | 13.07 | 2.46 | 5.3x |
| back to back: time in the write calls | 211.6 s | 5.62 s | 38x |
| back to back: longest write call | 7,515 ms | 159 ms | 47x |
| paced: bytes written per byte handed | 12.56 | 3.14 | 4.0x |
| paced: time in the write calls | 19.47 s | 5.04 s | 3.9x |
| paced: longest write call | 391 ms | 121 ms | 3.2x |

LevelDB writes each byte thirteen times on the way to its last level, and write calls that come
faster than its compactions wait for them; the engine's calls waited for nothing in either form
(no call met the cap). Paced, the engine writes more per byte than back to back because merges
that are left time run at every step of the rule, where a database that is not left alone folds
several write-outs at once.

**The cap.** It was 1 GiB of listed delta bytes, and no measurement before these reached it,
because the databases here are of about 1 GB. Merges by sizes leave a partition's deltas alone until
they are a quarter of its base, so on a set of mainnet's size the deltas pass 1 GiB long before
that rule folds them, and from then on the cap picks every merge and write calls wait for it. The
churn with the cap at 77 MiB (to these bases what 1 GiB is to mainnet's) and at half that:

| cap | bytes written per byte handed | time in the write calls | calls that waited, of 540 | waited |
|---|---|---|---|---|
| before: 1 GiB (not in the way here) | 2.38 | 5.51 s | 0 | - |
| before: 77 MiB | 3.32 | 11.40 s | 232 | 24.1 s |
| before: 38 MiB | 5.36 | 21.00 s | 236 | 62.5 s |
| now: 1 GiB, or half the bases | 2.46 | 5.62 s | 0 | - |
| now: 77 MiB, or half the bases | 2.40 | 5.47 s | 0 | - |
| now: 38 MiB, or half the bases | 2.41 | 5.45 s | 0 | - |

The cap is now `delta_cap` or `cap_percent` (50) percent of the live bases, whichever is more, so
that it stays above what the size rule allows at any size and remains what it was meant to be: a
bound on what a reader has to look through and on the disk, for the case that merges fall behind.

**The write call.** A call sorts its changes into the order of the file and builds the file. Read
with timers (which are not in the tree), most of the call was going to the changes where they lie
in the caller's batch: the sort did so for every pair of outputs of one transaction, and the file
was built a record at a time, each fetched after the one before was written. Now the output index
lies in what is sorted, so the sort goes to no change, and the changes and their values are
fetched 64 at a time before they are written. In the bench with calls of a node's size (400,000
coins): the sort 206 to 99 ns a coin, fetching and building the pages 145 to 72 ns, the time in
the calls 5.87 to 4.50 s (1.30x).

In the node, the growth section re-indexed, two alternating rounds a pair. The time of each call
is read from the log: from "Writing ... run batch" to "Committed" is the time inside the database,
from "Committed" to the next "Writing" the time the store takes to hand over the next batch.

| | engine before | engine now | now / before |
|---|---|---|---|
| 450: blocks a second | 24.3, 24.6 | 25.5, 25.8 | 1.05 |
| 450: inside the database, all calls | 8.09, 7.75 s | 5.42, 5.27 s | 1.48x |
| 450: inside the database, median a call | 227, 224 ms | 154, 153 ms | 1.47x |
| 30 (`-maxmempool=5`): blocks a second | 16.4, 15.9 | 16.5, 15.9 | 1.00 |
| 30: inside the database, all calls | 10.76, 10.95 s | 8.74, 8.55 s | 1.25x |
| 30: inside the database, median a call | 51, 55 ms | 41, 43 ms | 1.26x |

And against LevelDB at 450, the last pair of rounds (the host idle before the first run; a run's
own load stands in the load average before the next):

| | LevelDB | engine now | |
|---|---|---|---|
| blocks a second | 23.3, 22.9 | 25.3, 25.2 | 1.09 |
| written by the process | 4,045, 4,062 MiB | 727, 727 MiB | 5.6x less |
| write calls (the stop's included) | 44, 46 | 39, 39 | |
| handed to the database | 1,256, 1,314 MiB | 1,072, 1,078 MiB | |
| inside the database, median a call | 119, 117 ms | 156, 160 ms | 0.75 |
| inside the database, all calls | 4.42, 4.70 s | 5.35, 5.51 s | |
| between calls, median | 348, 343 ms | 212, 207 ms | 1.66x |
| a step of a write-out (both medians) | 467, 460 ms | 368, 367 ms | 1.26x |
| a step, per MiB handed | 16.4, 16.1 ms | 13.4, 13.3 ms | 1.22x |

A call of the engine still takes a third longer than LevelDB's inside the database: it writes the
sorted file with its filters and syncs it, where LevelDB appends to its log and leaves the rest to
its compactions. The step as a whole is shorter, because over LevelDB the store sorts each batch
into the order of the keys before it hands it over (`SortWrites()`), which it does not do for a
database that keeps the coins by a hash (read in the code, not timed apart). Validation waits for
the step and not for the call, and the step is what the 1.09 comes from, beside the fifth of the
bytes.

**Where a step of a write-out goes now.** Timers around the store's hand-over (again not in the
tree), 450, the three runs of the growth section: collecting a batch from the shards' tables 29%,
the call 52%, settling the written coins in memory 17%, clearing 1%. Of the call, the adapter's
copy of the batch into changes and serialised values is about an eighth of the step and the
engine about two fifths: with a step of about 365 ms, some 105 ms collect, 45 ms the adapter,
145 ms the engine (sort about 40, pages about 85, sync about 25), 60 ms settle. Nearly half of
the step is the store's own walk over its coins, which is the same over either database.

**Tried on top and not taken**, each under the 3% line in the node by what it could move:

- The slots sorted byte by byte instead of by comparison: the sort 99 to 75 ns a coin in the
  bench, the time in the calls 4.50 to 4.42 s, for thirty lines more.
- The adapter's buffer for the serialised values reserved at once: the copy 2.05 to 1.71 s over
  the section, the time inside the database and the rate unchanged (25.3 against 25.7).
- One sync a run instead of one a call was not built: at 450 the syncs are about 25 ms of a
  365 ms step, and at the floor a run is one call. It needs a run's files to stay unsynced until
  its last call, and is named in section 10.

### 7.5 A run on workers, and the shard pick computed once

**A run on workers.** The growth section re-indexed, alternating rounds, 0.5 to 0.8 foreign cores
of 16, `-test=bip30_off` as in every run of this document. "Before" is tip 3c37fae070, "now" the
tip with the run's chunks on workers.

| | before | now | now / before |
|---|---|---|---|
| 450: blocks a second | 25.4, 25.4 | 30.3, 30.0 | 1.19 |
| 450: in the three runs | 11.32, 11.33 s | 3.35, 3.35 s | 3.4x |
| 450: write calls a run | 10.7 | 64 | |
| 450: written by the process | 726, 740 MiB | 647, 650 MiB | 0.89 |
| 450: peak memory | 1,214, 1,221 MiB | 1,209, 1,242 MiB | no difference |
| 1024: blocks a second | 29.9, 29.7 | 33.9, 33.8 | 1.14 |
| 1024: the one run | 7.0 s | 2.0 s | 3.5x |
| 1024: written by the process | | | 1.02 |
| 30 (`-maxmempool=5`): blocks a second | 16.7, 16.0 | 16.1, 16.2 | no difference |

At the floor a run is one chunk and has one worker. The rows at 1024 and at 30 were taken before
the bound on a run's calls was added, which does not bind there; the rows at 450 are of the tip.
The time validation waits in a run falls to under a third with four workers because collecting
and settling the coins, nearly half of a step (7.4), is spread over the workers with the calls.
Fewer bytes are written at 450, which fits a partition's changes coming in fewer files; that was
not taken apart.

**Runs of many chunks.** The harness cannot write a run of gigabytes, so a smaller batch size at
450 stands in for the chunk count of a larger cache; it models the number of files, not their
bytes. The bound of 320 calls then decides the workers:

| `-dbbatchsize` | chunks a run from one thread | workers now | blocks a second, before -> now | in runs | calls a run | written by the process |
|---|---|---|---|---|---|---|
| 4 MiB | 80 | 2 | 25.0, 25.1 -> 28.1, 28.0 (1.12) | 12.2 -> 6.7 s | 181 | 1,520, 1,507 -> 1,642, 1,644 MiB (1.09) |
| 2 MiB | 160 | 1 | 24.5, 24.3 -> 24.2, 24.5 (no difference) | 13.3 -> 13.5 s | 181 | 1,749, 1,776 -> 1,648, 1,638 MiB (0.93) |
| 4 MiB, without the bound | 80 | 4 | 24.4, 25.0 -> 28.9, 29.5 (1.18) | | 333 | 1,543, 1,499 -> 1,905, 1,909 MiB (1.26) |

The workers are read from the calls and the time in runs (the log does not name them). More
workers are more and smaller files, and the merges write more for them: 1.26 times the bytes with
four workers at 80 chunks, 1.09 with two. The bound leaves two workers there although four would
have fitted the 384 descriptors (333 calls), because it goes by the store's whole dirty count,
and the log shows a run writing the changes at or below height 6,813 with the head at 7,060: the
changes of the blocks above the run's height are counted with it. On this chain those are a
large share of the cache; with a cache of gigabytes they are a small one, and the reckoning is
nearer.

These are figures of a `-reindex-chainstate` on the harness chain. They show what a run costs
validation, not what a network sync gains: that follows the share of a sync that validation
spends waiting in runs, and a run of a cache of several gigabytes was not written on this host.

**The shard pick computed once.** The store hashes an outpoint twice on every access. The map's
hash is the one master's coins map has, SipHash-1-3 over the txid and the output index, five
rounds. The shard pick is a SipHash-2-4 of the txid under the database's salt, fourteen rounds,
and a window block computed it up to three times for an input (at the lookup, when its commit is
grouped, at the apply) and twice for every output. Taking the map's hash from the database's
would save none of this: the map's hash has to cover the output index and is the shorter of the
two already. What can be saved without touching either hash is the repetition, and that was
tried: the lookup's pick kept by the block's view, the commit's items carrying it to the apply,
one pick for a transaction's outputs (inputs three to one, outputs two each to one a
transaction; 63 lines more).

On the spend section with the chainstate in the page cache and no run inside it, where the 4% of
section 7.3 was measured, three alternating rounds, 2.8 to 3.1 cores busy on the host in all
during each run (the node's own among them):

| | picks as they are | pick carried |
|---|---|---|
| 1024: blocks a second | 43.1, 44.6, 43.3 | 43.6, 41.8, 45.2 |
| 450: blocks a second | 42.2, 44.9, 45.0 | 44.1, 43.8, 45.2 |
| 1024, chainstate dropped from the page cache | 35.2, 36.3, 34.9 | 34.8, 35.4, 30.9 |

No difference (1.00 and 1.01 on the means of the first two rows, the rounds up to 8% apart), and
the change is not in the tree. So the repeated picks are not where the 4% is, or what they cost
is within the spread; which, and what else of the hashed pick costs, was not established. What
is left of the pick's own cost is the one partition hash an outpoint needs, which is the
database's hash and stays.

### 7.6 Mainnet on the maintainer's machine

Runs of this branch the maintainer made, as reported. They are recorded here and not in the
series' design notes; the series' runs they are compared with are in those notes (7.1 there).
Mainnet `-reindex-chainstate` to height 975,073 from `build_dev_mode_clang`, 32 vcores.

| wall | date | what ran | CPU | reading |
|---|---|---|---|---|
| 9:40.17 | 29 Nov | the branch as applied from the 64-patch mbox, taken to be the tip 18bd0d9b92 (the binary's commit not stated), the database of pages (no `-coinsdbleveldb`), `-reindex-chainstate -stopatheight=975073 -dbcache=30000 -par=16 -prevoutfetchthreads=30 -networkactive=0 -disablewallet -debug=coindb -logtimemicros -debuglogfile=run32.log -printtoconsole=0`; the log is on the maintainer's machine and was not read | 12,493.94 s user, 1,005.52 s system, 2326% | Against the series' run of the same command, 9:40.25 (28 November, 3fa620877f, LevelDB): wall level (0.08 s), user 1.003x (35 s more), system 0.930x (75.5 s less), the two together 0.997x. Against the two other series runs of that command (9:45.53, 9:47.41): wall 1.009x and 1.012x faster, inside the 1.8% spread; system 0.901x and 0.910x, below all three. |
| 24:11.70 to the last block | 29 Nov | the branch as applied, taken to be the tip 18bd0d9b92 (the binary's commit not stated), the database of pages, the command above with `-dbcache=4000`, under the 8 GiB cgroup without swap by the maintainer's word (the report does not name the cap; the chainstate in the page cache stays at or under 1,624 MiB of 12 to 14 GB), under `telemetry.py` with perf at 500,000, 700,000, 800,000, 850,000, 900,000 and 950,000; report in /work/profile_report_db_rewrite_cgroup_cap | 10,092 s in all (b-connect 9,272); last block at 1,451.7 s, shutdown write 4.4 s | Against the series with `pread` under the same cap, 39:59.21 (28 November, 52c0cf64b0 plus the `pread` trial, LevelDB; report in /work/profile_report_cgroup_cap_madvise_compaction_pread): 1.65x faster, one run each. 3.14x faster than the first capped run (75:53.18) and 1.37x slower than the series without a cap at this `-dbcache` (last block at 1,063.1 s). The paragraph below the full-cache one reads it. |

**What the full-cache run covers.** At 30000 no write-out run happens before the end (every coin
is still unwritten at the stop height), so the database is empty during the connect and takes
everything in the one write at the end. The run therefore covers two things of the branch: the
store's side during the connect, which is the hashed shard pick (4% on the harness where no run
happens, 7.3), and the end write of about 166 million coins through the database of pages in
place of LevelDB. Neither shows as a loss in the wall time. How the wall divides between the
connect and the end write is in the log and was not read out, so which of the two the 75 s less
system time belong to is not established; and the series runs compared with are of 3fa620877f,
an earlier tree of the series than the branch's base 53f92ff3a3 (since then the store's cell pools, the
84-byte cell and LevelDB's tables read by `pread`), of which no full-cache run is on record, so
the difference is not the database's alone either. What the run cannot show is the database
under load: lookups of coins that are not in memory and write-out runs during the connect. That
is the memory-capped run at `-dbcache=4000`, whose yardstick is the series with `pread` under
the same 8 GiB cap, 39:59.21 to the last block (28 November).

**The capped run, read from its report** (29 November; nothing built or run for it). "Before" is
the 39:59.21 run, LevelDB with `pread`; the two trees differ by more than the database (the
store's cell pools and the 84-byte cell came between), and each is one run.

| | LevelDB, `pread` | database of pages | |
|---|---|---|---|
| to the last block | 2,399.2 s | 1,451.7 s | 1.65x faster |
| 250,000 to 500,000 | 90.5 s | 75.2 s | 1.20 |
| 500,000 to 700,000 | 200.0 s | 159.3 s | 1.26 |
| 700,000 to 800,000 | 212.6 s | 150.9 s | 1.41 |
| 800,000 to 850,000 | 419.7 s | 241.1 s | 1.74 |
| 850,000 to 900,000 | 817.4 s | 415.9 s | 1.97 |
| 900,000 to 950,000 | 439.4 s | 232.9 s | 1.89 |
| read from the device | 1,956.7 GB | 1,347.9 GB | 0.69 |
| written | 176.8 GB | 78.3 GB | 0.44 |
| CPU | 11,143 s | 10,092 s | 0.91 |
| write-out runs, 17 each | 330.5 s | 146.6 s | 0.44 |
| shutdown write | 11.5 s | 4.4 s | |
| chainstate at the end | 15.2 GB, 502 files | 12.4 GB, 282 files (at most 14.0 GB, 310) | |
| anonymous memory, peak | 7,325 MiB | 6,581 MiB | |

Bands are between UpdateTip times. From the timelines (30 s samples), 850,000 to 900,000, the
slowest band of both: device requests 74,300/s before and 134,800/s now (1.81x), 769 and 822
MB/s, 1,218 and 1,124 requests a block (block-file reads among them), 1.8 and 2.3 cores busy,
14.4 and 15.2 connect threads waiting on the device at the sample instants, the device 92% busy
in both. So a block needs the same number of device requests on both, as on the harness (7.4),
the device hands over about the same bytes a second in both, and a request of the database of
pages is about half the bytes: the gain in the read-bound bands is that. On the harness volume
half the bytes came out as 1.09 (7.4, a request cost its latency whatever its size); here it is
1.7 to 2.0. What makes this machine count bytes, the device or the page cache's turnover under
the cap, the report does not separate. On CPU at 850,000 the lookup path is about a third of 2.3
cores now, 27% of it inside the kernel's `pread`; before, `leveldb::DBImpl::Get()` was 53% of 1.8
cores, 25% in `pread` (`leveldb::Block::Iter::Seek()` alone 12%).

Write-outs: a run lands 26 to 27 million changes in 7.2 to 9.1 s (19.4 s a run before), 2.3 s of
it before its first call. Ten runs make 128 calls, five 96, one 113 and one 87: two a partition,
one chunk of 14 to 15 MiB and the rest of the partition, which is two workers. The reckoning of
section 5 gave two where four would have fitted the 320 calls (about three or four chunks of 8
MiB a partition): a run writes about half of what is dirty at this size, so the dirty count is
about twice the run, and the sentence of 7.5 that the reckoning is nearer with a cache of
gigabytes does not hold at 4000. The runs are a tenth of the wall here.

What bounds the run now: 890 of the 1,452 s lie between 800,000 and 950,000, at 2.3 to 3.3 cores
with 104,000 to 135,000 device requests a second. The threads waiting on the device at the
sample instants are 0 to 33 there, not spread around their mean, the signature the series' notes
read on 28 November as one block's missing inputs being read one after another on the worker
that validates it (section 7.7 has what was built for it). Past 950,000 the run is bound by CPU now (19.5 cores, 1.6 threads waiting;
before 14.0 and 6.8). Not explained: the chainstate in the page cache is 330 to 355 MiB on
average from 700,000 to 850,000 where LevelDB's was about 1,250 MiB, and rises to 1.1 to 1.3 GB
from 861,000; and anonymous memory is 0.74 GiB lower at its peak than before, which under the
cap is room for the page cache, from the store's changes between the trees or from LevelDB's own
memory, not taken apart. Not shown by the run: that the coin set written equals LevelDB's at
this size (the functional tests compare it on regtest).

### 7.7 A window block's reads of the database on free workers

A window block's inputs are resolved on the worker that validates it
(`BlockApplyView::ResolveInputs()`): the window's outputs and the store are asked for all of them
at once, and what neither has was read from the database one coin after another. Commit
2fef5fbb9c shares those reads out: the block's worker queues a task for every eight of them, at most
one for each other worker, behind everything else the pool has, and reads beside them; each
claims the next input until none is left, the block's worker goes on once no other is inside, and
a task taken later finds nothing to claim. No thread and no pool is added. A read that fails on
the block's worker stops the node as before; one that fails on another worker ends the process
there.

The harness for it is the spend section cold as in 7.4 (the engine's template, 450, sixteen
workers, the chainstate's files dropped from the page cache every 50 ms), with one difference
that turned out to decide everything: the node has to be held in initial block download
(`-maxtipage=600`), or the window is not used at all (7.3). The first rounds, without it, were
level at 7.0 to 7.6 blocks a second on both binaries with 12 to 16 workers waiting on the device,
which is the tip's fetch-ahead and says nothing about the change.

Held in initial block download, alternating runs, 0.4 to 0.9 foreign cores of 16:

| | before (18bd0d9b92) | with the change | |
|---|---|---|---|
| window of 4 blocks (`-connectwindow=4`), 60 blocks: blocks a second | 4.3, 4.4 | 7.6, 7.0 | 1.7x |
| the same: workers waiting on the device while blocks connect | at most 4 | 11 to 16 | |
| the same: CPU of the run | 10.2, 9.8 s | 12.2, 13.3 s | |
| window of 32 blocks, 250 blocks: blocks a second | 8.1, 7.6 | 8.1, 8.0 | no difference |
| the same: workers waiting on the device, mean of the run | 11.8, 11.8 | 11.9, 11.7 | |
| window of 32 blocks, chainstate in the page cache, 600 blocks: blocks a second | 375, 384 | 387, 387 | no difference |

The device requests are the same on both (267,000 for the 60 blocks, 932,000 to 948,000 for the
250): the change moves when a read is asked for, not how many there are.

What this shows and what it does not. The chain's blocks are alike, so with its own window of 32
every one of the sixteen workers has a block to read for and none is free; the case the change
is for, workers free while a few blocks wait for the device, had to be made by narrowing the
window to four, which is a probe and not a proposal about the window. There the rate reaches
what sixteen readers get from this volume (the 7.6 to 8.1 of the full window), so the reads of
four blocks are in flight sixteen at a time instead of four. Where no worker is free, and where
the reads do not wait for the device, the tasks cost nothing that shows. Whether mainnet blocks
under a memory cap leave workers free in the way the probe does is what the capped run of 7.6
suggests (2.3 to 3.3 cores busy and 5.8 to 15.2 threads waiting on average, of 30 workers,
between 800,000 and 950,000) and what only that run repeated on this commit can show.

## 8. Constants and what they rest on

Every tuning constant is a field of the engine's `Options`, so tests can set it; the node sets none
from the command line.

| Constant | Value | Rests on |
|---|---|---|
| `PARTITIONS` | 64 | The plan; not varied. |
| `page_size` | 4,096 | Level A: 8 KiB pages load in the same time (13.36 s) and read cold as fast (1.232 ms), but a warm lookup is 1.21x slower (4.82-5.42 us) for 2.70 MB of memory instead of 3.79. |
| `filter_bits` | 10 | Level A at 4M coins: 6, 10, 14 bits give 3.13, 2.98, 2.92 us a warm lookup, 6.4%, 1%, 0.3% false positives, 0.85, 1.12, 2.04 MB. |
| `merge_tasks` | 2 | Engine-only churn at 16M (64 rounds of 250,000 changes, foreign load 0.33-0.86 cores): 15.08 s, 2.35 bytes written per byte handed, 178 delta files at most, 5.85 us a lookup right after. One task: 20.8 s, 2.04, 340 files, 7.42 us. Four: 18.57 s, 2.85, 167, 4.41 us. |
| `rewrite_percent` | 25 | Same churn: 10 gives 16.8 s and 3.01 written each; 50 gives 16.7 s, 1.95 and 223 files. The paced churn of 7.4 (60 write-outs of 580,000): 3.14 bytes written per byte handed and 114 delta files at most at 25; 5.77 and 55 at 10; 2.30 and 164 at 50; 1.87 and 207 at 100, with 1,189 MB on disk against 907. Fewer bytes written are paid for in files a lookup's filters are asked for and in disk; 25 stays. |
| `tier_width` | 4 | Same churn: 2 gives 15.73 s and 2.25; 8 gives 15.48 s and 2.47. Paced: 3.29 at 2, 3.05 at 8, against 3.14. No difference to choose by. |
| `delta_cap`, `cap_percent` | 1 GiB, 50 | The cap is the larger of the two. A fixed cap made write calls wait once it was below what the size rule allows (7.4: 232 of 540 calls, 2.07 times the time in the calls); with half the bases beside it none waits. Half is twice the size rule's quarter and was not varied; it bounds the disk the deltas take at half the bases. |
| `file_ceiling` | 512, less in the node if fewer descriptors are granted | Follows the descriptors: what a backend is granted less 512, between 16 and 512. Not reached at level A. |
| `COINSDB_WANTED_FDS` | 1,024 | 64 bases, the ceiling of 512, 384 for a run's unlisted files, 64 for merge outputs. |
| `COINSDB_RUN_CALLS` | 320 | The 384 descriptors of a run's files less one call a partition for the chunks that end early. Not varied. |
| Workers of a run | up to 4 | The series' figure for a forced flush. Not varied; 7.5 has two and four at 80 chunks. |
| `TAKE_OVER_CALL_BATCHES` | 4 | Not varied: a take-over call is four write batches (128 MiB at the default batch size). |
| Value in a page | up to a quarter page | Bounds what a page loses to a record that no longer fits; not varied. |
| Merge pool of the backend | 2 threads | `merge_tasks`. |

## 9. Departures from the plan

- **The take-over writes delta files that merges turn into bases**, not the 64 bases straight
  through. One write path, at the price of the coins being written twice. It is not interruptible,
  and the node starts while the merge runs.
- **A base is written whenever a merge reaches the bottom of a stack**, also the first merge of a
  partition; and a ceiling merge takes all listed neighbours of the oldest file's section, not
  that section alone.
- **The merge constants are options fields** from stage 5 on (the plan set constants in stage 6;
  their values were set there).
- **"Oversized" is a quarter page**: a value longer than that goes to the blob area.
- **The open checks before it cleans**, takes only exact names for the database's, and a slot must
  be its superblock and nothing else. Three fixes found by `feature_init.py` in stage 8, each
  folded into the commit it belongs to.
- **What a crash inside a write-out leaves** (section 4): the database of the run before, not a
  partly written one that is replayed. Two functional tests that named the replay were adjusted.
- **The hashed shard pick applies only when the backend tells a salt.** Over LevelDB the prefix
  pick and sorted writes remain, so that the tip with `-coinsdbleveldb` is the series' behaviour
  and can serve as the baseline.
- **Level B at the floor has no write-out runs** at this tip (section 7.2), so the cost of a
  publish per run was measured at level C, which for that got a floor column and the growth
  section re-indexed beside the plan's 450 and 1024 (at which the spend section has no run inside
  it).
- **The extended chain's growth section is 4,000 transactions a block**, not about 5,000: a
  transaction of one input and four outputs is 931 weight units with the test framework's
  anyone-can-spend witness, and 5,000 do not fit a block. Its spend transactions are not padded to
  chain DX's 320 vB.
- **Templates are made from a copy of the block files taken at the spend section's start**, not by
  `-stopatheight`, which may connect blocks past its height.

## 10. Limits and open points

- **Memory during a take-over is unmeasured.** Every coin is in an unlisted delta file until the
  run ends, so the filters of all coins are in memory until merged, and about 90 descriptors are
  held at mainnet size (estimated, not measured).
- **The descriptor count is soft.** A run's unlisted files are not merged before its end. A run
  on workers keeps to the 384 descriptors reserved for them; a run of one worker with more chunks
  than that (a cache of some 16 GiB at the default batch size) and a forced flush of N batches
  hold their files above the ceiling. At the bare minimum of
  descriptors the database holds what it holds. On select() platforms with a small set a socket
  can be numbered above it.
- **Downgrade.** Older software started on the directory builds a LevelDB database beside the
  engine's, which this software removes at its next start. The way back is `-coinsdbleveldb` with
  `-reindex-chainstate`.
- **Blobs, page indexes and filter hashes of a file being written are in memory until its end.**
  For a write call that is the call's own size; for a merge to a base it is the base's index
  (twelve bytes a page) and its blobs.
- **`PickMerge` walks the list of files under the state mutex** each time a task looks for work;
  its cost was not measured at a ceiling's worth of files.
- **A replaced set's files are closed under the state mutex** when the last reader lets go there.
- **A small database takes a 4 KiB page per partition section**, so 200 regtest blocks are about
  280 KB (one test bound moved for it).
- **The Windows half of the positional read is written and was not built here.**
- **The hashed shard pick** costs 4% where no run happens and gains 6% where runs are dense
  (section 7.3); which side a mainnet sync at 1 to 4 GB falls on is not shown. Computing the pick
  once per outpoint instead of up to three times did not move the rate (section 7.5), and the
  map's hash cannot be taken from the database's. Where the 4% goes was not established.
- **A run on workers trades files for time.** With w workers a run makes about w times the files
  of one thread, and the merges write more for them (1.26 times the bytes with four workers at 80
  chunks, section 7.5); the bound on a run's calls holds the count, at the price of workers for
  the largest runs. A worker that streamed a partition's changes into one file of the run, however
  many chunks they are, would make at most 64 files a run and need no bound; not built.
- **The workers of a run are reckoned from the whole dirty count**, the changes above the run's
  height included, so a run may have fewer workers than its files would have allowed (7.5).
- **Siblings per transaction id on mainnet were not counted**; the format stores a txid once per
  page group, and the extended chain's four outputs a transaction were chosen without that count.
- **First-touch cold reads cost the engine more of its rate than LevelDB** (0.81 against 0.95 of
  the warm rate, section 7.4), cause not established.
- **A write call takes a third longer than LevelDB's inside the database** (7.4), while the step
  of a write-out that validation waits for is 1.26x shorter. What is left of the step: nearly
  half is the store collecting and settling its coins, about an eighth the adapter's copy of the
  batch, about two fifths the engine. Not done, each worth less than the 3% line at 450 and
  nothing at the floor: one sync a run instead of one a call (a run's files would stay unsynced
  until its last call, which syncs them all before the superblock); the store's changes
  serialised straight into the order of the file, without the adapter's copy (an interface of the
  engine that takes coins and not bytes).
- **The cap's share of the bases (50%) was not varied**, and a database of mainnet's size was not
  written here: the churn that shows the cap is of 16 million coins with the cap scaled down.
- **Not shown on this host**: a write-out run of a cache of several gigabytes (7.5 models its
  count of chunks, not its bytes), a memory-capped run (the script `coinsdb-capped-runs.sh` in this
  directory is for the maintainer's machine), mainnet blocks, a slow disk, a network sync. Of
  these the maintainer's machine has shown mainnet blocks at a full cache (7.6), where the
  database is written once at the end, and the memory-capped run at `-dbcache=4000` (7.6).
- **A read of the database that fails on a worker helping a window block ends the process**
  (7.7), where the same failure on the block's own worker is reported and stops the node.
- **The spend section's node figures before 7.7 are of the tip's path**, one block at a time
  with the inputs fetched ahead (7.3); the window over cold reads was first run in 7.7.
- **Tests not runnable here**: `feature_utxo_abort_on_error.py` (no plyvel),
  `feature_unsupported_utxo_db.py` (no previous releases).

## 11. Commits

On the series tip 53f92ff3a3, oldest first:

| Commit | Subject |
|---|---|
| c69587dec1 | coinsdb: the bytes of a coins database of pages |
| dd1f2d2d12 | coinsdb: the files of a coins database, through an interface of seven operations |
| c70c19dc74 | coinsdb: a file of sections and the set of them a reader holds |
| 02c6e3c929 | coinsdb: write calls, the superblock that lists them, and the open |
| d56ebf85f9 | coinsdb: merges, the files they retire, and a cap on what is not merged |
| 456515174b | bench: the coins database against the coins view over LevelDB |
| 3e35ffcd80 | coinsdb: a lookup writes no memory another thread's lookup writes |
| dd223c36d9 | txdb: what the coins are kept in, behind an interface |
| fe8ca3481b | txdb: the coins database of pages as a second backend |
| 973a07f5ec | coins: the store's shards by the hash the database keeps the coins by |
| d062209fbb | init: file descriptors for the coins databases |
| cfa26d15ab | txdb: the coins database of pages by default, taking over LevelDB's coins |
| 6dbd50c84d | init: -coinsdbleveldb, the coins in LevelDB as before |
| 546cee8aa3 | bench: the coins databases handed their changes as the store hands them |
| 3007c886be | coinsdb: the cap on what is not merged grows with the bases |
| 3c37fae070 | coinsdb: a write call sorts what lies side by side and fetches by the block |
| 18bd0d9b92 | coinsstore: a run's chunks on workers over the coins database of pages |
| 2fef5fbb9c | coinsstore: a window block's reads of the database on the pool's free workers |

The export of every commit from master (the series' 47 and these) is
`/work/patches/utxo-coins-db.mbox`.
