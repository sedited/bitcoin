# Block tree store without a log: plan

Status: plan only, nothing built (2026-12-04). Clean slate: the existing
branch's code, tests and review thread are not inputs. Branch to be created on
master as `blocktree-store`, independent of the coins series.

## 1. Design

### 1.1 Files in `blocks/index`

| File | Content | Written |
|---|---|---|
| `records.<n>` | file header, then batches of fixed-size records | append only |
| `superblock.0`, `superblock.1` | one slot each, of any length | written whole into a fresh file, one write |
| `writer.lock` | empty | held by the writer for its lifetime |

File header: magic, format version, store id (random 64 bits, chosen at
creation), file number, CRC32C.

Every record is `type | payload | crc32c`, the checksum seeded with store id,
file number and offset.

| Record | Payload |
|---|---|
| block | height, status, tx count, file, data pos, undo pos (4 bytes each), 80-byte header. Hash recomputed. |
| file info | file number, then the 36 bytes of `CBlockFileInfo` |
| commit | generation (8), record count of the batch (4), flags reindexing/pruned (1), CRC32C over all bytes of the batch |

A batch is zero or more block and file info records followed by one commit
record. A flag change is a batch of a lone commit record.

Slot (generic, shared with a later coins store): magic, layout version, store
id, generation, payload length, payload, CRC32C. The block tree payload: version,
generation, records file number, valid length, flags, last file. The valid slot
with the higher generation is the store; two valid slots of two stores are
refused.

### 1.2 Writing a batch

1. Append the records and the commit record at the published length (one append).
2. Sync the records file.
3. Write the slot for generation + 1 over the older slot (one write).
4. Sync that slot.

No directory sync, since no name changes. A failed sync is fatal and never
retried.

### 1.3 Opening as the writer

Explicit machine with a transition table:
`Start -> Locked -> SlotsRead -> Chosen -> Scanned -> Settled -> Open`.

- Empty directory: create `records.0`, sync, sync directory, write both slots,
  sync both, sync directory.
- One slot invalid or missing: use the other, log a warning.
- Both invalid: error.
- Scan from the file header to the published length. Errors, each with file,
  offset and reason:
  - file shorter than the published length;
  - header mismatch (magic, version, store id, file number);
  - any record checksum, unknown type, batch checksum, record count;
  - commit generations not strictly increasing;
  - the published length not ending exactly on a commit record whose
    generation and flags equal the slot's.
- Bytes beyond the published length (Settled):
  - one complete, valid batch of generation + 1: adopt it by publishing it;
  - a second valid batch after that: error (both slots older than the data);
  - anything else: discard by truncating to the published length, logged.
- Nothing below a published length is ever truncated, repaired or skipped.

The scan hands each record to the caller; a later record for the same block or
file replaces the earlier. The proof-of-work check per header stays in the
loader.

### 1.4 New file: rewrite, wipe, migration

All three are the same operation: write everything as the first batch of
`records.<n+1>`, sync, sync directory, publish.

- Rewrite: when a batch is due and superseded bytes exceed live bytes (with a
  floor), `BlockManager` hands the store the whole index and that batch goes
  into a new file instead of being appended. It runs in the flushing thread,
  no task and no snapshot. The file stays within about twice the live size
  plus the floor; each rewrite needs the file to double first, so total bytes
  written stay within a small constant of the append volume. The check is
  also made after load.
- Wipe (`-reindex`): the first batch is a lone commit record with the
  reindexing flag.
- The old file is removed once neither slot names it, at the next publish or
  the next open. Unlisted `records.*` files are removed at open only after the
  listed one scanned clean.

### 1.5 Migration from LevelDB

`CURRENT` present in the directory: read the LevelDB index, write it as a
fresh store, reopen and scan, then `DestroyDB`. A cut anywhere leaves
`CURRENT` in place and the migration starts over with a wipe of the new files.
File names do not collide with LevelDB's. No downgrade path; stated in the
commit message.

### 1.6 I/O and errors

- All I/O through a `Files` interface (create, open, sync directory, remove,
  list; append, sync; read at offset, size) plus one operation: reopen for
  append at a given length, dropping what lies beyond. Node implementation
  over the existing `FileCommit` / `DirectoryCommit`; in-memory implementation
  that cuts power at any operation (unsynced bytes lost, last append torn).
- The store starts no thread and owns no clock.
- `BlockTreeStoreError : std::runtime_error`; handlers catch that or
  `std::runtime_error`, never `std::exception`. Init reports it as today's
  block database error with the `-reindex` advice.

## 2. Corruption: what is caught, against the in-place design with a log

| Fault | In-place files + log | This design |
|---|---|---|
| Bit flip in a record | caught (record checksum) | caught (record and batch checksum) |
| Record at the wrong offset | caught (position in checksum) | caught, also across files and stores (file number, store id) |
| Torn batch after a power cut | caught, log discarded or replayed | caught, tail discarded; a complete batch is adopted |
| Lost write of an update (sync returned, bytes never landed) | **not caught**: the old record is valid at the same position | caught: the bytes are absent or fail their checksum below the published length |
| Data file truncated on a record boundary | **not caught**: scan ends at end of file | caught: shorter than the published length |
| Flag lost (flag file missing) | **not caught**: absence means false | caught: flags are checksummed in slot and commit record and must agree |
| Bit flip in the commit point (log / slot) | caught; matters only during recovery | caught; the other slot plus the adopted batch restore the exact state, nothing lost |
| Both commit points damaged | n/a | error |
| Records file from another datadir or number | not caught | caught (store id, file number) |
| Whole directory rolled back to an older consistent state | not caught | not caught by the store; the coins tip check catches it as today |
| Sector write that is not atomic | exposed (in-place rewrite of neighbours) | exposed the same way (last partial block rewritten by an append); caught by checksum |

Every row is the same or better. The whole file is verified at each start, as
before.

## 3. Commits

1. **kernel: file operations behind an interface.** `Files`, the node
   implementation, the in-memory implementation with power cuts, their tests.
2. **kernel: two-slot superblock.** Slot encoding and the choose rule over an
   opaque payload of any length; tests for torn, missing, equal-generation and
   two-store slots.
3. **kernel: block tree store.** Formats, writer, open machine, new-file
   operation; unit tests of section 4. Not wired in.
4. **blockstorage: the block index in the block tree store.** `BlockManager`
   on the store, options (directory, wipe, in-memory) in place of the LevelDB
   parameters, kernel option mapped, migration, rewrite when due. `BlockTreeDB`
   remains only as the migration's reader.
5. **fuzz: block tree store.** Random operations, power cuts and byte flips
   against a model.
6. **test: block index on disk.** Functional tests that touch `blocks/index`
   adjusted; new test for corruption refusal, `-reindex` recovery and
   migration.
7. **kernel: block tree store readers beside a writer.** Everything for
   readers and nothing else:
   - read mode: takes no lock, never creates, truncates, removes or adopts;
   - open that tolerates the writer: invalid slot -> other slot; both invalid
     -> retry, error after a bound; listed file gone -> reread the slots;
   - refresh: reread the slots, hand over the records appended since; full
     reload, reported as such, after a rewrite;
   - writer side: a removal refused because a reader holds the file is left
     for the next open (Windows);
   - tests of section 4.3.

Commits 1 to 6 contain no reader path. The writer rules readers rely on (data
synced before the slot, slot in one write, published bytes untouched, replaced
file kept until neither slot names it) are all required for crash safety alone,
so commit 7 changes no format and no writer ordering.

Not in this branch: a kernel API for read mode, applying a refresh to a live
`ChainstateManager`, readers of block files under pruning.

## 4. Tests, written from scratch

### 4.1 Store (commit 3)

- Round trip, last record wins, flags, wipe, rewrite.
- Power cut at every file operation of create, batch, flag change, rewrite and
  wipe: reopening yields exactly the state before or after the operation, and
  a further batch succeeds.
- On a populated store, below the published length: every single-bit flip,
  every truncation length, a zeroed sector, two records swapped, a record
  copied from another file number: open fails every time.
- Each slot flipped in turn: open succeeds with identical content. Both: fails.
- Newer slot destroyed after a publish: the batch is adopted, content
  identical.

### 4.2 Wiring (commits 4, 6)

- Unit: migration from a LevelDB index built in the test, with a power cut at
  every operation of the new store's write.
- Functional: flipped byte -> start refused with the reindex advice;
  `-reindex` recovers; migration from a previous release's datadir.

### 4.3 Readers (commit 7)

- Over the in-memory files, a reader is opened and refreshed at every single
  file operation of a writer running batches, flag changes and a rewrite; each
  view equals exactly one published generation and generations never go back.
- The same with a power cut of the writer at each operation.
- Over real files, a reader thread with its own `Files` beside a writer
  thread. A second-process functional test waits for a tool that exposes read
  mode.

## 5. Checks at the end

One build of the tip and the unit suites; the functional tests the branch
touches. Measured against master's LevelDB index: batch write time, load time,
the time of a rewrite batch, and how often it fires over a sync.

## 6. Assumptions made

- Directory stays `blocks/index`.
- No downgrade path.
- No padding of batches to the block size.
- Rewrite inside a batch, in the flushing thread under `cs_main`; no merge task as in the coins database.
