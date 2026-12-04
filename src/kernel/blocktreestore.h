// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKTREESTORE_H
#define BITCOIN_KERNEL_BLOCKTREESTORE_H

#include <primitives/block.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * The block tree store: what the node knows of every block header and block file, in files of its
 * own.
 *
 *   records.<n>      the records, appended to and never changed in place
 *   superblock.0/1   the two slots that say which records file is the store, and up to where
 *   writer.lock      held by the process that writes
 *
 * A records file is a header and then batches. A batch is any number of records and one commit
 * record, which carries the generation of the store, its flags and the checksum of the batch:
 *
 *   header        = magic (4) | version (4) | store id (8) | file number (4) | crc32c (4)
 *   block record  = 1 | height (4) | status (4) | transactions (4) | file (4) | data pos (8) |
 *                   undo pos (8) | block header (80) | crc32c (4)
 *   file record   = 2 | number (4) | blocks (4) | size (8) | undo size (8) | first height (4) |
 *                   last height (4) | first time (8) | last time (8) | crc32c (4)
 *   commit record = 3 | generation (8) | records (4) | flags (1) | last file (4) |
 *                   crc32c of the batch (4) | crc32c (4)
 *   slot payload  = version (4) | generation (8) | file number (4) | length (8) | flags (1) |
 *                   last file (4), in a slot that carries the id of the store (kernel/superblock.h)
 *
 * The checksum of a record covers, beside the record, the id of the store, the number of the file
 * and the offset of the record, so that a record is good only where it was written. A later record
 * of a block or a file takes the place of an earlier one.
 *
 * A write appends one batch, syncs the file, and then writes the slot that does not hold the
 * store with the new length (kernel/superblock.h). Nothing below a published length is written
 * again, and nothing below it is ever dropped, repaired or passed over: the whole of it is checked
 * at every open, and a fault in it is an error.
 *
 * When the records that were superseded outweigh the ones that count, the store is written anew
 * as the first batch of the next records file, and the slots then name that file. A wipe is the
 * same with nothing in the batch.
 *
 * The store does not lock: one thread at a time. It starts no thread and reads no clock.
 *
 * Other processes may read the store while one writes it (BlockTreeReader). They rely on the
 * order of a write and on nothing else: what a slot says is the store stays as it is for as long
 * as a slot says so, and a records file goes only after both slots name another.
 */
namespace kernel {
//! A records file, open to append to or to read (blocktreestore.cpp).
class BlockTreeAppendFile;
class BlockTreeReadFile;

class BlockTreeStoreError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

//! What the store keeps of one block.
struct BlockTreeBlock {
    int32_t height{0};
    uint32_t status{0};
    uint32_t tx_count{0};
    int32_t file{0};
    uint64_t data_pos{0};
    uint64_t undo_pos{0};
    CBlockHeader header;

    friend bool operator==(const BlockTreeBlock& a, const BlockTreeBlock& b)
    {
        return a.height == b.height && a.status == b.status && a.tx_count == b.tx_count && a.file == b.file &&
               a.data_pos == b.data_pos && a.undo_pos == b.undo_pos && a.header.nVersion == b.header.nVersion &&
               a.header.hashPrevBlock == b.header.hashPrevBlock && a.header.hashMerkleRoot == b.header.hashMerkleRoot &&
               a.header.nTime == b.header.nTime && a.header.nBits == b.header.nBits && a.header.nNonce == b.header.nNonce;
    }
};

//! What the store keeps of one block file.
struct BlockTreeFile {
    uint32_t number{0};
    uint32_t blocks{0};
    uint64_t size{0};
    uint64_t undo_size{0};
    uint32_t height_first{0};
    uint32_t height_last{0};
    uint64_t time_first{0};
    uint64_t time_last{0};

    friend bool operator==(const BlockTreeFile&, const BlockTreeFile&) = default;
};

//! What the store keeps beside the records. It changes with a batch, never apart from one.
struct BlockTreeState {
    bool reindexing{false};
    bool pruned{false};
    int32_t last_file{0};

    friend bool operator==(const BlockTreeState&, const BlockTreeState&) = default;
};

inline constexpr size_t BLOCK_TREE_HEADER_SIZE{24};
inline constexpr size_t BLOCK_TREE_BLOCK_RECORD_SIZE{117};
inline constexpr size_t BLOCK_TREE_FILE_RECORD_SIZE{53};
inline constexpr size_t BLOCK_TREE_COMMIT_RECORD_SIZE{26};

//! Records on their way into the store. A batch that the store hands to the fill of a rewrite
//! goes to the file in parts as it grows, and never holds more than a part.
class BlockTreeBatch
{
    //! The records as the file will hold them, their checksums not yet filled in.
    std::vector<std::byte> m_bytes;
    uint32_t m_records{0};
    //! Where the records go once there are this many bytes of them, in a batch the store streams.
    std::function<void(BlockTreeBatch&)> m_spill;
    size_t m_spill_at{0};
    friend class BlockTreeStore;

    void Grown()
    {
        if (m_spill && m_bytes.size() >= m_spill_at) m_spill(*this);
    }

public:
    void Reserve(size_t blocks, size_t files);
    void Add(const BlockTreeBlock& block);
    void Add(const BlockTreeFile& file);
    uint32_t Records() const { return m_records; }
    bool Empty() const { return m_records == 0; }
};

struct BlockTreeStoreOptions {
    //! Open an empty store with the reindexing flag set, in place of the one there is.
    bool wipe{false};
    //! The id of a store that this open creates: random bits, the caller's.
    uint64_t store_id{0};
    //! Superseded records of fewer bytes than this never make a rewrite due.
    uint64_t rewrite_floor{uint64_t{16} << 20};
};

/**
 * The block tree store, opened to write. The orders it relies on:
 *
 * - nothing is read before the lock is held, and the slots are read before anything else;
 * - the store is what the slot of the higher generation says, among those that hold. It is a new
 *   one only where there is no store: no slot holds, and no records file is there beyond the one
 *   of a creation that the power was cut in. Any other state without a slot that holds is an
 *   error;
 * - the records file the slot names is checked from its header to the published length before
 *   anything is changed. An open that fails there has written and removed nothing;
 * - only then what lies beyond the published length is dealt with: one whole batch of the next
 *   generation was written and synced by a write whose slot did not make it, and is published
 *   now; anything else is cut off. A slot that does not hold, or names another file, is written
 *   again, and records files that no slot names are removed;
 * - a wipe does not read the records, so that a store that does not open can be wiped. It is
 *   published as any new file is. Where no slot holds, the new store is made as a creation is,
 *   beside the old files, and those are removed once its records file is synced;
 * - a write is over when its slot is synced. A write that fails is never tried again, and the
 *   store takes no further write; what it is then is decided by the next open.
 */
class BlockTreeStore
{
public:
    using Options = BlockTreeStoreOptions;

    //! What a slot says the store is.
    struct Published {
        uint64_t store_id{0};
        uint64_t generation{0};
        uint32_t file_number{0};
        //! The bytes of the records file that are the store.
        uint64_t length{0};
        BlockTreeState state;
    };

    //! What the open found and did.
    struct Opening {
        //! There was no store, and one was made.
        bool created{false};
        bool wiped{false};
        //! A batch beyond the published length was whole, and was published.
        bool adopted{false};
        //! Bytes beyond the published length that were cut off.
        uint64_t discarded{0};
        //! A slot did not hold, or named another file, and was written again.
        bool slot_rewritten{false};
        //! Records files no slot names that were removed.
        uint32_t files_removed{0};
    };

    using BlockFn = std::function<void(const BlockTreeBlock&)>;
    using FileFn = std::function<void(const BlockTreeFile&)>;

    /**
     * Open the store in the directory `dir`, which is created if it is not there, to write to it,
     * or make one if there is none. Throws BlockTreeStoreError if another process holds it, and if
     * it does not hold: then nothing was changed.
     */
    BlockTreeStore(fs::path dir, const Options& options);
    //! Whether a slot of a store holds in the directory `dir`. Reads the slots and nothing else.
    static bool Exists(const fs::path& dir);
    ~BlockTreeStore();

    /**
     * Hand every record of the store to the caller, in the order they were written; a later
     * record of a block or a file takes the place of an earlier one. The records are checked
     * again as they are read. Throws BlockTreeStoreError.
     */
    void Load(const BlockFn& block, const FileFn& file) const;

    const BlockTreeState& State() const { return m_published.state; }
    uint64_t Generation() const { return m_published.generation; }
    uint32_t FileNumber() const { return m_published.file_number; }
    uint64_t Length() const { return m_published.length; }
    uint64_t StoreId() const { return m_published.store_id; }
    const Opening& GetOpening() const { return m_opening; }

    /**
     * Append `batch` and publish it. It is there after a power cut once this returns, and whole or
     * not at all if the power is cut before. Throws BlockTreeStoreError if a file operation
     * fails; the store then takes no further write.
     */
    void Write(BlockTreeBatch batch, int32_t last_file);
    //! Change a flag, as a batch without records. Nothing is written if it is set as asked.
    void WriteReindexing(bool reindexing);
    void WritePruned(bool pruned);

    //! The bytes that this many blocks and block files take when each has one record.
    static uint64_t LiveBytes(uint64_t blocks, uint64_t files);
    //! Whether the records superseded outweigh those of `blocks` blocks and `files` block files.
    bool RewriteDue(uint64_t blocks, uint64_t files) const;
    //! Adds one record of every block and block file there is to the batch it is handed.
    using Fill = std::function<void(BlockTreeBatch&)>;
    /**
     * Write what `fill` adds as the first batch of a new records file, publish that file and
     * remove the old one. Whole or not at all, as a write. The records go to the file in parts as
     * `fill` adds them; they are not held in memory. If `fill` throws, nothing is published, and
     * the store takes no further write. An old file that cannot be removed, as where a reader has
     * it open, is left for the next open to remove.
     */
    void Rewrite(const Fill& fill, int32_t last_file);

private:
    const fs::path m_dir;
    const Options m_options;
    bool m_locked{false};
    //! A write began and did not finish: the store takes no further write.
    bool m_writing{false};
    Published m_published;
    //! The slot that holds the store, and its generation. Slot 1 and 0 before there is one, so
    //! that the first write goes to slot 0.
    int m_slot{1};
    uint64_t m_slot_generation{0};
    //! The start of every record checksum of the records file.
    uint32_t m_seed{0};
    std::unique_ptr<BlockTreeAppendFile> m_append;
    Opening m_opening;

    //! What the open read before it decided anything.
    struct OpenView;

    void Open();
    //! The three ways on from the reading of the slots: a slot holds, there is no store, a wipe.
    void OpenChosen(const OpenView& view);
    void OpenCreate(const OpenView& view);
    void OpenWipe(const OpenView& view);
    //! Create the records file of `next` with what `fill` adds as its first batch, and sync it and
    //! its name.
    //! Sets the length of `next`.
    std::unique_ptr<BlockTreeAppendFile> WriteNewFile(Published& next, const Fill& fill);
    //! Write `published` to the slot that does not hold the store. It is the store when this returns.
    void PublishSlot(const Published& published);
    void Commit(BlockTreeBatch batch, const BlockTreeState& state);
};

struct BlockTreeReaderOptions {
    //! How many looks an open or a refresh takes before it gives up. The reader does not wait
    //! between them: a look that finds the writer in the middle of a write is taken again at once.
    uint32_t attempts{16};
};

//! What a refresh found.
enum class BlockTreeRefresh {
    Unchanged, //!< the view is the one before, there are no records
    Appended,  //!< the records are those written since the view before
    Reloaded,  //!< the records are the whole store, in place of everything handed over before
};

/**
 * The store as a process sees it that does not write, beside one that may be writing.
 *
 * A reader lists the files and opens them to read, and does nothing else: it takes no lock, and
 * creates, cuts, removes and publishes nothing. Its view is one published generation, whole: what
 * a slot said the store was, checked as an open to write checks it, from the header to the
 * published length at the open and after a rewrite, and from the length of the view before to
 * the new one at a refresh. A fault in it is an error, as it is to the writer, and so is a store
 * whose slots do not hold once the looks are used up.
 *
 * A view does not change by itself, and stays readable when the writer has moved on: the reader
 * keeps the records file open, which the writer never changes below a published length. A
 * rewrite removes that file, or where the system refuses that of an open file, leaves it for a
 * later open.
 *
 * One thread at a time, as the store. An error leaves the reader with the view it had.
 *
 * A look at the store, of which an open or a refresh takes as many as it needs:
 *
 * - the slots are read twice, slot 0 before slot 1. Where the two readings of one slot agree, that
 *   slot and the reading of the other between them are the slots as they were at one moment. The
 *   writer writes one slot at a time, so that the other holds what was published last: the view
 *   is never older than what was published when the look began. Where both slots changed between
 *   their readings, or no slot holds, the writer was in the middle of a write, and the look is
 *   taken again;
 * - the store is what the slot of the higher generation says, among those that hold, and what an
 *   open to write refuses of the slots is refused here;
 * - a generation behind the view is something no write leaves: the newer slot does not hold any
 *   more. The look is taken again, and the reader does not go back;
 * - the generation of the view: nothing is read. A later one in the records file of the view: the
 *   batches since are checked and handed over. Anything else is another records file, or another
 *   store: the file is opened and checked from its header to the published length, and is the
 *   view from then on, the file before let go of;
 * - a records file that is not there was removed by a rewrite after the slots were read, which
 *   name another by now: the look is taken again.
 */
class BlockTreeReader
{
public:
    using Options = BlockTreeReaderOptions;
    using BlockFn = BlockTreeStore::BlockFn;
    using FileFn = BlockTreeStore::FileFn;

    //! Take a view of the store in the directory `dir`, which is not created. Throws
    //! BlockTreeStoreError if there is none to take.
    explicit BlockTreeReader(fs::path dir, const Options& options = {});
    ~BlockTreeReader();

    //! Hand every record of the view to the caller, as BlockTreeStore::Load() does.
    void Load(const BlockFn& block, const FileFn& file) const;
    /**
     * Take the view that is published now, which is never an older one, and hand the caller what
     * it has beyond the view before, in the order it was written; a later record of a block or a
     * file takes the place of an earlier one. `reloading` is called before the records of a
     * reload: what was handed over before is to be dropped. Throws BlockTreeStoreError. Records
     * handed over before a throw are of no view; the next refresh, from the view before, hands
     * them over again or reloads.
     */
    BlockTreeRefresh Refresh(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file);

    const BlockTreeState& State() const { return m_view.state; }
    uint64_t Generation() const { return m_view.generation; }
    uint32_t FileNumber() const { return m_view.file_number; }
    uint64_t Length() const { return m_view.length; }
    uint64_t StoreId() const { return m_view.store_id; }

private:
    const fs::path m_dir;
    const Options m_options;
    BlockTreeStore::Published m_view;
    //! The records file of the view, open for as long as it is the view.
    std::unique_ptr<BlockTreeReadFile> m_records;

    //! One look. Nullopt and the reason if it is to be taken again; nothing was handed over then.
    std::optional<BlockTreeRefresh> Look(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file, std::string& again);
    //! Look until there is a view, or the looks are used up.
    BlockTreeRefresh Find(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file);
};
} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKTREESTORE_H
