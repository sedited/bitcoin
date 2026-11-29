// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_ENGINE_H
#define BITCOIN_COINSDB_ENGINE_H

#include <coinsdb/files.h>
#include <coinsdb/format.h>
#include <coinsdb/machines.h>
#include <coinsdb/set.h>
#include <coinsdb/table.h>
#include <sync.h>
#include <uint256.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

/**
 * A coins database: a map from (transaction id, output index) to bytes, in files of pages.
 *
 * The keys are spread over 64 partitions by a salted hash of the transaction id. A partition is a
 * base file, sorted, and above it the sections of the delta files that changed it since. A write
 * call writes one delta file and nothing else; a lookup asks the filters of the partition's delta
 * sections, the newest first, and reads one page.
 *
 * What the database is on disk is what its superblock lists. A run of write calls (WriteRun())
 * is listed as a whole by the call that ends it, so a power cut leaves the database at the end of
 * a run, with the heads that run named, and never inside one.
 *
 * Merges keep a partition's stack short. Delta sections of similar size are merged into one, and
 * once a partition's deltas are a fraction of its base, base and deltas are written again as a
 * new base, in which what was erased is gone. A merge takes only sections the superblock on disk
 * lists and replaces them in one superblock, so it never carries part of a run to disk ahead of
 * the run's end.
 *
 * The engine does all its file work through the Files it is given, starts no thread (its merges
 * are tasks handed to a Runner), and keeps nothing in memory but the page indexes and filters of
 * its files.
 */
namespace coinsdb {
//! One change of a write call.
struct Change {
    //! In `size`: the key goes.
    static constexpr uint32_t ERASED{std::numeric_limits<uint32_t>::max()};

    Key key;
    //! Where the value lies in the bytes passed beside the changes.
    uint64_t offset{0};
    uint32_t size{ERASED};
};

//! Runs the merges of an engine, which has no thread of its own.
class Runner
{
public:
    virtual ~Runner() = default;
    //! Run `task` once, now or later, on any thread. A task that has not started when its engine
    //! is closed does nothing when it is run.
    virtual void Run(std::function<void()> task) = 0;
};

struct Options {
    //! The page size of a database this open creates. One that exists keeps its own.
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    //! The bits a key of the filter of a delta's section; 0 writes no filters.
    uint32_t filter_bits{10};
    //! The salt and obfuscation key of a database this open creates. Drawn at random unless set.
    std::optional<Salt> salt;
    std::optional<std::array<std::byte, Obfuscation::KEY_SIZE>> obfuscation;

    //! Gets the merges as tasks. Without one, the only merges are those of MergeOne().
    Runner* runner{nullptr};
    //! The tasks the engine has at the runner at one time, at most.
    uint32_t merge_tasks{2};
    //! A base is written again with the deltas above it once they are this many percent of it.
    uint32_t rewrite_percent{25};
    //! This many neighbouring delta sections of similar size are merged into one.
    uint32_t tier_width{4};
    //! The cap: the bytes of listed delta sections above which a write call waits for merges, which
    //! then go by the cap and not by sizes. It is `delta_cap`, or `cap_percent` percent of the bases
    //! where that is more: merges by sizes fold a partition's deltas at `rewrite_percent` of its
    //! base, and a cap that did not grow with the bases would come to fold them sooner than that.
    uint64_t delta_cap{uint64_t{1} << 30};
    uint32_t cap_percent{50};
    //! The count of delta files above which the oldest is merged away, whatever the sizes say.
    uint32_t file_ceiling{512};
};

//! What the engine counted since it was opened, and what it holds.
struct Stats {
    uint64_t lookups{0};
    uint64_t found{0};
    uint64_t pages_read{0};
    uint64_t filters_asked{0};
    uint64_t filter_passes{0};
    uint64_t blobs_read{0};
    uint64_t write_calls{0};
    uint64_t records_written{0};
    uint64_t bytes_written{0};
    uint64_t publishes{0};
    //! The generation of the superblock that is the database.
    uint64_t generation{0};
    uint64_t base_files{0};
    uint64_t delta_files{0};
    //! Of the delta files, those no superblock lists yet.
    uint64_t unlisted_files{0};
    uint64_t base_bytes{0};
    uint64_t delta_bytes{0};
    //! The bytes of the live sections of listed delta files: what the cap counts.
    uint64_t listed_delta_bytes{0};
    //! The page indexes and filters in memory.
    uint64_t memory{0};
    uint64_t merges{0};
    //! Of the merges, those that wrote a base.
    uint64_t base_merges{0};
    uint64_t merge_bytes_read{0};
    uint64_t merge_bytes_written{0};
    //! Files without a live section that are still on disk.
    uint64_t retired_files{0};
    uint64_t files_removed{0};
    //! Write calls that waited for merges, and for how long together.
    uint64_t waits{0};
    uint64_t waited_micros{0};
};

//! Whether a file of this name is one a database keeps in its directory.
bool IsDatabaseFile(const std::string& name);

class Engine
{
public:
    //! Open the database in `files`, or create it if there is none. Files no superblock lists are
    //! removed. Throws Corruption if what is there is not a database this code can read, FileError
    //! if a file operation fails.
    Engine(Files& files, const Options& options);
    //! Does no file operation. A merge under way is given up, and the call returns when no task
    //! of the engine is running.
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    //! What a reader holds: the files as they are now. A reader that keeps it sees none of what
    //! is written later, and the files it names stay for as long as it does.
    std::shared_ptr<const FileSet> Set() const;
    //! Look a key up in a set. False if there is no such coin.
    bool Get(const FileSet& set, const Key& key, std::vector<std::byte>& value) const;
    bool Get(const Key& key, std::vector<std::byte>& value) const { return Get(*Set(), key, value); }
    const Hasher& GetHasher() const { return m_hasher; }
    const DatabaseParams& Params() const { return m_params; }

    //! The block the database on disk is at, null while it is between the blocks of HeadBlocks().
    uint256 BestBlock() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Empty, or the two blocks the last run left the database between: new, old.
    std::vector<uint256> HeadBlocks() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * One call of a run. With changes: they are written to one delta file, synced, and readable
     * when the call returns; the superblock does not list the file. Final, or without changes:
     * the call ends the run, and everything the run wrote is listed by one superblock, which names
     * `new_head` as the best block if the call is final and the pair (new_head, old_head) as the
     * head blocks if not. A call may do both.
     *
     * Calls with changes may be made from several threads at once. The call that ends a run
     * follows the return of every other.
     *
     * A call that throws leaves the run unlisted for good, as does a run that never ends: the
     * coins stay readable until the engine is closed, and the next open finds the database at
     * the run before.
     *
     * A call with changes waits while the listed deltas are over the cap and merges are bringing
     * them down. What a run in flight wrote is not listed and does not count, so a run of any size
     * never waits for itself. A merge that failed makes every later call with changes throw.
     */
    void WriteRun(std::span<const Change> changes, Bytes values, const uint256& new_head, const uint256& old_head, bool final) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);
    //! Write changes outside a run: one delta file, listed at once, alone, with the heads left as they are.
    void WriteCoins(std::span<const Change> changes, Bytes values) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);

    /**
     * Do the merge that is due most, if one is, then remove the retired files that nothing names
     * any more. A task at the runner does this until nothing is due. Returns whether a merge
     * was done. Throws what a file operation throws.
     */
    bool MergeOne() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);
    //! Ask for the listed deltas of every partition to be merged into its base, whatever their sizes.
    void RequestFullMerge() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);

    Stats GetStats() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    //! A file of the database in memory.
    struct Entry {
        std::shared_ptr<const Table> table;
        bool base{false};
        //! Bit p: the file's section of partition p is part of the database.
        uint64_t live{0};
        //! The superblock on disk lists the file.
        bool listed{false};
    };
    struct Heads {
        uint256 best_block;
        std::vector<uint256> heads;
    };
    //! A file on its way out (RETIRE_TABLE).
    struct Retired {
        std::string name;
        //! Null for a file found at the open, which nothing in memory ever read.
        std::shared_ptr<const Table> table;
        //! The generation of the first superblock that did not list the file.
        uint64_t generation{0};
        RetireState state{RetireState::Unlisted};
    };
    //! What an open found.
    struct Start {
        Superblock superblock;
        int slot{0};
        std::vector<Entry> entries;
        std::vector<Retired> retired;
    };
    //! The sections of one partition a merge takes: neighbours in the partition's stack.
    struct MergePlan {
        uint32_t partition{0};
        //! The oldest first.
        std::vector<std::shared_ptr<const Table>> inputs;
        //! The oldest input is the oldest section of the partition: the output is its base, and
        //! what was erased is left out of it.
        bool to_base{false};
    };
    //! What a task at the runner reaches its engine through, and the engine's end waits on.
    struct Link {
        Mutex mutex;
        std::condition_variable cv;
        //! Null once the engine is closed.
        Engine* engine GUARDED_BY(mutex){nullptr};
        int running GUARDED_BY(mutex){0};

        void Open(Engine* opened) EXCLUSIVE_LOCKS_REQUIRED(!mutex)
        {
            LOCK(mutex);
            engine = opened;
        }
        //! The engine, which then stays until Leave(), or null.
        Engine* Enter() EXCLUSIVE_LOCKS_REQUIRED(!mutex)
        {
            LOCK(mutex);
            if (engine) ++running;
            return engine;
        }
        void Leave() EXCLUSIVE_LOCKS_REQUIRED(!mutex)
        {
            LOCK(mutex);
            --running;
            cv.notify_all();
        }
        //! No task enters from here on; returns when none is inside.
        void Close() EXCLUSIVE_LOCKS_REQUIRED(!mutex)
        {
            WAIT_LOCK(mutex, lock);
            engine = nullptr;
            cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(mutex) { return running == 0; });
        }
    };
    static Start Recover(Files& files, const Options& options);
    Engine(Files& files, const Options& options, Start&& start);

    struct alignas(64) LookupCounters {
        std::atomic<uint64_t> lookups{0};
        std::atomic<uint64_t> found{0};
        std::atomic<uint64_t> pages{0};
        std::atomic<uint64_t> filters{0};
        std::atomic<uint64_t> filter_passes{0};
        std::atomic<uint64_t> blobs{0};
    };
    /**
     * Where a thread gets the set from and counts its lookups. The threads are dealt over the
     * slots, and a slot's pointer to the set has a count of holders of its own (SetHolder), so
     * that a lookup writes no memory that the lookup of a thread at another slot writes.
     */
    struct alignas(64) ReaderSlot {
        Mutex mutex;
        std::shared_ptr<const FileSet> set GUARDED_BY(mutex);
        LookupCounters counters;
    };
    //! Keeps the set for the holders of one slot's pointer.
    struct alignas(64) SetHolder {
        std::shared_ptr<const FileSet> set;
    };
    static constexpr size_t READER_SLOTS{64};
    //! The slot of the calling thread.
    static size_t ReaderSlotOfThread();

    Files& m_files;
    const Options m_options;
    const DatabaseParams m_params;
    const Hasher m_hasher;

    //! Held over the write of a superblock, from the choice of what it lists to the moment memory
    //! agrees with it. Taken before m_mutex.
    Mutex m_publish_mutex;
    //! The slot that holds m_durable.
    int m_slot GUARDED_BY(m_publish_mutex);

    //! Guards what the engine knows of its files. Never held over a file operation.
    mutable Mutex m_mutex;
    //! Every file, the oldest first. A file a run wrote stays unlisted, in its place, until the run ends.
    std::vector<Entry> m_entries GUARDED_BY(m_mutex);
    uint64_t m_next_file GUARDED_BY(m_mutex);
    //! The superblock that is the database on disk.
    Superblock m_durable GUARDED_BY(m_mutex);
    uint64_t m_write_calls GUARDED_BY(m_mutex){0};
    uint64_t m_records_written GUARDED_BY(m_mutex){0};
    uint64_t m_bytes_written GUARDED_BY(m_mutex){0};
    uint64_t m_publishes GUARDED_BY(m_mutex){0};

    //! Bit p: a merge of partition p is under way. A partition has one merge at a time.
    uint64_t m_merging GUARDED_BY(m_mutex){0};
    //! Bit p: a merge of everything listed in partition p was asked for.
    uint64_t m_full GUARDED_BY(m_mutex){0};
    //! Where the search for a partition to merge by its sizes starts.
    uint32_t m_merge_next GUARDED_BY(m_mutex){0};
    std::vector<Retired> m_retired GUARDED_BY(m_mutex);
    //! The tasks at the runner.
    uint32_t m_tasks GUARDED_BY(m_mutex){0};
    //! What a merge in a task threw. No merge follows it.
    std::optional<std::string> m_merge_error GUARDED_BY(m_mutex);
    //! Signalled when a merge is listed, fails, or a task ends.
    std::condition_variable m_merge_cv;
    uint64_t m_merges GUARDED_BY(m_mutex){0};
    uint64_t m_base_merges GUARDED_BY(m_mutex){0};
    uint64_t m_merge_bytes_read GUARDED_BY(m_mutex){0};
    uint64_t m_merge_bytes_written GUARDED_BY(m_mutex){0};
    uint64_t m_files_removed GUARDED_BY(m_mutex){0};
    uint64_t m_waits GUARDED_BY(m_mutex){0};
    uint64_t m_waited_micros GUARDED_BY(m_mutex){0};
    std::atomic<bool> m_closing{false};
    const std::shared_ptr<Link> m_link;

    //! A slot's mutex guards its pointer alone and is taken last.
    mutable std::array<ReaderSlot, READER_SLOTS> m_readers;

    //! Make the set readers get from now on out of m_entries and m_durable.
    void ReplaceSet() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Write the changes of one call to a new delta file, synced.
    std::shared_ptr<const Table> WriteDelta(std::span<const Change> changes, Bytes values) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Write a superblock. `own`: a file written outside a run, which joins the files here and is the
    //! only one the superblock lists anew; without it, every unlisted file is listed. `heads`: the
    //! heads the superblock names, or those it named before.
    void Publish(const std::shared_ptr<const Table>& own, const std::optional<Heads>& heads) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);

    uint64_t ListedDeltaBytes() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Whether the listed deltas are over the cap.
    bool OverCap() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Wait while the listed deltas are over the cap and tasks are at work on them.
    void WaitForMerges() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! The merge that is due most among the partitions no merge is under way in.
    std::optional<MergePlan> PickMerge() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! PickMerge(), and the partition is taken.
    std::optional<MergePlan> PlanMerge() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Take a planned merge through MERGE_TABLE. The partition is free again when this returns or throws.
    void RunMerge(const MergePlan& plan) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);
    bool Removable(const Retired& retired) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool HasRemovable() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Step every retired file that nothing names any more through RETIRE_TABLE.
    void Retire() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Hand tasks to the runner while work is due and fewer than Options::merge_tasks are there.
    void Schedule() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);
    //! A task: merges until none is due, then retirement.
    void Work() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex);
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_ENGINE_H
