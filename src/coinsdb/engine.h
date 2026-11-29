// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_ENGINE_H
#define BITCOIN_COINSDB_ENGINE_H

#include <coinsdb/files.h>
#include <coinsdb/format.h>
#include <coinsdb/set.h>
#include <coinsdb/table.h>
#include <sync.h>
#include <uint256.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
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
 * The engine does all its file work through the Files it is given, starts no thread, and keeps
 * nothing in memory but the page indexes and filters of its files.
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

struct Options {
    //! The page size of a database this open creates. One that exists keeps its own.
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    //! The bits a key of the filter of a delta's section; 0 writes no filters.
    uint32_t filter_bits{10};
    //! The salt and obfuscation key of a database this open creates. Drawn at random unless set.
    std::optional<Salt> salt;
    std::optional<std::array<std::byte, Obfuscation::KEY_SIZE>> obfuscation;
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
    //! The page indexes and filters in memory.
    uint64_t memory{0};
};

class Engine
{
public:
    //! Open the database in `files`, or create it if there is none. Files no superblock lists are
    //! removed. Throws Corruption if what is there is not a database this code can read, FileError
    //! if a file operation fails.
    Engine(Files& files, const Options& options);
    //! Does no file operation.
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    //! What a reader holds: the files as they are now. A reader that keeps it sees none of what
    //! is written later, and the files it names stay for as long as it does.
    std::shared_ptr<const FileSet> Set() const EXCLUSIVE_LOCKS_REQUIRED(!m_set_mutex);
    //! Look a key up in a set. False if there is no such coin.
    bool Get(const FileSet& set, const Key& key, std::vector<std::byte>& value) const;
    bool Get(const Key& key, std::vector<std::byte>& value) const EXCLUSIVE_LOCKS_REQUIRED(!m_set_mutex) { return Get(*Set(), key, value); }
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
     */
    void WriteRun(std::span<const Change> changes, Bytes values, const uint256& new_head, const uint256& old_head, bool final) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex, !m_set_mutex);
    //! Write changes outside a run: one delta file, listed at once, alone, with the heads left as they are.
    void WriteCoins(std::span<const Change> changes, Bytes values) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex, !m_set_mutex);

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
    //! What an open found.
    struct Start {
        Superblock superblock;
        int slot{0};
        std::vector<Entry> entries;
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

    //! Guards the pointer alone. Taken last.
    mutable Mutex m_set_mutex;
    std::shared_ptr<const FileSet> m_set GUARDED_BY(m_set_mutex);

    mutable std::array<LookupCounters, PARTITIONS> m_lookups;

    //! Make the set readers get from now on out of m_entries and m_durable.
    void ReplaceSet() EXCLUSIVE_LOCKS_REQUIRED(m_mutex, !m_set_mutex);
    //! Write the changes of one call to a new delta file, synced.
    std::shared_ptr<const Table> WriteDelta(std::span<const Change> changes, Bytes values) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Write a superblock. `own`: a file written outside a run, which joins the files here and is the
    //! only one the superblock lists anew; without it, every unlisted file is listed. `heads`: the
    //! heads the superblock names, or those it named before.
    void Publish(const std::shared_ptr<const Table>& own, const std::optional<Heads>& heads) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_publish_mutex, !m_set_mutex);
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_ENGINE_H
