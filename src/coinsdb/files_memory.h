// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_FILES_MEMORY_H
#define BITCOIN_COINSDB_FILES_MEMORY_H

#include <coinsdb/files.h>
#include <sync.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace coinsdb {
//! Thrown by every operation of MemoryFiles from the one the power is cut at until Restart(). Not
//! a std::exception: nothing between the file and the test that cut the power may handle it.
struct PowerCut {
};

/**
 * Files in memory. A database that is memory only lives in these, and the tests use them to cut
 * the power: the object keeps, beside what each file holds, what of it a power cut would leave,
 * which is the bytes at its last sync and the names at the last sync of the directory.
 *
 * CutPowerAt(n) makes the n-th operation from now (creations, appends, syncs, removals; reads do
 * not count) and every later one throw PowerCut. The operation itself has not happened, except
 * that an append may have been written in part. Restart() then decides what the disk holds.
 */
class MemoryFiles final : public Files
{
public:
    //! What a power cut leaves of what was not synced.
    enum class Loss {
        Nothing,  //!< everything written is there, the entries of the directory too
        Unsynced, //!< files are as at their last sync, the directory as at its last
        Torn,     //!< as Nothing, but the append the power was cut in is there in part, and garbage behind it
    };

    struct Counters {
        uint64_t creates{0};
        uint64_t appends{0};
        uint64_t appended_bytes{0};
        uint64_t syncs{0};
        uint64_t directory_syncs{0};
        uint64_t removes{0};
        uint64_t reads{0};
        uint64_t read_bytes{0};
        //! Every operation that CutPowerAt() counts.
        uint64_t Operations() const { return creates + appends + syncs + directory_syncs + removes; }
    };

    std::unique_ptr<AppendFile> Create(const std::string& name) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::unique_ptr<ReadFile> Open(const std::string& name) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SyncDirectory() override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Remove(const std::string& name) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::vector<std::string> List() override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    Counters GetCounters() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! The bytes all files hold together.
    uint64_t TotalSize() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Cut the power at the `operations`-th operation from now (0: the next one).
    void CutPowerAt(uint64_t operations) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool PowerIsCut() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Turn the power back on, with the disk as `loss` leaves it. Files open before are not to be used.
    //! Of a torn append, `torn_sixteenths` sixteenths were written.
    void Restart(Loss loss, uint32_t torn_sixteenths = 8) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Change one byte of a file, as a disk that returns something else than was written.
    void Damage(const std::string& name, uint64_t offset) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct Node {
        std::vector<std::byte> data;
        //! The bytes at the last sync.
        std::vector<std::byte> synced;
    };
    class Reader;
    class Appender;

    mutable Mutex m_mutex;
    std::map<std::string, std::shared_ptr<Node>> m_files GUARDED_BY(m_mutex);
    //! The directory at its last sync.
    std::map<std::string, std::shared_ptr<Node>> m_synced_files GUARDED_BY(m_mutex);
    mutable Counters m_counters GUARDED_BY(m_mutex);
    //! The operations left until the power is cut.
    std::optional<uint64_t> m_cut_in GUARDED_BY(m_mutex);
    bool m_power_cut GUARDED_BY(m_mutex){false};
    //! The append the power was cut in: its file, and how much of it was written.
    std::shared_ptr<Node> m_torn GUARDED_BY(m_mutex);
    size_t m_torn_from GUARDED_BY(m_mutex){0};
    std::vector<std::byte> m_torn_bytes GUARDED_BY(m_mutex);

    //! Count one operation; throws PowerCut if the power is off or goes off with it.
    void Operation() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_FILES_MEMORY_H
