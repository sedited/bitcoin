// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_SET_H
#define BITCOIN_COINSDB_SET_H

#include <coinsdb/format.h>
#include <coinsdb/table.h>
#include <uint256.h>

#include <array>
#include <memory>
#include <span>
#include <vector>

/**
 * What a reader of a coins database holds: for each partition its sections, the newest first, and
 * the block the coins are at. A set is never changed. A write or a merge makes a new one, and who
 * holds the old one (a lookup under way, a cursor) goes on reading the files it names, which are
 * removed only when nobody does.
 */
namespace coinsdb {
struct SectionRef {
    std::shared_ptr<const Table> table;
    const TableSection* section;
};

//! The sections of one partition, the newest first. The base, if there is one, is the last.
using Stack = std::vector<SectionRef>;

struct FileSet {
    std::array<Stack, PARTITIONS> stacks;
    //! The block the published coins are at, or null between the blocks of `heads`.
    uint256 best_block;
    //! Empty, or the two blocks a run left the coins between: the one it wrote towards, then the
    //! one everything was at before.
    std::vector<uint256> heads;
    //! The set holds coins of a run that has not ended: they are ahead of `best_block` and `heads`,
    //! which are those of the database on disk.
    bool open_run{false};
};

//! Look a key up: the newest section that knows it answers. False if there is no such coin.
bool Lookup(const Stack& stack, const Hasher& hasher, const Key& key, std::vector<std::byte>& value, Touched& touched);

//! The records of some sections of one partition as one sequence in order. Of a key that several
//! sections hold, the newest section's record is the one returned; erasures are returned as records.
class StackMerge
{
    struct Source {
        std::unique_ptr<SectionCursor> cursor;
        Record record;
        bool valid{false};
        //! The record was returned or overruled and the next one is due.
        bool spent{true};
    };
    //! The newest first.
    std::vector<Source> m_sources;

public:
    explicit StackMerge(std::span<const SectionRef> newest_first);
    //! The next record, or false behind the last. Its value is valid until the next call.
    bool Next(Record& record);
};

//! Every coin of a set in the order of the keys, whatever the partitions: the 64 of them are
//! merged, so the order is that of the transaction ids and tells nothing of the salt.
class SetCursor
{
    struct Head {
        StackMerge merge;
        Record record;
    };
    const std::shared_ptr<const FileSet> m_set;
    //! One for each partition, from the first call on.
    std::vector<Head> m_heads;
    //! The partitions with a coin waiting, the least key on top. The one the last coin came from
    //! is not among them.
    std::vector<uint32_t> m_heap;
    std::optional<uint32_t> m_last;
    bool m_started{false};

    //! Step a partition to its next coin. False behind its last.
    bool Advance(uint32_t partition);

public:
    explicit SetCursor(std::shared_ptr<const FileSet> set);
    const FileSet& Set() const { return *m_set; }
    //! The next coin, or false behind the last. The value is valid until the next call.
    bool Next(Key& key, Bytes& value);
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_SET_H
