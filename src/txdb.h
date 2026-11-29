// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include <coins.h>
#include <dbwrapper.h>
#include <kernel/caches.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

class COutPoint;
class CoinsDbBackend;
class uint256;

//! The write calls of one run that a coins database of pages asks its writer to keep to where the run has
//! workers (CCoinsViewDB::RunCalls()): each is a delta file, open and not merged until the run has ended.
inline constexpr uint32_t COINSDB_RUN_CALLS{320};
//! The most file descriptors a coins database of pages has a use for: one for each of its 64 base files,
//! its delta files up to the count it merges them down to at the most (512), 384 for the delta files of
//! a run that has not ended (COINSDB_RUN_CALLS and one more for each of the 64 parts, whose end may end a
//! chunk) and 64 for the files its merges write. A run of one worker and more chunks than that, a cache
//! of some 16 GiB, has the files of its chunks, as it has without workers.
inline constexpr int COINSDB_WANTED_FDS{1024};

//! User-controlled performance and debug options.
struct CoinsViewOptions {
    //! Maximum database write batch size in bytes.
    uint64_t batch_write_bytes{DEFAULT_DB_CACHE_BATCH};
    //! If non-zero, randomly exit when the database is flushed with (1/ratio) probability.
    int simulate_crash_ratio{0};
    //! The coins are keys of a LevelDB database. Otherwise they are in a coins database of pages
    //! (coinsdb::Engine), which takes the coins of a LevelDB database it finds in its directory
    //! over when it is opened and removes that one's files.
    bool leveldb{false};
    //! The file descriptors a coins database of pages may count on. It holds one for every file it
    //! has; with fewer than COINSDB_WANTED_FDS it merges its delta files down to a smaller count.
    int max_files{COINSDB_WANTED_FDS};
};

//! Removes the files of a coins database of either kind, and the directory if nothing else is in
//! it. The database is not open. Returns whether the files are gone.
bool DestroyCoinsDB(const fs::path& path);

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB final : public CCoinsView
{
protected:
    DBParams m_db_params;
    CoinsViewOptions m_options;
    //! What the coins are kept in.
    std::unique_ptr<CoinsDbBackend> m_backend;
    std::shared_future<void> m_compaction;
public:
    explicit CCoinsViewDB(DBParams db_params, CoinsViewOptions options);
    ~CCoinsViewDB() override;

    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override;
    std::optional<Coin> PeekCoin(const COutPoint& outpoint) const override;
    bool HaveCoin(const COutPoint& outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    void BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) override;
    //! See CCoinsView::WriteRun. Several threads (the store's flush workers, up to four) may call it at once
    //! with the same pair of heads and neither final.
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override;
    //! Write coins in one batch and touch nothing else: no marker, no best block. Only for values that are
    //! right whichever head the marker on disk names (CoinsStore::KeepWritten()).
    void WriteCoins(const std::vector<CoinWrite>& writes);
    //! Get a cursor to iterate over the whole state.
    std::unique_ptr<CCoinsViewCursor> Cursor() const;

    //! Whether an unsupported database format is used.
    bool NeedsUpgrade();
    size_t EstimateSize() const override;

    bool IsMemoryOnly() const { return m_db_params.memory_only; }

    //! Perform a full compaction of the database on a one-shot background thread.
    std::shared_future<void> CompactFullAsync() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Return a property value of the database, if available.
    std::optional<std::string> GetDBProperty(const std::string& property);

    //! Set when the database keeps the coins in parts by the leading bits of a SipHash of the txid: the
    //! keys of that hash. A cache above that divides its coins by the same bits (CoinsStore::ShardIndex())
    //! hands the database changes of few parts with each of its own.
    std::optional<std::pair<uint64_t, uint64_t>> ShardSalt() const;
    //! How many those parts are, or 0 without them. A write call puts its changes into a file of its own, part by
    //! part: calls go on side by side, and a part has as many pieces to merge as calls brought changes of it.
    uint32_t ShardParts() const;
    //! The write calls of one run that a database of parts has room for (the files of a run stay open and
    //! are not merged until it has ended), or 0 for any number.
    uint32_t RunCalls() const;
};

#endif // BITCOIN_TXDB_H
