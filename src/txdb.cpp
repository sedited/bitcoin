// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txdb.h>

#include <coins.h>
#include <coinsdb/engine.h>
#include <txdb_backend.h>
#include <dbwrapper.h>
#include <logging/timer.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/log.h>
#include <util/threadnames.h>
#include <util/vector.h>

#include <chrono>
#include <cstdlib>
#include <exception>
#include <future>
#include <iterator>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

static constexpr uint8_t DB_COIN{'C'};
static constexpr uint8_t DB_BEST_BLOCK{'B'};
static constexpr uint8_t DB_HEAD_BLOCKS{'H'};
// Keys used in previous version that might still be found in the DB:
static constexpr uint8_t DB_COINS{'c'};

// Threshold for warning when writing this many dirty cache entries to disk.
static constexpr size_t WARN_FLUSH_COINS_COUNT{10'000'000};

namespace {
class LevelDbCoins final : public CoinsDbBackend
{
    const CoinsViewOptions m_options;
    std::unique_ptr<CDBWrapper> m_db;
    //! Guards m_open_marker.
    Mutex m_marker_mutex;
    //! The pair of heads (new, old) of the marker WriteRun() wrote last and left open: on disk, with the
    //! best block erased. Unset whenever that is not known to be what the database holds.
    std::optional<std::pair<uint256, uint256>> m_open_marker GUARDED_BY(m_marker_mutex);

public:
    LevelDbCoins(const DBParams& db_params, const CoinsViewOptions& options);

    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override;
    bool HaveCoin(const COutPoint& outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    void BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) override EXCLUSIVE_LOCKS_REQUIRED(!m_marker_mutex);
    //! See CCoinsView::WriteRun. The marker (new_head, old_head) is written with the first batch and, unless
    //! the run is final, left in place. Nothing is assumed about a marker another object left in the
    //! database; the marker this object wrote last and left open is remembered, and a call with the same
    //! pair of heads writes its changes alone. The marker's keys sort below and above every coin's: a
    //! batch that carries them covers the whole range of keys whatever coins it holds, and the batches of
    //! a caller that writes neighbouring coins together are disjoint ranges only without them. Several threads
    //! (the store's flush workers, up to four) may call it at once with the same pair of heads and neither
    //! final, and the database takes the batches one after the other.
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override EXCLUSIVE_LOCKS_REQUIRED(!m_marker_mutex);
    void WriteCoins(const std::vector<CoinWrite>& writes) override;
    std::unique_ptr<CCoinsViewCursor> Cursor() const override;
    bool NeedsUpgrade() override;
    size_t EstimateSize() const override;
    void CompactFull() override { m_db->CompactFull(); }
    std::optional<std::string> GetProperty(const std::string& property) override;
};
} // namespace

bool LevelDbCoins::NeedsUpgrade()
{
    std::unique_ptr<CDBIterator> cursor{m_db->NewIterator()};
    // DB_COINS was deprecated in v0.15.0, commit
    // 1088b02f0ccd7358d2b7076bb9e122d59d502d02
    cursor->Seek(std::make_pair(DB_COINS, uint256{}));
    return cursor->Valid();
}

namespace {

struct CoinEntry {
    COutPoint* outpoint;
    uint8_t key{DB_COIN};
    explicit CoinEntry(const COutPoint* ptr) : outpoint(const_cast<COutPoint*>(ptr)) {}

    SERIALIZE_METHODS(CoinEntry, obj) { READWRITE(obj.key, obj.outpoint->hash, VARINT(obj.outpoint->n)); }
};

//! A change into the batch: the coin, or the outpoint's erase. Returns whether it was an erase.
bool PutCoin(CDBBatch& batch, const CoinWrite& write)
{
    const CoinEntry entry(&write.outpoint);
    if (write.coin) {
        batch.Write(entry, *write.coin);
        return false;
    }
    batch.Erase(entry);
    return true;
}

} // namespace

LevelDbCoins::LevelDbCoins(const DBParams& db_params, const CoinsViewOptions& options) :
    m_options{options},
    m_db{std::make_unique<CDBWrapper>(db_params)} { }

std::unique_ptr<CoinsDbBackend> MakeLevelDbCoins(const DBParams& db_params, const CoinsViewOptions& options)
{
    return std::make_unique<LevelDbCoins>(db_params, options);
}

namespace {
//! Removes the files of a coins database of pages from the directory. Returns whether they are gone.
bool RemoveEngineFiles(const fs::path& path)
{
    std::error_code error;
    const fs::file_status status{fs::status(path, error)};
    // No directory, no files.
    if (!fs::is_directory(status)) return status.type() == fs::file_type::not_found;
    error.clear();
    std::vector<fs::path> files;
    for (fs::directory_iterator it{path, error}; !error && it != fs::directory_iterator{}; it.increment(error)) {
        if (coinsdb::IsDatabaseFile(fs::PathToString(it->path().filename()))) files.push_back(it->path());
    }
    if (error) return false;
    for (const fs::path& file : files) {
        fs::remove(file, error);
        if (error) return false;
    }
    return true;
}

std::unique_ptr<CoinsDbBackend> MakeBackend(const DBParams& db_params, const CoinsViewOptions& options)
{
    if (!options.leveldb) return MakeEngineCoins(db_params, options);
    if (!db_params.memory_only) {
        // LevelDB beside a coins database of pages would be a second set of coins in the directory.
        // The files of that one go where the database is wiped, and nothing is opened otherwise.
        if (db_params.wipe_data) {
            if (!RemoveEngineFiles(db_params.path)) throw dbwrapper_error{strprintf("Cannot remove the coins database in %s", fs::PathToString(db_params.path))};
        } else if (std::error_code error; fs::is_directory(db_params.path, error)) {
            for (const auto& entry : fs::directory_iterator{db_params.path}) {
                if (!coinsdb::IsDatabaseFile(fs::PathToString(entry.path().filename()))) continue;
                throw dbwrapper_error{strprintf("%s holds a coins database that is not one of LevelDB. Restart with -reindex-chainstate to rebuild it.", fs::PathToString(db_params.path))};
            }
        }
    }
    return MakeLevelDbCoins(db_params, options);
}
} // namespace

bool DestroyCoinsDB(const fs::path& path)
{
    // LevelDB removes its files and then the directory, if that is empty.
    return RemoveEngineFiles(path) && DestroyDB(fs::PathToString(path));
}

CCoinsViewDB::CCoinsViewDB(DBParams db_params, CoinsViewOptions options) :
    m_db_params{std::move(db_params)},
    m_options{std::move(options)},
    m_backend{MakeBackend(m_db_params, m_options)} { }

CCoinsViewDB::~CCoinsViewDB()
{
    if (m_compaction.valid()) {
        if (m_compaction.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
            LogInfo("Waiting for background chainstate compaction of %s", fs::PathToString(m_db_params.path));
        }
        m_compaction.wait();
    }
}

std::optional<Coin> LevelDbCoins::GetCoin(const COutPoint& outpoint) const
{
    Coin coin;
    const CDBWrapper::ReadStatus res = m_db->TryRead(CoinEntry(&outpoint), coin);
    if (!res) {
        // Propagate errors so CCoinsViewErrorCatcher triggers a clean shutdown.
        switch (const auto& [err_code, err_msg] = res.error(); err_code) {
            case CDBWrapper::ReadFailure::Code::DeserializationError:
                throw dbwrapper_error{strprintf("Coin deserialization failure: %s", err_msg)};
            case CDBWrapper::ReadFailure::Code::DatabaseError:
                throw dbwrapper_error{strprintf("Coin DB read failure: %s", err_msg)};
        } // no default case, so the compiler can warn about missing cases
        AssertUnreachable();
    }

    // Check whether the coin exists
    if (!res.value()) return std::nullopt;
    // Coin found, ensure UTXO database never contains spent coins
    Assert(!coin.IsSpent());
    return coin;
}

std::optional<Coin> CCoinsViewDB::GetCoin(const COutPoint& outpoint) const { return m_backend->GetCoin(outpoint); }
std::optional<Coin> CCoinsViewDB::PeekCoin(const COutPoint& outpoint) const { return m_backend->GetCoin(outpoint); }
bool CCoinsViewDB::HaveCoin(const COutPoint& outpoint) const { return m_backend->HaveCoin(outpoint); }
uint256 CCoinsViewDB::GetBestBlock() const { return m_backend->GetBestBlock(); }
std::vector<uint256> CCoinsViewDB::GetHeadBlocks() const { return m_backend->GetHeadBlocks(); }
void CCoinsViewDB::BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) { m_backend->BatchWrite(cursor, block_hash); }
void CCoinsViewDB::WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final)
{
    m_backend->WriteRun(writes, new_head, old_head, final);
}
void CCoinsViewDB::WriteCoins(const std::vector<CoinWrite>& writes) { m_backend->WriteCoins(writes); }
std::unique_ptr<CCoinsViewCursor> CCoinsViewDB::Cursor() const { return m_backend->Cursor(); }
bool CCoinsViewDB::NeedsUpgrade() { return m_backend->NeedsUpgrade(); }
size_t CCoinsViewDB::EstimateSize() const { return m_backend->EstimateSize(); }
std::optional<std::string> CCoinsViewDB::GetDBProperty(const std::string& property) { return m_backend->GetProperty(property); }
std::optional<std::pair<uint64_t, uint64_t>> CCoinsViewDB::ShardSalt() const { return m_backend->ShardSalt(); }
uint32_t CCoinsViewDB::ShardParts() const { return m_backend->ShardParts(); }
uint32_t CCoinsViewDB::RunCalls() const { return m_backend->RunCalls(); }

bool LevelDbCoins::HaveCoin(const COutPoint& outpoint) const
{
    return m_db->Exists(CoinEntry(&outpoint));
}

uint256 LevelDbCoins::GetBestBlock() const {
    uint256 hashBestChain;
    if (!m_db->Read(DB_BEST_BLOCK, hashBestChain))
        return uint256();
    return hashBestChain;
}

std::vector<uint256> LevelDbCoins::GetHeadBlocks() const {
    std::vector<uint256> vhashHeadBlocks;
    if (!m_db->Read(DB_HEAD_BLOCKS, vhashHeadBlocks)) {
        return std::vector<uint256>();
    }
    return vhashHeadBlocks;
}

void LevelDbCoins::BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash)
{
    CDBBatch batch(*m_db);
    size_t count = 0;
    const size_t dirty_count{cursor.GetDirtyCount()};
    assert(!block_hash.IsNull());
    // This write replaces whatever marker a run left open.
    WITH_LOCK(m_marker_mutex, m_open_marker.reset());

    uint256 old_tip = GetBestBlock();
    if (old_tip.IsNull()) {
        // We may be in the middle of replaying.
        std::vector<uint256> old_heads = GetHeadBlocks();
        if (old_heads.size() == 2) {
            if (old_heads[0] != block_hash) {
                LogError("The coins database detected an inconsistent state, likely due to a previous crash or shutdown. You will need to restart bitcoind with the -reindex-chainstate or -reindex configuration option.\n");
            }
            assert(old_heads[0] == block_hash);
            old_tip = old_heads[1];
        }
    }

    if (dirty_count > WARN_FLUSH_COINS_COUNT) LogWarning("Flushing large (%d entries) UTXO set to disk, it may take several minutes", dirty_count);
    LOG_TIME_MILLIS_WITH_CATEGORY(strprintf("write coins cache to disk (%d out of %d cached coins)",
        dirty_count, cursor.GetTotalCount()), BCLog::BENCH);

    // In the first batch, mark the database as being in the middle of a
    // transition from old_tip to block_hash.
    // A vector is used for future extensibility, as we may want to support
    // interrupting after partial writes from multiple independent reorgs.
    batch.Erase(DB_BEST_BLOCK);
    batch.Write(DB_HEAD_BLOCKS, Vector(block_hash, old_tip));

    for (auto it{cursor.Begin()}; it != cursor.End();) {
        if (it->second.IsDirty()) {
            CoinEntry entry(&it->first);
            if (it->second.coin.IsSpent()) {
                batch.Erase(entry);
            } else {
                batch.Write(entry, it->second.coin);
            }
        }
        count++;
        it = cursor.NextAndMaybeErase(*it);
        if (batch.ApproximateSize() > m_options.batch_write_bytes) {
            LogDebug(BCLog::COINDB, "Writing partial batch of %.2f MiB\n", batch.ApproximateSize() / double(1_MiB));

            m_db->WriteBatch(batch);
            batch.Clear();
            if (m_options.simulate_crash_ratio) {
                static FastRandomContext rng;
                if (rng.randrange(m_options.simulate_crash_ratio) == 0) {
                    LogError("Simulating a crash. Goodbye.");
                    _Exit(0);
                }
            }
        }
    }

    // In the last batch, mark the database as consistent with block_hash again.
    batch.Erase(DB_HEAD_BLOCKS);
    batch.Write(DB_BEST_BLOCK, block_hash);

    LogDebug(BCLog::COINDB, "Writing final batch of %.2f MiB\n", batch.ApproximateSize() / double(1_MiB));
    m_db->WriteBatch(batch);
    LogDebug(BCLog::COINDB, "Committed %u changed transaction outputs (out of %u) to coin database...", (unsigned int)dirty_count, (unsigned int)count);
}

void LevelDbCoins::WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final)
{
    assert(!new_head.IsNull());
    CDBBatch batch(*m_db);
    const auto simulate_crash{[&] {
        if (!m_options.simulate_crash_ratio) return;
        // Several threads may be writing runs at once.
        thread_local FastRandomContext rng;
        if (rng.randrange(m_options.simulate_crash_ratio) == 0) {
            LogError("Simulating a crash. Goodbye.");
            _Exit(0);
        }
    }};
    // The first batch marks the database as being between old_head and new_head (CCoinsView::WriteRun()),
    // in place of an earlier run's marker. Equal heads with writes (a block disconnected and reconnected
    // between runs) claim nothing false: every write is then the value the database already holds.
    //
    // A marker this object left open needs no second write: with the same pair of heads the batch holds
    // the changes alone, and with another pair the best block is known to be erased already.
    const std::pair<uint256, uint256> heads{new_head, old_head};
    bool marker_written{false};
    {
        LOCK(m_marker_mutex);
        if (m_open_marker != heads) {
            if (!m_open_marker) batch.Erase(DB_BEST_BLOCK);
            batch.Write(DB_HEAD_BLOCKS, Vector(new_head, old_head));
            marker_written = true;
        }
        // A call that changes the marker: not known again until the batch that does has landed.
        if (marker_written || final) m_open_marker.reset();
    }
    // The marker is in the first batch of the call. A final call closes it with its last.
    const auto marker_landed{[&] {
        if (final || !marker_written) return;
        marker_written = false;
        WITH_LOCK(m_marker_mutex, m_open_marker = heads);
    }};
    size_t erased{0};
    for (const CoinWrite& write : writes) {
        erased += PutCoin(batch, write);
        if (batch.ApproximateSize() > m_options.batch_write_bytes) {
            LogDebug(BCLog::COINDB, "Writing partial run batch of %.2f MiB", batch.ApproximateSize() / double(1_MiB));
            m_db->WriteBatch(batch);
            batch.Clear();
            marker_landed();
            simulate_crash();
        }
    }
    if (final) {
        // Consistent with new_head again.
        batch.Erase(DB_HEAD_BLOCKS);
        batch.Write(DB_BEST_BLOCK, new_head);
    }
    // A caller that streams a run hands it over a batch at a time, each about the batch size and seldom
    // above it. With the marker left open, the end of such a batch is as much a place to be interrupted as
    // the batches split off above.
    const bool nearly_full{!final && batch.ApproximateSize() > m_options.batch_write_bytes / 2};
    LogDebug(BCLog::COINDB, "Writing %s run batch of %.2f MiB", final ? "final" : "last", batch.ApproximateSize() / double(1_MiB));
    m_db->WriteBatch(batch);
    marker_landed();
    LogDebug(BCLog::COINDB, "Committed a run of %u changed transaction outputs (%u erased) to coin database, heads %s -> %s%s",
             (unsigned int)writes.size(), (unsigned int)erased, old_head.ToString(), new_head.ToString(), final ? ", final" : "");
    if (nearly_full) simulate_crash();
}

void LevelDbCoins::WriteCoins(const std::vector<CoinWrite>& writes)
{
    CDBBatch batch(*m_db);
    for (const CoinWrite& write : writes) PutCoin(batch, write);
    LogDebug(BCLog::COINDB, "Writing %u coins outside a run (%.2f MiB)", (unsigned int)writes.size(), batch.ApproximateSize() / double(1_MiB));
    m_db->WriteBatch(batch);
}

size_t LevelDbCoins::EstimateSize() const
{
    return m_db->EstimateSize(DB_COIN, uint8_t(DB_COIN + 1));
}

std::optional<std::string> LevelDbCoins::GetProperty(const std::string& property)
{
    return m_db->GetProperty(property);
}

std::shared_future<void> CCoinsViewDB::CompactFullAsync()
{
    AssertLockHeld(::cs_main);
    if (m_compaction.valid() && m_compaction.wait_for(std::chrono::seconds{0}) != std::future_status::ready) return m_compaction;
    // noexcept: a failed compaction is a database error (std::runtime_error), logged; anything else, a failed
    // allocation, terminates instead of resting in a future nobody reads.
    m_compaction = std::async(std::launch::async, [this]() noexcept {
        try {
            util::ThreadRename("utxocompact");

            m_backend->CompactFull();
        } catch (const std::runtime_error& e) {
            LogWarning("Failed chainstate compaction (%s)", e.what());
        }
    }).share();
    return m_compaction;
}

namespace {
/** Specialization of CCoinsViewCursor to iterate over the coins of a LevelDB database */
class CCoinsViewDBCursor: public CCoinsViewCursor
{
public:
    // Prefer using CCoinsViewDB::Cursor() since we want to perform some
    // cache warmup on instantiation.
    CCoinsViewDBCursor(CDBIterator* pcursorIn, const uint256& in_block_hash):
        CCoinsViewCursor(in_block_hash), pcursor(pcursorIn) {}
    ~CCoinsViewDBCursor() = default;

    bool GetKey(COutPoint &key) const override;
    bool GetValue(Coin &coin) const override;

    bool Valid() const override;
    void Next() override;

private:
    std::unique_ptr<CDBIterator> pcursor;
    std::pair<char, COutPoint> keyTmp;

    friend class LevelDbCoins;
};
} // namespace

std::unique_ptr<CCoinsViewCursor> LevelDbCoins::Cursor() const
{
    /* It seems that there are no "const iterators" for LevelDB.  Since we
       only need read operations on it, use a const-cast to get around
       that restriction.  */
    std::unique_ptr<CDBIterator> it{const_cast<CDBWrapper&>(*m_db).NewIterator()};
    // The best block is read through the iterator, so that it and the coins come from one snapshot of the
    // database: a write-out run landing meanwhile (which erases the best block in its first batch) changes
    // neither. As GetBestBlock(), null where there is none.
    uint256 best_block;
    it->Seek(DB_BEST_BLOCK);
    uint8_t key;
    if (!it->Valid() || !it->GetKey(key) || key != DB_BEST_BLOCK || !it->GetValue(best_block)) best_block.SetNull();
    auto i = std::make_unique<CCoinsViewDBCursor>(it.release(), best_block);
    i->pcursor->Seek(DB_COIN);
    // Cache key of first record
    if (i->pcursor->Valid()) {
        CoinEntry entry(&i->keyTmp.second);
        i->pcursor->GetKey(entry);
        i->keyTmp.first = entry.key;
    } else {
        i->keyTmp.first = 0; // Make sure Valid() and GetKey() return false
    }
    return i;
}

bool CCoinsViewDBCursor::GetKey(COutPoint &key) const
{
    // Return cached key
    if (keyTmp.first == DB_COIN) {
        key = keyTmp.second;
        return true;
    }
    return false;
}

bool CCoinsViewDBCursor::GetValue(Coin &coin) const
{
    return pcursor->GetValue(coin);
}

bool CCoinsViewDBCursor::Valid() const
{
    return keyTmp.first == DB_COIN;
}

void CCoinsViewDBCursor::Next()
{
    pcursor->Next();
    CoinEntry entry(&keyTmp.second);
    if (!pcursor->Valid() || !pcursor->GetKey(entry)) {
        keyTmp.first = 0; // Invalidate cached key after last record so that Valid() and GetKey() return false
    } else {
        keyTmp.first = entry.key;
    }
}
