// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txdb_backend.h>

#include <coins.h>
#include <coinsdb/engine.h>
#include <coinsdb/files.h>
#include <coinsdb/files_memory.h>
#include <coinsdb/files_node.h>
#include <coinsdb/format.h>
#include <coinsdb/set.h>
#include <dbwrapper.h>
#include <logging/timer.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <txdb.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/log.h>
#include <util/string.h>
#include <util/threadpool.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {
// Threshold for warning when writing this many dirty cache entries to disk.
constexpr size_t WARN_FLUSH_COINS_COUNT{10'000'000};
//! The first output index whose bytes in a key of LevelDB's are three: from here on the order of
//! those keys is not the order of the indexes (IndexOrder()).
constexpr uint32_t FIRST_LONG_INDEX{16512};
//! The counts the database merges its delta files down to: with every descriptor it has a use for
//! (COINSDB_WANTED_FDS), and with too few to go by.
constexpr int MAX_FILE_CEILING{512};
constexpr int MIN_FILE_CEILING{16};
//! The batches (CoinsViewOptions::batch_write_bytes) of coins that one write call brings over from
//! a LevelDB database: 128 MiB as the batches are, and a file of about that for each call.
constexpr size_t TAKE_OVER_CALL_BATCHES{4};

coinsdb::Key KeyOf(const COutPoint& outpoint) { return {.txid = outpoint.hash.ToUint256(), .n = outpoint.n}; }

/**
 * Where an output index stands among those of its transaction in a LevelDB coins database, whose
 * keys end with the index as a VARINT and are ordered by their bytes: these are the bytes, the
 * first the most significant. None of them is the start of another's, so their order as numbers is
 * that of the keys.
 */
uint64_t IndexOrder(uint32_t n)
{
    uint64_t bytes{n & 0x7F};
    int count{1};
    while (n > 0x7F) {
        n = (n >> 7) - 1;
        bytes |= uint64_t{(n & 0x7F) | 0x80} << (8 * count);
        ++count;
    }
    return bytes << (8 * (8 - count));
}

//! The changes of one write call and the bytes of their coins.
struct Batch {
    std::vector<coinsdb::Change> changes;
    DataStream values;

    //! `coin` null: the outpoint goes.
    void Add(const COutPoint& outpoint, const Coin* coin)
    {
        coinsdb::Change& change{changes.emplace_back()};
        change.key = KeyOf(outpoint);
        if (!coin) return;
        change.offset = values.size();
        values << *coin;
        change.size = values.size() - change.offset;
    }
    coinsdb::Bytes Values() const { return {values.data(), values.size()}; }
    //! About the bytes a batch of LevelDB's is with these changes.
    size_t Size() const { return values.size() + changes.size() * (1 + uint256::size() + 2); }
    void Clear()
    {
        changes.clear();
        values.clear();
    }
};

//! The merges of the database as tasks of a pool.
class PoolRunner final : public coinsdb::Runner
{
    ThreadPool& m_pool;

public:
    explicit PoolRunner(ThreadPool& pool) : m_pool{pool} {}
    void Run(std::function<void()> task) override
    {
        // The pool runs from before the database is opened until after it is closed.
        const auto submitted{m_pool.Submit(std::move(task))};
        Assert(submitted.has_value());
    }
};

/**
 * Every coin of a set in the order a LevelDB coins database hands them out, so that what is
 * computed over the cursor (the hash of the set, a snapshot) does not tell the two apart: by
 * transaction id, and the outputs of a transaction by the bytes of their index in LevelDB's key.
 * The set has them by index, which is the same order up to the 16512th output; a transaction's
 * outputs are read ahead and put in order where it has later ones.
 */
class EngineCursor final : public CCoinsViewCursor
{
    struct Output {
        uint32_t n{0};
        std::vector<std::byte> value;
    };
    coinsdb::SetCursor m_cursor;
    uint256 m_txid;
    //! The outputs of m_txid as they are handed out: the first m_count, from m_at on.
    std::vector<Output> m_outputs;
    size_t m_count{0};
    size_t m_at{0};
    //! The coin behind those: the first of the next transaction.
    bool m_ahead{false};
    coinsdb::Key m_ahead_key;
    std::vector<std::byte> m_ahead_value;

    bool ReadAhead()
    {
        coinsdb::Bytes value;
        m_ahead = m_cursor.Next(m_ahead_key, value);
        if (m_ahead) m_ahead_value.assign(value.begin(), value.end());
        return m_ahead;
    }
    //! Take the outputs of the transaction read ahead.
    void Fill()
    {
        m_count = 0;
        m_at = 0;
        if (!m_ahead) return;
        m_txid = m_ahead_key.txid;
        do {
            if (m_count == m_outputs.size()) m_outputs.emplace_back();
            Output& output{m_outputs[m_count++]};
            output.n = m_ahead_key.n;
            output.value.swap(m_ahead_value);
        } while (ReadAhead() && m_ahead_key.txid == m_txid);
        if (m_outputs[m_count - 1].n >= FIRST_LONG_INDEX) {
            std::sort(m_outputs.begin(), m_outputs.begin() + m_count, [](const Output& a, const Output& b) { return IndexOrder(a.n) < IndexOrder(b.n); });
        }
    }

public:
    EngineCursor(std::shared_ptr<const coinsdb::FileSet> set, const uint256& best_block)
        : CCoinsViewCursor{best_block}, m_cursor{std::move(set)}
    {
        ReadAhead();
        Fill();
    }

    bool GetKey(COutPoint& key) const override
    {
        if (!Valid()) return false;
        key = COutPoint{Txid::FromUint256(m_txid), m_outputs[m_at].n};
        return true;
    }
    bool GetValue(Coin& coin) const override
    {
        if (!Valid()) return false;
        try {
            SpanReader{m_outputs[m_at].value} >> coin;
        } catch (const std::ios_base::failure&) {
            return false;
        }
        return true;
    }
    bool Valid() const override { return m_at < m_count; }
    void Next() override
    {
        if (Valid() && ++m_at == m_count) Fill();
    }
};

std::unique_ptr<coinsdb::Files> MakeFiles(const DBParams& params)
{
    if (params.memory_only) return std::make_unique<coinsdb::MemoryFiles>();
    return std::make_unique<coinsdb::NodeFiles>(params.path);
}

//! Whether a file of this name is one LevelDB keeps in the directory of a database.
bool IsLevelDbFile(const std::string& name)
{
    return name == "CURRENT" || name == "LOCK" || name == "LOG" || name == "LOG.old" || name.starts_with("MANIFEST-") ||
           name.ends_with(".ldb") || name.ends_with(".log") || name.ends_with(".sst") || name.ends_with(".dbtmp");
}

/**
 * The coins in a coins database of pages (coinsdb::Engine), whose files are in the directory of
 * the parameters, or in memory. A coin is a key of (transaction id, output index) with the bytes
 * LevelDB has as its value.
 *
 * A run (WriteRun()) is on disk as a whole or not at all: its calls write files the database
 * reads from at once and lists when the run ends, so a process that dies inside a run finds the
 * database at the run before, where LevelDB has part of the run and the pair of heads.
 */
class EngineCoins final : public CoinsDbBackend
{
    const CoinsViewOptions m_options;
    const std::unique_ptr<coinsdb::Files> m_files;
    //! The threads of the merges.
    ThreadPool m_pool{"coinsdb"};
    PoolRunner m_runner{m_pool};
    //! Guards m_open_run.
    mutable Mutex m_run_mutex;
    //! The heads (new, old) of a run whose calls so far did not end it. The database on disk is
    //! not there yet; the coins that are read are.
    std::optional<std::pair<uint256, uint256>> m_open_run GUARDED_BY(m_run_mutex);
    //! The count of delta files the database merges them down to.
    uint32_t m_file_ceiling{0};
    //! The directory holds a LevelDB database of a format before the one that is taken over.
    bool m_needs_upgrade{false};
    //! Closed before the pool stops.
    std::unique_ptr<coinsdb::Engine> m_engine;

    void SimulateCrash() const
    {
        if (!m_options.simulate_crash_ratio) return;
        // Several threads may be writing runs at once.
        thread_local FastRandomContext rng;
        if (rng.randrange(m_options.simulate_crash_ratio) == 0) {
            LogError("Simulating a crash. Goodbye.");
            _Exit(0);
        }
    }

    /**
     * What a LevelDB database in the directory holds becomes what this one holds, and the files
     * of that one go.
     *
     * The coins come over as one run, which is on disk as a whole or not at all, and LevelDB's
     * files are removed after it: a process that dies before the run has ended finds this
     * database empty and LevelDB's whole, and starts over; one that dies after it finds coins
     * here, and what is left of LevelDB is removed as what it is. The database is where LevelDB
     * was, at its best block or between its two heads. The coins are in delta files then, which
     * the merges that are asked for bring into the base files while the database is in use.
     */
    void TakeOverLevelDb(const DBParams& db_params);
    //! The coins of the LevelDB database, as the calls of one run. Returns their count.
    uint64_t CopyCoins(CoinsDbBackend& leveldb);

public:
    EngineCoins(const DBParams& db_params, const CoinsViewOptions& options);

    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override;
    bool HaveCoin(const COutPoint& outpoint) const override;
    uint256 GetBestBlock() const override EXCLUSIVE_LOCKS_REQUIRED(!m_run_mutex);
    std::vector<uint256> GetHeadBlocks() const override EXCLUSIVE_LOCKS_REQUIRED(!m_run_mutex);
    void BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) override EXCLUSIVE_LOCKS_REQUIRED(!m_run_mutex);
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override EXCLUSIVE_LOCKS_REQUIRED(!m_run_mutex);
    void WriteCoins(const std::vector<CoinWrite>& writes) override;
    std::unique_ptr<CCoinsViewCursor> Cursor() const override;
    bool NeedsUpgrade() override { return m_needs_upgrade; }
    size_t EstimateSize() const override;
    void CompactFull() override { m_engine->RequestFullMerge(); }
    std::optional<std::string> GetProperty(const std::string& property) override;
    std::optional<std::pair<uint64_t, uint64_t>> ShardSalt() const override
    {
        const coinsdb::Salt salt{m_engine->Params().salt};
        return std::pair{salt.k0, salt.k1};
    }
    uint32_t ShardParts() const override { return coinsdb::PARTITIONS; }
    uint32_t RunCalls() const override { return COINSDB_RUN_CALLS; }
};

EngineCoins::EngineCoins(const DBParams& db_params, const CoinsViewOptions& options)
    : m_options{options}, m_files{MakeFiles(db_params)}
{
    if (!db_params.memory_only) {
        if (db_params.wipe_data) {
            LogInfo("Wiping the coins database in %s", fs::PathToString(db_params.path));
            // The files of either kind of database. LevelDB removes a directory it leaves empty.
            if (!DestroyCoinsDB(db_params.path)) throw coinsdb::FileError{strprintf("cannot remove the coins database in %s", fs::PathToString(db_params.path))};
            fs::create_directories(db_params.path);
            m_files->SyncDirectory();
        }
        LogInfo("Opening the coins database in %s", fs::PathToString(db_params.path));
    }
    coinsdb::Options engine_options;
    engine_options.runner = &m_runner;
    // What the descriptors leave beside the base files, the files of a run and those of merges.
    engine_options.file_ceiling = std::clamp(options.max_files - (COINSDB_WANTED_FDS - MAX_FILE_CEILING), MIN_FILE_CEILING, MAX_FILE_CEILING);
    m_file_ceiling = engine_options.file_ceiling;
    // As with LevelDB's values: plain where the caller wants them so.
    if (!db_params.obfuscate) engine_options.obfuscation = std::array<std::byte, Obfuscation::KEY_SIZE>{};
    m_pool.Start(engine_options.merge_tasks);
    m_engine = std::make_unique<coinsdb::Engine>(*m_files, engine_options);
    const coinsdb::Stats stats{m_engine->GetStats()};
    LogInfo("Opened the coins database: generation %u, %u base files of %.1f MiB, %u delta files of %.1f MiB, merged down to %u",
            stats.generation, stats.base_files, stats.base_bytes / double(1_MiB), stats.delta_files, stats.delta_bytes / double(1_MiB),
            engine_options.file_ceiling);
    if (!db_params.memory_only) TakeOverLevelDb(db_params);
    if (db_params.options.force_compact) m_engine->RequestFullMerge();
}

void EngineCoins::TakeOverLevelDb(const DBParams& db_params)
{
    const std::vector<std::string> names{m_files->List()};
    if (std::ranges::none_of(names, IsLevelDbFile)) return;
    const std::string path{fs::PathToString(db_params.path)};

    const coinsdb::Stats stats{m_engine->GetStats()};
    const bool empty{m_engine->BestBlock().IsNull() && m_engine->HeadBlocks().empty() && stats.base_files + stats.delta_files == 0};
    // Without the file that names its manifest there is no LevelDB database, only files of one.
    if (empty && std::ranges::find(names, "CURRENT") != names.end()) {
        DBParams leveldb_params{db_params};
        leveldb_params.wipe_data = false;
        leveldb_params.options.force_compact = false;
        const std::unique_ptr<CoinsDbBackend> leveldb{MakeLevelDbCoins(leveldb_params, m_options)};
        if (leveldb->NeedsUpgrade()) {
            // Left as it is, for the node to refuse (CCoinsViewDB::NeedsUpgrade()).
            m_needs_upgrade = true;
            return;
        }
        LogInfo("Taking over the coins of the LevelDB database in %s", path);
        const uint64_t coins{CopyCoins(*leveldb)};
        LogInfo("Took over %u coins of the LevelDB database in %s", coins, path);
        if (coins > 0) m_engine->RequestFullMerge();
    }
    LogInfo("Removing the files of the LevelDB database in %s", path);
    if (!DestroyDB(path)) LogWarning("Cannot remove the files of the LevelDB database in %s", path);
    // LevelDB removes a directory it leaves empty.
    fs::create_directories(db_params.path);
    m_files->SyncDirectory();
}

uint64_t EngineCoins::CopyCoins(CoinsDbBackend& leveldb)
{
    const std::vector<uint256> heads{leveldb.GetHeadBlocks()};
    const std::unique_ptr<CCoinsViewCursor> cursor{leveldb.Cursor()};
    const uint256 best_block{cursor->GetBestBlock()};
    //! The run's heads: to the best block, or the pair LevelDB is between.
    const bool final{!best_block.IsNull()};
    if (!final && heads.size() != 2) {
        if (cursor->Valid()) throw coinsdb::Corruption{"the LevelDB coins database has coins and is at no block"};
        return 0;
    }
    const uint256 new_head{final ? best_block : heads[0]};
    const uint256 old_head{final ? uint256{} : heads[1]};

    uint64_t coins{0};
    Batch batch;
    for (; cursor->Valid(); cursor->Next()) {
        COutPoint outpoint;
        Coin coin;
        if (!cursor->GetKey(outpoint) || !cursor->GetValue(coin)) throw coinsdb::Corruption{"the LevelDB coins database has a coin that cannot be read"};
        batch.Add(outpoint, &coin);
        ++coins;
        if (batch.Size() < TAKE_OVER_CALL_BATCHES * m_options.batch_write_bytes) continue;
        m_engine->WriteRun(batch.changes, batch.Values(), new_head, old_head, /*final=*/false);
        batch.Clear();
        LogInfo("Took over %u coins so far", coins);
    }
    if (!batch.changes.empty()) m_engine->WriteRun(batch.changes, batch.Values(), new_head, old_head, /*final=*/false);
    // The call that ends the run.
    m_engine->WriteRun({}, {}, new_head, old_head, final);
    return coins;
}

std::optional<Coin> EngineCoins::GetCoin(const COutPoint& outpoint) const
{
    thread_local std::vector<std::byte> value;
    if (!m_engine->Get(KeyOf(outpoint), value)) return std::nullopt;
    Coin coin;
    try {
        SpanReader{value} >> coin;
    } catch (const std::ios_base::failure& e) {
        // An error of the database, so that CCoinsViewErrorCatcher triggers a clean shutdown.
        throw coinsdb::Corruption{strprintf("Coin deserialization failure: %s", e.what())};
    }
    // The database never holds spent coins.
    Assert(!coin.IsSpent());
    return coin;
}

bool EngineCoins::HaveCoin(const COutPoint& outpoint) const
{
    thread_local std::vector<std::byte> value;
    return m_engine->Get(KeyOf(outpoint), value);
}

uint256 EngineCoins::GetBestBlock() const
{
    if (WITH_LOCK(m_run_mutex, return m_open_run.has_value())) return uint256{};
    return m_engine->BestBlock();
}

std::vector<uint256> EngineCoins::GetHeadBlocks() const
{
    {
        LOCK(m_run_mutex);
        if (m_open_run) return {m_open_run->first, m_open_run->second};
    }
    return m_engine->HeadBlocks();
}

void EngineCoins::BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash)
{
    const size_t dirty_count{cursor.GetDirtyCount()};
    assert(!block_hash.IsNull());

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

    // One run, which the last call ends: on disk the database goes from old_tip to block_hash at once.
    Batch batch;
    size_t count{0};
    for (auto it{cursor.Begin()}; it != cursor.End();) {
        if (it->second.IsDirty()) batch.Add(it->first, it->second.coin.IsSpent() ? nullptr : &it->second.coin);
        count++;
        it = cursor.NextAndMaybeErase(*it);
        if (batch.Size() > m_options.batch_write_bytes) {
            LogDebug(BCLog::COINDB, "Writing partial batch of %.2f MiB\n", batch.Size() / double(1_MiB));
            WITH_LOCK(m_run_mutex, m_open_run.emplace(block_hash, old_tip));
            m_engine->WriteRun(batch.changes, batch.Values(), block_hash, old_tip, /*final=*/false);
            batch.Clear();
            SimulateCrash();
        }
    }
    LogDebug(BCLog::COINDB, "Writing final batch of %.2f MiB\n", batch.Size() / double(1_MiB));
    m_engine->WriteRun(batch.changes, batch.Values(), block_hash, old_tip, /*final=*/true);
    WITH_LOCK(m_run_mutex, m_open_run.reset());
    LogDebug(BCLog::COINDB, "Committed %u changed transaction outputs (out of %u) to coin database...", (unsigned int)dirty_count, (unsigned int)count);
}

void EngineCoins::WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final)
{
    assert(!new_head.IsNull());
    Batch batch;
    batch.changes.reserve(writes.size());
    size_t erased{0};
    for (const CoinWrite& write : writes) {
        batch.Add(write.outpoint, write.coin ? &*write.coin : nullptr);
        erased += !write.coin;
    }
    // The call ends the run if it is final or brings no changes (coinsdb::Engine::WriteRun()).
    const bool ends{final || writes.empty()};
    if (!ends) WITH_LOCK(m_run_mutex, m_open_run.emplace(new_head, old_head));
    LogDebug(BCLog::COINDB, "Writing %s run batch of %.2f MiB", final ? "final" : ends ? "closing" : "open", batch.Size() / double(1_MiB));
    m_engine->WriteRun(batch.changes, batch.Values(), new_head, old_head, final);
    if (ends) WITH_LOCK(m_run_mutex, m_open_run.reset());
    LogDebug(BCLog::COINDB, "Committed a run of %u changed transaction outputs (%u erased) to coin database, heads %s -> %s%s",
             (unsigned int)writes.size(), (unsigned int)erased, old_head.ToString(), new_head.ToString(), final ? ", final" : "");
    // A caller that streams a run hands it over a batch at a time, each about the batch size. The end
    // of such a call is a place to be interrupted: the run is then lost as a whole.
    if (!ends && batch.Size() > m_options.batch_write_bytes / 2) SimulateCrash();
}

void EngineCoins::WriteCoins(const std::vector<CoinWrite>& writes)
{
    if (writes.empty()) return;
    Batch batch;
    batch.changes.reserve(writes.size());
    for (const CoinWrite& write : writes) batch.Add(write.outpoint, write.coin ? &*write.coin : nullptr);
    LogDebug(BCLog::COINDB, "Writing %u coins outside a run (%.2f MiB)", (unsigned int)writes.size(), batch.Size() / double(1_MiB));
    m_engine->WriteCoins(batch.changes, batch.Values());
}

std::unique_ptr<CCoinsViewCursor> EngineCoins::Cursor() const
{
    // The best block and the coins come from one set. With the coins of a run that has not ended
    // among them they are at no block, as while LevelDB is between two heads.
    auto set{m_engine->Set()};
    const uint256 best_block{set->open_run ? uint256{} : set->best_block};
    return std::make_unique<EngineCursor>(std::move(set), best_block);
}

size_t EngineCoins::EstimateSize() const
{
    const coinsdb::Stats stats{m_engine->GetStats()};
    return stats.base_bytes + stats.delta_bytes;
}

std::optional<std::string> EngineCoins::GetProperty(const std::string& property)
{
    const coinsdb::Stats stats{m_engine->GetStats()};
    if (property == "coinsdb.memory") return util::ToString(stats.memory);
    if (property == "coinsdb.base-files") return util::ToString(stats.base_files);
    if (property == "coinsdb.delta-files") return util::ToString(stats.delta_files);
    if (property == "coinsdb.merges") return util::ToString(stats.merges);
    if (property == "coinsdb.file-ceiling") return util::ToString(m_file_ceiling);
    if (property == "coinsdb.write-calls") return util::ToString(stats.write_calls);
    if (property == "coinsdb.stats") {
        return strprintf("generation %u, base %u files %u bytes, delta %u files %u bytes (%u unlisted, %u listed bytes), memory %u, "
                         "lookups %u (found %u, pages %u, filters %u, passes %u, blobs %u), write calls %u (records %u, bytes %u, publishes %u), "
                         "merges %u (to a base %u, read %u, written %u), files removed %u, waits %u (%u us)",
                         stats.generation, stats.base_files, stats.base_bytes, stats.delta_files, stats.delta_bytes, stats.unlisted_files,
                         stats.listed_delta_bytes, stats.memory, stats.lookups, stats.found, stats.pages_read, stats.filters_asked,
                         stats.filter_passes, stats.blobs_read, stats.write_calls, stats.records_written, stats.bytes_written, stats.publishes,
                         stats.merges, stats.base_merges, stats.merge_bytes_read, stats.merge_bytes_written, stats.files_removed, stats.waits,
                         stats.waited_micros);
    }
    return std::nullopt;
}
} // namespace

std::unique_ptr<CoinsDbBackend> MakeEngineCoins(const DBParams& db_params, const CoinsViewOptions& options)
{
    return std::make_unique<EngineCoins>(db_params, options);
}
