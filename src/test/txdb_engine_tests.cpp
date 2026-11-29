// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <coinsdb/engine.h>
#include <dbwrapper.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {
using Listed = std::vector<std::pair<COutPoint, Coin>>;

bool Same(const Coin& a, const Coin& b) { return a.fCoinBase == b.fCoinBase && a.nHeight == b.nHeight && a.out == b.out; }

struct TxdbEngineTest : BasicTestingSetup {
    Coin MakeCoin()
    {
        Coin coin;
        coin.out.nValue = m_rng.rand32();
        coin.out.scriptPubKey.assign(m_rng.randrange(40), 0x51);
        coin.nHeight = m_rng.randrange(4096);
        coin.fCoinBase = m_rng.randbool();
        return coin;
    }
    std::unique_ptr<CCoinsViewDB> InMemory(bool leveldb, uint64_t batch_write_bytes = DEFAULT_DB_CACHE_BATCH)
    {
        return std::make_unique<CCoinsViewDB>(DBParams{.path = "test", .cache_bytes = 1_MiB, .memory_only = true},
                                              CoinsViewOptions{.batch_write_bytes = batch_write_bytes, .leveldb = leveldb});
    }
    std::unique_ptr<CCoinsViewDB> OnDisk(const std::string& name, bool wipe = false, bool leveldb = false, uint64_t batch_write_bytes = DEFAULT_DB_CACHE_BATCH)
    {
        return std::make_unique<CCoinsViewDB>(DBParams{.path = m_args.GetDataDirBase() / fs::u8path(name), .cache_bytes = 1_MiB, .wipe_data = wipe},
                                              CoinsViewOptions{.batch_write_bytes = batch_write_bytes, .leveldb = leveldb});
    }
    //! The names in the directory that are files of a coins database of pages, and those that are not.
    std::pair<size_t, size_t> Files(const std::string& name)
    {
        std::pair<size_t, size_t> counts{0, 0};
        for (const auto& entry : fs::directory_iterator{m_args.GetDataDirBase() / fs::u8path(name)}) {
            ++(coinsdb::IsDatabaseFile(fs::PathToString(entry.path().filename())) ? counts.first : counts.second);
        }
        return counts;
    }
};

//! What the cursor hands out, in its order.
Listed Walk(const CCoinsViewDB& db, uint256& best_block)
{
    Listed listed;
    const auto cursor{db.Cursor()};
    best_block = cursor->GetBestBlock();
    for (; cursor->Valid(); cursor->Next()) {
        COutPoint outpoint;
        Coin coin;
        BOOST_REQUIRE(cursor->GetKey(outpoint));
        BOOST_REQUIRE(cursor->GetValue(coin));
        listed.emplace_back(outpoint, std::move(coin));
    }
    COutPoint outpoint;
    BOOST_CHECK(!cursor->GetKey(outpoint));
    return listed;
}

size_t Property(CCoinsViewDB& db, const std::string& name)
{
    return *Assert(ToIntegral<size_t>(*Assert(db.GetDBProperty(name))));
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(txdb_engine_tests, TxdbEngineTest)

// What is computed over the cursor (the hash of the set, a snapshot) depends on its order: the
// two kinds of database hand the same coins out in the same one, also the outputs of a
// transaction whose index takes three bytes and more in LevelDB's key.
BOOST_AUTO_TEST_CASE(cursor_as_leveldb)
{
    const auto engine{InMemory(/*leveldb=*/false)};
    const auto leveldb{InMemory(/*leveldb=*/true)};
    std::map<COutPoint, Coin> model;

    std::vector<Txid> txids;
    for (int i{0}; i < 300; ++i) txids.push_back(Txid::FromUint256(m_rng.rand256()));
    // Transactions with outputs on every side of the lengths of an index in the key.
    const std::vector<uint32_t> edges{0, 1, 127, 128, 129, 256, 16383, 16384, 16511, 16512, 16513, 20000,
                                      2113663, 2113664, 2113665, 0x0fffffff, 0x10000000, 0xfffffffe, 0xffffffff};
    const std::vector<Txid> wide{txids[7], txids[150], txids[299]};

    uint256 old_head;
    for (int run{0}; run < 4; ++run) {
        std::vector<CoinWrite> writes;
        std::map<COutPoint, std::optional<Coin>> changes;
        for (const Txid& txid : txids) {
            for (uint32_t n{0}; n < 3; ++n) {
                if (m_rng.randrange(3) == 0) changes[COutPoint{txid, n}] = m_rng.randrange(4) == 0 ? std::optional<Coin>{} : MakeCoin();
            }
        }
        for (const Txid& txid : wide) {
            for (const uint32_t n : edges) {
                if (run == 0 || m_rng.randrange(4) == 0) changes[COutPoint{txid, n}] = run > 0 && m_rng.randbool() ? std::optional<Coin>{} : MakeCoin();
            }
            for (int i{0}; i < 20; ++i) changes[COutPoint{txid, uint32_t(m_rng.rand32())}] = MakeCoin();
        }
        for (const auto& [outpoint, coin] : changes) {
            writes.push_back({outpoint, coin});
            if (coin) {
                model[outpoint] = *coin;
            } else {
                model.erase(outpoint);
            }
        }
        std::shuffle(writes.begin(), writes.end(), m_rng);
        const uint256 new_head{m_rng.rand256()};
        engine->WriteRun(writes, new_head, old_head, /*final=*/true);
        leveldb->WriteRun(writes, new_head, old_head, /*final=*/true);
        old_head = new_head;

        uint256 engine_best, leveldb_best;
        const Listed from_engine{Walk(*engine, engine_best)};
        const Listed from_leveldb{Walk(*leveldb, leveldb_best)};
        BOOST_CHECK(engine_best == new_head);
        BOOST_CHECK(leveldb_best == new_head);
        BOOST_REQUIRE_EQUAL(from_engine.size(), model.size());
        BOOST_REQUIRE_EQUAL(from_leveldb.size(), model.size());
        for (size_t i{0}; i < from_engine.size(); ++i) {
            BOOST_REQUIRE(from_engine[i].first == from_leveldb[i].first);
            BOOST_REQUIRE(Same(from_engine[i].second, from_leveldb[i].second));
            BOOST_REQUIRE(Same(from_engine[i].second, model.at(from_engine[i].first)));
        }
        if (run == 0) {
            // The order is not that of the indexes: the first index of three bytes is ahead of 256.
            const auto place{[&](uint32_t n) {
                return std::ranges::find(from_engine, COutPoint{wide[0], n}, &Listed::value_type::first) - from_engine.begin();
            }};
            BOOST_CHECK_LT(place(128), place(16512));
            BOOST_CHECK_LT(place(16512), place(256));
        }
    }
    for (const auto& [outpoint, coin] : model) {
        BOOST_CHECK(engine->HaveCoin(outpoint));
        BOOST_CHECK(Same(*Assert(engine->GetCoin(outpoint)), coin));
    }
}

// A run is on disk when it has ended, as a whole, with the heads its last call names.
BOOST_AUTO_TEST_CASE(run_on_disk_at_its_end)
{
    const std::string name{"txdb_engine_run"};
    const uint256 a{m_rng.rand256()}, b{m_rng.rand256()};
    const std::vector<COutPoint> outpoints{COutPoint{Txid::FromUint256(m_rng.rand256()), 0}, COutPoint{Txid::FromUint256(m_rng.rand256()), 1},
                                           COutPoint{Txid::FromUint256(m_rng.rand256()), 2}, COutPoint{Txid::FromUint256(m_rng.rand256()), 3}};
    const Coin coin{MakeCoin()};
    uint256 best_block;

    auto db{OnDisk(name, /*wipe=*/true)};
    BOOST_CHECK(db->GetBestBlock().IsNull());
    BOOST_CHECK(db->GetHeadBlocks().empty());
    BOOST_CHECK(!db->NeedsUpgrade());
    db->WriteRun({{outpoints[0], coin}}, a, uint256{}, /*final=*/true);
    BOOST_CHECK(db->GetBestBlock() == a);
    BOOST_CHECK(db->GetHeadBlocks().empty());

    // A call that leaves the run open: the coin is read, and the database is at no block.
    db->WriteRun({{outpoints[1], coin}}, b, a, /*final=*/false);
    BOOST_CHECK(db->HaveCoin(outpoints[1]));
    BOOST_CHECK(db->GetBestBlock().IsNull());
    BOOST_CHECK((db->GetHeadBlocks() == std::vector<uint256>{b, a}));
    BOOST_CHECK_EQUAL(Walk(*db, best_block).size(), 2U);
    BOOST_CHECK(best_block.IsNull());
    // The process ends there: the database is at the run before.
    db.reset();
    db = OnDisk(name);
    BOOST_CHECK(db->GetBestBlock() == a);
    BOOST_CHECK(db->GetHeadBlocks().empty());
    BOOST_CHECK(db->HaveCoin(outpoints[0]));
    BOOST_CHECK(!db->HaveCoin(outpoints[1]));

    // The run ended between the two blocks.
    db->WriteRun({{outpoints[1], coin}}, b, a, /*final=*/false);
    db->WriteRun({}, b, a, /*final=*/false);
    for (int reopened{0}; reopened < 2; ++reopened) {
        BOOST_CHECK(db->GetBestBlock().IsNull());
        BOOST_CHECK((db->GetHeadBlocks() == std::vector<uint256>{b, a}));
        BOOST_CHECK(db->HaveCoin(outpoints[1]));
        BOOST_CHECK_EQUAL(Walk(*db, best_block).size(), 2U);
        BOOST_CHECK(best_block.IsNull());
        db.reset();
        db = OnDisk(name);
    }

    // The run that reaches the block.
    db->WriteRun({{outpoints[2], coin}, {outpoints[0], std::nullopt}}, b, a, /*final=*/true);
    // Coins beside the runs: the heads stay.
    db->WriteCoins({{outpoints[3], coin}, {outpoints[1], std::nullopt}});
    db->WriteCoins({});
    for (int reopened{0}; reopened < 2; ++reopened) {
        BOOST_CHECK(db->GetBestBlock() == b);
        BOOST_CHECK(db->GetHeadBlocks().empty());
        BOOST_CHECK(!db->HaveCoin(outpoints[0]));
        BOOST_CHECK(!db->HaveCoin(outpoints[1]));
        BOOST_CHECK(Same(*Assert(db->GetCoin(outpoints[2])), coin));
        BOOST_CHECK(Same(*Assert(db->GetCoin(outpoints[3])), coin));
        BOOST_CHECK_EQUAL(Walk(*db, best_block).size(), 2U);
        BOOST_CHECK(best_block == b);
        BOOST_CHECK_GT(db->EstimateSize(), 0U);
        db.reset();
        db = OnDisk(name);
    }

    db.reset();
    db = OnDisk(name, /*wipe=*/true);
    BOOST_CHECK(db->GetBestBlock().IsNull());
    BOOST_CHECK(Walk(*db, best_block).empty());
}

// A cache written to the database in several calls of one run.
BOOST_AUTO_TEST_CASE(batch_write_in_calls)
{
    const auto db{InMemory(/*leveldb=*/false, /*batch_write_bytes=*/2000)};
    CCoinsViewCache cache{db.get()};
    std::map<COutPoint, Coin> model;
    for (int i{0}; i < 500; ++i) {
        const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), uint32_t(m_rng.randrange(8))};
        model[outpoint] = MakeCoin();
        model[outpoint].out.scriptPubKey.assign(25, 0x51); // spendable, which the cache asks of a coin it adds
        cache.AddCoin(outpoint, Coin{model[outpoint]}, /*possible_overwrite=*/false);
    }
    const uint256 a{m_rng.rand256()}, b{m_rng.rand256()};
    cache.SetBestBlock(a);
    const size_t calls_before{Property(*db, "coinsdb.write-calls")};
    cache.Flush();
    BOOST_CHECK_GT(Property(*db, "coinsdb.write-calls"), calls_before + 5);
    BOOST_CHECK(db->GetBestBlock() == a);
    BOOST_CHECK(db->GetHeadBlocks().empty());

    size_t spent{0};
    for (auto it{model.begin()}; it != model.end();) {
        if (m_rng.randbool()) {
            BOOST_CHECK(cache.SpendCoin(it->first));
            it = model.erase(it);
            ++spent;
        } else {
            ++it;
        }
    }
    BOOST_CHECK_GT(spent, 0U);
    cache.SetBestBlock(b);
    cache.Sync();
    BOOST_CHECK(db->GetBestBlock() == b);

    uint256 best_block;
    const Listed listed{Walk(*db, best_block)};
    BOOST_CHECK(best_block == b);
    BOOST_REQUIRE_EQUAL(listed.size(), model.size());
    for (const auto& [outpoint, coin] : listed) BOOST_CHECK(Same(coin, model.at(outpoint)));
    BOOST_CHECK(db->GetDBProperty("coinsdb.stats").has_value());
    BOOST_CHECK(!db->GetDBProperty("leveldb.stats").has_value());
    WITH_LOCK(::cs_main, return db->CompactFullAsync()).wait();
    for (const auto& [outpoint, coin] : model) BOOST_CHECK(Same(*Assert(db->GetCoin(outpoint)), coin));
}

// The count of delta files the database merges them down to goes by the file descriptors it may
// count on, between a least and a most.
BOOST_AUTO_TEST_CASE(delta_files_by_the_descriptors)
{
    const auto ceiling{[&](int max_files) {
        CCoinsViewDB db{DBParams{.path = "test", .cache_bytes = 1_MiB, .memory_only = true}, CoinsViewOptions{.leveldb = false, .max_files = max_files}};
        return Property(db, "coinsdb.file-ceiling");
    }};
    BOOST_CHECK_EQUAL(Property(*InMemory(/*leveldb=*/false), "coinsdb.file-ceiling"), 512U);
    BOOST_CHECK_EQUAL(ceiling(COINSDB_WANTED_FDS), 512U);
    BOOST_CHECK_EQUAL(ceiling(100000), 512U);
    BOOST_CHECK_EQUAL(ceiling(COINSDB_WANTED_FDS - 100), 412U);
    BOOST_CHECK_EQUAL(ceiling(272), 16U);
    BOOST_CHECK_EQUAL(ceiling(0), 16U);
}

// A LevelDB coins database in the directory is taken over when the database is opened: its coins,
// in several write calls of one run, and the block it is at. Its files are gone then.
BOOST_AUTO_TEST_CASE(leveldb_taken_over)
{
    const std::string name{"txdb_engine_take_over"};
    const fs::path dir{m_args.GetDataDirBase() / fs::u8path(name)};
    std::vector<CoinWrite> writes;
    for (int i{0}; i < 2000; ++i) writes.push_back({COutPoint{Txid::FromUint256(m_rng.rand256()), uint32_t(m_rng.randrange(8))}, MakeCoin()});
    const COutPoint later{Txid::FromUint256(m_rng.rand256()), 0};
    const uint256 a{m_rng.rand256()}, b{m_rng.rand256()};
    uint256 best_block;

    for (const bool between : {false, true}) {
        Listed before;
        {
            const auto leveldb{OnDisk(name, /*wipe=*/true, /*leveldb=*/true)};
            leveldb->WriteRun(writes, a, uint256{}, /*final=*/true);
            // A run that did not reach its block: LevelDB is between the two.
            if (between) leveldb->WriteRun({{later, MakeCoin()}}, b, a, /*final=*/false);
            before = Walk(*leveldb, best_block);
            BOOST_CHECK(best_block == (between ? uint256{} : a));
        }
        BOOST_CHECK(fs::exists(dir / "CURRENT"));
        BOOST_CHECK_EQUAL(Files(name).first, 0U);

        auto db{OnDisk(name, /*wipe=*/false, /*leveldb=*/false, /*batch_write_bytes=*/2000)};
        BOOST_CHECK_GT(Property(*db, "coinsdb.write-calls"), 5U);
        for (int reopened{0}; reopened < 2; ++reopened) {
            BOOST_CHECK_EQUAL(Files(name).second, 0U);
            BOOST_CHECK(!db->NeedsUpgrade());
            BOOST_CHECK(db->GetBestBlock() == (between ? uint256{} : a));
            BOOST_CHECK((db->GetHeadBlocks() == (between ? std::vector<uint256>{b, a} : std::vector<uint256>{})));
            BOOST_CHECK_EQUAL(db->HaveCoin(later), between);
            const Listed after{Walk(*db, best_block)};
            BOOST_CHECK(best_block == (between ? uint256{} : a));
            BOOST_REQUIRE_EQUAL(after.size(), before.size());
            for (size_t i{0}; i < after.size(); ++i) {
                BOOST_REQUIRE(after[i].first == before[i].first);
                BOOST_REQUIRE(Same(after[i].second, before[i].second));
            }
            db.reset();
            db = OnDisk(name);
        }
    }
}

// The files of a LevelDB database beside coins the database holds are what a take-over left
// behind, and go. LevelDB does not open beside the database, and removes it where it is to wipe;
// the database wipes LevelDB's files with its own.
BOOST_AUTO_TEST_CASE(one_database_in_the_directory)
{
    const std::string name{"txdb_engine_one"}, other{"txdb_engine_other"};
    const fs::path dir{m_args.GetDataDirBase() / fs::u8path(name)};
    const COutPoint here{Txid::FromUint256(m_rng.rand256()), 0}, there{Txid::FromUint256(m_rng.rand256()), 1};
    const Coin coin{MakeCoin()};
    const uint256 a{m_rng.rand256()}, b{m_rng.rand256()};

    auto db{OnDisk(name, /*wipe=*/true)};
    db->WriteRun({{here, coin}}, a, uint256{}, /*final=*/true);
    db.reset();
    OnDisk(other, /*wipe=*/true, /*leveldb=*/true)->WriteRun({{there, coin}}, b, uint256{}, /*final=*/true);
    for (const auto& entry : fs::directory_iterator{m_args.GetDataDirBase() / fs::u8path(other)}) {
        fs::copy_file(entry.path(), dir / fs::path{entry.path().filename()}, fs::copy_options::none);
    }
    BOOST_CHECK(fs::exists(dir / "CURRENT"));

    BOOST_CHECK_THROW(OnDisk(name, /*wipe=*/false, /*leveldb=*/true), dbwrapper_error);
    BOOST_CHECK(fs::exists(dir / "CURRENT"));
    BOOST_CHECK_GT(Files(name).first, 0U);

    db = OnDisk(name);
    BOOST_CHECK_EQUAL(Files(name).second, 0U);
    BOOST_CHECK(db->GetBestBlock() == a);
    BOOST_CHECK(db->HaveCoin(here));
    BOOST_CHECK(!db->HaveCoin(there));
    db.reset();

    BOOST_CHECK_THROW(OnDisk(name, /*wipe=*/false, /*leveldb=*/true), dbwrapper_error);
    db = OnDisk(name, /*wipe=*/true, /*leveldb=*/true);
    BOOST_CHECK_EQUAL(Files(name).first, 0U);
    BOOST_CHECK(db->GetBestBlock().IsNull());
    db->WriteRun({{there, coin}}, b, uint256{}, /*final=*/true);
    db.reset();

    db = OnDisk(name, /*wipe=*/true);
    BOOST_CHECK_EQUAL(Files(name).second, 0U);
    BOOST_CHECK(db->GetBestBlock().IsNull());
    BOOST_CHECK(!db->HaveCoin(there));
    db->WriteRun({{here, coin}}, a, uint256{}, /*final=*/true);
    db.reset();

    // Either kind of database is removed with its directory.
    BOOST_CHECK(DestroyCoinsDB(dir));
    BOOST_CHECK(!fs::exists(dir));
    BOOST_CHECK(DestroyCoinsDB(m_args.GetDataDirBase() / fs::u8path(other)));
    BOOST_CHECK(!fs::exists(m_args.GetDataDirBase() / fs::u8path(other)));
    BOOST_CHECK(DestroyCoinsDB(dir));
}

// A LevelDB database of the format before per-output coins is left as it is, for the node to refuse.
BOOST_AUTO_TEST_CASE(old_leveldb_left_alone)
{
    const std::string name{"txdb_engine_old"};
    const fs::path dir{m_args.GetDataDirBase() / fs::u8path(name)};
    {
        CDBWrapper old{DBParams{.path = dir, .cache_bytes = 1_MiB, .wipe_data = true}};
        old.Write(std::pair{uint8_t{'c'}, m_rng.rand256()}, uint8_t{0});
    }
    for (int opened{0}; opened < 2; ++opened) {
        const auto db{OnDisk(name)};
        BOOST_CHECK(db->NeedsUpgrade());
        BOOST_CHECK(fs::exists(dir / "CURRENT"));
    }
    const auto db{OnDisk(name, /*wipe=*/true)};
    BOOST_CHECK(!db->NeedsUpgrade());
    BOOST_CHECK_EQUAL(Files(name).second, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
