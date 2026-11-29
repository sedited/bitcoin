// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <coins.h>
#include <coinsdb/engine.h>
#include <coinsdb/files_node.h>
#include <crypto/common.h>
#include <dbwrapper.h>
#include <hash.h>
#include <kernel/caches.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/time.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

/**
 * The coins database against the coins view over LevelDB, each alone, through one interface: a set
 * of coins is loaded in write-outs shaped like the store's, looked up from one to sixteen threads,
 * changed in further write-outs, and walked by a cursor. Each case prints its figures as a line of
 * key=value, the engine's own counts among them.
 *
 * Out of the box the set is small and lives in the test directory. The environment sizes it:
 *   COINSDB_BENCH_COINS  coins of the set (250000)
 *   COINSDB_BENCH_RUN    coins a write-out changes (an eighth of the set)
 *   COINSDB_BENCH_DIR    a directory to keep the databases in between cases
 *   COINSDB_BENCH_ROUNDS write-outs of the churn case (8)
 *   COINSDB_BENCH_FIRST  lookups of the first pass after the open (100000)
 *   COINSDB_BENCH_OPTS   the engine's options, as page=,filter=,tier=,rewrite=,cap=,ceiling=,tasks=
 *   COINSDB_BENCH_PACE   let the merges catch up after each write-out
 *   COINSDB_BENCH_STEP   wait for a line on the standard input at each step=... line
 */
namespace {
constexpr size_t SHARDS{256};
constexpr size_t WORKERS{4};
//! As the store's: a batch is whole shards, up to the batch size and no more than this many.
constexpr size_t MAX_BATCH_SHARDS{32};
//! Transactions from here on were never made.
constexpr uint64_t NEVER{uint64_t{1} << 40};

struct Config {
    uint64_t coins{250'000};
    uint64_t run_coins{0};
    uint64_t rounds{8};
    uint64_t first{100'000};
    fs::path dir;
    bool step{false};
    //! Let the merges catch up after every write-out, as a node that writes out now and then does.
    bool pace{false};
    coinsdb::Options options;
    int tasks{2};
};

uint64_t EnvNumber(const char* name, uint64_t fallback)
{
    const char* value{std::getenv(name)}; // NOLINT(concurrency-mt-unsafe)
    return value ? std::strtoull(value, nullptr, 10) : fallback;
}

Config ReadConfig(const fs::path& fallback_dir)
{
    Config config;
    config.coins = EnvNumber("COINSDB_BENCH_COINS", config.coins);
    config.run_coins = EnvNumber("COINSDB_BENCH_RUN", config.coins / 8);
    config.rounds = EnvNumber("COINSDB_BENCH_ROUNDS", config.rounds);
    config.first = EnvNumber("COINSDB_BENCH_FIRST", config.first);
    const char* dir{std::getenv("COINSDB_BENCH_DIR")}; // NOLINT(concurrency-mt-unsafe)
    config.dir = dir ? fs::PathFromString(dir) : fallback_dir / "coinsdb_bench";
    config.step = std::getenv("COINSDB_BENCH_STEP") != nullptr; // NOLINT(concurrency-mt-unsafe)
    config.pace = std::getenv("COINSDB_BENCH_PACE") != nullptr; // NOLINT(concurrency-mt-unsafe)
    if (const char* opts{std::getenv("COINSDB_BENCH_OPTS")}) { // NOLINT(concurrency-mt-unsafe)
        std::istringstream in{opts};
        std::string item;
        while (std::getline(in, item, ',')) {
            const size_t eq{item.find('=')};
            Assert(eq != std::string::npos);
            const std::string key{item.substr(0, eq)};
            const uint64_t value{std::strtoull(item.c_str() + eq + 1, nullptr, 10)};
            if (key == "page") {
                config.options.page_size = value;
            } else if (key == "filter") {
                config.options.filter_bits = value;
            } else if (key == "tier") {
                config.options.tier_width = value;
            } else if (key == "rewrite") {
                config.options.rewrite_percent = value;
            } else if (key == "cap") {
                config.options.delta_cap = value << 20;
            } else if (key == "ceiling") {
                config.options.file_ceiling = value;
            } else if (key == "tasks") {
                config.tasks = value;
            } else {
                Assert(false);
            }
        }
    }
    config.options.merge_tasks = config.tasks;
    return config;
}

uint64_t Mix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) * 0x94d049bb133111eb;
    return x ^ (x >> 31);
}

//! The set is the outputs of transactions numbered from 0: most have one or two, some hundreds.
uint32_t Outputs(uint64_t t)
{
    const uint64_t h{Mix(t)};
    const uint32_t roll{uint32_t(h % 1000)};
    const uint32_t more{uint32_t(h >> 32)};
    if (roll < 300) return 1;
    if (roll < 750) return 2;
    if (roll < 900) return 3 + more % 2;
    if (roll < 990) return 5 + more % 12;
    if (roll < 999) return 17 + more % 184;
    return 200 + more % 800;
}

Txid TxidOf(uint64_t t) { return Txid::FromUint256((HashWriter{} << t).GetSHA256()); }

//! The scripts are those of the chain in about its mix: 21, 22 and 34 bytes in the database, a few
//! of a hundred, and one in a thousand of more than a kilobyte.
Coin CoinOf(uint64_t t, uint32_t n)
{
    InsecureRandomContext rng{Mix(t * 0x100000001b3 + n)};
    const uint32_t roll{uint32_t(rng.randrange(1000))};
    CScript script;
    if (roll < 400) {
        script << OP_DUP << OP_HASH160 << rng.randbytes<unsigned char>(20) << OP_EQUALVERIFY << OP_CHECKSIG;
    } else if (roll < 750) {
        script << OP_0 << rng.randbytes<unsigned char>(20);
    } else if (roll < 970) {
        script << OP_1 << rng.randbytes<unsigned char>(32);
    } else {
        const auto bytes{rng.randbytes<unsigned char>(roll < 999 ? 71 + rng.randrange(35) : 1200 + rng.randrange(1800))};
        script = CScript{bytes.begin(), bytes.end()};
    }
    return Coin{CTxOut{CAmount(546 + rng.randrange(100'000'000)), script}, int(100'000 + t / 2000), /*fCoinBaseIn=*/false};
}

uint256 BlockOf(uint64_t run) { return (HashWriter{} << std::string{"block"} << run).GetSHA256(); }

//! A few threads for the engine's merges.
class Pool final : public coinsdb::Runner
{
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::deque<std::function<void()>> m_queue;
    int m_busy{0};
    bool m_stop{false};
    std::vector<std::thread> m_threads;

public:
    explicit Pool(int threads)
    {
        for (int i{0}; i < threads; ++i) {
            m_threads.emplace_back([this] {
                std::unique_lock lock{m_mutex};
                while (true) {
                    m_cv.wait(lock, [&] { return m_stop || !m_queue.empty(); });
                    if (m_queue.empty()) return;
                    const auto task{std::move(m_queue.front())};
                    m_queue.pop_front();
                    ++m_busy;
                    lock.unlock();
                    task();
                    lock.lock();
                    --m_busy;
                    m_cv.notify_all();
                }
            });
        }
    }
    ~Pool() override
    {
        {
            const std::lock_guard lock{m_mutex};
            m_stop = true;
        }
        m_cv.notify_all();
        for (std::thread& thread : m_threads) thread.join();
    }
    void Run(std::function<void()> task) override
    {
        {
            const std::lock_guard lock{m_mutex};
            m_queue.push_back(std::move(task));
        }
        m_cv.notify_all();
    }
    void Wait()
    {
        std::unique_lock lock{m_mutex};
        m_cv.wait(lock, [&] { return m_queue.empty() && m_busy == 0; });
    }
};

//! Counts the engine's writes and the time they take. Reads pass through untouched.
class TimedFiles final : public coinsdb::Files
{
    coinsdb::Files& m_files;

    class File final : public coinsdb::AppendFile
    {
        TimedFiles& m_owner;
        const std::unique_ptr<coinsdb::AppendFile> m_file;

    public:
        File(TimedFiles& owner, std::unique_ptr<coinsdb::AppendFile> file) : m_owner{owner}, m_file{std::move(file)} {}
        void Append(std::span<const std::byte> bytes) override
        {
            const auto start{SteadyClock::now()};
            m_file->Append(bytes);
            m_owner.append_ns += Ticks<std::chrono::nanoseconds>(SteadyClock::now() - start);
            m_owner.appended += bytes.size();
        }
        void Sync() override
        {
            const auto start{SteadyClock::now()};
            m_file->Sync();
            m_owner.sync_ns += Ticks<std::chrono::nanoseconds>(SteadyClock::now() - start);
            ++m_owner.syncs;
        }
    };

public:
    std::atomic<uint64_t> creates{0}, removes{0}, appended{0}, append_ns{0}, syncs{0}, sync_ns{0}, dir_syncs{0}, dir_sync_ns{0};

    explicit TimedFiles(coinsdb::Files& files) : m_files{files} {}
    std::unique_ptr<coinsdb::AppendFile> Create(const std::string& name) override
    {
        ++creates;
        return std::make_unique<File>(*this, m_files.Create(name));
    }
    std::unique_ptr<coinsdb::ReadFile> Open(const std::string& name) override { return m_files.Open(name); }
    void SyncDirectory() override
    {
        const auto start{SteadyClock::now()};
        m_files.SyncDirectory();
        dir_sync_ns += Ticks<std::chrono::nanoseconds>(SteadyClock::now() - start);
        ++dir_syncs;
    }
    void Remove(const std::string& name) override
    {
        ++removes;
        m_files.Remove(name);
    }
    std::vector<std::string> List() override { return m_files.List(); }
};

using Figures = std::vector<std::pair<std::string, double>>;

void Print(const std::string& what, const std::string& backend, const Figures& figures)
{
    std::ostringstream line;
    line.precision(10);
    line << "coinsdb case=" << what << " backend=" << backend;
    for (const auto& [name, value] : figures) line << ' ' << name << '=' << value;
    std::cout << line.str() << std::endl;
}

//! A coins database, as the store uses it.
class Backend
{
public:
    virtual ~Backend() = default;
    virtual std::string Name() const = 0;
    //! The shard the store keeps a transaction's coins in. A write call holds whole shards.
    virtual size_t Shard(const Txid& txid) const = 0;
    //! Whether a write call is handed its changes in the order of the keys.
    virtual bool WantsSorted() const = 0;
    virtual std::optional<Coin> Get(const COutPoint& outpoint) = 0;
    virtual void Write(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) = 0;
    //! Walk every coin; returns their count.
    virtual uint64_t Walk() = 0;
    //! Returns when the database works on nothing of its own, where it can tell.
    virtual void Settle() = 0;
    //! What the database counted.
    virtual Figures Counts() = 0;
};

class LevelDbBackend final : public Backend
{
    const fs::path m_dir;
    CCoinsViewDB m_view;

public:
    LevelDbBackend(const fs::path& dir, bool wipe)
        : m_dir{dir}, m_view{DBParams{.path = dir, .cache_bytes = MAX_COINS_DB_CACHE, .memory_only = false, .wipe_data = wipe, .obfuscate = true}, CoinsViewOptions{.leveldb = true}} {}

    std::string Name() const override { return "leveldb"; }
    // CoinsStore::ShardIndex(): consecutive ranges of the database's keys.
    size_t Shard(const Txid& txid) const override { return (uint64_t{ReadBE32(txid.ToUint256().data())} * SHARDS) >> 32; }
    bool WantsSorted() const override { return true; }
    std::optional<Coin> Get(const COutPoint& outpoint) override { return m_view.GetCoin(outpoint); }
    void Write(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override
    {
        m_view.WriteRun(writes, new_head, old_head, final);
    }
    uint64_t Walk() override
    {
        uint64_t count{0};
        COutPoint outpoint;
        Coin coin;
        for (const auto cursor{m_view.Cursor()}; cursor->Valid(); cursor->Next()) {
            Assert(cursor->GetKey(outpoint) && cursor->GetValue(coin));
            ++count;
        }
        return count;
    }
    //! LevelDB does not tell when its compactions are done: wait until its files have stayed as
    //! they are for half a second.
    void Settle() override
    {
        std::vector<std::pair<std::string, uint64_t>> before;
        for (int same{0}; same < 5;) {
            std::vector<std::pair<std::string, uint64_t>> now;
            std::error_code ec;
            for (const auto& entry : fs::directory_iterator{m_dir}) now.emplace_back(fs::PathToString(entry.path().filename()), entry.file_size(ec));
            std::sort(now.begin(), now.end());
            same = now == before ? same + 1 : 0;
            before = std::move(now);
            UninterruptibleSleep(100ms);
        }
    }
    Figures Counts() override
    {
        Figures figures;
        if (const auto memory{m_view.GetDBProperty("leveldb.approximate-memory-usage")}) figures.emplace_back("memory", std::strtod(memory->c_str(), nullptr));
        return figures;
    }
};

class EngineBackend final : public Backend
{
    coinsdb::NodeFiles m_node_files;
    TimedFiles m_files;
    Pool m_pool;
    coinsdb::Engine m_engine;

    static coinsdb::Options WithRunner(coinsdb::Options options, coinsdb::Runner* runner)
    {
        options.runner = runner;
        return options;
    }

public:
    EngineBackend(const fs::path& dir, const Config& config)
        : m_node_files{dir}, m_files{m_node_files}, m_pool{config.tasks}, m_engine{m_files, WithRunner(config.options, config.tasks ? &m_pool : nullptr)} {}

    std::string Name() const override { return "engine"; }
    size_t Shard(const Txid& txid) const override
    {
        // Shards nest in the partitions.
        constexpr size_t EACH{SHARDS / coinsdb::PARTITIONS};
        return m_engine.GetHasher().Partition(txid.ToUint256()) * EACH + txid.ToUint256().data()[31] % EACH;
    }
    bool WantsSorted() const override { return false; }
    std::optional<Coin> Get(const COutPoint& outpoint) override
    {
        thread_local std::vector<std::byte> value;
        if (!m_engine.Get({outpoint.hash.ToUint256(), outpoint.n}, value)) return std::nullopt;
        Coin coin;
        SpanReader{value} >> coin;
        return coin;
    }
    void Write(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override
    {
        std::vector<coinsdb::Change> changes;
        changes.reserve(writes.size());
        std::vector<unsigned char> values;
        values.reserve(writes.size() * 40);
        for (const CoinWrite& write : writes) {
            coinsdb::Change change{.key = {write.outpoint.hash.ToUint256(), write.outpoint.n}};
            if (write.coin) {
                change.offset = values.size();
                VectorWriter{values, values.size(), *write.coin};
                change.size = values.size() - change.offset;
            }
            changes.push_back(change);
        }
        m_engine.WriteRun(changes, std::as_bytes(std::span{values}), new_head, old_head, final);
    }
    uint64_t Walk() override
    {
        uint64_t count{0};
        coinsdb::SetCursor cursor{m_engine.Set()};
        coinsdb::Key key;
        coinsdb::Bytes value;
        Coin coin;
        while (cursor.Next(key, value)) {
            SpanReader{value} >> coin;
            ++count;
        }
        return count;
    }
    void Settle() override { m_pool.Wait(); }
    Figures Counts() override
    {
        const coinsdb::Stats stats{m_engine.GetStats()};
        return {
            {"lookups", stats.lookups},
            {"pages_read", stats.pages_read},
            {"filters_asked", stats.filters_asked},
            {"filter_passes", stats.filter_passes},
            {"blobs_read", stats.blobs_read},
            {"write_calls", stats.write_calls},
            {"bytes_written", stats.bytes_written},
            {"publishes", stats.publishes},
            {"base_files", stats.base_files},
            {"delta_files", stats.delta_files},
            {"base_bytes", stats.base_bytes},
            {"delta_bytes", stats.delta_bytes},
            {"memory", stats.memory},
            {"merges", stats.merges},
            {"base_merges", stats.base_merges},
            {"merge_bytes_read", stats.merge_bytes_read},
            {"merge_bytes_written", stats.merge_bytes_written},
            {"retired_files", stats.retired_files},
            {"files_removed", stats.files_removed},
            {"waits", stats.waits},
            {"waited_s", stats.waited_micros / 1e6},
            {"creates", m_files.creates.load()},
            {"appended", m_files.appended.load()},
            {"append_s", m_files.append_ns / 1e9},
            {"syncs", m_files.syncs.load()},
            {"sync_s", m_files.sync_ns / 1e9},
            {"dir_syncs", m_files.dir_syncs.load()},
            {"dir_sync_s", m_files.dir_sync_ns / 1e9},
        };
    }
};

enum class Kind { LevelDb, Engine };

fs::path DirOf(const Config& config, Kind kind) { return config.dir / (kind == Kind::Engine ? "engine" : "leveldb"); }

std::unique_ptr<Backend> Open(const Config& config, Kind kind, bool wipe)
{
    const fs::path dir{DirOf(config, kind)};
    if (kind == Kind::LevelDb) return std::make_unique<LevelDbBackend>(dir, wipe);
    if (wipe) fs::remove_all(dir);
    fs::create_directories(dir);
    return std::make_unique<EngineBackend>(dir, config);
}

//! Which transactions the database holds, kept beside it: those from `low` up to `high`, after `runs` write-outs.
struct State {
    uint64_t low{0};
    uint64_t high{0};
    uint64_t runs{0};
};

fs::path StatePath(const Config& config, Kind kind) { return config.dir / (kind == Kind::Engine ? "engine.state" : "leveldb.state"); }

std::optional<State> ReadState(const Config& config, Kind kind)
{
    std::ifstream file{StatePath(config, kind).std_path()};
    State state;
    uint64_t coins{0};
    if (!(file >> coins >> state.low >> state.high >> state.runs) || coins != config.coins) return std::nullopt;
    return state;
}

void WriteState(const Config& config, Kind kind, const State& state)
{
    std::ofstream file{StatePath(config, kind).std_path()};
    file << config.coins << ' ' << state.low << ' ' << state.high << ' ' << state.runs << '\n';
    Assert(file.good());
}

uint64_t DiskBytes(const fs::path& dir)
{
    uint64_t bytes{0};
    for (const auto& entry : fs::directory_iterator{dir}) {
        if (entry.is_regular_file()) bytes += entry.file_size();
    }
    return bytes;
}

void Step(const Config& config, const std::string& name)
{
    std::cout << "coinsdb step=" << name << std::endl;
    if (!config.step) return;
    std::string line;
    std::getline(std::cin, line);
}

double Seconds(SteadyClock::time_point start) { return Ticks<std::chrono::nanoseconds>(SteadyClock::now() - start) / 1e9; }

//! The changes of one write-out, by the shard they are of.
struct Run {
    std::array<std::vector<CoinWrite>, SHARDS> shards;
    uint64_t changes{0};
    uint64_t puts{0};
    //! Keys and values as the database is handed them.
    uint64_t bytes{0};
};

void AddTx(Run& run, const Backend& backend, uint64_t t, bool erase)
{
    const Txid txid{TxidOf(t)};
    auto& shard{run.shards[backend.Shard(txid)]};
    const uint32_t outputs{Outputs(t)};
    for (uint32_t n{0}; n < outputs; ++n) {
        const COutPoint outpoint{txid, n};
        run.bytes += 36;
        ++run.changes;
        if (erase) {
            shard.push_back({outpoint, std::nullopt});
        } else {
            Coin coin{CoinOf(t, n)};
            run.bytes += GetSerializeSize(coin);
            ++run.puts;
            shard.push_back({outpoint, std::move(coin)});
        }
    }
}

//! The store collects a shard's changes by a walk of its table: in no order, the outputs of one
//! transaction apart.
void Scatter(Run& run, uint64_t number)
{
    for (size_t s{0}; s < SHARDS; ++s) {
        InsecureRandomContext rng{Mix(number * SHARDS + s)};
        std::shuffle(run.shards[s].begin(), run.shards[s].end(), rng);
    }
}

//! As the store's count of what a change takes of a batch.
uint64_t BatchBytes(const CoinWrite& write) { return write.coin ? 45 + write.coin->out.scriptPubKey.size() : 38; }

struct WriteTimes {
    double wall{0};
    //! Summed over the workers.
    double sort{0};
    uint64_t calls{0};
};

//! Write a run as a forced flush of the store does: four workers, each over a quarter of the
//! shards, a batch of whole shards a call, then the call that ends the run.
void WriteOut(Backend& backend, Run& run, uint64_t number, WriteTimes& times)
{
    const uint256 new_head{BlockOf(number + 1)}, old_head{BlockOf(number)};
    std::atomic<uint64_t> sort_ns{0}, calls{0};
    const auto start{SteadyClock::now()};
    std::vector<std::thread> workers;
    for (size_t w{0}; w < WORKERS; ++w) {
        workers.emplace_back([&, w] {
            std::vector<CoinWrite> batch;
            uint64_t size{0};
            size_t held{0};
            const auto write{[&] {
                if (batch.empty()) return;
                backend.Write(batch, new_head, old_head, /*final=*/false);
                ++calls;
                batch.clear();
                size = 0;
                held = 0;
            }};
            for (size_t s{w * SHARDS / WORKERS}; s < (w + 1) * SHARDS / WORKERS; ++s) {
                auto& shard{run.shards[s]};
                if (backend.WantsSorted()) {
                    // The order of CoinsStore's SortWrites(): the keys of the database, descending.
                    const auto sort_start{SteadyClock::now()};
                    std::sort(shard.begin(), shard.end(), [](const CoinWrite& a, const CoinWrite& b) { return b.outpoint < a.outpoint; });
                    sort_ns += Ticks<std::chrono::nanoseconds>(SteadyClock::now() - sort_start);
                }
                for (CoinWrite& change : shard) {
                    size += BatchBytes(change);
                    batch.push_back(std::move(change));
                }
                shard.clear();
                if (++held == MAX_BATCH_SHARDS || size >= DEFAULT_DB_CACHE_BATCH) write();
            }
            write();
        });
    }
    for (std::thread& worker : workers) worker.join();
    backend.Write({}, new_head, old_head, /*final=*/true);
    times.wall += Seconds(start);
    times.sort += sort_ns / 1e9;
    times.calls += calls + 1;
}

struct Lookups {
    double seconds{0};
    uint64_t count{0};
    uint64_t found{0};
};

//! Look coins up at random from so many threads at once. The keys are made before the clock starts.
Lookups LookUp(Backend& backend, const State& state, int threads, uint64_t each, uint64_t seed, bool missing)
{
    std::vector<std::vector<COutPoint>> keys(threads);
    {
        std::vector<std::thread> makers;
        for (int i{0}; i < threads; ++i) {
            makers.emplace_back([&, i] {
                InsecureRandomContext rng{Mix(seed * 1000 + i)};
                keys[i].reserve(each);
                for (uint64_t k{0}; k < each; ++k) {
                    const uint64_t t{state.low + rng.randrange(state.high - state.low)};
                    keys[i].emplace_back(TxidOf(missing ? t + NEVER : t), uint32_t(rng.randrange(Outputs(t))));
                }
            });
        }
        for (std::thread& maker : makers) maker.join();
    }
    std::atomic<uint64_t> found{0};
    const auto start{SteadyClock::now()};
    std::vector<std::thread> readers;
    for (int i{0}; i < threads; ++i) {
        readers.emplace_back([&, i] {
            uint64_t mine{0};
            for (const COutPoint& outpoint : keys[i]) mine += backend.Get(outpoint).has_value();
            found += mine;
        });
    }
    for (std::thread& reader : readers) reader.join();
    Lookups result{.seconds = Seconds(start), .count = each * threads, .found = found};
    Assert(result.found == (missing ? 0 : result.count));
    return result;
}

//! The coins that are found are the coins that were written.
void Verify(Backend& backend, const State& state, uint64_t count)
{
    InsecureRandomContext rng{state.high};
    for (uint64_t i{0}; i < count; ++i) {
        const uint64_t t{state.low + rng.randrange(state.high - state.low)};
        const uint32_t n{uint32_t(rng.randrange(Outputs(t)))};
        const auto coin{backend.Get({TxidOf(t), n})};
        const Coin expected{CoinOf(t, n)};
        Assert(coin && coin->out == expected.out && coin->nHeight == expected.nHeight);
    }
    if (state.low > 0) Assert(!backend.Get({TxidOf(state.low - 1), 0}));
    Assert(!backend.Get({TxidOf(state.high), 0}));
}

double Of(const Figures& figures, const std::string& name)
{
    for (const auto& [key, value] : figures) {
        if (key == name) return value;
    }
    return 0;
}

//! The figures of `after` less those of `before`, each divided by `per`.
Figures Each(const Figures& before, const Figures& after, const std::vector<std::string>& names, double per)
{
    Figures figures;
    for (const std::string& name : names) figures.emplace_back(name + "_each", (Of(after, name) - Of(before, name)) / per);
    return figures;
}

void Append(Figures& to, const Figures& from) { to.insert(to.end(), from.begin(), from.end()); }

//! The set from nothing, a write-out after the other.
State Load(const Config& config, Kind kind)
{
    fs::create_directories(config.dir);
    fs::remove(StatePath(config, kind));
    const auto backend{Open(config, kind, /*wipe=*/true)};
    State state;
    WriteTimes times;
    uint64_t coins{0}, bytes{0};
    double most_files{0};
    const std::clock_t cpu_start{std::clock()};
    const auto start{SteadyClock::now()};
    while (coins < config.coins) {
        auto run{std::make_unique<Run>()};
        while (run->changes < config.run_coins && coins + run->changes < config.coins) AddTx(*run, *backend, state.high++, /*erase=*/false);
        coins += run->changes;
        bytes += run->bytes;
        Scatter(*run, state.runs);
        WriteOut(*backend, *run, state.runs++, times);
        most_files = std::max(most_files, Of(backend->Counts(), "delta_files"));
        if (config.pace) backend->Settle();
    }
    const auto settle_start{SteadyClock::now()};
    backend->Settle();
    Figures figures{
        {"coins", coins},
        {"txs", state.high},
        {"runs", state.runs},
        {"calls", times.calls},
        {"handed_bytes", bytes},
        {"write_s", times.wall},
        {"sort_s", times.sort},
        {"settle_s", Seconds(settle_start)},
        {"total_s", Seconds(start)},
        {"cpu_s", double(std::clock() - cpu_start) / CLOCKS_PER_SEC},
        {"disk_bytes", DiskBytes(DirOf(config, kind))},
        {"most_delta_files", most_files},
    };
    Append(figures, backend->Counts());
    Print("load", backend->Name(), figures);
    Verify(*backend, state, 20'000);
    WriteState(config, kind, state);
    return state;
}

State Loaded(const Config& config, Kind kind)
{
    if (const auto state{ReadState(config, kind)}) return *state;
    return Load(config, kind);
}

const std::vector<std::string> LOOKUP_COUNTS{"pages_read", "filters_asked", "filter_passes", "blobs_read"};

void LookupCase(const Config& config, Kind kind)
{
    const State state{Loaded(config, kind)};
    const auto open_start{SteadyClock::now()};
    const auto backend{Open(config, kind, /*wipe=*/false)};
    {
        Figures figures{{"open_s", Seconds(open_start)}, {"disk_bytes", DiskBytes(DirOf(config, kind))}};
        backend->Settle();
        Append(figures, backend->Counts());
        Print("open", backend->Name(), figures);
    }
    const auto pass{[&](const std::string& what, int threads, uint64_t each, uint64_t seed, bool missing) {
        const Figures before{backend->Counts()};
        const Lookups lookups{LookUp(*backend, state, threads, each, seed, missing)};
        Figures figures{
            {"threads", threads},
            {"lookups", lookups.count},
            {"seconds", lookups.seconds},
            {"per_second", lookups.count / lookups.seconds},
            {"thread_ns_each", lookups.seconds * 1e9 * threads / lookups.count},
        };
        Append(figures, Each(before, backend->Counts(), LOOKUP_COUNTS, lookups.count));
        Print(what, backend->Name(), figures);
    }};
    // The first lookups after the open: what the harness dropped from the system's cache is read from the device.
    Step(config, "opened");
    pass("first", 1, config.first, 1, /*missing=*/false);
    Step(config, "first");
    const uint64_t each{std::min<uint64_t>(config.coins / 4, 500'000)};
    // Once over, for what the lookups below find in the system's cache.
    pass("warming", 16, each, 2, /*missing=*/false);
    for (const int threads : {1, 2, 4, 8, 16}) pass("warm", threads, each, 3, /*missing=*/false);
    pass("missing", 1, each, 4, /*missing=*/true);
    Step(config, "warm");
}

//! Write-outs that spend the oldest transactions and make as many coins anew: the set stays level.
void ChurnCase(const Config& config, Kind kind)
{
    State state{Loaded(config, kind)};
    const auto backend{Open(config, kind, /*wipe=*/false)};
    backend->Settle();
    Step(config, "opened");
    const Figures before{backend->Counts()};
    WriteTimes times;
    uint64_t changes{0}, bytes{0};
    double most_files{0}, longest{0};
    const std::clock_t cpu_start{std::clock()};
    const auto start{SteadyClock::now()};
    for (uint64_t round{0}; round < config.rounds; ++round) {
        auto run{std::make_unique<Run>()};
        while (run->changes < config.run_coins / 2) AddTx(*run, *backend, state.low++, /*erase=*/true);
        while (run->changes < config.run_coins) AddTx(*run, *backend, state.high++, /*erase=*/false);
        changes += run->changes;
        bytes += run->bytes;
        Scatter(*run, state.runs);
        const double wall_before{times.wall};
        WriteOut(*backend, *run, state.runs++, times);
        longest = std::max(longest, times.wall - wall_before);
        most_files = std::max(most_files, Of(backend->Counts(), "delta_files"));
        if (config.pace) backend->Settle();
    }
    // Lookups before the merges have caught up, and after.
    const uint64_t each{std::min<uint64_t>(config.coins / 4, 200'000)};
    const auto pass{[&](const std::string& what) {
        const Figures counts{backend->Counts()};
        const Lookups lookups{LookUp(*backend, state, 1, each, 5, /*missing=*/false)};
        Figures figures{{"lookups", lookups.count}, {"thread_ns_each", lookups.seconds * 1e9 / lookups.count}, {"delta_files", Of(counts, "delta_files")}};
        Append(figures, Each(counts, backend->Counts(), LOOKUP_COUNTS, lookups.count));
        Print(what, backend->Name(), figures);
    }};
    pass("churned");
    const auto settle_start{SteadyClock::now()};
    backend->Settle();
    const double settle{Seconds(settle_start)};
    const Figures after{backend->Counts()};
    Figures figures{
        {"rounds", config.rounds},
        {"changes", changes},
        {"calls", times.calls},
        {"handed_bytes", bytes},
        {"write_s", times.wall},
        {"longest_s", longest},
        {"sort_s", times.sort},
        {"settle_s", settle},
        {"total_s", Seconds(start)},
        {"cpu_s", double(std::clock() - cpu_start) / CLOCKS_PER_SEC},
        {"disk_bytes", DiskBytes(DirOf(config, kind))},
        {"most_delta_files", most_files},
        // What the engine wrote, write calls and merges together, for each byte it was handed.
        {"written_each", (Of(after, "bytes_written") - Of(before, "bytes_written") + Of(after, "merge_bytes_written") - Of(before, "merge_bytes_written")) / bytes},
    };
    for (const auto& [name, value] : after) figures.emplace_back(name, value - (name == "memory" || name.ends_with("_files") || name.ends_with("_bytes") ? 0 : Of(before, name)));
    Print("churn", backend->Name(), figures);
    pass("settled");
    Verify(*backend, state, 20'000);
    WriteState(config, kind, state);
    Step(config, "churned");
}

void CursorCase(const Config& config, Kind kind)
{
    const State state{Loaded(config, kind)};
    const auto backend{Open(config, kind, /*wipe=*/false)};
    uint64_t expected{0};
    for (uint64_t t{state.low}; t < state.high; ++t) expected += Outputs(t);
    backend->Settle();
    Step(config, "opened");
    const auto start{SteadyClock::now()};
    const uint64_t coins{backend->Walk()};
    const double seconds{Seconds(start)};
    Assert(coins == expected);
    Print("cursor", backend->Name(), {{"coins", coins}, {"seconds", seconds}, {"ns_each", seconds * 1e9 / coins}});
    Step(config, "walked");
}

void Case(benchmark::Bench& bench, Kind kind, void (*run)(const Config&, Kind))
{
    const auto setup{MakeNoLogFileContext<const BasicTestingSetup>()};
    const Config config{ReadConfig(setup->m_path_root)};
    bench.epochs(1).epochIterations(1).run([&] { run(config, kind); });
}

void CoinsDbLoadLevelDb(benchmark::Bench& bench)
{
    Case(bench, Kind::LevelDb, [](const Config& config, Kind kind) { Load(config, kind); });
}
void CoinsDbLoadEngine(benchmark::Bench& bench)
{
    Case(bench, Kind::Engine, [](const Config& config, Kind kind) { Load(config, kind); });
}
void CoinsDbLookupLevelDb(benchmark::Bench& bench) { Case(bench, Kind::LevelDb, LookupCase); }
void CoinsDbLookupEngine(benchmark::Bench& bench) { Case(bench, Kind::Engine, LookupCase); }
void CoinsDbChurnLevelDb(benchmark::Bench& bench) { Case(bench, Kind::LevelDb, ChurnCase); }
void CoinsDbChurnEngine(benchmark::Bench& bench) { Case(bench, Kind::Engine, ChurnCase); }
void CoinsDbCursorLevelDb(benchmark::Bench& bench) { Case(bench, Kind::LevelDb, CursorCase); }
void CoinsDbCursorEngine(benchmark::Bench& bench) { Case(bench, Kind::Engine, CursorCase); }
} // namespace

BENCHMARK(CoinsDbLoadLevelDb);
BENCHMARK(CoinsDbLoadEngine);
BENCHMARK(CoinsDbLookupLevelDb);
BENCHMARK(CoinsDbLookupEngine);
BENCHMARK(CoinsDbChurnLevelDb);
BENCHMARK(CoinsDbChurnEngine);
BENCHMARK(CoinsDbCursorLevelDb);
BENCHMARK(CoinsDbCursorEngine);
