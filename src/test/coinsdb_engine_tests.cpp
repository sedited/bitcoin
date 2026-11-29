// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/engine.h>
#include <coinsdb/files_memory.h>
#include <coinsdb/machines.h>

#include <random.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace coinsdb;

namespace {
using Value = std::vector<std::byte>;
using Model = std::map<Key, Value>;
using Loss = MemoryFiles::Loss;

Options TestOptions(uint32_t page_size)
{
    Options options;
    options.page_size = page_size;
    options.salt = Salt{0x0123456789abcdef, 0xfedcba9876543210};
    options.obfuscation = {std::byte{0x11}, std::byte{0xa7}, std::byte{0x02}, std::byte{0xfe},
                           std::byte{0x40}, std::byte{0x99}, std::byte{0x63}, std::byte{0x08}};
    // The cap is the bytes a test sets, whatever its bases.
    options.cap_percent = 0;
    return options;
}

//! Small numbers, so that the short workloads of the tests come to merges of every kind.
Options MergeOptions(uint32_t page_size)
{
    Options options{TestOptions(page_size)};
    options.tier_width = 3;
    options.rewrite_percent = 50;
    return options;
}

//! Runs a task where it is handed over.
struct InlineRunner final : Runner {
    void Run(std::function<void()> task) override { task(); }
};

//! Keeps the tasks until it is told to run them.
class DeferredRunner final : public Runner
{
    std::mutex m_mutex;
    std::vector<std::function<void()>> m_tasks;

public:
    void Run(std::function<void()> task) override
    {
        const std::lock_guard lock{m_mutex};
        m_tasks.push_back(std::move(task));
    }
    size_t Count()
    {
        const std::lock_guard lock{m_mutex};
        return m_tasks.size();
    }
    //! Run the tasks, and those they hand over, until none is left.
    void RunAll()
    {
        while (true) {
            std::vector<std::function<void()>> tasks;
            {
                const std::lock_guard lock{m_mutex};
                tasks.swap(m_tasks);
            }
            if (tasks.empty()) return;
            for (const auto& task : tasks) task();
        }
    }
};

//! A few threads that run the tasks.
class PoolRunner final : public Runner
{
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::deque<std::function<void()>> m_queue;
    int m_busy{0};
    bool m_stop{false};
    std::vector<std::thread> m_threads;

public:
    explicit PoolRunner(int threads)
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
    ~PoolRunner()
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
    //! Returns when no task is queued or running.
    void Wait()
    {
        std::unique_lock lock{m_mutex};
        m_cv.wait(lock, [&] { return m_queue.empty() && m_busy == 0; });
    }
};

//! Files that tell of a creation before it is made.
class HookFiles final : public Files
{
    MemoryFiles& m_files;

public:
    std::function<void(const std::string&)> on_create;

    explicit HookFiles(MemoryFiles& files) : m_files{files} {}
    std::unique_ptr<AppendFile> Create(const std::string& name) override
    {
        if (on_create) on_create(name);
        return m_files.Create(name);
    }
    std::unique_ptr<ReadFile> Open(const std::string& name) override { return m_files.Open(name); }
    void SyncDirectory() override { m_files.SyncDirectory(); }
    void Remove(const std::string& name) override { m_files.Remove(name); }
    std::vector<std::string> List() override { return m_files.List(); }
};

Value RandomValue(FastRandomContext& rng, size_t size)
{
    Value value(size);
    for (std::byte& b : value) b = std::byte(rng.randbits(8));
    return value;
}

//! A key of one partition.
Key InPartition(FastRandomContext& rng, const Hasher& hasher, uint32_t partition, uint32_t n)
{
    uint256 txid{rng.rand256()};
    while (hasher.Partition(txid) != partition) txid = rng.rand256();
    return {txid, n};
}

uint256 Block(uint8_t n) { return uint256{n}; }

//! The changes of one write call, and their values in one piece.
struct Call {
    std::vector<Change> changes;
    Value values;

    void Put(const Key& key, const Value& value)
    {
        changes.push_back({.key = key, .offset = values.size(), .size = uint32_t(value.size())});
        values.insert(values.end(), value.begin(), value.end());
    }
    void Erase(const Key& key) { changes.push_back({.key = key}); }
    //! A later change of a key overrules an earlier one.
    void ApplyTo(Model& model) const
    {
        for (const Change& change : changes) {
            if (change.size == Change::ERASED) {
                model.erase(change.key);
            } else {
                model[change.key] = Value(values.begin() + change.offset, values.begin() + change.offset + change.size);
            }
        }
    }
};

//! What a database is: its coins, and the blocks it says it is at.
struct State {
    Model coins;
    uint256 best_block;
    std::vector<uint256> heads;
};

struct Op {
    //! WriteCoins(), not WriteRun().
    bool standalone{false};
    Call call;
    uint256 new_head;
    uint256 old_head;
    bool final{false};
    //! No write call: MergeOne(), this many times.
    int merges{0};
};

void Apply(Engine& engine, const Op& op)
{
    if (op.merges) {
        for (int i{0}; i < op.merges; ++i) engine.MergeOne();
    } else if (op.standalone) {
        engine.WriteCoins(op.call.changes, op.call.values);
    } else {
        engine.WriteRun(op.call.changes, op.call.values, op.new_head, op.old_head, op.final);
    }
}

//! A sequence of write calls, with what a reader sees and what the disk holds after each.
struct Script {
    FastRandomContext& rng;
    const uint32_t page_size;
    const Hasher hasher;
    //! The transaction ids are of the first so many partitions.
    uint32_t partitions{PARTITIONS};
    std::vector<Op> ops;
    //! [i]: what a reader sees once i calls have returned.
    std::vector<Model> visible{Model{}};
    //! [i]: what the database on disk is once i calls have returned.
    std::vector<State> durable{State{}};

    Script(FastRandomContext& rng_in, uint32_t page_size_in) : rng{rng_in}, page_size{page_size_in}, hasher{*TestOptions(page_size_in).salt} {}

    uint256 Txid()
    {
        uint256 txid{rng.rand256()};
        while (partitions < PARTITIONS && hasher.Partition(txid) >= partitions) txid = rng.rand256();
        return txid;
    }

    //! Changes as a write-out makes them: new coins, coins of before changed and spent, a spend of a
    //! coin that never was, and keys changed twice.
    Call RandomCall(int txids)
    {
        Call call;
        for (const auto& [key, value] : visible.back()) {
            const auto roll{rng.randrange(12)};
            if (roll == 0) call.Erase(key);
            if (roll == 1) call.Put(key, RandomValue(rng, rng.randrange(60)));
        }
        call.Erase({Txid(), 7});
        for (int tx{0}; tx < txids; ++tx) {
            const uint256 txid{Txid()};
            const int outputs{rng.randrange(10) == 0 ? 1 + int(rng.randrange(30)) : 1 + int(rng.randrange(3))};
            for (int n{0}; n < outputs; ++n) {
                const bool large{rng.randrange(40) == 0};
                call.Put({txid, uint32_t(n)}, RandomValue(rng, large ? page_size + rng.randrange(page_size) : 20 + rng.randrange(40)));
            }
        }
        // Twice in one call: the later change is the one.
        const Key twice{Txid(), 1};
        call.Put(twice, RandomValue(rng, 30));
        if (rng.randbool()) {
            call.Erase(twice);
        } else {
            call.Put(twice, RandomValue(rng, 31));
        }
        const Key first{call.changes.front().key};
        call.Put(first, RandomValue(rng, 33));
        return call;
    }

    void Add(Op op)
    {
        Model seen{visible.back()};
        op.call.ApplyTo(seen);
        State disk{durable.back()};
        if (op.standalone) {
            // Listed alone: what a run in flight wrote is not on disk with it.
            op.call.ApplyTo(disk.coins);
        } else if (op.final || op.call.changes.empty()) {
            disk.coins = seen;
            disk.best_block = op.final ? op.new_head : uint256{};
            disk.heads = op.final ? std::vector<uint256>{} : std::vector<uint256>{op.new_head, op.old_head};
        }
        visible.push_back(std::move(seen));
        durable.push_back(std::move(disk));
        ops.push_back(std::move(op));
    }
    void Chunk(int txids, uint8_t new_head, uint8_t old_head) { Add({.call = RandomCall(txids), .new_head = Block(new_head), .old_head = Block(old_head)}); }
    void Last(int txids, uint8_t new_head, uint8_t old_head) { Add({.call = RandomCall(txids), .new_head = Block(new_head), .old_head = Block(old_head), .final = true}); }
    void End(uint8_t new_head, uint8_t old_head, bool final) { Add({.call = {}, .new_head = Block(new_head), .old_head = Block(old_head), .final = final}); }
    void Coins(int txids) { Add({.standalone = true, .call = RandomCall(txids), .new_head = {}, .old_head = {}}); }
    //! Merges change nothing a reader or the disk could tell.
    void Merge(int merges)
    {
        visible.push_back(visible.back());
        durable.push_back(durable.back());
        ops.push_back({.call = {}, .new_head = {}, .old_head = {}, .merges = merges});
    }
};

//! Runs of every kind a node makes.
Script Workload(FastRandomContext& rng, uint32_t page_size)
{
    Script script{rng, page_size};
    // A run of three calls, ended by a final call without writes.
    script.Chunk(30, 1, 0);
    script.Chunk(20, 1, 0);
    script.Chunk(25, 1, 0);
    script.End(1, 0, /*final=*/true);
    // A run that ends between two blocks.
    script.Chunk(20, 2, 1);
    script.Chunk(20, 2, 1);
    script.End(2, 1, /*final=*/false);
    // A run whose last call has writes and is final.
    script.Chunk(10, 2, 1);
    script.Last(15, 2, 1);
    // A write outside a run.
    script.Coins(10);
    // A write outside a run while a run is in flight.
    script.Chunk(20, 3, 2);
    script.Coins(10);
    script.Chunk(20, 3, 2);
    script.End(3, 2, /*final=*/true);
    // A run of one call.
    script.Last(30, 4, 3);
    // A run that writes nothing, and one that says nothing new.
    script.End(5, 4, /*final=*/true);
    script.End(5, 4, /*final=*/true);
    // A run left between two blocks, and the run that finishes it.
    script.Chunk(15, 6, 5);
    script.End(6, 5, /*final=*/false);
    script.Chunk(15, 6, 5);
    script.End(6, 5, /*final=*/true);
    return script;
}

//! With MergeWorkload(): two sections of similar size are merged, and a base is written again
//! once the deltas above it are as large as it is.
Options MergeWorkloadOptions(uint32_t page_size)
{
    Options options{TestOptions(page_size)};
    options.tier_width = 2;
    options.rewrite_percent = 100;
    return options;
}

//! Runs, writes outside runs, and merges between and inside them. The coins are of two partitions,
//! whose stacks so get deep enough for merges of every kind.
Script MergeWorkload(FastRandomContext& rng, uint32_t page_size)
{
    Script script{rng, page_size};
    script.partitions = 2;
    // A run of two calls, and the first base of both partitions out of it.
    script.Chunk(4, 1, 0);
    script.Chunk(8, 1, 0);
    script.End(1, 0, /*final=*/true);
    script.Merge(2);
    // Nothing of a run in flight is merged, and a write outside the run is alone above it.
    script.Chunk(4, 2, 1);
    script.Merge(1);
    script.Coins(6);
    script.Merge(2);
    script.Last(8, 2, 1);
    // Deltas above a base.
    script.Merge(2);
    script.Coins(4);
    // Merges of what is listed while a run is in flight, and after it ended between two blocks.
    script.Chunk(5, 3, 2);
    script.Merge(2);
    script.End(3, 2, /*final=*/false);
    script.Merge(2);
    script.Chunk(6, 3, 2);
    script.Last(6, 3, 2);
    script.Merge(4);
    script.Coins(3);
    script.Merge(2);
    return script;
}

Model Dump(const Engine& engine)
{
    Model model;
    SetCursor cursor{engine.Set()};
    Key key;
    Bytes value;
    while (cursor.Next(key, value)) {
        BOOST_CHECK(model.emplace(key, Value(value.begin(), value.end())).second);
    }
    return model;
}

bool Is(const Engine& engine, const State& state)
{
    return engine.BestBlock() == state.best_block && engine.HeadBlocks() == state.heads && Dump(engine) == state.coins;
}

//! Every coin of the model is found, and the cursor finds no other.
void CheckCoins(const Engine& engine, const Model& model)
{
    Value value;
    for (const auto& [key, expected] : model) {
        BOOST_REQUIRE(engine.Get(key, value));
        BOOST_CHECK(value == expected);
        BOOST_CHECK(!engine.Get({key.txid, key.n + 1000}, value));
    }
    BOOST_CHECK(Dump(engine) == model);
}

size_t CoinsFiles(MemoryFiles& files)
{
    const auto names{files.List()};
    return std::ranges::count_if(names, [](const std::string& name) { return name.starts_with("base.") || name.starts_with("delta."); });
}

//! The directory holds the files of the database and no other file of coins.
void CheckNoStrays(MemoryFiles& files, const Engine& engine)
{
    const Stats stats{engine.GetStats()};
    BOOST_CHECK_EQUAL(stats.unlisted_files, 0U);
    BOOST_CHECK_EQUAL(CoinsFiles(files), stats.base_files + stats.delta_files + stats.retired_files);
}

//! A base is the oldest section of its partition and holds nothing erased. Returns the records of the bases.
size_t CheckStacks(const Engine& engine)
{
    size_t records{0};
    const auto set{engine.Set()};
    for (const Stack& stack : set->stacks) {
        for (size_t i{0}; i < stack.size(); ++i) {
            if (!stack[i].table->Name().starts_with("base.")) continue;
            BOOST_CHECK_EQUAL(i + 1, stack.size());
            SectionCursor cursor{*stack[i].table, *stack[i].section};
            Record record;
            while (cursor.Next(record)) {
                BOOST_CHECK(record.kind != Kind::Erased);
                ++records;
            }
        }
    }
    return records;
}
} // namespace

BOOST_AUTO_TEST_SUITE(coinsdb_engine_tests)

BOOST_AUTO_TEST_CASE(the_orders_of_the_tables)
{
    {
        using S = PublishState;
        using E = PublishStep;
        BOOST_CHECK(!PUBLISH_TABLE.Next(S::Open, E::WriteSuperblock)); // no superblock ahead of the names it lists
        BOOST_CHECK(!PUBLISH_TABLE.Next(S::Listed, E::WriteSuperblock)); // one superblock a publish
        BOOST_CHECK(!PUBLISH_TABLE.Next(S::Listed, E::SyncFiles));
    }
    {
        using S = RecoverState;
        using E = RecoverStep;
        BOOST_CHECK(!RECOVER_TABLE.Next(S::Start, E::Clean)); // nothing is removed before a superblock is chosen
        BOOST_CHECK(!RECOVER_TABLE.Next(S::SlotsRead, E::Clean));
        BOOST_CHECK(!RECOVER_TABLE.Next(S::Start, E::Create)); // nothing is created before the slots were read
        BOOST_CHECK(!RECOVER_TABLE.Next(S::Chosen, E::Clean)); // nor before the files the superblock lists were found whole
        BOOST_CHECK(!RECOVER_TABLE.Next(S::Chosen, E::Create));
    }
    {
        using S = MergeState;
        using E = MergeStep;
        BOOST_CHECK(!MERGE_TABLE.Next(S::Planned, E::WriteSuperblock)); // no superblock lists a file that is not written
        BOOST_CHECK(!MERGE_TABLE.Next(S::Written, E::WriteSuperblock)); // nor one whose name a power cut may take
        BOOST_CHECK(!MERGE_TABLE.Next(S::Written, E::Retire)); // nothing goes before the superblock that leaves it out
        BOOST_CHECK(!MERGE_TABLE.Next(S::NamesSynced, E::Retire));
        BOOST_CHECK(!MERGE_TABLE.Next(S::Listed, E::WriteSuperblock)); // one superblock a merge
    }
    {
        using S = RetireState;
        using E = RetireStep;
        BOOST_CHECK(!RETIRE_TABLE.Next(S::Unlisted, E::Remove)); // no file is removed while something may name it
        BOOST_CHECK(!RETIRE_TABLE.Next(S::Removed, E::Remove));
    }
}

BOOST_AUTO_TEST_CASE(what_is_written_is_read)
{
    for (const uint32_t page_size : {128U, 256U, 4096U}) {
        FastRandomContext rng{true};
        const Script script{Workload(rng, page_size)};
        const Options options{TestOptions(page_size)};
        MemoryFiles files;
        {
            Engine engine{files, options};
            BOOST_CHECK(Is(engine, State{}));
            uint64_t write_calls{0};
            for (size_t i{0}; i < script.ops.size(); ++i) {
                Apply(engine, script.ops[i]);
                write_calls += !script.ops[i].call.changes.empty();
                // A reader sees every call that returned; the heads are those of the disk.
                CheckCoins(engine, script.visible[i + 1]);
                BOOST_CHECK(engine.BestBlock() == script.durable[i + 1].best_block);
                BOOST_CHECK(engine.HeadBlocks() == script.durable[i + 1].heads);
            }
            const Stats stats{engine.GetStats()};
            BOOST_CHECK_EQUAL(stats.write_calls, write_calls);
            BOOST_CHECK_EQUAL(stats.delta_files, write_calls);
            BOOST_CHECK_EQUAL(stats.base_files, 0U);
            // Eight runs ended with something to say, one without, and two writes were made outside a run.
            BOOST_CHECK_EQUAL(stats.publishes, 10U);
            BOOST_CHECK_EQUAL(stats.generation, 11U);
            CheckNoStrays(files, engine);
        }
        // Opened again, with other options: the database is as it was, and keeps its page size.
        Options other;
        other.page_size = 512;
        Engine engine{files, other};
        BOOST_CHECK_EQUAL(engine.Params().page_size, page_size);
        CheckCoins(engine, script.durable.back().coins);
        BOOST_CHECK(Is(engine, script.durable.back()));
        BOOST_CHECK_EQUAL(engine.GetStats().generation, 11U);
        CheckNoStrays(files, engine);
    }
}

// A write call orders its changes by the head of the transaction id and the output index, and by
// the keys themselves only where two transaction ids share that head. Five that do, their outputs
// in no order and some changed twice, among others that do not.
BOOST_AUTO_TEST_CASE(transaction_ids_that_share_their_head)
{
    const Options options{TestOptions(256)};
    FastRandomContext rng{true};
    MemoryFiles files;
    Engine engine{files, options};
    const uint256 head{rng.rand256()};
    std::vector<uint256> txids;
    while (txids.size() < 5) {
        uint256 txid{rng.rand256()};
        std::copy_n(head.begin(), 8, txid.begin());
        if (engine.GetHasher().Partition(txid) == 7) txids.push_back(txid);
    }
    Call call;
    for (uint32_t i{0}; i < 500; ++i) {
        const Key key{i % 5 == 4 ? rng.rand256() : txids[rng.randrange(txids.size())], uint32_t(rng.randrange(60))};
        if (rng.randrange(4) == 0) {
            call.Erase(key);
        } else {
            call.Put(key, RandomValue(rng, 20));
        }
    }
    engine.WriteCoins(call.changes, call.values);
    Model model;
    call.ApplyTo(model);
    BOOST_CHECK(model.size() > 150 && model.size() < call.changes.size());
    CheckCoins(engine, model);
}

BOOST_AUTO_TEST_CASE(a_new_database_draws_its_salt)
{
    MemoryFiles a, b;
    const Salt first{Engine{a, {}}.Params().salt};
    const Salt second{Engine{b, {}}.Params().salt};
    BOOST_CHECK(first.k0 != second.k0 || first.k1 != second.k1);
    const Salt again{Engine{a, {}}.Params().salt};
    BOOST_CHECK(first.k0 == again.k0 && first.k1 == again.k1);
}

// The power is cut at every file operation of the workload, the creation of the database among
// them, and the disk keeps of the unsynced writes everything, nothing, or everything with the
// last write torn. What opens is the database as the last run that ended left it, or as the call
// under way leaves it if that one ends a run; never something in between.
// Returns what the engine counted over the script when the power stayed on.
static Stats CutPowerEverywhere(Script& script, const Options& options, bool merge_after)
{
    // What a node does after the restart.
    const Call more{script.RandomCall(10)};

    uint64_t operations{0};
    Stats counted;
    {
        MemoryFiles files;
        Engine engine{files, options};
        for (const Op& op : script.ops) Apply(engine, op);
        operations = files.GetCounters().Operations();
        counted = engine.GetStats();
    }
    BOOST_REQUIRE(operations > 100);

    uint64_t opened_before{0}, opened_after{0};
    for (uint64_t cut{0}; cut < operations; ++cut) {
        for (const Loss loss : {Loss::Unsynced, Loss::Torn, Loss::Nothing}) {
            MemoryFiles files;
            files.CutPowerAt(cut);
            //! The calls that returned.
            size_t done{0};
            bool created{false};
            bool went{false};
            try {
                Engine engine{files, options};
                created = true;
                for (; done < script.ops.size(); ++done) Apply(engine, script.ops[done]);
            } catch (const PowerCut&) {
                went = true;
            }
            BOOST_REQUIRE(went);
            files.Restart(loss);

            const State& before{script.durable[done]};
            const State& after{script.durable[created ? done + 1 : done]};
            State expected;
            {
                Engine engine{files, options};
                const bool is_before{Is(engine, before)};
                BOOST_REQUIRE_MESSAGE(is_before || Is(engine, after), "cut " << cut << " in call " << done << " loss " << int(loss));
                // Nothing counts before its superblock is synced. (With a runner that runs the merges
                // where they are handed over, a call goes on behind its superblock.)
                if (loss == Loss::Unsynced && !options.runner) BOOST_CHECK_MESSAGE(is_before, "cut " << cut << " in call " << done);
                ++(is_before ? opened_before : opened_after);
                expected = is_before ? before : after;
                CheckCoins(engine, expected.coins);
                CheckNoStrays(files, engine);
                // The node goes on: a run on top of what it found.
                engine.WriteRun(more.changes, more.values, Block(9), Block(8), /*final=*/false);
                engine.WriteRun({}, {}, Block(9), Block(8), /*final=*/true);
                more.ApplyTo(expected.coins);
                expected.best_block = Block(9);
                expected.heads.clear();
                BOOST_CHECK(Is(engine, expected));
                if (merge_after) {
                    while (engine.MergeOne()) {}
                    CheckCoins(engine, expected.coins);
                    CheckStacks(engine);
                }
            }
            files.Restart(Loss::Unsynced);
            Engine engine{files, options};
            BOOST_CHECK(Is(engine, expected));
            CheckNoStrays(files, engine);
        }
    }
    // Both happened: cuts that lost the call under way, and cuts behind the last byte of a superblock.
    BOOST_CHECK(opened_before > (options.runner ? 0 : operations));
    BOOST_CHECK(opened_after > 0);
    return counted;
}

BOOST_AUTO_TEST_CASE(a_power_cut_leaves_the_end_of_a_run)
{
    const uint32_t page_size{256};
    FastRandomContext rng{true};
    Script script{Workload(rng, page_size)};
    CutPowerEverywhere(script, TestOptions(page_size), /*merge_after=*/false);
}

// The same through merges: a cut while a merge writes its file, between its file and its
// superblock, in the superblock, and in the removal of the files it replaced. A merge changes
// nothing of what the database is, wherever the power goes.
BOOST_AUTO_TEST_CASE(a_power_cut_in_a_merge)
{
    const uint32_t page_size{256};
    for (const bool tasks : {false, true}) {
        FastRandomContext rng{true};
        Script script{MergeWorkload(rng, page_size)};
        InlineRunner runner;
        Options options{MergeWorkloadOptions(page_size)};
        if (tasks) options.runner = &runner;
        const Stats stats{CutPowerEverywhere(script, options, /*merge_after=*/true)};
        // The workload has merges of every kind: of deltas into one, of deltas into the first base of
        // either partition, of a base and its deltas into a new base. Files were removed.
        BOOST_CHECK_MESSAGE(stats.merges > stats.base_merges, stats.merges << " merges, " << stats.base_merges << " of them into a base");
        BOOST_CHECK_MESSAGE(stats.base_merges > 2, stats.base_merges << " merges into a base");
        BOOST_CHECK_MESSAGE(stats.files_removed > 0, stats.files_removed << " files removed");
        BOOST_TEST_MESSAGE("merge workload: " << stats.merges << " merges, " << stats.base_merges << " into a base, " << stats.files_removed << " files removed");
    }
}

// A run of 256 calls: its superblock lists 256 files more and is longer than a page of the disk,
// so a power cut may leave any part of it.
BOOST_AUTO_TEST_CASE(a_torn_superblock_of_several_pages)
{
    const uint32_t page_size{256};
    const Options options{TestOptions(page_size)};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Chunk(20, 1, 0);
    script.Chunk(20, 1, 0);
    script.End(1, 0, /*final=*/true);
    const size_t prefix{script.ops.size()};
    for (int i{0}; i < 256; ++i) script.Chunk(1, 2, 1);
    script.End(2, 1, /*final=*/true);

    {
        MemoryFiles files;
        Engine engine{files, options};
        for (const Op& op : script.ops) Apply(engine, op);
        BOOST_CHECK(std::max(files.Open(SuperblockName(0))->Size(), files.Open(SuperblockName(1))->Size()) > 4096 + 512);
        BOOST_CHECK(Is(engine, script.durable.back()));
    }

    for (uint32_t sixteenths{0}; sixteenths <= 16; ++sixteenths) {
        MemoryFiles files;
        {
            Engine engine{files, options};
            for (size_t i{0}; i + 1 < script.ops.size(); ++i) Apply(engine, script.ops[i]);
            const auto counters{files.GetCounters()};
            // The names are synced, the slot is emptied, and the superblock is the next write.
            files.CutPowerAt(2);
            bool went{false};
            try {
                Apply(engine, script.ops.back());
            } catch (const PowerCut&) {
                went = true;
            }
            BOOST_CHECK(went);
            const auto cut{files.GetCounters()};
            BOOST_CHECK_EQUAL(cut.directory_syncs, counters.directory_syncs + 1);
            BOOST_CHECK_EQUAL(cut.creates, counters.creates + 1);
            BOOST_CHECK_EQUAL(cut.appends, counters.appends);
            BOOST_CHECK_EQUAL(cut.syncs, counters.syncs);
        }
        files.Restart(Loss::Torn, sixteenths);
        Engine engine{files, options};
        // The superblock holds only if all of it was written and nothing else behind it.
        BOOST_CHECK_MESSAGE(Is(engine, script.durable[sixteenths == 16 ? script.ops.size() : prefix]), "torn at " << sixteenths << "/16");
        CheckNoStrays(files, engine);
        BOOST_CHECK_EQUAL(engine.GetStats().delta_files, sixteenths == 16 ? 258U : 2U);
    }
}

BOOST_AUTO_TEST_CASE(a_run_that_never_ends)
{
    const uint32_t page_size{128};
    const Options options{TestOptions(page_size)};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Chunk(30, 1, 0);
    script.End(1, 0, /*final=*/true);
    script.Chunk(20, 2, 1);
    script.Chunk(20, 2, 1);

    MemoryFiles files;
    {
        Engine engine{files, options};
        for (const Op& op : script.ops) Apply(engine, op);
        // Its coins are readable until the engine is closed, and the database is where it was.
        CheckCoins(engine, script.visible.back());
        BOOST_CHECK(engine.BestBlock() == Block(1));
        BOOST_CHECK(engine.HeadBlocks().empty());
        BOOST_CHECK_EQUAL(engine.GetStats().unlisted_files, 2U);
        BOOST_CHECK_EQUAL(CoinsFiles(files), 3U);
    }
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, script.durable.back()));
    BOOST_CHECK(script.durable.back().coins == script.visible[2]);
    BOOST_CHECK_EQUAL(CoinsFiles(files), 1U);
    CheckNoStrays(files, engine);
}

// A write outside a run is on disk when it returns, and brings nothing of a run in flight with it.
BOOST_AUTO_TEST_CASE(a_write_outside_a_run_in_flight)
{
    const uint32_t page_size{128};
    const Options options{TestOptions(page_size)};
    FastRandomContext rng{true};
    const Key kept{rng.rand256(), 0}, spent{rng.rand256(), 1}, both{rng.rand256(), 2}, of_run{rng.rand256(), 3}, outside{rng.rand256(), 4};
    const Value v0{RandomValue(rng, 40)}, v1{RandomValue(rng, 41)}, v2{RandomValue(rng, 42)};

    Call first;
    first.Put(kept, v0);
    first.Put(spent, v0);
    first.Put(both, v0);
    Call run;
    run.Put(both, v1);
    run.Put(of_run, v1);
    run.Erase(kept);
    Call alone;
    alone.Put(both, v2);
    alone.Put(outside, v2);
    alone.Erase(spent);

    MemoryFiles files;
    {
        Engine engine{files, options};
        engine.WriteRun(first.changes, first.values, Block(1), Block(0), /*final=*/true);
        engine.WriteRun(run.changes, run.values, Block(2), Block(1), /*final=*/false);
        engine.WriteCoins(alone.changes, alone.values);
        const Stats stats{engine.GetStats()};
        BOOST_CHECK_EQUAL(stats.delta_files, 3U);
        BOOST_CHECK_EQUAL(stats.unlisted_files, 1U);
        BOOST_CHECK(engine.BestBlock() == Block(1));
        CheckCoins(engine, Model{{both, v2}, {of_run, v1}, {outside, v2}});
    }
    files.Restart(Loss::Unsynced);
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, State{.coins = {{kept, v0}, {both, v2}, {outside, v2}}, .best_block = Block(1), .heads = {}}));
    CheckNoStrays(files, engine);
    BOOST_CHECK_EQUAL(engine.GetStats().delta_files, 2U);
}

BOOST_AUTO_TEST_CASE(a_damaged_superblock)
{
    const uint32_t page_size{128};
    const Options options{TestOptions(page_size)};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Chunk(30, 1, 0);
    script.End(1, 0, /*final=*/true);
    script.Chunk(20, 2, 1);
    script.End(2, 1, /*final=*/true);

    MemoryFiles files;
    {
        Engine engine{files, options};
        for (const Op& op : script.ops) Apply(engine, op);
        BOOST_CHECK_EQUAL(engine.GetStats().generation, 3U);
    }
    // The slot of the newest superblock returns something else than was written: the database is
    // the one of the superblock before, and what the newest listed beyond it goes.
    files.Damage(SuperblockName(0), 21);
    {
        Engine engine{files, options};
        BOOST_CHECK(Is(engine, script.durable[2]));
        BOOST_CHECK_EQUAL(engine.GetStats().generation, 2U);
        CheckNoStrays(files, engine);
        BOOST_CHECK_EQUAL(CoinsFiles(files), 1U);
        // The next superblock goes to the damaged slot.
        Apply(engine, script.ops[2]);
        Apply(engine, script.ops[3]);
        BOOST_CHECK(Is(engine, script.durable[4]));
    }
    {
        Engine engine{files, options};
        BOOST_CHECK(Is(engine, script.durable[4]));
        BOOST_CHECK_EQUAL(engine.GetStats().generation, 3U);
    }
    // Both slots damaged beside files of coins: not a database, and not an empty one either.
    files.Damage(SuperblockName(0), 21);
    files.Damage(SuperblockName(1), 40);
    BOOST_CHECK_THROW((Engine{files, options}), Corruption);
    BOOST_CHECK_EQUAL(CoinsFiles(files), 2U);

    // A listed file that is not there. The open that fails removes nothing: a file of coins the
    // superblock does not list goes only once the listed ones were found whole.
    MemoryFiles other;
    {
        Engine engine{other, options};
        for (const Op& op : script.ops) Apply(engine, op);
    }
    const auto put{[&](MemoryFiles& into, const std::string& name) {
        into.Create(name)->Sync();
        into.SyncDirectory();
    }};
    const auto has{[](MemoryFiles& in, const std::string& name) {
        const auto names{in.List()};
        return std::ranges::find(names, name) != names.end();
    }};
    put(other, DeltaFileName(77));
    other.Remove(DeltaFileName(1));
    BOOST_CHECK_THROW((Engine{other, options}), Corruption);
    BOOST_CHECK(has(other, DeltaFileName(77)));

    // Only the names the database gives its files are its to remove.
    MemoryFiles named;
    {
        Engine engine{named, options};
        for (const Op& op : script.ops) Apply(engine, op);
    }
    const std::vector<std::string> foreign{DeltaFileName(1) + ".bak", "delta.1", "delta.", "base.00." + DeltaFileName(1).substr(6) + "x",
                                           "base.0.000000000001", "delta.00000000000a", "superblock.2", "CURRENT"};
    for (const std::string& name : foreign) {
        put(named, name);
        BOOST_CHECK(!IsDatabaseFile(name));
    }
    put(named, DeltaFileName(77));
    put(named, BaseFileName(63, 78));
    BOOST_CHECK(IsDatabaseFile(DeltaFileName(77)) && IsDatabaseFile(BaseFileName(63, 78)) && IsDatabaseFile(DeltaFileName(1234567890123)));
    BOOST_CHECK(IsDatabaseFile(SuperblockName(0)) && IsDatabaseFile(SuperblockName(1)));
    {
        Engine engine{named, options};
        BOOST_CHECK(Is(engine, script.durable.back()));
    }
    for (const std::string& name : foreign) BOOST_CHECK(has(named, name));
    BOOST_CHECK(!has(named, DeltaFileName(77)));
    BOOST_CHECK(!has(named, BaseFileName(63, 78)));
}

// Write calls of every kind, merges between them and inside runs, and opens, at random. A reader
// sees what the calls made, and an open what the last superblock listed.
BOOST_AUTO_TEST_CASE(merges_at_random_points)
{
    struct Round {
        //! Merges as tasks, run inside the write calls, beside those the script asks for.
        bool tasks;
        uint32_t partitions;
        uint64_t delta_cap;
        uint32_t file_ceiling;
    };
    const uint64_t no_cap{std::numeric_limits<uint64_t>::max()};
    const Round rounds[]{
        {.tasks = false, .partitions = PARTITIONS, .delta_cap = no_cap, .file_ceiling = 512},
        {.tasks = false, .partitions = 3, .delta_cap = no_cap, .file_ceiling = 512},
        {.tasks = true, .partitions = 3, .delta_cap = no_cap, .file_ceiling = 512},
        {.tasks = true, .partitions = PARTITIONS, .delta_cap = 3000, .file_ceiling = 512},
        {.tasks = false, .partitions = 3, .delta_cap = no_cap, .file_ceiling = 3},
        {.tasks = true, .partitions = PARTITIONS, .delta_cap = no_cap, .file_ceiling = 3},
    };
    for (const Round& round : rounds) {
        const uint32_t page_size{256};
        FastRandomContext rng{true};
        InlineRunner runner;
        Options options{MergeOptions(page_size)};
        if (round.tasks) options.runner = &runner;
        options.delta_cap = round.delta_cap;
        options.file_ceiling = round.file_ceiling;
        MemoryFiles files;
        Script script{rng, page_size};
        script.partitions = round.partitions;
        auto engine{std::make_unique<Engine>(files, options)};
        //! Over all the opens.
        uint64_t merges{0}, base_merges{0}, removed{0};
        const auto count{[&] {
            const Stats stats{engine->GetStats()};
            merges += stats.merges;
            base_merges += stats.base_merges;
            removed += stats.files_removed;
        }};
        uint8_t height{0};
        for (int step{0}; step < 300; ++step) {
            const auto roll{rng.randrange(20)};
            if (roll == 19) {
                // Closed and opened: what a run in flight wrote is gone.
                count();
                engine.reset();
                files.Restart(Loss::Unsynced);
                engine = std::make_unique<Engine>(files, options);
                script.visible.back() = script.durable.back().coins;
                BOOST_REQUIRE(Is(*engine, script.durable.back()));
                CheckNoStrays(files, *engine);
                CheckStacks(*engine);
                continue;
            }
            if (roll < 8) {
                script.Chunk(1 + int(rng.randrange(5)), height + 1, height);
            } else if (roll < 10) {
                script.End(height + 1, height, /*final=*/true);
                ++height;
            } else if (roll == 10) {
                script.End(height + 1, height, /*final=*/false);
            } else if (roll == 11) {
                script.Last(1 + int(rng.randrange(5)), height + 1, height);
                ++height;
            } else if (roll < 15) {
                script.Coins(1 + int(rng.randrange(4)));
            } else {
                script.Merge(1 + int(rng.randrange(3)));
            }
            Apply(*engine, script.ops.back());
            CheckCoins(*engine, script.visible.back());
            BOOST_REQUIRE(engine->BestBlock() == script.durable.back().best_block);
            BOOST_REQUIRE(engine->HeadBlocks() == script.durable.back().heads);
            if (step % 8 == 0) CheckStacks(*engine);
        }
        // The run in flight ends, and everything is merged into the bases.
        script.End(height + 1, height, /*final=*/true);
        Apply(*engine, script.ops.back());
        engine->RequestFullMerge();
        while (engine->MergeOne()) {}
        count();
        BOOST_CHECK_EQUAL(engine->GetStats().delta_files, 0U);
        CheckCoins(*engine, script.visible.back());
        BOOST_CHECK_EQUAL(CheckStacks(*engine), script.visible.back().size());
        BOOST_CHECK(merges > base_merges);
        BOOST_CHECK(base_merges > round.partitions);
        BOOST_CHECK(removed > 0);
        engine.reset();
        files.Restart(Loss::Unsynced);
        Engine again{files, options};
        BOOST_CHECK(Is(again, script.durable.back()));
        CheckNoStrays(files, again);
    }
}

// The superblock before the newest is a database as well, should the newest not be readable: the
// files it lists are on disk for as long as it is in its slot, whatever was merged since.
BOOST_AUTO_TEST_CASE(the_superblock_before_still_opens)
{
    const uint32_t page_size{256};
    FastRandomContext rng{true};
    Script script{MergeWorkload(rng, page_size)};
    const Call more{script.RandomCall(10)};
    const Options options{MergeWorkloadOptions(page_size)};
    uint64_t fell_back{0}, tried{0};
    for (size_t prefix{1}; prefix <= script.ops.size(); ++prefix) {
        for (const int slot : {0, 1}) {
            MemoryFiles files;
            uint64_t generation{0};
            {
                Engine engine{files, options};
                for (size_t i{0}; i < prefix; ++i) Apply(engine, script.ops[i]);
                generation = engine.GetStats().generation;
            }
            // Both slots hold a superblock from the second on.
            if (generation < 2) continue;
            ++tried;
            files.Damage(SuperblockName(slot), 21);
            State expected;
            {
                Engine engine{files, options};
                const uint64_t opened{engine.GetStats().generation};
                BOOST_REQUIRE(opened == generation || opened + 1 == generation);
                fell_back += opened < generation;
                // What a call before this one left.
                size_t at{prefix};
                while (at > 0 && !Is(engine, script.durable[at])) --at;
                BOOST_REQUIRE_MESSAGE(Is(engine, script.durable[at]), "after " << prefix << " calls, slot " << slot);
                expected = script.durable[at];
                CheckCoins(engine, expected.coins);
                CheckNoStrays(files, engine);
                CheckStacks(engine);
                // The node goes on, and the merges with it.
                engine.WriteRun(more.changes, more.values, Block(9), Block(8), /*final=*/true);
                more.ApplyTo(expected.coins);
                expected.best_block = Block(9);
                expected.heads.clear();
                while (engine.MergeOne()) {}
                BOOST_CHECK(Is(engine, expected));
            }
            files.Restart(Loss::Unsynced);
            Engine engine{files, options};
            BOOST_CHECK(Is(engine, expected));
            CheckNoStrays(files, engine);
        }
    }
    // One of the two slots held the newest each time.
    BOOST_CHECK_EQUAL(fell_back * 2, tried);
    BOOST_CHECK(tried > 20);
}

// A reader that holds a set goes on reading the files it names after they were merged away. They
// are removed when the reader is gone, by the next merge or sweep.
BOOST_AUTO_TEST_CASE(a_cursor_held_across_a_rewrite)
{
    const uint32_t page_size{256};
    const Options options{MergeOptions(page_size)};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Chunk(20, 1, 0);
    script.Chunk(25, 1, 0);
    script.End(1, 0, /*final=*/true);
    script.Last(20, 2, 1);

    MemoryFiles files;
    Engine engine{files, options};
    for (size_t i{0}; i < 3; ++i) Apply(engine, script.ops[i]);
    const Model old{script.visible[3]};
    auto set{engine.Set()};
    std::optional<SetCursor> cursor{std::in_place, set};
    Model read;
    Key key;
    Bytes value;
    while (read.size() < old.size() / 2) {
        BOOST_REQUIRE(cursor->Next(key, value));
        read.emplace(key, Value(value.begin(), value.end()));
    }

    // More is written, and every partition is rewritten into a base.
    Apply(engine, script.ops[3]);
    engine.RequestFullMerge();
    while (engine.MergeOne()) {}
    Stats stats{engine.GetStats()};
    BOOST_CHECK_EQUAL(stats.delta_files, 0U);
    // The two files of the reader's set stay. The third may be gone already: a later merge of
    // another partition wrote the superblock after the one that left it out.
    BOOST_CHECK_EQUAL(stats.retired_files + stats.files_removed, 3U);
    BOOST_CHECK(stats.retired_files >= 2);
    // One more superblock, and neither slot lists the three files. The one the reader does not hold goes.
    engine.WriteRun({}, {}, Block(3), Block(2), /*final=*/true);
    BOOST_CHECK(!engine.MergeOne());
    stats = engine.GetStats();
    BOOST_CHECK_EQUAL(stats.retired_files, 2U);
    BOOST_CHECK_EQUAL(stats.files_removed, 1U);
    BOOST_CHECK_EQUAL(CoinsFiles(files), stats.base_files + 2);

    // The reader finds what it would have found, by cursor and by key.
    while (cursor->Next(key, value)) read.emplace(key, Value(value.begin(), value.end()));
    BOOST_CHECK(read == old);
    Value found;
    for (const auto& [old_key, expected] : old) BOOST_CHECK(engine.Get(*set, old_key, found) && found == expected);
    CheckCoins(engine, script.visible.back());

    // The cursor alone keeps the files.
    set.reset();
    BOOST_CHECK(!engine.MergeOne());
    BOOST_CHECK_EQUAL(engine.GetStats().retired_files, 2U);
    cursor.reset();
    BOOST_CHECK(!engine.MergeOne());
    stats = engine.GetStats();
    BOOST_CHECK_EQUAL(stats.retired_files, 0U);
    BOOST_CHECK_EQUAL(stats.files_removed, 3U);
    CheckNoStrays(files, engine);
    CheckCoins(engine, script.visible.back());
}

// Four threads write the calls of a run at once, run after run, while two threads read and a pool
// of two merges. No call fails, no reader misses a coin, and the database is what the calls made.
BOOST_AUTO_TEST_CASE(four_writers_at_once_with_lookups_running)
{
    const uint32_t page_size{256};
    PoolRunner runner{2};
    Options options{MergeOptions(page_size)};
    options.runner = &runner;
    options.delta_cap = 40'000;
    MemoryFiles files;
    FastRandomContext rng{true};
    Model model;
    uint256 best;
    {
        Engine engine{files, options};
        // Coins that stay as they are: what the readers look for.
        Model fixed;
        {
            Call call;
            for (uint32_t i{0}; i < 300; ++i) call.Put({rng.rand256(), i % 4}, RandomValue(rng, 20 + rng.randrange(40)));
            call.ApplyTo(fixed);
            engine.WriteRun(call.changes, call.values, Block(1), Block(0), /*final=*/true);
        }
        model = fixed;

        std::atomic<bool> stop{false};
        std::atomic<uint64_t> failures{0}, passes{0};
        std::vector<std::thread> readers;
        for (int r{0}; r < 2; ++r) {
            readers.emplace_back([&] {
                Value found;
                while (!stop) {
                    for (const auto& [key, expected] : fixed) {
                        if (!engine.Get(key, found) || found != expected) ++failures;
                    }
                    // A cursor finds them all as well, among the coins of the writers.
                    SetCursor cursor{engine.Set()};
                    Key key;
                    Bytes value;
                    size_t seen{0};
                    while (cursor.Next(key, value)) {
                        const auto it{fixed.find(key)};
                        if (it == fixed.end()) continue;
                        ++seen;
                        if (!std::ranges::equal(value, it->second)) ++failures;
                    }
                    if (seen != fixed.size()) ++failures;
                    ++passes;
                }
            });
        }

        //! The coins of each writer. No two writers change the same coin.
        std::array<std::vector<Key>, 4> own;
        const int runs{40};
        for (int run{0}; run < runs; ++run) {
            std::array<Call, 4> calls;
            for (uint32_t w{0}; w < 4; ++w) {
                Call& call{calls[w]};
                // Of its coins a writer spends some and changes some, and it makes new ones.
                for (int i{0}; i < 3 && !own[w].empty(); ++i) {
                    const size_t at{rng.randrange(own[w].size())};
                    call.Erase(own[w][at]);
                    own[w].erase(own[w].begin() + at);
                }
                for (int i{0}; i < 3 && !own[w].empty(); ++i) call.Put(own[w][rng.randrange(own[w].size())], RandomValue(rng, 30));
                for (int i{0}; i < 15; ++i) {
                    own[w].push_back({rng.rand256(), w});
                    call.Put(own[w].back(), RandomValue(rng, 20 + rng.randrange(40)));
                }
                call.ApplyTo(model);
            }
            best = Block(uint8_t(run + 2));
            const uint256 old{Block(uint8_t(run + 1))};
            std::vector<std::thread> writers;
            for (uint32_t w{0}; w < 4; ++w) {
                writers.emplace_back([&, w] {
                    try {
                        engine.WriteRun(calls[w].changes, calls[w].values, best, old, /*final=*/false);
                    } catch (const std::runtime_error&) {
                        ++failures;
                    }
                });
            }
            for (std::thread& writer : writers) writer.join();
            engine.WriteRun({}, {}, best, old, /*final=*/true);
            if (run == runs / 2) {
                runner.Wait();
                BOOST_CHECK(engine.GetStats().merges > 0);
            }
        }
        stop = true;
        for (std::thread& reader : readers) reader.join();
        BOOST_CHECK_EQUAL(failures.load(), 0U);
        BOOST_CHECK(passes.load() > 0);
        CheckCoins(engine, model);
        CheckStacks(engine);
        // Closed with merges under way: they are given up.
    }
    files.Restart(Loss::Unsynced);
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, State{.coins = model, .best_block = best, .heads = {}}));
    CheckNoStrays(files, engine);
}

// The cap counts what a superblock lists. A run of any size writes its files without a wait and
// without a merge touching them; the merges come when its end lists them.
BOOST_AUTO_TEST_CASE(a_run_larger_than_the_cap)
{
    const uint32_t page_size{256};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Last(40, 1, 0);
    for (int i{0}; i < 8; ++i) script.Chunk(40, 2, 1);
    script.End(2, 1, /*final=*/true);

    Options options{TestOptions(page_size)};
    // No merge by sizes.
    options.tier_width = 1000;
    options.rewrite_percent = 1'000'000;
    {
        // The cap is what the first run leaves.
        MemoryFiles files;
        Engine engine{files, options};
        Apply(engine, script.ops[0]);
        options.delta_cap = engine.GetStats().listed_delta_bytes;
    }
    BOOST_REQUIRE(options.delta_cap > 0);
    InlineRunner runner;
    options.runner = &runner;
    MemoryFiles files;
    Engine engine{files, options};
    Apply(engine, script.ops[0]);
    Stats stats{engine.GetStats()};
    BOOST_CHECK_EQUAL(stats.listed_delta_bytes, options.delta_cap);
    BOOST_CHECK_EQUAL(stats.merges, 0U);
    for (size_t i{1}; i <= 8; ++i) {
        Apply(engine, script.ops[i]);
        stats = engine.GetStats();
        BOOST_CHECK_EQUAL(stats.unlisted_files, i);
        BOOST_CHECK_EQUAL(stats.listed_delta_bytes, options.delta_cap);
        BOOST_CHECK_EQUAL(stats.merges, 0U);
        BOOST_CHECK_EQUAL(stats.waits, 0U);
    }
    BOOST_CHECK(stats.delta_bytes > 5 * options.delta_cap);
    CheckCoins(engine, script.visible[9]);
    // The end of the run lists its files, and the merges bring the listed deltas under the cap.
    Apply(engine, script.ops[9]);
    stats = engine.GetStats();
    BOOST_CHECK(stats.merges > 0);
    BOOST_CHECK_EQUAL(stats.merges, stats.base_merges);
    BOOST_CHECK(stats.listed_delta_bytes <= options.delta_cap);
    BOOST_CHECK_EQUAL(stats.waits, 0U);
    CheckCoins(engine, script.visible.back());
    CheckStacks(engine);
}

// The cap grows with the bases: deltas over its bytes stay as they are while they are under its
// percent of the bases, and are folded into the bases once they are over that as well.
BOOST_AUTO_TEST_CASE(the_cap_grows_with_the_bases)
{
    const uint32_t page_size{256};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.partitions = 3;
    script.Last(120, 1, 0);
    script.Last(2, 2, 1);
    for (uint8_t i{0}; i < 6; ++i) script.Last(80, 3 + i, 2 + i);

    Options options{TestOptions(page_size)};
    // No merge by sizes, and every listed delta is over the bytes of the cap.
    options.tier_width = 1000;
    options.rewrite_percent = 1'000'000;
    options.delta_cap = 0;
    InlineRunner runner;
    options.runner = &runner;
    MemoryFiles files;
    {
        // All is merged into bases.
        Engine engine{files, options};
        Apply(engine, script.ops[0]);
        const Stats stats{engine.GetStats()};
        BOOST_CHECK_EQUAL(stats.listed_delta_bytes, 0U);
        BOOST_CHECK(stats.base_bytes > 0);
    }
    options.cap_percent = 100;
    Engine engine{files, options};
    // A run that changes less than the bases hold.
    Apply(engine, script.ops[1]);
    Stats stats{engine.GetStats()};
    BOOST_CHECK(stats.listed_delta_bytes > 0);
    BOOST_CHECK(stats.listed_delta_bytes < stats.base_bytes);
    BOOST_CHECK_EQUAL(stats.merges, 0U);
    // Runs that together change more.
    for (size_t i{2}; i < script.ops.size(); ++i) Apply(engine, script.ops[i]);
    stats = engine.GetStats();
    BOOST_CHECK(stats.merges > 0);
    BOOST_CHECK_EQUAL(stats.merges, stats.base_merges);
    BOOST_CHECK(stats.listed_delta_bytes <= stats.base_bytes);
    BOOST_CHECK_EQUAL(stats.waits, 0U);
    CheckCoins(engine, script.visible.back());
    CheckStacks(engine);
}

// Over the cap a write call waits for the merges that are at the runner, and goes on when they
// brought the listed deltas down.
BOOST_AUTO_TEST_CASE(a_write_call_waits_over_the_cap)
{
    const uint32_t page_size{256};
    DeferredRunner runner;
    Options options{MergeOptions(page_size)};
    options.runner = &runner;
    // Every listed delta is over it.
    options.delta_cap = 0;
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Last(30, 1, 0);
    script.Chunk(10, 2, 1);
    script.End(2, 1, /*final=*/true);

    MemoryFiles files;
    Engine engine{files, options};
    Apply(engine, script.ops[0]);
    BOOST_CHECK_EQUAL(runner.Count(), 2U);
    std::atomic<bool> returned{false};
    std::thread writer{[&] {
        Apply(engine, script.ops[1]);
        returned = true;
    }};
    while (engine.GetStats().waits == 0 && !returned) std::this_thread::yield();
    // The tasks have not run: the call is still waiting, and has written nothing.
    BOOST_CHECK(!returned);
    BOOST_CHECK_EQUAL(engine.GetStats().write_calls, 1U);
    BOOST_CHECK_EQUAL(engine.GetStats().merges, 0U);
    runner.RunAll();
    writer.join();
    Stats stats{engine.GetStats()};
    BOOST_CHECK_EQUAL(stats.waits, 1U);
    BOOST_CHECK(stats.merges > 0);
    BOOST_CHECK_EQUAL(stats.listed_delta_bytes, 0U);
    BOOST_CHECK_EQUAL(stats.write_calls, 2U);
    BOOST_CHECK_EQUAL(stats.unlisted_files, 1U);

    Apply(engine, script.ops[2]);
    runner.RunAll();
    stats = engine.GetStats();
    BOOST_CHECK_EQUAL(stats.waits, 1U);
    BOOST_CHECK_EQUAL(stats.delta_files, 0U);
    CheckCoins(engine, script.visible.back());
    CheckStacks(engine);
}

// A file stays while one of its sections is part of the database. A partition that was written
// once and never again keeps the file of that write, whatever is merged around it, until there
// are more delta files than the ceiling: then that section is merged for the sake of the file.
BOOST_AUTO_TEST_CASE(a_section_pins_its_file_up_to_the_ceiling)
{
    const uint32_t page_size{256};
    Options options{TestOptions(page_size)};
    options.tier_width = 3;
    options.rewrite_percent = 1'000'000;
    options.file_ceiling = 3;
    const uint32_t busy{5}, quiet{40};
    FastRandomContext rng{true};
    Model model;
    MemoryFiles files;
    {
        Engine engine{files, options};
        //! A write outside a run: so many coins of the busy partition, and one of the quiet one if asked.
        const auto write{[&](uint32_t coins, bool with_quiet) {
            Call call;
            for (uint32_t i{0}; i < coins; ++i) call.Put(InPartition(rng, engine.GetHasher(), busy, i), RandomValue(rng, 40));
            if (with_quiet) call.Put(InPartition(rng, engine.GetHasher(), quiet, 0), RandomValue(rng, 40));
            engine.WriteCoins(call.changes, call.values);
            call.ApplyTo(model);
        }};
        const auto there{[&](const std::string& name) {
            const auto names{files.List()};
            return std::ranges::find(names, name) != names.end();
        }};

        write(2, /*with_quiet=*/true);
        std::string pinned;
        for (const std::string& name : files.List()) {
            if (name.starts_with("delta.")) pinned = name;
        }
        BOOST_REQUIRE(!pinned.empty());
        write(4, /*with_quiet=*/false);
        write(8, /*with_quiet=*/false);
        // The three sections of the busy partition are merged, by their sizes. The quiet one has a
        // single section, which no size says to merge.
        BOOST_CHECK(engine.MergeOne());
        BOOST_CHECK(!engine.MergeOne());
        Stats stats{engine.GetStats()};
        BOOST_CHECK_EQUAL(stats.base_files, 1U);
        BOOST_CHECK_EQUAL(stats.delta_files, 1U);
        BOOST_CHECK_EQUAL(stats.retired_files, 2U);
        write(2, /*with_quiet=*/false);
        write(2, /*with_quiet=*/false);
        // Three delta files: at the ceiling, not past it. The two that were merged away are gone.
        BOOST_CHECK(!engine.MergeOne());
        stats = engine.GetStats();
        BOOST_CHECK_EQUAL(stats.delta_files, 3U);
        BOOST_CHECK_EQUAL(stats.files_removed, 2U);
        BOOST_CHECK(there(pinned));

        // A fourth: the oldest is to go, and the quiet partition is merged for it.
        write(2, /*with_quiet=*/false);
        BOOST_CHECK(engine.MergeOne());
        stats = engine.GetStats();
        BOOST_CHECK_EQUAL(stats.merges, 2U);
        BOOST_CHECK_EQUAL(stats.base_merges, 2U);
        BOOST_CHECK_EQUAL(stats.base_files, 2U);
        BOOST_CHECK_EQUAL(stats.delta_files, 3U);
        BOOST_CHECK_EQUAL(stats.retired_files, 1U);
        BOOST_CHECK(there(pinned));
        // Under the ceiling the sizes decide again: the three deltas of the busy partition become
        // one, and with the superblock of that merge the file is listed by none and removed.
        BOOST_CHECK(engine.MergeOne());
        stats = engine.GetStats();
        BOOST_CHECK_EQUAL(stats.merges, 3U);
        BOOST_CHECK_EQUAL(stats.base_merges, 2U);
        BOOST_CHECK_EQUAL(stats.delta_files, 1U);
        BOOST_CHECK(!there(pinned));
        CheckCoins(engine, model);
        CheckStacks(engine);
    }
    files.Restart(Loss::Unsynced);
    Engine engine{files, options};
    BOOST_CHECK(Dump(engine) == model);
    CheckNoStrays(files, engine);
}

// A merge takes its time, and write calls go on beside it. What they list in the meantime, files
// and heads, the superblock of the merge lists as well.
BOOST_AUTO_TEST_CASE(write_calls_during_a_merge)
{
    const uint32_t page_size{256};
    const Options options{MergeOptions(page_size)};
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.partitions = 1;
    script.Chunk(10, 1, 0);
    script.Last(10, 1, 0);
    script.Chunk(5, 2, 1);
    const size_t before{script.ops.size()};
    script.Chunk(5, 2, 1);
    script.End(2, 1, /*final=*/true);
    script.Coins(5);

    MemoryFiles memory;
    HookFiles files{memory};
    {
        Engine engine{files, options};
        for (size_t i{0}; i < before; ++i) Apply(engine, script.ops[i]);
        // The rest of the calls is made when the merge creates its file: a call of the run in
        // flight, the end of that run, and a write outside a run.
        bool armed{true};
        files.on_create = [&](const std::string& name) {
            if (!armed || !name.starts_with("base.")) return;
            armed = false;
            for (size_t i{before}; i < script.ops.size(); ++i) Apply(engine, script.ops[i]);
        };
        engine.RequestFullMerge();
        const uint64_t generation{engine.GetStats().generation};
        BOOST_CHECK(engine.MergeOne());
        BOOST_CHECK(!armed);
        const Stats stats{engine.GetStats()};
        // The merge took the two files that were listed when it began.
        BOOST_CHECK_EQUAL(stats.base_files, 1U);
        BOOST_CHECK_EQUAL(stats.delta_files, 3U);
        BOOST_CHECK_EQUAL(stats.unlisted_files, 0U);
        BOOST_CHECK_EQUAL(stats.retired_files, 2U);
        BOOST_CHECK_EQUAL(stats.generation, generation + 3);
        CheckCoins(engine, script.visible.back());
        BOOST_CHECK(Is(engine, script.durable.back()));
        CheckStacks(engine);
    }
    memory.Restart(Loss::Unsynced);
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, script.durable.back()));
    CheckNoStrays(memory, engine);
    BOOST_CHECK_EQUAL(engine.GetStats().base_files, 1U);
    BOOST_CHECK_EQUAL(engine.GetStats().delta_files, 3U);
}

// A merge in a task that fails is the last, and no write call with changes is taken after it:
// the deltas would grow without end. The database is as the last superblock left it.
BOOST_AUTO_TEST_CASE(a_merge_that_fails)
{
    const uint32_t page_size{256};
    InlineRunner runner;
    Options options{MergeOptions(page_size)};
    options.runner = &runner;
    // Every listed delta is over it: all is merged into bases behind each superblock.
    options.delta_cap = 0;
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Last(30, 1, 0);
    const Call more{script.RandomCall(5)};
    const auto says_why{[](const FileError& e) { return std::string{e.what()}.find("no space left") != std::string::npos; }};

    MemoryFiles memory;
    HookFiles files{memory};
    int bases{0};
    files.on_create = [&](const std::string& name) {
        if (name.starts_with("base.") && ++bases == 3) throw FileError{"no space left"};
    };
    {
        Engine engine{files, options};
        // The call that ends the run hands the merges out and returns, whatever becomes of them.
        Apply(engine, script.ops[0]);
        BOOST_CHECK_EQUAL(engine.GetStats().merges, 2U);
        CheckCoins(engine, script.visible.back());
        BOOST_CHECK_EXCEPTION(engine.WriteRun(more.changes, more.values, Block(2), Block(1), /*final=*/false), FileError, says_why);
        BOOST_CHECK_EXCEPTION(engine.WriteCoins(more.changes, more.values), FileError, says_why);
        const Stats stats{engine.GetStats()};
        BOOST_CHECK_EQUAL(stats.write_calls, 1U);
        BOOST_CHECK_EQUAL(stats.merges, 2U);
        CheckCoins(engine, script.visible.back());
    }
    memory.Restart(Loss::Unsynced);
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, script.durable.back()));
    CheckNoStrays(memory, engine);
    BOOST_CHECK_EQUAL(engine.GetStats().base_files, 2U);
    // The node goes on, and the merges with it.
    engine.WriteRun(more.changes, more.values, Block(2), Block(1), /*final=*/true);
    Model model{script.visible.back()};
    more.ApplyTo(model);
    CheckCoins(engine, model);
    BOOST_CHECK_EQUAL(engine.GetStats().delta_files, 0U);
    CheckStacks(engine);
}

// Tasks that are still at the runner when the engine is closed do nothing when they are run.
BOOST_AUTO_TEST_CASE(tasks_left_at_the_runner)
{
    const uint32_t page_size{256};
    DeferredRunner runner;
    Options options{MergeOptions(page_size)};
    options.runner = &runner;
    options.delta_cap = 0;
    FastRandomContext rng{true};
    Script script{rng, page_size};
    script.Last(30, 1, 0);

    MemoryFiles files;
    {
        Engine engine{files, options};
        Apply(engine, script.ops[0]);
        BOOST_CHECK_EQUAL(runner.Count(), 2U);
    }
    const uint64_t operations{files.GetCounters().Operations()};
    const uint64_t reads{files.GetCounters().reads};
    runner.RunAll();
    BOOST_CHECK_EQUAL(runner.Count(), 0U);
    BOOST_CHECK_EQUAL(files.GetCounters().Operations(), operations);
    BOOST_CHECK_EQUAL(files.GetCounters().reads, reads);
    Engine engine{files, options};
    BOOST_CHECK(Is(engine, script.durable.back()));
    BOOST_CHECK_EQUAL(engine.GetStats().base_files, 0U);
}

// Everything merged: a partition is its base and nothing else, a lookup asks no filter and reads
// one page, and of what was erased nothing is left in the files.
BOOST_AUTO_TEST_CASE(a_full_merge_leaves_the_bases)
{
    for (const bool tasks : {false, true}) {
        const uint32_t page_size{256};
        FastRandomContext rng{true};
        const Script script{Workload(rng, page_size)};
        const Model& model{script.visible.back()};
        InlineRunner runner;
        Options options{TestOptions(page_size)};
        // No merge that was not asked for.
        options.tier_width = 1000;
        options.rewrite_percent = 1'000'000;
        if (tasks) options.runner = &runner;
        MemoryFiles files;
        {
            Engine engine{files, options};
            for (const Op& op : script.ops) Apply(engine, op);
            BOOST_CHECK_EQUAL(engine.GetStats().merges, 0U);
            engine.RequestFullMerge();
            if (!tasks) {
                while (engine.MergeOne()) {}
            }
            const Stats stats{engine.GetStats()};
            BOOST_CHECK_EQUAL(stats.delta_files, 0U);
            BOOST_CHECK(stats.base_files > 0 && stats.base_files <= PARTITIONS);
            // A partition of which nothing is left has no base.
            BOOST_CHECK_EQUAL(stats.merges, stats.base_merges);
            BOOST_CHECK(stats.base_files <= stats.merges);
            BOOST_CHECK_EQUAL(stats.listed_delta_bytes, 0U);
            BOOST_CHECK_EQUAL(CheckStacks(engine), model.size());

            Value value;
            for (const auto& [key, expected] : model) BOOST_CHECK(engine.Get(key, value) && value == expected);
            const Stats after{engine.GetStats()};
            BOOST_CHECK_EQUAL(after.lookups - stats.lookups, model.size());
            BOOST_CHECK_EQUAL(after.found - stats.found, model.size());
            BOOST_CHECK_EQUAL(after.filters_asked, stats.filters_asked);
            BOOST_CHECK_EQUAL(after.pages_read - stats.pages_read, model.size());
            BOOST_CHECK(Dump(engine) == model);

            // Asked again, there is nothing to do.
            engine.RequestFullMerge();
            BOOST_CHECK(!engine.MergeOne());
            BOOST_CHECK_EQUAL(engine.GetStats().merges, stats.merges);
        }
        files.Restart(Loss::Unsynced);
        Engine engine{files, options};
        BOOST_CHECK(Is(engine, script.durable.back()));
        CheckNoStrays(files, engine);
    }
}

BOOST_AUTO_TEST_SUITE_END()
