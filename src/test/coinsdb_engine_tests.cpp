// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/engine.h>
#include <coinsdb/files_memory.h>
#include <coinsdb/machines.h>

#include <random.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <optional>
#include <string>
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
    return options;
}

Value RandomValue(FastRandomContext& rng, size_t size)
{
    Value value(size);
    for (std::byte& b : value) b = std::byte(rng.randbits(8));
    return value;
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
};

void Apply(Engine& engine, const Op& op)
{
    if (op.standalone) {
        engine.WriteCoins(op.call.changes, op.call.values);
    } else {
        engine.WriteRun(op.call.changes, op.call.values, op.new_head, op.old_head, op.final);
    }
}

//! A sequence of write calls, with what a reader sees and what the disk holds after each.
struct Script {
    FastRandomContext& rng;
    const uint32_t page_size;
    std::vector<Op> ops;
    //! [i]: what a reader sees once i calls have returned.
    std::vector<Model> visible{Model{}};
    //! [i]: what the database on disk is once i calls have returned.
    std::vector<State> durable{State{}};

    Script(FastRandomContext& rng_in, uint32_t page_size_in) : rng{rng_in}, page_size{page_size_in} {}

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
        call.Erase({rng.rand256(), 7});
        for (int tx{0}; tx < txids; ++tx) {
            const uint256 txid{rng.rand256()};
            const int outputs{rng.randrange(10) == 0 ? 1 + int(rng.randrange(30)) : 1 + int(rng.randrange(3))};
            for (int n{0}; n < outputs; ++n) {
                const bool large{rng.randrange(40) == 0};
                call.Put({txid, uint32_t(n)}, RandomValue(rng, large ? page_size + rng.randrange(page_size) : 20 + rng.randrange(40)));
            }
        }
        // Twice in one call: the later change is the one.
        const Key twice{rng.rand256(), 1};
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
    BOOST_CHECK_EQUAL(CoinsFiles(files), stats.base_files + stats.delta_files);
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
BOOST_AUTO_TEST_CASE(a_power_cut_leaves_the_end_of_a_run)
{
    const uint32_t page_size{256};
    FastRandomContext rng{true};
    Script script{Workload(rng, page_size)};
    // What a node does after the restart.
    const Call more{script.RandomCall(10)};
    const Options options{TestOptions(page_size)};

    uint64_t operations{0};
    {
        MemoryFiles files;
        Engine engine{files, options};
        for (const Op& op : script.ops) Apply(engine, op);
        operations = files.GetCounters().Operations();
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
                // Nothing counts before its superblock is synced.
                if (loss == Loss::Unsynced) BOOST_CHECK_MESSAGE(is_before, "cut " << cut << " in call " << done);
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
            }
            files.Restart(Loss::Unsynced);
            Engine engine{files, options};
            BOOST_CHECK(Is(engine, expected));
            CheckNoStrays(files, engine);
        }
    }
    // Both happened: cuts that lost the call under way, and cuts behind the last byte of a superblock.
    BOOST_CHECK(opened_before > operations);
    BOOST_CHECK(opened_after > 0);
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
    }
    put(named, DeltaFileName(77));
    put(named, BaseFileName(63, 78));
    {
        Engine engine{named, options};
        BOOST_CHECK(Is(engine, script.durable.back()));
    }
    for (const std::string& name : foreign) BOOST_CHECK(has(named, name));
    BOOST_CHECK(!has(named, DeltaFileName(77)));
    BOOST_CHECK(!has(named, BaseFileName(63, 78)));
}

BOOST_AUTO_TEST_SUITE_END()
