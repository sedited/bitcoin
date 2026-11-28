// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/files_memory.h>
#include <coinsdb/set.h>
#include <coinsdb/table.h>

#include <random.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <optional>
#include <thread>
#include <vector>

using namespace coinsdb;

namespace {
using Value = std::vector<std::byte>;
//! What one file changes: a value, or nullopt for an erasure.
using Changes = std::map<Key, std::optional<Value>>;
using Model = std::map<Key, Value>;

DatabaseParams TestParams(uint32_t page_size)
{
    const std::array<std::byte, Obfuscation::KEY_SIZE> key{std::byte{0x11}, std::byte{0xa7}, std::byte{0x02}, std::byte{0xfe},
                                                           std::byte{0x40}, std::byte{0x99}, std::byte{0x63}, std::byte{0x08}};
    return {.page_size = page_size, .salt = {0x0123456789abcdef, 0xfedcba9876543210}, .obfuscation = Obfuscation{key}};
}

Value RandomValue(FastRandomContext& rng, size_t size)
{
    Value value(size);
    for (std::byte& b : value) b = std::byte(rng.randbits(8));
    return value;
}

//! Write a file of these changes: a section for every partition they touch.
std::shared_ptr<const Table> WriteTable(Files& files, uint64_t number, const DatabaseParams& params, const Changes& changes, uint32_t filter_bits)
{
    const Hasher hasher{params.salt};
    std::map<std::pair<uint32_t, Key>, const std::optional<Value>*> ordered;
    for (const auto& [key, value] : changes) ordered.emplace(std::pair{hasher.Partition(key.txid), key}, &value);
    TableWriter writer{files, DeltaFileName(number), number, params, filter_bits};
    std::optional<uint32_t> partition;
    for (const auto& [place, value] : ordered) {
        if (partition != place.first) writer.StartSection(place.first);
        partition = place.first;
        if (*value) writer.Add(place.second, **value); else writer.AddErased(place.second);
    }
    BOOST_CHECK_EQUAL(writer.Records(), changes.size());
    return writer.Finish();
}

//! The set of these files, the oldest first.
std::shared_ptr<const FileSet> SetOf(const std::vector<std::shared_ptr<const Table>>& tables)
{
    auto set{std::make_shared<FileSet>()};
    for (auto it{tables.rbegin()}; it != tables.rend(); ++it) {
        for (const TableSection& section : (*it)->Sections()) set->stacks[section.info.partition].push_back({*it, &section});
    }
    return set;
}

struct Database {
    MemoryFiles files;
    DatabaseParams params;
    std::vector<std::shared_ptr<const Table>> tables;
    Model model;
    //! Keys that were there once and are erased.
    std::vector<Key> erased;

    //! Random layers: a first file without filters, then files that add, change and erase.
    Database(FastRandomContext& rng, uint32_t page_size, int deltas, int txids, uint32_t filter_bits) : params{TestParams(page_size)}
    {
        for (int layer{0}; layer <= deltas; ++layer) {
            Changes changes;
            if (layer > 0) {
                // Change and erase some of what is there.
                for (const auto& [key, value] : model) {
                    const auto roll{rng.randrange(20)};
                    if (roll == 0) changes[key] = std::nullopt;
                    if (roll == 1) changes[key] = RandomValue(rng, rng.randrange(60));
                }
                // And erase something that never was.
                changes[{rng.rand256(), 0}] = std::nullopt;
            }
            for (int tx{0}; tx < (layer == 0 ? txids : txids / 8); ++tx) {
                const uint256 txid{rng.rand256()};
                const int outputs{rng.randrange(10) == 0 ? 1 + int(rng.randrange(40)) : 1 + int(rng.randrange(3))};
                for (int n{0}; n < outputs; ++n) {
                    const bool large{rng.randrange(50) == 0};
                    changes[{txid, uint32_t(n)}] = RandomValue(rng, large ? page_size + rng.randrange(page_size) : 20 + rng.randrange(40));
                }
            }
            for (const auto& [key, value] : changes) {
                if (value) {
                    model[key] = *value;
                } else if (model.erase(key)) {
                    erased.push_back(key);
                }
            }
            tables.push_back(WriteTable(files, layer + 1, params, changes, layer == 0 ? 0 : filter_bits));
        }
    }
};

void CheckAgainstModel(const FileSet& set, const DatabaseParams& params, const Model& model, const std::vector<Key>& erased)
{
    const Hasher hasher{params.salt};
    Value value;
    for (const auto& [key, expected] : model) {
        Touched touched;
        BOOST_REQUIRE(Lookup(set.stacks[hasher.Partition(key.txid)], hasher, key, value, touched));
        BOOST_CHECK(value == expected);
    }
    for (const Key& key : erased) {
        if (model.contains(key)) continue;
        Touched touched;
        BOOST_CHECK(!Lookup(set.stacks[hasher.Partition(key.txid)], hasher, key, value, touched));
    }
    for (const auto& [key, expected] : model) {
        Touched touched;
        const Key beside{key.txid, key.n + 1000};
        BOOST_CHECK(!Lookup(set.stacks[hasher.Partition(key.txid)], hasher, beside, value, touched));
        // In another partition's sections the key is not.
        BOOST_CHECK(!Lookup(set.stacks[(hasher.Partition(key.txid) + 1) % PARTITIONS], hasher, key, value, touched));
    }
}

//! The cursor returns the model in the order of the keys, whatever partitions they are in.
void CheckCursor(std::shared_ptr<const FileSet> set, const Model& model)
{
    std::map<Key, const Value*> ordered;
    for (const auto& [key, value] : model) ordered.emplace(key, &value);
    SetCursor cursor{std::move(set)};
    Key key;
    Bytes value;
    auto expected{ordered.begin()};
    while (cursor.Next(key, value)) {
        BOOST_REQUIRE(expected != ordered.end());
        BOOST_REQUIRE(expected->first == key);
        BOOST_CHECK(std::equal(value.begin(), value.end(), expected->second->begin(), expected->second->end()));
        ++expected;
    }
    BOOST_CHECK(expected == ordered.end());
    BOOST_CHECK(!cursor.Next(key, value));
}
} // namespace

BOOST_AUTO_TEST_SUITE(coinsdb_reader_tests)

BOOST_AUTO_TEST_CASE(a_set_answers_as_a_map_does)
{
    FastRandomContext rng{true};
    for (const uint32_t page_size : {128u, 4096u}) {
        for (const int deltas : {0, 1, 6}) {
            Database db{rng, page_size, deltas, 1500, 10};
            const auto set{SetOf(db.tables)};
            CheckAgainstModel(*set, db.params, db.model, db.erased);
            CheckCursor(set, db.model);
        }
    }
    // A set of nothing.
    const auto empty{std::make_shared<FileSet>()};
    CheckCursor(empty, {});
}

BOOST_AUTO_TEST_CASE(files_opened_again_answer_the_same)
{
    FastRandomContext rng{true};
    Database db{rng, 256, 4, 800, 10};
    std::vector<std::shared_ptr<const Table>> opened;
    for (const auto& table : db.tables) {
        opened.push_back(Table::Open(db.files, table->Name(), table->Number(), db.params));
        BOOST_CHECK_EQUAL(opened.back()->Size(), table->Size());
        BOOST_REQUIRE_EQUAL(opened.back()->Sections().size(), table->Sections().size());
        for (size_t i{0}; i < table->Sections().size(); ++i) {
            BOOST_CHECK(opened.back()->Sections()[i].info == table->Sections()[i].info);
            BOOST_CHECK(opened.back()->Sections()[i].index == table->Sections()[i].index);
            BOOST_CHECK(opened.back()->Sections()[i].filter == table->Sections()[i].filter);
        }
    }
    const auto set{SetOf(opened)};
    CheckAgainstModel(*set, db.params, db.model, db.erased);
    CheckCursor(set, db.model);

    // Not the file of another number, of another page size, or one cut short.
    const auto& first{*db.tables.front()};
    BOOST_CHECK_THROW(Table::Open(db.files, first.Name(), first.Number() + 1, db.params), Corruption);
    BOOST_CHECK_THROW(Table::Open(db.files, first.Name(), first.Number(), TestParams(512)), Corruption);
    Value bytes(first.Size());
    db.files.Open(first.Name())->Read(0, bytes);
    for (const size_t keep : {size_t{0}, size_t{15}, size_t{16}, bytes.size() / 2, bytes.size() - 1}) {
        db.files.Create("short")->Append(std::span{bytes}.first(keep));
        BOOST_CHECK_THROW(Table::Open(db.files, "short", first.Number(), db.params), Corruption);
    }
}

BOOST_AUTO_TEST_CASE(a_damaged_byte_is_found_where_it_is_read)
{
    FastRandomContext rng{true};
    Database db{rng, 128, 1, 300, 10};
    const Table& table{*db.tables.back()};
    const TableSection& section{table.Sections().front()};
    const uint64_t pages_end{[&] {
        uint64_t pages{0};
        for (const TableSection& s : table.Sections()) pages += s.info.pages;
        return pages * 128;
    }()};

    // In what a file's opening reads (blobs aside, which a lookup checks): the opening fails.
    for (uint64_t at{pages_end}; at < table.Size(); ++at) {
        bool in_blob{false};
        for (const TableSection& s : table.Sections()) in_blob |= at >= s.info.blob_offset && at < s.info.blob_offset + s.info.blob_size;
        if (in_blob) continue;
        db.files.Damage(table.Name(), at);
        BOOST_CHECK_THROW(Table::Open(db.files, table.Name(), table.Number(), db.params), Corruption);
        db.files.Damage(table.Name(), at);
    }
    BOOST_CHECK_NO_THROW(Table::Open(db.files, table.Name(), table.Number(), db.params));

    // In a page: the lookups that read the page fail, and the cursor does.
    const Hasher hasher{db.params.salt};
    Value page(128);
    const PageView view{table.Page(section, 0, page)};
    PageView::Cursor records{view};
    Record record;
    BOOST_REQUIRE(records.Next(record));
    const Key key{record.key};
    db.files.Damage(table.Name(), section.info.first_page * 128 + 100);
    Value value;
    Touched touched;
    const auto set{SetOf({db.tables.back()})};
    BOOST_CHECK_THROW(Lookup(set->stacks[section.info.partition], hasher, key, value, touched), Corruption);
    SetCursor cursor{set};
    Key at;
    Bytes bytes;
    BOOST_CHECK_THROW(while (cursor.Next(at, bytes)) {}, Corruption);
    db.files.Damage(table.Name(), section.info.first_page * 128 + 100);
    BOOST_CHECK_NO_THROW(Lookup(set->stacks[section.info.partition], hasher, key, value, touched));

    // In a blob: the lookup of that value fails.
    for (const TableSection& s : table.Sections()) {
        if (s.info.blob_size == 0) continue;
        SectionCursor walk{table, s};
        std::optional<Key> large;
        while (walk.Next(record)) {
            if (record.value.size() > MaxInline(128)) large = record.key;
        }
        BOOST_REQUIRE(large);
        const SectionRef ref{db.tables.back(), &s};
        BOOST_CHECK(Lookup({ref}, hasher, *large, value, touched));
        for (uint64_t i{0}; i < s.info.blob_size; ++i) db.files.Damage(table.Name(), s.info.blob_offset + i);
        BOOST_CHECK_THROW(Lookup({ref}, hasher, *large, value, touched), Corruption);
        break;
    }
}

BOOST_AUTO_TEST_CASE(a_lookup_reads_one_page)
{
    FastRandomContext rng{true};
    // Coins small enough that none lies in a blob area.
    const DatabaseParams params{TestParams(4096)};
    const Hasher hasher{params.salt};
    MemoryFiles files;
    Changes base, absent_changes;
    for (int i{0}; i < 20000; ++i) base[{rng.rand256(), uint32_t(rng.randrange(3))}] = RandomValue(rng, 30);
    std::vector<std::shared_ptr<const Table>> tables{WriteTable(files, 1, params, base, 0)};
    Model model;
    for (const auto& [key, value] : base) model[key] = *value;
    Value value;

    // The base alone: a page for a coin that is there, at most a page for one that is not, no filter.
    {
        const auto set{SetOf(tables)};
        Touched touched;
        for (const auto& [key, expected] : model) BOOST_CHECK(Lookup(set->stacks[hasher.Partition(key.txid)], hasher, key, value, touched));
        BOOST_CHECK_EQUAL(touched.pages, model.size());
        BOOST_CHECK_EQUAL(touched.filters, 0U);
        BOOST_CHECK_EQUAL(touched.blobs, 0U);
        touched = {};
        for (int i{0}; i < 20000; ++i) {
            const Key key{rng.rand256(), 0};
            BOOST_CHECK(!Lookup(set->stacks[hasher.Partition(key.txid)], hasher, key, value, touched));
        }
        BOOST_CHECK(touched.pages <= 20000);
        BOOST_CHECK(touched.pages > 19000);
    }

    // With five deltas of other coins above it: five filters asked, and a page more only where a filter errs.
    const uint32_t bits{14};
    for (int delta{0}; delta < 5; ++delta) {
        Changes changes;
        for (int i{0}; i < 4000; ++i) changes[{rng.rand256(), 0}] = RandomValue(rng, 30);
        tables.push_back(WriteTable(files, 2 + delta, params, changes, bits));
    }
    const auto set{SetOf(tables)};
    const uint64_t reads_before{files.GetCounters().reads};
    Touched touched;
    for (const auto& [key, expected] : model) BOOST_CHECK(Lookup(set->stacks[hasher.Partition(key.txid)], hasher, key, value, touched));
    BOOST_CHECK_EQUAL(touched.filters, 5 * model.size());
    BOOST_CHECK(touched.filter_passes < 5 * model.size() / 100);
    // A filter that errs costs a page, unless the key lies below the first of its section.
    BOOST_CHECK(touched.pages >= model.size() && touched.pages <= model.size() + touched.filter_passes);
    // What was counted is what was read from the files.
    BOOST_CHECK_EQUAL(files.GetCounters().reads - reads_before, touched.pages);
    BOOST_TEST_MESSAGE("pages a lookup under five deltas: " << double(touched.pages) / model.size());
}

BOOST_AUTO_TEST_CASE(lookups_from_several_threads)
{
    FastRandomContext rng{true};
    const Database db{rng, 256, 3, 600, 10};
    const auto set{SetOf(db.tables)};
    const Hasher hasher{db.params.salt};
    std::vector<std::thread> threads;
    std::vector<size_t> good(4);
    for (int t{0}; t < 4; ++t) {
        threads.emplace_back([&, t] {
            Value value;
            Touched touched;
            for (const auto& [key, expected] : db.model) {
                good[t] += Lookup(set->stacks[hasher.Partition(key.txid)], hasher, key, value, touched) && value == expected;
            }
        });
    }
    for (std::thread& thread : threads) thread.join();
    for (const size_t count : good) BOOST_CHECK_EQUAL(count, db.model.size());
}

BOOST_AUTO_TEST_SUITE_END()
