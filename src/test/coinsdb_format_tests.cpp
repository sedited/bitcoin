// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/format.h>

#include <random.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <optional>
#include <set>
#include <vector>

using namespace coinsdb;

namespace {
using Value = std::vector<std::byte>;
using Model = std::map<Key, std::optional<Value>>;

const uint64_t FILE_NUMBER{7};
const uint32_t PARTITION{5};
const uint64_t FIRST_PAGE{3};

Obfuscation TestObfuscation()
{
    const std::array<std::byte, Obfuscation::KEY_SIZE> key{std::byte{0x5a}, std::byte{0x01}, std::byte{0xfe}, std::byte{0x33},
                                                           std::byte{0x80}, std::byte{0x7f}, std::byte{0x10}, std::byte{0xc4}};
    return Obfuscation{key};
}

uint256 TxidOf(FastRandomContext& rng) { return rng.rand256(); }

Value RandomValue(FastRandomContext& rng, size_t size)
{
    Value value(size);
    for (std::byte& b : value) b = std::byte(rng.randbits(8));
    return value;
}

//! A section in memory: what a file would hold of it.
struct Section {
    uint32_t page_size;
    std::vector<std::byte> pages;
    std::vector<std::byte> index;
    std::vector<std::byte> blobs;
    std::vector<uint64_t> hashes;
    uint64_t records;
    uint64_t erasures;
    mutable int reads{0};
    mutable Value scratch;

    size_t PageCount() const { return pages.size() / page_size; }

    PageView Read(size_t page) const
    {
        ++reads;
        scratch.assign(pages.begin() + page * page_size, pages.begin() + (page + 1) * page_size);
        BOOST_REQUIRE(OpenPage(scratch, PARTITION, FIRST_PAGE + page, FILE_NUMBER, TestObfuscation()));
        return PageView{scratch};
    }

    //! The value of a record, a blob's fetched from the blob area and checked.
    std::optional<Value> ValueOf(const Record& record) const
    {
        switch (record.kind) {
        case Kind::Value: return Value{record.value.begin(), record.value.end()};
        case Kind::Erased: return std::nullopt;
        case Kind::Blob: {
            BOOST_REQUIRE(record.blob_offset + record.blob_size <= blobs.size());
            Value blob{blobs.begin() + record.blob_offset, blobs.begin() + record.blob_offset + record.blob_size};
            BOOST_REQUIRE_EQUAL(BlobChecksum(blob, PARTITION, FILE_NUMBER), record.blob_crc);
            TestObfuscation()(blob);
            return blob;
        }
        }
        assert(false);
    }

    //! Outer nullopt: no record. Inner nullopt: an erasure.
    std::optional<std::optional<Value>> Lookup(const Key& key) const
    {
        const auto record{FindInSection(IndexView{index}, key, [&](size_t page) { return Read(page); })};
        if (!record) return std::nullopt;
        BOOST_CHECK(record->key == key);
        return ValueOf(*record);
    }

    Model All() const
    {
        Model all;
        std::optional<Key> last;
        for (size_t page{0}; page < PageCount(); ++page) {
            const PageView view{Read(page)};
            PageView::Cursor cursor{view};
            Record record;
            bool first{true};
            while (cursor.Next(record)) {
                BOOST_CHECK(!last || *last < record.key);
                if (first) {
                    // The index names the page's first key.
                    const IndexView idx{index};
                    BOOST_CHECK_EQUAL(idx.Prefix(page), ReadBE64(record.key.txid.data()));
                    BOOST_CHECK_EQUAL(idx.N(page), record.key.n);
                    first = false;
                }
                last = record.key;
                all.emplace(record.key, ValueOf(record));
            }
        }
        return all;
    }
};

Section Build(const Model& model, uint32_t page_size, bool filter = false)
{
    SectionParams params;
    params.page_size = page_size;
    params.partition = PARTITION;
    params.file_number = FILE_NUMBER;
    params.first_page = FIRST_PAGE;
    params.filter = filter;
    params.salt = {11, 22};
    params.obfuscation = TestObfuscation();
    SectionBuilder builder{params};
    Section section{};
    section.page_size = page_size;
    for (const auto& [key, value] : model) {
        if (value) builder.Add(key, *value); else builder.AddErased(key);
        // Pages may be taken out as they are finished.
        section.pages.insert(section.pages.end(), builder.Pages().begin(), builder.Pages().end());
        builder.Pages().clear();
    }
    builder.Finish();
    section.pages.insert(section.pages.end(), builder.Pages().begin(), builder.Pages().end());
    section.index = builder.Index();
    section.blobs = builder.Blobs();
    section.hashes = builder.Hashes();
    section.records = builder.Records();
    section.erasures = builder.Erasures();
    BOOST_CHECK_EQUAL(section.pages.size(), builder.PageCount() * page_size);
    BOOST_CHECK_EQUAL(section.index.size(), builder.PageCount() * INDEX_ENTRY_SIZE);
    BOOST_CHECK_EQUAL(section.records, model.size());
    return section;
}

//! Every key of the model is found with its value, and each of `absent` is not.
void CheckLookups(const Section& section, const Model& model, const std::vector<Key>& absent)
{
    for (const auto& [key, value] : model) {
        const auto found{section.Lookup(key)};
        BOOST_REQUIRE(found.has_value());
        BOOST_CHECK(*found == value);
    }
    for (const Key& key : absent) {
        if (model.contains(key)) continue;
        BOOST_CHECK(!section.Lookup(key).has_value());
    }
    BOOST_CHECK(section.All() == model);
}

//! Keys around every key of the model: the output indexes beside it and the transaction ids beside its own.
std::vector<Key> Neighbours(const Model& model)
{
    std::vector<Key> keys;
    for (const auto& [key, value] : model) {
        if (key.n > 0) keys.push_back({key.txid, key.n - 1});
        if (key.n < 0xffffffff) keys.push_back({key.txid, key.n + 1});
        for (const size_t byte : {size_t{0}, size_t{7}, size_t{8}, size_t{31}}) {
            for (const int step : {-1, 1}) {
                Key other{key};
                *(other.txid.begin() + byte) += step;
                keys.push_back(other);
            }
        }
    }
    return keys;
}
} // namespace

BOOST_AUTO_TEST_SUITE(coinsdb_format_tests)

BOOST_AUTO_TEST_CASE(order_is_the_txid_bytes_first_to_last_then_the_output_index)
{
    // Two ids that differ in their first stored byte only, and two that differ in their last only.
    uint256 low, first_byte, last_byte;
    *first_byte.begin() = 1;
    *(last_byte.begin() + 31) = 1;
    BOOST_CHECK(Compare({low, 0}, {last_byte, 0}) < 0);
    BOOST_CHECK(Compare({last_byte, 0}, {first_byte, 0}) < 0);
    BOOST_CHECK(Compare({last_byte, 0xffffffff}, {first_byte, 0}) < 0);
    BOOST_CHECK(Compare({first_byte, 1}, {first_byte, 0x100}) < 0);
    BOOST_CHECK(Compare({first_byte, 0x100}, {first_byte, 0xffffffff}) < 0);
    BOOST_CHECK(Compare({first_byte, 5}, {first_byte, 5}) == 0);

    // The same order in pages and in the index: a section of these keys is found from the builder's
    // order (which asserts it) through the index to each page.
    Model model;
    for (const uint256& txid : {low, first_byte, last_byte}) {
        for (const uint32_t n : {0u, 1u, 0x100u, 0x01000000u, 0xffffffffu}) model[{txid, n}] = Value(40, std::byte{uint8_t(n)});
    }
    for (const uint32_t page_size : {128u, 4096u}) {
        const Section section{Build(model, page_size)};
        CheckLookups(section, model, Neighbours(model));
        const IndexView index{section.index};
        for (size_t page{1}; page < index.Size(); ++page) BOOST_CHECK(index.Prefix(page - 1) <= index.Prefix(page));
    }
}

BOOST_AUTO_TEST_CASE(random_sections_round_trip)
{
    FastRandomContext rng{true};
    for (const uint32_t page_size : {128u, 256u, 1024u, 4096u}) {
        Model model;
        for (int tx{0}; tx < 300; ++tx) {
            const uint256 txid{TxidOf(rng)};
            const int outputs{rng.randrange(8) == 0 ? 1 + int(rng.randrange(60)) : 1 + int(rng.randrange(3))};
            uint32_t n{uint32_t(rng.randrange(3))};
            for (int i{0}; i < outputs; ++i) {
                if (rng.randrange(10) == 0) {
                    model[{txid, n}] = std::nullopt;
                } else {
                    model[{txid, n}] = RandomValue(rng, rng.randrange(MaxInline(page_size) + 1));
                }
                n += 1 + rng.randrange(3);
            }
        }
        const Section section{Build(model, page_size)};
        BOOST_CHECK(section.PageCount() > 1);
        CheckLookups(section, model, Neighbours(model));
        // A key that is there is one read, a blob aside: no two pages begin with the same eight bytes
        // here unless they are one transaction's.
        section.reads = 0;
        for (const auto& [key, value] : model) BOOST_CHECK(section.Lookup(key).has_value());
        BOOST_CHECK_EQUAL(size_t(section.reads), model.size());
    }
}

BOOST_AUTO_TEST_CASE(one_transaction_over_many_pages)
{
    FastRandomContext rng{true};
    Model model;
    // Transactions before and behind it, so that it starts and ends inside pages it shares.
    std::vector<uint256> txids;
    for (int i{0}; i < 9; ++i) txids.push_back(TxidOf(rng));
    std::sort(txids.begin(), txids.end(), [](const uint256& a, const uint256& b) { return Compare({a, 0}, {b, 0}) < 0; });
    for (size_t i{0}; i < txids.size(); ++i) {
        const int outputs{i == 4 ? 700 : 2};
        for (int n{0}; n < outputs; ++n) model[{txids[i], uint32_t(n) * 2}] = RandomValue(rng, 20 + rng.randrange(15));
    }
    for (const uint32_t page_size : {128u, 512u}) {
        const Section section{Build(model, page_size)};
        BOOST_CHECK(section.PageCount() > 30);
        CheckLookups(section, model, Neighbours(model));
        // One read a key, present or between two outputs of the transaction.
        section.reads = 0;
        int lookups{0};
        for (uint32_t n{0}; n < 1400; ++n, ++lookups) BOOST_CHECK_EQUAL(section.Lookup({txids[4], n}).has_value(), n % 2 == 0);
        BOOST_CHECK_EQUAL(section.reads, lookups);
    }
}

BOOST_AUTO_TEST_CASE(transactions_sharing_eight_bytes_over_many_pages)
{
    FastRandomContext rng{true};
    for (const int tied : {2, 5}) {
        for (const uint32_t page_size : {128u, 512u}) {
            Model model;
            std::vector<Key> absent;
            const uint256 stem{TxidOf(rng)};
            // Ids that share their first eight bytes and differ behind them, in several places.
            std::vector<uint256> txids;
            for (int i{0}; i < tied; ++i) {
                uint256 txid{stem};
                *(txid.begin() + 8 + (i % 3) * 11) = uint8_t(0x10 + 0x20 * i);
                *(txid.begin() + 31) = uint8_t(rng.randbits(8));
                txids.push_back(txid);
            }
            for (const uint256& txid : txids) {
                // Output indexes that rise in each transaction and fall from one to the next, with gaps.
                const uint32_t start{uint32_t(rng.randrange(40))};
                const int outputs{150 + int(rng.randrange(200))};
                for (int i{0}; i < outputs; ++i) {
                    model[{txid, start + uint32_t(i) * 3}] = RandomValue(rng, 10 + rng.randrange(20));
                    absent.push_back({txid, start + uint32_t(i) * 3 + 1});
                }
                absent.push_back({txid, 0xffffffff});
                if (start > 0) absent.push_back({txid, start - 1});
                // Ids with the same eight bytes that are not there, below, between and above.
                for (int i{0}; i < 20; ++i) {
                    uint256 other{txid};
                    *(other.begin() + 8 + rng.randrange(24)) ^= uint8_t(1 + rng.randrange(255));
                    for (const uint32_t n : {0u, start, start + 3 * 100, 0xffffffffu}) absent.push_back({other, n});
                }
            }
            // And other transactions around them.
            for (int i{0}; i < 30; ++i) model[{TxidOf(rng), uint32_t(rng.randrange(4))}] = RandomValue(rng, 30);
            uint256 below{stem}, above{stem};
            *(below.begin() + 7) -= 1;
            *(above.begin() + 7) += 1;
            model[{below, 1}] = RandomValue(rng, 12);
            model[{above, 1}] = RandomValue(rng, 12);

            const Section section{Build(model, page_size)};
            std::vector<Key> neighbours{Neighbours(model)};
            absent.insert(absent.end(), neighbours.begin(), neighbours.end());
            CheckLookups(section, model, absent);

            // The tied pages are searched by halves: a lookup reads no more pages than the search needs.
            const IndexView index{section.index};
            size_t tied_pages{0};
            for (size_t page{0}; page < index.Size(); ++page) tied_pages += index.Prefix(page) == ReadBE64(stem.data());
            BOOST_CHECK(tied_pages > size_t(tied) * 4);
            int bound{2};
            for (size_t pages{tied_pages + 1}; pages > 1; pages /= 2) ++bound;
            for (const auto& [key, value] : model) {
                section.reads = 0;
                BOOST_CHECK(section.Lookup(key).has_value());
                BOOST_CHECK(section.reads <= bound);
            }
            for (const Key& key : absent) {
                section.reads = 0;
                section.Lookup(key);
                BOOST_CHECK(section.reads <= bound);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(values_around_a_page)
{
    FastRandomContext rng{true};
    for (const uint32_t page_size : {128u, 4096u}) {
        Model model;
        const uint256 txid{TxidOf(rng)};
        uint32_t n{0};
        for (const size_t size : {size_t{0}, size_t{1}, size_t{MaxInline(page_size) - 1}, size_t{MaxInline(page_size)}, size_t{MaxInline(page_size) + 1},
                                  size_t{page_size - 1}, size_t{page_size}, size_t{page_size + 1}, size_t{10 * page_size + 3}}) {
            model[{txid, n++}] = RandomValue(rng, size);
            model[{TxidOf(rng), 0}] = RandomValue(rng, size);
        }
        const Section section{Build(model, page_size)};
        CheckLookups(section, model, Neighbours(model));
        // What is longer than a quarter page is in the blob area, and nothing else.
        size_t blob_bytes{0};
        for (const auto& [key, value] : model) blob_bytes += value->size() > MaxInline(page_size) ? value->size() : 0;
        BOOST_CHECK_EQUAL(section.blobs.size(), blob_bytes);
        // A damaged blob fails its checksum.
        Record record;
        for (size_t page{0}; page < section.PageCount(); ++page) {
            const PageView page_view{section.Read(page)};
            PageView::Cursor page_cursor{page_view};
            while (page_cursor.Next(record)) {
                if (record.kind != Kind::Blob) continue;
                Value blob{section.blobs.begin() + record.blob_offset, section.blobs.begin() + record.blob_offset + record.blob_size};
                BOOST_CHECK_EQUAL(BlobChecksum(blob, PARTITION, FILE_NUMBER), record.blob_crc);
                BOOST_CHECK(BlobChecksum(blob, PARTITION + 1, FILE_NUMBER) != record.blob_crc);
                BOOST_CHECK(BlobChecksum(blob, PARTITION, FILE_NUMBER + 1) != record.blob_crc);
                blob[rng.randrange(blob.size())] ^= std::byte{0x04};
                BOOST_CHECK(BlobChecksum(blob, PARTITION, FILE_NUMBER) != record.blob_crc);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(four_byte_output_indexes)
{
    FastRandomContext rng{true};
    Model model;
    for (int tx{0}; tx < 20; ++tx) {
        const uint256 txid{TxidOf(rng)};
        for (const uint32_t n : {0u, 0x7fu, 0x80u, 0x3fffu, 0x4000u, 0x1fffffu, 0x200000u, 0x0fffffffu, 0x10000000u, 0x7fffffffu, 0x80000000u, 0xfffffffeu, 0xffffffffu}) {
            model[{txid, n}] = RandomValue(rng, rng.randrange(20));
        }
    }
    for (const uint32_t page_size : {128u, 4096u}) CheckLookups(Build(model, page_size), model, Neighbours(model));
}

BOOST_AUTO_TEST_CASE(a_damaged_page_fails_its_checksum)
{
    FastRandomContext rng{true};
    Model model;
    for (int tx{0}; tx < 40; ++tx) model[{TxidOf(rng), uint32_t(tx)}] = RandomValue(rng, rng.randrange(30));
    const Section section{Build(model, 256)};
    const Obfuscation obfuscation{TestObfuscation()};
    for (size_t page{0}; page < section.PageCount(); ++page) {
        const Value disk{section.pages.begin() + page * 256, section.pages.begin() + (page + 1) * 256};
        Value copy{disk};
        BOOST_CHECK(OpenPage(copy, PARTITION, FIRST_PAGE + page, FILE_NUMBER, obfuscation));
        // Every byte, in one bit and in all.
        for (size_t at{0}; at < disk.size(); ++at) {
            for (const std::byte flip : {std::byte{0x01}, std::byte{0x80}, std::byte{0xff}}) {
                copy = disk;
                copy[at] ^= flip;
                BOOST_CHECK(!OpenPage(copy, PARTITION, FIRST_PAGE + page, FILE_NUMBER, obfuscation));
            }
        }
        // A page of another place, partition or file.
        copy = disk;
        BOOST_CHECK(!OpenPage(copy, PARTITION, FIRST_PAGE + page + 1, FILE_NUMBER, obfuscation));
        copy = disk;
        BOOST_CHECK(!OpenPage(copy, PARTITION + 1, FIRST_PAGE + page, FILE_NUMBER, obfuscation));
        copy = disk;
        BOOST_CHECK(!OpenPage(copy, PARTITION, FIRST_PAGE + page, FILE_NUMBER + 1, obfuscation));
        // A page of zeros, as a hole in a file reads.
        copy.assign(disk.size(), std::byte{0});
        BOOST_CHECK(!OpenPage(copy, PARTITION, FIRST_PAGE + page, FILE_NUMBER, obfuscation));
    }
    // The values do not lie in the file as they are.
    const Value& needle{*model.begin()->second};
    if (needle.size() >= 8) {
        BOOST_CHECK(std::search(section.pages.begin(), section.pages.end(), needle.begin(), needle.end()) == section.pages.end());
    }
}

BOOST_AUTO_TEST_CASE(filter_has_no_false_negatives_and_few_false_positives)
{
    FastRandomContext rng{true};
    const Hasher hasher{Salt{1, 2}};
    for (const size_t keys : {size_t{0}, size_t{1}, size_t{50}, size_t{20000}}) {
        std::vector<uint64_t> hashes;
        for (size_t i{0}; i < keys; ++i) hashes.push_back(hasher.Filter({TxidOf(rng), uint32_t(i)}));
        double last_rate{1};
        for (const uint32_t bits : {8u, 10u, 14u}) {
            const Value filter{BuildFilter(hashes, bits)};
            BOOST_CHECK_EQUAL(filter.size() % FILTER_BLOCK_SIZE, 0U);
            BOOST_CHECK(filter.size() * 8 >= keys * bits);
            BOOST_CHECK(filter.size() * 8 < keys * bits + 2 * FILTER_BLOCK_SIZE * 8);
            for (const uint64_t hash : hashes) BOOST_CHECK(FilterMayHold(filter, hash));
            if (keys < 20000) continue;
            int hits{0};
            const int probes{100000};
            for (int i{0}; i < probes; ++i) hits += FilterMayHold(filter, hasher.Filter({TxidOf(rng), uint32_t(i)}));
            const double rate{double(hits) / probes};
            BOOST_TEST_MESSAGE("filter of " << bits << " bits a key: " << rate * 100 << "% false positives");
            BOOST_CHECK(rate < (bits == 8 ? 0.05 : bits == 10 ? 0.025 : 0.01));
            BOOST_CHECK(rate < last_rate);
            last_rate = rate;
        }
    }
    // A filter that was never written holds everything.
    BOOST_CHECK(FilterMayHold({}, 5));
}

BOOST_AUTO_TEST_CASE(partition_is_the_same_for_every_output_and_changes_with_the_salt)
{
    FastRandomContext rng{true};
    const Hasher a{Salt{1, 2}}, b{Salt{1, 3}};
    std::set<uint32_t> seen;
    int moved{0};
    for (int i{0}; i < 2000; ++i) {
        const uint256 txid{TxidOf(rng)};
        const uint32_t partition{a.Partition(txid)};
        BOOST_CHECK(partition < PARTITIONS);
        seen.insert(partition);
        moved += partition != b.Partition(txid);
        BOOST_CHECK(a.Filter({txid, 0}) != a.Filter({txid, 1}));
    }
    BOOST_CHECK_EQUAL(seen.size(), PARTITIONS);
    BOOST_CHECK(moved > 1900);
}

BOOST_AUTO_TEST_CASE(footer_round_trips_and_detects_damage)
{
    FastRandomContext rng{true};
    Footer footer;
    footer.file_number = 0x1122334455;
    footer.page_size = 8192;
    for (uint32_t p{0}; p < PARTITIONS; p += 3) {
        SectionInfo s;
        s.partition = p;
        s.first_page = rng.rand64();
        s.pages = rng.rand64();
        s.records = rng.rand64();
        s.erasures = rng.rand64();
        s.blob_offset = rng.rand64();
        s.blob_size = rng.rand64();
        s.index_offset = rng.rand64();
        s.filter_offset = rng.rand64();
        s.filter_size = rng.rand64();
        s.index_crc = rng.rand32();
        s.filter_crc = rng.rand32();
        footer.sections.push_back(s);
    }
    const Value bytes{EncodeFooter(footer)};
    const auto size{FooterSize(std::span{bytes}.last(TRAILER_SIZE))};
    BOOST_REQUIRE(size.has_value());
    BOOST_CHECK_EQUAL(*size + TRAILER_SIZE, bytes.size());
    BOOST_CHECK(DecodeFooter(bytes) == footer);
    for (size_t at{0}; at < bytes.size(); ++at) {
        Value copy{bytes};
        copy[at] ^= std::byte{0x20};
        BOOST_CHECK_THROW(DecodeFooter(copy), Corruption);
    }
    BOOST_CHECK_THROW(DecodeFooter(std::span{bytes}.subspan(1)), Corruption);
    BOOST_CHECK_THROW(DecodeFooter(std::span{bytes}.first(TRAILER_SIZE - 1)), Corruption);
    // A footer without sections is one too.
    BOOST_CHECK(DecodeFooter(EncodeFooter(Footer{})) == Footer{});
}

BOOST_AUTO_TEST_CASE(superblock_round_trips_and_detects_damage)
{
    FastRandomContext rng{true};
    Superblock sb;
    sb.generation = 77;
    sb.salt = {rng.rand64(), rng.rand64()};
    sb.obfuscation[3] = std::byte{9};
    sb.page_size = 8192;
    sb.next_file = 1000;
    sb.best_block = rng.rand256();
    for (uint32_t p{0}; p < PARTITIONS; ++p) sb.files.push_back({.number = p + 1, .base = true, .partition = p});
    // A forced flush is a write call a shard: 256 delta files in one run.
    for (uint64_t i{0}; i < 256; ++i) sb.files.push_back({.number = 100 + i, .base = false, .live = rng.rand64()});
    const Value bytes{EncodeSuperblock(sb)};
    BOOST_CHECK(bytes.size() > 4096);
    BOOST_CHECK(DecodeSuperblock(bytes) == sb);

    // Between two blocks.
    Superblock open{sb};
    open.best_block.SetNull();
    open.heads = {rng.rand256(), rng.rand256()};
    BOOST_CHECK(DecodeSuperblock(EncodeSuperblock(open)) == open);
    // The first of a database.
    BOOST_CHECK(DecodeSuperblock(EncodeSuperblock(Superblock{})) == Superblock{});

    // Torn at any length, a slot is none; so is one with a byte changed.
    for (size_t size{0}; size < bytes.size(); ++size) BOOST_CHECK(!DecodeSuperblock(std::span{bytes}.first(size)));
    for (size_t at{0}; at < bytes.size(); ++at) {
        Value copy{bytes};
        copy[at] ^= std::byte{0x01};
        BOOST_CHECK(!DecodeSuperblock(copy));
    }
    // A slot is its superblock and nothing else: a whole one with bytes behind it is none.
    Value torn{bytes};
    const Value shorter{EncodeSuperblock(Superblock{})};
    std::copy(shorter.begin(), shorter.end(), torn.begin());
    BOOST_CHECK(!DecodeSuperblock(torn));
    torn = shorter;
    torn.push_back(std::byte{0});
    BOOST_CHECK(!DecodeSuperblock(torn));
    torn = bytes;
    std::copy(shorter.begin(), shorter.begin() + shorter.size() / 2, torn.begin());
    BOOST_CHECK(!DecodeSuperblock(torn));
}

BOOST_AUTO_TEST_CASE(file_names)
{
    BOOST_CHECK_EQUAL(BaseFileName(5, 77), "base.05.000000000077");
    BOOST_CHECK_EQUAL(DeltaFileName(1234567890123), "delta.1234567890123");
    BOOST_CHECK_EQUAL(SuperblockName(1), "superblock.1");
}

BOOST_AUTO_TEST_SUITE_END()
