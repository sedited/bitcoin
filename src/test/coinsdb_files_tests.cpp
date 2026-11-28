// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/files.h>
#include <coinsdb/files_memory.h>
#include <coinsdb/files_node.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <thread>
#include <vector>

using namespace coinsdb;

namespace {
using Buffer = std::vector<std::byte>;

Buffer Pattern(size_t size, uint8_t seed)
{
    Buffer bytes(size);
    for (size_t i{0}; i < size; ++i) bytes[i] = std::byte(uint8_t(seed + i * 7 + (i >> 8)));
    return bytes;
}

Buffer ReadAll(Files& files, const std::string& name)
{
    const auto file{files.Open(name)};
    Buffer bytes(file->Size());
    file->Read(0, bytes);
    return bytes;
}

std::vector<std::string> Sorted(std::vector<std::string> names)
{
    std::sort(names.begin(), names.end());
    return names;
}

//! What every implementation of the interface does.
void CheckFiles(Files& files)
{
    BOOST_CHECK(files.List().empty());
    BOOST_CHECK_THROW(files.Open("none"), FileError);
    BOOST_CHECK_THROW(files.Remove("none"), FileError);

    // What is appended can be read at once, through a handle opened before or after.
    const Buffer a{Pattern(10000, 1)}, b{Pattern(5000, 2)};
    auto writer{files.Create("a")};
    auto early{files.Open("a")};
    BOOST_CHECK_EQUAL(early->Size(), 0U);
    writer->Append(a);
    BOOST_CHECK_EQUAL(early->Size(), a.size());
    writer->Append({});
    writer->Append(b);
    BOOST_CHECK_EQUAL(early->Size(), a.size() + b.size());
    Buffer both{a};
    both.insert(both.end(), b.begin(), b.end());
    BOOST_CHECK(ReadAll(files, "a") == both);
    writer->Sync();
    writer.reset();
    BOOST_CHECK(ReadAll(files, "a") == both);

    // Reads at offsets, to the last byte and not beyond.
    Buffer part(300);
    early->Read(9900, part);
    BOOST_CHECK(std::equal(part.begin(), part.end(), both.begin() + 9900));
    early->Read(both.size() - part.size(), part);
    BOOST_CHECK(std::equal(part.begin(), part.end(), both.end() - part.size()));
    early->Read(both.size(), std::span<std::byte>{});
    BOOST_CHECK_THROW(early->Read(both.size() - part.size() + 1, part), FileError);
    BOOST_CHECK_THROW(early->Read(both.size() + 5, part), FileError);

    // Reads from several threads at once.
    {
        std::vector<std::thread> threads;
        std::vector<int> good(4);
        for (int t{0}; t < 4; ++t) {
            threads.emplace_back([&, t] {
                Buffer mine(128);
                for (size_t i{0}; i < 500; ++i) {
                    const size_t at{(i * 131 + t * 977) % (both.size() - mine.size())};
                    early->Read(at, mine);
                    good[t] += std::equal(mine.begin(), mine.end(), both.begin() + at);
                }
            });
        }
        for (std::thread& thread : threads) thread.join();
        for (const int count : good) BOOST_CHECK_EQUAL(count, 500);
    }

    early.reset();

    // A file created in place of another is empty.
    files.Create("b")->Append(b);
    BOOST_CHECK(Sorted(files.List()) == (std::vector<std::string>{"a", "b"}));
    files.Create("a")->Append(b);
    BOOST_CHECK(ReadAll(files, "a") == b);
    files.SyncDirectory();

    files.Remove("a");
    BOOST_CHECK(files.List() == std::vector<std::string>{"b"});
    BOOST_CHECK_THROW(files.Open("a"), FileError);
    BOOST_CHECK(ReadAll(files, "b") == b);
    files.Remove("b");
    BOOST_CHECK(files.List().empty());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(coinsdb_files_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(memory_files)
{
    MemoryFiles files;
    CheckFiles(files);
    const auto counters{files.GetCounters()};
    BOOST_CHECK_EQUAL(counters.creates, 3U);
    BOOST_CHECK_EQUAL(counters.appends, 5U);
    BOOST_CHECK_EQUAL(counters.appended_bytes, 25000U);
    BOOST_CHECK_EQUAL(counters.syncs, 1U);
    BOOST_CHECK_EQUAL(counters.directory_syncs, 1U);
    BOOST_CHECK_EQUAL(counters.removes, 2U);
    BOOST_CHECK_EQUAL(files.TotalSize(), 0U);
}

BOOST_AUTO_TEST_CASE(node_files)
{
    const fs::path directory{m_path_root / "coinsdb_files" / "inner"};
    {
        NodeFiles files{directory};
        CheckFiles(files);
        files.Create("kept")->Append(Pattern(77, 3));
    }
    // The files are the directory's: another object finds them, and a directory beside them is no file.
    fs::create_directories(directory / "subdirectory");
    NodeFiles files{directory};
    BOOST_CHECK(files.List() == std::vector<std::string>{"kept"});
    BOOST_CHECK(ReadAll(files, "kept") == Pattern(77, 3));
    BOOST_CHECK_EQUAL(fs::file_size(directory / "kept"), 77U);
}

BOOST_AUTO_TEST_CASE(a_power_cut_leaves_what_was_synced)
{
    const Buffer first{Pattern(100, 1)}, second{Pattern(60, 2)}, third{Pattern(40, 3)};
    //! Files in four states of being synced, then the power is cut.
    const auto prepare{[&](MemoryFiles& files) {
        // Synced and in a synced directory, then appended to.
        auto a{files.Create("file_and_directory")};
        a->Append(first);
        a->Sync();
        // In a synced directory, never synced itself.
        files.Create("directory_only")->Append(first);
        // To be removed, the removal not synced.
        auto c{files.Create("removed")};
        c->Append(first);
        c->Sync();
        // To be written anew, the old bytes synced.
        auto d{files.Create("rewritten")};
        d->Append(first);
        d->Sync();
        files.SyncDirectory();

        a->Append(second);
        files.Remove("removed");
        // Synced, but the directory does not know it.
        auto e{files.Create("file_only")};
        e->Append(first);
        e->Sync();
        auto d2{files.Create("rewritten")};
        d2->Append(second);
        files.CutPowerAt(0);
        BOOST_CHECK_THROW(d2->Append(third), PowerCut);
        BOOST_CHECK(files.PowerIsCut());
        // Nothing works until the power is back.
        BOOST_CHECK_THROW(files.Create("x"), PowerCut);
        BOOST_CHECK_THROW(files.Open("rewritten"), PowerCut);
        BOOST_CHECK_THROW(files.List(), PowerCut);
        BOOST_CHECK_THROW(files.SyncDirectory(), PowerCut);
        BOOST_CHECK_THROW(files.Remove("rewritten"), PowerCut);
        BOOST_CHECK_THROW(a->Sync(), PowerCut);
    }};
    Buffer first_second{first};
    first_second.insert(first_second.end(), second.begin(), second.end());

    {
        MemoryFiles files;
        prepare(files);
        files.Restart(MemoryFiles::Loss::Nothing);
        BOOST_CHECK(!files.PowerIsCut());
        BOOST_CHECK(Sorted(files.List()) == (std::vector<std::string>{"directory_only", "file_and_directory", "file_only", "rewritten"}));
        BOOST_CHECK(ReadAll(files, "file_and_directory") == first_second);
        BOOST_CHECK(ReadAll(files, "directory_only") == first);
        BOOST_CHECK(ReadAll(files, "file_only") == first);
        BOOST_CHECK(ReadAll(files, "rewritten") == second);
    }
    {
        MemoryFiles files;
        prepare(files);
        files.Restart(MemoryFiles::Loss::Unsynced);
        BOOST_CHECK(Sorted(files.List()) == (std::vector<std::string>{"directory_only", "file_and_directory", "removed", "rewritten"}));
        BOOST_CHECK(ReadAll(files, "file_and_directory") == first);
        BOOST_CHECK(ReadAll(files, "directory_only").empty());
        BOOST_CHECK(ReadAll(files, "removed") == first);
        BOOST_CHECK(ReadAll(files, "rewritten") == first);
        // What the disk holds after the restart is what the next power cut leaves.
        files.CutPowerAt(0);
        BOOST_CHECK_THROW(files.SyncDirectory(), PowerCut);
        files.Restart(MemoryFiles::Loss::Unsynced);
        BOOST_CHECK_EQUAL(files.List().size(), 4U);
        BOOST_CHECK(ReadAll(files, "removed") == first);
    }
    {
        MemoryFiles files;
        prepare(files);
        files.Restart(MemoryFiles::Loss::Torn);
        BOOST_CHECK_EQUAL(files.List().size(), 4U);
        // The append the power went in is there by half, with something else behind it.
        const Buffer torn{ReadAll(files, "rewritten")};
        BOOST_REQUIRE_EQUAL(torn.size(), second.size() + third.size() / 2 + third.size() / 4);
        BOOST_CHECK(std::equal(second.begin(), second.end(), torn.begin()));
        BOOST_CHECK(std::equal(third.begin(), third.begin() + third.size() / 2, torn.begin() + second.size()));
        BOOST_CHECK(torn.back() != third[third.size() / 2 + third.size() / 4 - 1]);
    }
}

BOOST_AUTO_TEST_CASE(the_power_is_cut_at_the_operation_asked_for)
{
    // The same six operations, cut at each: the ones before happened, the one it was cut at did not.
    for (uint64_t cut{0}; cut <= 6; ++cut) {
        MemoryFiles files;
        files.Create("old")->Append(Pattern(10, 1));
        const uint64_t before{files.GetCounters().Operations()};
        files.CutPowerAt(cut);
        uint64_t done{0};
        try {
            auto file{files.Create("new")};
            ++done;
            file->Append(Pattern(10, 2));
            ++done;
            file->Append(Pattern(10, 3));
            ++done;
            file->Sync();
            ++done;
            files.SyncDirectory();
            ++done;
            files.Remove("old");
            ++done;
            // Reads are not counted.
            BOOST_CHECK_EQUAL(ReadAll(files, "new").size(), 20U);
            BOOST_CHECK_EQUAL(files.List().size(), 1U);
        } catch (const PowerCut&) {
        }
        BOOST_CHECK_EQUAL(done, std::min<uint64_t>(cut, 6));
        BOOST_CHECK_EQUAL(files.PowerIsCut(), cut < 6);
        BOOST_CHECK_EQUAL(files.GetCounters().Operations(), before + done);
        files.Restart(MemoryFiles::Loss::Unsynced);
        // Nothing of before was synced: only what these operations made durable is there.
        const auto names{Sorted(files.List())};
        if (cut <= 4) {
            BOOST_CHECK(names.empty());
        } else {
            BOOST_CHECK(names == (std::vector<std::string>{"new", "old"}));
            BOOST_CHECK_EQUAL(ReadAll(files, "new").size(), 20U);
            BOOST_CHECK(ReadAll(files, "old").empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(a_damaged_byte)
{
    MemoryFiles files;
    const Buffer bytes{Pattern(50, 9)};
    files.Create("a")->Append(bytes);
    files.Damage("a", 20);
    const Buffer read{ReadAll(files, "a")};
    for (size_t i{0}; i < bytes.size(); ++i) BOOST_CHECK_EQUAL(read[i] == bytes[i], i != 20);
    BOOST_CHECK_THROW(files.Damage("a", 50), FileError);
    BOOST_CHECK_THROW(files.Damage("b", 0), FileError);
}

BOOST_AUTO_TEST_SUITE_END()
