// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <kernel/blockmanager_opts.h>
#include <kernel/blocktreestore.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <primitives/block.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using kernel::BlockTreeBlock;
using kernel::BlockTreeFile;
using kernel::BlockTreeState;
using kernel::BlockTreeStore;
using kernel::BlockTreeStoreError;
using kernel::CBlockFileInfo;
using node::BlockManager;
using node::BlockTreeDB;
using node::KernelNotifications;
using node::MigrateBlockTreeDB;

namespace {
constexpr uint64_t STORE_ID{0x0102030405060708};

//! What a store holds: of each block and block file the last record, and the state.
struct Content {
    std::map<uint256, BlockTreeBlock> blocks;
    std::map<uint32_t, BlockTreeFile> files;
    BlockTreeState state;

    friend bool operator==(const Content&, const Content&) = default;
};

Content Read(const BlockTreeStore& store)
{
    Content content;
    store.Load(
        [&](const BlockTreeBlock& block) { content.blocks[block.header.GetHash()] = block; },
        [&](const BlockTreeFile& file) { content.files[file.number] = file; });
    content.state = store.State();
    return content;
}

/**
 * Write a chain of `blocks` blocks in `files` block files to the block index database of an
 * earlier version, as that version wrote it, and return what a store migrated from it holds.
 */
Content Fill(BlockTreeDB& db, uint32_t blocks, uint32_t files, bool pruned, bool reindexing)
{
    Content content;
    std::deque<CBlockFileInfo> infos;
    std::vector<std::pair<int, const CBlockFileInfo*>> file_batch;
    for (uint32_t number{0}; number < files; ++number) {
        CBlockFileInfo& info{infos.emplace_back()};
        info.nBlocks = number + 1;
        info.nSize = 1000000 + number;
        info.nUndoSize = 20000 + number;
        info.nHeightFirst = number * 10;
        info.nHeightLast = number * 10 + 9;
        info.nTimeFirst = 1700000000 + number;
        info.nTimeLast = 1700000500 + number;
        file_batch.emplace_back(int(number), &info);
        content.files[number] = BlockTreeFile{
            .number = number,
            .blocks = info.nBlocks,
            .size = info.nSize,
            .undo_size = info.nUndoSize,
            .height_first = info.nHeightFirst,
            .height_last = info.nHeightLast,
            .time_first = info.nTimeFirst,
            .time_last = info.nTimeLast,
        };
    }

    LOCK(::cs_main);
    std::deque<uint256> hashes;
    std::deque<CBlockIndex> indexes;
    std::vector<const CBlockIndex*> block_batch;
    for (uint32_t i{0}; i < blocks; ++i) {
        CBlockHeader header;
        header.nVersion = 0x20000000;
        if (i > 0) header.hashPrevBlock = hashes.back();
        header.hashMerkleRoot = uint256{uint8_t(i + 1)};
        header.nTime = 1700000000 + i;
        header.nBits = 0x207fffff;
        header.nNonce = i;
        CBlockIndex* prev{i > 0 ? &indexes.back() : nullptr};
        CBlockIndex& index{indexes.emplace_back(header)};
        index.phashBlock = &hashes.emplace_back(header.GetHash());
        index.pprev = prev;
        index.nHeight = int(i);
        index.nTx = i + 1;
        // Blocks with their data and undo data, with their data alone, and with neither. The
        // first one is at a position that takes more than 32 bits.
        const bool have_data{i % 3 != 2};
        const bool have_undo{i % 3 == 0};
        index.nStatus = uint32_t{BLOCK_VALID_TREE} | (have_data ? uint32_t{BLOCK_HAVE_DATA} : 0) | (have_undo ? uint32_t{BLOCK_HAVE_UNDO} : 0);
        if (have_data) {
            index.nFile = int(i % std::max(files, uint32_t{1}));
            index.nDataPos = (i == 0 ? uint64_t{1} << 32 : 0) + 8 + uint64_t{i} * 300;
        }
        if (have_undo) index.nUndoPos = (i == 0 ? uint64_t{1} << 33 : 0) + 8 + uint64_t{i} * 40;
        block_batch.push_back(&index);
        content.blocks[header.GetHash()] = BlockTreeBlock{
            .height = index.nHeight,
            .status = index.nStatus,
            .tx_count = index.nTx,
            .file = index.nFile,
            .data_pos = index.nDataPos,
            .undo_pos = index.nUndoPos,
            .header = header,
        };
    }

    const int last_file{files > 0 ? int(files) - 1 : 0};
    if (blocks > 0 || files > 0) db.WriteBatchSync(file_batch, last_file, block_batch);
    if (pruned) db.WriteFlag("prunedblockfiles", true);
    db.WriteReindexing(reindexing);
    content.state = {.reindexing = reindexing, .pruned = pruned, .last_file = last_file};
    return content;
}

//! A block index database of an earlier version, in memory.
struct Legacy {
    std::unique_ptr<BlockTreeDB> db{std::make_unique<BlockTreeDB>(DBParams{.path = "", .cache_bytes = 1_MiB, .memory_only = true})};
    Content content;

    Legacy(uint32_t blocks, uint32_t files, bool pruned, bool reindexing) : content{Fill(*db, blocks, files, pruned, reindexing)} {}
};

struct MigrationSetup : BasicTestingSetup {
    const std::unique_ptr<const CChainParams> params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    KernelNotifications notifications{Assert(m_node.shutdown_request), m_node.exit_status, *Assert(m_node.warnings)};
    const fs::path index_dir{m_args.GetDataDirNet() / "blocks" / "index"};
    int m_stores{0};

    //! A directory for a store of its own, which is not there yet.
    fs::path NewDir() { return m_args.GetDataDirBase() / fs::u8path(strprintf("store%d", m_stores++)); }

    std::unique_ptr<BlockManager> OpenBlockManager(bool wipe = false)
    {
        return std::make_unique<BlockManager>(
            *Assert(m_node.shutdown_signal),
            BlockManager::Options{
                .chainparams = *params,
                .blocks_dir = m_args.GetBlocksDirPath(),
                .notifications = notifications,
                .block_tree_db_params = kernel::BlockTreeStoreParams{.path = index_dir, .wipe_data = wipe},
            });
    }

    //! The names in the directory of the store that are not names of the store.
    std::vector<std::string> OtherFiles() const
    {
        std::vector<std::string> names;
        for (const auto& entry : fs::directory_iterator(index_dir)) {
            const std::string name{fs::PathToString(entry.path().filename())};
            if (name.starts_with("records.") || name.starts_with("superblock.") || name == "writer.lock") continue;
            names.push_back(name);
        }
        return names;
    }

    void Plant(const std::string& name, const std::string& bytes) const
    {
        std::ofstream file{fs::path{index_dir / fs::u8path(name)}.std_path(), std::ios::binary | std::ios::trunc};
        file << bytes;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(blocktree_migration_tests, MigrationSetup)

BOOST_AUTO_TEST_CASE(migrates_everything)
{
    for (const bool pruned : {false, true}) {
        for (const bool reindexing : {false, true}) {
            const Legacy legacy{40, 5, pruned, reindexing};
            const fs::path dir{NewDir()};
            auto store{MigrateBlockTreeDB(*legacy.db, dir, STORE_ID)};
            BOOST_CHECK(Read(*store) == legacy.content);
            BOOST_CHECK_EQUAL(store->StoreId(), STORE_ID);

            // It opens as any store afterwards.
            store.reset();
            const BlockTreeStore again{dir, BlockTreeStore::Options{.store_id = STORE_ID + 1}};
            BOOST_CHECK(Read(again) == legacy.content);
            BOOST_CHECK_EQUAL(again.StoreId(), STORE_ID);
        }
    }
}

BOOST_AUTO_TEST_CASE(migrates_a_database_with_nothing_in_it)
{
    const Legacy legacy{0, 0, false, false};
    const auto store{MigrateBlockTreeDB(*legacy.db, NewDir(), STORE_ID)};
    BOOST_CHECK(Read(*store) == Content{});
}

BOOST_AUTO_TEST_CASE(replaces_a_store_that_is_there)
{
    // What the migration of another database left: more blocks and block files, other flags.
    const fs::path dir{NewDir()};
    {
        const Legacy other{30, 4, false, true};
        MigrateBlockTreeDB(*other.db, dir, STORE_ID + 1);
    }
    const Legacy legacy{12, 2, true, false};
    const auto store{MigrateBlockTreeDB(*legacy.db, dir, STORE_ID)};
    BOOST_CHECK(Read(*store) == legacy.content);
}

BOOST_AUTO_TEST_CASE(refuses_a_block_file_number_below_zero)
{
    const Legacy legacy{3, 1, false, false};
    CBlockFileInfo info;
    legacy.db->WriteBatchSync({{-1, &info}}, 0, {});
    const fs::path dir{NewDir()};
    BOOST_CHECK_THROW(MigrateBlockTreeDB(*legacy.db, dir, STORE_ID), BlockTreeStoreError);
    // Nothing was written for it.
    BOOST_CHECK(!fs::exists(dir));
}

BOOST_AUTO_TEST_CASE(block_manager_migrates_a_directory)
{
    Content content;
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        content = Fill(db, 25, 3, true, false);
    }
    BOOST_REQUIRE(fs::exists(index_dir / "CURRENT"));

    auto blockman{OpenBlockManager()};
    BOOST_CHECK(WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == content);
    // Nothing of the database is left.
    BOOST_CHECK(OtherFiles().empty());

    blockman.reset();
    blockman = OpenBlockManager();
    BOOST_CHECK(WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == content);
    BOOST_CHECK(OtherFiles().empty());
}

BOOST_AUTO_TEST_CASE(block_manager_finishes_a_removal)
{
    Content content;
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        content = Fill(db, 25, 3, false, false);
    }
    OpenBlockManager();

    // What a removal that the power was cut in leaves: files of the database without the one
    // that names it.
    Plant("LOCK", "");
    Plant("000005.ldb", "table");
    Plant("000007.log", "log");
    Plant("MANIFEST-000004", "manifest");
    BOOST_CHECK_EQUAL(OtherFiles().size(), 4U);

    const auto blockman{OpenBlockManager()};
    BOOST_CHECK(WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == content);
    BOOST_CHECK(OtherFiles().empty());
}

BOOST_AUTO_TEST_CASE(block_manager_keeps_its_store_beside_an_empty_database)
{
    Content content;
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        content = Fill(db, 25, 3, true, false);
    }
    OpenBlockManager();

    // What an earlier version started on the store leaves: a database of its own beside it, with
    // the genesis block and its block file in it, and a flag.
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        Fill(db, 1, 1, false, true);
        BOOST_CHECK(!db.HoldsChain());
    }
    BOOST_REQUIRE(fs::exists(index_dir / "CURRENT"));

    const auto blockman{OpenBlockManager()};
    BOOST_CHECK(WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == content);
    BOOST_CHECK(OtherFiles().empty());
}

BOOST_AUTO_TEST_CASE(block_manager_migrates_a_database_beside_a_store)
{
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        Fill(db, 25, 3, true, false);
    }
    OpenBlockManager();

    // What an earlier version that reindexed beside the store leaves: a database with a chain
    // in it, newer than the store.
    Content content;
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        content = Fill(db, 40, 5, false, false);
        BOOST_CHECK(db.HoldsChain());
    }
    {
        BlockTreeDB db{DBParams{.path = "", .cache_bytes = 1_MiB, .memory_only = true}};
        Fill(db, 2, 1, false, false);
        BOOST_CHECK(db.HoldsChain());
        BlockTreeDB empty{DBParams{.path = "", .cache_bytes = 1_MiB, .memory_only = true}};
        BOOST_CHECK(!empty.HoldsChain());
    }

    const auto blockman{OpenBlockManager()};
    BOOST_CHECK(WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == content);
    BOOST_CHECK(OtherFiles().empty());
}

BOOST_AUTO_TEST_CASE(block_manager_wipes_a_directory)
{
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        Fill(db, 25, 3, true, false);
    }

    // A reindex: nothing of the database is carried over.
    const auto blockman{OpenBlockManager(/*wipe=*/true)};
    BOOST_CHECK((WITH_LOCK(::cs_main, return Read(*blockman->m_block_tree_db)) == Content{.blocks = {}, .files = {}, .state = {.reindexing = true}}));
    BOOST_CHECK(OtherFiles().empty());
}

BOOST_AUTO_TEST_CASE(block_manager_leaves_a_database_that_does_not_open)
{
    {
        BlockTreeDB db{DBParams{.path = index_dir, .cache_bytes = 1_MiB}};
        Fill(db, 25, 3, false, false);
    }
    Plant("CURRENT", "no manifest");

    BOOST_CHECK_THROW(OpenBlockManager(), dbwrapper_error);
    // Nothing of a store was written, and nothing of the database removed.
    BOOST_CHECK(fs::exists(index_dir / "CURRENT"));
    for (const auto& entry : fs::directory_iterator(index_dir)) {
        const std::string name{fs::PathToString(entry.path().filename())};
        BOOST_CHECK_MESSAGE(!name.starts_with("records.") && !name.starts_with("superblock."), name);
    }
}

BOOST_AUTO_TEST_SUITE_END()
