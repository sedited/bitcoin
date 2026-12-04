// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>
#include <kernel/blocktreestore.h>
#include <kernel/superblock.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using kernel::BLOCK_TREE_BLOCK_RECORD_SIZE;
using kernel::BLOCK_TREE_COMMIT_RECORD_SIZE;
using kernel::BLOCK_TREE_FILE_RECORD_SIZE;
using kernel::BLOCK_TREE_HEADER_SIZE;
using kernel::BlockTreeBatch;
using kernel::BlockTreeBlock;
using kernel::BlockTreeFile;
using kernel::BlockTreeReader;
using kernel::BlockTreeRefresh;
using kernel::BlockTreeState;
using kernel::BlockTreeStore;
using kernel::BlockTreeStoreError;
using kernel::BlockTreeStoreOptions;

namespace {
//! A directory of a test's own, with the files in it read and written as the tests need.
class Disk
{
    const fs::path m_dir;

    fs::path PathOf(const std::string& name) const { return m_dir / fs::u8path(name); }

public:
    explicit Disk(fs::path dir) : m_dir{std::move(dir)} { fs::create_directories(m_dir); }

    const fs::path& Dir() const { return m_dir; }

    //! The names of the files, the lock file left out, in order.
    std::vector<std::string> Names() const
    {
        std::vector<std::string> names;
        for (const auto& entry : fs::directory_iterator(m_dir)) {
            std::string name{fs::PathToString(entry.path().filename())};
            if (name != "writer.lock") names.push_back(std::move(name));
        }
        std::sort(names.begin(), names.end());
        return names;
    }

    std::vector<std::byte> Contents(const std::string& name) const
    {
        std::ifstream file{PathOf(name).std_path(), std::ios::binary};
        BOOST_REQUIRE_MESSAGE(file, name);
        const std::vector<char> chars{std::istreambuf_iterator<char>{file}, {}};
        std::vector<std::byte> bytes(chars.size());
        std::transform(chars.begin(), chars.end(), bytes.begin(), [](char c) { return std::byte(c); });
        return bytes;
    }

    void SetContents(const std::string& name, std::span<const std::byte> bytes)
    {
        std::ofstream file{PathOf(name).std_path(), std::ios::binary | std::ios::trunc};
        file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        BOOST_REQUIRE_MESSAGE(file, name);
    }

    void Remove(const std::string& name) { BOOST_REQUIRE_MESSAGE(fs::remove(PathOf(name)), name); }
};

//! Where the disks of the running test go, one directory each.
fs::path g_disks;
int g_disk_count{0};

std::shared_ptr<Disk> NewDisk()
{
    return std::make_shared<Disk>(g_disks / fs::u8path(strprintf("disk%d", g_disk_count++)));
}

constexpr uint64_t STORE_ID{0x1122334455667788};
const std::string RECORDS{"records.0"};
const std::string SLOT_0{"superblock.0"};
const std::string SLOT_1{"superblock.1"};

//! The slots as the store writes them, to make slots that hold and say something else.
const kernel::SuperblockFormat SLOT_FORMAT{
    .name = "superblock",
    .magic = {std::byte{'b'}, std::byte{'s'}, std::byte{'u'}, std::byte{'p'}},
};

uint256 Hash(uint32_t seed)
{
    uint256 hash;
    for (size_t i{0}; i < 32; ++i) hash.data()[i] = uint8_t(seed * 31 + i * 7 + 1);
    return hash;
}

//! Block `id` as it is after `salt` changes. The nonce is the id.
BlockTreeBlock Block(uint32_t id, uint32_t salt = 0)
{
    BlockTreeBlock block;
    block.height = int32_t(id);
    block.status = 1 + salt * 8;
    block.tx_count = id + salt + 1;
    block.file = int32_t(salt);
    block.data_pos = id * 1000 + salt + 8;
    block.undo_pos = id * 100 + salt + 8;
    block.header.nVersion = 0x20000000;
    block.header.hashPrevBlock = Hash(id);
    block.header.hashMerkleRoot = Hash(id + 1000 + salt);
    block.header.nTime = 1700000000 + id;
    block.header.nBits = 0x1d00ffff;
    block.header.nNonce = id;
    return block;
}

BlockTreeFile File(uint32_t number, uint32_t salt = 0)
{
    return BlockTreeFile{
        .number = number,
        .blocks = 10 + salt,
        .size = 100000 + salt,
        .undo_size = 5000 + salt,
        .height_first = number * 100 + 1,
        .height_last = number * 100 + 10 + salt,
        .time_first = 1700000000 + number,
        .time_last = 1700000100 + number + salt,
    };
}

//! What a store holds: of each block and block file the last record, and the state.
struct Content {
    std::map<uint32_t, BlockTreeBlock> blocks;
    std::map<uint32_t, BlockTreeFile> files;
    BlockTreeState state;

    friend bool operator==(const Content&, const Content&) = default;
};

//! One batch.
struct Change {
    std::vector<BlockTreeBlock> blocks;
    std::vector<BlockTreeFile> files;
    int32_t last_file{0};
};

Change First() { return {.blocks = {Block(1), Block(2), Block(3)}, .files = {File(0)}, .last_file = 0}; }
Change Second() { return {.blocks = {Block(2, 1), Block(4)}, .files = {File(0, 1), File(1)}, .last_file = 1}; }
Change Further() { return {.blocks = {Block(9), Block(1, 5)}, .files = {File(2)}, .last_file = 2}; }

BlockTreeBatch Batch(const Change& change)
{
    BlockTreeBatch batch;
    batch.Reserve(change.blocks.size(), change.files.size());
    for (const BlockTreeBlock& block : change.blocks) batch.Add(block);
    for (const BlockTreeFile& file : change.files) batch.Add(file);
    return batch;
}

void Apply(Content& content, const Change& change)
{
    for (const BlockTreeBlock& block : change.blocks) content.blocks[block.header.nNonce] = block;
    for (const BlockTreeFile& file : change.files) content.files[file.number] = file;
    content.state.last_file = change.last_file;
}

void Write(BlockTreeStore& store, Content& model, const Change& change)
{
    store.Write(Batch(change), change.last_file);
    Apply(model, change);
}

//! One record of everything, as a rewrite takes it.
BlockTreeStore::Fill Everything(const Content& content)
{
    return [content](BlockTreeBatch& batch) {
        for (const auto& [id, block] : content.blocks) batch.Add(block);
        for (const auto& [number, file] : content.files) batch.Add(file);
    };
}

BlockTreeStoreOptions Opts(bool wipe = false, uint64_t store_id = STORE_ID)
{
    return {.wipe = wipe, .store_id = store_id};
}

std::unique_ptr<BlockTreeStore> OpenStore(const std::shared_ptr<Disk>& disk, const BlockTreeStoreOptions& options = Opts())
{
    return std::make_unique<BlockTreeStore>(disk->Dir(), options);
}

Content Read(const BlockTreeStore& store)
{
    Content content;
    store.Load([&](const BlockTreeBlock& block) { content.blocks[block.header.nNonce] = block; },
               [&](const BlockTreeFile& file) { content.files[file.number] = file; });
    content.state = store.State();
    return content;
}

Content ReadDisk(const std::shared_ptr<Disk>& disk)
{
    const auto store{OpenStore(disk)};
    return Read(*store);
}

/**
 * A store of three batches beyond its creation:
 *
 *   offset   0  header
 *           24  the commit record of the creation, generation 1
 *           50  First():  three blocks, one file, commit record at 430, generation 2
 *          456  Second(): two blocks, two files, commit record at 780, generation 3
 *          806  the commit record that sets the pruned flag, generation 4
 *          832  end
 *
 * superblock.0 holds it, and superblock.1 says what it was one batch before.
 */
constexpr size_t FILLED_FIRST{50};
constexpr size_t FILLED_SECOND{480};
constexpr size_t FILLED_FLAG{846};
constexpr size_t FILLED_SIZE{872};

std::shared_ptr<Disk> Filled(Content* model = nullptr, uint64_t store_id = STORE_ID)
{
    const auto disk{NewDisk()};
    Content content;
    {
        const auto store{OpenStore(disk, Opts(false, store_id))};
        Write(*store, content, First());
        Write(*store, content, Second());
        store->WritePruned(true);
        content.state.pruned = true;
    }
    if (model) *model = content;
    return disk;
}

using Snapshot = std::map<std::string, std::vector<std::byte>>;

Snapshot Snap(const Disk& disk)
{
    Snapshot snapshot;
    for (const std::string& name : disk.Names()) snapshot[name] = disk.Contents(name);
    return snapshot;
}

std::shared_ptr<Disk> DiskOf(const Snapshot& snapshot)
{
    const auto disk{NewDisk()};
    for (const auto& [name, bytes] : snapshot) disk->SetContents(name, bytes);
    return disk;
}

void Flip(Disk& disk, const std::string& name, size_t bit)
{
    std::vector<std::byte> bytes{disk.Contents(name)};
    bytes.at(bit / 8) ^= std::byte{uint8_t(1 << (bit % 8))};
    disk.SetContents(name, std::move(bytes));
}

void RemoveFile(const std::shared_ptr<Disk>& disk, const std::string& name)
{
    disk->Remove(name);
}

//! Make a slot say something else, with a checksum that holds.
void ChangeWholeSlot(Disk& disk, const std::string& name, const std::function<void(kernel::SuperblockSlot&)>& change)
{
    std::string reason;
    auto slot{kernel::DecodeSlot(SLOT_FORMAT, disk.Contents(name), reason)};
    BOOST_REQUIRE(slot);
    change(*slot);
    disk.SetContents(name, kernel::EncodeSlot(SLOT_FORMAT, *slot));
}

//! Make the payload of a slot say something else, with a checksum that holds.
void ChangeSlot(Disk& disk, const std::string& name, const std::function<void(std::byte*)>& change)
{
    ChangeWholeSlot(disk, name, [&](kernel::SuperblockSlot& slot) { change(slot.payload.data()); });
}

//! Where the payload of a slot has what.
constexpr size_t SLOT_VERSION{0};
constexpr size_t SLOT_FILE_NUMBER{12};
constexpr size_t SLOT_LENGTH{16};
constexpr size_t SLOT_FLAGS{24};
constexpr size_t SLOT_LAST_FILE{25};
constexpr size_t SLOT_PAYLOAD_SIZE{29};

//! The store does not open, says why, and has changed nothing.
void CheckRefused(const std::shared_ptr<Disk>& disk, const std::string& reason)
{
    const Snapshot before{Snap(*disk)};
    BOOST_CHECK_EXCEPTION(OpenStore(disk), BlockTreeStoreError, HasReason{reason});
    BOOST_CHECK(Snap(*disk) == before);
}

std::unique_ptr<BlockTreeReader> OpenReader(const std::shared_ptr<Disk>& disk)
{
    return std::make_unique<BlockTreeReader>(disk->Dir());
}

Content Read(const BlockTreeReader& reader)
{
    Content content;
    reader.Load([&](const BlockTreeBlock& block) { content.blocks[block.header.nNonce] = block; },
                [&](const BlockTreeFile& file) { content.files[file.number] = file; });
    content.state = reader.State();
    return content;
}

//! A refresh and what it handed over, in the order it came.
struct Handed {
    BlockTreeRefresh kind{BlockTreeRefresh::Unchanged};
    bool reloading{false};
    std::vector<BlockTreeBlock> blocks;
    std::vector<BlockTreeFile> files;
};

Handed Hand(BlockTreeReader& reader)
{
    Handed handed;
    handed.kind = reader.Refresh([&] {
        BOOST_CHECK(!handed.reloading && handed.blocks.empty() && handed.files.empty());
        handed.reloading = true; },
        [&](const BlockTreeBlock& block) { handed.blocks.push_back(block); },
        [&](const BlockTreeFile& file) { handed.files.push_back(file); });
    // A reload is said before its records, and only a reload.
    BOOST_CHECK_EQUAL(handed.reloading, handed.kind == BlockTreeRefresh::Reloaded);
    if (handed.kind == BlockTreeRefresh::Unchanged) BOOST_CHECK(handed.blocks.empty() && handed.files.empty());
    return handed;
}

//! Take a refresh into `copy`, as a process does that keeps what the reader handed it.
BlockTreeRefresh Refresh(BlockTreeReader& reader, Content& copy)
{
    const Handed handed{Hand(reader)};
    if (handed.reloading) copy = {};
    for (const BlockTreeBlock& block : handed.blocks) copy.blocks[block.header.nNonce] = block;
    for (const BlockTreeFile& file : handed.files) copy.files[file.number] = file;
    copy.state = reader.State();
    return handed.kind;
}

BlockTreeStoreOptions RewritingOpts(bool wipe = false)
{
    return {.wipe = wipe, .store_id = STORE_ID, .rewrite_floor = 0};
}

struct StoreTestingSetup : BasicTestingSetup {
    StoreTestingSetup() { g_disks = m_args.GetDataDirBase() / "disks"; }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(blocktreestore_tests, StoreTestingSetup)

BOOST_AUTO_TEST_CASE(round_trip)
{
    const uint64_t creation{BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE};
    const auto disk{NewDisk()};
    Content model;
    {
        const auto store{OpenStore(disk)};
        BOOST_CHECK(store->GetOpening().created);
        BOOST_CHECK_EQUAL(store->Generation(), 1U);
        BOOST_CHECK_EQUAL(store->FileNumber(), 0U);
        BOOST_CHECK_EQUAL(store->StoreId(), STORE_ID);
        BOOST_CHECK_EQUAL(store->Length(), creation);
        BOOST_CHECK(Read(*store) == Content{});

        Write(*store, model, First());
        BOOST_CHECK_EQUAL(store->Generation(), 2U);
        BOOST_CHECK_EQUAL(store->Length(), creation + 3 * BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
        BOOST_CHECK(Read(*store) == model);

        // A later record of a block or a file takes the place of the earlier one.
        Write(*store, model, Second());
        BOOST_CHECK(Read(*store) == model);
        BOOST_CHECK(model.blocks.at(2) == Block(2, 1));
        BOOST_CHECK(!(model.blocks.at(2) == Block(2)));
        BOOST_CHECK_EQUAL(store->State().last_file, 1);
    }
    BOOST_CHECK((disk->Names() == std::vector<std::string>{RECORDS, SLOT_0, SLOT_1}));
    BOOST_CHECK_EQUAL(disk->Contents(RECORDS).size(), FILLED_FLAG);

    {
        // The id is that of the store there is, not the one a creation would get.
        const auto store{OpenStore(disk, Opts(false, 99))};
        const BlockTreeStore::Opening& opening{store->GetOpening()};
        BOOST_CHECK(!opening.created && !opening.wiped && !opening.adopted && !opening.slot_rewritten);
        BOOST_CHECK_EQUAL(opening.discarded, 0U);
        BOOST_CHECK_EQUAL(opening.files_removed, 0U);
        BOOST_CHECK_EQUAL(store->StoreId(), STORE_ID);
        BOOST_CHECK_EQUAL(store->Generation(), 3U);
        BOOST_CHECK(Read(*store) == model);

        // The records come in the order they were written.
        std::vector<uint32_t> order;
        store->Load([&](const BlockTreeBlock& block) { order.push_back(block.header.nNonce); }, {});
        BOOST_CHECK((order == std::vector<uint32_t>{1, 2, 3, 2, 4}));

        // A flag is a batch without records, and nothing at all if it is set as asked.
        const uint64_t length{store->Length()};
        store->WriteReindexing(true);
        BOOST_CHECK_EQUAL(store->Generation(), 4U);
        BOOST_CHECK(store->State().reindexing);
        store->WriteReindexing(true);
        BOOST_CHECK_EQUAL(store->Generation(), 4U);
        store->WritePruned(true);
        BOOST_CHECK_EQUAL(store->Generation(), 5U);
        store->Write({}, 1);
        BOOST_CHECK_EQUAL(store->Generation(), 5U);
        store->Write({}, 5);
        BOOST_CHECK_EQUAL(store->Generation(), 6U);
        store->WriteReindexing(false);
        BOOST_CHECK_EQUAL(store->Generation(), 7U);
        BOOST_CHECK_EQUAL(store->Length(), length + 4 * BLOCK_TREE_COMMIT_RECORD_SIZE);
        model.state = {.reindexing = false, .pruned = true, .last_file = 5};
        BOOST_CHECK(store->State() == model.state);

        // Every value of every field comes back.
        BlockTreeBlock wide{Block(77)};
        wide.height = -1;
        wide.status = 0xfffffffe;
        wide.tx_count = 0xfffffffd;
        wide.file = -2;
        wide.data_pos = 0xfffffffffffffffc;
        wide.undo_pos = 0xfffffffffffffffb;
        wide.header.nVersion = -3;
        wide.header.nTime = 0xfffffffa;
        wide.header.nBits = 0xfffffff9;
        const BlockTreeFile wide_file{.number = 0xfffffff8, .blocks = 0xfffffff7, .size = 0xfffffffffffffff6, .undo_size = 0xfffffffffffffff5, .height_first = 0xfffffff4, .height_last = 0xfffffff3, .time_first = 0xfffffffffffffff2, .time_last = 0xfffffffffffffff1};
        Write(*store, model, {.blocks = {wide, BlockTreeBlock{}}, .files = {wide_file, BlockTreeFile{}}, .last_file = -4});
        BOOST_CHECK(Read(*store) == model);
        BOOST_CHECK(model.blocks.at(77) == wide);
    }
    BOOST_CHECK(ReadDisk(disk) == model);
}

BOOST_AUTO_TEST_CASE(filled_store_layout)
{
    // The other tests rely on where the batches of Filled() are and on which slot is the newer.
    Content model;
    const auto disk{Filled(&model)};
    BOOST_CHECK_EQUAL(FILLED_FIRST, BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    BOOST_CHECK_EQUAL(FILLED_SECOND, FILLED_FIRST + 3 * BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    BOOST_CHECK_EQUAL(FILLED_FLAG, FILLED_SECOND + 2 * BLOCK_TREE_BLOCK_RECORD_SIZE + 2 * BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    BOOST_CHECK_EQUAL(FILLED_SIZE, FILLED_FLAG + BLOCK_TREE_COMMIT_RECORD_SIZE);
    BOOST_CHECK_EQUAL(disk->Contents(RECORDS).size(), FILLED_SIZE);
    BOOST_CHECK_EQUAL(disk->Contents(SLOT_0).size(), kernel::SUPERBLOCK_OVERHEAD + SLOT_PAYLOAD_SIZE);

    std::string reason;
    const auto newer{kernel::DecodeSlot(SLOT_FORMAT, disk->Contents(SLOT_0), reason)};
    const auto older{kernel::DecodeSlot(SLOT_FORMAT, disk->Contents(SLOT_1), reason)};
    BOOST_REQUIRE(newer && older);
    BOOST_CHECK_EQUAL(newer->generation, 5U);
    BOOST_CHECK_EQUAL(older->generation, 4U);
    BOOST_CHECK_EQUAL(ReadLE64(newer->payload.data() + SLOT_LENGTH), FILLED_SIZE);
    BOOST_CHECK_EQUAL(ReadLE64(older->payload.data() + SLOT_LENGTH), FILLED_FLAG);
    BOOST_CHECK_EQUAL(newer->store_id, STORE_ID);

    const auto store{OpenStore(disk)};
    BOOST_CHECK_EQUAL(store->Generation(), 4U);
    BOOST_CHECK_EQUAL(store->Length(), FILLED_SIZE);
    BOOST_CHECK(Read(*store) == model);
}

BOOST_AUTO_TEST_CASE(wipe)
{
    const Content wiped{.blocks = {}, .files = {}, .state = {.reindexing = true}};
    const std::vector<std::string> one_file{"records.1", SLOT_0, SLOT_1};

    // A store whose slots hold: the wiped one is the next records file of the same store.
    {
        const auto disk{Filled()};
        {
            const auto store{OpenStore(disk, Opts(true, 99))};
            BOOST_CHECK(store->GetOpening().wiped);
            BOOST_CHECK(!store->GetOpening().created);
            BOOST_CHECK(Read(*store) == wiped);
            BOOST_CHECK_EQUAL(store->FileNumber(), 1U);
            BOOST_CHECK_EQUAL(store->Generation(), 5U);
            BOOST_CHECK_EQUAL(store->StoreId(), STORE_ID);
            BOOST_CHECK_EQUAL(store->Length(), BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
        }
        BOOST_CHECK(disk->Names() == one_file);

        // The flag stays until it is taken back.
        Content model{wiped};
        {
            const auto store{OpenStore(disk)};
            BOOST_CHECK(!store->GetOpening().wiped);
            BOOST_CHECK(Read(*store) == wiped);
            Write(*store, model, First());
            BOOST_CHECK(store->State().reindexing);
            store->WriteReindexing(false);
            model.state.reindexing = false;
        }
        BOOST_CHECK(ReadDisk(disk) == model);
    }

    // Records that do not hold are no obstacle: they are not read.
    {
        const auto disk{Filled()};
        Flip(*disk, RECORDS, 8 * 100);
        CheckRefused(disk, "record checksum mismatch");
        BOOST_CHECK(Read(*OpenStore(disk, Opts(true))) == wiped);
        BOOST_CHECK(disk->Names() == one_file);
        BOOST_CHECK(ReadDisk(disk) == wiped);
    }

    // Neither are records files that no slot names.
    {
        const auto disk{Filled()};
        disk->SetContents("records.7", std::vector<std::byte>(100, std::byte{0x55}));
        BOOST_CHECK_EQUAL(OpenStore(disk, Opts(true))->FileNumber(), 8U);
        BOOST_CHECK((disk->Names() == std::vector<std::string>{"records.8", SLOT_0, SLOT_1}));
        BOOST_CHECK(ReadDisk(disk) == wiped);
    }

    // No slot that holds: the wiped store is a new one.
    {
        const auto disk{Filled()};
        Flip(*disk, SLOT_0, 100);
        Flip(*disk, SLOT_1, 100);
        CheckRefused(disk, "neither slot holds");
        {
            const auto store{OpenStore(disk, Opts(true, 99))};
            BOOST_CHECK(store->GetOpening().wiped);
            BOOST_CHECK(Read(*store) == wiped);
            BOOST_CHECK_EQUAL(store->FileNumber(), 1U);
            BOOST_CHECK_EQUAL(store->Generation(), 1U);
            BOOST_CHECK_EQUAL(store->StoreId(), 99U);
        }
        BOOST_CHECK(disk->Names() == one_file);
        BOOST_CHECK(ReadDisk(disk) == wiped);
    }

    // No store at all.
    {
        const auto disk{NewDisk()};
        {
            const auto store{OpenStore(disk, Opts(true))};
            BOOST_CHECK(Read(*store) == wiped);
            BOOST_CHECK_EQUAL(store->FileNumber(), 0U);
            BOOST_CHECK_EQUAL(store->Generation(), 1U);
        }
        BOOST_CHECK((disk->Names() == std::vector<std::string>{RECORDS, SLOT_0, SLOT_1}));
        BOOST_CHECK(ReadDisk(disk) == wiped);
    }
}

BOOST_AUTO_TEST_CASE(rewrite)
{
    const auto disk{NewDisk()};
    BlockTreeStoreOptions options{Opts()};
    options.rewrite_floor = 1000;
    const uint64_t live{BlockTreeStore::LiveBytes(3, 1)};
    BOOST_CHECK_EQUAL(live, BLOCK_TREE_HEADER_SIZE + 3 * BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    Content model;
    {
        BlockTreeStore store{disk->Dir(), options};
        Write(store, model, First());
        BOOST_CHECK(!store.RewriteDue(3, 1));

        // The same blocks and file again and again: a rewrite is due once what was superseded
        // is more than the floor, and more than what counts.
        uint64_t previous{0};
        for (uint32_t salt{1}; !store.RewriteDue(3, 1); ++salt) {
            BOOST_REQUIRE(salt < 100);
            previous = store.Length();
            Write(store, model, {.blocks = {Block(1, salt), Block(2, salt), Block(3, salt)}, .files = {File(0, salt)}, .last_file = 0});
        }
        BOOST_CHECK_GT(store.Length() - live, 1000U);
        BOOST_CHECK_LE(previous - live, 1000U);

        const uint64_t generation{store.Generation()};
        store.Rewrite(Everything(model), 3);
        model.state.last_file = 3;
        BOOST_CHECK_EQUAL(store.FileNumber(), 1U);
        BOOST_CHECK_EQUAL(store.Generation(), generation + 1);
        BOOST_CHECK_EQUAL(store.Length(), live);
        BOOST_CHECK(!store.RewriteDue(3, 1));
        BOOST_CHECK(Read(store) == model);
        BOOST_CHECK((disk->Names() == std::vector<std::string>{"records.1", SLOT_0, SLOT_1}));
        BOOST_CHECK_EQUAL(disk->Contents("records.1").size(), live);

        // The new file is appended to as the old one was.
        Write(store, model, Second());
        BOOST_CHECK(Read(store) == model);
    }
    BOOST_CHECK(ReadDisk(disk) == model);

    // Without a floor, what was superseded has to outweigh what counts and no more.
    options.rewrite_floor = 0;
    {
        BlockTreeStore store{disk->Dir(), options};
        const uint64_t length{store.Length()};
        BOOST_CHECK(!store.RewriteDue(4, 2));
        BOOST_CHECK(length < 2 * BlockTreeStore::LiveBytes(4, 2));
        BOOST_CHECK(length > 2 * BlockTreeStore::LiveBytes(1, 1));
        BOOST_CHECK(store.RewriteDue(1, 1));
        BOOST_CHECK(!store.RewriteDue(1000, 1000));
    }
    // And with the floor a node has, a store this small is never rewritten.
    BOOST_CHECK(!OpenStore(disk)->RewriteDue(0, 0));
}

BOOST_AUTO_TEST_CASE(rewrite_in_parts)
{
    // A store of 20000 blocks, whose records fill more than two parts of a rewrite.
    const auto big{[] {
        const auto disk{NewDisk()};
        BlockTreeStore store{disk->Dir(), Opts()};
        BlockTreeBatch batch;
        for (uint32_t id{0}; id < 20000; ++id) batch.Add(Block(id));
        batch.Add(File(0));
        store.Write(std::move(batch), 0);
        return disk;
    }};
    const Content before{ReadDisk(big())};
    BOOST_REQUIRE_EQUAL(before.blocks.size(), 20000U);
    Content model{before};
    model.state.last_file = 7;
    {
        const auto disk{big()};
        {
            const auto store{OpenStore(disk)};
            store->Rewrite(Everything(before), 7);
            BOOST_CHECK_EQUAL(store->Length(), BlockTreeStore::LiveBytes(20000, 1));
            BOOST_CHECK(Read(*store) == model);
        }
        BOOST_CHECK(ReadDisk(disk) == model);
    }

    // A fill that throws: nothing is published, the store takes no further write, and the next
    // open removes the records file that was begun.
    const auto disk{big()};
    {
        const auto store{OpenStore(disk)};
        BOOST_CHECK_EXCEPTION(store->Rewrite([&](BlockTreeBatch& batch) {
            for (const auto& [id, block] : before.blocks) batch.Add(block);
            throw BlockTreeStoreError{"the source failed"};
        }, 7), BlockTreeStoreError, HasReason{"the source failed"});
        BOOST_CHECK_EXCEPTION(store->Write(Batch(Further()), 8), BlockTreeStoreError, HasReason{"takes no further write"});
    }
    const auto store{OpenStore(disk)};
    BOOST_CHECK_EQUAL(store->GetOpening().files_removed, 1U);
    BOOST_CHECK(Read(*store) == before);
}

BOOST_AUTO_TEST_CASE(damage_below_the_published_length)
{
    const Snapshot pristine{Snap(*Filled())};
    const std::vector<std::byte>& records{pristine.at(RECORDS)};
    BOOST_REQUIRE_EQUAL(records.size(), FILLED_SIZE);
    const auto with_records{[&](std::vector<std::byte> bytes) {
        BOOST_REQUIRE(bytes != records);
        const auto disk{DiskOf(pristine)};
        disk->SetContents(RECORDS, std::move(bytes));
        return disk;
    }};

    // Every bit.
    for (size_t bit{0}; bit < records.size() * 8; ++bit) {
        const auto disk{DiskOf(pristine)};
        Flip(*disk, RECORDS, bit);
        CheckRefused(disk, "block tree store: records.0");
    }
    {
        const auto disk{DiskOf(pristine)};
        Flip(*disk, RECORDS, 0);
        CheckRefused(disk, "does not start with the magic bytes");
        Flip(*disk, RECORDS, 0);
        Flip(*disk, RECORDS, 8 * 9);
        CheckRefused(disk, "header checksum mismatch");
        Flip(*disk, RECORDS, 8 * 9);
        Flip(*disk, RECORDS, 8 * (FILLED_SECOND + 30));
        CheckRefused(disk, strprintf("records.0 at offset %u: record checksum mismatch", FILLED_SECOND));
        Flip(*disk, RECORDS, 8 * (FILLED_SECOND + 30));
        BOOST_CHECK_NO_THROW(OpenStore(disk));
    }

    // Every length short of the published one.
    for (size_t length{0}; length < records.size(); ++length) {
        CheckRefused(with_records({records.begin(), records.begin() + length}), strprintf("fewer than the %u that are published", FILLED_SIZE));
    }

    // A sector of zeros, wherever it lies.
    for (size_t start{0}; start < records.size(); start += 16) {
        std::vector<std::byte> bytes{records};
        std::fill(bytes.begin() + start, bytes.begin() + std::min(start + 512, bytes.size()), std::byte{0});
        CheckRefused(with_records(std::move(bytes)), "block tree store: records.0");
    }

    // Two records that changed places: each is good, and not where it is.
    {
        std::vector<std::byte> bytes{records};
        std::swap_ranges(bytes.begin() + FILLED_FIRST, bytes.begin() + FILLED_FIRST + BLOCK_TREE_BLOCK_RECORD_SIZE, bytes.begin() + FILLED_FIRST + BLOCK_TREE_BLOCK_RECORD_SIZE);
        CheckRefused(with_records(std::move(bytes)), strprintf("records.0 at offset %u: record checksum mismatch", FILLED_FIRST));
    }

    // The same record at the same offset of another file of the store: the same but for its
    // checksum.
    const auto first_record{[&](const std::vector<std::byte>& from) {
        const auto begin{from.begin() + FILLED_FIRST};
        BOOST_REQUIRE(std::equal(begin, begin + BLOCK_TREE_BLOCK_RECORD_SIZE - 4, records.begin() + FILLED_FIRST));
        std::vector<std::byte> bytes{records};
        std::copy(begin, begin + BLOCK_TREE_BLOCK_RECORD_SIZE, bytes.begin() + FILLED_FIRST);
        return bytes;
    }};
    {
        const auto other{NewDisk()};
        {
            const auto store{OpenStore(other)};
            store->Rewrite({}, 0);
            BOOST_REQUIRE_EQUAL(store->FileNumber(), 1U);
            BOOST_REQUIRE_EQUAL(store->Length(), FILLED_FIRST);
            store->Write(Batch(First()), 0);
        }
        CheckRefused(with_records(first_record(other->Contents("records.1"))), "record checksum mismatch");
    }

    // And of the same file of another store.
    {
        const Snapshot other{Snap(*Filled(nullptr, STORE_ID + 1))};
        CheckRefused(with_records(first_record(other.at(RECORDS))), "record checksum mismatch");
        // The whole file of the other store.
        CheckRefused(with_records(other.at(RECORDS)), "of another store");
    }

    // A file that holds from its first byte to its last and ends on another commit record than
    // the slot was written for.
    {
        const auto other{NewDisk()};
        {
            const auto store{OpenStore(other)};
            store->Write(Batch(First()), 0);
            store->Write(Batch(Second()), 1);
            store->WriteReindexing(true);
        }
        BOOST_REQUIRE_EQUAL(other->Contents(RECORDS).size(), FILLED_SIZE);
        CheckRefused(with_records(other->Contents(RECORDS)), "their flags differ");
    }
}

BOOST_AUTO_TEST_CASE(damaged_slots)
{
    Content model;
    const Snapshot pristine{Snap(*Filled(&model))};
    const size_t slot_size{pristine.at(SLOT_0).size()};

    // Each slot in turn, every bit: the store is the same. Where the newer slot is lost, the
    // last batch lies beyond what the older one published, and is published again.
    for (const std::string& name : {SLOT_0, SLOT_1}) {
        for (size_t bit{0}; bit < slot_size * 8; ++bit) {
            const auto disk{DiskOf(pristine)};
            Flip(*disk, name, bit);
            {
                const auto store{OpenStore(disk)};
                BOOST_CHECK_EQUAL(store->GetOpening().adopted, name == SLOT_0);
                BOOST_CHECK_EQUAL(store->GetOpening().slot_rewritten, name == SLOT_1);
                BOOST_CHECK_EQUAL(store->GetOpening().discarded, 0U);
                BOOST_CHECK_EQUAL(store->Generation(), 4U);
                BOOST_CHECK_EQUAL(store->Length(), FILLED_SIZE);
                BOOST_CHECK(Read(*store) == model);
            }
            // Both slots hold again.
            const auto store{OpenStore(disk)};
            BOOST_CHECK(!store->GetOpening().adopted && !store->GetOpening().slot_rewritten);
            BOOST_CHECK(Read(*store) == model);
        }
    }

    // A slot that is missing is as one that does not hold.
    for (const std::string& name : {SLOT_0, SLOT_1}) {
        const auto disk{DiskOf(pristine)};
        RemoveFile(disk, name);
        {
            const auto store{OpenStore(disk)};
            BOOST_CHECK_EQUAL(store->GetOpening().adopted, name == SLOT_0);
            BOOST_CHECK_EQUAL(store->GetOpening().slot_rewritten, name == SLOT_1);
            BOOST_CHECK(Read(*store) == model);
        }
        BOOST_CHECK((disk->Names() == std::vector<std::string>{RECORDS, SLOT_0, SLOT_1}));
        BOOST_CHECK(!OpenStore(disk)->GetOpening().slot_rewritten);
    }

    // Both: there are records, and nothing says up to where they are the store.
    {
        const auto disk{DiskOf(pristine)};
        Flip(*disk, SLOT_0, 100);
        Flip(*disk, SLOT_1, 200);
        CheckRefused(disk, "neither slot holds: slot 0 checksum mismatch, slot 1 checksum mismatch");
        RemoveFile(disk, SLOT_0);
        RemoveFile(disk, SLOT_1);
        CheckRefused(disk, "neither slot holds: slot 0 is missing, slot 1 is missing");
    }

    // Two slots of one generation.
    {
        const auto disk{DiskOf(pristine)};
        disk->SetContents(SLOT_1, pristine.at(SLOT_0));
        CheckRefused(disk, "both slots hold generation 5");
    }

    // Slots that hold and say what cannot be.
    const auto with_slot{[&](size_t offset, uint64_t value, size_t width, const std::string& name = SLOT_0) {
        const auto disk{DiskOf(pristine)};
        ChangeSlot(*disk, name, [&](std::byte* payload) {
            if (width == 1) payload[offset] = std::byte{uint8_t(value)};
            if (width == 4) WriteLE32(payload + offset, uint32_t(value));
            if (width == 8) WriteLE64(payload + offset, value);
        });
        return disk;
    }};
    CheckRefused(with_slot(SLOT_VERSION, 2, 4), "slot 0 is of format version 2, not 1");
    CheckRefused(with_slot(SLOT_VERSION, 2, 4, SLOT_1), "slot 1 is of format version 2, not 1");
    CheckRefused(with_slot(SLOT_FLAGS, 0x82, 1), "slot 0 has flags that are not known");
    {
        const auto disk{DiskOf(pristine)};
        ChangeWholeSlot(*disk, SLOT_0, [](kernel::SuperblockSlot& slot) { slot.store_id = STORE_ID + 1; });
        CheckRefused(disk, "the slots are of two stores");
    }
    for (const size_t size : {size_t{0}, SLOT_PAYLOAD_SIZE - 1, SLOT_PAYLOAD_SIZE + 1}) {
        const auto disk{DiskOf(pristine)};
        ChangeWholeSlot(*disk, SLOT_1, [&](kernel::SuperblockSlot& slot) { slot.payload.resize(size); });
        CheckRefused(disk, strprintf("slot 1 has a payload of %u bytes, not %u", size, SLOT_PAYLOAD_SIZE));
    }
    CheckRefused(with_slot(SLOT_FILE_NUMBER, 1, 4), "records.1, which the slots name, is missing");
    CheckRefused(with_slot(SLOT_LENGTH, 30, 8), "a published length of 30 is less than a store has");
    CheckRefused(with_slot(SLOT_LENGTH, FILLED_SIZE + 1, 8), strprintf("fewer than the %u that are published", FILLED_SIZE + 1));
    // A length in the middle of a record, and lengths that a batch ends on, of which there is
    // one the slot was written for.
    CheckRefused(with_slot(SLOT_LENGTH, FILLED_SIZE - 6, 8), "a record that reaches over the end");
    CheckRefused(with_slot(SLOT_LENGTH, FILLED_FLAG, 8), "is of generation 3, the slot of generation 4");
    CheckRefused(with_slot(SLOT_LENGTH, FILLED_SECOND, 8), "is of generation 2, the slot of generation 4");
    // The flags and the last file are in the slot and in the commit record, and are the same.
    CheckRefused(with_slot(SLOT_FLAGS, 0, 1), "their flags differ");
    CheckRefused(with_slot(SLOT_FLAGS, 3, 1), "their flags differ");
    CheckRefused(with_slot(SLOT_LAST_FILE, 2, 4), "their flags differ");
}

BOOST_AUTO_TEST_CASE(beyond_the_published_length)
{
    Content model;
    const auto disk{Filled(&model)};
    const Snapshot before{Snap(*disk)};
    Content one{model};
    Write(*OpenStore(disk), one, Further());
    const Snapshot after_one{Snap(*disk)};
    Content two{one};
    Write(*OpenStore(disk), two, {.blocks = {Block(11)}, .files = {}, .last_file = 2});
    const Snapshot after_two{Snap(*disk)};
    const size_t batch{after_one.at(RECORDS).size() - FILLED_SIZE};
    BOOST_REQUIRE_EQUAL(batch, 2 * BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);

    //! The slots as they were, over records that went on.
    const auto with_records{[&](std::vector<std::byte> bytes) {
        const auto old{DiskOf(before)};
        old->SetContents(RECORDS, std::move(bytes));
        return old;
    }};

    // One whole batch: the write got as far as its sync, and its slot did not make it.
    {
        const auto old{with_records(after_one.at(RECORDS))};
        {
            const auto store{OpenStore(old)};
            BOOST_CHECK(store->GetOpening().adopted);
            BOOST_CHECK_EQUAL(store->GetOpening().discarded, 0U);
            BOOST_CHECK_EQUAL(store->Generation(), 5U);
            BOOST_CHECK(Read(*store) == one);
        }
        BOOST_CHECK(!OpenStore(old)->GetOpening().adopted);
        BOOST_CHECK(ReadDisk(old) == one);
    }

    // Two: both slots are older than the records, which no write leaves.
    CheckRefused(with_records(after_two.at(RECORDS)), strprintf("two batches beyond its published length of %u", FILLED_SIZE));

    // Any part of a batch is no batch, and is cut off.
    for (size_t part{1}; part < batch; ++part) {
        const std::vector<std::byte>& records{after_one.at(RECORDS)};
        const auto old{with_records({records.begin(), records.begin() + FILLED_SIZE + part})};
        {
            const auto store{OpenStore(old)};
            BOOST_CHECK(!store->GetOpening().adopted);
            BOOST_CHECK_EQUAL(store->GetOpening().discarded, part);
            BOOST_CHECK_EQUAL(store->Generation(), 4U);
            BOOST_CHECK(Read(*store) == model);
        }
        BOOST_CHECK_EQUAL(old->Contents(RECORDS).size(), FILLED_SIZE);
        // The next batch goes where the part was.
        Content next{model};
        Write(*OpenStore(old), next, Second());
        BOOST_CHECK(ReadDisk(old) == next);
    }

    // So is a batch with a bit flipped, and anything else.
    for (const size_t bit : {size_t{0}, size_t{8 * 50}, 8 * batch - 1}) {
        const auto old{with_records(after_one.at(RECORDS))};
        Flip(*old, RECORDS, 8 * FILLED_SIZE + bit);
        const auto store{OpenStore(old)};
        BOOST_CHECK(!store->GetOpening().adopted);
        BOOST_CHECK_EQUAL(store->GetOpening().discarded, batch);
        BOOST_CHECK(Read(*store) == model);
    }
    {
        std::vector<std::byte> bytes{before.at(RECORDS)};
        bytes.insert(bytes.end(), 1000, std::byte{0xab});
        const auto old{with_records(std::move(bytes))};
        const auto store{OpenStore(old)};
        BOOST_CHECK_EQUAL(store->GetOpening().discarded, 1000U);
        BOOST_CHECK(Read(*store) == model);
    }

    // A whole batch and then something: the batch counts, the rest goes.
    {
        std::vector<std::byte> bytes{after_one.at(RECORDS)};
        bytes.insert(bytes.end(), 40, std::byte{0});
        const auto old{with_records(std::move(bytes))};
        {
            const auto store{OpenStore(old)};
            BOOST_CHECK(store->GetOpening().adopted);
            BOOST_CHECK_EQUAL(store->GetOpening().discarded, 40U);
            BOOST_CHECK(Read(*store) == one);
        }
        BOOST_CHECK_EQUAL(old->Contents(RECORDS).size(), FILLED_SIZE + batch);
    }

    // A batch that is whole and not the next one: the second of two, where the first was.
    {
        const std::vector<std::byte>& records{after_two.at(RECORDS)};
        std::vector<std::byte> bytes{before.at(RECORDS)};
        bytes.insert(bytes.end(), records.begin() + FILLED_SIZE + batch, records.end());
        const auto old{with_records(std::move(bytes))};
        const auto store{OpenStore(old)};
        BOOST_CHECK(!store->GetOpening().adopted);
        BOOST_CHECK_EQUAL(store->GetOpening().discarded, BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
        BOOST_CHECK(Read(*store) == model);
    }
}

BOOST_AUTO_TEST_CASE(other_files_and_the_lock)
{
    Content model;
    const auto disk{Filled(&model)};

    // Records files that no slot names go once the one that a slot names was checked. A name
    // that is not that of a records file is none of the store's business.
    disk->SetContents("records.7", std::vector<std::byte>(100, std::byte{0x55}));
    disk->SetContents("records.1", disk->Contents(RECORDS));
    for (const std::string& name : {"records.", "records.01", "records.x", "records.-1", "records.1 ", "other"}) {
        disk->SetContents(name, std::vector<std::byte>(10, std::byte{0x55}));
    }
    {
        const auto damaged{DiskOf(Snap(*disk))};
        Flip(*damaged, RECORDS, 8 * 400);
        CheckRefused(damaged, "record checksum mismatch");
    }
    {
        const auto store{OpenStore(disk)};
        BOOST_CHECK_EQUAL(store->GetOpening().files_removed, 2U);
        BOOST_CHECK(Read(*store) == model);

    }
    BOOST_CHECK((disk->Names() == std::vector<std::string>{"other", "records.", "records.-1", "records.0", "records.01", "records.1 ", "records.x", SLOT_0, SLOT_1}));
    BOOST_CHECK_EQUAL(OpenStore(disk)->GetOpening().files_removed, 0U);

    // The file the slots name is not there.
    RemoveFile(disk, RECORDS);
    CheckRefused(disk, "records.0, which the slots name, is missing");
}

BOOST_AUTO_TEST_CASE(reader_views)
{
    Content model;
    const auto disk{Filled(&model)};
    const auto store{OpenStore(disk)};

    // A reader opens beside the writer, which holds the lock, and another beside that.
    const auto reader{OpenReader(disk)};
    const auto second{OpenReader(disk)};
    BOOST_CHECK(Read(*reader) == model);
    BOOST_CHECK_EQUAL(reader->Generation(), store->Generation());
    BOOST_CHECK_EQUAL(reader->Length(), store->Length());
    BOOST_CHECK_EQUAL(reader->FileNumber(), 0U);
    BOOST_CHECK_EQUAL(reader->StoreId(), STORE_ID);
    Content copy{model};
    BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Unchanged);

    // A batch is handed over as it was written, and nothing else with it.
    Write(*store, model, Further());
    BOOST_CHECK(Read(*reader) == copy);
    {
        const Handed refresh{Hand(*reader)};
        BOOST_CHECK(refresh.kind == BlockTreeRefresh::Appended);
        BOOST_CHECK(refresh.blocks == Further().blocks);
        BOOST_CHECK(refresh.files == Further().files);
        BOOST_CHECK(Read(*reader) == model);
        BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Unchanged);
        Apply(copy, Further());
    }

    // A flag is a batch without records.
    store->WritePruned(false);
    model.state.pruned = false;
    {
        const Handed refresh{Hand(*reader)};
        BOOST_CHECK(refresh.kind == BlockTreeRefresh::Appended);
        BOOST_CHECK(refresh.blocks.empty() && refresh.files.empty());
        BOOST_CHECK(!reader->State().pruned);
        copy.state = reader->State();
    }

    // Several batches come as one refresh.
    Write(*store, model, First());
    Write(*store, model, Second());
    BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Appended);
    BOOST_CHECK(copy == model);

    // After a rewrite the reader has its view until it asks, and then everything anew.
    store->Rewrite(Everything(model), 3);
    model.state.last_file = 3;
    BOOST_CHECK(!disk->Names().empty() && disk->Names().front() == "records.1");
    BOOST_CHECK(Read(*reader) == copy);
    Write(*store, model, Further());
    BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Reloaded);
    BOOST_CHECK(copy == model);
    BOOST_CHECK_EQUAL(reader->FileNumber(), 1U);
    BOOST_CHECK(Read(*reader) == model);

    // The reader that did not ask is two generations of the file behind, and gets there as well.
    store->Rewrite(Everything(model), 4);
    model.state.last_file = 4;
    Content other;
    BOOST_CHECK(Refresh(*second, other) == BlockTreeRefresh::Reloaded);
    BOOST_CHECK(other == model);
    BOOST_CHECK_EQUAL(second->FileNumber(), 2U);
    BOOST_CHECK_EQUAL(second->Generation(), store->Generation());
}

BOOST_AUTO_TEST_CASE(reader_changes_nothing)
{
    // A store with everything an open to write would deal with: a slot that does not hold, a
    // batch beyond the published length, and a records file that no slot names.
    Content model;
    const auto disk{Filled(&model)};
    Flip(*disk, SLOT_1, 40);
    {
        std::vector<std::byte> records{disk->Contents(RECORDS)};
        disk->SetContents("records.5", records);
        records.resize(records.size() + 30, std::byte{0x5a});
        disk->SetContents(RECORDS, std::move(records));
    }
    const Snapshot before{Snap(*disk)};
    {
        const auto reader{OpenReader(disk)};
        BOOST_CHECK(Read(*reader) == model);
        BOOST_CHECK_EQUAL(reader->Length(), FILLED_SIZE);
        Content copy{model};
        BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Unchanged);
    }
    BOOST_CHECK(Snap(*disk) == before);
    // The lock is free.
    const auto store{OpenStore(disk)};
    BOOST_CHECK_EQUAL(store->GetOpening().files_removed, 1U);
    BOOST_CHECK(store->GetOpening().slot_rewritten);
    BOOST_CHECK_EQUAL(store->GetOpening().discarded, 30U);
}

BOOST_AUTO_TEST_CASE(reader_refusals)
{
    // No store, no view.
    BOOST_CHECK_EXCEPTION(OpenReader(NewDisk()), BlockTreeStoreError, HasReason{"no view of the store in 16 looks: neither slot holds: slot 0 is missing, slot 1 is missing"});

    // What an open to write refuses of the published records, a reader refuses.
    {
        const auto disk{Filled()};
        Flip(*disk, RECORDS, (FILLED_FIRST + 10) * 8);
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"record checksum mismatch"});
        BOOST_CHECK_EXCEPTION(OpenStore(disk), BlockTreeStoreError, HasReason{"record checksum mismatch"});
    }
    {
        const auto disk{Filled()};
        std::vector<std::byte> records{disk->Contents(RECORDS)};
        records.pop_back();
        disk->SetContents(RECORDS, std::move(records));
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"fewer than the"});
    }
    {
        const auto disk{Filled()};
        Flip(*disk, RECORDS, 3);
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"records.0"});
    }
    {
        const auto disk{Filled()};
        RemoveFile(disk, RECORDS);
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"records.0, which the slots name, is not to be opened"});
    }
    {
        const auto disk{Filled()};
        ChangeWholeSlot(*disk, SLOT_1, [](kernel::SuperblockSlot& slot) { slot.store_id ^= 1; });
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"the slots are of two stores"});
    }
    {
        const auto disk{Filled()};
        ChangeSlot(*disk, SLOT_0, [](std::byte* payload) { payload[SLOT_VERSION] ^= std::byte{2}; });
        BOOST_CHECK_EXCEPTION(OpenReader(disk), BlockTreeStoreError, HasReason{"slot 0"});
    }

    // A fault in what was appended is an error of the refresh, which leaves the view as it was.
    {
        Content model;
        const auto disk{Filled(&model)};
        const auto reader{OpenReader(disk)};
        const uint64_t generation{reader->Generation()};
        Content after{model};
        Write(*OpenStore(disk), after, Further());
        Flip(*disk, RECORDS, (FILLED_SIZE + 10) * 8);
        BOOST_CHECK_EXCEPTION(Hand(*reader), BlockTreeStoreError, HasReason{"record checksum mismatch"});
        BOOST_CHECK_EQUAL(reader->Generation(), generation);
        BOOST_CHECK(Read(*reader) == model);
        Flip(*disk, RECORDS, (FILLED_SIZE + 10) * 8);
        Content copy{model};
        BOOST_CHECK(Refresh(*reader, copy) == BlockTreeRefresh::Appended);
        BOOST_CHECK(copy == after);
    }

    // The slot of the view does not hold any more, and the other says what the store was before:
    // a writer would open that, a reader that has seen more does not go back.
    {
        Content model;
        const auto disk{Filled(&model)};
        const auto reader{OpenReader(disk)};
        const uint64_t generation{reader->Generation()};
        Flip(*disk, SLOT_0, 40);
        BOOST_CHECK_EXCEPTION(Hand(*reader), BlockTreeStoreError, HasReason{"behind generation"});
        BOOST_CHECK_EQUAL(reader->Generation(), generation);
        BOOST_CHECK(Read(*reader) == model);
        BOOST_CHECK_EQUAL(OpenReader(disk)->Generation(), generation - 1);
    }

    // The slots say something else of the generation of the view.
    {
        const auto disk{Filled()};
        const auto reader{OpenReader(disk)};
        ChangeSlot(*disk, SLOT_0, [](std::byte* payload) { payload[SLOT_LAST_FILE] ^= std::byte{1}; });
        BOOST_CHECK_EXCEPTION(Hand(*reader), BlockTreeStoreError, HasReason{"something else of generation"});
    }
}

BOOST_AUTO_TEST_CASE(reader_thread_beside_a_writer_thread_in_a_directory)
{
    const fs::path directory{m_args.GetDataDirBase() / "blocktree_readers"};
    constexpr uint32_t WRITES{400};

    std::mutex mutex;
    std::map<uint64_t, Content> generations;
    Content content;
    auto store{std::make_unique<BlockTreeStore>(directory, RewritingOpts())};
    generations[store->Generation()] = content;

    std::atomic<bool> done{false};
    std::string error;
    std::thread writer{[&] {
        try {
            for (uint32_t i{0}; i < WRITES; ++i) {
                const bool rewrite{i % 37 == 36};
                Change change;
                if (!rewrite) {
                    change = {.blocks = {Block(i % 50, i), Block((i * 7) % 50, i + 1)}, .files = {File(i % 5, i)}, .last_file = int32_t(i % 5)};
                    Apply(content, change);
                }
                {
                    std::unique_lock lock{mutex};
                    generations[store->Generation() + 1] = content;
                }
                if (rewrite) {
                    store->Rewrite(Everything(content), content.state.last_file);
                } else {
                    store->Write(Batch(change), change.last_file);
                }
            }
        } catch (const std::runtime_error& e) {
            error = e.what();
        }
        done = true;
    }};

    // The reader looks as fast as it can.
    BlockTreeReader reader{directory};
    Content copy{Read(reader)};
    uint64_t generation{reader.Generation()};
    uint64_t looks{0};
    uint64_t gave_up{0};
    std::map<BlockTreeRefresh, uint32_t> kinds;
    const auto look{[&] {
        try {
            ++kinds[Refresh(reader, copy)];
        } catch (const BlockTreeStoreError& e) {
            // The writer does not sync for long here, and may be in a write at every look of a
            // refresh. The reader keeps its view.
            BOOST_REQUIRE_MESSAGE(HasReason{"no view of the store in 16 looks"}(e), e.what());
            ++gave_up;
        }
        ++looks;
        BOOST_REQUIRE_GE(reader.Generation(), generation);
        generation = reader.Generation();
        Content expected;
        {
            std::unique_lock lock{mutex};
            BOOST_REQUIRE(generations.contains(generation));
            expected = generations.at(generation);
        }
        BOOST_REQUIRE(copy == expected);
        if (looks % 16 == 0) BOOST_REQUIRE(Read(reader) == copy);
    }};
    while (!done) look();
    writer.join();
    BOOST_CHECK_EQUAL(error, "");
    look();
    BOOST_CHECK_EQUAL(gave_up < looks, true);
    BOOST_CHECK_EQUAL(reader.Generation(), store->Generation());
    BOOST_CHECK(copy == content);
    BOOST_CHECK(Read(reader) == content);
    BOOST_CHECK_EQUAL(reader.FileNumber(), WRITES / 37);
    store.reset();
    BOOST_CHECK(!fs::exists(m_args.GetDataDirBase() / "no_such_directory"));
    BOOST_CHECK_EXCEPTION(BlockTreeReader{m_args.GetDataDirBase() / "no_such_directory"}, BlockTreeStoreError, HasReason{"neither slot holds: slot 0 is missing, slot 1 is missing"});
    BOOST_CHECK(!fs::exists(m_args.GetDataDirBase() / "no_such_directory"));
}

BOOST_AUTO_TEST_SUITE_END()
