// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreestore.h>

#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <kernel/superblock.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/fs_helpers.h>
#include <util/log.h>
#include <util/syserror.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ios>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

namespace kernel {
//! A file of the store, open to read. It stays readable when it loses its name.
class BlockTreeReadFile
{
    mutable AutoFile m_file;
    const std::string m_name;

public:
    BlockTreeReadFile(std::FILE* file, std::string name) : m_file{file}, m_name{std::move(name)} {}

    uint64_t Size() const
    {
        try {
            return uint64_t(m_file.size());
        } catch (const std::ios_base::failure& e) {
            throw BlockTreeStoreError{strprintf("block tree store: the size of %s cannot be read: %s", m_name, e.what())};
        }
    }

    //! Read `out.size()` bytes from `offset`, of which there are that many.
    void Read(uint64_t offset, std::span<std::byte> out) const
    {
        try {
            m_file.seek(int64_t(offset), SEEK_SET);
            m_file.read(out);
        } catch (const std::ios_base::failure& e) {
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be read at offset %u: %s", m_name, offset, e.what())};
        }
    }
};

//! A file of the store, open to append to. Everything the store relies on in it was synced, so a
//! close that fails loses nothing it counts on.
class BlockTreeAppendFile
{
    AutoFile m_file;
    const std::string m_name;

public:
    BlockTreeAppendFile(std::FILE* file, std::string name) : m_file{file}, m_name{std::move(name)} {}
    ~BlockTreeAppendFile() { (void)m_file.fclose(); }

    void Append(std::span<const std::byte> bytes)
    {
        try {
            m_file.write(bytes);
        } catch (const std::ios_base::failure& e) {
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be written: %s", m_name, e.what())};
        }
    }

    void Sync()
    {
        if (!m_file.Commit()) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be synced", m_name)};
    }
};

namespace {
constexpr std::array<std::byte, 4> RECORDS_MAGIC{std::byte{'b'}, std::byte{'i'}, std::byte{'d'}, std::byte{'x'}};
constexpr uint32_t FORMAT_VERSION{1};
constexpr std::string_view RECORDS_PREFIX{"records."};
constexpr const char* LOCK_NAME{"writer.lock"};

constexpr std::byte BLOCK_RECORD{1};
constexpr std::byte FILE_RECORD{2};
constexpr std::byte COMMIT_RECORD{3};

constexpr uint8_t FLAG_REINDEXING{1};
constexpr uint8_t FLAG_PRUNED{2};

//! The payload of a slot: version (4) | generation (8) | file number (4) | length (8) | flags (1) |
//! last file (4). The store id is the slot's own.
constexpr size_t SLOT_PAYLOAD_SIZE{29};

//! How much of a records file is read at a time.
constexpr size_t READ_CHUNK{size_t{1} << 20};
//! How much of a batch that is streamed is held before it goes to the file.
constexpr size_t WRITE_CHUNK{size_t{1} << 20};

const SuperblockFormat& SlotFormat()
{
    static const SuperblockFormat format{
        .name = "superblock",
        .magic = {std::byte{'b'}, std::byte{'s'}, std::byte{'u'}, std::byte{'p'}},
    };
    return format;
}

std::string RecordsName(uint32_t number)
{
    return strprintf("%s%u", RECORDS_PREFIX, number);
}

//! The number of the records file of this name, if it is the name of one.
std::optional<uint32_t> RecordsNumber(std::string_view name)
{
    if (!name.starts_with(RECORDS_PREFIX)) return std::nullopt;
    name.remove_prefix(RECORDS_PREFIX.size());
    if (name.empty() || (name.size() > 1 && name.front() == '0')) return std::nullopt;
    uint32_t number{0};
    const auto [end, error]{std::from_chars(name.data(), name.data() + name.size(), number)};
    if (error != std::errc{} || end != name.data() + name.size()) return std::nullopt;
    return number;
}

std::vector<std::string> ListFiles(const fs::path& dir)
{
    std::vector<std::string> names;
    std::error_code error;
    for (fs::directory_iterator it{dir, error}; !error && it != fs::directory_iterator{}; it.increment(error)) {
        names.push_back(fs::PathToString(it->path().filename()));
    }
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be listed: %s", fs::PathToString(dir), error.message())};
    return names;
}

//! A new file of this name, in place of any there is, to append to.
std::unique_ptr<BlockTreeAppendFile> CreateToAppend(const fs::path& dir, const std::string& name)
{
    std::FILE* const file{fsbridge::fopen(dir / fs::u8path(name), "wb")};
    if (!file) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be created: %s", name, SysErrorString(errno))};
    return std::make_unique<BlockTreeAppendFile>(file, name);
}

//! The file of this name, to append to from `length` on; what lies beyond it is cut off.
std::unique_ptr<BlockTreeAppendFile> ReopenToAppend(const fs::path& dir, const std::string& name, uint64_t length)
{
    AutoFile file{fsbridge::fopen(dir / fs::u8path(name), "rb+")};
    if (file.IsNull()) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened: %s", name, SysErrorString(errno))};
    try {
        if (uint64_t(file.size()) < length) throw BlockTreeStoreError{strprintf("block tree store: %s is shorter than %u bytes", name, length)};
        if (!file.Truncate(length)) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be cut to %u bytes", name, length)};
        file.seek(int64_t(length), SEEK_SET);
    } catch (const std::ios_base::failure& e) {
        (void)file.fclose();
        throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened at %u bytes: %s", name, length, e.what())};
    } catch (const BlockTreeStoreError&) {
        (void)file.fclose();
        throw;
    }
    return std::make_unique<BlockTreeAppendFile>(file.release(), name);
}

std::unique_ptr<BlockTreeReadFile> OpenToRead(const fs::path& dir, const std::string& name)
{
    std::FILE* const file{fsbridge::fopen(dir / fs::u8path(name), "rb")};
    if (!file) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened: %s", name, SysErrorString(errno))};
    return std::make_unique<BlockTreeReadFile>(file, name);
}

void Unlink(const fs::path& dir, const std::string& name)
{
    std::error_code error;
    if (!fs::remove(dir / fs::u8path(name), error)) {
        throw BlockTreeStoreError{strprintf("block tree store: %s cannot be removed: %s", name, error ? error.message() : "it is not there")};
    }
}

uint32_t Crc(uint32_t crc, std::span<const std::byte> bytes)
{
    return crc32c_extend(crc, reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

//! What every record checksum of a records file starts from: the store and the file it is in.
uint32_t FileSeed(uint64_t store_id, uint32_t file_number)
{
    std::array<std::byte, 12> bytes;
    WriteLE64(bytes.data(), store_id);
    WriteLE32(bytes.data() + 8, file_number);
    return Crc(0, bytes);
}

//! The checksum of a record at `offset`; `record` is the record without it.
uint32_t RecordCrc(uint32_t seed, uint64_t offset, std::span<const std::byte> record)
{
    std::array<std::byte, 8> bytes;
    WriteLE64(bytes.data(), offset);
    return Crc(Crc(seed, bytes), record);
}

uint8_t Flags(const BlockTreeState& state)
{
    return (state.reindexing ? FLAG_REINDEXING : 0) | (state.pruned ? FLAG_PRUNED : 0);
}

std::array<std::byte, BLOCK_TREE_HEADER_SIZE> EncodeHeader(uint64_t store_id, uint32_t file_number)
{
    std::array<std::byte, BLOCK_TREE_HEADER_SIZE> bytes;
    std::copy(RECORDS_MAGIC.begin(), RECORDS_MAGIC.end(), bytes.begin());
    WriteLE32(bytes.data() + 4, FORMAT_VERSION);
    WriteLE64(bytes.data() + 8, store_id);
    WriteLE32(bytes.data() + 16, file_number);
    WriteLE32(bytes.data() + 20, Crc(0, std::span{bytes}.first(20)));
    return bytes;
}

struct Header {
    uint64_t store_id;
    uint32_t file_number;
};

//! The header of a records file, or nullopt and the reason.
std::optional<Header> ReadHeader(const BlockTreeReadFile& file, std::string& reason)
{
    if (file.Size() < BLOCK_TREE_HEADER_SIZE) {
        reason = "is shorter than its header";
        return std::nullopt;
    }
    std::array<std::byte, BLOCK_TREE_HEADER_SIZE> bytes;
    file.Read(0, bytes);
    if (!std::equal(RECORDS_MAGIC.begin(), RECORDS_MAGIC.end(), bytes.begin())) {
        reason = "does not start with the magic bytes";
        return std::nullopt;
    }
    if (ReadLE32(bytes.data() + 20) != Crc(0, std::span{bytes}.first(20))) {
        reason = "header checksum mismatch";
        return std::nullopt;
    }
    if (ReadLE32(bytes.data() + 4) != FORMAT_VERSION) {
        reason = strprintf("is of format version %u, not %u", ReadLE32(bytes.data() + 4), FORMAT_VERSION);
        return std::nullopt;
    }
    return Header{.store_id = ReadLE64(bytes.data() + 8), .file_number = ReadLE32(bytes.data() + 16)};
}

std::vector<std::byte> EncodePublished(const BlockTreeStore::Published& published)
{
    std::vector<std::byte> bytes(SLOT_PAYLOAD_SIZE);
    WriteLE32(bytes.data(), FORMAT_VERSION);
    WriteLE64(bytes.data() + 4, published.generation);
    WriteLE32(bytes.data() + 12, published.file_number);
    WriteLE64(bytes.data() + 16, published.length);
    bytes[24] = std::byte{Flags(published.state)};
    WriteLE32(bytes.data() + 25, uint32_t(published.state.last_file));
    return bytes;
}

//! What a slot says, or nullopt and the reason.
std::optional<BlockTreeStore::Published> DecodePublished(const SuperblockSlot& slot, std::string& reason)
{
    const std::span<const std::byte> bytes{slot.payload};
    if (bytes.size() != SLOT_PAYLOAD_SIZE) {
        reason = strprintf("has a payload of %u bytes, not %u", bytes.size(), SLOT_PAYLOAD_SIZE);
        return std::nullopt;
    }
    if (ReadLE32(bytes.data()) != FORMAT_VERSION) {
        reason = strprintf("is of format version %u, not %u", ReadLE32(bytes.data()), FORMAT_VERSION);
        return std::nullopt;
    }
    const uint8_t flags{uint8_t(bytes[24])};
    if (flags & ~(FLAG_REINDEXING | FLAG_PRUNED)) {
        reason = "has flags that are not known";
        return std::nullopt;
    }
    return BlockTreeStore::Published{
        .store_id = slot.store_id,
        .generation = ReadLE64(bytes.data() + 4),
        .file_number = ReadLE32(bytes.data() + 12),
        .length = ReadLE64(bytes.data() + 16),
        .state = {.reindexing = (flags & FLAG_REINDEXING) != 0, .pruned = (flags & FLAG_PRUNED) != 0, .last_file = int32_t(ReadLE32(bytes.data() + 25))},
    };
}

//! One slot as it is on disk. A slot that cannot be read does not hold.
SuperblockRead ReadSlot(const fs::path& dir, int index)
{
    SuperblockRead read;
    const std::string name{SlotName(SlotFormat(), index)};
    AutoFile file{fsbridge::fopen(dir / fs::u8path(name), "rb")};
    if (file.IsNull()) {
        read.exists = errno != ENOENT;
        read.reason = read.exists ? strprintf("cannot be opened: %s", SysErrorString(errno)) : "is missing";
        return read;
    }
    read.exists = true;
    try {
        const uint64_t size{uint64_t(file.size())};
        if (size > SUPERBLOCK_OVERHEAD + SUPERBLOCK_MAX_PAYLOAD_SIZE) {
            read.reason = strprintf("has %u bytes, more than a slot has", size);
            return read;
        }
        std::vector<std::byte> bytes(size);
        file.read(bytes);
        read.slot = DecodeSlot(SlotFormat(), bytes, read.reason);
    } catch (const std::ios_base::failure& e) {
        read.reason = strprintf("cannot be read: %s", e.what());
    }
    return read;
}

Superblock ReadSlots(const fs::path& dir)
{
    return {ReadSlot(dir, 0), ReadSlot(dir, 1)};
}

//! Write a slot and sync it. The other slot is not touched.
void WriteSlot(const fs::path& dir, int index, const SuperblockSlot& slot)
{
    const auto file{CreateToAppend(dir, SlotName(SlotFormat(), index))};
    file->Append(EncodeSlot(SlotFormat(), slot));
    file->Sync();
}

//! The bytes of a record of this type, 0 if there is no such type.
size_t RecordSize(std::byte type)
{
    if (type == BLOCK_RECORD) return BLOCK_TREE_BLOCK_RECORD_SIZE;
    if (type == FILE_RECORD) return BLOCK_TREE_FILE_RECORD_SIZE;
    if (type == COMMIT_RECORD) return BLOCK_TREE_COMMIT_RECORD_SIZE;
    return 0;
}

BlockTreeBlock DecodeBlock(std::span<const std::byte> record)
{
    const std::byte* at{record.data() + 1};
    BlockTreeBlock block;
    block.height = int32_t(ReadLE32(at));
    block.status = ReadLE32(at + 4);
    block.tx_count = ReadLE32(at + 8);
    block.file = int32_t(ReadLE32(at + 12));
    block.data_pos = ReadLE64(at + 16);
    block.undo_pos = ReadLE64(at + 24);
    block.header.nVersion = int32_t(ReadLE32(at + 32));
    std::memcpy(block.header.hashPrevBlock.data(), at + 36, 32);
    std::memcpy(block.header.hashMerkleRoot.data(), at + 68, 32);
    block.header.nTime = ReadLE32(at + 100);
    block.header.nBits = ReadLE32(at + 104);
    block.header.nNonce = ReadLE32(at + 108);
    return block;
}

BlockTreeFile DecodeFile(std::span<const std::byte> record)
{
    const std::byte* at{record.data() + 1};
    return BlockTreeFile{
        .number = ReadLE32(at),
        .blocks = ReadLE32(at + 4),
        .size = ReadLE64(at + 8),
        .undo_size = ReadLE64(at + 16),
        .height_first = ReadLE32(at + 24),
        .height_last = ReadLE32(at + 28),
        .time_first = ReadLE64(at + 32),
        .time_last = ReadLE64(at + 40),
    };
}

//! Fill in the checksums of the records in `bytes`, the first of which lies at `offset`.
void SealRecords(std::span<std::byte> bytes, uint32_t seed, uint64_t offset)
{
    size_t at{0};
    while (at < bytes.size()) {
        const size_t size{RecordSize(bytes[at])};
        Assert(size != 0 && size <= bytes.size() - at);
        WriteLE32(bytes.data() + at + size - 4, RecordCrc(seed, offset + at, bytes.subspan(at, size - 4)));
        at += size;
    }
}

//! Append the commit record of a batch to `bytes`, at `offset` in the file. `batch_crc` is the
//! checksum of the batch's records, as the commit record's own first bytes extend it.
void AppendCommit(std::vector<std::byte>& bytes, uint32_t batch_crc, uint32_t records, uint32_t seed, uint64_t offset, uint64_t generation, const BlockTreeState& state)
{
    const size_t at{bytes.size()};
    bytes.resize(at + BLOCK_TREE_COMMIT_RECORD_SIZE);
    std::byte* commit{bytes.data() + at};
    commit[0] = COMMIT_RECORD;
    WriteLE64(commit + 1, generation);
    WriteLE32(commit + 9, records);
    commit[13] = std::byte{Flags(state)};
    WriteLE32(commit + 14, uint32_t(state.last_file));
    // The checksum of the batch covers every byte of it up to here.
    WriteLE32(commit + 18, Crc(batch_crc, std::span{bytes}.subspan(at, 18)));
    WriteLE32(commit + 22, RecordCrc(seed, offset, std::span{bytes}.subspan(at, 22)));
}

void Seal(std::vector<std::byte>& bytes, uint32_t records, uint32_t seed, uint64_t offset, uint64_t generation, const BlockTreeState& state)
{
    SealRecords(bytes, seed, offset);
    AppendCommit(bytes, Crc(0, bytes), records, seed, offset + bytes.size(), generation, state);
}

//! A stretch of a records file, read front to back.
class Reader
{
    const BlockTreeReadFile& m_file;
    //! The offset of the first byte of the buffer, and the end of the stretch.
    uint64_t m_base;
    const uint64_t m_end;
    std::vector<std::byte> m_buffer;
    //! The bytes of the buffer that were passed.
    size_t m_used{0};

public:
    Reader(const BlockTreeReadFile& file, uint64_t from, uint64_t end) : m_file{file}, m_base{from}, m_end{end} { Assert(from <= end); }

    uint64_t Position() const { return m_base + m_used; }
    uint64_t Remaining() const { return m_end - Position(); }

    //! The next `size` bytes, of which there are that many left. They stay until the next call.
    std::span<const std::byte> Peek(size_t size)
    {
        Assert(size <= Remaining());
        if (m_buffer.size() - m_used < size) {
            m_buffer.erase(m_buffer.begin(), m_buffer.begin() + m_used);
            m_base += m_used;
            m_used = 0;
            const size_t have{m_buffer.size()};
            const uint64_t left{m_end - (m_base + have)};
            const size_t more{size_t(std::min<uint64_t>(left, std::max(READ_CHUNK, size)))};
            m_buffer.resize(have + more);
            m_file.Read(m_base + have, std::span{m_buffer}.subspan(have));
        }
        return std::span<const std::byte>{m_buffer}.subspan(m_used, size);
    }

    void Advance(size_t size) { m_used += size; }
};

//! Where a records file does not hold, and why.
struct Fault {
    uint64_t offset{0};
    std::string reason;
};

//! The commit record of a batch.
struct CommitRecord {
    uint64_t generation;
    BlockTreeState state;
    //! The offset behind the batch.
    uint64_t end;
};

/**
 * Read one batch, from where `reader` stands to the end of its commit record, and hand its
 * records to `block` and `file`, if there are such. Nullopt and the fault if what is there is not
 * a whole batch.
 */
std::optional<CommitRecord> ReadBatch(Reader& reader, uint32_t seed, const BlockTreeStore::BlockFn& block, const BlockTreeStore::FileFn& file, Fault& fault)
{
    uint32_t batch_crc{0};
    uint32_t records{0};
    while (true) {
        const uint64_t offset{reader.Position()};
        const auto fail{[&](std::string reason) {
            fault = {.offset = offset, .reason = std::move(reason)};
            return std::nullopt;
        }};
        if (reader.Remaining() == 0) return fail("a batch without its commit record");
        const std::byte type{reader.Peek(1)[0]};
        const size_t size{RecordSize(type)};
        if (size == 0) return fail(strprintf("unknown record type %u", uint8_t(type)));
        if (reader.Remaining() < size) return fail("a record that reaches over the end");
        const std::span<const std::byte> record{reader.Peek(size)};
        if (ReadLE32(record.data() + size - 4) != RecordCrc(seed, offset, record.first(size - 4))) {
            return fail("record checksum mismatch");
        }
        if (type == COMMIT_RECORD) {
            batch_crc = Crc(batch_crc, record.first(18));
            if (ReadLE32(record.data() + 18) != batch_crc) return fail("batch checksum mismatch");
            if (ReadLE32(record.data() + 9) != records) return fail("record count mismatch");
            const uint8_t flags{uint8_t(record[13])};
            if (flags & ~(FLAG_REINDEXING | FLAG_PRUNED)) return fail("flags that are not known");
            CommitRecord commit{
                .generation = ReadLE64(record.data() + 1),
                .state = {.reindexing = (flags & FLAG_REINDEXING) != 0, .pruned = (flags & FLAG_PRUNED) != 0, .last_file = int32_t(ReadLE32(record.data() + 14))},
                .end = offset + size,
            };
            reader.Advance(size);
            return commit;
        }
        if (type == BLOCK_RECORD) {
            if (block) block(DecodeBlock(record));
        } else {
            if (file) file(DecodeFile(record));
        }
        batch_crc = Crc(batch_crc, record);
        ++records;
        reader.Advance(size);
    }
}

//! What a creation left, if its records file is whole: the header of file `number` and the commit
//! record of generation 1, and nothing else.
std::optional<BlockTreeStore::Published> ReadCreation(const BlockTreeReadFile& file, uint32_t number)
{
    if (file.Size() != BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE) return std::nullopt;
    std::string reason;
    const auto header{ReadHeader(file, reason)};
    if (!header || header->file_number != number) return std::nullopt;
    Reader reader{file, BLOCK_TREE_HEADER_SIZE, file.Size()};
    Fault fault;
    const auto commit{ReadBatch(reader, FileSeed(header->store_id, number), {}, {}, fault)};
    if (!commit || commit->generation != 1 || reader.Remaining() != 0) return std::nullopt;
    return BlockTreeStore::Published{.store_id = header->store_id, .generation = 1, .file_number = number, .length = commit->end, .state = commit->state};
}

//! Check the batches of a records file from `from` to the published length, which the last of
//! them ends on. `behind` is the generation of the batch before `from`, where there is one.
//! Throws BlockTreeStoreError.
void ScanBatches(const BlockTreeReadFile& file, const BlockTreeStore::Published& published, uint64_t from, std::optional<uint64_t> behind, const BlockTreeStore::BlockFn& block, const BlockTreeStore::FileFn& file_fn)
{
    const std::string name{RecordsName(published.file_number)};
    const uint32_t seed{FileSeed(published.store_id, published.file_number)};
    Assert(from < published.length);
    Reader reader{file, from, published.length};
    std::optional<CommitRecord> last;
    while (reader.Remaining() > 0) {
        const uint64_t offset{reader.Position()};
        Fault fault;
        const auto commit{ReadBatch(reader, seed, block, file_fn, fault)};
        if (!commit) throw BlockTreeStoreError{strprintf("block tree store: %s at offset %u: %s", name, fault.offset, fault.reason)};
        if (behind && commit->generation != *behind + 1) {
            throw BlockTreeStoreError{strprintf("block tree store: %s at offset %u: a batch of generation %u behind generation %u", name, offset, commit->generation, *behind)};
        }
        behind = commit->generation;
        last = commit;
    }
    // The loop ran, and ended on the commit record that the published length ends on.
    if (Assert(last)->generation != published.generation || last->state != published.state) {
        throw BlockTreeStoreError{strprintf("block tree store: the commit record at the published length of %s is of generation %u, the slot of generation %u, or their flags differ", name, last->generation, published.generation)};
    }
}

//! Check the records file from its header to the published length. Throws BlockTreeStoreError.
void ScanPublished(const BlockTreeReadFile& file, const BlockTreeStore::Published& published, const BlockTreeStore::BlockFn& block, const BlockTreeStore::FileFn& file_fn)
{
    const std::string name{RecordsName(published.file_number)};
    if (published.length < BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE) {
        throw BlockTreeStoreError{strprintf("block tree store: a published length of %u is less than a store has", published.length)};
    }
    if (file.Size() < published.length) {
        throw BlockTreeStoreError{strprintf("block tree store: %s has %u bytes, fewer than the %u that are published", name, file.Size(), published.length)};
    }
    std::string reason;
    const auto header{ReadHeader(file, reason)};
    if (!header) throw BlockTreeStoreError{strprintf("block tree store: %s %s", name, reason)};
    if (header->store_id != published.store_id || header->file_number != published.file_number) {
        throw BlockTreeStoreError{strprintf("block tree store: %s is file %u of another store or another file of this one", name, header->file_number)};
    }
    ScanBatches(file, published, BLOCK_TREE_HEADER_SIZE, std::nullopt, block, file_fn);
}

//! Remove a records file that no slot names. One that cannot be removed, as where a reader has it
//! open, stays until an open removes it.
bool RemoveUnnamed(const fs::path& dir, uint32_t number)
{
    const std::string name{RecordsName(number)};
    try {
        Unlink(dir, name);
        return true;
    } catch (const BlockTreeStoreError& e) {
        LogWarning("Block tree store: %s, which no slot names, is left for the next open: %s", name, e.what());
        return false;
    }
}

//! Whether two readings of a slot found the same.
bool SameSlot(const SuperblockRead& a, const SuperblockRead& b)
{
    if (a.exists != b.exists || a.slot.has_value() != b.slot.has_value()) return false;
    return !a.slot || (a.slot->store_id == b.slot->store_id && a.slot->generation == b.slot->generation && a.slot->payload == b.slot->payload);
}
} // namespace

void BlockTreeBatch::Reserve(size_t blocks, size_t files)
{
    m_bytes.reserve(m_bytes.size() + blocks * BLOCK_TREE_BLOCK_RECORD_SIZE + files * BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
}

void BlockTreeBatch::Add(const BlockTreeBlock& block)
{
    const size_t start{m_bytes.size()};
    m_bytes.resize(start + BLOCK_TREE_BLOCK_RECORD_SIZE);
    std::byte* at{m_bytes.data() + start};
    at[0] = BLOCK_RECORD;
    ++at;
    WriteLE32(at, uint32_t(block.height));
    WriteLE32(at + 4, block.status);
    WriteLE32(at + 8, block.tx_count);
    WriteLE32(at + 12, uint32_t(block.file));
    WriteLE64(at + 16, block.data_pos);
    WriteLE64(at + 24, block.undo_pos);
    WriteLE32(at + 32, uint32_t(block.header.nVersion));
    std::memcpy(at + 36, block.header.hashPrevBlock.data(), 32);
    std::memcpy(at + 68, block.header.hashMerkleRoot.data(), 32);
    WriteLE32(at + 100, block.header.nTime);
    WriteLE32(at + 104, block.header.nBits);
    WriteLE32(at + 108, block.header.nNonce);
    ++m_records;
    Grown();
}

void BlockTreeBatch::Add(const BlockTreeFile& file)
{
    const size_t start{m_bytes.size()};
    m_bytes.resize(start + BLOCK_TREE_FILE_RECORD_SIZE);
    std::byte* at{m_bytes.data() + start};
    at[0] = FILE_RECORD;
    ++at;
    WriteLE32(at, file.number);
    WriteLE32(at + 4, file.blocks);
    WriteLE64(at + 8, file.size);
    WriteLE64(at + 16, file.undo_size);
    WriteLE32(at + 24, file.height_first);
    WriteLE32(at + 28, file.height_last);
    WriteLE64(at + 32, file.time_first);
    WriteLE64(at + 40, file.time_last);
    ++m_records;
    Grown();
}

struct BlockTreeStore::OpenView {
    Superblock superblock;
    //! The numbers of the records files there are, lowest first.
    std::vector<uint32_t> record_files;
};

BlockTreeStore::BlockTreeStore(fs::path dir, const Options& options)
    : m_dir{std::move(dir)}, m_options{options}
{
    try {
        Open();
    } catch (const SuperblockError& e) {
        m_append.reset();
        if (m_locked) UnlockDirectory(m_dir, LOCK_NAME);
        throw BlockTreeStoreError{strprintf("block tree store: %s", e.what())};
    } catch (const BlockTreeStoreError&) {
        m_append.reset();
        if (m_locked) UnlockDirectory(m_dir, LOCK_NAME);
        throw;
    }
}

BlockTreeStore::~BlockTreeStore()
{
    m_append.reset();
    if (m_locked) UnlockDirectory(m_dir, LOCK_NAME);
}

bool BlockTreeStore::Exists(const fs::path& dir)
{
    const Superblock superblock{ReadSlots(dir)};
    return superblock[0].slot || superblock[1].slot;
}

void BlockTreeStore::Open()
{
    std::error_code error;
    fs::create_directories(m_dir, error);
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be created: %s", fs::PathToString(m_dir), error.message())};
    switch (util::LockDirectory(m_dir, LOCK_NAME)) {
    case util::LockResult::Success:
        m_locked = true;
        break;
    case util::LockResult::ErrorWrite:
        throw BlockTreeStoreError{strprintf("block tree store: the lock file in %s cannot be created", fs::PathToString(m_dir))};
    case util::LockResult::ErrorLock:
        throw BlockTreeStoreError{"block tree store: held by another process"};
    }

    OpenView view{.superblock = ReadSlots(m_dir), .record_files = {}};
    for (const std::string& name : ListFiles(m_dir)) {
        if (const auto number{RecordsNumber(name)}) view.record_files.push_back(*number);
    }
    std::sort(view.record_files.begin(), view.record_files.end());

    if (m_options.wipe) {
        OpenWipe(view);
    } else if (view.superblock[0].slot || view.superblock[1].slot) {
        OpenChosen(view);
    } else {
        OpenCreate(view);
    }
}

void BlockTreeStore::OpenChosen(const OpenView& view)
{
    const int chosen{ChooseSlot(view.superblock)};
    const SuperblockRead& held{view.superblock[chosen]};
    const SuperblockRead& other{view.superblock[1 - chosen]};
    std::string reason;
    const auto published{DecodePublished(*held.slot, reason)};
    if (!published) throw BlockTreeStoreError{strprintf("block tree store: slot %d %s", chosen, reason)};
    std::optional<Published> older;
    if (other.slot) {
        older = DecodePublished(*other.slot, reason);
        if (!older) throw BlockTreeStoreError{strprintf("block tree store: slot %d %s", 1 - chosen, reason)};
    } else {
        LogWarning("Block tree store: slot %d %s, the store is what slot %d says", 1 - chosen, other.reason, chosen);
    }
    m_published = *published;
    m_slot = chosen;
    m_slot_generation = held.slot->generation;
    m_seed = FileSeed(m_published.store_id, m_published.file_number);

    const std::string name{RecordsName(m_published.file_number)};
    if (!std::binary_search(view.record_files.begin(), view.record_files.end(), m_published.file_number)) {
        throw BlockTreeStoreError{strprintf("block tree store: %s, which the slots name, is missing", name)};
    }
    const auto file{OpenToRead(m_dir, name)};
    ScanPublished(*file, m_published, {}, {});
    const uint64_t size{file->Size()};

    bool slot_written{false};
    if (size > m_published.length) {
        // Whatever is here, no slot said it was the store.
        Reader reader{*file, m_published.length, size};
        Fault fault;
        auto batch{ReadBatch(reader, m_seed, {}, {}, fault)};
        if (batch && batch->generation != m_published.generation + 1) {
            fault = {.offset = m_published.length, .reason = strprintf("a batch of generation %u behind generation %u", batch->generation, m_published.generation)};
            batch.reset();
        }
        if (batch) {
            if (reader.Remaining() > 0) {
                Fault ignored;
                const auto second{ReadBatch(reader, m_seed, {}, {}, ignored)};
                if (second && second->generation == batch->generation + 1) {
                    throw BlockTreeStoreError{strprintf("block tree store: %s holds two batches beyond its published length of %u, both slots are older than the records", name, m_published.length)};
                }
            }
            // A write got as far as its batch, and its slot did not make it. Whether the batch
            // was synced is not known, so it is synced before a slot says it is the store.
            m_append = ReopenToAppend(m_dir, name, batch->end);
            m_append->Sync();
            Published adopted{m_published};
            adopted.generation = batch->generation;
            adopted.length = batch->end;
            adopted.state = batch->state;
            PublishSlot(adopted);
            slot_written = true;
            m_opening.adopted = true;
            m_opening.discarded = size - batch->end;
            LogWarning("Block tree store: %s holds the batch of generation %u beyond its published length, which is published now", name, batch->generation);
        } else {
            m_opening.discarded = size - m_published.length;
            LogWarning("Block tree store: %u bytes beyond the published length of %s are no batch (at offset %u: %s) and are cut off", m_opening.discarded, name, fault.offset, fault.reason);
        }
    }
    if (!m_append) m_append = ReopenToAppend(m_dir, name, m_published.length);

    if (!slot_written && (!other.slot || older->file_number != m_published.file_number)) {
        PublishSlot(m_published);
        slot_written = true;
        m_opening.slot_rewritten = true;
    }
    if (slot_written && !other.exists) DirectoryCommit(m_dir);

    // Both slots name the records file now, and it holds: no other can be the store again.
    for (const uint32_t number : view.record_files) {
        if (number == m_published.file_number) continue;
        if (RemoveUnnamed(m_dir, number)) ++m_opening.files_removed;
    }
    if (m_opening.files_removed > 0) {
        DirectoryCommit(m_dir);
        LogInfo("Block tree store: removed %u records files that no slot names", m_opening.files_removed);
    }
}

void BlockTreeStore::OpenCreate(const OpenView& view)
{
    // There is no store where there is no records file, or only what a creation left that the
    // power was cut in: one records file with the one commit record of a creation, or the first
    // file with less than that.
    bool no_store{view.record_files.empty()};
    std::optional<Published> left;
    if (view.record_files.size() == 1) {
        const uint32_t number{view.record_files.front()};
        const auto file{OpenToRead(m_dir, RecordsName(number))};
        left = ReadCreation(*file, number);
        no_store = left || (number == 0 && file->Size() <= BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    }
    if (!no_store) {
        throw BlockTreeStoreError{strprintf("block tree store: neither slot holds: slot 0 %s, slot 1 %s", view.superblock[0].reason, view.superblock[1].reason)};
    }

    m_opening.created = true;
    if (left) {
        // The records file of the creation is whole, and may say more than a new one would: a
        // wipe creates the store with the reindexing flag. The creation is finished as it was.
        m_append = ReopenToAppend(m_dir, RecordsName(left->file_number), left->length);
        m_append->Sync();
        DirectoryCommit(m_dir);
        PublishSlot(*left);
        PublishSlot(*left);
    } else {
        Published next{.store_id = m_options.store_id, .generation = 1, .file_number = 0, .length = 0, .state = {}};
        m_append = WriteNewFile(next, {});
        PublishSlot(next);
        PublishSlot(next);
    }
    DirectoryCommit(m_dir);
}

void BlockTreeStore::OpenWipe(const OpenView& view)
{
    m_opening.wiped = true;
    // The store that goes, if a slot says which it is. The records are not read.
    std::optional<Published> current;
    for (const int index : {0, 1}) {
        const SuperblockRead& read{view.superblock[index]};
        if (!read.slot || (current && read.slot->generation <= m_slot_generation)) continue;
        std::string reason;
        if (const auto published{DecodePublished(*read.slot, reason)}) {
            current = published;
            m_slot = index;
            m_slot_generation = read.slot->generation;
        }
    }

    const BlockTreeState state{.reindexing = true};
    if (current) {
        // A new records file as any other: the store is the old one until a slot names the new.
        const uint32_t highest{view.record_files.empty() ? current->file_number : std::max(current->file_number, view.record_files.back())};
        Assert(highest < std::numeric_limits<uint32_t>::max());
        Published next{.store_id = current->store_id, .generation = current->generation + 1, .file_number = highest + 1, .state = state};
        m_append = WriteNewFile(next, {});
        PublishSlot(next);
        PublishSlot(next);
        for (const uint32_t number : view.record_files) RemoveUnnamed(m_dir, number);
    } else {
        // No slot says what the store is, so no slot can switch from it to the new one. The new
        // one is made as a creation is, beside what is there, which is removed once the new
        // records file is synced: an open without the wipe fails until then, and finishes the
        // creation, with its reindexing flag, from then on.
        for (const int index : {0, 1}) {
            if (view.superblock[index].exists) Unlink(m_dir, SlotName(SlotFormat(), index));
        }
        Assert(view.record_files.empty() || view.record_files.back() < std::numeric_limits<uint32_t>::max());
        Published next{.store_id = m_options.store_id, .generation = 1, .file_number = view.record_files.empty() ? 0 : view.record_files.back() + 1, .state = state};
        m_append = WriteNewFile(next, {});
        for (const uint32_t number : view.record_files) Unlink(m_dir, RecordsName(number));
        DirectoryCommit(m_dir);
        PublishSlot(next);
        PublishSlot(next);
    }
    DirectoryCommit(m_dir);
}

std::unique_ptr<BlockTreeAppendFile> BlockTreeStore::WriteNewFile(Published& next, const Fill& fill)
{
    const uint32_t seed{FileSeed(next.store_id, next.file_number)};
    const auto header{EncodeHeader(next.store_id, next.file_number)};
    auto file{CreateToAppend(m_dir, RecordsName(next.file_number))};
    file->Append(header);
    // The records go out in parts; the checksum of the batch runs over them as they go.
    uint64_t offset{header.size()};
    uint32_t batch_crc{0};
    uint32_t records{0};
    const auto seal{[&](BlockTreeBatch& part) {
        SealRecords(part.m_bytes, seed, offset);
        batch_crc = Crc(batch_crc, part.m_bytes);
        offset += part.m_bytes.size();
        records += part.m_records;
        part.m_records = 0;
    }};
    BlockTreeBatch batch;
    batch.m_bytes.reserve(WRITE_CHUNK + BLOCK_TREE_BLOCK_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE);
    batch.m_spill_at = WRITE_CHUNK;
    batch.m_spill = [&](BlockTreeBatch& part) {
        seal(part);
        file->Append(part.m_bytes);
        part.m_bytes.clear();
    };
    if (fill) fill(batch);
    // The last part goes out with the commit record, in one append.
    seal(batch);
    AppendCommit(batch.m_bytes, batch_crc, records, seed, offset, next.generation, next.state);
    file->Append(batch.m_bytes);
    file->Sync();
    DirectoryCommit(m_dir);
    next.length = offset + BLOCK_TREE_COMMIT_RECORD_SIZE;
    return file;
}

void BlockTreeStore::PublishSlot(const Published& published)
{
    const int index{1 - m_slot};
    WriteSlot(m_dir, index, {.store_id = published.store_id, .generation = m_slot_generation + 1, .payload = EncodePublished(published)});
    m_slot = index;
    ++m_slot_generation;
    m_published = published;
    m_seed = FileSeed(published.store_id, published.file_number);
}

void BlockTreeStore::Load(const BlockFn& block, const FileFn& file) const
{
    const auto records{OpenToRead(m_dir, RecordsName(m_published.file_number))};
    ScanPublished(*records, m_published, block, file);
}

void BlockTreeStore::Commit(BlockTreeBatch batch, const BlockTreeState& state)
{
    if (m_writing) throw BlockTreeStoreError{"block tree store: a write failed before, the store takes no further write"};
    m_writing = true;
    Published next{m_published};
    next.generation += 1;
    next.state = state;
    Seal(batch.m_bytes, batch.m_records, m_seed, m_published.length, next.generation, state);
    next.length += batch.m_bytes.size();
    m_append->Append(batch.m_bytes);
    m_append->Sync();
    PublishSlot(next);
    m_writing = false;
}

void BlockTreeStore::Write(BlockTreeBatch batch, int32_t last_file)
{
    BlockTreeState state{m_published.state};
    state.last_file = last_file;
    if (batch.Empty() && state == m_published.state) return;
    Commit(std::move(batch), state);
}

void BlockTreeStore::WriteReindexing(bool reindexing)
{
    BlockTreeState state{m_published.state};
    state.reindexing = reindexing;
    if (state == m_published.state) return;
    Commit({}, state);
}

void BlockTreeStore::WritePruned(bool pruned)
{
    BlockTreeState state{m_published.state};
    state.pruned = pruned;
    if (state == m_published.state) return;
    Commit({}, state);
}

uint64_t BlockTreeStore::LiveBytes(uint64_t blocks, uint64_t files)
{
    return BLOCK_TREE_HEADER_SIZE + blocks * BLOCK_TREE_BLOCK_RECORD_SIZE + files * BLOCK_TREE_FILE_RECORD_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE;
}

bool BlockTreeStore::RewriteDue(uint64_t blocks, uint64_t files) const
{
    const uint64_t live{LiveBytes(blocks, files)};
    return m_published.length > live && m_published.length - live > std::max(live, m_options.rewrite_floor);
}

void BlockTreeStore::Rewrite(const Fill& fill, int32_t last_file)
{
    if (m_writing) throw BlockTreeStoreError{"block tree store: a write failed before, the store takes no further write"};
    m_writing = true;
    const uint32_t old{m_published.file_number};
    Assert(old < std::numeric_limits<uint32_t>::max());
    Published next{m_published};
    next.generation += 1;
    next.file_number = old + 1;
    next.state.last_file = last_file;
    auto file{WriteNewFile(next, fill)};
    PublishSlot(next);
    // Both slots name the new file before the old one goes.
    PublishSlot(next);
    m_append = std::move(file);
    RemoveUnnamed(m_dir, old);
    m_writing = false;
}

BlockTreeReader::BlockTreeReader(fs::path dir, const Options& options)
    : m_dir{std::move(dir)}, m_options{options}
{
    Find({}, {}, {});
}

BlockTreeReader::~BlockTreeReader() = default;

std::optional<BlockTreeRefresh> BlockTreeReader::Look(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file, std::string& again)
{
    Superblock superblock{ReadSlots(m_dir)};
    const Superblock second{ReadSlots(m_dir)};
    if (!SameSlot(superblock[0], second[0])) {
        if (!SameSlot(superblock[1], second[1])) {
            again = "both slots were written while they were read";
            return std::nullopt;
        }
        // Slot 1 stayed as it was around the second reading of slot 0.
        superblock[0] = second[0];
    }
    if (!superblock[0].slot && !superblock[1].slot) {
        again = strprintf("neither slot holds: slot 0 %s, slot 1 %s", superblock[0].reason, superblock[1].reason);
        return std::nullopt;
    }

    const int chosen{ChooseSlot(superblock)};
    const SuperblockRead& other{superblock[1 - chosen]};
    std::string reason;
    const auto found{DecodePublished(*superblock[chosen].slot, reason)};
    if (!found) throw BlockTreeStoreError{strprintf("block tree store: slot %d %s", chosen, reason)};
    if (other.slot) {
        const auto older{DecodePublished(*other.slot, reason)};
        if (!older) throw BlockTreeStoreError{strprintf("block tree store: slot %d %s", 1 - chosen, reason)};
    }
    const std::string name{RecordsName(found->file_number)};

    if (m_records && found->store_id == m_view.store_id) {
        if (found->generation < m_view.generation) {
            again = strprintf("the slots say generation %u, behind generation %u that was read before", found->generation, m_view.generation);
            return std::nullopt;
        }
        if (found->generation == m_view.generation) {
            if (found->file_number != m_view.file_number || found->length != m_view.length || found->state != m_view.state) {
                throw BlockTreeStoreError{strprintf("block tree store: the slots say something else of generation %u than was read before", found->generation)};
            }
            return BlockTreeRefresh::Unchanged;
        }
        if (found->file_number == m_view.file_number) {
            if (found->length <= m_view.length) {
                throw BlockTreeStoreError{strprintf("block tree store: generation %u is published with %u bytes of %s, generation %u before it with %u", found->generation, found->length, name, m_view.generation, m_view.length)};
            }
            if (m_records->Size() < found->length) {
                throw BlockTreeStoreError{strprintf("block tree store: %s has %u bytes, fewer than the %u that are published", name, m_records->Size(), found->length)};
            }
            ScanBatches(*m_records, *found, m_view.length, m_view.generation, block, file);
            m_view = *found;
            return BlockTreeRefresh::Appended;
        }
    }

    std::unique_ptr<BlockTreeReadFile> records;
    try {
        records = OpenToRead(m_dir, name);
    } catch (const BlockTreeStoreError& e) {
        again = strprintf("%s, which the slots name, is not to be opened: %s", name, e.what());
        return std::nullopt;
    }
    if (reloading) reloading();
    ScanPublished(*records, *found, block, file);
    m_records = std::move(records);
    m_view = *found;
    return BlockTreeRefresh::Reloaded;
}

BlockTreeRefresh BlockTreeReader::Find(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file)
{
    try {
        std::string again{"no look was taken"};
        for (uint32_t attempt{0}; attempt < m_options.attempts; ++attempt) {
            if (const auto kind{Look(reloading, block, file, again)}) return *kind;
        }
        throw BlockTreeStoreError{strprintf("block tree store: no view of the store in %u looks: %s", m_options.attempts, again)};
    } catch (const SuperblockError& e) {
        throw BlockTreeStoreError{strprintf("block tree store: %s", e.what())};
    }
}

void BlockTreeReader::Load(const BlockFn& block, const FileFn& file) const
{
    ScanPublished(*m_records, m_view, block, file);
}

BlockTreeRefresh BlockTreeReader::Refresh(const std::function<void()>& reloading, const BlockFn& block, const FileFn& file)
{
    return Find(reloading, block, file);
}
} // namespace kernel
