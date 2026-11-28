// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/format.h>

#include <crc32c/crc32c.h>
#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>
#include <limits>

namespace coinsdb {
namespace {
constexpr uint64_t FILE_MAGIC{0x65676170736e6f63}; // "conspage"
constexpr uint64_t SUPERBLOCK_MAGIC{0x746f6f72736e6f63}; // "consroot"
constexpr uint32_t FILTER_PROBES{6};

const uint8_t* U8(const std::byte* p) { return reinterpret_cast<const uint8_t*>(p); }
uint32_t Crc(uint32_t seed, Bytes bytes) noexcept { return crc32c::Extend(seed, U8(bytes.data()), bytes.size()); }

constexpr uint32_t VarintSize(uint64_t value)
{
    uint32_t size{1};
    while (value >= 0x80) {
        value >>= 7;
        ++size;
    }
    return size;
}

void PutVarint(std::byte*& pos, uint64_t value)
{
    while (value >= 0x80) {
        *pos++ = std::byte(value | 0x80);
        value >>= 7;
    }
    *pos++ = std::byte(value);
}

uint64_t GetVarint(const std::byte* data, uint32_t& pos, uint32_t end)
{
    uint64_t value{0};
    for (int shift{0}; shift < 64; shift += 7) {
        if (pos >= end) break;
        const uint8_t byte{uint8_t(data[pos++])};
        value |= uint64_t{byte & 0x7fu} << shift;
        if (!(byte & 0x80)) return value;
    }
    throw Corruption{"coins database: a number runs over the end of its record"};
}

//! Appends little-endian fields to a buffer.
struct Writer {
    std::vector<std::byte> out;
    void Put(Bytes bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); }
    void U8(uint8_t value) { out.push_back(std::byte{value}); }
    void U32(uint32_t value)
    {
        std::byte buf[4];
        WriteLE32(buf, value);
        Put(buf);
    }
    void U64(uint64_t value)
    {
        std::byte buf[8];
        WriteLE64(buf, value);
        Put(buf);
    }
    void Hash(const uint256& hash) { Put(std::as_bytes(std::span{hash.begin(), hash.size()})); }
};

//! Reads little-endian fields; a read over the end sets `ok` to false and returns zero.
struct Reader {
    Bytes in;
    bool ok{true};
    Bytes Take(size_t size)
    {
        if (!ok || in.size() < size) {
            ok = false;
            return {};
        }
        const Bytes taken{in.first(size)};
        in = in.subspan(size);
        return taken;
    }
    uint8_t U8()
    {
        const Bytes b{Take(1)};
        return ok ? uint8_t(b[0]) : 0;
    }
    uint32_t U32()
    {
        const Bytes b{Take(4)};
        return ok ? ReadLE32(b.data()) : 0;
    }
    uint64_t U64()
    {
        const Bytes b{Take(8)};
        return ok ? ReadLE64(b.data()) : 0;
    }
    uint256 Hash()
    {
        uint256 hash;
        const Bytes b{Take(uint256::size())};
        if (ok) std::memcpy(hash.begin(), b.data(), uint256::size());
        return hash;
    }
};
} // namespace

uint32_t PageSeed(uint32_t partition, uint64_t page_number, uint64_t file_number) noexcept
{
    std::byte seed[20];
    WriteLE32(seed, partition);
    WriteLE64(seed + 4, page_number);
    WriteLE64(seed + 12, file_number);
    return Crc(0, seed);
}

uint32_t BlobChecksum(Bytes disk_bytes, uint32_t partition, uint64_t file_number) noexcept
{
    return Crc(PageSeed(partition, ~uint64_t{0}, file_number), disk_bytes);
}

uint32_t IndexChecksum(Bytes index, uint32_t partition, uint64_t file_number) noexcept
{
    return Crc(PageSeed(partition, ~uint64_t{1}, file_number), index);
}

uint32_t FilterChecksum(Bytes filter, uint32_t partition, uint64_t file_number) noexcept
{
    return Crc(PageSeed(partition, ~uint64_t{2}, file_number), filter);
}

bool OpenPage(std::span<std::byte> page, uint32_t partition, uint64_t page_number, uint64_t file_number, const Obfuscation& obfuscation) noexcept
{
    if (page.size() < PAGE_HEADER_SIZE) return false;
    if (Crc(PageSeed(partition, page_number, file_number), page.subspan(4)) != ReadLE32(page.data())) return false;
    obfuscation(page.subspan(4), 4);
    return true;
}

SectionBuilder::SectionBuilder(const SectionParams& params)
    : m_params{params}, m_hasher{params.salt}, m_page(params.page_size)
{
    Assert(ValidPageSize(params.page_size));
}

void SectionBuilder::Add(const Key& key, Bytes value)
{
    if (value.size() <= MaxInline(m_params.page_size)) return Put(key, Kind::Value, value);
    Assert(value.size() <= std::numeric_limits<uint32_t>::max() >> 2);
    Put(key, Kind::Blob, value);
}

void SectionBuilder::Put(const Key& key, Kind kind, Bytes value)
{
    Assert(!m_last || *m_last < key);
    const uint64_t code{uint64_t{value.size()} << 2 | uint64_t(kind)};
    const uint64_t blob_offset{m_blobs.size()};
    uint32_t size{VarintSize(key.n) + VarintSize(code)};
    switch (kind) {
    case Kind::Value: size += value.size(); break;
    case Kind::Erased: break;
    case Kind::Blob: size += VarintSize(blob_offset) + 4; break;
    }
    // A group is the records of one transaction in one page, behind its id, with two bytes in the directory.
    const uint32_t group_size{uint256::size() + 2};
    bool new_group{m_groups.empty() || m_last->txid != key.txid};
    if (m_body + size + (new_group ? group_size : 0) + 2 * m_groups.size() > m_params.page_size) {
        Seal();
        new_group = true;
    }
    if (m_groups.empty()) {
        // The page's entry in the index.
        const size_t at{m_index.size()};
        m_index.resize(at + INDEX_ENTRY_SIZE);
        std::memcpy(m_index.data() + at, key.txid.data(), 8);
        WriteBE32(m_index.data() + at + 8, key.n);
    }
    std::byte* pos{m_page.data() + m_body};
    if (new_group) {
        m_groups.push_back(m_body);
        std::memcpy(pos, key.txid.data(), uint256::size());
        pos += uint256::size();
    }
    PutVarint(pos, key.n);
    PutVarint(pos, code);
    switch (kind) {
    case Kind::Value:
        if (!value.empty()) std::memcpy(pos, value.data(), value.size());
        pos += value.size();
        break;
    case Kind::Erased:
        ++m_erasures;
        break;
    case Kind::Blob: {
        PutVarint(pos, blob_offset);
        m_blobs.insert(m_blobs.end(), value.begin(), value.end());
        const std::span<std::byte> blob{std::span{m_blobs}.subspan(blob_offset)};
        m_params.obfuscation(blob);
        WriteLE32(pos, BlobChecksum(blob, m_params.partition, m_params.file_number));
        pos += 4;
        break;
    }
    }
    m_body = pos - m_page.data();
    Assert(m_body + 2 * m_groups.size() <= m_params.page_size);
    m_last = key;
    ++m_records;
    if (m_params.filter) m_hashes.push_back(m_hasher.Filter(key));
}

void SectionBuilder::Seal()
{
    if (m_groups.empty()) return;
    const std::span<std::byte> page{m_page};
    WriteLE16(page.data() + 4, uint16_t(m_groups.size()));
    WriteLE16(page.data() + 6, uint16_t(m_body));
    for (size_t i{0}; i < m_groups.size(); ++i) {
        WriteLE16(page.data() + page.size() - 2 * (i + 1), m_groups[i]);
    }
    m_params.obfuscation(page.subspan(4), 4);
    WriteLE32(page.data(), Crc(PageSeed(m_params.partition, m_params.first_page + m_page_count, m_params.file_number), page.subspan(4)));
    m_pages.insert(m_pages.end(), page.begin(), page.end());
    ++m_page_count;
    std::fill(m_page.begin(), m_page.end(), std::byte{0});
    m_groups.clear();
    m_body = PAGE_HEADER_SIZE;
}

void SectionBuilder::Finish()
{
    Seal();
}

PageView::PageView(Bytes page) : m_page{page}
{
    if (page.size() < MIN_PAGE_SIZE) throw Corruption{"coins database: a page is too short"};
    m_groups = ReadLE16(page.data() + 4);
    m_body_end = ReadLE16(page.data() + 6);
    if (m_groups == 0 || m_body_end < PAGE_HEADER_SIZE || uint64_t{m_body_end} + 2 * uint64_t{m_groups} > page.size()) {
        throw Corruption{"coins database: a page's header does not fit its size"};
    }
}

uint32_t PageView::GroupStart(uint32_t group) const
{
    const uint32_t start{ReadLE16(m_page.data() + m_page.size() - 2 * (size_t{group} + 1))};
    if (start < PAGE_HEADER_SIZE || start + uint256::size() >= m_body_end) throw Corruption{"coins database: a page's group lies outside it"};
    return start;
}

void PageView::Decode(uint32_t& pos, uint32_t end, Record& record) const
{
    const std::byte* const data{m_page.data()};
    const uint64_t n{GetVarint(data, pos, end)};
    const uint64_t code{GetVarint(data, pos, end)};
    const uint64_t size{code >> 2};
    if (n > std::numeric_limits<uint32_t>::max() || size > std::numeric_limits<uint32_t>::max() || (code & 3) > uint64_t(Kind::Blob)) {
        throw Corruption{"coins database: a record's fields are out of range"};
    }
    record.key.n = uint32_t(n);
    record.kind = Kind(code & 3);
    record.value = {};
    switch (record.kind) {
    case Kind::Value:
        if (size > end - pos) throw Corruption{"coins database: a value runs over the end of its group"};
        record.value = m_page.subspan(pos, size);
        pos += size;
        break;
    case Kind::Erased:
        break;
    case Kind::Blob:
        record.blob_offset = GetVarint(data, pos, end);
        if (end - pos < 4) throw Corruption{"coins database: a blob's record runs over the end of its group"};
        record.blob_size = uint32_t(size);
        record.blob_crc = ReadLE32(data + pos);
        pos += 4;
        break;
    }
}

uint256 PageView::LastTxid() const
{
    uint256 txid;
    std::memcpy(txid.begin(), Txid(m_groups - 1), uint256::size());
    return txid;
}

Where PageView::Find(const Key& key, std::optional<Record>& found) const
{
    found.reset();
    // The first group whose transaction id is not below the key's.
    uint32_t group{0};
    for (uint32_t end{m_groups}; group < end;) {
        const uint32_t mid{group + (end - group) / 2};
        if (std::memcmp(Txid(mid), key.txid.data(), uint256::size()) < 0) group = mid + 1; else end = mid;
    }
    if (group == m_groups) return Where::Above;
    if (std::memcmp(Txid(group), key.txid.data(), uint256::size()) != 0) {
        // Between two groups, or before the first.
        return group == 0 ? Where::Below : Where::Inside;
    }
    const uint32_t end{GroupEnd(group)};
    uint32_t pos{GroupStart(group) + uint32_t{uint256::size()}};
    Record record;
    bool first{true};
    while (pos < end) {
        Decode(pos, end, record);
        if (record.key.n == key.n) {
            record.key.txid = key.txid;
            found = record;
            return Where::Inside;
        }
        if (record.key.n > key.n) return first && group == 0 ? Where::Below : Where::Inside;
        first = false;
    }
    return group + 1 == m_groups ? Where::Above : Where::Inside;
}

bool PageView::Cursor::Next(Record& record)
{
    while (m_pos >= m_end) {
        if (m_group >= m_view->m_groups) return false;
        m_pos = m_view->GroupStart(m_group);
        m_end = m_view->GroupEnd(m_group);
        std::memcpy(m_txid.begin(), m_view->m_page.data() + m_pos, uint256::size());
        m_pos += uint256::size();
        ++m_group;
    }
    m_view->Decode(m_pos, m_end, record);
    record.key.txid = m_txid;
    return true;
}

std::vector<std::byte> BuildFilter(std::span<const uint64_t> hashes, uint32_t bits_per_key)
{
    const uint64_t bits{uint64_t{hashes.size()} * bits_per_key};
    const uint64_t blocks{std::max<uint64_t>(1, (bits + FILTER_BLOCK_SIZE * 8 - 1) / (FILTER_BLOCK_SIZE * 8))};
    Assert(blocks <= std::numeric_limits<uint32_t>::max());
    std::vector<std::byte> filter(blocks * FILTER_BLOCK_SIZE);
    for (const uint64_t hash : hashes) {
        std::byte* const block{filter.data() + ((hash >> 32) * blocks >> 32) * FILTER_BLOCK_SIZE};
        uint32_t h{uint32_t(hash)};
        const uint32_t delta{(h >> 17) | (h << 15)};
        for (uint32_t i{0}; i < FILTER_PROBES; ++i) {
            const uint32_t bit{h % (FILTER_BLOCK_SIZE * 8)};
            block[bit / 8] |= std::byte(1u << (bit % 8));
            h += delta;
        }
    }
    return filter;
}

bool FilterMayHold(Bytes filter, uint64_t hash) noexcept
{
    const uint64_t blocks{filter.size() / FILTER_BLOCK_SIZE};
    if (blocks == 0) return true;
    const std::byte* const block{filter.data() + ((hash >> 32) * blocks >> 32) * FILTER_BLOCK_SIZE};
    uint32_t h{uint32_t(hash)};
    const uint32_t delta{(h >> 17) | (h << 15)};
    for (uint32_t i{0}; i < FILTER_PROBES; ++i) {
        const uint32_t bit{h % (FILTER_BLOCK_SIZE * 8)};
        if ((block[bit / 8] & std::byte(1u << (bit % 8))) == std::byte{0}) return false;
        h += delta;
    }
    return true;
}

std::vector<std::byte> EncodeFooter(const Footer& footer)
{
    Writer w;
    w.U32(FORMAT_VERSION);
    w.U64(footer.file_number);
    w.U32(footer.page_size);
    w.U32(footer.sections.size());
    for (const SectionInfo& s : footer.sections) {
        w.U32(s.partition);
        w.U64(s.first_page);
        w.U64(s.pages);
        w.U64(s.records);
        w.U64(s.erasures);
        w.U64(s.blob_offset);
        w.U64(s.blob_size);
        w.U64(s.index_offset);
        w.U64(s.filter_offset);
        w.U64(s.filter_size);
        w.U32(s.index_crc);
        w.U32(s.filter_crc);
    }
    const uint32_t size(w.out.size());
    const uint32_t crc{Crc(0, w.out)};
    w.U32(size);
    w.U32(crc);
    w.U64(FILE_MAGIC);
    return std::move(w.out);
}

std::optional<uint32_t> FooterSize(Bytes trailer) noexcept
{
    if (trailer.size() != TRAILER_SIZE || ReadLE64(trailer.data() + 8) != FILE_MAGIC) return std::nullopt;
    return ReadLE32(trailer.data());
}

Footer DecodeFooter(Bytes footer_and_trailer)
{
    if (footer_and_trailer.size() < TRAILER_SIZE) throw Corruption{"coins database: a file has no trailer"};
    const Bytes body{footer_and_trailer.first(footer_and_trailer.size() - TRAILER_SIZE)};
    const Bytes trailer{footer_and_trailer.last(TRAILER_SIZE)};
    const auto size{FooterSize(trailer)};
    if (!size || *size != body.size() || Crc(0, body) != ReadLE32(trailer.data() + 4)) {
        throw Corruption{"coins database: a file's footer fails its checksum"};
    }
    Reader r{body};
    Footer footer;
    const uint32_t version{r.U32()};
    if (r.ok && version != FORMAT_VERSION) throw Corruption{strprintf("coins database: a file of format %u", version)};
    footer.file_number = r.U64();
    footer.page_size = r.U32();
    const uint32_t sections{r.U32()};
    if (!r.ok || sections > PARTITIONS) throw Corruption{"coins database: a file's footer is malformed"};
    footer.sections.resize(sections);
    for (SectionInfo& s : footer.sections) {
        s.partition = r.U32();
        s.first_page = r.U64();
        s.pages = r.U64();
        s.records = r.U64();
        s.erasures = r.U64();
        s.blob_offset = r.U64();
        s.blob_size = r.U64();
        s.index_offset = r.U64();
        s.filter_offset = r.U64();
        s.filter_size = r.U64();
        s.index_crc = r.U32();
        s.filter_crc = r.U32();
    }
    if (!r.ok || !r.in.empty() || !ValidPageSize(footer.page_size)) throw Corruption{"coins database: a file's footer is malformed"};
    return footer;
}

std::vector<std::byte> EncodeSuperblock(const Superblock& sb)
{
    Assert(sb.heads.size() <= 2);
    Writer w;
    w.U64(SUPERBLOCK_MAGIC);
    w.U32(sb.version);
    w.U32(0); // the length, set below
    w.U64(sb.generation);
    w.U64(sb.salt.k0);
    w.U64(sb.salt.k1);
    w.Put(sb.obfuscation);
    w.U32(sb.partitions);
    w.U32(sb.page_size);
    w.U64(sb.next_file);
    w.Hash(sb.best_block);
    w.U8(sb.heads.size());
    for (const uint256& head : sb.heads) w.Hash(head);
    w.U32(sb.files.size());
    for (const FileEntry& file : sb.files) {
        w.U64(file.number);
        w.U8(file.base);
        w.U8(file.partition);
        w.U64(file.live);
    }
    WriteLE32(w.out.data() + 12, uint32_t(w.out.size() + 4));
    w.U32(Crc(0, w.out));
    return std::move(w.out);
}

std::optional<Superblock> DecodeSuperblock(Bytes bytes) noexcept
{
    if (bytes.size() < 20 || ReadLE64(bytes.data()) != SUPERBLOCK_MAGIC) return std::nullopt;
    // A slot is written whole into an empty file: bytes behind its superblock are not that write's.
    const uint32_t length{ReadLE32(bytes.data() + 12)};
    if (length < 20 || length != bytes.size()) return std::nullopt;
    if (Crc(0, bytes.first(length - 4)) != ReadLE32(bytes.data() + length - 4)) return std::nullopt;
    Reader r{bytes.first(length - 4)};
    Superblock sb;
    r.U64();
    sb.version = r.U32();
    r.U32();
    sb.generation = r.U64();
    sb.salt.k0 = r.U64();
    sb.salt.k1 = r.U64();
    const Bytes obfuscation{r.Take(sb.obfuscation.size())};
    if (r.ok) std::copy(obfuscation.begin(), obfuscation.end(), sb.obfuscation.begin());
    sb.partitions = r.U32();
    sb.page_size = r.U32();
    sb.next_file = r.U64();
    sb.best_block = r.Hash();
    const uint8_t heads{r.U8()};
    if (!r.ok || heads > 2) return std::nullopt;
    for (uint8_t i{0}; i < heads; ++i) sb.heads.push_back(r.Hash());
    const uint32_t files{r.U32()};
    // 18 bytes a file: a count the bytes cannot hold is not allocated for.
    if (!r.ok || uint64_t{files} * 18 != r.in.size()) return std::nullopt;
    sb.files.resize(files);
    for (FileEntry& file : sb.files) {
        file.number = r.U64();
        file.base = r.U8() != 0;
        file.partition = r.U8();
        file.live = r.U64();
    }
    if (!r.ok) return std::nullopt;
    return sb;
}

std::string BaseFileName(uint32_t partition, uint64_t number) { return strprintf("base.%02u.%012u", partition, number); }
std::string DeltaFileName(uint64_t number) { return strprintf("delta.%012u", number); }
std::string SuperblockName(int slot) { return strprintf("superblock.%d", slot); }
} // namespace coinsdb
