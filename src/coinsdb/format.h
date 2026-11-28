// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_FORMAT_H
#define BITCOIN_COINSDB_FORMAT_H

#include <crypto/common.h>
#include <crypto/siphash.h>
#include <uint256.h>
#include <util/obfuscation.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * The bytes of the coins database: pages, page indexes, filters, the footer of a file and the
 * superblock. Everything here is a function over bytes in memory. Nothing reads a file, takes a
 * lock or knows what a coin is: a key is a transaction id and an output index, a value is bytes.
 *
 * A database is 64 partitions. A key's partition is the top six bits of a keyed hash of its
 * transaction id, so the outputs of one transaction are in one partition, and in a partition keys
 * are ordered by the 32 bytes of the transaction id as stored, then by the output index.
 *
 * A section is the keys of one partition in one file: pages of a fixed size, each holding whole
 * records, and an index of twelve bytes a page (the first eight bytes of the page's first
 * transaction id and that key's output index). A base file is one section, the whole of a
 * partition at some point; a delta file holds a section for every partition a write touched, with
 * erasures as records and a filter beside each section.
 *
 *   page:    | crc32c | groups | body end | group ... group | free | offset of group n-1 ... 0 |
 *   group:   | txid (32) | record ... record |
 *   record:  | varint output index | varint (length << 2 | kind) | value, or blob offset and crc |
 *   file:    | pages of section 0 | ... | blobs | page indexes | filters | footer | trailer |
 */
namespace coinsdb {
//! Bytes that are not what this code wrote: a checksum that passed over a layout that cannot be.
class Corruption : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

using Bytes = std::span<const std::byte>;

inline constexpr uint32_t PARTITIONS{64};
inline constexpr uint32_t MIN_PAGE_SIZE{128};
inline constexpr uint32_t MAX_PAGE_SIZE{32768};
inline constexpr uint32_t DEFAULT_PAGE_SIZE{4096};
inline constexpr uint32_t PAGE_HEADER_SIZE{8};
inline constexpr uint32_t INDEX_ENTRY_SIZE{12};
inline constexpr uint32_t FILTER_BLOCK_SIZE{64};
inline constexpr uint32_t FORMAT_VERSION{1};

//! The longest value a page holds itself. A longer one lies in the blob area of its file, and a
//! lookup of it is a second read. A quarter page bounds what a page can lose to a record that no
//! longer fits.
constexpr uint32_t MaxInline(uint32_t page_size) { return page_size / 4; }

constexpr bool ValidPageSize(uint32_t page_size)
{
    return page_size >= MIN_PAGE_SIZE && page_size <= MAX_PAGE_SIZE && (page_size & (page_size - 1)) == 0;
}

//! The key of the database's hashes, drawn when the database is created and kept in the superblock.
struct Salt {
    uint64_t k0{0};
    uint64_t k1{0};
    friend bool operator==(const Salt&, const Salt&) = default;
};

struct Key {
    uint256 txid;
    uint32_t n{0};
};

//! The order of a partition: the transaction id's bytes as stored, first byte first, then the output index.
inline int Compare(const Key& a, const Key& b) noexcept
{
    if (const int c{std::memcmp(a.txid.data(), b.txid.data(), uint256::size())}) return c;
    return a.n < b.n ? -1 : a.n > b.n ? 1 : 0;
}
inline bool operator==(const Key& a, const Key& b) noexcept { return Compare(a, b) == 0; }
inline bool operator<(const Key& a, const Key& b) noexcept { return Compare(a, b) < 0; }

//! The hashes of a database: of a transaction id for the partition, of a key for the filters.
class Hasher
{
    PresaltedSipHasher m_hasher;

public:
    explicit Hasher(const Salt& salt) noexcept : m_hasher{salt.k0, salt.k1} {}
    uint32_t Partition(const uint256& txid) const noexcept { return m_hasher(txid) >> 58; }
    uint64_t Filter(const Key& key) const noexcept { return m_hasher(key.txid, key.n); }
};

enum class Kind : uint8_t {
    Value = 0,  //!< the value follows in the page
    Erased = 1, //!< the key is gone (delta sections only)
    Blob = 2,   //!< the value lies in the section's blob area
};

struct Record {
    Key key;
    Kind kind{Kind::Value};
    //! Kind::Value: the value, in the page it was read from.
    Bytes value;
    //! Kind::Blob: where the value lies in the section's blob area, its length and the checksum of its bytes on disk.
    uint64_t blob_offset{0};
    uint32_t blob_size{0};
    uint32_t blob_crc{0};
};

//! What the checksum of a page starts from, so that a page read from another place fails it.
uint32_t PageSeed(uint32_t partition, uint64_t page_number, uint64_t file_number) noexcept;
//! The checksum of a blob's bytes as they lie on disk.
uint32_t BlobChecksum(Bytes disk_bytes, uint32_t partition, uint64_t file_number) noexcept;
//! The checksums of a section's page index and of its filter, which lie in the file as they are in memory.
uint32_t IndexChecksum(Bytes index, uint32_t partition, uint64_t file_number) noexcept;
uint32_t FilterChecksum(Bytes filter, uint32_t partition, uint64_t file_number) noexcept;
//! Check a page as read from disk and undo its obfuscation in place. False if the checksum fails.
bool OpenPage(std::span<std::byte> page, uint32_t partition, uint64_t page_number, uint64_t file_number, const Obfuscation& obfuscation) noexcept;

struct SectionParams {
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    uint32_t partition{0};
    uint64_t file_number{0};
    //! The number in the file of the section's first page.
    uint64_t first_page{0};
    //! Whether the hashes of the keys are collected for a filter.
    bool filter{false};
    Salt salt;
    Obfuscation obfuscation;
};

/**
 * Builds the pages of one section from its records in order. Finished pages collect in Pages() as
 * they lie on disk, and the caller may take them out between two calls (a section larger than
 * memory is written as it is built). Blobs, the page index and the filter's hashes stay until the
 * end: they follow every section's pages in the file.
 */
class SectionBuilder
{
    const SectionParams m_params;
    const Hasher m_hasher;
    std::vector<std::byte> m_page;
    //! The offsets of the open page's groups.
    std::vector<uint16_t> m_groups;
    uint32_t m_body{PAGE_HEADER_SIZE};
    std::optional<Key> m_last;
    std::vector<std::byte> m_pages;
    uint64_t m_page_count{0};
    std::vector<std::byte> m_index;
    std::vector<std::byte> m_blobs;
    std::vector<uint64_t> m_hashes;
    uint64_t m_records{0};
    uint64_t m_erasures{0};

    void Put(const Key& key, Kind kind, Bytes value);
    void Seal();

public:
    explicit SectionBuilder(const SectionParams& params);
    //! Keys are added in strictly increasing order.
    void Add(const Key& key, Bytes value);
    void AddErased(const Key& key) { Put(key, Kind::Erased, {}); }
    //! Close the last page.
    void Finish();

    std::vector<std::byte>& Pages() { return m_pages; }
    uint64_t PageCount() const { return m_page_count; }
    const std::vector<std::byte>& Index() const { return m_index; }
    const std::vector<std::byte>& Blobs() const { return m_blobs; }
    const std::vector<uint64_t>& Hashes() const { return m_hashes; }
    uint64_t Records() const { return m_records; }
    uint64_t Erasures() const { return m_erasures; }
};

//! Where a key lies against the keys of a page.
enum class Where {
    Below,  //!< before the page's first key
    Inside, //!< from the first key to the last: the page says whether the key exists
    Above,  //!< after the page's last key
};

//! A page in memory, checked and with its obfuscation undone (OpenPage()). Does not own the bytes.
class PageView
{
    Bytes m_page;
    uint32_t m_groups{0};
    uint32_t m_body_end{0};

    uint32_t GroupStart(uint32_t group) const;
    uint32_t GroupEnd(uint32_t group) const { return group + 1 < m_groups ? GroupStart(group + 1) : m_body_end; }
    const std::byte* Txid(uint32_t group) const { return m_page.data() + GroupStart(group); }
    //! Decode the record at `pos` of a group that ends at `end`, and move `pos` behind it.
    void Decode(uint32_t& pos, uint32_t end, Record& record) const;

public:
    explicit PageView(Bytes page);
    uint32_t Groups() const { return m_groups; }
    uint256 LastTxid() const;
    //! Where `key` lies. Inside: `found` is its record, or empty if the page shows there is none.
    Where Find(const Key& key, std::optional<Record>& found) const;

    //! Walks the records of a page in order.
    class Cursor
    {
        const PageView* m_view;
        uint32_t m_group{0};
        uint32_t m_pos{0};
        uint32_t m_end{0};
        uint256 m_txid;

    public:
        explicit Cursor(const PageView& view) : m_view{&view} {}
        //! The next record, or false behind the last.
        bool Next(Record& record);
    };
};

//! The page index of a section in memory: twelve bytes a page, the first eight bytes of the first
//! transaction id of the page and, most significant byte first, that key's output index.
struct IndexView {
    Bytes data;
    size_t Size() const noexcept { return data.size() / INDEX_ENTRY_SIZE; }
    uint64_t Prefix(size_t page) const noexcept { return ReadBE64(data.data() + page * INDEX_ENTRY_SIZE); }
    uint32_t N(size_t page) const noexcept { return ReadBE32(data.data() + page * INDEX_ENTRY_SIZE + 8); }
};

/**
 * Look a key up in a section. `read(page)` returns the PageView of a page of the section; a view
 * needs to stay valid only until the next call, and the record returned lies in the last page read.
 *
 * The index orders pages by eight bytes of a transaction id, which settles the page except among
 * pages that begin with the same eight bytes. In data nobody ground for, those are the pages of one
 * transaction with many outputs, in the order of the output index, and the index entry's output
 * index picks the page: one read. The page's own keys, which are whole, then say whether the pick
 * was right; where it was not (transaction ids ground to share eight bytes), a binary search over
 * the tied pages by the keys read ends at the one page that can hold the key. The answer is exact
 * in every case.
 */
template <typename ReadPage>
std::optional<Record> FindInSection(const IndexView& index, const Key& key, ReadPage&& read)
{
    const uint64_t prefix{ReadBE64(key.txid.data())};
    // [lo, hi): the pages whose first key has the key's eight bytes.
    size_t lo{0}, hi{index.Size()};
    for (size_t end{hi}; lo < end;) {
        const size_t mid{lo + (end - lo) / 2};
        if (index.Prefix(mid) < prefix) lo = mid + 1; else end = mid;
    }
    for (size_t begin{lo}; begin < hi;) {
        const size_t mid{begin + (hi - begin) / 2};
        if (index.Prefix(mid) <= prefix) begin = mid + 1; else hi = mid;
    }
    if (hi == 0) return std::nullopt;
    // The page before the tied ones starts below the key and may end with the key's transaction.
    size_t first{lo > 0 ? lo - 1 : 0};
    size_t last{hi - 1};
    size_t probe{first};
    if (lo < hi) {
        // The last tied page whose first output index is not above the key's, were they in order.
        size_t begin{lo}, end{hi};
        while (begin < end) {
            const size_t mid{begin + (end - begin) / 2};
            if (index.N(mid) <= key.n) begin = mid + 1; else end = mid;
        }
        if (begin > lo) probe = begin - 1;
    }
    while (true) {
        const PageView page{read(probe)};
        std::optional<Record> found;
        switch (page.Find(key, found)) {
        case Where::Inside:
            return found;
        case Where::Below:
            if (probe == first) return std::nullopt;
            last = probe - 1;
            break;
        case Where::Above:
            if (probe == last) return std::nullopt;
            // The next page starts with the same eight bytes and at or above this page's last key. If
            // this page ends with the key's transaction, the next starts with that transaction at the
            // index's output index or with a larger transaction id: above the key in both cases if the
            // output index is.
            if (index.N(probe + 1) > key.n && page.LastTxid() == key.txid) return std::nullopt;
            first = probe + 1;
            break;
        }
        probe = first + (last - first) / 2;
    }
}

//! A blocked Bloom filter over the hashes of keys: a hash picks one block of 64 bytes and six bits in it.
std::vector<std::byte> BuildFilter(std::span<const uint64_t> hashes, uint32_t bits_per_key);
//! False only if no key with this hash was added.
bool FilterMayHold(Bytes filter, uint64_t hash) noexcept;

struct SectionInfo {
    uint32_t partition{0};
    uint64_t first_page{0};
    uint64_t pages{0};
    uint64_t records{0};
    uint64_t erasures{0};
    //! Offsets in the file. The index is `pages` entries long.
    uint64_t blob_offset{0};
    uint64_t blob_size{0};
    uint64_t index_offset{0};
    uint64_t filter_offset{0};
    uint64_t filter_size{0};
    uint32_t index_crc{0};
    uint32_t filter_crc{0};
    friend bool operator==(const SectionInfo&, const SectionInfo&) = default;
};

//! The last bytes of a file: what it holds and where.
struct Footer {
    uint64_t file_number{0};
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    std::vector<SectionInfo> sections;
    friend bool operator==(const Footer&, const Footer&) = default;
};

//! The fixed end of a file: the footer's length, its checksum and a magic number.
inline constexpr size_t TRAILER_SIZE{16};
//! The footer and behind it the trailer, as they end a file.
std::vector<std::byte> EncodeFooter(const Footer& footer);
//! The length of the footer in front of a trailer, or nullopt if these bytes are no trailer.
std::optional<uint32_t> FooterSize(Bytes trailer) noexcept;
//! Decode a footer with its trailer.
Footer DecodeFooter(Bytes footer_and_trailer);

//! One file of the database as the superblock lists it.
struct FileEntry {
    uint64_t number{0};
    bool base{false};
    //! A base file: its partition.
    uint32_t partition{0};
    //! A delta file: bit p is set while the section of partition p is live.
    uint64_t live{0};
    friend bool operator==(const FileEntry&, const FileEntry&) = default;
};

/**
 * The root of the database: which files make it up, and which block it is at. Two slots hold the
 * last two generations; the newer one whose checksum holds is the database.
 *
 * `files` is in the order of age, oldest first: in a partition a key is looked up from the newest
 * section that holds the partition to the oldest, and the base last.
 */
struct Superblock {
    uint32_t version{FORMAT_VERSION};
    uint64_t generation{0};
    Salt salt;
    std::array<std::byte, Obfuscation::KEY_SIZE> obfuscation{};
    uint32_t partitions{PARTITIONS};
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    //! The number the next file gets.
    uint64_t next_file{1};
    //! The block the coins are at, or null while `heads` is set.
    uint256 best_block;
    //! Empty, or (new, old): the coins are between two blocks, as CCoinsView::GetHeadBlocks() has it.
    std::vector<uint256> heads;
    std::vector<FileEntry> files;
    friend bool operator==(const Superblock&, const Superblock&) = default;
};

std::vector<std::byte> EncodeSuperblock(const Superblock& superblock);
//! Nullopt unless these are the whole bytes of a superblock (a torn or damaged slot is none).
std::optional<Superblock> DecodeSuperblock(Bytes bytes) noexcept;

std::string BaseFileName(uint32_t partition, uint64_t number);
std::string DeltaFileName(uint64_t number);
std::string SuperblockName(int slot);
} // namespace coinsdb

#endif // BITCOIN_COINSDB_FORMAT_H
