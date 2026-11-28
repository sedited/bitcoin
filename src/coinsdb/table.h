// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_TABLE_H
#define BITCOIN_COINSDB_TABLE_H

#include <coinsdb/files.h>
#include <coinsdb/format.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

/**
 * A file of a coins database, written once and read from then on. A base file holds one partition
 * and a delta file a section for every partition its write touched; both are the same file to the
 * code here, which writes sections of records in order (TableWriter) and reads them (Table): a key
 * looked up in a section, a section walked from its first record.
 */
namespace coinsdb {
//! What the files of one database have in common. It is in the superblock.
struct DatabaseParams {
    uint32_t page_size{DEFAULT_PAGE_SIZE};
    Salt salt;
    Obfuscation obfuscation;
};

//! What a lookup touched: the counts the design promises.
struct Touched {
    uint32_t filters{0};       //!< filters asked
    uint32_t filter_passes{0}; //!< of those, the ones that did not rule the key out
    uint32_t pages{0};         //!< pages read
    uint32_t blobs{0};         //!< values read from a blob area
};

//! What a section says of a key.
enum class Answer {
    None,   //!< nothing: an older section may know
    Erased, //!< the key is gone
    Value,  //!< the value
};

//! A section of an open file: where it lies, and its page index and filter in memory.
struct TableSection {
    SectionInfo info;
    std::vector<std::byte> index;
    //! Empty: the section has no filter and is always read.
    std::vector<std::byte> filter;
};

class Table
{
    const uint64_t m_number;
    const std::string m_name;
    const DatabaseParams m_params;
    const std::unique_ptr<ReadFile> m_file;
    const uint64_t m_size;
    const std::vector<TableSection> m_sections;
    //! The place in m_sections of each partition's section, or -1.
    std::array<int16_t, PARTITIONS> m_by_partition;

public:
    //! Sections are in the order of their partitions.
    Table(uint64_t number, std::string name, const DatabaseParams& params, std::unique_ptr<ReadFile> file, uint64_t size, std::vector<TableSection> sections);
    //! Open a file that was written before: its footer, page indexes and filters are read and checked.
    //! Throws Corruption if the file is not file `number` of a database of these parameters.
    static std::shared_ptr<const Table> Open(Files& files, const std::string& name, uint64_t number, const DatabaseParams& params);

    uint64_t Number() const { return m_number; }
    const std::string& Name() const { return m_name; }
    //! The length of the file.
    uint64_t Size() const { return m_size; }
    uint32_t PageSize() const { return m_params.page_size; }
    const std::vector<TableSection>& Sections() const { return m_sections; }
    const TableSection* Section(uint32_t partition) const { return m_by_partition[partition] < 0 ? nullptr : &m_sections[m_by_partition[partition]]; }
    //! The bytes a section takes in the file.
    uint64_t SectionSize(const TableSection& section) const;

    //! Read page `page` of a section into `buffer`, which is a page long. Throws Corruption if it
    //! fails its checksum.
    PageView Page(const TableSection& section, uint64_t page, std::span<std::byte> buffer) const;
    //! Read the value of a record of Kind::Blob.
    void Blob(const TableSection& section, const Record& record, std::vector<std::byte>& value) const;
    //! Look a key up in a section. `hash` is the key's filter hash, computed on first use.
    template <typename Hash>
    Answer Get(const TableSection& section, const Key& key, Hash&& hash, std::vector<std::byte>& value, Touched& touched) const
    {
        if (!section.filter.empty()) {
            ++touched.filters;
            if (!FilterMayHold(section.filter, hash())) return Answer::None;
            ++touched.filter_passes;
        }
        return Find(section, key, value, touched);
    }

private:
    Answer Find(const TableSection& section, const Key& key, std::vector<std::byte>& value, Touched& touched) const;
};

//! Walks the records of a section in order, a page in memory at a time.
class SectionCursor
{
    const Table& m_table;
    const TableSection& m_section;
    uint64_t m_next_page{0};
    std::vector<std::byte> m_buffer;
    std::vector<std::byte> m_blob;
    std::optional<PageView> m_view;
    std::optional<PageView::Cursor> m_cursor;

public:
    SectionCursor(const Table& table, const TableSection& section);
    SectionCursor(const SectionCursor&) = delete;
    SectionCursor& operator=(const SectionCursor&) = delete;
    //! The next record, or false behind the last. A value is Kind::Value wherever it lies in the
    //! file, and stays valid until the next call.
    bool Next(Record& record);
};

/**
 * Writes a file: sections in the order of their partitions, the records of each in order. The pages
 * go to the file as they fill; the blobs, page indexes and filters of all sections follow them at
 * the end, then the footer.
 */
class TableWriter
{
    Files& m_files;
    const std::string m_name;
    const uint64_t m_number;
    const DatabaseParams m_params;
    const uint32_t m_filter_bits;
    std::unique_ptr<AppendFile> m_file;
    uint64_t m_pages{0};
    uint64_t m_records{0};
    std::optional<SectionBuilder> m_builder;
    uint32_t m_partition{0};
    struct Done {
        TableSection section;
        std::vector<std::byte> blobs;
    };
    std::vector<Done> m_done;

    void Drain(size_t above);
    void EndSection();

public:
    //! `filter_bits` are the bits a key of each section's filter, 0 for sections without one.
    TableWriter(Files& files, std::string name, uint64_t number, const DatabaseParams& params, uint32_t filter_bits);
    void StartSection(uint32_t partition);
    void Add(const Key& key, Bytes value) { m_builder->Add(key, value); ++m_records; Drain(DRAIN_SIZE); }
    void AddErased(const Key& key) { m_builder->AddErased(key); ++m_records; Drain(DRAIN_SIZE); }
    uint64_t Records() const { return m_records; }
    //! End the file, sync it and open it for reading.
    std::shared_ptr<const Table> Finish();

private:
    //! Pages are appended to the file when this many bytes of them are finished.
    static constexpr size_t DRAIN_SIZE{size_t{1} << 18};
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_TABLE_H
