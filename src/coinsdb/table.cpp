// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/table.h>

#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>

namespace coinsdb {
Table::Table(uint64_t number, std::string name, const DatabaseParams& params, std::unique_ptr<ReadFile> file, uint64_t size, std::vector<TableSection> sections)
    : m_number{number}, m_name{std::move(name)}, m_params{params}, m_file{std::move(file)}, m_size{size}, m_sections{std::move(sections)}
{
    m_by_partition.fill(-1);
    for (size_t i{0}; i < m_sections.size(); ++i) {
        const uint32_t partition{m_sections[i].info.partition};
        Assert(partition < PARTITIONS && m_by_partition[partition] < 0);
        m_by_partition[partition] = int16_t(i);
    }
}

std::shared_ptr<const Table> Table::Open(Files& files, const std::string& name, uint64_t number, const DatabaseParams& params)
{
    auto file{files.Open(name)};
    const uint64_t size{file->Size()};
    const auto bad{[&](const char* what) { return Corruption{strprintf("%s: %s", name, what)}; }};
    if (size < TRAILER_SIZE) throw bad("too short for a file of the database");
    std::array<std::byte, TRAILER_SIZE> trailer;
    file->Read(size - TRAILER_SIZE, trailer);
    const auto footer_size{FooterSize(trailer)};
    if (!footer_size || *footer_size > size - TRAILER_SIZE) throw bad("no footer");
    std::vector<std::byte> bytes(*footer_size + TRAILER_SIZE);
    file->Read(size - bytes.size(), bytes);
    const Footer footer{DecodeFooter(bytes)};
    if (footer.file_number != number) throw bad("the footer is another file's");
    if (footer.page_size != params.page_size) throw bad("pages of another size than the database's");

    std::vector<TableSection> sections;
    sections.reserve(footer.sections.size());
    std::optional<uint32_t> last;
    //! Whether [offset, offset + length) lies in the file.
    const auto inside{[&](uint64_t offset, uint64_t length) { return offset <= size && length <= size - offset; }};
    for (const SectionInfo& info : footer.sections) {
        if (info.partition >= PARTITIONS || (last && *last >= info.partition)) throw bad("sections out of order");
        last = info.partition;
        if (info.first_page > size / params.page_size || info.pages > size / params.page_size - info.first_page ||
            !inside(info.blob_offset, info.blob_size) || !inside(info.index_offset, info.pages * INDEX_ENTRY_SIZE) ||
            !inside(info.filter_offset, info.filter_size) || info.filter_size % FILTER_BLOCK_SIZE != 0) {
            throw bad("a section reaches over the end of the file");
        }
        TableSection section{.info = info, .index = {}, .filter = {}};
        section.index.resize(info.pages * INDEX_ENTRY_SIZE);
        file->Read(info.index_offset, section.index);
        if (IndexChecksum(section.index, info.partition, number) != info.index_crc) throw bad("a page index fails its checksum");
        section.filter.resize(info.filter_size);
        file->Read(info.filter_offset, section.filter);
        if (FilterChecksum(section.filter, info.partition, number) != info.filter_crc) throw bad("a filter fails its checksum");
        sections.push_back(std::move(section));
    }
    return std::make_shared<const Table>(number, name, params, std::move(file), size, std::move(sections));
}

uint64_t Table::SectionSize(const TableSection& section) const
{
    return section.info.pages * m_params.page_size + section.info.blob_size + section.index.size() + section.filter.size();
}

PageView Table::Page(const TableSection& section, uint64_t page, std::span<std::byte> buffer) const
{
    Assert(page < section.info.pages && buffer.size() == m_params.page_size);
    const uint64_t number{section.info.first_page + page};
    m_file->Read(number * m_params.page_size, buffer);
    if (!OpenPage(buffer, section.info.partition, number, m_number, m_params.obfuscation)) {
        throw Corruption{strprintf("%s: page %u fails its checksum", m_name, number)};
    }
    return PageView{buffer};
}

void Table::Blob(const TableSection& section, const Record& record, std::vector<std::byte>& value) const
{
    if (record.blob_offset > section.info.blob_size || record.blob_size > section.info.blob_size - record.blob_offset) {
        throw Corruption{strprintf("%s: a value outside the blob area", m_name)};
    }
    value.resize(record.blob_size);
    m_file->Read(section.info.blob_offset + record.blob_offset, value);
    if (BlobChecksum(value, section.info.partition, m_number) != record.blob_crc) {
        throw Corruption{strprintf("%s: a value in the blob area fails its checksum", m_name)};
    }
    m_params.obfuscation(value);
}

Answer Table::Find(const TableSection& section, const Key& key, std::vector<std::byte>& value, Touched& touched) const
{
    // The one page a lookup reads lies here for as long as the lookup takes.
    std::byte buffer[MAX_PAGE_SIZE];
    const auto record{FindInSection(IndexView{section.index}, key, [&](size_t page) {
        ++touched.pages;
        return Page(section, page, std::span{buffer, m_params.page_size});
    })};
    if (!record) return Answer::None;
    switch (record->kind) {
    case Kind::Value:
        value.assign(record->value.begin(), record->value.end());
        return Answer::Value;
    case Kind::Erased:
        return Answer::Erased;
    case Kind::Blob:
        ++touched.blobs;
        Blob(section, *record, value);
        return Answer::Value;
    }
    assert(false);
}

SectionCursor::SectionCursor(const Table& table, const TableSection& section)
    : m_table{table}, m_section{section}, m_buffer(table.PageSize())
{
}

bool SectionCursor::Next(Record& record)
{
    while (true) {
        if (m_cursor && m_cursor->Next(record)) {
            if (record.kind == Kind::Blob) {
                m_table.Blob(m_section, record, m_blob);
                record.kind = Kind::Value;
                record.value = m_blob;
            }
            return true;
        }
        if (m_next_page == m_section.info.pages) return false;
        m_cursor.reset();
        m_view.emplace(m_table.Page(m_section, m_next_page++, m_buffer));
        m_cursor.emplace(*m_view);
    }
}

TableWriter::TableWriter(Files& files, std::string name, uint64_t number, const DatabaseParams& params, uint32_t filter_bits)
    : m_files{files}, m_name{std::move(name)}, m_number{number}, m_params{params}, m_filter_bits{filter_bits}, m_file{files.Create(m_name)}
{
}

void TableWriter::Drain(size_t above)
{
    std::vector<std::byte>& pages{m_builder->Pages()};
    if (pages.size() <= above) return;
    m_file->Append(pages);
    pages.clear();
}

void TableWriter::StartSection(uint32_t partition)
{
    EndSection();
    Assert(partition < PARTITIONS && (m_done.empty() || m_done.back().section.info.partition < partition));
    m_partition = partition;
    SectionParams params;
    params.page_size = m_params.page_size;
    params.partition = partition;
    params.file_number = m_number;
    params.first_page = m_pages;
    params.filter = m_filter_bits > 0;
    params.salt = m_params.salt;
    params.obfuscation = m_params.obfuscation;
    m_builder.emplace(params);
}

void TableWriter::EndSection()
{
    if (!m_builder) return;
    m_builder->Finish();
    Drain(0);
    Done done;
    SectionInfo& info{done.section.info};
    info.partition = m_partition;
    info.first_page = m_pages;
    info.pages = m_builder->PageCount();
    info.records = m_builder->Records();
    info.erasures = m_builder->Erasures();
    done.section.index = m_builder->Index();
    done.blobs = m_builder->Blobs();
    if (m_filter_bits > 0) done.section.filter = BuildFilter(m_builder->Hashes(), m_filter_bits);
    m_pages += info.pages;
    m_builder.reset();
    m_done.push_back(std::move(done));
}

std::shared_ptr<const Table> TableWriter::Finish()
{
    EndSection();
    // Behind the pages: every section's blobs, then the page indexes, then the filters, then the footer.
    std::vector<std::byte> tail;
    const uint64_t start{m_pages * m_params.page_size};
    for (Done& done : m_done) {
        SectionInfo& info{done.section.info};
        info.blob_offset = start + tail.size();
        info.blob_size = done.blobs.size();
        tail.insert(tail.end(), done.blobs.begin(), done.blobs.end());
        done.blobs = {};
    }
    for (Done& done : m_done) {
        SectionInfo& info{done.section.info};
        info.index_offset = start + tail.size();
        info.index_crc = IndexChecksum(done.section.index, info.partition, m_number);
        tail.insert(tail.end(), done.section.index.begin(), done.section.index.end());
    }
    Footer footer;
    footer.file_number = m_number;
    footer.page_size = m_params.page_size;
    std::vector<TableSection> sections;
    sections.reserve(m_done.size());
    for (Done& done : m_done) {
        SectionInfo& info{done.section.info};
        info.filter_offset = start + tail.size();
        info.filter_size = done.section.filter.size();
        info.filter_crc = FilterChecksum(done.section.filter, info.partition, m_number);
        tail.insert(tail.end(), done.section.filter.begin(), done.section.filter.end());
        footer.sections.push_back(info);
        sections.push_back(std::move(done.section));
    }
    const std::vector<std::byte> end{EncodeFooter(footer)};
    tail.insert(tail.end(), end.begin(), end.end());
    m_file->Append(tail);
    m_file->Sync();
    m_file.reset();
    return std::make_shared<const Table>(m_number, m_name, m_params, m_files.Open(m_name), start + tail.size(), std::move(sections));
}
} // namespace coinsdb
