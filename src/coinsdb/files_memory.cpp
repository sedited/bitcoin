// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/files_memory.h>

#include <tinyformat.h>

#include <algorithm>
#include <cstring>

namespace coinsdb {
class MemoryFiles::Reader final : public ReadFile
{
    const MemoryFiles& m_files;
    const std::shared_ptr<Node> m_node;

public:
    Reader(const MemoryFiles& files, std::shared_ptr<Node> node) : m_files{files}, m_node{std::move(node)} {}

    void Read(uint64_t offset, std::span<std::byte> out) const override EXCLUSIVE_LOCKS_REQUIRED(!m_files.m_mutex)
    {
        LOCK(m_files.m_mutex);
        ++m_files.m_counters.reads;
        m_files.m_counters.read_bytes += out.size();
        if (offset > m_node->data.size() || out.size() > m_node->data.size() - offset) {
            throw FileError{strprintf("read of %u bytes at %u over the end of a file of %u", out.size(), offset, m_node->data.size())};
        }
        if (!out.empty()) std::memcpy(out.data(), m_node->data.data() + offset, out.size());
    }

    uint64_t Size() const override EXCLUSIVE_LOCKS_REQUIRED(!m_files.m_mutex)
    {
        LOCK(m_files.m_mutex);
        return m_node->data.size();
    }
};

class MemoryFiles::Appender final : public AppendFile
{
    MemoryFiles& m_files;
    const std::shared_ptr<Node> m_node;

public:
    Appender(MemoryFiles& files, std::shared_ptr<Node> node) : m_files{files}, m_node{std::move(node)} {}

    void Append(std::span<const std::byte> bytes) override EXCLUSIVE_LOCKS_REQUIRED(!m_files.m_mutex)
    {
        LOCK(m_files.m_mutex);
        if (!m_files.m_power_cut && m_files.m_cut_in == 0) {
            // The power goes in the middle of this write.
            m_files.m_torn = m_node;
            m_files.m_torn_from = m_node->data.size();
            m_files.m_torn_bytes.assign(bytes.begin(), bytes.end());
        }
        m_files.Operation();
        ++m_files.m_counters.appends;
        m_files.m_counters.appended_bytes += bytes.size();
        m_node->data.insert(m_node->data.end(), bytes.begin(), bytes.end());
    }

    void Sync() override EXCLUSIVE_LOCKS_REQUIRED(!m_files.m_mutex)
    {
        LOCK(m_files.m_mutex);
        m_files.Operation();
        ++m_files.m_counters.syncs;
        m_node->synced = m_node->data;
    }
};

void MemoryFiles::Operation()
{
    AssertLockHeld(m_mutex);
    if (m_cut_in) {
        if (*m_cut_in == 0) {
            m_cut_in.reset();
            m_power_cut = true;
        } else {
            --*m_cut_in;
        }
    }
    if (m_power_cut) throw PowerCut{};
}

std::unique_ptr<AppendFile> MemoryFiles::Create(const std::string& name)
{
    LOCK(m_mutex);
    Operation();
    ++m_counters.creates;
    std::shared_ptr<Node>& node{m_files[name]};
    // A file of this name stays the file it was, emptied: what was synced of it is what a power cut leaves.
    if (node) node->data.clear(); else node = std::make_shared<Node>();
    return std::make_unique<Appender>(*this, node);
}

std::unique_ptr<ReadFile> MemoryFiles::Open(const std::string& name)
{
    LOCK(m_mutex);
    if (m_power_cut) throw PowerCut{};
    const auto it{m_files.find(name)};
    if (it == m_files.end()) throw FileError{strprintf("no file %s", name)};
    return std::make_unique<Reader>(*this, it->second);
}

void MemoryFiles::SyncDirectory()
{
    LOCK(m_mutex);
    Operation();
    ++m_counters.directory_syncs;
    m_synced_files = m_files;
}

void MemoryFiles::Remove(const std::string& name)
{
    LOCK(m_mutex);
    if (!m_files.contains(name)) throw FileError{strprintf("no file %s to remove", name)};
    Operation();
    ++m_counters.removes;
    m_files.erase(name);
}

std::vector<std::string> MemoryFiles::List()
{
    LOCK(m_mutex);
    if (m_power_cut) throw PowerCut{};
    std::vector<std::string> names;
    names.reserve(m_files.size());
    for (const auto& [name, node] : m_files) names.push_back(name);
    return names;
}

MemoryFiles::Counters MemoryFiles::GetCounters() const
{
    LOCK(m_mutex);
    return m_counters;
}

uint64_t MemoryFiles::TotalSize() const
{
    LOCK(m_mutex);
    uint64_t size{0};
    for (const auto& [name, node] : m_files) size += node->data.size();
    return size;
}

void MemoryFiles::CutPowerAt(uint64_t operations)
{
    LOCK(m_mutex);
    m_cut_in = operations;
}

bool MemoryFiles::PowerIsCut() const
{
    LOCK(m_mutex);
    return m_power_cut;
}

void MemoryFiles::Restart(Loss loss, uint32_t torn_sixteenths)
{
    LOCK(m_mutex);
    switch (loss) {
    case Loss::Nothing:
        break;
    case Loss::Unsynced:
        m_files = m_synced_files;
        for (auto& [name, node] : m_files) node->data = node->synced;
        break;
    case Loss::Torn:
        if (m_torn) {
            // The head of the write, then up to a quarter of it of something else.
            std::vector<std::byte>& data{m_torn->data};
            data.resize(m_torn_from);
            const size_t size{m_torn_bytes.size()};
            const size_t written{size * std::min<size_t>(torn_sixteenths, 16) / 16};
            data.insert(data.end(), m_torn_bytes.begin(), m_torn_bytes.begin() + written);
            for (size_t i{written}; i < std::min(size, written + size / 4); ++i) data.push_back(~m_torn_bytes[i]);
        }
        break;
    }
    // What is there now is what the disk holds.
    for (auto& [name, node] : m_files) node->synced = node->data;
    m_synced_files = m_files;
    m_torn.reset();
    m_torn_bytes.clear();
    m_cut_in.reset();
    m_power_cut = false;
}

void MemoryFiles::Damage(const std::string& name, uint64_t offset)
{
    LOCK(m_mutex);
    const auto it{m_files.find(name)};
    if (it == m_files.end() || offset >= it->second->data.size()) throw FileError{strprintf("no byte %u in file %s", offset, name)};
    it->second->data[offset] ^= std::byte{0x40};
}
} // namespace coinsdb
