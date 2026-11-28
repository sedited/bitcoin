// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/set.h>

#include <algorithm>
#include <optional>

namespace coinsdb {
bool Lookup(const Stack& stack, const Hasher& hasher, const Key& key, std::vector<std::byte>& value, Touched& touched)
{
    std::optional<uint64_t> hash;
    const auto filter_hash{[&] {
        if (!hash) hash = hasher.Filter(key);
        return *hash;
    }};
    for (const SectionRef& ref : stack) {
        switch (ref.table->Get(*ref.section, key, filter_hash, value, touched)) {
        case Answer::None: break;
        case Answer::Erased: return false;
        case Answer::Value: return true;
        }
    }
    return false;
}

StackMerge::StackMerge(std::span<const SectionRef> newest_first)
{
    m_sources.reserve(newest_first.size());
    for (const SectionRef& ref : newest_first) {
        m_sources.push_back({.cursor = std::make_unique<SectionCursor>(*ref.table, *ref.section), .record = {}});
    }
}

bool StackMerge::Next(Record& record)
{
    Source* least{nullptr};
    for (Source& source : m_sources) {
        if (source.spent) {
            source.valid = source.cursor->Next(source.record);
            source.spent = false;
        }
        if (!source.valid) continue;
        // Of equal keys the first met stays: it is the newer.
        if (!least || source.record.key < least->record.key) least = &source;
    }
    if (!least) return false;
    for (Source& source : m_sources) {
        if (source.valid && source.record.key == least->record.key) source.spent = true;
    }
    record = least->record;
    return true;
}

SetCursor::SetCursor(std::shared_ptr<const FileSet> set) : m_set{std::move(set)} {}

bool SetCursor::Advance(uint32_t partition)
{
    Head& head{m_heads[partition]};
    while (head.merge.Next(head.record)) {
        if (head.record.kind != Kind::Erased) return true;
    }
    return false;
}

bool SetCursor::Next(Key& key, Bytes& value)
{
    const auto later{[&](uint32_t a, uint32_t b) { return m_heads[b].record.key < m_heads[a].record.key; }};
    const auto found{[&](uint32_t partition) {
        m_last = partition;
        key = m_heads[partition].record.key;
        value = m_heads[partition].record.value;
        return true;
    }};
    if (!m_started) {
        m_started = true;
        m_heads.reserve(PARTITIONS);
        for (const Stack& stack : m_set->stacks) m_heads.push_back({.merge = StackMerge{stack}, .record = {}});
        for (uint32_t partition{0}; partition < PARTITIONS; ++partition) {
            if (Advance(partition)) m_heap.push_back(partition);
        }
        std::ranges::make_heap(m_heap, later);
    } else if (m_last) {
        const uint32_t last{*m_last};
        m_last.reset();
        // The outputs of a transaction follow each other in its partition, and no other has them.
        const uint256 txid{m_heads[last].record.key.txid};
        if (Advance(last)) {
            if (m_heads[last].record.key.txid == txid) return found(last);
            m_heap.push_back(last);
            std::ranges::push_heap(m_heap, later);
        }
    }
    if (m_heap.empty()) return false;
    std::ranges::pop_heap(m_heap, later);
    const uint32_t least{m_heap.back()};
    m_heap.pop_back();
    return found(least);
}
} // namespace coinsdb
