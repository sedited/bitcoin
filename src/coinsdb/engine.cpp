// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/engine.h>

#include <coinsdb/machines.h>
#include <crypto/common.h>
#include <random.h>
#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>
#include <bit>
#include <cstring>
#include <set>
#include <string>
#include <string_view>

namespace coinsdb {
namespace {
//! Take one step of a machine: the table is asked first, and the state moves once the step is done.
template <typename State, typename Event, size_t N, typename Action>
void Step(const util::TransitionTable<State, Event, N>& table, State& state, Event event, Action&& action)
{
    const auto next{table.Next(state, event)};
    Assert(next);
    action();
    state = *next;
}

//! Whether a name is one the database gives a file of coins. Nothing else in the directory is the
//! database's to remove.
bool IsCoinsFile(std::string_view name)
{
    const auto number{[](std::string_view digits, size_t least) {
        return digits.size() >= least && std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; });
    }};
    if (name.starts_with("delta.")) return number(name.substr(6), 12);
    if (name.starts_with("base.")) return name.size() > 8 && number(name.substr(5, 2), 2) && name[7] == '.' && number(name.substr(8), 12);
    return false;
}

std::string FileName(const FileEntry& file) { return file.base ? BaseFileName(file.partition, file.number) : DeltaFileName(file.number); }

//! A superblock is the database once this returns.
void WriteSlot(Files& files, int slot, const Superblock& superblock)
{
    const std::vector<std::byte> bytes{EncodeSuperblock(superblock)};
    const auto file{files.Create(SuperblockName(slot))};
    file->Append(bytes);
    file->Sync();
}

std::optional<Superblock> ReadSlot(Files& files, int slot)
{
    const auto file{files.Open(SuperblockName(slot))};
    std::vector<std::byte> bytes(file->Size());
    file->Read(0, bytes);
    return DecodeSuperblock(bytes);
}

uint64_t LiveSections(const Table& table)
{
    uint64_t live{0};
    for (const TableSection& section : table.Sections()) live |= uint64_t{1} << section.info.partition;
    return live;
}
} // namespace

Engine::Start Engine::Recover(Files& files, const Options& options)
{
    RecoverState state{RecoverState::Start};
    const std::vector<std::string> names{files.List()};
    const auto there{[&](const std::string& name) { return std::ranges::find(names, name) != names.end(); }};
    //! A slot gets its file here, so that no superblock written later is the first write of a name.
    const auto make_slot{[&](int slot) {
        files.Create(SuperblockName(slot))->Sync();
        files.SyncDirectory();
    }};

    std::array<std::optional<Superblock>, 2> slots;
    Step(RECOVER_TABLE, state, RecoverStep::ReadSlots, [&] {
        for (const int slot : {0, 1}) {
            if (there(SuperblockName(slot))) slots[slot] = ReadSlot(files, slot);
        }
    });

    Start start;
    if (!slots[0] && !slots[1]) {
        if (std::ranges::any_of(names, IsCoinsFile)) throw Corruption{"coins database: there are files of coins and no superblock that holds"};
        Step(RECOVER_TABLE, state, RecoverStep::Create, [&] {
            Assert(ValidPageSize(options.page_size));
            Superblock& created{slots[0].emplace()};
            created.generation = 1;
            created.page_size = options.page_size;
            FastRandomContext rng;
            created.salt = options.salt ? *options.salt : Salt{rng.rand64(), rng.rand64()};
            if (options.obfuscation) {
                created.obfuscation = *options.obfuscation;
            } else {
                const uint64_t key{rng.rand64()};
                std::memcpy(created.obfuscation.data(), &key, created.obfuscation.size());
            }
            WriteSlot(files, 0, created);
            make_slot(1);
        });
    } else {
        Step(RECOVER_TABLE, state, RecoverStep::Choose, [&] {
            start.slot = !slots[1] || (slots[0] && slots[0]->generation > slots[1]->generation) ? 0 : 1;
            for (const int slot : {0, 1}) {
                if (!there(SuperblockName(slot))) make_slot(slot);
            }
        });
    }
    start.superblock = *slots[start.slot];
    const Superblock& superblock{start.superblock};
    if (superblock.version != FORMAT_VERSION || superblock.partitions != PARTITIONS || !ValidPageSize(superblock.page_size)) {
        throw Corruption{strprintf("coins database: version %u with %u partitions and pages of %u bytes is not a format this software reads",
                                   superblock.version, superblock.partitions, superblock.page_size)};
    }

    Step(RECOVER_TABLE, state, RecoverStep::OpenFiles, [&] {
        const DatabaseParams params{.page_size = superblock.page_size, .salt = superblock.salt, .obfuscation = Obfuscation{superblock.obfuscation}};
        //! The partitions that have a section in the files so far.
        uint64_t seen{0};
        for (const FileEntry& file : superblock.files) {
            if (file.base && file.partition >= PARTITIONS) throw Corruption{"coins database: a base file of no partition"};
            const std::string name{FileName(file)};
            if (!there(name)) throw Corruption{strprintf("coins database: file %s is missing", name)};
            Entry entry{.table = Table::Open(files, name, file.number, params),
                        .base = file.base,
                        .live = file.base ? uint64_t{1} << file.partition : file.live,
                        .listed = true};
            if (file.number >= superblock.next_file || entry.live == 0 || (entry.live & ~LiveSections(*entry.table)) != 0 ||
                (file.base && (seen & entry.live) != 0)) {
                throw Corruption{strprintf("coins database: file %s is not what the superblock says of it", name)};
            }
            seen |= entry.live;
            start.entries.push_back(std::move(entry));
        }
    });

    Step(RECOVER_TABLE, state, RecoverStep::Clean, [&] {
        std::set<std::string> listed;
        for (const FileEntry& file : superblock.files) listed.insert(FileName(file));
        for (const std::string& name : names) {
            if (IsCoinsFile(name) && !listed.contains(name)) files.Remove(name);
        }
    });
    Assert(state == RecoverState::Open);
    return start;
}

Engine::Engine(Files& files, const Options& options) : Engine{files, options, Recover(files, options)} {}

Engine::Engine(Files& files, const Options& options, Start&& start)
    : m_files{files},
      m_options{options},
      m_params{.page_size = start.superblock.page_size, .salt = start.superblock.salt, .obfuscation = Obfuscation{start.superblock.obfuscation}},
      m_hasher{m_params.salt},
      m_slot{start.slot},
      m_entries{std::move(start.entries)},
      m_next_file{start.superblock.next_file},
      m_durable{std::move(start.superblock)}
{
    LOCK(m_mutex);
    ReplaceSet();
}

Engine::~Engine() = default;

std::shared_ptr<const FileSet> Engine::Set() const
{
    LOCK(m_set_mutex);
    return m_set;
}

bool Engine::Get(const FileSet& set, const Key& key, std::vector<std::byte>& value) const
{
    const uint32_t partition{m_hasher.Partition(key.txid)};
    Touched touched;
    const bool found{Lookup(set.stacks[partition], m_hasher, key, value, touched)};
    LookupCounters& counters{m_lookups[partition]};
    const auto count{[](std::atomic<uint64_t>& counter, uint64_t n) {
        if (n) counter.fetch_add(n, std::memory_order_relaxed);
    }};
    count(counters.lookups, 1);
    count(counters.found, found);
    count(counters.pages, touched.pages);
    count(counters.filters, touched.filters);
    count(counters.filter_passes, touched.filter_passes);
    count(counters.blobs, touched.blobs);
    return found;
}

uint256 Engine::BestBlock() const
{
    LOCK(m_mutex);
    return m_durable.best_block;
}

std::vector<uint256> Engine::HeadBlocks() const
{
    LOCK(m_mutex);
    return m_durable.heads;
}

void Engine::ReplaceSet()
{
    AssertLockHeld(m_mutex);
    auto set{std::make_shared<FileSet>()};
    set->best_block = m_durable.best_block;
    set->heads = m_durable.heads;
    for (auto entry{m_entries.rbegin()}; entry != m_entries.rend(); ++entry) {
        for (const TableSection& section : entry->table->Sections()) {
            if (entry->live >> section.info.partition & 1) set->stacks[section.info.partition].push_back({entry->table, &section});
        }
    }
    std::shared_ptr<const FileSet> replaced{std::move(set)};
    LOCK(m_set_mutex);
    m_set.swap(replaced);
}

std::shared_ptr<const Table> Engine::WriteDelta(std::span<const Change> changes, Bytes values)
{
    Assert(!changes.empty() && changes.size() <= std::numeric_limits<uint32_t>::max());
    const uint64_t number{WITH_LOCK(m_mutex, return m_next_file++)};

    // The order of the file: the partition, then the key. The partition and the head of the
    // transaction id decide nearly every comparison, and they lie side by side here.
    struct Slot {
        uint64_t rank;
        uint32_t index;
    };
    std::vector<Slot> order(changes.size());
    for (uint32_t i{0}; i < order.size(); ++i) {
        const uint256& txid{changes[i].key.txid};
        order[i] = {uint64_t{m_hasher.Partition(txid)} << 58 | ReadBE64(txid.data()) >> 6, i};
    }
    std::sort(order.begin(), order.end(), [&](const Slot& a, const Slot& b) {
        if (a.rank != b.rank) return a.rank < b.rank;
        if (const int c{Compare(changes[a.index].key, changes[b.index].key)}) return c < 0;
        return a.index < b.index;
    });

    TableWriter writer{m_files, DeltaFileName(number), number, m_params, m_options.filter_bits};
    std::optional<uint32_t> section;
    for (size_t i{0}; i < order.size(); ++i) {
        const Change& change{changes[order[i].index]};
        // Of a key the call changes twice, the later change is the one.
        if (i + 1 < order.size() && changes[order[i + 1].index].key == change.key) continue;
        const uint32_t partition{uint32_t(order[i].rank >> 58)};
        if (section != partition) {
            writer.StartSection(partition);
            section = partition;
        }
        if (change.size == Change::ERASED) {
            writer.AddErased(change.key);
        } else {
            Assert(change.offset <= values.size() && change.size <= values.size() - change.offset);
            writer.Add(change.key, values.subspan(change.offset, change.size));
        }
    }
    const uint64_t records{writer.Records()};
    auto table{writer.Finish()};
    LOCK(m_mutex);
    ++m_write_calls;
    m_records_written += records;
    m_bytes_written += table->Size();
    return table;
}

void Engine::Publish(const std::shared_ptr<const Table>& own, const std::optional<Heads>& heads)
{
    LOCK(m_publish_mutex);
    PublishState state{PublishState::Open};
    Superblock next;
    //! The files this superblock is the first to list.
    std::vector<const Table*> listing;
    {
        LOCK(m_mutex);
        if (own) {
            m_entries.push_back({.table = own, .base = false, .live = LiveSections(*own), .listed = false});
            ReplaceSet();
        }
        next = m_durable;
        if (heads) {
            next.best_block = heads->best_block;
            next.heads = heads->heads;
        }
        next.files.clear();
        for (const Entry& entry : m_entries) {
            if (!entry.listed) {
                // A file a run wrote waits for the end of its run.
                if (own && entry.table != own) continue;
                listing.push_back(entry.table.get());
            }
            next.files.push_back({.number = entry.table->Number(),
                                  .base = entry.base,
                                  .partition = entry.base ? uint32_t(std::countr_zero(entry.live)) : 0,
                                  .live = entry.base ? 0 : entry.live});
        }
        // Nothing to say that the superblock on disk does not say.
        if (listing.empty() && next.best_block == m_durable.best_block && next.heads == m_durable.heads) return;
        ++next.generation;
        next.next_file = m_next_file;
    }
    Step(PUBLISH_TABLE, state, PublishStep::SyncFiles, [&] { m_files.SyncDirectory(); });
    const int slot{1 - m_slot};
    Step(PUBLISH_TABLE, state, PublishStep::WriteSuperblock, [&] { WriteSlot(m_files, slot, next); });
    Assert(state == PublishState::Listed);
    LOCK(m_mutex);
    for (Entry& entry : m_entries) {
        if (std::ranges::find(listing, entry.table.get()) != listing.end()) entry.listed = true;
    }
    m_durable = std::move(next);
    m_slot = slot;
    ++m_publishes;
    ReplaceSet();
}

void Engine::WriteRun(std::span<const Change> changes, Bytes values, const uint256& new_head, const uint256& old_head, bool final)
{
    if (!changes.empty()) {
        auto table{WriteDelta(changes, values)};
        LOCK(m_mutex);
        m_entries.push_back({.table = std::move(table), .base = false, .live = 0, .listed = false});
        m_entries.back().live = LiveSections(*m_entries.back().table);
        ReplaceSet();
    }
    if (!final && !changes.empty()) return;
    Publish(nullptr, final ? Heads{.best_block = new_head, .heads = {}} : Heads{.best_block = {}, .heads = {new_head, old_head}});
}

void Engine::WriteCoins(std::span<const Change> changes, Bytes values)
{
    if (changes.empty()) return;
    Publish(WriteDelta(changes, values), std::nullopt);
}

Stats Engine::GetStats() const
{
    Stats stats;
    for (const LookupCounters& counters : m_lookups) {
        stats.lookups += counters.lookups.load(std::memory_order_relaxed);
        stats.found += counters.found.load(std::memory_order_relaxed);
        stats.pages_read += counters.pages.load(std::memory_order_relaxed);
        stats.filters_asked += counters.filters.load(std::memory_order_relaxed);
        stats.filter_passes += counters.filter_passes.load(std::memory_order_relaxed);
        stats.blobs_read += counters.blobs.load(std::memory_order_relaxed);
    }
    LOCK(m_mutex);
    stats.write_calls = m_write_calls;
    stats.records_written = m_records_written;
    stats.bytes_written = m_bytes_written;
    stats.publishes = m_publishes;
    stats.generation = m_durable.generation;
    for (const Entry& entry : m_entries) {
        ++(entry.base ? stats.base_files : stats.delta_files);
        (entry.base ? stats.base_bytes : stats.delta_bytes) += entry.table->Size();
        stats.unlisted_files += !entry.listed;
        for (const TableSection& section : entry.table->Sections()) stats.memory += section.index.size() + section.filter.size();
    }
    return stats;
}
} // namespace coinsdb
