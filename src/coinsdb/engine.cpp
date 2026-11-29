// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/engine.h>

#include <coinsdb/machines.h>
#include <crypto/common.h>
#include <random.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/time.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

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

//! Runs something at the end of a scope, however the scope ends.
template <typename F>
struct AtExit {
    F at_exit;
    ~AtExit() { at_exit(); }
};
template <typename F>
AtExit(F) -> AtExit<F>;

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
} // namespace

bool IsDatabaseFile(const std::string& name) { return IsCoinsFile(name) || name == SuperblockName(0) || name == SuperblockName(1); }

namespace {

//! How a superblock lists a file.
FileEntry ListFile(uint64_t number, bool base, uint64_t live)
{
    return {.number = number, .base = base, .partition = base ? uint32_t(std::countr_zero(live)) : 0, .live = base ? 0 : live};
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
        //! What only the superblock of the other slot lists.
        std::set<std::string> before;
        if (const auto& other{slots[1 - start.slot]}) {
            for (const FileEntry& file : other->files) {
                if (!listed.contains(FileName(file))) before.insert(FileName(file));
            }
        }
        for (const std::string& name : names) {
            if (!IsCoinsFile(name) || listed.contains(name)) continue;
            if (before.contains(name)) {
                start.retired.push_back({.name = name, .table = nullptr, .generation = superblock.generation});
            } else {
                files.Remove(name);
            }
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
      m_durable{std::move(start.superblock)},
      m_retired{std::move(start.retired)},
      m_link{std::make_shared<Link>()}
{
    Assert(m_options.tier_width >= 2 && m_options.merge_tasks >= 1);
    m_link->Open(this);
    LOCK(m_mutex);
    ReplaceSet();
}

Engine::~Engine()
{
    m_closing = true;
    m_link->Close();
}

size_t Engine::ReaderSlotOfThread()
{
    static std::atomic<size_t> next{0};
    thread_local const size_t slot{next.fetch_add(1, std::memory_order_relaxed) % READER_SLOTS};
    return slot;
}

std::shared_ptr<const FileSet> Engine::Set() const
{
    ReaderSlot& slot{m_readers[ReaderSlotOfThread()]};
    LOCK(slot.mutex);
    return slot.set;
}

bool Engine::Get(const FileSet& set, const Key& key, std::vector<std::byte>& value) const
{
    const uint32_t partition{m_hasher.Partition(key.txid)};
    Touched touched;
    const bool found{Lookup(set.stacks[partition], m_hasher, key, value, touched)};
    LookupCounters& counters{m_readers[ReaderSlotOfThread()].counters};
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
        if (!entry->listed) set->open_run = true;
        for (const TableSection& section : entry->table->Sections()) {
            if (entry->live >> section.info.partition & 1) set->stacks[section.info.partition].push_back({entry->table, &section});
        }
    }
    const std::shared_ptr<const FileSet> made{std::move(set)};
    for (ReaderSlot& slot : m_readers) {
        // The set a slot had goes when its last holder does, outside the slot's mutex.
        const auto holder{std::make_shared<SetHolder>(made)};
        std::shared_ptr<const FileSet> replaced{holder, made.get()};
        LOCK(slot.mutex);
        slot.set.swap(replaced);
    }
}

std::shared_ptr<const Table> Engine::WriteDelta(std::span<const Change> changes, Bytes values)
{
    Assert(!changes.empty() && changes.size() <= std::numeric_limits<uint32_t>::max());
    const uint64_t number{WITH_LOCK(m_mutex, return m_next_file++)};

    // The order of the file: the partition, then the key. The changes lie where the caller made
    // them, and to go to them is what costs here. The sort does not: the partition, the head of
    // the transaction id and the output index lie side by side.
    struct Slot {
        uint64_t rank;
        uint32_t n;
        uint32_t index;
    };
    std::vector<Slot> order(changes.size());
    for (uint32_t i{0}; i < order.size(); ++i) {
        const Key& key{changes[i].key};
        order[i] = {uint64_t{m_hasher.Partition(key.txid)} << 58 | ReadBE64(key.txid.data()) >> 6, key.n, i};
    }
    std::sort(order.begin(), order.end(), [](const Slot& a, const Slot& b) {
        if (a.rank != b.rank) return a.rank < b.rank;
        if (a.n != b.n) return a.n < b.n;
        return a.index < b.index;
    });

    TableWriter writer{m_files, DeltaFileName(number), number, m_params, m_options.filter_bits};
    std::optional<uint32_t> section;
    // The changes are fetched a block at a time, and then their values, before the block is
    // written: these fetches do not wait for one another, as those of one record after the other
    // would. A block ends where the head of the transaction id changes.
    struct Fetched {
        uint64_t rank;
        Change change;
    };
    constexpr size_t BLOCK{64};
    std::vector<Fetched> block;
    std::vector<std::byte> block_values;
    for (size_t at{0}; at < order.size();) {
        size_t end{std::min(at + BLOCK, order.size())};
        while (end < order.size() && order[end].rank == order[end - 1].rank) ++end;
        block.clear();
        for (; at < end; ++at) block.push_back({order[at].rank, changes[order[at].index]});
        // Slots of one rank are the outputs of one transaction, and in their order then. Only
        // where two transaction ids share their head are they not, and the keys give the order.
        bool ordered{true};
        for (size_t k{1}; k < block.size(); ++k) {
            ordered &= block[k - 1].rank != block[k].rank || block[k - 1].change.key.txid == block[k].change.key.txid;
        }
        if (!ordered) {
            std::stable_sort(block.begin(), block.end(), [](const Fetched& a, const Fetched& b) {
                if (a.rank != b.rank) return a.rank < b.rank;
                return Compare(a.change.key, b.change.key) < 0;
            });
        }
        block_values.clear();
        for (Fetched& fetched : block) {
            Change& change{fetched.change};
            if (change.size == Change::ERASED) continue;
            Assert(change.offset <= values.size() && change.size <= values.size() - change.offset);
            const Bytes value{values.subspan(change.offset, change.size)};
            change.offset = block_values.size();
            block_values.insert(block_values.end(), value.begin(), value.end());
        }
        for (size_t k{0}; k < block.size(); ++k) {
            const Change& change{block[k].change};
            // Of a key the call changes twice, the later change is the one.
            if (k + 1 < block.size() && block[k + 1].change.key == change.key) continue;
            const uint32_t partition{uint32_t(block[k].rank >> 58)};
            if (section != partition) {
                writer.StartSection(partition);
                section = partition;
            }
            if (change.size == Change::ERASED) {
                writer.AddErased(change.key);
            } else {
                writer.Add(change.key, Bytes{block_values}.subspan(change.offset, change.size));
            }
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
            next.files.push_back(ListFile(entry.table->Number(), entry.base, entry.live));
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

uint64_t Engine::ListedDeltaBytes() const
{
    AssertLockHeld(m_mutex);
    uint64_t bytes{0};
    for (const Entry& entry : m_entries) {
        if (entry.base || !entry.listed) continue;
        for (const TableSection& section : entry.table->Sections()) {
            if (entry.live >> section.info.partition & 1) bytes += entry.table->SectionSize(section);
        }
    }
    return bytes;
}

bool Engine::OverCap() const
{
    AssertLockHeld(m_mutex);
    uint64_t bases{0};
    for (const Entry& entry : m_entries) {
        if (!entry.base) continue;
        for (const TableSection& section : entry.table->Sections()) {
            if (entry.live >> section.info.partition & 1) bases += entry.table->SectionSize(section);
        }
    }
    return ListedDeltaBytes() > std::max(m_options.delta_cap, bases / 100 * m_options.cap_percent);
}

void Engine::WaitForMerges()
{
    WAIT_LOCK(m_mutex, lock);
    // Tasks that are at the runner will bring the listed deltas down, or end having found that
    // nothing can: what is left then lies behind the files of a run in flight.
    const auto go{[&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_merge_error || m_tasks == 0 || !OverCap(); }};
    if (!go()) {
        const auto start{SteadyClock::now()};
        ++m_waits;
        m_merge_cv.wait(lock, go);
        m_waited_micros += std::chrono::duration_cast<std::chrono::microseconds>(SteadyClock::now() - start).count();
    }
    if (m_merge_error) throw FileError{strprintf("coins database: a merge failed: %s", *m_merge_error)};
}

std::optional<Engine::MergePlan> Engine::PickMerge()
{
    AssertLockHeld(m_mutex);
    //! A live section in the stack of its partition.
    struct Part {
        size_t entry;
        uint64_t bytes;
        bool listed;
        bool base;
    };
    const std::vector<Entry>& entries{m_entries};
    const uint64_t merging{m_merging};
    //! The oldest first.
    std::array<std::vector<Part>, PARTITIONS> stacks;
    size_t deltas{0};
    //! The oldest delta file a superblock lists.
    std::optional<size_t> oldest;
    for (size_t i{0}; i < entries.size(); ++i) {
        const Entry& entry{entries[i]};
        if (!entry.base) {
            ++deltas;
            if (entry.listed && !oldest) oldest = i;
        }
        for (const TableSection& section : entry.table->Sections()) {
            if (!(entry.live >> section.info.partition & 1)) continue;
            const uint64_t bytes{entry.table->SectionSize(section)};
            stacks[section.info.partition].push_back({i, bytes, entry.listed, entry.base});
        }
    }
    const auto free{[&](uint32_t p) { return !(merging >> p & 1); }};
    const auto plan{[&](uint32_t p, size_t first, size_t end) {
        MergePlan merge{.partition = p, .inputs = {}, .to_base = first == 0};
        for (size_t i{first}; i < end; ++i) merge.inputs.push_back(entries[stacks[p][i].entry].table);
        return merge;
    }};
    //! The listed sections at the bottom of a stack, up to the first that a run in flight wrote:
    //! what a new base can be made of. 0 if that is nothing, or the base alone.
    const auto bottom{[&](uint32_t p) -> size_t {
        const std::vector<Part>& stack{stacks[p]};
        size_t n{0};
        while (n < stack.size() && stack[n].listed) ++n;
        return n == 1 && stack[0].base ? 0 : n;
    }};

    // What was asked for.
    for (uint32_t p{0}; p < PARTITIONS; ++p) {
        if (!(m_full >> p & 1) || !free(p)) continue;
        if (const size_t n{bottom(p)}) return plan(p, 0, n);
        m_full &= ~(uint64_t{1} << p);
    }

    // Past the ceiling the oldest delta file is to go: every partition it still has a section in
    // is merged, with all the listed neighbours of that section.
    if (deltas > m_options.file_ceiling && oldest) {
        for (uint32_t p{0}; p < PARTITIONS; ++p) {
            if (!(entries[*oldest].live >> p & 1) || !free(p)) continue;
            const std::vector<Part>& stack{stacks[p]};
            size_t at{0};
            while (stack[at].entry != *oldest) ++at;
            size_t first{at}, end{at + 1};
            while (first > 0 && stack[first - 1].listed) --first;
            while (end < stack.size() && stack[end].listed) ++end;
            // Alone between sections of a run in flight, it would only move to a file of its own.
            if (first == 0 || end - first >= 2) return plan(p, first, end);
        }
    }

    // Over the cap: the partition with the most deltas to fold into its base.
    if (OverCap()) {
        std::optional<uint32_t> most;
        uint64_t most_bytes{0};
        for (uint32_t p{0}; p < PARTITIONS; ++p) {
            if (!free(p)) continue;
            uint64_t bytes{0};
            for (size_t i{0}; i < bottom(p); ++i) bytes += stacks[p][i].base ? 0 : stacks[p][i].bytes;
            if (bytes > most_bytes) {
                most = p;
                most_bytes = bytes;
            }
        }
        if (most) return plan(*most, 0, bottom(*most));
    }

    // By sizes.
    for (uint32_t i{0}; i < PARTITIONS; ++i) {
        const uint32_t p{(m_merge_next + i) % PARTITIONS};
        if (!free(p)) continue;
        const std::vector<Part>& stack{stacks[p]};
        // The deltas above the base are a fraction of it: a new base.
        if (const size_t n{bottom(p)}; n >= 2 && stack[0].base) {
            uint64_t above{0};
            for (size_t k{1}; k < n; ++k) above += stack[k].bytes;
            if (above * 100 >= stack[0].bytes * m_options.rewrite_percent) return plan(p, 0, n);
        }
        // Delta sections that are neighbours and of similar size, from the newest down: an older
        // one belongs to them while it is no larger than those above it together. The stack is
        // then a few sections that each are larger than everything above them.
        for (size_t top{stack.size()}; top-- > 0;) {
            if (!stack[top].listed || stack[top].base) continue;
            size_t first{top};
            uint64_t sum{stack[top].bytes};
            while (first > 0 && stack[first - 1].listed && !stack[first - 1].base && stack[first - 1].bytes <= sum) {
                --first;
                sum += stack[first].bytes;
            }
            if (top + 1 - first >= m_options.tier_width) return plan(p, first, top + 1);
        }
    }
    return std::nullopt;
}

std::optional<Engine::MergePlan> Engine::PlanMerge()
{
    AssertLockHeld(m_mutex);
    std::optional<MergePlan> plan{PickMerge()};
    if (plan) {
        const uint64_t bit{uint64_t{1} << plan->partition};
        m_merging |= bit;
        m_full &= ~bit;
        m_merge_next = (plan->partition + 1) % PARTITIONS;
    }
    return plan;
}

void Engine::RunMerge(const MergePlan& plan)
{
    const uint32_t partition{plan.partition};
    const uint64_t bit{uint64_t{1} << partition};
    const AtExit release{[&]() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) {
        LOCK(m_mutex);
        m_merging &= ~bit;
        m_merge_cv.notify_all();
    }};
    const auto is_input{[&](const Entry& entry) { return std::ranges::find(plan.inputs, entry.table) != plan.inputs.end(); }};

    MergeState state{MergeState::Planned};
    //! The newest first, as a lookup goes through them.
    Stack sources;
    uint64_t bytes_read{0};
    for (auto input{plan.inputs.rbegin()}; input != plan.inputs.rend(); ++input) {
        const TableSection* section{Assert((*input)->Section(partition))};
        sources.push_back({*input, section});
        bytes_read += (*input)->SectionSize(*section);
    }

    //! Null if nothing is left of the inputs: every record was an erasure, and the output a base.
    std::shared_ptr<const Table> output;
    bool given_up{false};
    Step(MERGE_TABLE, state, MergeStep::Write, [&] {
        const uint64_t number{WITH_LOCK(m_mutex, return m_next_file++)};
        std::optional<TableWriter> writer;
        StackMerge merge{sources};
        Record record;
        for (uint64_t n{0}; merge.Next(record); ++n) {
            if ((n & 0x3ff) == 0 && m_closing) {
                given_up = true;
                return;
            }
            // Below a base there is nothing an erasure could hide.
            if (record.kind == Kind::Erased && plan.to_base) continue;
            if (!writer) {
                // A base has no filter: it is the last section asked, and nearly always holds the key.
                writer.emplace(m_files, plan.to_base ? BaseFileName(partition, number) : DeltaFileName(number), number, m_params,
                               plan.to_base ? 0 : m_options.filter_bits);
                writer->StartSection(partition);
            }
            if (record.kind == Kind::Erased) {
                writer->AddErased(record.key);
            } else {
                writer->Add(record.key, record.value);
            }
        }
        if (writer) output = writer->Finish();
    });
    if (given_up) return;

    {
        LOCK(m_publish_mutex);
        if (m_closing) return;
        Superblock next;
        {
            LOCK(m_mutex);
            next = m_durable;
            next.files.clear();
            for (const Entry& entry : m_entries) {
                const bool input{is_input(entry)};
                // The inputs are what they were when the merge was planned: listed, and live in this partition.
                Assert(!input || (entry.listed && (entry.live & bit)));
                const uint64_t live{input ? entry.live & ~bit : entry.live};
                if (entry.listed && live) next.files.push_back(ListFile(entry.table->Number(), entry.base, live));
                // The output takes the place of the newest input.
                if (output && entry.table == plan.inputs.back()) next.files.push_back(ListFile(output->Number(), plan.to_base, bit));
            }
            ++next.generation;
            next.next_file = m_next_file;
        }
        Step(MERGE_TABLE, state, MergeStep::SyncNames, [&] {
            if (output) m_files.SyncDirectory();
        });
        const int slot{1 - m_slot};
        Step(MERGE_TABLE, state, MergeStep::WriteSuperblock, [&] { WriteSlot(m_files, slot, next); });

        LOCK(m_mutex);
        std::vector<Entry> entries;
        entries.reserve(m_entries.size() + 1);
        for (Entry& entry : m_entries) {
            const bool newest{entry.table == plan.inputs.back()};
            if (is_input(entry)) entry.live &= ~bit;
            if (entry.live) {
                entries.push_back(std::move(entry));
            } else {
                m_retired.push_back({.name = entry.table->Name(), .table = std::move(entry.table), .generation = next.generation});
            }
            if (newest && output) entries.push_back({.table = output, .base = plan.to_base, .live = bit, .listed = true});
        }
        m_entries = std::move(entries);
        m_durable = std::move(next);
        m_slot = slot;
        ++m_merges;
        m_base_merges += plan.to_base;
        m_merge_bytes_read += bytes_read;
        if (output) m_merge_bytes_written += output->Size();
        ReplaceSet();
        m_merge_cv.notify_all();
    }
    Step(MERGE_TABLE, state, MergeStep::Retire, [&] { Retire(); });
    Assert(state == MergeState::Done);
}

bool Engine::Removable(const Retired& retired) const
{
    AssertLockHeld(m_mutex);
    // Both slots hold a superblock that does not list the file once one was written after the
    // first that did not. The pointer here being the only one, no reader has the file in a set,
    // and none can get it any more.
    return m_durable.generation > retired.generation && retired.table.use_count() <= 1;
}

bool Engine::HasRemovable() const
{
    AssertLockHeld(m_mutex);
    return std::ranges::any_of(m_retired, [&](const Retired& retired) EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return Removable(retired); });
}

void Engine::Retire()
{
    std::vector<Retired> gone;
    {
        LOCK(m_mutex);
        std::vector<Retired> stay;
        for (Retired& retired : m_retired) {
            const bool removable{Removable(retired)};
            (removable ? gone : stay).push_back(std::move(retired));
        }
        m_retired = std::move(stay);
    }
    if (gone.empty()) return;
    for (Retired& retired : gone) {
        Step(RETIRE_TABLE, retired.state, RetireStep::Release, [&] { retired.table.reset(); });
        Step(RETIRE_TABLE, retired.state, RetireStep::Remove, [&] { m_files.Remove(retired.name); });
    }
    LOCK(m_mutex);
    m_files_removed += gone.size();
}

bool Engine::MergeOne()
{
    const std::optional<MergePlan> plan{WITH_LOCK(m_mutex, return PlanMerge())};
    if (plan) {
        RunMerge(*plan);
    } else {
        Retire();
    }
    return plan.has_value();
}

void Engine::RequestFullMerge()
{
    WITH_LOCK(m_mutex, m_full = ~uint64_t{0});
    Schedule();
}

void Engine::Schedule()
{
    if (!m_options.runner) return;
    while (true) {
        {
            LOCK(m_mutex);
            if (m_closing || m_merge_error || m_tasks >= m_options.merge_tasks || (!PickMerge() && !HasRemovable())) return;
            ++m_tasks;
        }
        m_options.runner->Run([link = m_link] {
            Engine* const engine{link->Enter()};
            if (!engine) return;
            const AtExit leave{[&] { link->Leave(); }};
            engine->Work();
        });
    }
}

void Engine::Work()
{
    //! Whether this task is still one of m_tasks.
    bool counted{true};
    const AtExit leave{[&]() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) {
        if (!counted) return;
        LOCK(m_mutex);
        --m_tasks;
        m_merge_cv.notify_all();
    }};
    try {
        while (true) {
            std::optional<MergePlan> plan;
            {
                LOCK(m_mutex);
                if (!m_closing && !m_merge_error) plan = PlanMerge();
            }
            if (plan) {
                RunMerge(*plan);
                // Another partition may be due as well, for another task.
                Schedule();
                continue;
            }
            if (!m_closing) Retire();
            LOCK(m_mutex);
            // Found and counted under one lock: a write call that brings work after this hands out a task for it.
            if (m_closing || m_merge_error || (!PickMerge() && !HasRemovable())) {
                --m_tasks;
                counted = false;
                m_merge_cv.notify_all();
                return;
            }
        }
    } catch (const std::runtime_error& e) {
        LOCK(m_mutex);
        if (!m_merge_error) m_merge_error = e.what();
    }
}

void Engine::WriteRun(std::span<const Change> changes, Bytes values, const uint256& new_head, const uint256& old_head, bool final)
{
    if (!changes.empty()) {
        WaitForMerges();
        auto table{WriteDelta(changes, values)};
        LOCK(m_mutex);
        m_entries.push_back({.table = std::move(table), .base = false, .live = 0, .listed = false});
        m_entries.back().live = LiveSections(*m_entries.back().table);
        ReplaceSet();
    }
    if (!final && !changes.empty()) return;
    Publish(nullptr, final ? Heads{.best_block = new_head, .heads = {}} : Heads{.best_block = {}, .heads = {new_head, old_head}});
    Schedule();
}

void Engine::WriteCoins(std::span<const Change> changes, Bytes values)
{
    if (changes.empty()) return;
    WaitForMerges();
    Publish(WriteDelta(changes, values), std::nullopt);
    Schedule();
}

Stats Engine::GetStats() const
{
    Stats stats;
    for (const ReaderSlot& slot : m_readers) {
        const LookupCounters& counters{slot.counters};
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
    stats.listed_delta_bytes = ListedDeltaBytes();
    stats.merges = m_merges;
    stats.base_merges = m_base_merges;
    stats.merge_bytes_read = m_merge_bytes_read;
    stats.merge_bytes_written = m_merge_bytes_written;
    stats.retired_files = m_retired.size();
    stats.files_removed = m_files_removed;
    stats.waits = m_waits;
    stats.waited_micros = m_waited_micros;
    for (const Entry& entry : m_entries) {
        ++(entry.base ? stats.base_files : stats.delta_files);
        (entry.base ? stats.base_bytes : stats.delta_bytes) += entry.table->Size();
        stats.unlisted_files += !entry.listed;
        for (const TableSection& section : entry.table->Sections()) stats.memory += section.index.size() + section.filter.size();
    }
    return stats;
}
} // namespace coinsdb
