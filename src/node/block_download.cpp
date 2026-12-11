// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/block_download.h>

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>

namespace node {

namespace {
constexpr std::chrono::microseconds DEFAULT_RTT{std::chrono::milliseconds{100}};
constexpr std::chrono::microseconds MIN_RTT{std::chrono::milliseconds{1}};
constexpr double MIN_EST_BLOCK_BYTES{256.0};
constexpr double MAX_REASONABLE_BPS{2.0 * 1024.0 * 1024.0 * 1024.0}; // 2 GiB/s cap for zero-clock bursts
constexpr std::chrono::microseconds TEMP_PEER_ROTATE_MIN_AGE{std::chrono::seconds{15}};
constexpr std::chrono::microseconds TEMP_PEER_SILENT_ROTATE_AGE{std::chrono::seconds{10}};
constexpr std::chrono::microseconds TEMP_PEER_DRAIN_GRACE{std::chrono::seconds{8}};
constexpr double TEMP_PEER_SLOW_RATIO{0.20};
constexpr uint32_t MIN_SILENT_DROPS{4};
constexpr double SILENT_DROP_EWMA_ALPHA{1.0 / 32.0};
} // namespace

BlockDownloadConfig BlockDownloadConfig::ForNode(
    size_t block_cache_bytes,
    bool pruned,
    std::optional<uint64_t> total_ram_bytes,
    uint64_t dbcache_bytes)
{
    BlockDownloadConfig cfg;
    const uint64_t headroom{total_ram_bytes
        ? ((*total_ram_bytes > dbcache_bytes) ? (*total_ram_bytes - dbcache_bytes) : 0)
        : 0};

    if (pruned) {
        cfg.window_blocks = 1024;
        cfg.max_ahead_bytes = 0; // window_blocks governs prune disk target
    } else {
        // At 8-10 Gbps (~1.1 GB/s) with 2.5-3.0 MiB peak blocks, up to 32 GiB of on-disk
        // NVMe/page-cache lookahead (BlockCache bounds RAM separately) provides ~28s of wire
        // cushion on high-RAM servers. On memory-constrained laptops/containers, bound
        // lookahead proportionally to available RAM headroom (total_ram - dbcache) so
        // out-of-order block writes stay hot in Linux page cache without starving LevelDB
        // SSTables or causing direct memory reclaim thrashing.
        const uint64_t cache_based_ahead{std::max<uint64_t>(
            256_MiB,
            block_cache_bytes >= 1024_MiB
                ? static_cast<uint64_t>(block_cache_bytes) * 32
                : static_cast<uint64_t>(block_cache_bytes) * 4)};
        if (total_ram_bytes) {
            const uint64_t raw_ram_ahead{(headroom <= 16_GiB)
                ? (headroom / 4)
                : (4_GiB + ((headroom - 16_GiB) * 2) / 5)};
            const uint64_t ram_ahead_cap{std::clamp<uint64_t>(raw_ram_ahead, 256_MiB, 32_GiB)};
            cfg.max_ahead_bytes = std::max<uint64_t>(256_MiB, std::min(cache_based_ahead, ram_ahead_cap));
        } else {
            cfg.max_ahead_bytes = cache_based_ahead;
        }
        // Size the download window primarily by total bytes (max_ahead_bytes) rather than a
        // small fixed block count. High-RAM / >= 1 GiB lookahead nodes allocate a generous
        // ring ceiling (up to 131,072 slots = max_ahead_bytes / 64 KiB) so tiny early-chain
        // blocks (215 B - 20 KiB) can pipeline across peers without artificial block-count
        // stalls, while max_ahead_bytes automatically tightens the active window once
        // 1.5-2.2 MiB blocks arrive. Smaller caches keep a compact ring ceiling.
        const bool fast_pipeline{block_cache_bytes >= 512_MiB || (total_ram_bytes && cfg.max_ahead_bytes >= 1_GiB)};
        const uint64_t target_blocks{fast_pipeline
            ? (cfg.max_ahead_bytes / (64 * 1024))
            : (cfg.max_ahead_bytes / (256 * 1024))};
        const uint64_t max_window_blocks{fast_pipeline ? uint64_t{131072} : uint64_t{16384}};
        cfg.window_blocks = static_cast<int>(std::clamp<uint64_t>(target_blocks, 1024, max_window_blocks));
        if (fast_pipeline) {
            // Shorter per-peer FIFO queue (1.0s instead of 1.5s) keeps high-speed peers
            // 10-50x RTT pipeline-saturated while making frontier hedges trigger and land
            // faster when a peer stalls (especially important on smaller lookahead cushions).
            cfg.target_pipeline_time = std::chrono::milliseconds{1000};
        }
    }

    const uint64_t cache_ref{block_cache_bytes == 0 ? uint64_t{64_MiB} : static_cast<uint64_t>(block_cache_bytes)};
    // Scale global in-flight bytes from BlockCache budget without a fixed ceiling on servers,
    // while bounding it to at most half the lookahead cushion when host RAM is known so
    // burst arrivals cannot swamp a 1-3 GiB laptop cushion.
    uint64_t inflight{std::max<uint64_t>(
        32_MiB,
        (!pruned && block_cache_bytes >= 1024_MiB)
            ? (cache_ref * 6)
            : ((!pruned && block_cache_bytes >= 512_MiB) ? (cache_ref * 3) : cache_ref))};
    if (total_ram_bytes) {
        const uint64_t ram_inflight_cap{pruned
            ? std::max<uint64_t>(128_MiB, headroom / 8)
            : std::max<uint64_t>(128_MiB, cfg.max_ahead_bytes / 2)};
        inflight = std::min(inflight, ram_inflight_cap);
    }
    cfg.max_global_inflight_bytes = std::max<uint64_t>(32_MiB, inflight);
    // Size the per-peer byte cap relative to the global in-flight budget (half of global,
    // floor 32 MiB) and the per-peer block cap to 1/8 of the window so no single peer
    // starves a multi-peer pool while high-RAM 10G/100G hosts scale with -blockcache.
    cfg.max_peer_inflight_bytes = std::min(cfg.max_global_inflight_bytes,
                                           std::max<uint64_t>(32_MiB, cfg.max_global_inflight_bytes / 2));
    cfg.max_peer_inflight_blocks = std::clamp<int>(cfg.window_blocks / 8, 128, 512);
    return cfg;
}

BlockDownloadScheduler::BlockDownloadScheduler(BlockDownloadConfig config)
    : m_config(config)
{
    const size_t ring_size = std::bit_ceil(static_cast<size_t>(std::max(16, m_config.window_blocks)));
    m_ring.resize(ring_size);
    m_ring_mask = ring_size - 1;
}

void BlockDownloadScheduler::SetConfig(BlockDownloadConfig config)
{
    const int old_window = m_config.window_blocks;
    m_config = config;
    // Release any wire accounting for slots dropped if window shrank.
    const int keep_end = m_tip_height + std::min(old_window, m_config.window_blocks);
    for (int h = keep_end + 1; h <= m_tip_height + old_window; ++h) {
        Slot& old_slot = m_ring[static_cast<size_t>(h) & m_ring_mask];
        if (old_slot.height == h) ClearSlot(old_slot);
    }

    const size_t new_size = std::bit_ceil(static_cast<size_t>(std::max(16, m_config.window_blocks)));
    if (new_size == m_ring.size()) return;

    std::vector<Slot> new_ring(new_size);
    const size_t new_mask = new_size - 1;
    for (int h = m_tip_height + 1; h <= keep_end; ++h) {
        const Slot& old_slot = m_ring[static_cast<size_t>(h) & m_ring_mask];
        if (old_slot.height == h && old_slot.state != SlotState::EMPTY) {
            new_ring[static_cast<size_t>(h) & new_mask] = old_slot;
        }
    }
    m_ring = std::move(new_ring);
    m_ring_mask = new_mask;
    m_first_unstored_height = m_tip_height + 1;
    m_highest_populated_height = std::min(m_highest_populated_height, keep_end);
    m_prefix_stored_bytes = 0;
    InvalidateScanCache();
    InvalidateDrainCache();
}

BlockDownloadScheduler::Slot& BlockDownloadScheduler::SlotForHeight(int height)
{
    return m_ring[static_cast<size_t>(height) & m_ring_mask];
}

const BlockDownloadScheduler::Slot* BlockDownloadScheduler::FindSlot(int height) const
{
    if (height <= m_tip_height || height > m_tip_height + m_config.window_blocks) return nullptr;
    const Slot& slot = m_ring[static_cast<size_t>(height) & m_ring_mask];
    if (slot.height != height) return nullptr;
    return &slot;
}

BlockDownloadScheduler::Slot& BlockDownloadScheduler::EnsureSlot(int height)
{
    Slot& slot = SlotForHeight(height);
    if (slot.height != height) {
        if (slot.height != -1) ClearSlot(slot);
        slot.height = height;
        slot.state = SlotState::NEEDED;
        slot.est_bytes = 0;
        slot.num_owners = 0;
        slot.received_from = -1;
    }
    if (height > m_highest_populated_height) {
        m_highest_populated_height = height;
    }
    return slot;
}

void BlockDownloadScheduler::ClearSlot(Slot& slot)
{
    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        const auto& owner = slot.owners[i];
        if (owner.on_wire) {
            if (auto it = m_peers.find(owner.peer_id); it != m_peers.end()) {
                it->second.on_wire_blocks = std::max(0, it->second.on_wire_blocks - 1);
                it->second.on_wire_bytes = (it->second.on_wire_bytes >= owner.est_bytes) ? (it->second.on_wire_bytes - owner.est_bytes) : 0;
                if (it->second.on_wire_blocks == 0) it->second.wire_active_since = std::chrono::microseconds{0};
            }
            m_global_inflight_bytes = (m_global_inflight_bytes >= owner.est_bytes) ? (m_global_inflight_bytes - owner.est_bytes) : 0;
        }
    }
    slot = Slot{};
}

void BlockDownloadScheduler::RemoveOwnerFromSlot(Slot& slot, PeerId id, bool decrement_wire)
{
    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        if (slot.owners[i].peer_id == id) {
            if (decrement_wire && slot.owners[i].on_wire) {
                const uint32_t bytes = slot.owners[i].est_bytes;
                if (auto it = m_peers.find(id); it != m_peers.end()) {
                    it->second.on_wire_blocks = std::max(0, it->second.on_wire_blocks - 1);
                    it->second.on_wire_bytes = (it->second.on_wire_bytes >= bytes) ? (it->second.on_wire_bytes - bytes) : 0;
                    if (it->second.on_wire_blocks == 0) it->second.wire_active_since = std::chrono::microseconds{0};
                }
                m_global_inflight_bytes = (m_global_inflight_bytes >= bytes) ? (m_global_inflight_bytes - bytes) : 0;
            }
            if (i + 1 < slot.num_owners) {
                slot.owners[i] = slot.owners[slot.num_owners - 1];
            }
            --slot.num_owners;
            return;
        }
    }
}

void BlockDownloadScheduler::RestoreSlotState(Slot& slot)
{
    if (slot.received_from != -1) {
        slot.state = SlotState::RECEIVED;
        return;
    }
    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        if (!slot.owners[i].on_wire) {
            slot.received_from = slot.owners[i].peer_id;
            slot.state = SlotState::RECEIVED;
            return;
        }
    }
    slot.state = (slot.num_owners > 0) ? SlotState::IN_FLIGHT : SlotState::NEEDED;
}

void BlockDownloadScheduler::AddPeer(PeerId id, bool is_temp_ibd_helper, std::chrono::microseconds connected_at)
{
    PeerState state;
    state.id = id;
    state.is_temp_ibd_helper = is_temp_ibd_helper;
    state.connected_at = connected_at;
    state.cur_window_start = connected_at;
    state.rtt = DEFAULT_RTT;
    m_peers.insert_or_assign(id, state);
    InvalidateDrainCache();
}

void BlockDownloadScheduler::RemovePeer(PeerId id)
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end()) return;

    const PeerState& removed_peer = it->second;
    const int start_h = std::max(m_tip_height + 1, removed_peer.min_owned_height);
    const int end_h = std::min({m_tip_height + m_config.window_blocks, m_highest_populated_height, removed_peer.max_owned_height});
    for (int h = start_h; h <= end_h; ++h) {
        Slot& slot = SlotForHeight(h);
        if (slot.height != h) continue;
        if (slot.state == SlotState::IN_FLIGHT || slot.state == SlotState::RECEIVED) {
            RemoveOwnerFromSlot(slot, id, /*decrement_wire=*/true);
            if (slot.received_from == id) {
                slot.received_from = -1;
            }
            RestoreSlotState(slot);
        }
    }
    m_peers.erase(it);
    InvalidateScanCache();
    InvalidateDrainCache();
}

void BlockDownloadScheduler::UpdatePeerRtt(PeerId id, std::chrono::microseconds min_ping)
{
    auto it = m_peers.find(id);
    if (it == m_peers.end()) return;
    if (min_ping <= std::chrono::microseconds{0} || min_ping == std::chrono::microseconds::max()) return;
    it->second.rtt = std::max(min_ping, MIN_RTT);
    it->second.has_rtt = true;
    InvalidateDrainCache();
}

void BlockDownloadScheduler::UpdatePeerChain(PeerId id, int best_height, bool can_serve_blocks, int min_available_height)
{
    auto it = m_peers.find(id);
    if (it == m_peers.end()) return;
    it->second.best_height = best_height;
    it->second.can_serve_blocks = can_serve_blocks;
    it->second.min_available_height = std::max(0, min_available_height);
    InvalidateDrainCache();
}

void BlockDownloadScheduler::SetPeerPausedUntil(PeerId id, std::chrono::microseconds paused_until)
{
    auto it = m_peers.find(id);
    if (it == m_peers.end()) return;
    it->second.paused_until = paused_until;
}

void BlockDownloadScheduler::SetPeerStalling(PeerId id, bool stalling)
{
    auto it = m_peers.find(id);
    if (it == m_peers.end()) return;
    it->second.is_stalling = stalling;
}

void BlockDownloadScheduler::AdvanceScanCacheFirstInFlight(int start_h)
{
    m_scan_cache_first_inflight_h = -1;
    m_scan_cache_first_inflight_owner = -1;
    const int scan_from = std::max(start_h, m_first_unstored_height);
    for (int h = scan_from; h < m_scan_cache_first_needed; ++h) {
        const Slot& s = SlotForHeight(h);
        if (s.height == h && s.state == SlotState::IN_FLIGHT && s.num_owners > 0) {
            m_scan_cache_first_inflight_h = h;
            m_scan_cache_first_inflight_owner = s.owners[0].peer_id;
            return;
        }
    }
}

void BlockDownloadScheduler::AdvanceTip(int new_tip_height, uint64_t connected_bytes, std::chrono::microseconds now)
{
    if (new_tip_height <= m_tip_height) return;

    const int delta_blocks = new_tip_height - m_tip_height;
    const int clear_end = std::min(new_tip_height, m_tip_height + m_config.window_blocks);
    uint64_t bytes = connected_bytes;
    if (bytes == 0) {
        const uint64_t fallback = static_cast<uint64_t>(std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES));
        for (int h = m_tip_height + 1; h <= clear_end; ++h) {
            const Slot& slot = SlotForHeight(h);
            bytes += (slot.height == h && slot.est_bytes > 0) ? uint64_t{slot.est_bytes} : fallback;
        }
        if (new_tip_height > clear_end) {
            bytes += static_cast<uint64_t>(new_tip_height - clear_end) * fallback;
        }
    }

    if (m_last_tip_advance_at != std::chrono::microseconds{0} && now > m_last_tip_advance_at) {
        const double dt_s = static_cast<double>((now - m_last_tip_advance_at).count()) / 1'000'000.0;
        const double inst_bps = std::min(static_cast<double>(bytes) / dt_s, MAX_REASONABLE_BPS);
        const double inst_blocks_ps = static_cast<double>(delta_blocks) / dt_s;
        if (m_connect_blocks_ps <= 0.0) {
            m_connect_bps = inst_bps;
            m_connect_blocks_ps = inst_blocks_ps;
        } else {
            m_connect_bps = 0.75 * m_connect_bps + 0.25 * inst_bps;
            m_connect_blocks_ps = 0.75 * m_connect_blocks_ps + 0.25 * inst_blocks_ps;
        }
    }
    m_last_tip_advance_at = now;

    for (int h = m_tip_height + 1; h <= clear_end; ++h) {
        Slot& slot = SlotForHeight(h);
        if (slot.height == h) {
            if (h < m_first_unstored_height) {
                m_prefix_stored_bytes = (m_prefix_stored_bytes >= slot.est_bytes) ? (m_prefix_stored_bytes - slot.est_bytes) : 0;
            }
            if (m_scan_cache_valid && h < m_scan_cache_first_needed) {
                m_scan_cache_ahead_bytes = (m_scan_cache_ahead_bytes >= slot.est_bytes) ? (m_scan_cache_ahead_bytes - slot.est_bytes) : 0;
            }
            ClearSlot(slot);
        }
    }
    m_tip_height = new_tip_height;
    if (m_highest_populated_height < m_tip_height) {
        m_highest_populated_height = m_tip_height;
    }
    if (m_first_unstored_height <= m_tip_height) {
        m_first_unstored_height = m_tip_height + 1;
        m_prefix_stored_bytes = 0;
    }
    if (m_scan_cache_valid) {
        if (m_scan_cache_first_needed <= m_tip_height) {
            m_scan_cache_first_needed = m_tip_height + 1;
            m_scan_cache_ahead_bytes = 0;
            m_scan_cache_first_inflight_h = -1;
            m_scan_cache_first_inflight_owner = -1;
        } else if (m_scan_cache_first_inflight_h != -1 && m_scan_cache_first_inflight_h <= m_tip_height) {
            AdvanceScanCacheFirstInFlight(m_tip_height + 1);
        }
    }
    InvalidateDrainCache();
}

void BlockDownloadScheduler::ResetTip(int new_tip_height)
{
    for (Slot& slot : m_ring) {
        if (slot.height != -1) ClearSlot(slot);
    }
    m_tip_height = new_tip_height;
    m_last_tip_advance_at = std::chrono::microseconds{0};
    m_first_unstored_height = new_tip_height + 1;
    m_highest_populated_height = new_tip_height;
    m_prefix_stored_bytes = 0;
    InvalidateScanCache();
    InvalidateDrainCache();
}

void BlockDownloadScheduler::MarkBlockStored(int height, uint64_t block_bytes, std::chrono::microseconds now)
{
    if (height <= m_tip_height || height > m_tip_height + m_config.window_blocks) return;
    Slot& slot = EnsureSlot(height);
    const bool hedge_won_by_other = (slot.num_owners > 1 && slot.received_from != -1);
    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        const auto& owner = slot.owners[i];
        if (owner.on_wire) {
            if (auto it = m_peers.find(owner.peer_id); it != m_peers.end()) {
                PeerState& peer = it->second;
                if (now > std::chrono::microseconds{0}) AccountPeerWireTime(peer, now);
                peer.on_wire_blocks = std::max(0, peer.on_wire_blocks - 1);
                peer.on_wire_bytes = (peer.on_wire_bytes >= owner.est_bytes) ? (peer.on_wire_bytes - owner.est_bytes) : 0;
                if (peer.on_wire_blocks == 0) peer.wire_active_since = std::chrono::microseconds{0};
                // Bitcoin P2P serves getdata in strict FIFO order. If a primary owner already
                // delivered more blocks than were queued ahead of this height and still lost the
                // slot to a hedged peer without delivering it, count that as a silent drop.
                // Flag the peer once its recent drop fraction alone exceeds the node's global
                // duplicate budget (hedge_max_dup_fraction).
                if (hedge_won_by_other && !owner.hedged && slot.received_from != owner.peer_id) {
                    const uint64_t delivered_since = (peer.samples >= owner.owner_samples_at_req)
                        ? (peer.samples - owner.owner_samples_at_req)
                        : 0;
                    if (delivered_since > static_cast<uint64_t>(owner.queued_ahead_blocks)) {
                        ++peer.silent_drops;
                        peer.silent_drop_ewma = (1.0 - SILENT_DROP_EWMA_ALPHA) * peer.silent_drop_ewma + SILENT_DROP_EWMA_ALPHA;
                        if (peer.silent_drops >= MIN_SILENT_DROPS && peer.silent_drop_ewma > m_config.hedge_max_dup_fraction) {
                            peer.silent_dropper = true;
                        }
                    }
                }
            }
            m_global_inflight_bytes = (m_global_inflight_bytes >= owner.est_bytes) ? (m_global_inflight_bytes - owner.est_bytes) : 0;
        }
    }
    const uint32_t prev_est_bytes = slot.est_bytes;
    slot.num_owners = 0;
    slot.received_from = -1;
    slot.state = SlotState::STORED;
    if (block_bytes > 0) {
        slot.est_bytes = static_cast<uint32_t>(std::min<uint64_t>(block_bytes, std::numeric_limits<uint32_t>::max()));
    } else if (slot.est_bytes == 0) {
        slot.est_bytes = static_cast<uint32_t>(std::clamp<double>(m_avg_block_bytes, MIN_EST_BLOCK_BYTES, static_cast<double>(std::numeric_limits<uint32_t>::max())));
    }
    if (height < m_first_unstored_height && slot.est_bytes != prev_est_bytes) {
        m_prefix_stored_bytes = (m_prefix_stored_bytes >= prev_est_bytes)
            ? (m_prefix_stored_bytes - prev_est_bytes + slot.est_bytes)
            : slot.est_bytes;
    }
    if (m_scan_cache_valid) {
        if (height < m_scan_cache_first_needed) {
            if (slot.est_bytes != prev_est_bytes) {
                m_scan_cache_ahead_bytes = (m_scan_cache_ahead_bytes >= prev_est_bytes)
                    ? (m_scan_cache_ahead_bytes - prev_est_bytes + slot.est_bytes)
                    : slot.est_bytes;
            }
            if (height == m_scan_cache_first_inflight_h) {
                AdvanceScanCacheFirstInFlight(height + 1);
            }
        } else if (height == m_scan_cache_first_needed) {
            m_scan_cache_ahead_bytes += slot.est_bytes;
            ++m_scan_cache_first_needed;
        }
    }
}

bool BlockDownloadScheduler::ConsumeSilentDropper(PeerId id)
{
    auto it = m_peers.find(id);
    if (it == m_peers.end() || !it->second.silent_dropper) return false;
    it->second.silent_dropper = false;
    it->second.silent_drops = 0;
    it->second.silent_drop_ewma = 0.0;
    return true;
}

void BlockDownloadScheduler::RecordBlockRequested(PeerId id, int height, std::chrono::microseconds now, uint32_t est_bytes, bool hedged)
{
    auto peer_it = m_peers.find(id);
    if (peer_it == m_peers.end()) return;
    PeerState& peer = peer_it->second;

    if (height <= m_tip_height || height > m_tip_height + m_config.window_blocks) return;

    Slot& slot = EnsureSlot(height);
    if (slot.state == SlotState::STORED) return;

    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        if (slot.owners[i].peer_id == id) return;
    }

    const uint32_t bytes = est_bytes > 0
        ? est_bytes
        : static_cast<uint32_t>(std::clamp<double>(m_avg_block_bytes, MIN_EST_BLOCK_BYTES, static_cast<double>(std::numeric_limits<uint32_t>::max())));

    if (m_first_download_at == std::chrono::microseconds{0} && now > std::chrono::microseconds{0}) {
        m_first_download_at = now;
    }

    if (slot.num_owners < slot.owners.size()) {
        if (peer.on_wire_blocks == 0) {
            peer.active_since = now;
            peer.wire_active_since = now;
            peer.delivery_from_request = true;
        }
        const uint32_t prev_slot_est = slot.est_bytes;
        slot.owners[slot.num_owners++] = InFlightOwner{
            .peer_id = id,
            .requested_at = now,
            .est_bytes = bytes,
            .owner_samples_at_req = peer.samples,
            .queued_ahead_blocks = peer.on_wire_blocks,
            .hedged = hedged,
            .on_wire = true,
        };
        slot.est_bytes = bytes;
        if (slot.state == SlotState::NEEDED) {
            slot.state = SlotState::IN_FLIGHT;
        }
        ++peer.on_wire_blocks;
        peer.on_wire_bytes += bytes;
        if (height < peer.min_owned_height) peer.min_owned_height = height;
        if (height > peer.max_owned_height) peer.max_owned_height = height;
        m_global_inflight_bytes += bytes;
        if (hedged) {
            m_total_hedged_bytes += bytes;
        }
        if (m_scan_cache_valid) {
            if (!hedged && slot.num_owners == 1 && height == m_scan_cache_first_needed) {
                if (m_scan_cache_first_inflight_h == -1) {
                    m_scan_cache_first_inflight_h = height;
                    m_scan_cache_first_inflight_owner = id;
                }
                m_scan_cache_ahead_bytes += bytes;
                ++m_scan_cache_first_needed;
            } else if (height < m_scan_cache_first_needed) {
                if (slot.est_bytes != prev_slot_est) {
                    m_scan_cache_ahead_bytes = (m_scan_cache_ahead_bytes >= prev_slot_est)
                        ? (m_scan_cache_ahead_bytes - prev_slot_est + slot.est_bytes)
                        : slot.est_bytes;
                }
                if (m_scan_cache_first_inflight_h == -1 || height < m_scan_cache_first_inflight_h) {
                    m_scan_cache_first_inflight_h = height;
                    m_scan_cache_first_inflight_owner = slot.owners[0].peer_id;
                }
            }
        }
    }
}

void BlockDownloadScheduler::OnBlockReceived(PeerId id, int height, uint64_t block_bytes, std::chrono::microseconds now, bool stored)
{
    const double clamped_bytes = std::max(static_cast<double>(block_bytes), MIN_EST_BLOCK_BYTES);
    if (!m_have_block_size_sample) {
        m_avg_block_bytes = clamped_bytes;
        m_have_block_size_sample = true;
    } else {
        m_avg_block_bytes = 0.875 * m_avg_block_bytes + 0.125 * clamped_bytes;
    }
    m_total_delivered_bytes += block_bytes;

    if (auto peer_it = m_peers.find(id); peer_it != m_peers.end()) {
        PeerState& peer = peer_it->second;
        AccountPeerWireTime(peer, now);
        if (peer.active_since != std::chrono::microseconds{0} && now >= peer.active_since) {
            auto took = now - peer.active_since;
            if (peer.delivery_from_request && peer.has_rtt) {
                took -= std::min(took, peer.rtt);
            }
            took = std::max(took, std::chrono::microseconds{1});
            peer.ewma_delivery_time = (peer.samples == 0)
                ? took
                : (3 * peer.ewma_delivery_time + took) / 4;
        } else if (peer.samples == 0) {
            peer.ewma_delivery_time = std::chrono::microseconds{1};
        }
        peer.ewma_block_bytes = (peer.samples == 0)
            ? clamped_bytes
            : (3.0 * peer.ewma_block_bytes + clamped_bytes) / 4.0;
        ++peer.samples;
        peer.bytes_delivered += block_bytes;
        peer.cur_window_bytes += block_bytes;
        peer.last_delivery_at = now;
        peer.active_since = now;
        peer.delivery_from_request = false;
        peer.is_stalling = false;
        peer.silent_drop_ewma *= (1.0 - SILENT_DROP_EWMA_ALPHA);
        InvalidateDrainCache();
    }

    if (height <= m_tip_height || height > m_tip_height + m_config.window_blocks) return;

    Slot& slot = EnsureSlot(height);
    if (slot.state == SlotState::STORED) return;

    for (uint8_t i = 0; i < slot.num_owners; ++i) {
        if (slot.owners[i].peer_id == id && slot.owners[i].on_wire) {
            const uint32_t est = slot.owners[i].est_bytes;
            slot.owners[i].on_wire = false;
            if (auto peer_it = m_peers.find(id); peer_it != m_peers.end()) {
                peer_it->second.on_wire_blocks = std::max(0, peer_it->second.on_wire_blocks - 1);
                peer_it->second.on_wire_bytes = (peer_it->second.on_wire_bytes >= est) ? (peer_it->second.on_wire_bytes - est) : 0;
                if (peer_it->second.on_wire_blocks == 0) peer_it->second.wire_active_since = std::chrono::microseconds{0};
            }
            m_global_inflight_bytes = (m_global_inflight_bytes >= est) ? (m_global_inflight_bytes - est) : 0;
            break;
        }
    }
    const uint32_t prev_slot_est = slot.est_bytes;
    slot.est_bytes = static_cast<uint32_t>(std::min<uint64_t>(block_bytes, std::numeric_limits<uint32_t>::max()));
    if (slot.est_bytes == 0) {
        slot.est_bytes = static_cast<uint32_t>(std::clamp<double>(m_avg_block_bytes, MIN_EST_BLOCK_BYTES, static_cast<double>(std::numeric_limits<uint32_t>::max())));
    }
    slot.state = SlotState::RECEIVED;
    slot.received_from = id;
    if (!stored) {
        if (auto peer_it = m_peers.find(id); peer_it != m_peers.end()) {
            if (height < peer_it->second.min_owned_height) peer_it->second.min_owned_height = height;
            if (height > peer_it->second.max_owned_height) peer_it->second.max_owned_height = height;
        }
    }

    if (stored) {
        if (m_scan_cache_valid && height < m_scan_cache_first_needed && slot.est_bytes != prev_slot_est) {
            m_scan_cache_ahead_bytes = (m_scan_cache_ahead_bytes >= prev_slot_est)
                ? (m_scan_cache_ahead_bytes - prev_slot_est + slot.est_bytes)
                : slot.est_bytes;
        }
        MarkBlockStored(height, block_bytes, now);
    } else if (m_scan_cache_valid) {
        if (height < m_scan_cache_first_needed) {
            if (slot.est_bytes != prev_slot_est) {
                m_scan_cache_ahead_bytes = (m_scan_cache_ahead_bytes >= prev_slot_est)
                    ? (m_scan_cache_ahead_bytes - prev_slot_est + slot.est_bytes)
                    : slot.est_bytes;
            }
            if (height == m_scan_cache_first_inflight_h) {
                AdvanceScanCacheFirstInFlight(height + 1);
            }
        } else if (height == m_scan_cache_first_needed) {
            m_scan_cache_ahead_bytes += slot.est_bytes;
            ++m_scan_cache_first_needed;
        }
    }
}

void BlockDownloadScheduler::OnBlockRequestCancelled(PeerId id, int height)
{
    if (height <= m_tip_height || height > m_tip_height + m_config.window_blocks) return;
    Slot& slot = SlotForHeight(height);
    if (slot.height != height || slot.state == SlotState::STORED || slot.state == SlotState::EMPTY) return;

    RemoveOwnerFromSlot(slot, id, /*decrement_wire=*/true);
    if (slot.state == SlotState::RECEIVED && slot.received_from == id) {
        slot.received_from = -1;
    }
    RestoreSlotState(slot);
    InvalidateScanCache();
}

void BlockDownloadScheduler::AccountPeerWireTime(PeerState& peer, std::chrono::microseconds now)
{
    if (peer.on_wire_blocks > 0 && peer.wire_active_since != std::chrono::microseconds{0} && now > peer.wire_active_since) {
        peer.cur_window_active += (now - peer.wire_active_since);
        peer.wire_active_since = now;
    }
}

double BlockDownloadScheduler::PeerBandwidthBps(const PeerState& peer) const
{
    if (peer.samples == 0 || peer.ewma_delivery_time.count() <= 0) return 0.0;
    double bps = (peer.ewma_block_bytes * 1'000'000.0) / static_cast<double>(peer.ewma_delivery_time.count());
    // Bound instantaneous EWMA against rolling loaded goodput once blocks are substantial
    // (>= 64 KiB) and the peer has >= 4 samples and >= 1s of accumulated active wire time,
    // so coalesced TCP recv bursts cannot inflate a slow peer into a fast-tier peer or hand
    // it 400+ frontier blocks while keeping tiny early-chain blocks unthrottled.
    const auto active = peer.prev_window_active + peer.cur_window_active;
    const uint64_t bytes = peer.prev_window_bytes + peer.cur_window_bytes;
    if (m_avg_block_bytes >= 64.0 * 1024.0 && peer.samples >= 4 && active >= std::chrono::milliseconds{500} && bytes > 0) {
        const double goodput_bps = (static_cast<double>(bytes) * 1'000'000.0) / static_cast<double>(active.count());
        bps = std::min(bps, std::max(goodput_bps * 1.5, 1.0));
    }
    return std::clamp(bps, 1.0, MAX_REASONABLE_BPS);
}

double BlockDownloadScheduler::PeerGoodputBps(const PeerState& peer, std::chrono::microseconds now) const
{
    if (peer.samples == 0) return 0.0;
    auto active = peer.prev_window_active + peer.cur_window_active;
    if (peer.on_wire_blocks > 0 && peer.wire_active_since != std::chrono::microseconds{0} && now > peer.wire_active_since) {
        active += (now - peer.wire_active_since);
    }
    const uint64_t bytes = peer.prev_window_bytes + peer.cur_window_bytes;
    if (active.count() <= 0) return PeerBandwidthBps(peer);
    if (bytes == 0) return 0.0;
    const double bps = (static_cast<double>(bytes) * 1'000'000.0) / static_cast<double>(active.count());
    return std::clamp(bps, 1.0, MAX_REASONABLE_BPS);
}

bool BlockDownloadScheduler::IsFastTierPeer(const PeerState& peer, double best_peer_bps, std::chrono::microseconds max_fast_rtt) const
{
    if (peer.samples == 0) return false;
    if (best_peer_bps <= 0.0) return true;
    // Classify the fast tier by steady-state bandwidth rather than RTT + single-block
    // wire time: pipelined peers pay RTT once per pipeline fill rather than per block,
    // so adding RTT demotes fast trans-oceanic peers whenever a low-RTT peer delivers
    // a small block. Cap RTT relative to the node's observed peer set (max_fast_rtt =
    // max(target_pipeline_time / 2, min_rtt * 2)) so high-RTT Tor peers stay off the
    // frontier when clearnet peers exist, while Tor-only or high-latency peer sets
    // still separate fast and slow peers and keep helper rotation active.
    return peer.rtt <= max_fast_rtt && PeerBandwidthBps(peer) >= best_peer_bps * 0.5;
}

std::chrono::microseconds BlockDownloadScheduler::SingleBlockEta(const PeerState& peer, uint64_t est_bytes) const
{
    if (peer.samples == 0) {
        // Conservative initial probe ETA scaled from the target pipeline so unknown peers
        // flow through the same placement_safety * t_need rule as measured peers and
        // high-RTT peers automatically probe further back in the window.
        return peer.rtt + m_config.target_pipeline_time / 2;
    }
    const double bps = PeerBandwidthBps(peer);
    const double wire_us = (static_cast<double>(est_bytes) * 1'000'000.0) / bps;
    const double block_us = static_cast<double>(std::max<int64_t>(peer.ewma_delivery_time.count(), 1));
    // Take the maximum of byte-scaled delivery time and smoothed per-block time so
    // tiny blocks do not produce unrealistically tiny ETAs when per-block RTT/overhead dominates.
    const int64_t delivery_us = static_cast<int64_t>(std::max(wire_us, block_us));
    return peer.rtt + std::chrono::microseconds{std::max<int64_t>(delivery_us, 1)};
}

std::chrono::microseconds BlockDownloadScheduler::BatchBlockEta(const PeerState& peer, int extra_blocks, uint64_t extra_bytes) const
{
    if (peer.samples == 0) {
        return peer.rtt + (m_config.target_pipeline_time / 2) * std::max(1, extra_blocks);
    }
    const double bps = PeerBandwidthBps(peer);
    const uint64_t total_bytes = peer.on_wire_bytes + extra_bytes;
    const int total_blocks = peer.on_wire_blocks + extra_blocks;
    const double wire_us = (static_cast<double>(total_bytes) * 1'000'000.0) / bps;
    const double block_us = static_cast<double>(total_blocks) * static_cast<double>(std::max<int64_t>(peer.ewma_delivery_time.count(), 1));
    return peer.rtt + std::chrono::microseconds{static_cast<int64_t>(std::max(wire_us, block_us))};
}

int BlockDownloadScheduler::ComputePeerBlockBudget(PeerId id) const
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end()) return 0;
    const PeerState& peer = it->second;
    if (peer.samples == 0) return 1;

    const auto pipeline = std::max(m_config.target_pipeline_time, peer.rtt * 2);
    int64_t per_block_us = std::max<int64_t>(peer.ewma_delivery_time.count(), 1);
    int max_blocks = m_config.max_peer_inflight_blocks;
    const bool large_blocks = (m_avg_block_bytes >= 64.0 * 1024.0);
    if (!m_drain_cache_valid) {
        double d1, d2, d3;
        int i1;
        std::chrono::microseconds t1, t2;
        ComputeDrainRates(d1, d2, d3, i1, t1, t2);
    }
    if (large_blocks) {
        const double bps = PeerBandwidthBps(peer);
        const int64_t byte_block_us = (bps > 0.0) ? static_cast<int64_t>((m_avg_block_bytes * 1'000'000.0) / bps) : 1;
        per_block_us = std::max(per_block_us, byte_block_us);
        // In a multi-peer pool with substantial blocks (>= 64 KiB), cap any single peer's
        // block count at 128 (~192 MiB at 1.5 MiB/block = >1.5 Gbps per peer) so a bursty
        // peer cannot hoard 400+ blocks before stalling, while a lone LAN peer keeps the
        // full max_peer_inflight_blocks ceiling.
        if (m_cached_active_download_peers > 1) {
            // Scale the multi-peer large-block cap with the lookahead cushion (32..128) so
            // a single peer cannot lock >5% of a 1-2 GiB laptop cushion before stalling,
            // while high-RAM servers (>= 4 GiB cushion) retain the full 128-block ceiling.
            const int cushion_cap{(m_config.max_ahead_bytes > 0)
                ? static_cast<int>(std::clamp<uint64_t>(m_config.max_ahead_bytes / 32_MiB, 32, 128))
                : 128};
            max_blocks = std::min(max_blocks, cushion_cap);
        }
    } else if (m_cached_active_download_peers > 1) {
        // Also bound tiny-block multi-peer queues to 256 blocks so a peer that stalls
        // right as block sizes transition upward does not lock 512 consecutive blocks.
        max_blocks = std::min(max_blocks, 256);
    }
    int64_t count = 1 + (pipeline.count() / per_block_us);
    // Exponential slow-start ramp: prevent a newly probed peer from jumping from 1 block
    // straight to 128-512 blocks on its first coalesced burst (samples 1->4, 2->8, 3->16,
    // 4->32, 5->64, 6->128), and cap large-block peers at 32 blocks until they accumulate
    // >= 500ms of active wire time (when loaded goodput bounding engages).
    if (peer.samples < 7) {
        const int64_t ramp_cap = int64_t{1} << (peer.samples + 1);
        count = std::min(count, ramp_cap);
    }
    const auto active = peer.prev_window_active + peer.cur_window_active;
    if (large_blocks && active < std::chrono::milliseconds{500}) {
        count = std::min<int64_t>(count, 32);
    }
    return static_cast<int>(std::clamp<int64_t>(count, 1, max_blocks));
}

uint64_t BlockDownloadScheduler::ComputePeerByteBudget(PeerId id) const
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end()) return 0;
    const PeerState& peer = it->second;
    const uint64_t est_block = static_cast<uint64_t>(std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES));
    if (!m_drain_cache_valid) {
        double d1, d2, d3;
        int i1;
        std::chrono::microseconds t1, t2;
        ComputeDrainRates(d1, d2, d3, i1, t1, t2);
    }
    const int active_download_peers = m_cached_active_download_peers;
    // Allow a lone download peer (e.g. single 10G/100G LAN sync) to use the full global
    // in-flight budget unless the caller configured an explicit tighter per-peer ceiling.
    const uint64_t peer_cap = (active_download_peers <= 1 &&
                               m_config.max_peer_inflight_bytes >= m_config.max_global_inflight_bytes / 2)
        ? m_config.max_global_inflight_bytes
        : m_config.max_peer_inflight_bytes;
    if (peer.samples == 0) return std::max(est_block, peer_cap);

    const auto pipeline = std::max(m_config.target_pipeline_time, peer.rtt * 2);
    const double bps = PeerBandwidthBps(peer);
    const double target_bytes = bps * (static_cast<double>(pipeline.count()) / 1'000'000.0) + static_cast<double>(est_block);
    const uint64_t clamped = static_cast<uint64_t>(std::min<double>(target_bytes, static_cast<double>(peer_cap)));
    return std::clamp<uint64_t>(clamped, est_block, peer_cap);
}

void BlockDownloadScheduler::ComputeDrainRates(double& drain_bps, double& drain_blocks_ps, double& best_peer_bps, int& known_fast_peers, std::chrono::microseconds& max_fast_rtt, std::chrono::microseconds& min_rtt) const
{
    if (m_drain_cache_valid) {
        drain_bps = m_cached_drain_bps;
        drain_blocks_ps = m_cached_drain_blocks_ps;
        best_peer_bps = m_cached_best_peer_bps;
        known_fast_peers = m_cached_known_fast_peers;
        max_fast_rtt = m_cached_max_fast_rtt;
        min_rtt = m_cached_min_rtt;
        return;
    }

    double sum_bps = 0.0;
    double sum_blocks_ps = 0.0;
    double best_established_bps = 0.0;
    double best_any_bps = 0.0;
    best_peer_bps = 0.0;
    known_fast_peers = 0;
    min_rtt = std::chrono::microseconds::max();
    int active_download_peers = 0;

    for (const auto& [peer_id, p] : m_peers) {
        if (!p.can_serve_blocks || p.draining_for_rotation || p.best_height <= m_tip_height) continue;
        ++active_download_peers;
        if (p.has_rtt || p.samples > 0) {
            min_rtt = std::min(min_rtt, p.rtt);
        }
    }
    if (min_rtt == std::chrono::microseconds::max()) {
        min_rtt = DEFAULT_RTT;
    }
    max_fast_rtt = std::max(m_config.target_pipeline_time / 2, min_rtt * 2);

    const double est_block = std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES);
    for (const auto& [peer_id, p] : m_peers) {
        if (!p.can_serve_blocks || p.draining_for_rotation || p.best_height <= m_tip_height || p.samples == 0) continue;
        const double bps = PeerBandwidthBps(p);
        if (p.rtt <= max_fast_rtt) {
            if (bps > best_any_bps) best_any_bps = bps;
            if (p.samples >= 2 && bps > best_established_bps) best_established_bps = bps;
        }
        sum_bps += bps;
        // Floor per-block delivery time at 200us (5,000 blocks/s per peer) and bound by
        // bandwidth / est_block so a single coalesced 1us TCP recv cannot inflate
        // sum_blocks_ps to 1,000,000+ blocks/s and push healthy peers past the window.
        double peer_blocks_ps = 1'000'000.0 / static_cast<double>(std::max<int64_t>(p.ewma_delivery_time.count(), 200));
        if (m_avg_block_bytes >= 64.0 * 1024.0) {
            peer_blocks_ps = std::min(peer_blocks_ps, bps / est_block);
        }
        sum_blocks_ps += peer_blocks_ps;
    }

    // Prefer peers with >= 2 samples when anchoring best_peer_bps so a single coalesced
    // burst on a newly probed peer cannot momentarily raise the fast-tier threshold.
    best_peer_bps = (best_established_bps > 0.0) ? best_established_bps : best_any_bps;
    if (best_peer_bps > 0.0) {
        for (const auto& [peer_id, p] : m_peers) {
            if (!p.can_serve_blocks || p.draining_for_rotation || p.best_height <= m_tip_height || p.samples == 0) continue;
            if (IsFastTierPeer(p, best_peer_bps, max_fast_rtt)) {
                ++known_fast_peers;
            }
        }
    }

    drain_bps = std::max(m_connect_bps, sum_bps);
    drain_blocks_ps = std::max(m_connect_blocks_ps, sum_blocks_ps);

    m_cached_drain_bps = drain_bps;
    m_cached_drain_blocks_ps = drain_blocks_ps;
    m_cached_best_peer_bps = best_peer_bps;
    m_cached_known_fast_peers = known_fast_peers;
    m_cached_max_fast_rtt = max_fast_rtt;
    m_cached_min_rtt = min_rtt;
    m_cached_active_download_peers = active_download_peers;
    m_drain_cache_valid = true;
}

bool BlockDownloadScheduler::CanHedgeBytes(uint64_t est_bytes) const
{
    const uint64_t allowed = static_cast<uint64_t>(static_cast<double>(m_total_delivered_bytes) * m_config.hedge_max_dup_fraction) + m_config.hedge_burst_bytes;
    return m_total_hedged_bytes + est_bytes <= allowed;
}

BlockDownloadScheduler::SelectionResult BlockDownloadScheduler::SelectBlocksForPeer(
    PeerId id,
    int peer_best_height,
    int max_count,
    std::chrono::microseconds now,
    const std::function<bool(int height)>& is_stored_on_disk,
    const std::function<bool(int height)>& peer_cannot_serve)
{
    SelectionResult result;
    if (max_count <= 0 || peer_best_height <= m_tip_height) return result;

    auto peer_it = m_peers.find(id);
    if (peer_it == m_peers.end()) return result;
    PeerState& peer = peer_it->second;

    if (!peer.can_serve_blocks || peer.draining_for_rotation || peer.silent_dropper || now < peer.paused_until) return result;
    if (peer_best_height > peer.best_height) {
        const bool crossed_tip = (peer.best_height <= m_tip_height && peer_best_height > m_tip_height);
        peer.best_height = peer_best_height;
        if (crossed_tip) InvalidateDrainCache();
    }

    const int block_budget = ComputePeerBlockBudget(id);
    const uint64_t byte_budget = ComputePeerByteBudget(id);
    int avail_blocks = std::min(max_count, std::max(0, block_budget - peer.on_wire_blocks));
    const bool peer_pipeline_full = (avail_blocks <= 0) || (peer.on_wire_blocks > 0 && peer.on_wire_bytes >= byte_budget);
    const bool global_inflight_full = (m_global_inflight_bytes >= m_config.max_global_inflight_bytes && m_global_inflight_bytes > 0);
    // Allow a busy fast/hedge-eligible peer to fire at most one emergency frontier hedge
    // even when its normal pipeline or the global in-flight cap is full, so a single
    // stalled frontier owner cannot freeze the entire peer pool.
    const bool can_emergency_frontier_hedge = m_config.enable_hedging && peer.samples > 0 &&
        peer.on_wire_blocks < m_config.max_peer_inflight_blocks;
    if (peer_pipeline_full && !can_emergency_frontier_hedge) return result;
    if (global_inflight_full && !m_config.enable_hedging) return result;

    const uint64_t est_block = static_cast<uint64_t>(std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES));
    double drain_bps = 0.0;
    double drain_blocks_ps = 0.0;
    double best_peer_bps = 0.0;
    int known_fast_peers = 0;
    std::chrono::microseconds max_fast_rtt{0};
    std::chrono::microseconds min_rtt{0};
    ComputeDrainRates(drain_bps, drain_blocks_ps, best_peer_bps, known_fast_peers, max_fast_rtt, min_rtt);

    const bool is_unknown = (peer.samples == 0);
    const bool is_fast_tier = (!is_unknown && (known_fast_peers == 0 || IsFastTierPeer(peer, best_peer_bps, max_fast_rtt)));
    // Allow any solid low-RTT peer (>= 20% of best_peer_bps) to hedge a stalled frontier
    // block so a lone ultra-fast outlier cannot disqualify dozens of 100-300 Mbps peers
    // from rescuing the frontier.
    const bool is_frontier_hedge_eligible = is_fast_tier ||
        (!is_unknown && peer.rtt <= max_fast_rtt && best_peer_bps > 0.0 && PeerBandwidthBps(peer) >= best_peer_bps * 0.20);
    if (peer_pipeline_full && !is_frontier_hedge_eligible) return result;
    if (global_inflight_full && !is_frontier_hedge_eligible) return result;

    const int window_end = std::min(peer_best_height, m_tip_height + m_config.window_blocks);
    int effective_window_end = window_end;

    uint64_t ahead_bytes = m_prefix_stored_bytes;
    int selected_blocks = 0;
    PeerId first_inflight_owner = -1;
    int first_inflight_height = -1;
    bool head_stalling = false;
    bool any_needed_in_window = false;
    int fallback_tail_probe_height = -1;

    // Precompute hedging invariants outside the ring scan so thousands of in-flight
    // slots past the hedging horizon skip hash lookups and floating-point math.
    const double hedge_bps = (m_connect_bps > 0.0) ? m_connect_bps : drain_bps;
    const double hedge_blocks_ps = (m_connect_blocks_ps > 0.0) ? m_connect_blocks_ps : drain_blocks_ps;
    bool frontier_owner_long_quiet = false;
    const auto single_est_eta = is_fast_tier ? SingleBlockEta(peer, est_block) : std::chrono::microseconds{0};
    auto cur_peer_eta = (!is_fast_tier && known_fast_peers > 0) ? BatchBlockEta(peer, 1, est_block) : std::chrono::microseconds{0};
    bool can_hedge_behind_frontier = m_config.enable_hedging && is_fast_tier && !global_inflight_full && !peer_pipeline_full;

    auto can_add_more = [&]() {
        if (peer_pipeline_full) return false;
        if (selected_blocks >= avail_blocks) return false;
        if (peer.on_wire_blocks > 0 && peer.on_wire_bytes >= byte_budget) return false;
        if (m_global_inflight_bytes >= m_config.max_global_inflight_bytes && m_global_inflight_bytes > 0) return false;
        return true;
    };

    // Advance the cached contiguous STORED prefix so repeated scans skip already-stored
    // blocks in O(1) while preserving exact ahead_bytes accounting.
    int scan_start = std::max(m_tip_height + 1, m_first_unstored_height);
    if (scan_start > m_tip_height + 1 && m_config.max_ahead_bytes > 0 && ahead_bytes >= m_config.max_ahead_bytes) {
        return result;
    }

    // If the non-NEEDED prefix cache is valid and this peer cannot hedge any IN_FLIGHT slot,
    // jump directly to the first NEEDED slot in O(1) while preserving first_inflight_owner
    // for staller detection and exact ahead_bytes accounting.
    const bool may_hedge_any = m_config.enable_hedging && is_frontier_hedge_eligible;
    if (m_scan_cache_valid && !may_hedge_any) {
        if (m_scan_cache_first_inflight_h != -1 && m_scan_cache_first_inflight_h <= window_end) {
            first_inflight_height = m_scan_cache_first_inflight_h;
            first_inflight_owner = m_scan_cache_first_inflight_owner;
        }
        scan_start = std::max(scan_start, m_scan_cache_first_needed);
        ahead_bytes = m_scan_cache_ahead_bytes;
    }

    // Record the contiguous non-NEEDED prefix on the first full scan after an invalidation
    // so subsequent peers in the same scheduling pass skip IN_FLIGHT slots in O(1).
    const bool building_scan_cache = !m_scan_cache_valid && (scan_start == std::max(m_tip_height + 1, m_first_unstored_height));
    bool scan_cache_seen_needed = false;
    int cache_first_needed = scan_start;
    uint64_t cache_ahead_bytes = ahead_bytes;
    int cache_first_inflight_h = -1;
    PeerId cache_first_inflight_owner = -1;
    bool scan_cache_hit_window_end = false;

    for (int h = scan_start; h <= window_end; ++h) {
        if (m_config.max_ahead_bytes > 0 && ahead_bytes >= m_config.max_ahead_bytes) {
            effective_window_end = h - 1;
            if (building_scan_cache && !scan_cache_seen_needed) {
                cache_first_needed = h;
                cache_ahead_bytes = ahead_bytes;
                scan_cache_seen_needed = true;
            }
            break;
        }

        Slot& slot = EnsureSlot(h);
        if (slot.state == SlotState::NEEDED && is_stored_on_disk && is_stored_on_disk(h)) {
            slot.state = SlotState::STORED;
            slot.est_bytes = static_cast<uint32_t>(std::min<uint64_t>(est_block, std::numeric_limits<uint32_t>::max()));
        }

        const uint64_t slot_bytes = slot.est_bytes > 0 ? uint64_t{slot.est_bytes} : est_block;
        const int blocks_ahead = h - m_tip_height - 1;

        if (slot.state == SlotState::STORED || slot.state == SlotState::RECEIVED) {
            if (slot.est_bytes == 0) {
                slot.est_bytes = static_cast<uint32_t>(std::min<uint64_t>(est_block, std::numeric_limits<uint32_t>::max()));
            }
            if (slot.state == SlotState::STORED && h == m_first_unstored_height) {
                m_prefix_stored_bytes += slot.est_bytes;
                ++m_first_unstored_height;
            }
            ahead_bytes += slot.est_bytes;
            if (building_scan_cache && !scan_cache_seen_needed) {
                cache_first_needed = h + 1;
                cache_ahead_bytes = ahead_bytes;
            }
            continue;
        }

        if (slot.state == SlotState::IN_FLIGHT) {
            if (first_inflight_owner == -1 && slot.num_owners > 0) {
                first_inflight_owner = slot.owners[0].peer_id;
                first_inflight_height = h;
                if (building_scan_cache && cache_first_inflight_h == -1) {
                    cache_first_inflight_h = h;
                    cache_first_inflight_owner = first_inflight_owner;
                }
                const auto head_owner_it = m_peers.find(first_inflight_owner);
                head_stalling = (head_owner_it != m_peers.end() && head_owner_it->second.is_stalling);
                if (head_stalling) can_hedge_behind_frontier = false;
                if (h == m_tip_height + 1 && !head_stalling) {
                    const auto req_at = slot.owners[0].requested_at;
                    auto quiet_ref = req_at;
                    if (head_owner_it != m_peers.end() && head_owner_it->second.last_delivery_at > quiet_ref) {
                        quiet_ref = head_owner_it->second.last_delivery_at;
                    }
                    frontier_owner_long_quiet = (now >= quiet_ref + std::chrono::seconds{2});
                }
            }

            const bool is_frontier = (h == first_inflight_height);
            // Allow hedging the immediate frontier even when global_inflight_full or
            // peer_pipeline_full so a single stalled frontier block cannot freeze all peers.
            const bool allow_this_hedge = is_frontier
                ? (m_config.enable_hedging && is_frontier_hedge_eligible &&
                   (peer_pipeline_full ? (selected_blocks == 0 && peer.on_wire_blocks < m_config.max_peer_inflight_blocks)
                                       : (selected_blocks < avail_blocks)))
                : (can_hedge_behind_frontier && can_add_more());

            const bool already_owned_by_us = [&]() {
                for (uint8_t oi = 0; oi < slot.num_owners; ++oi) {
                    if (slot.owners[oi].peer_id == id) return true;
                }
                return false;
            }();
            const uint8_t max_owners_for_hedge = is_frontier ? uint8_t{3} : uint8_t{2};

            if (allow_this_hedge &&
                !(head_stalling && !is_frontier) &&
                slot.num_owners >= 1 && slot.num_owners < max_owners_for_hedge && !already_owned_by_us &&
                h >= peer.min_available_height && !(peer_cannot_serve && peer_cannot_serve(h)) &&
                CanHedgeBytes(slot_bytes)) {
                const bool same_long_quiet_owner = frontier_owner_long_quiet && slot.owners[0].peer_id == first_inflight_owner;
                const double eff_hedge_bps = same_long_quiet_owner ? drain_bps : hedge_bps;
                const double eff_hedge_blocks_ps = same_long_quiet_owner ? drain_blocks_ps : hedge_blocks_ps;
                const double need_s = (eff_hedge_bps > 0.0 && eff_hedge_blocks_ps > 0.0)
                    ? std::max(static_cast<double>(ahead_bytes) / eff_hedge_bps, static_cast<double>(blocks_ahead) / eff_hedge_blocks_ps)
                    : 0.0;
                const auto t_need = std::chrono::microseconds{static_cast<int64_t>(need_s * 1'000'000.0)};
                const auto our_eta = is_frontier ? BatchBlockEta(peer, 1, slot_bytes) : single_est_eta;
                const auto max_frontier_hedge_eta = std::max(m_config.target_pipeline_time * 2, peer.rtt * 4);
                const bool frontier_fifo_too_deep = is_frontier && peer.on_wire_blocks > 0 && our_eta > max_frontier_hedge_eta;
                const auto launch_horizon = is_frontier ? our_eta : SingleBlockEta(peer, slot_bytes);
                if (!is_frontier && t_need > launch_horizon && slot_bytes <= est_block * 2) {
                    // Since ahead_bytes and blocks_ahead increase monotonically, no deeper
                    // in-flight slot can enter the behind-frontier hedge horizon either.
                    can_hedge_behind_frontier = false;
                } else if (!frontier_fifo_too_deep && t_need <= launch_horizon) {
                    // Evaluate every existing owner of this slot (1 normally, up to 2 on a
                    // stalled frontier block needing a second hedge): only hedge if ALL
                    // existing owners are too slow or stalled.
                    bool any_owner_stalling = false;
                    bool all_owners_too_slow = true;
                    const auto max_frontier_rtt_stall = std::max(min_rtt * 8, std::chrono::microseconds{2'000'000});
                    const auto compare_eta = is_frontier ? our_eta : BatchBlockEta(peer, 1, slot_bytes);

                    for (uint8_t oi = 0; oi < slot.num_owners; ++oi) {
                        const auto& owner_rec = slot.owners[oi];
                        const auto owner_it = m_peers.find(owner_rec.peer_id);
                        if (owner_it != m_peers.end() && owner_it->second.is_stalling) {
                            any_owner_stalling = true;
                            break;
                        }
                        const auto elapsed = (now >= owner_rec.requested_at)
                            ? (now - owner_rec.requested_at)
                            : std::chrono::microseconds{0};
                        const auto owner_rtt = (owner_it != m_peers.end()) ? owner_it->second.rtt : DEFAULT_RTT;
                        bool skipped_ahead = false;
                        bool owner_stalled = false;
                        auto owner_quiet = elapsed;
                        std::chrono::microseconds owner_rem{0};
                        if (owner_it != m_peers.end()) {
                            const PeerState& owner_state = owner_it->second;
                            if (owner_state.last_delivery_at > owner_rec.requested_at) {
                                owner_quiet = (now >= owner_state.last_delivery_at)
                                    ? (now - owner_state.last_delivery_at)
                                    : std::chrono::microseconds{0};
                            }
                            const uint64_t delivered_since = (owner_state.samples >= owner_rec.owner_samples_at_req)
                                ? (owner_state.samples - owner_rec.owner_samples_at_req)
                                : 0;
                            skipped_ahead = delivered_since > static_cast<uint64_t>(owner_rec.queued_ahead_blocks);
                            if (!skipped_ahead) {
                                if (owner_state.samples > 0) {
                                    const int remaining_ahead = owner_rec.queued_ahead_blocks - static_cast<int>(delivered_since);
                                    const double bps = PeerBandwidthBps(owner_state);
                                    const double wire_us = (static_cast<double>(slot_bytes) * 1'000'000.0) / bps;
                                    const auto block_us = std::chrono::microseconds{
                                        static_cast<int64_t>(std::max(wire_us, static_cast<double>(std::max<int64_t>(owner_state.ewma_delivery_time.count(), 1))))
                                    };
                                    // Treat a peer as stalled once silent past TCP loss recovery
                                    // (4 * owner_rtt, capped for the immediate frontier relative to
                                    // min_rtt), two of its own block intervals (capped at 1.5s when
                                    // tip+1 itself is blocked), and a 200ms floor so tiny-block
                                    // jitter does not trigger spurious hedge storms.
                                    static constexpr std::chrono::microseconds MIN_STALL_FLOOR{std::chrono::milliseconds{200}};
                                    const bool tip_blocked_now = (h == m_tip_height + 1);
                                    const auto rtt_stall = is_frontier ? std::min(owner_rtt * 4, max_frontier_rtt_stall) : (owner_rtt * 4);
                                    const auto block_stall = tip_blocked_now
                                        ? std::min(block_us * 2, std::max(min_rtt * 8, std::chrono::microseconds{1'500'000}))
                                        : (block_us * 2);
                                    const auto stall_threshold = std::max({rtt_stall, block_stall, MIN_STALL_FLOOR});
                                    owner_stalled = (owner_quiet >= stall_threshold);
                                    if (is_frontier) {
                                        const auto min_wait = std::min(owner_rtt, tip_blocked_now ? std::chrono::microseconds{250'000} : std::chrono::microseconds{500'000});
                                        if (elapsed >= min_wait) {
                                            const auto expected_head = (delivered_since == 0 ? owner_rtt : std::chrono::microseconds{0}) + block_us;
                                            const auto head_rem = (owner_quiet < expected_head)
                                                ? (expected_head - owner_quiet)
                                                : std::chrono::microseconds{0};
                                            const auto fifo_rem = head_rem + std::chrono::microseconds{static_cast<int64_t>(remaining_ahead) * block_us.count()};
                                            owner_rem = owner_stalled ? std::max(fifo_rem, owner_quiet) : fifo_rem;
                                        }
                                    } else if (owner_stalled) {
                                        owner_rem = owner_quiet;
                                    }
                                } else {
                                    // Unknown owner (no delivery samples yet): cap frontier wait relative
                                    // to min_rtt (floor 2s) so a newly connected 5s-RTT peer cannot block
                                    // the tip for 20s without a hedge while preserving Tor/test margins.
                                    const auto raw_stall = std::max(owner_rtt * 4, SingleBlockEta(owner_state, slot_bytes));
                                    const auto stall_threshold = is_frontier ? std::min(raw_stall, max_frontier_rtt_stall) : raw_stall;
                                    if (owner_quiet >= stall_threshold) {
                                        owner_stalled = true;
                                        owner_rem = owner_quiet;
                                    }
                                }
                            }
                        } else if (elapsed >= owner_rtt * 4) {
                            owner_stalled = true;
                            owner_rem = elapsed;
                        }

                        // When a frontier owner has already gone silent past stall_threshold,
                        // rescue tip+1 at 1.0x our ETA (or 1.25x for near-frontier) instead
                        // of waiting 2x a full pipeline.
                        const double eff_ratio = (h == m_tip_height + 1 && owner_stalled)
                            ? std::min(m_config.hedge_eta_ratio, 1.0)
                            : ((is_frontier && owner_stalled)
                                ? std::min(m_config.hedge_eta_ratio, 1.25)
                                : m_config.hedge_eta_ratio);
                        const bool this_owner_too_slow = skipped_ahead ||
                            static_cast<double>(owner_rem.count()) > eff_ratio * static_cast<double>(compare_eta.count());
                        if (!this_owner_too_slow) {
                            all_owners_too_slow = false;
                            break;
                        }
                    }

                    if (!any_owner_stalling && all_owners_too_slow) {
                        RecordBlockRequested(id, h, now, static_cast<uint32_t>(std::min<uint64_t>(slot_bytes, std::numeric_limits<uint32_t>::max())), /*hedged=*/true);
                        result.hedged_heights.push_back(h);
                        ++selected_blocks;
                        if (!can_add_more()) break;
                    }
                }
            }

            if ((global_inflight_full || peer_pipeline_full) && is_frontier) break;
            if (can_hedge_behind_frontier && first_inflight_height != -1 && h - first_inflight_height >= 64) {
                // Limit behind-frontier hedge scanning to 64 blocks past the frontier so fast
                // peers jump via the non-NEEDED prefix cache in O(1) even on tiny-block eras.
                can_hedge_behind_frontier = false;
            }
            ahead_bytes += slot_bytes;
            if (building_scan_cache && !scan_cache_seen_needed) {
                cache_first_needed = h + 1;
                cache_ahead_bytes = ahead_bytes;
            }
            // Once past the hedging horizon, jump straight to the cached first NEEDED slot in O(1).
            if (m_scan_cache_valid && !can_hedge_behind_frontier && h + 1 < m_scan_cache_first_needed) {
                h = m_scan_cache_first_needed - 1;
                ahead_bytes = m_scan_cache_ahead_bytes;
            }
            continue;
        }

        if (building_scan_cache && !scan_cache_seen_needed) {
            cache_first_needed = h;
            cache_ahead_bytes = ahead_bytes;
            scan_cache_seen_needed = true;
        }

        if (global_inflight_full || peer_pipeline_full) break;

        // SlotState::NEEDED
        if (h < peer.min_available_height || (peer_cannot_serve && peer_cannot_serve(h))) {
            ahead_bytes += slot_bytes;
            continue;
        }
        any_needed_in_window = true;

        const double need_s = (drain_bps > 0.0 && drain_blocks_ps > 0.0)
            ? std::max(static_cast<double>(ahead_bytes) / drain_bps, static_cast<double>(blocks_ahead) / drain_blocks_ps)
            : 0.0;
        const auto t_need = std::chrono::microseconds{static_cast<int64_t>(need_s * 1'000'000.0)};

        bool eligible = false;
        if (is_fast_tier) {
            eligible = true;
        } else if (known_fast_peers == 0) {
            // During initial IBD bootstrap (before any peer has delivered a block), ping
            // measurements from header sync already distinguish low-RTT clearnet peers from
            // high-RTT/slow peers. Keep high-RTT peers off the immediate frontier [tip+1..tip+2048]
            // so 200+ slow peers do not lock the first few thousand blocks in second #1.
            const auto bootstrap_rtt_limit = std::max(min_rtt * 4, std::chrono::microseconds{80'000});
            const bool defer_bootstrap_high_rtt = peer.has_rtt &&
                min_rtt < std::chrono::milliseconds{250} &&
                peer.rtt > bootstrap_rtt_limit &&
                window_end > m_tip_height + 2048 &&
                h <= m_tip_height + 2048;
            if (!defer_bootstrap_high_rtt) {
                eligible = true;
            } else {
                fallback_tail_probe_height = h;
                const int target_h = std::min(window_end, m_tip_height + 2049);
                if (target_h > h + 1) {
                    ahead_bytes += static_cast<uint64_t>(target_h - h) * est_block;
                    h = target_h - 1;
                    continue;
                }
            }
        } else {
            const auto eta = (slot_bytes == est_block) ? cur_peer_eta : BatchBlockEta(peer, 1, slot_bytes);
            if (static_cast<double>(eta.count()) <= m_config.placement_safety * static_cast<double>(t_need.count())) {
                eligible = true;
            } else {
                fallback_tail_probe_height = h;
                // O(1) placement jump: since ahead_bytes and blocks_ahead grow monotonically
                // across NEEDED slots, jump directly to the earliest height where t_need can
                // reach eta / placement_safety instead of scanning up to 131k NEEDED slots.
                if (m_config.placement_safety > 0.0 && (drain_bps > 0.0 || drain_blocks_ps > 0.0)) {
                    const double target_s = static_cast<double>(eta.count()) / (m_config.placement_safety * 1'000'000.0);
                    int64_t h_by_blocks = static_cast<int64_t>(window_end) + 1;
                    if (drain_blocks_ps > 0.0) {
                        const double needed_blocks = std::ceil(target_s * drain_blocks_ps);
                        if (needed_blocks < static_cast<double>(m_config.window_blocks + 2)) {
                            h_by_blocks = static_cast<int64_t>(m_tip_height) + 1 + static_cast<int64_t>(needed_blocks);
                        }
                    }
                    int64_t h_by_bytes = static_cast<int64_t>(window_end) + 1;
                    if (drain_bps > 0.0 && est_block > 0) {
                        const double target_bytes = target_s * drain_bps;
                        if (target_bytes <= static_cast<double>(ahead_bytes)) {
                            h_by_bytes = h;
                        } else {
                            const double extra_slots = std::ceil((target_bytes - static_cast<double>(ahead_bytes)) / static_cast<double>(est_block));
                            if (extra_slots < static_cast<double>(m_config.window_blocks + 2)) {
                                h_by_bytes = static_cast<int64_t>(h) + static_cast<int64_t>(extra_slots);
                            }
                        }
                    }
                    const int64_t jump_h = std::min(h_by_blocks, h_by_bytes);
                    int64_t effective_limit = window_end;
                    if (m_config.max_ahead_bytes > 0) {
                        const uint64_t rem_bytes = (m_config.max_ahead_bytes > ahead_bytes) ? (m_config.max_ahead_bytes - ahead_bytes) : 0;
                        const int64_t rem_slots = static_cast<int64_t>((rem_bytes + est_block - 1) / est_block);
                        if (rem_slots <= 0) {
                            effective_limit = h;
                        } else {
                            effective_limit = std::min<int64_t>(effective_limit, static_cast<int64_t>(h) + rem_slots - 1);
                        }
                    }
                    if (jump_h > effective_limit) {
                        // Peer's ETA exceeds the entire remaining window; find a safe tail-probe
                        // slot near effective_limit in O(1) and exit the loop.
                        for (int tail_h = static_cast<int>(effective_limit); tail_h > h; --tail_h) {
                            if (tail_h < peer.min_available_height) break;
                            const Slot* ts = FindSlot(tail_h);
                            if (ts && ts->state != SlotState::NEEDED) continue;
                            if (is_stored_on_disk && is_stored_on_disk(tail_h)) continue;
                            if (peer_cannot_serve && peer_cannot_serve(tail_h)) continue;
                            fallback_tail_probe_height = tail_h;
                            break;
                        }
                        break;
                    }
                    if (jump_h > static_cast<int64_t>(h) + 1) {
                        ahead_bytes += static_cast<uint64_t>(jump_h - h) * est_block;
                        h = static_cast<int>(jump_h) - 1;
                        continue;
                    }
                }
            }
        }

        if (eligible) {
            RecordBlockRequested(id, h, now, static_cast<uint32_t>(std::min<uint64_t>(slot_bytes, std::numeric_limits<uint32_t>::max())), /*hedged=*/false);
            result.heights.push_back(h);
            ++selected_blocks;
            if (!is_fast_tier && known_fast_peers > 0) {
                cur_peer_eta = BatchBlockEta(peer, 1, est_block);
            }
            if (building_scan_cache && h == cache_first_needed) {
                if (cache_first_inflight_h == -1) {
                    cache_first_inflight_h = h;
                    cache_first_inflight_owner = id;
                }
                cache_ahead_bytes += slot_bytes;
                ++cache_first_needed;
            }
            if (!can_add_more()) break;
        }

        ahead_bytes += slot_bytes;
    }
    if (building_scan_cache && (scan_cache_seen_needed || (!global_inflight_full && !peer_pipeline_full))) {
        // Only commit the prefix cache if the scan actually reached a NEEDED slot,
        // max_ahead_bytes, or the end of the window (not an early break on is_frontier).
        if (!scan_cache_seen_needed && window_end == m_tip_height + m_config.window_blocks) {
            scan_cache_hit_window_end = true;
        }
        if (scan_cache_seen_needed || scan_cache_hit_window_end) {
            m_scan_cache_valid = true;
            m_scan_cache_first_needed = cache_first_needed;
            m_scan_cache_ahead_bytes = cache_ahead_bytes;
            m_scan_cache_first_inflight_h = cache_first_inflight_h;
            m_scan_cache_first_inflight_owner = cache_first_inflight_owner;
        }
    }

    if (!peer_pipeline_full && result.heights.empty() && result.hedged_heights.empty() && fallback_tail_probe_height != -1) {
        if (is_unknown) {
            RecordBlockRequested(id, fallback_tail_probe_height, now, static_cast<uint32_t>(std::min<uint64_t>(est_block, std::numeric_limits<uint32_t>::max())), /*hedged=*/false);
            result.heights.push_back(fallback_tail_probe_height);
        } else if (!is_fast_tier && peer.on_wire_blocks == 0) {
            const auto last_activity = std::max(peer.last_delivery_at, peer.last_tail_probe_at);
            if (now >= last_activity + m_config.tail_probe_interval) {
                RecordBlockRequested(id, fallback_tail_probe_height, now, static_cast<uint32_t>(std::min<uint64_t>(est_block, std::numeric_limits<uint32_t>::max())), /*hedged=*/false);
                peer.last_tail_probe_at = now;
                result.heights.push_back(fallback_tail_probe_height);
            }
        }
    }

    // Staller detection: this peer has capacity for more blocks and could not be assigned any
    // new block because the entire window is already stored or in flight, yet more blocks exist
    // beyond the window and another peer owns the lowest unstored block. Report the staller
    // even if this peer already holds a higher-height in-flight or hedged block.
    if (!peer_pipeline_full && !any_needed_in_window && result.heights.empty() &&
        first_inflight_owner != -1 && first_inflight_owner != id &&
        peer_best_height > effective_window_end) {
        const int next_h = effective_window_end + 1;
        const bool next_already_stored = (is_stored_on_disk && is_stored_on_disk(next_h));
        const bool next_unservable = (next_h < peer.min_available_height) || (peer_cannot_serve && peer_cannot_serve(next_h));
        if (!next_already_stored && !next_unservable) {
            result.staller = first_inflight_owner;
        }
    }

    return result;
}

std::vector<PeerId> BlockDownloadScheduler::SelectSlowTempPeersToRotate(std::span<const PeerId> temp_peers, std::chrono::microseconds now, size_t max_concurrent, bool allow_slow_rotation)
{
    std::vector<PeerId> to_disconnect;
    if (max_concurrent == 0 || temp_peers.empty()) return to_disconnect;

    double drain_bps = 0.0;
    double drain_blocks_ps = 0.0;
    double best_peer_bps = 0.0;
    int known_fast_peers = 0;
    std::chrono::microseconds max_fast_rtt{0};
    std::chrono::microseconds min_rtt{0};
    ComputeDrainRates(drain_bps, drain_blocks_ps, best_peer_bps, known_fast_peers, max_fast_rtt, min_rtt);

    // Scale the rotation, silence, draining, and goodput-window horizons up on very slow
    // links (worse than Tor, where a single average block can take 30+ seconds) so healthy
    // helpers have time to deliver multiple blocks before being judged silent or slow.
    std::chrono::microseconds link_scale{0};
    if (best_peer_bps > 0.0) {
        const double est_block = std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES);
        const auto best_block_us = std::chrono::microseconds{
            static_cast<int64_t>((est_block * 1'000'000.0) / best_peer_bps)
        };
        link_scale = (min_rtt + best_block_us) * 4;
    }
    const auto rotate_window = std::max(TEMP_PEER_ROTATE_MIN_AGE, link_scale);
    const auto silent_window = std::max(TEMP_PEER_SILENT_ROTATE_AGE, link_scale);
    const auto drain_grace = std::max(TEMP_PEER_DRAIN_GRACE, link_scale);

    // Collect any already-draining helpers whose in-flight blocks finished or whose
    // drain grace period elapsed, while counting helpers still actively draining.
    size_t still_draining = 0;
    for (PeerId id : temp_peers) {
        auto it = m_peers.find(id);
        if (it == m_peers.end()) continue;
        const PeerState& peer = it->second;
        if (!peer.is_temp_ibd_helper || !peer.draining_for_rotation) continue;
        if (peer.on_wire_blocks == 0 || now >= peer.draining_since + drain_grace) {
            to_disconnect.push_back(id);
        } else {
            ++still_draining;
        }
    }

    if (known_fast_peers == 0 || best_peer_bps <= 0.0 || m_first_download_at == std::chrono::microseconds{0}) return to_disconnect;

    // Account live on-wire time and compute the reference fast-tier goodput across all
    // active peers over the same rolling window so comparisons stay dimensionless across
    // link speeds while resisting a lone ultra-fast outlier.
    std::vector<double> active_goodputs;
    active_goodputs.reserve(m_peers.size());
    for (auto& [peer_id, p] : m_peers) {
        AccountPeerWireTime(p, now);
        if (!p.can_serve_blocks || p.draining_for_rotation || p.best_height <= m_tip_height || p.samples == 0) continue;
        const double gp = PeerGoodputBps(p, now);
        if (gp > 0.0) active_goodputs.push_back(gp);
    }
    if (active_goodputs.empty()) return to_disconnect;

    std::sort(active_goodputs.begin(), active_goodputs.end(), std::greater<double>{});
    const double best_goodput_bps = active_goodputs.front();
    // In large IBD helper pools (>= 16 active peers), anchor slow-peer rotation to the
    // 75th-percentile peer at 0.35x so threshold scales smoothly as the top quartile fills
    // with fast peers (keeping solid >= 50 Mbps peers while rotating out slow campers
    // without being skewed by top-decile outliers).
    const bool large_pool = (active_goodputs.size() >= 16);
    const double ref_goodput_bps = large_pool
        ? active_goodputs[active_goodputs.size() / 4]
        : ((active_goodputs.size() >= 3)
            ? std::max(active_goodputs[2], best_goodput_bps * 0.5)
            : best_goodput_bps);
    const double slow_threshold_bps = ref_goodput_bps * (large_pool ? 0.35 : TEMP_PEER_SLOW_RATIO);
    // Do not rotate measured peers for byte-goodput during tiny early-chain blocks
    // (< 64 KiB, e.g. 0->200k) where 215-byte block byte-rates are meaningless and
    // churning helpers drops active pipelines.
    const bool allow_measured_slow = allow_slow_rotation && (!large_pool || m_avg_block_bytes >= 64.0 * 1024.0);
    const bool clearnet_fast_rtt = (min_rtt < std::chrono::milliseconds{250});
    const auto extreme_rtt_threshold = std::max(min_rtt * 10, std::chrono::microseconds{1'500'000});

    struct SlowCandidate {
        PeerId id;
        double goodput;
    };
    std::vector<SlowCandidate> candidates;

    for (PeerId id : temp_peers) {
        auto it = m_peers.find(id);
        if (it == m_peers.end()) continue;
        const PeerState& peer = it->second;
        if (!peer.is_temp_ibd_helper || peer.draining_for_rotation) continue;

        // Measure age from when block download actually started so helpers that
        // connected during header sync are not immediately evicted as silent.
        const auto age_base = std::max(peer.connected_at, m_first_download_at);
        if (peer.samples == 0) {
            if (now >= age_base + silent_window ||
                (allow_slow_rotation && clearnet_fast_rtt && peer.has_rtt &&
                 peer.rtt > extreme_rtt_threshold && now >= age_base + std::chrono::seconds{5})) {
                candidates.push_back(SlowCandidate{id, 0.0});
            }
            continue;
        }

        if (!allow_measured_slow) continue;
        if (now < age_base + rotate_window) continue;

        const double goodput = (peer.best_height <= m_tip_height) ? 0.0 : PeerGoodputBps(peer, now);
        if (goodput <= slow_threshold_bps) {
            candidates.push_back(SlowCandidate{id, goodput});
        }
    }

    // Slide the two-bucket goodput window after evaluating all candidates on the same window.
    for (auto& [peer_id, p] : m_peers) {
        if (now >= p.cur_window_start + rotate_window &&
            (p.cur_window_active > std::chrono::microseconds{0} || p.cur_window_bytes > 0)) {
            p.prev_window_bytes = p.cur_window_bytes;
            p.prev_window_active = p.cur_window_active;
            p.cur_window_bytes = 0;
            p.cur_window_active = std::chrono::microseconds{0};
            p.cur_window_start = now;
        }
    }

    const size_t active_rotations = still_draining + to_disconnect.size();
    const size_t budget = (max_concurrent > active_rotations) ? (max_concurrent - active_rotations) : 0;
    if (budget == 0 || candidates.empty()) return to_disconnect;

    std::sort(candidates.begin(), candidates.end(), [](const SlowCandidate& a, const SlowCandidate& b) {
        if (a.goodput != b.goodput) return a.goodput < b.goodput;
        return a.id < b.id;
    });

    for (size_t i = 0; i < candidates.size() && i < budget; ++i) {
        PeerState& chosen = m_peers.at(candidates[i].id);
        if (chosen.on_wire_blocks == 0) {
            to_disconnect.push_back(candidates[i].id);
        } else {
            // Drain busy helpers before disconnecting so in-flight blocks can complete cleanly
            // instead of refusing rotation whenever on_wire_blocks > 0 on a check tick.
            chosen.draining_for_rotation = true;
            chosen.draining_since = now;
            InvalidateDrainCache();
        }
    }

    return to_disconnect;
}

std::optional<PeerId> BlockDownloadScheduler::SelectSlowTempPeerToRotate(std::span<const PeerId> temp_peers, std::chrono::microseconds now)
{
    auto peers = SelectSlowTempPeersToRotate(temp_peers, now, /*max_concurrent=*/1);
    if (peers.empty()) return std::nullopt;
    return peers.front();
}

std::optional<BlockDownloadScheduler::PeerStats> BlockDownloadScheduler::GetPeerStats(PeerId id) const
{
    const auto it = m_peers.find(id);
    if (it == m_peers.end()) return std::nullopt;
    const PeerState& p = it->second;
    return PeerStats{
        .rtt = p.rtt,
        .ewma_delivery_time = p.ewma_delivery_time,
        .ewma_block_bytes = p.ewma_block_bytes,
        .samples = p.samples,
        .bytes_delivered = p.bytes_delivered,
        .on_wire_blocks = p.on_wire_blocks,
        .on_wire_bytes = p.on_wire_bytes,
        .bandwidth_bps = PeerBandwidthBps(p),
        .silent_drops = p.silent_drops,
        .silent_drop_ewma = p.silent_drop_ewma,
        .draining_for_rotation = p.draining_for_rotation,
    };
}

BlockDownloadScheduler::SlotState BlockDownloadScheduler::GetSlotState(int height) const
{
    const Slot* slot = FindSlot(height);
    return slot ? slot->state : SlotState::EMPTY;
}

bool BlockDownloadScheduler::CanConsiderEmergencyFrontierHedge(PeerId id, std::chrono::microseconds now) const
{
    if (!m_config.enable_hedging) return false;
    const int frontier_h = m_scan_cache_valid
        ? m_scan_cache_first_inflight_h
        : std::max(m_tip_height + 1, m_first_unstored_height);
    if (frontier_h <= m_tip_height) return false;
    const Slot* slot = FindSlot(frontier_h);
    if (!slot || slot->state != SlotState::IN_FLIGHT || slot->num_owners == 0 || slot->num_owners >= 3) return false;
    // Only wake a pipeline-full peer when the frontier block has been in-flight long enough
    // that it could plausibly need an emergency hedge.
    if (now < slot->owners[0].requested_at + std::chrono::milliseconds{500}) return false;
    for (uint8_t i = 0; i < slot->num_owners; ++i) {
        if (slot->owners[i].peer_id == id) return false;
    }
    const auto it = m_peers.find(id);
    if (it == m_peers.end()) return false;
    const PeerState& peer = it->second;
    if (!peer.can_serve_blocks || peer.draining_for_rotation || peer.silent_dropper ||
        peer.samples == 0 || peer.on_wire_blocks >= m_config.max_peer_inflight_blocks ||
        now < peer.paused_until) {
        return false;
    }
    if (peer.on_wire_blocks > 0) {
        const uint64_t est_block = static_cast<uint64_t>(std::max(m_avg_block_bytes, MIN_EST_BLOCK_BYTES));
        const auto max_frontier_hedge_eta = std::max(m_config.target_pipeline_time * 2, peer.rtt * 4);
        if (BatchBlockEta(peer, 1, est_block) > max_frontier_hedge_eta) return false;
    }
    return true;
}

} // namespace node
