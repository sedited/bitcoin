// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_BLOCK_DOWNLOAD_H
#define BITCOIN_NODE_BLOCK_DOWNLOAD_H

#include <util/byte_units.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace node {

using PeerId = int64_t;

/** Configuration parameters for BlockDownloadScheduler. */
struct BlockDownloadConfig {
    //! Base maximum lookahead window in blocks ahead of the active connected tip.
    int window_blocks{1024};
    //! Maximum estimated bytes of unvalidated/in-flight/stored lookahead ahead of tip.
    //! Zero disables the lookahead byte cap (window_blocks still applies).
    uint64_t max_ahead_bytes{256_MiB};
    //! Maximum total on-the-wire bytes across all peers simultaneously.
    uint64_t max_global_inflight_bytes{128_MiB};
    //! Maximum on-the-wire bytes for any single peer.
    uint64_t max_peer_inflight_bytes{64_MiB};
    //! Maximum on-the-wire blocks for any single peer.
    int max_peer_inflight_blocks{128};
    //! Target wire pipeline duration per peer (used with peer RTT and throughput).
    std::chrono::microseconds target_pipeline_time{std::chrono::milliseconds{1500}};
    //! Safety factor applied to connector need time when placing slower peers off the frontier.
    double placement_safety{1.0};
    //! Minimum idle interval before sending a single tail probe block to a slow peer.
    std::chrono::microseconds tail_probe_interval{std::chrono::seconds{30}};
    //! Hedge when stall time or owner remaining FIFO ETA exceeds this multiple of fast peer ETA.
    double hedge_eta_ratio{2.0};
    //! Maximum steady-state ratio of speculative duplicate bytes to total delivered bytes.
    double hedge_max_dup_fraction{0.05};
    //! Initial duplicate-byte burst budget allowed before delivered bytes accumulate.
    uint64_t hedge_burst_bytes{8_MiB};
    //! Enable or disable speculative hedging.
    bool enable_hedging{true};

    /** Build a RAM-, dbcache-, and prune-aware configuration from the node's BlockCache budget. */
    static BlockDownloadConfig ForNode(size_t block_cache_bytes,
                                       bool pruned,
                                       std::optional<uint64_t> total_ram_bytes = std::nullopt,
                                       uint64_t dbcache_bytes = 0);
};

/**
 * Pure, lock-free-of-cs_main block download scheduler for active-chain IBD.
 *
 * Maintains a fixed ring buffer over heights (tip_height, tip_height + window_blocks],
 * a 2-parameter per-peer transport model (smoothed wire delivery rate + RTT),
 * unified ETA critical-path placement, and duplicate-budgeted speculative hedging.
 *
 * Permanent peers are never marked for disconnection due to low speed; slow peers
 * naturally receive work only where their ETA fits inside the connector's need horizon
 * (plus occasional tail probes to detect recovery).
 */
class BlockDownloadScheduler
{
public:
    enum class SlotState : uint8_t {
        EMPTY,
        NEEDED,
        IN_FLIGHT,
        RECEIVED,
        STORED,
    };

    struct InFlightOwner {
        PeerId peer_id{-1};
        std::chrono::microseconds requested_at{0};
        uint32_t est_bytes{0};
        //! Owner's delivery sample count and queued-ahead block depth at request time.
        //! Used to detect FIFO queue progress versus out-of-order silent drops.
        uint64_t owner_samples_at_req{0};
        int queued_ahead_blocks{0};
        bool hedged{false};
        bool on_wire{true};
    };

    struct PeerStats {
        std::chrono::microseconds rtt{std::chrono::milliseconds{100}};
        std::chrono::microseconds ewma_delivery_time{0};
        double ewma_block_bytes{0.0};
        uint64_t samples{0};
        uint64_t bytes_delivered{0};
        int on_wire_blocks{0};
        uint64_t on_wire_bytes{0};
        double bandwidth_bps{0.0};
        uint32_t silent_drops{0};
        double silent_drop_ewma{0.0};
        bool draining_for_rotation{false};
    };

    struct SelectionResult {
        //! Newly assigned unrequested block heights for this peer.
        std::vector<int> heights;
        //! Speculatively hedged heights (already in flight from another peer).
        std::vector<int> hedged_heights;
        //! Peer blocking the lowest unstored height when the download window is full, or -1.
        PeerId staller{-1};
    };

    explicit BlockDownloadScheduler(BlockDownloadConfig config = {});

    const BlockDownloadConfig& Config() const { return m_config; }

    /** Reconfigure limits (for example if block cache size changes in tests). */
    void SetConfig(BlockDownloadConfig config);

    /** Register a peer with the scheduler. */
    void AddPeer(PeerId id, bool is_temp_ibd_helper = false, std::chrono::microseconds connected_at = std::chrono::microseconds{0});

    /** Unregister a peer, releasing all of its in-flight and pending slots. */
    void RemovePeer(PeerId id);

    /** Update the peer's measured minimum round-trip time. */
    void UpdatePeerRtt(PeerId id, std::chrono::microseconds min_ping);

    /** Update the peer's advertised chain height and service capabilities. */
    void UpdatePeerChain(PeerId id, int best_height, bool can_serve_blocks = true, int min_available_height = 0);

    /** Pause block assignments to a peer until `paused_until` (e.g. manual stall cooldown). */
    void SetPeerPausedUntil(PeerId id, std::chrono::microseconds paused_until);

    /** Mark whether a peer is currently subject to the stalling countdown. */
    void SetPeerStalling(PeerId id, bool stalling);

    /** Advance the active connected tip height and update connector drain rate estimates. */
    void AdvanceTip(int new_tip_height, uint64_t connected_bytes, std::chrono::microseconds now);

    /** Reset the active tip height (for example after a reorg below the current tip). */
    void ResetTip(int new_tip_height);

    /** Mark a height as stored on disk (clears any outstanding owners on that slot). */
    void MarkBlockStored(int height, uint64_t block_bytes = 0, std::chrono::microseconds now = std::chrono::microseconds{0});

    /**
     * Return true (once) if `id` accumulated confirmed out-of-order silent drops at
     * a rate exceeding `hedge_max_dup_fraction`.
     */
    bool ConsumeSilentDropper(PeerId id);

    /** Record an externally initiated block request (for example direct-fetch or compact fallback). */
    void RecordBlockRequested(PeerId id, int height, std::chrono::microseconds now, uint32_t est_bytes = 0, bool hedged = false);

    /**
     * Record that a requested block arrived off the wire from `id`.
     * Updates throughput metrics and frees the peer's wire budget immediately.
     * If `stored` is false, the slot transitions to RECEIVED (with receive pool)
     * until either MarkBlockStored() or OnBlockRequestCancelled() settles it.
     */
    void OnBlockReceived(PeerId id, int height, uint64_t block_bytes, std::chrono::microseconds now, bool stored = true);

    /**
     * Cancel an outstanding request (or receive-pool block) from `id` at `height`.
     * If no other owner holds the slot, it becomes NEEDED again.
     */
    void OnBlockRequestCancelled(PeerId id, int height);

    /**
     * Select up to `max_count` active-chain heights to request from `id`.
     *
     * `skip_height`, if provided, is queried for heights not yet marked STORED in the ring:
     * returning true indicates the block is already stored (marked STORED in the ring) or
     * otherwise unavailable for this peer. Specifically, `already_stored` marks the slot
     * STORED globally, while `peer_cannot_serve` skips only for this peer.
     */
    SelectionResult SelectBlocksForPeer(
        PeerId id,
        int peer_best_height,
        int max_count,
        std::chrono::microseconds now,
        const std::function<bool(int height)>& is_stored_on_disk = nullptr,
        const std::function<bool(int height)>& peer_cannot_serve = nullptr);

    /**
     * Evaluate temporary IBD helper peers by two-window loaded goodput (delivered bytes
     * divided by active on-wire time) and return up to `max_concurrent` helpers ready
     * to disconnect (draining busy slow helpers concurrently before disconnecting).
     * Permanent peers are never drained or returned.
     */
    std::vector<PeerId> SelectSlowTempPeersToRotate(std::span<const PeerId> temp_peers, std::chrono::microseconds now, size_t max_concurrent = 8, bool allow_slow_rotation = true);

    /** Convenience wrapper returning at most one slow helper ready to disconnect. */
    std::optional<PeerId> SelectSlowTempPeerToRotate(std::span<const PeerId> temp_peers, std::chrono::microseconds now);

    /** Query current scheduler state for diagnostics and testing. */
    int TipHeight() const { return m_tip_height; }
    /** Fast O(1) check for whether a busy peer should still enter SelectBlocksForPeer() to consider an emergency frontier hedge. */
    bool CanConsiderEmergencyFrontierHedge(PeerId id, std::chrono::microseconds now) const;
    uint64_t GlobalInFlightBytes() const { return m_global_inflight_bytes; }
    uint64_t TotalDeliveredBytes() const { return m_total_delivered_bytes; }
    uint64_t TotalHedgedBytes() const { return m_total_hedged_bytes; }
    double AvgBlockBytes() const { return m_avg_block_bytes; }
    int ComputePeerBlockBudget(PeerId id) const;
    uint64_t ComputePeerByteBudget(PeerId id) const;
    std::optional<PeerStats> GetPeerStats(PeerId id) const;
    SlotState GetSlotState(int height) const;

private:
    struct Slot {
        int height{-1};
        SlotState state{SlotState::EMPTY};
        uint32_t est_bytes{0};
        uint8_t num_owners{0};
        PeerId received_from{-1};
        std::array<InFlightOwner, 3> owners{};
    };

    struct PeerState {
        PeerId id{-1};
        bool is_temp_ibd_helper{false};
        bool can_serve_blocks{true};
        bool is_stalling{false};
        int best_height{0};
        int min_available_height{0};
        std::chrono::microseconds connected_at{0};
        std::chrono::microseconds paused_until{0};
        std::chrono::microseconds rtt{std::chrono::milliseconds{100}};
        bool has_rtt{false};
        std::chrono::microseconds ewma_delivery_time{0};
        double ewma_block_bytes{0.0};
        uint64_t samples{0};
        uint64_t bytes_delivered{0};
        int on_wire_blocks{0};
        uint64_t on_wire_bytes{0};
        int min_owned_height{std::numeric_limits<int>::max()};
        int max_owned_height{0};
        std::chrono::microseconds active_since{0};
        bool delivery_from_request{false};
        std::chrono::microseconds last_delivery_at{0};
        std::chrono::microseconds last_tail_probe_at{0};
        uint32_t silent_drops{0};
        double silent_drop_ewma{0.0};
        bool silent_dropper{false};
        // Two-bucket rolling window of loaded goodput (bytes delivered / active on-wire time).
        // Counting time only while on_wire_blocks > 0 avoids penalizing peers during idle
        // intervals (e.g. coins flushes), smooths brief dips without a second EWMA, and
        // naturally reflects long wire stalls as active time with zero delivered bytes.
        std::chrono::microseconds wire_active_since{0};
        std::chrono::microseconds cur_window_start{0};
        std::chrono::microseconds cur_window_active{0};
        uint64_t cur_window_bytes{0};
        std::chrono::microseconds prev_window_active{0};
        uint64_t prev_window_bytes{0};
        bool draining_for_rotation{false};
        std::chrono::microseconds draining_since{0};
    };

    Slot& SlotForHeight(int height);
    const Slot* FindSlot(int height) const;
    Slot& EnsureSlot(int height);
    void ClearSlot(Slot& slot);
    void RemoveOwnerFromSlot(Slot& slot, PeerId id, bool decrement_wire);
    static void RestoreSlotState(Slot& slot);

    static void AccountPeerWireTime(PeerState& peer, std::chrono::microseconds now);
    double PeerBandwidthBps(const PeerState& peer) const;
    double PeerGoodputBps(const PeerState& peer, std::chrono::microseconds now) const;
    bool IsFastTierPeer(const PeerState& peer, double best_peer_bps, std::chrono::microseconds max_fast_rtt) const;
    std::chrono::microseconds SingleBlockEta(const PeerState& peer, uint64_t est_bytes) const;
    std::chrono::microseconds BatchBlockEta(const PeerState& peer, int extra_blocks, uint64_t extra_bytes) const;
    void ComputeDrainRates(double& drain_bps, double& drain_blocks_ps, double& best_peer_bps, int& known_fast_peers, std::chrono::microseconds& max_fast_rtt, std::chrono::microseconds& min_rtt) const;
    bool CanHedgeBytes(uint64_t est_bytes) const;

    void InvalidateScanCache() { m_scan_cache_valid = false; }
    void InvalidateDrainCache() { m_drain_cache_valid = false; }
    void AdvanceScanCacheFirstInFlight(int start_h);

    BlockDownloadConfig m_config;
    int m_tip_height{0};
    size_t m_ring_mask{0};
    std::vector<Slot> m_ring;
    std::unordered_map<PeerId, PeerState> m_peers;

    double m_avg_block_bytes{256.0 * 1024.0};
    bool m_have_block_size_sample{false};

    // Connector drain tracking
    std::chrono::microseconds m_last_tip_advance_at{0};
    double m_connect_bps{0.0};
    double m_connect_blocks_ps{0.0};

    uint64_t m_global_inflight_bytes{0};
    uint64_t m_total_delivered_bytes{0};
    uint64_t m_total_hedged_bytes{0};
    std::chrono::microseconds m_first_download_at{0};
    int m_first_unstored_height{1};
    int m_highest_populated_height{0};
    uint64_t m_prefix_stored_bytes{0};
    // Cached prefix of contiguous non-NEEDED (STORED/RECEIVED/IN_FLIGHT) slots starting
    // at m_tip_height + 1, invalidated on slot-state or byte-estimate mutations. Lets
    // non-hedging peers and fast peers past the hedging horizon jump directly to the
    // first NEEDED slot in O(1) instead of rescanning thousands of IN_FLIGHT slots.
    bool m_scan_cache_valid{false};
    int m_scan_cache_first_needed{1};
    uint64_t m_scan_cache_ahead_bytes{0};
    int m_scan_cache_first_inflight_h{-1};
    PeerId m_scan_cache_first_inflight_owner{-1};
    // Cached peer-pool aggregates computed by ComputeDrainRates() so calling
    // SelectBlocksForPeer() across 100-256 peers in one scheduling pass stays O(N)
    // instead of O(N^2).
    mutable bool m_drain_cache_valid{false};
    mutable double m_cached_drain_bps{0.0};
    mutable double m_cached_drain_blocks_ps{0.0};
    mutable double m_cached_best_peer_bps{0.0};
    mutable int m_cached_known_fast_peers{0};
    mutable std::chrono::microseconds m_cached_max_fast_rtt{0};
    mutable std::chrono::microseconds m_cached_min_rtt{0};
    mutable int m_cached_active_download_peers{0};
};

} // namespace node

#endif // BITCOIN_NODE_BLOCK_DOWNLOAD_H
