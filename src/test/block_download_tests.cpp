// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/block_download.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <queue>
#include <unordered_map>
#include <vector>

using namespace std::chrono_literals;
using node::BlockDownloadConfig;
using node::BlockDownloadScheduler;
using node::PeerId;

BOOST_AUTO_TEST_SUITE(block_download_tests)

BOOST_AUTO_TEST_CASE(config_for_node)
{
    const auto pruned = BlockDownloadConfig::ForNode(512_MiB, /*pruned=*/true);
    BOOST_CHECK_EQUAL(pruned.window_blocks, 1024);
    BOOST_CHECK_EQUAL(pruned.max_ahead_bytes, 0U);
    BOOST_CHECK_EQUAL(pruned.max_global_inflight_bytes, 512_MiB);
    BOOST_CHECK_EQUAL(pruned.max_peer_inflight_bytes, 256_MiB);
    BOOST_CHECK_EQUAL(pruned.max_peer_inflight_blocks, 128);

    const auto low_ram = BlockDownloadConfig::ForNode(32_MiB, /*pruned=*/false);
    BOOST_CHECK_EQUAL(low_ram.window_blocks, 1024);
    BOOST_CHECK_EQUAL(low_ram.max_global_inflight_bytes, 32_MiB);
    BOOST_CHECK_EQUAL(low_ram.max_peer_inflight_bytes, 32_MiB);

    const auto def_node = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    BOOST_CHECK_EQUAL(def_node.window_blocks, 2048);
    BOOST_CHECK_EQUAL(def_node.max_ahead_bytes, 512_MiB);
    BOOST_CHECK_EQUAL(def_node.max_global_inflight_bytes, 128_MiB);
    BOOST_CHECK_EQUAL(def_node.max_peer_inflight_bytes, 64_MiB);

    const auto mid_node = BlockDownloadConfig::ForNode(256_MiB, /*pruned=*/false);
    BOOST_CHECK_EQUAL(mid_node.window_blocks, 4096);
    BOOST_CHECK_EQUAL(mid_node.max_ahead_bytes, 1024_MiB);
    BOOST_CHECK_EQUAL(mid_node.max_peer_inflight_bytes, 128_MiB);
    BOOST_CHECK_EQUAL(mid_node.max_peer_inflight_blocks, 512);

    const auto high_node = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BOOST_CHECK_EQUAL(high_node.window_blocks, 131072);
    BOOST_CHECK_EQUAL(high_node.max_ahead_bytes, 32768_MiB);
    BOOST_CHECK_EQUAL(high_node.max_global_inflight_bytes, 6144_MiB);
    BOOST_CHECK_EQUAL(high_node.max_peer_inflight_bytes, 3072_MiB);
    BOOST_CHECK_EQUAL(high_node.max_peer_inflight_blocks, 512);

    const auto server_node = BlockDownloadConfig::ForNode(4096_MiB, /*pruned=*/false);
    BOOST_CHECK_EQUAL(server_node.max_global_inflight_bytes, 24576_MiB);
    BOOST_CHECK_EQUAL(server_node.max_peer_inflight_bytes, 12288_MiB);

    // Lone fast download peer gets the full global in-flight budget; adding a second
    // download peer restores the per-peer half-global cap.
    const auto half_gb_node = BlockDownloadConfig::ForNode(512_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{half_gb_node};
    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerRtt(1, 10ms);
    sched.UpdatePeerChain(1, 5000);
    sched.RecordBlockRequested(1, 1, now, 4_MiB);
    sched.OnBlockReceived(1, 1, 4_MiB, now + 10ms + 1ms, /*stored=*/true); // capped at MAX_REASONABLE_BPS (2 GiB/s)
    BOOST_CHECK_EQUAL(sched.ComputePeerByteBudget(1), 1536_MiB);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerChain(2, 5000);
    BOOST_CHECK_EQUAL(sched.ComputePeerByteBudget(1), 768_MiB);
}

BOOST_AUTO_TEST_CASE(config_for_node_ram_tiers)
{
    // 8 GB laptop (-dbcache=2048, headroom=6 GiB) even with explicit -blockcache=1024
    const auto lap8 = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false, 8_GiB, 2_GiB);
    BOOST_CHECK_EQUAL(lap8.max_ahead_bytes, 1536_MiB);
    BOOST_CHECK_EQUAL(lap8.max_global_inflight_bytes, 1152_MiB);
    BOOST_CHECK_EQUAL(lap8.window_blocks, 24576);
    BOOST_CHECK_EQUAL(lap8.target_pipeline_time.count(), std::chrono::microseconds{1000ms}.count());

    // 12 GB cgroup (simulating 16 GB laptop with 4 GB OS/apps, -dbcache=4096, headroom=8 GiB)
    const auto lap12 = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false, 12_GiB, 4_GiB);
    BOOST_CHECK_EQUAL(lap12.max_ahead_bytes, 2048_MiB);
    BOOST_CHECK_EQUAL(lap12.max_global_inflight_bytes, 1536_MiB);
    BOOST_CHECK_EQUAL(lap12.window_blocks, 32768);

    // 16 GB bare laptop (-dbcache=4096, headroom=12 GiB)
    const auto lap16 = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false, 16_GiB, 4_GiB);
    BOOST_CHECK_EQUAL(lap16.max_ahead_bytes, 3072_MiB);
    BOOST_CHECK_EQUAL(lap16.max_global_inflight_bytes, 2304_MiB);
    BOOST_CHECK_EQUAL(lap16.window_blocks, 49152);

    // 32 GB workstation (-dbcache=12000 MiB, headroom ~20.3 GiB)
    const auto ws32 = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false, 32_GiB, 12000_MiB);
    BOOST_CHECK_GT(ws32.max_ahead_bytes, 5_GiB);
    BOOST_CHECK_LT(ws32.max_ahead_bytes, 7_GiB);
    BOOST_CHECK_EQUAL(ws32.max_global_inflight_bytes, (ws32.max_ahead_bytes * 3) / 4);

    // 125 GB server (-dbcache=35000 MiB, headroom ~90.8 GiB): preserves full 32 GiB lookahead & 6 GiB inflight
    const auto srv125 = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false, 125_GiB, 35000_MiB);
    BOOST_CHECK_EQUAL(srv125.max_ahead_bytes, 32768_MiB);
    BOOST_CHECK_EQUAL(srv125.max_global_inflight_bytes, 6144_MiB);
    BOOST_CHECK_EQUAL(srv125.window_blocks, 131072);
}

BOOST_AUTO_TEST_CASE(ramp_up_and_slow_down)
{
    BlockDownloadScheduler sched{BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false)};
    sched.AddPeer(1);
    sched.UpdatePeerRtt(1, 20ms);
    sched.UpdatePeerChain(1, 500);

    std::chrono::microseconds now{100s};
    // Unknown peer starts with a 1-block probe.
    auto sel = sched.SelectBlocksForPeer(1, 500, 128, now);
    BOOST_REQUIRE_EQUAL(sel.heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel.heights[0], 1);

    // Peer taking 4s per block stays at 1 block at a time.
    for (int i = 0; i < 3; ++i) {
        now += 4s;
        sched.OnBlockReceived(1, sel.heights[0], 500, now, /*stored=*/true);
        sched.AdvanceTip(sel.heights[0], 500, now);
        sel = sched.SelectBlocksForPeer(1, 500, 128, now);
        BOOST_REQUIRE_EQUAL(sel.heights.size(), 1U);
    }

    // Peer switches to instant delivery: budget grows smoothly and monotonically past 16.
    std::vector<size_t> counts;
    while (counts.empty() || counts.back() < 16) {
        for (int h : sel.heights) {
            sched.OnBlockReceived(1, h, 500, now, /*stored=*/true);
            sched.AdvanceTip(h, 500, now);
        }
        sel = sched.SelectBlocksForPeer(1, 500, 128, now);
        counts.push_back(sel.heights.size());
        BOOST_REQUIRE_LT(counts.size(), 20U);
    }
    BOOST_CHECK_EQUAL(counts.front(), 1U);
    for (size_t i = 1; i < counts.size(); ++i) {
        BOOST_CHECK_LE(counts[i - 1], counts[i]);
    }

    // Peer slows down to 4s per block again: budget drops back to 1.
    for (int h : sel.heights) {
        now += 4s;
        sched.OnBlockReceived(1, h, 500, now, /*stored=*/true);
        sched.AdvanceTip(h, 500, now);
    }
    sel = sched.SelectBlocksForPeer(1, 500, 128, now);
    BOOST_CHECK_EQUAL(sel.heights.size(), 1U);
}

BOOST_AUTO_TEST_CASE(byte_budget_caps_large_blocks)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    cfg.max_peer_inflight_bytes = 16_MiB;
    cfg.max_peer_inflight_blocks = 128;
    BlockDownloadScheduler sched{cfg};

    sched.AddPeer(1);
    sched.UpdatePeerRtt(1, 10ms);
    sched.UpdatePeerChain(1, 500);

    std::chrono::microseconds now{10s};
    // Prime with 2 MiB blocks delivered at 20 ms each (100 MB/s).
    for (int h = 1; h <= 8; ++h) {
        auto sel = sched.SelectBlocksForPeer(1, 500, 1, now);
        BOOST_REQUIRE_EQUAL(sel.heights.size(), 1U);
        now += 20ms;
        sched.OnBlockReceived(1, sel.heights[0], 2_MiB, now, /*stored=*/true);
        sched.AdvanceTip(sel.heights[0], 2_MiB, now);
    }

    // With 16 MiB peer byte budget and ~2 MiB blocks, peer gets ~8 blocks, not 128.
    auto sel = sched.SelectBlocksForPeer(1, 500, 128, now);
    BOOST_CHECK_GE(sel.heights.size(), 6U);
    BOOST_CHECK_LE(sel.heights.size(), 10U);
}

BOOST_AUTO_TEST_CASE(eta_critical_path_placement_and_slow_peer_protection)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(256_MiB, /*pruned=*/false);
    cfg.enable_hedging = false;
    BlockDownloadScheduler sched{cfg};

    // Fast peers 1 and 2 (20 MB/s each, 20 ms RTT), medium peer 3 (2 MB/s, 100 ms RTT),
    // glacial permanent peer 4 (40 KB/s, 300 ms RTT).
    std::chrono::microseconds now{100s};
    for (PeerId id : {1, 2, 3, 4}) {
        sched.AddPeer(id, /*is_temp_ibd_helper=*/false, now);
        sched.UpdatePeerChain(id, 5000);
    }
    sched.UpdatePeerRtt(1, 20ms);
    sched.UpdatePeerRtt(2, 20ms);
    sched.UpdatePeerRtt(3, 100ms);
    sched.UpdatePeerRtt(4, 300ms);

    // Seed each peer with 2 MiB block deliveries matching their link speed.
    auto seed_peer = [&](PeerId id, int start_h, std::chrono::microseconds block_time) {
        for (int i = 0; i < 4; ++i) {
            sched.RecordBlockRequested(id, start_h + i, now, 2_MiB);
            now += block_time;
            sched.OnBlockReceived(id, start_h + i, 2_MiB, now, /*stored=*/true);
        }
    };
    seed_peer(1, 1, 100ms);  // 20 MB/s
    seed_peer(2, 5, 100ms);  // 20 MB/s
    seed_peer(3, 9, 1s);     // 2 MB/s
    seed_peer(4, 13, 50s);   // 40 KB/s
    sched.AdvanceTip(16, 16 * 2_MiB, now);

    // Medium peer (ETA ~1.1s vs aggregate drain 42 MB/s -> ~21 blocks/s) must be placed off
    // the immediate frontier (height > tip + 15) where T_need >= ETA.
    auto sel_med = sched.SelectBlocksForPeer(3, 5000, 16, now);
    BOOST_REQUIRE(!sel_med.heights.empty());
    BOOST_CHECK_GT(sel_med.heights.front(), 16 + 15);

    // Glacial permanent peer (ETA ~50s > entire 512 MiB window drain ~12s) gets 0 blocks right after
    // its last delivery and must NOT falsely trigger a staller verdict on unassigned heights.
    auto sel_glacial = sched.SelectBlocksForPeer(4, 5000, 16, now);
    BOOST_CHECK(sel_glacial.heights.empty());
    BOOST_CHECK_EQUAL(sel_glacial.staller, -1);

    // After tail_probe_interval (30s) of idleness, glacial peer gets a single safe tail probe near
    // the far end of the window to detect link recovery.
    now += 31s;
    auto sel_probe = sched.SelectBlocksForPeer(4, 5000, 16, now);
    BOOST_REQUIRE_EQUAL(sel_probe.heights.size(), 1U);
    BOOST_CHECK_GT(sel_probe.heights.front(), 16 + 100);

    // A newly connected unknown peer mid-IBD gets its 1-block probe safely away from tip + 1.
    sched.AddPeer(5, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerChain(5, 5000);
    auto sel_new = sched.SelectBlocksForPeer(5, 5000, 16, now);
    BOOST_REQUIRE_EQUAL(sel_new.heights.size(), 1U);
    BOOST_CHECK_GT(sel_new.heights.front(), 16 + 20);
}

BOOST_AUTO_TEST_CASE(speculative_hedging_and_duplicate_budget)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    cfg.hedge_eta_ratio = 2.0;
    cfg.hedge_burst_bytes = 2_MiB;
    cfg.hedge_max_dup_fraction = 0.05;
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1);
    sched.AddPeer(2);
    sched.UpdatePeerRtt(1, 500ms); // 4 * owner_rtt = 2s dimensional hedge floor
    sched.UpdatePeerRtt(2, 20ms);
    sched.UpdatePeerChain(1, 500);
    sched.UpdatePeerChain(2, 500);

    // Prime peer 2 as fast (20 MB/s on 1 MiB blocks -> 50 ms/block).
    for (int h = 1; h <= 4; ++h) {
        sched.RecordBlockRequested(2, h, now, 1_MiB);
        now += 50ms;
        sched.OnBlockReceived(2, h, 1_MiB, now, /*stored=*/true);
        sched.AdvanceTip(h, 1_MiB, now);
    }

    // Peer 1 holds frontier block 5 and goes silent.
    sched.RecordBlockRequested(1, 5, now, 1_MiB);

    // Immediately (elapsed == 0): must NOT hedge.
    auto sel0 = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_CHECK(sel0.hedged_heights.empty());
    BOOST_REQUIRE_EQUAL(sel0.heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel0.heights[0], 6);
    sched.OnBlockReceived(2, 6, 1_MiB, now + 50ms, /*stored=*/true);

    // At elapsed = 1.5s (< 4 * owner_rtt = 2s): still must NOT hedge.
    now += 1500ms;
    auto sel15 = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_CHECK(sel15.hedged_heights.empty());
    BOOST_REQUIRE_EQUAL(sel15.heights.size(), 1U);
    sched.OnBlockReceived(2, sel15.heights[0], 1_MiB, now + 50ms, /*stored=*/true);

    // If owner is already marked stalling, must NOT hedge (stalling disconnect handles it).
    now += 1s; // elapsed = 2.5s >= 2s
    sched.SetPeerStalling(1, true);
    auto sel_stall = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_CHECK(sel_stall.hedged_heights.empty());
    sched.SetPeerStalling(1, false);

    // With owner not stalling and elapsed >= min_hedge_wait, fast peer 2 hedges block 5.
    auto sel_hedge = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_REQUIRE_EQUAL(sel_hedge.hedged_heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_hedge.hedged_heights[0], 5);
    BOOST_CHECK_GT(sched.TotalHedgedBytes(), 0U);

    // Fast peer 2 delivers block 5: both owners are cleared cleanly and global in-flight drops to 0.
    sched.OnBlockReceived(2, 5, 1_MiB, now + 50ms, /*stored=*/true);
    for (int h : sel_stall.heights) sched.OnBlockRequestCancelled(2, h);
    sched.AdvanceTip(9, 5 * 1_MiB, now + 50ms);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);

    // Exhaust the burst budget on frontier heights 10 and 11, and verify hedging stops once exhausted.
    sched.RecordBlockRequested(1, 10, now, 1_MiB);
    sched.RecordBlockRequested(1, 11, now, 1_MiB);
    now += 5s;
    auto sel_b1 = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_CHECK_EQUAL(sel_b1.hedged_heights.size(), 1U); // uses 2nd MiB of 2 MiB burst
    auto sel_b2 = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_CHECK(sel_b2.hedged_heights.empty()); // budget exhausted
}

BOOST_AUTO_TEST_CASE(staller_detection_and_ring_wrap)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    cfg.window_blocks = 64;
    cfg.enable_hedging = false;
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{10s};
    sched.AddPeer(1);
    sched.AddPeer(2);
    sched.UpdatePeerChain(1, 500);
    sched.UpdatePeerChain(2, 500);

    // Peer 1 holds block 1; blocks 2..64 are stored.
    sched.RecordBlockRequested(1, 1, now, 1000);
    for (int h = 2; h <= 64; ++h) {
        sched.MarkBlockStored(h, 1000);
    }

    // With best_height == 64 (window exact fit): no staller yet.
    auto sel_fit = sched.SelectBlocksForPeer(2, 64, 16, now);
    BOOST_CHECK(sel_fit.heights.empty());
    BOOST_CHECK_EQUAL(sel_fit.staller, -1);

    // With best_height == 65 (beyond window): peer 1 is identified as the staller.
    auto sel_stall = sched.SelectBlocksForPeer(2, 65, 16, now);
    BOOST_CHECK(sel_stall.heights.empty());
    BOOST_CHECK_EQUAL(sel_stall.staller, 1);

    // Removing peer 1 releases block 1 and lets peer 2 advance across multiple ring wraps (> 256 blocks).
    sched.RemovePeer(1);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);
    BOOST_CHECK(sched.GetSlotState(1) == BlockDownloadScheduler::SlotState::NEEDED);

    for (int h = 1; h <= 200; ++h) {
        sched.MarkBlockStored(h, 1000);
        sched.AdvanceTip(h, 1000, now += 10ms);
    }
    BOOST_CHECK_EQUAL(sched.TipHeight(), 200);
    auto sel_after = sched.SelectBlocksForPeer(2, 500, 1, now);
    BOOST_REQUIRE_EQUAL(sel_after.heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_after.heights[0], 201);
}

BOOST_AUTO_TEST_CASE(select_slow_temp_peer_to_rotate)
{
    BlockDownloadScheduler sched{BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false)};
    std::chrono::microseconds now{100s};

    // Peer 1: permanent fast. Peer 2: permanent glacial. Peer 3: temp slow. Peer 4: temp silent.
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(3, /*is_temp_ibd_helper=*/true, now);
    sched.AddPeer(4, /*is_temp_ibd_helper=*/true, now);
    for (PeerId id : {1, 2, 3, 4}) sched.UpdatePeerChain(id, 5000);

    // Peer 1 fast (50 ms/block), peer 2 glacial (20 s/block), peer 3 slow (5 s/block), peer 4 silent.
    sched.RecordBlockRequested(1, 1, now, 1_MiB);
    sched.OnBlockReceived(1, 1, 1_MiB, now + 50ms, true);
    sched.RecordBlockRequested(2, 2, now, 1_MiB);
    sched.OnBlockReceived(2, 2, 1_MiB, now + 20s, true);
    sched.RecordBlockRequested(3, 3, now, 1_MiB);
    sched.OnBlockReceived(3, 3, 1_MiB, now + 5s, true);

    // Before silent/min age (10s / 15s): nobody rotated.
    const std::vector<PeerId> all_ids{1, 2, 3, 4};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(all_ids, now + 8s).has_value());

    // Passing permanent peer 2 alone must NEVER select it for rotation.
    const std::vector<PeerId> perm_only{1, 2};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(perm_only, now + 60s).has_value());

    // Past silent age (10s) but before measured min age (15s): silent temp peer 4 rotates, measured peer 3 waits.
    BOOST_CHECK_EQUAL(sched.SelectSlowTempPeerToRotate(all_ids, now + 12s).value_or(-1), 4);
    const std::vector<PeerId> temp3_only{3};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp3_only, now + 12s).has_value());

    // Past measured min age (15s): both silent peer 4 and slow peer 3 rotate concurrently.
    BOOST_CHECK_EQUAL(sched.SelectSlowTempPeerToRotate(all_ids, now + 20s).value_or(-1), 4);
    BOOST_CHECK_EQUAL(sched.SelectSlowTempPeerToRotate(temp3_only, now + 20s).value_or(-1), 3);
    const auto batch = sched.SelectSlowTempPeersToRotate(all_ids, now + 20s);
    BOOST_REQUIRE_EQUAL(batch.size(), 2U);
    BOOST_CHECK_EQUAL(batch[0], 4);
    BOOST_CHECK_EQUAL(batch[1], 3);
}

BOOST_AUTO_TEST_CASE(heterogeneous_ibd_simulation)
{
    constexpr int TARGET_HEIGHT = 400;
    constexpr uint64_t BLOCK_SIZE = 1_MiB;

    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(256_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    struct SimPeer {
        PeerId id;
        double bps;
        std::chrono::microseconds rtt;
        std::chrono::microseconds wire_free_at{0};
        bool stall_once{false};
    };

    std::vector<SimPeer> peers{
        {1, 25.0 * 1024 * 1024, 20ms},
        {2, 25.0 * 1024 * 1024, 25ms},
        {3, 25.0 * 1024 * 1024, 30ms},
        {4,  4.0 * 1024 * 1024, 80ms},
        {5,  4.0 * 1024 * 1024, 90ms},
        {6,  0.1 * 1024 * 1024, 250ms}, // glacial permanent peer
        {7,  0.1 * 1024 * 1024, 300ms}, // glacial permanent peer
        {8,  0.2 * 1024 * 1024, 200ms, 0us, /*stall_once=*/true},
    };

    std::chrono::microseconds now{1000s};
    const auto start_time = now;
    for (const auto& p : peers) {
        sched.AddPeer(p.id, /*is_temp_ibd_helper=*/false, now);
        sched.UpdatePeerRtt(p.id, p.rtt);
        sched.UpdatePeerChain(p.id, TARGET_HEIGHT);
    }

    struct DeliveryEvent {
        std::chrono::microseconds deliver_at;
        PeerId peer_id;
        int height;
        bool operator>(const DeliveryEvent& o) const { return deliver_at > o.deliver_at; }
    };
    std::priority_queue<DeliveryEvent, std::vector<DeliveryEvent>, std::greater<DeliveryEvent>> events;
    std::vector<bool> stored(TARGET_HEIGHT + 1, false);
    stored[0] = true;
    int tip = 0;

    auto schedule_all = [&]() {
        for (auto& p : peers) {
            auto sel = sched.SelectBlocksForPeer(p.id, TARGET_HEIGHT, 128, now);
            auto enqueue_height = [&](int h) {
                const auto xfer = std::chrono::microseconds{static_cast<int64_t>((static_cast<double>(BLOCK_SIZE) * 1'000'000.0) / p.bps)};
                const auto start = std::max(now + p.rtt, p.wire_free_at);
                auto finish = start + xfer;
                if (p.stall_once && h >= 50) {
                    p.stall_once = false;
                    finish += 20s; // simulate severe 20s stall on one block
                }
                p.wire_free_at = finish;
                events.push(DeliveryEvent{finish, p.id, h});
            };
            for (int h : sel.hedged_heights) enqueue_height(h);
            for (int h : sel.heights) enqueue_height(h);
        }
    };

    schedule_all();
    while (tip < TARGET_HEIGHT && !events.empty()) {
        const auto ev = events.top();
        events.pop();
        now = std::max(now, ev.deliver_at);
        if (!stored[ev.height]) {
            stored[ev.height] = true;
            sched.OnBlockReceived(ev.peer_id, ev.height, BLOCK_SIZE, now, /*stored=*/true);
            uint64_t connected_bytes = 0;
            while (tip < TARGET_HEIGHT && stored[tip + 1]) {
                ++tip;
                connected_bytes += BLOCK_SIZE;
            }
            if (connected_bytes > 0) {
                sched.AdvanceTip(tip, connected_bytes, now);
            }
        }
        schedule_all();
    }

    BOOST_REQUIRE_EQUAL(tip, TARGET_HEIGHT);
    const double elapsed_s = static_cast<double>((now - start_time).count()) / 1'000'000.0;
    const double agg_mbps = (static_cast<double>(TARGET_HEIGHT) * static_cast<double>(BLOCK_SIZE)) / (1024.0 * 1024.0 * elapsed_s);
    // 3x 25 MB/s + 2x 4 MB/s = 83 MB/s theoretical max; even with 3 glacial peers + 1 20s stall,
    // aggregate throughput should stay well above 45 MB/s (no slow-peer head-of-line collapse).
    BOOST_CHECK_GT(agg_mbps, 45.0);

    // Duplicate bytes stayed within budget (5% + 8 MiB burst).
    const uint64_t dup_cap = static_cast<uint64_t>(static_cast<double>(sched.TotalDeliveredBytes()) * cfg.hedge_max_dup_fraction) + cfg.hedge_burst_bytes;
    BOOST_CHECK_LE(sched.TotalHedgedBytes(), dup_cap);

    // Zero leaked in-flight bytes after tip catches up.
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);
}

BOOST_AUTO_TEST_CASE(dual_receive_pool_cancel_preserves_received_state)
{
    BlockDownloadConfig cfg;
    cfg.window_blocks = 2;
    cfg.enable_hedging = true;
    BlockDownloadScheduler sched{cfg};

    const std::chrono::microseconds now{100s};
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) {
        sched.AddPeer(id, /*is_temp_ibd_helper=*/false, now);
        sched.UpdatePeerChain(id, 10);
    }

    // Both primary peer 1 and hedged peer 2 request height 1, then both deliver
    // to the receive pool (stored=false) before either finishes storing.
    sched.RecordBlockRequested(1, 1, now, 1_MiB, /*hedged=*/false);
    sched.RecordBlockRequested(2, 1, now + 5s, 1_MiB, /*hedged=*/true);
    sched.OnBlockReceived(1, 1, 1_MiB, now + 6s, /*stored=*/false);
    sched.OnBlockReceived(2, 1, 1_MiB, now + 7s, /*stored=*/false);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);
    BOOST_CHECK(sched.GetSlotState(1) == BlockDownloadScheduler::SlotState::RECEIVED);

    // Cancelling the second deliverer (peer 2) must keep height 1 RECEIVED for
    // peer 1 rather than flipping it back to IN_FLIGHT with zero wire owners.
    sched.OnBlockRequestCancelled(2, 1);
    BOOST_CHECK(sched.GetSlotState(1) == BlockDownloadScheduler::SlotState::RECEIVED);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);

    // Peer 3 must not treat peer 1 as an in-flight staller or hedge height 1.
    sched.MarkBlockStored(2, 1_MiB);
    auto sel3 = sched.SelectBlocksForPeer(3, 10, 4, now + 20s);
    BOOST_CHECK(sel3.heights.empty());
    BOOST_CHECK(sel3.hedged_heights.empty());
    BOOST_CHECK_EQUAL(sel3.staller, -1);

    // Same invariant when the second deliverer disconnects via RemovePeer().
    sched.RecordBlockRequested(2, 1, now + 21s, 1_MiB, /*hedged=*/true);
    sched.OnBlockReceived(2, 1, 1_MiB, now + 22s, /*stored=*/false);
    sched.RemovePeer(2);
    BOOST_CHECK(sched.GetSlotState(1) == BlockDownloadScheduler::SlotState::RECEIVED);

    // Once peer 1's copy also cancels, height 1 cleanly returns to NEEDED.
    sched.OnBlockRequestCancelled(1, 1);
    BOOST_CHECK(sched.GetSlotState(1) == BlockDownloadScheduler::SlotState::NEEDED);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 0U);
}

BOOST_AUTO_TEST_CASE(set_config_shrink_clears_dropped_tail_slots)
{
    BlockDownloadConfig cfg;
    cfg.window_blocks = 60;
    BlockDownloadScheduler sched{cfg};

    const std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerChain(1, 100);

    sched.RecordBlockRequested(1, 10, now, 1_MiB);
    sched.RecordBlockRequested(1, 50, now, 2_MiB);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 3_MiB);
    BOOST_REQUIRE(sched.GetPeerStats(1).has_value());
    BOOST_CHECK_EQUAL(sched.GetPeerStats(1)->on_wire_blocks, 2);

    // Shrink window within the same power-of-2 ring capacity (bit_ceil(60) == bit_ceil(40) == 64).
    cfg.window_blocks = 40;
    sched.SetConfig(cfg);
    BOOST_CHECK(sched.GetSlotState(10) == BlockDownloadScheduler::SlotState::IN_FLIGHT);
    BOOST_CHECK(sched.GetSlotState(50) == BlockDownloadScheduler::SlotState::EMPTY);
    BOOST_CHECK_EQUAL(sched.GlobalInFlightBytes(), 1_MiB);
    BOOST_CHECK_EQUAL(sched.GetPeerStats(1)->on_wire_blocks, 1);
    BOOST_CHECK_EQUAL(sched.GetPeerStats(1)->on_wire_bytes, 1_MiB);
}

BOOST_AUTO_TEST_CASE(fast_tier_uses_bandwidth_not_rtt)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(256_MiB, /*pruned=*/false);
    cfg.enable_hedging = false;
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) {
        sched.AddPeer(id, /*is_temp_ibd_helper=*/false, now);
        sched.UpdatePeerChain(id, 5000);
    }
    sched.UpdatePeerRtt(1, 33ms);
    sched.UpdatePeerRtt(2, 145ms);
    sched.UpdatePeerRtt(3, 1500ms);

    // Seed peers 1, 2, 3 at ~16 MB/s on 1.5 MiB blocks.
    constexpr uint32_t BLOCK_1536K{1536 * 1024};
    constexpr uint32_t BLOCK_230K{230 * 1024};
    int h = 1;
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) {
        for (int i = 0; i < 4; ++i) {
            sched.RecordBlockRequested(id, h, now, BLOCK_1536K);
            now += (i == 0 ? (id == 1 ? 33ms : (id == 2 ? 145ms : 1500ms)) : 0ms) + 96ms;
            sched.OnBlockReceived(id, h, BLOCK_1536K, now, /*stored=*/true);
            ++h;
        }
    }
    // Peer 1 briefly delivers a small 230 KiB block at the same 16 MB/s rate.
    sched.RecordBlockRequested(1, h, now, BLOCK_230K);
    now += 33ms + 14ms;
    sched.OnBlockReceived(1, h, BLOCK_230K, now, /*stored=*/true);
    sched.AdvanceTip(h, static_cast<uint64_t>(h) * BLOCK_1536K, now);

    // Peer 2 (16 MB/s, 145 ms RTT) must remain in the fast tier and take contiguous
    // frontier blocks starting at tip + 1 rather than getting scattered deep into the window.
    auto sel_p2 = sched.SelectBlocksForPeer(2, 5000, 4, now);
    BOOST_REQUIRE_EQUAL(sel_p2.heights.size(), 4U);
    BOOST_CHECK_EQUAL(sel_p2.heights[0], h + 1);
    BOOST_CHECK_EQUAL(sel_p2.heights[3], h + 4);

    // Peer 3 (1500 ms RTT > target_pipeline_time / 2) stays off the immediate frontier.
    auto sel_p3 = sched.SelectBlocksForPeer(3, 5000, 4, now);
    BOOST_REQUIRE(!sel_p3.heights.empty());
    BOOST_CHECK_GT(sel_p3.heights[0], h + 10);
}

BOOST_AUTO_TEST_CASE(hedging_respects_active_pipeline_progress)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerRtt(1, 30ms);
    sched.UpdatePeerRtt(2, 30ms);
    sched.UpdatePeerChain(1, 500);
    sched.UpdatePeerChain(2, 500);

    // Prime both peers at ~10 MB/s (100 ms per 1 MiB block).
    int h = 1;
    for (PeerId id : {PeerId{1}, PeerId{2}}) {
        for (int i = 0; i < 4; ++i) {
            sched.RecordBlockRequested(id, h, now, 1_MiB);
            now += (i == 0 ? 30ms : 0ms) + 100ms;
            sched.OnBlockReceived(id, h, 1_MiB, now, /*stored=*/true);
            sched.AdvanceTip(h, 1_MiB, now);
            ++h;
        }
    }

    // Peer 1 requests a 22-block batch at batch_t0 and streams the first 21 blocks
    // steadily at 100 ms/block (finishing block 21 at batch_t0 + 2.1s).
    const auto batch_t0 = now;
    const int batch_start = h;
    for (int i = 0; i < 22; ++i) {
        sched.RecordBlockRequested(1, batch_start + i, batch_t0, 1_MiB);
    }
    for (int i = 0; i < 21; ++i) {
        const auto t_deliv = batch_t0 + std::chrono::milliseconds{100 * (i + 1)};
        sched.OnBlockReceived(1, batch_start + i, 1_MiB, t_deliv, /*stored=*/true);
        sched.AdvanceTip(batch_start + i, 1_MiB, t_deliv);
    }
    const int tail_h = batch_start + 21;

    // At elapsed = 2.2s (> min_hedge_wait = 2s, owner_quiet = 100ms, remaining_ahead = 0),
    // peer 2 must NOT hedge tail_h while peer 1 is actively draining its FIFO queue.
    auto sel_active = sched.SelectBlocksForPeer(2, 500, 1, batch_t0 + 2200ms);
    BOOST_CHECK(sel_active.hedged_heights.empty());
    BOOST_REQUIRE_EQUAL(sel_active.heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_active.heights[0], tail_h + 1);
    sched.OnBlockRequestCancelled(2, tail_h + 1);

    // Once peer 1 goes quiet for >= min_hedge_wait (2s after its last delivery at 2.1s),
    // peer 2 hedges tail_h.
    auto sel_quiet = sched.SelectBlocksForPeer(2, 500, 1, batch_t0 + 4200ms);
    BOOST_REQUIRE_EQUAL(sel_quiet.hedged_heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_quiet.hedged_heights[0], tail_h);
}

BOOST_AUTO_TEST_CASE(hedging_detects_silent_block_dropper)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    cfg.hedge_max_dup_fraction = 0.05;
    cfg.hedge_burst_bytes = 32_MiB;
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerRtt(1, 20ms);
    sched.UpdatePeerRtt(2, 20ms);
    sched.UpdatePeerChain(1, 500);
    sched.UpdatePeerChain(2, 500);

    for (int h = 1; h <= 4; ++h) {
        sched.RecordBlockRequested(2, h, now, 1_MiB);
        now += 50ms;
        sched.OnBlockReceived(2, h, 1_MiB, now, /*stored=*/true);
        sched.AdvanceTip(h, 1_MiB, now);
    }

    // Repeat 4 rounds: peer 1 requests [dropped_h, next_h], silently drops dropped_h,
    // and delivers next_h right at 4.0s (tiny owner_quiet, but skipped_ahead is true).
    int next_h = 5;
    for (int round = 0; round < 4; ++round) {
        const int dropped_h = next_h;
        const int delivered_h = next_h + 1;
        next_h += 2;
        const auto req_t = now;
        sched.RecordBlockRequested(1, dropped_h, req_t, 1_MiB);
        sched.RecordBlockRequested(1, delivered_h, req_t, 1_MiB);
        sched.OnBlockReceived(1, delivered_h, 1_MiB, req_t + 4000ms, /*stored=*/true);

        // Even with owner_quiet = 100ms, peer 2 hedges dropped_h because peer 1 skipped past it.
        now = req_t + 4100ms;
        auto sel = sched.SelectBlocksForPeer(2, 500, 1, now);
        BOOST_REQUIRE_EQUAL(sel.hedged_heights.size(), 1U);
        BOOST_CHECK_EQUAL(sel.hedged_heights[0], dropped_h);

        now += 50ms;
        sched.OnBlockReceived(2, dropped_h, 1_MiB, now, /*stored=*/true);
        sched.AdvanceTip(delivered_h, 2_MiB, now);
    }

    // After 4 confirmed silent skips exceeding hedge_max_dup_fraction (5%), peer 1 is paused and flagged.
    BOOST_CHECK_GE(sched.GetPeerStats(1)->silent_drops, 4U);
    BOOST_CHECK_GT(sched.GetPeerStats(1)->silent_drop_ewma, cfg.hedge_max_dup_fraction);
    auto sel_paused = sched.SelectBlocksForPeer(1, 500, 4, now);
    BOOST_CHECK(sel_paused.heights.empty());
    BOOST_CHECK(sched.ConsumeSilentDropper(1));
    BOOST_CHECK(!sched.ConsumeSilentDropper(1));
}

BOOST_AUTO_TEST_CASE(helper_rotation_windowed_goodput_and_drain)
{
    BlockDownloadScheduler sched{BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false)};
    std::chrono::microseconds now{100s};

    // Peer 1: fast permanent anchor (20 MB/s).
    // Peer 2: fast temp helper (20 MB/s) that hits one 45s dip to 1 MB/s and recovers.
    // Peer 3: busy stalling temp helper that stalls on an in-flight block.
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/true, now);
    sched.AddPeer(3, /*is_temp_ibd_helper=*/true, now);
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) {
        sched.UpdatePeerRtt(id, 20ms);
        sched.UpdatePeerChain(id, 5000);
    }

    int h = 1;
    // Window 1 (45s): peers 1 and 2 deliver 20 MB/s (900 MiB over 45s); peer 3 delivers 6 MB/s (30% > 25% threshold).
    const auto t0 = now;
    for (int i = 0; i < 45; ++i) {
        const auto s = t0 + std::chrono::seconds{i};
        const auto e = s + 1s;
        sched.RecordBlockRequested(1, h, s, 20_MiB);
        sched.OnBlockReceived(1, h, 20_MiB, e, /*stored=*/true);
        ++h;
        sched.RecordBlockRequested(2, h, s, 20_MiB);
        sched.OnBlockReceived(2, h, 20_MiB, e, /*stored=*/true);
        ++h;
        sched.RecordBlockRequested(3, h, s, 6_MiB);
        sched.OnBlockReceived(3, h, 6_MiB, e, /*stored=*/true);
        ++h;
    }
    now = t0 + 45s;
    sched.AdvanceTip(h - 1, 0, now);

    // End of window 1: all helpers healthy; window slides with prev_window populated.
    const std::vector<PeerId> temp_all{2, 3};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp_all, now).has_value());
    BOOST_CHECK(!sched.GetPeerStats(2)->draining_for_rotation);
    BOOST_CHECK(!sched.GetPeerStats(3)->draining_for_rotation);

    // Window 2 (45s): peer 1 stays 20 MB/s, peer 2 dips to 1 MB/s (45 MiB / 45s),
    // and peer 3 stalls on a single in-flight block for the entire 45s.
    const int stuck_h = h++;
    sched.RecordBlockRequested(3, stuck_h, now, 1_MiB);
    for (int i = 0; i < 45; ++i) {
        const auto s = now + std::chrono::seconds{i};
        const auto e = s + 1s;
        sched.RecordBlockRequested(1, h, s, 20_MiB);
        sched.OnBlockReceived(1, h, 20_MiB, e, /*stored=*/true);
        ++h;
        sched.RecordBlockRequested(2, h, s, 1_MiB);
        sched.OnBlockReceived(2, h, 1_MiB, e, /*stored=*/true);
        ++h;
    }
    now += 45s;

    // Peer 2's rolling two-window goodput is (900 + 45) MiB / 90s = 10.5 MiB/s (> 25% of 20 MiB/s),
    // so the brief 45s dip does NOT evict it.
    const std::vector<PeerId> temp2_only{2};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp2_only, now).has_value());
    BOOST_CHECK(!sched.GetPeerStats(2)->draining_for_rotation);

    // Peer 3 stalled for 45s (270 MiB / 90s = 3 MiB/s <= 25% of 20 MiB/s) while holding stuck_h:
    // it enters draining state without disconnecting immediately.
    const std::vector<PeerId> temp3_only{3};
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp3_only, now).has_value());
    BOOST_CHECK(sched.GetPeerStats(3)->draining_for_rotation);

    // While draining, peer 3 receives zero new block assignments.
    auto sel_drain = sched.SelectBlocksForPeer(3, 5000, 16, now);
    BOOST_CHECK(sel_drain.heights.empty());
    BOOST_CHECK(sel_drain.hedged_heights.empty());

    // Before the 10s drain grace period expires (still holding stuck_h): not rotated yet.
    BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp3_only, now + 5s).has_value());

    // Once the 10s drain grace period expires even with stuck_h still on the wire, peer 3 rotates.
    BOOST_CHECK_EQUAL(sched.SelectSlowTempPeerToRotate(temp3_only, now + 11s).value_or(-1), 3);
}

BOOST_AUTO_TEST_CASE(hedging_skips_healthy_streaming_peer_on_tiny_blocks)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerRtt(1, 20ms);
    sched.UpdatePeerRtt(2, 10ms);
    sched.UpdatePeerChain(1, 500);
    sched.UpdatePeerChain(2, 500);

    // Peer 2 is very fast on tiny 1 KiB blocks (10 ms/block -> idle our_eta ~20 ms),
    // while peer 1 is a healthy slower peer (100 ms/block, 20-block = 2s pipeline).
    int h = 1;
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(2, h, now, 1024);
        now += (i == 0 ? 10ms : 0ms) + 10ms;
        sched.OnBlockReceived(2, h, 1024, now, /*stored=*/true);
        sched.AdvanceTip(h, 1024, now);
        ++h;
    }
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(1, h, now, 1024);
        now += (i == 0 ? 20ms : 0ms) + 100ms;
        sched.OnBlockReceived(1, h, 1024, now, /*stored=*/true);
        sched.AdvanceTip(h, 1024, now);
        ++h;
    }

    // Peer 1 receives a normal 20-block (2s) pipeline at batch_t0.
    const auto batch_t0 = now;
    const int batch_start = h;
    for (int i = 0; i < 20; ++i) {
        sched.RecordBlockRequested(1, batch_start + i, batch_t0, 1024);
    }
    // Peer 1 streams blocks 0..14 steadily over 1.5s, and blocks 15..16 are already stored
    // ahead of peer 1's remaining in-flight blocks 17..19 so t_need for 17..19 exceeds our_eta.
    for (int i = 0; i < 15; ++i) {
        const auto t_deliv = batch_t0 + std::chrono::milliseconds{100 * (i + 1)};
        sched.OnBlockReceived(1, batch_start + i, 1024, t_deliv, /*stored=*/true);
        sched.AdvanceTip(batch_start + i, 1024, t_deliv);
    }
    sched.MarkBlockStored(batch_start + 15, 1024, batch_t0 + 1500ms);
    sched.MarkBlockStored(batch_start + 16, 1024, batch_t0 + 1500ms);

    // At elapsed = 1.55s, blocks 17..19 sit behind stored blocks 15..16 (t_need > our_eta),
    // so peer 2 must NOT hedge deep-window blocks even though 2 * our_eta is only ~40 ms.
    auto sel_deep = sched.SelectBlocksForPeer(2, 500, 4, batch_t0 + 1550ms);
    BOOST_CHECK(sel_deep.hedged_heights.empty());
    BOOST_REQUIRE_EQUAL(sel_deep.heights.size(), 4U);
    BOOST_CHECK_EQUAL(sel_deep.heights[0], batch_start + 20);
    for (int req_h : sel_deep.heights) sched.OnBlockRequestCancelled(2, req_h);

    // Once the tip connects through 16 so block 17 becomes the immediate frontier (t_need = 0)
    // and peer 1 goes quiet past max(4 * owner_rtt, 2 * block_us) = 200 ms, idle peer 2
    // rescues ONLY the frontier block inside target_pipeline_time (without hedging 18..19).
    sched.AdvanceTip(batch_start + 16, 2 * 1024, batch_t0 + 1550ms);
    auto sel_frontier = sched.SelectBlocksForPeer(2, 500, 4, batch_t0 + 1750ms);
    BOOST_REQUIRE_EQUAL(sel_frontier.hedged_heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_frontier.hedged_heights[0], batch_start + 17);
}

BOOST_AUTO_TEST_CASE(tor_only_and_ultra_low_bandwidth_scaling)
{
    // Part 1: Tor-only peer set where every peer has RTT > target_pipeline_time / 2 (1s).
    // Relative max_fast_rtt = max(target_pipeline_time / 2, min_rtt * 2) must keep fast
    // Tor peers on the frontier, push glacial Tor peers off, and keep helper rotation active.
    {
        BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
        cfg.enable_hedging = false;
        BlockDownloadScheduler sched{cfg};

        std::chrono::microseconds now{100s};
        sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
        sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
        sched.AddPeer(3, /*is_temp_ibd_helper=*/true, now);
        for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) sched.UpdatePeerChain(id, 5000);
        sched.UpdatePeerRtt(1, 1200ms);
        sched.UpdatePeerRtt(2, 1600ms);
        sched.UpdatePeerRtt(3, 1800ms);

        // Peers 1 & 2 deliver 1 MiB blocks at 2 MB/s (500 ms wire time); helper 3 delivers at 50 KB/s (20s).
        int h = 1;
        for (PeerId id : {PeerId{1}, PeerId{2}}) {
            for (int i = 0; i < 3; ++i) {
                sched.RecordBlockRequested(id, h, now, 1_MiB);
                now += (i == 0 ? (id == 1 ? 1200ms : 1600ms) : 0ms) + 500ms;
                sched.OnBlockReceived(id, h, 1_MiB, now, /*stored=*/true);
                ++h;
            }
        }
        sched.RecordBlockRequested(3, h, now, 1_MiB);
        now += 1800ms + 20s;
        sched.OnBlockReceived(3, h, 1_MiB, now, /*stored=*/true);
        sched.AdvanceTip(h, static_cast<uint64_t>(h) * 1_MiB, now);

        // Peer 2 (1.6s RTT <= 2 * 1.2s, 2 MB/s) stays in the fast tier and takes tip + 1.
        auto sel_fast_tor = sched.SelectBlocksForPeer(2, 5000, 2, now);
        BOOST_REQUIRE_EQUAL(sel_fast_tor.heights.size(), 2U);
        BOOST_CHECK_EQUAL(sel_fast_tor.heights[0], h + 1);
        for (int req_h : sel_fast_tor.heights) sched.OnBlockRequestCancelled(2, req_h);

        // Helper 3 (50 KB/s, 1.8s RTT) is kept off the frontier and rotates past 30s age.
        auto sel_slow_tor = sched.SelectBlocksForPeer(3, 5000, 2, now);
        BOOST_REQUIRE(!sel_slow_tor.heights.empty());
        BOOST_CHECK_GT(sel_slow_tor.heights[0], h + 20);
        for (int req_h : sel_slow_tor.heights) sched.OnBlockRequestCancelled(3, req_h);

        const std::vector<PeerId> temp_ids{3};
        BOOST_CHECK_EQUAL(sched.SelectSlowTempPeerToRotate(temp_ids, now + 40s).value_or(-1), 3);
    }

    // Part 2: Ultra-low-bandwidth peer set (50 KB/s, 2.5s RTT, 1.5 MiB blocks taking ~30s).
    // A healthy new helper still downloading its first block at t = 40s must NOT be evicted
    // prematurely by a fixed 30s silence timeout.
    {
        BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(128_MiB, /*pruned=*/false);
        BlockDownloadScheduler sched{cfg};

        constexpr uint32_t BLOCK_1536K{1536 * 1024};
        std::chrono::microseconds now{100s};
        sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
        sched.UpdatePeerChain(1, 5000);
        sched.UpdatePeerRtt(1, 2500ms);
        for (int h = 1; h <= 2; ++h) {
            sched.RecordBlockRequested(1, h, now, BLOCK_1536K);
            now += (h == 1 ? 2500ms : 0ms) + 30s;
            sched.OnBlockReceived(1, h, BLOCK_1536K, now, /*stored=*/true);
            sched.AdvanceTip(h, BLOCK_1536K, now);
        }

        // Single-block budget on a 50 KB/s link stays 1 (no over-pipelining).
        BOOST_CHECK_EQUAL(sched.ComputePeerBlockBudget(1), 1);

        // Add helper 2 and assign its first 1.5 MiB probe block.
        sched.AddPeer(2, /*is_temp_ibd_helper=*/true, now);
        sched.UpdatePeerChain(2, 5000);
        sched.UpdatePeerRtt(2, 2500ms);
        sched.RecordBlockRequested(2, 3, now, BLOCK_1536K);

        // At t = 40s (still within scaled rotate_window ~130s), helper 2 is NOT rotated/drained.
        const std::vector<PeerId> temp_ids{2};
        BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp_ids, now + 40s).has_value());
        BOOST_CHECK(!sched.GetPeerStats(2)->draining_for_rotation);

        // If helper 2 remains silent past the scaled rotate_window (~130s), it enters draining.
        BOOST_CHECK(!sched.SelectSlowTempPeerToRotate(temp_ids, now + 140s).has_value());
        BOOST_CHECK(sched.GetPeerStats(2)->draining_for_rotation);
    }
}

BOOST_AUTO_TEST_CASE(hedging_does_not_duplicate_healthy_non_frontier_pipeline)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    // Reproduce the multi-fast-peer big-block steady state: peer 1 (~35 MB/s) and
    // peer 2 (~18 MB/s) are both in the fast tier while tip drains at ~115 MB/s.
    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now);
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now);
    sched.UpdatePeerRtt(1, 30ms);
    sched.UpdatePeerRtt(2, 30ms);
    sched.UpdatePeerChain(1, 5000);
    sched.UpdatePeerChain(2, 5000);

    constexpr uint32_t BLOCK_1536K{1536 * 1024};
    int h = 1;
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(1, h, now, BLOCK_1536K);
        now += (i == 0 ? 30ms : 0ms) + 43ms;
        sched.OnBlockReceived(1, h, BLOCK_1536K, now, /*stored=*/true);
        ++h;
    }
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(2, h, now, BLOCK_1536K);
        now += (i == 0 ? 30ms : 0ms) + 85ms;
        sched.OnBlockReceived(2, h, BLOCK_1536K, now, /*stored=*/true);
        ++h;
    }
    // Establish fast tip-connection rate (~115 MB/s).
    sched.AdvanceTip(h - 1, 8 * BLOCK_1536K, now);
    now += 13ms;
    sched.AdvanceTip(h, BLOCK_1536K, now);
    ++h;

    // Peer 1 holds frontier blocks [h..h+15] (~700 ms busy queue, so BatchBlockEta ~0.75s),
    // and peer 2 holds a healthy 2s pipeline right behind them at [h+16..h+38].
    const auto batch_t0 = now;
    for (int i = 0; i < 16; ++i) {
        sched.RecordBlockRequested(1, h + i, batch_t0, BLOCK_1536K);
    }
    for (int i = 16; i < 39; ++i) {
        sched.RecordBlockRequested(2, h + i, batch_t0, BLOCK_1536K);
    }

    // Even after a brief 200 ms jitter pause (> 4 * owner_rtt = 120 ms, > 2 * 85 ms = 170 ms)
    // where peer 2's tail fifo_rem (~2s) > 2 * peer 1's BatchBlockEta (~1.5s) and t_need
    // (~0.25s) <= peer 1's BatchBlockEta (~0.75s), peer 1 must NOT hedge peer 2's healthy
    // non-frontier pipeline and should request new NEEDED blocks instead.
    auto sel = sched.SelectBlocksForPeer(1, 5000, 8, batch_t0 + 200ms);
    BOOST_CHECK(sel.hedged_heights.empty());
    BOOST_REQUIRE_EQUAL(sel.heights.size(), 8U);
    BOOST_CHECK_EQUAL(sel.heights[0], h + 39);
}

BOOST_AUTO_TEST_CASE(emergency_frontier_hedge_caps_high_rtt_unknown_owner)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now); // ultra-fast outlier (80 MB/s)
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now); // solid peer (25 MB/s = 31% of best)
    sched.AddPeer(3, /*is_temp_ibd_helper=*/true, now);  // newly connected 5s-RTT unknown helper
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) sched.UpdatePeerChain(id, 5000);
    sched.UpdatePeerRtt(1, 20ms);
    sched.UpdatePeerRtt(2, 25ms);
    sched.UpdatePeerRtt(3, 5000ms);

    constexpr uint32_t BLOCK_1M{1_MiB};
    int h = 1;
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(1, h, now, BLOCK_1M);
        now += (i == 0 ? 20ms : 0ms) + 12500us; // ~80 MB/s
        sched.OnBlockReceived(1, h, BLOCK_1M, now, /*stored=*/true);
        ++h;
    }
    for (int i = 0; i < 4; ++i) {
        sched.RecordBlockRequested(2, h, now, BLOCK_1M);
        now += (i == 0 ? 25ms : 0ms) + 40ms; // ~25 MB/s
        sched.OnBlockReceived(2, h, BLOCK_1M, now, /*stored=*/true);
        ++h;
    }
    sched.AdvanceTip(h - 1, 8 * BLOCK_1M, now);

    // Unknown 5s-RTT helper 3 owns frontier block h.
    const int frontier_h = h;
    sched.RecordBlockRequested(3, frontier_h, now, BLOCK_1M);

    // Fill peer 2's full pipeline so peer_pipeline_full is true.
    const int p2_budget = sched.ComputePeerBlockBudget(2);
    for (int i = 1; i <= p2_budget; ++i) {
        sched.RecordBlockRequested(2, frontier_h + i, now, BLOCK_1M);
    }

    // After 2.5s (well below 4 * 5s = 20s, above capped 2s frontier floor), even pipeline-full
    // peer 2 (31% of best peer) is allowed to consider and fire an emergency frontier hedge.
    now += 2500ms;
    BOOST_CHECK(sched.CanConsiderEmergencyFrontierHedge(2, now));
    auto sel_em = sched.SelectBlocksForPeer(2, 5000, 128, now);
    BOOST_REQUIRE_EQUAL(sel_em.hedged_heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_em.hedged_heights[0], frontier_h);
    BOOST_CHECK(sel_em.heights.empty());
}

BOOST_AUTO_TEST_CASE(slow_start_and_frontier_hedge_fifo_guard)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now); // brand-new bursty peer
    sched.AddPeer(2, /*is_temp_ibd_helper=*/false, now); // deeply queued peer
    sched.AddPeer(3, /*is_temp_ibd_helper=*/true, now);  // stalled frontier owner
    for (PeerId id : {PeerId{1}, PeerId{2}, PeerId{3}}) sched.UpdatePeerChain(id, 5000);
    sched.UpdatePeerRtt(1, 10ms);
    sched.UpdatePeerRtt(2, 20ms);
    sched.UpdatePeerRtt(3, 20ms);

    // Sample #1 arrives instantaneously (e.g. TCP burst): slow-start must cap budget at 4
    // rather than jumping straight to 512 blocks.
    sched.RecordBlockRequested(1, 1, now, 256);
    sched.OnBlockReceived(1, 1, 256, now + 10ms, /*stored=*/true);
    BOOST_CHECK_EQUAL(sched.ComputePeerBlockBudget(1), 4);
    sched.AdvanceTip(1, 256, now + 10ms);

    // Give peer 2 10 samples at 40ms/block, then load 100 blocks into its FIFO queue
    // (~4s FIFO backlog > 2 * target_pipeline_time = 2s).
    int h = 2;
    for (int i = 0; i < 10; ++i) {
        sched.RecordBlockRequested(2, h, now, 1_MiB);
        now += 40ms;
        sched.OnBlockReceived(2, h, 1_MiB, now, /*stored=*/true);
        ++h;
    }
    sched.AdvanceTip(h - 1, 10 * 1_MiB, now);

    const int frontier_h = h;
    sched.RecordBlockRequested(3, frontier_h, now, 1_MiB);
    for (int i = 1; i <= 100; ++i) {
        sched.RecordBlockRequested(2, frontier_h + i, now, 1_MiB);
    }

    // Even after peer 3 has stalled for 10s, deeply queued peer 2 (~4s FIFO ETA) must not
    // snatch the frontier hedge slot away from idle/lightly-queued peers.
    now += 10s;
    BOOST_CHECK(!sched.CanConsiderEmergencyFrontierHedge(2, now));
    auto sel_deep = sched.SelectBlocksForPeer(2, 5000, 128, now);
    BOOST_CHECK(sel_deep.hedged_heights.empty());
}

BOOST_AUTO_TEST_CASE(o1_placement_jump_large_byte_window)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/false, now); // fast tiny-block peer
    sched.AddPeer(2, /*is_temp_ibd_helper=*/true, now);  // slow peer
    sched.UpdatePeerRtt(1, 10ms);
    sched.UpdatePeerRtt(2, 200ms);
    sched.UpdatePeerChain(1, 200000);
    sched.UpdatePeerChain(2, 200000);

    // Prime peer 1 as fast on 256-byte blocks and peer 2 as slow (500ms/block).
    for (int h = 1; h <= 4; ++h) {
        sched.RecordBlockRequested(1, h, now, 256);
        now += 1ms;
        sched.OnBlockReceived(1, h, 256, now, /*stored=*/true);
    }
    sched.RecordBlockRequested(2, 5, now, 256);
    now += 500ms;
    sched.OnBlockReceived(2, 5, 256, now, /*stored=*/true);
    sched.AdvanceTip(5, 5 * 256, now);

    // Selecting for slow peer 2 across the 131,072-slot byte window must jump in O(1)
    // rather than scanning thousands of NEEDED slots.
    int stored_checks = 0;
    auto is_stored = [&](int) {
        ++stored_checks;
        return false;
    };
    auto sel = sched.SelectBlocksForPeer(2, 200000, 16, now, is_stored);
    BOOST_REQUIRE(!sel.heights.empty());
    BOOST_CHECK_GT(sel.heights.front(), 100);
    BOOST_CHECK_LE(stored_checks, 10);
}

BOOST_AUTO_TEST_CASE(bootstrap_high_rtt_peer_deferred_off_frontier)
{
    BlockDownloadConfig cfg = BlockDownloadConfig::ForNode(1024_MiB, /*pruned=*/false);
    BlockDownloadScheduler sched{cfg};

    std::chrono::microseconds now{100s};
    sched.AddPeer(1, /*is_temp_ibd_helper=*/true, now); // low-RTT clearnet peer (10ms)
    sched.AddPeer(2, /*is_temp_ibd_helper=*/true, now); // high-RTT peer (400ms)
    sched.UpdatePeerRtt(1, 10ms);
    sched.UpdatePeerRtt(2, 400ms);
    sched.UpdatePeerChain(1, 50000);
    sched.UpdatePeerChain(2, 50000);

    // Before any delivery samples exist, high-RTT peer 2 must be placed past the
    // immediate bootstrap frontier (> 2048), leaving block 1 for low-RTT peer 1.
    auto sel_slow = sched.SelectBlocksForPeer(2, 50000, 16, now);
    BOOST_REQUIRE_EQUAL(sel_slow.heights.size(), 1U);
    BOOST_CHECK_GT(sel_slow.heights.front(), 2048);

    auto sel_fast = sched.SelectBlocksForPeer(1, 50000, 16, now);
    BOOST_REQUIRE_EQUAL(sel_fast.heights.size(), 1U);
    BOOST_CHECK_EQUAL(sel_fast.heights.front(), 1);
}

BOOST_AUTO_TEST_SUITE_END()
