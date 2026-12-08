# TLA+ specifications for `p2p-ibd-arch`

This directory contains TLA+ models, TLC model-checking configurations, inductive invariant checks, and regression counterexample configs for the four new concurrent and distributed protocols on `p2p-ibd-arch`.

## Running verification

All specifications are syntax-checked with `tlasany` and exhaustively checked with TLC 2.19:

```bash
nix-shell -p tlaplus --run 'bash tla/verify.sh'
```

`tlaps` (`tlapm`) is not used here because `cvc5-1.2.0` in the current nixpkgs snapshot fails to configure. Instead, each module defines a concrete inductive invariant `IndInv` and verifies both `Init => IndInv` (in the reachable runs) and `IndInv /\ [Next]_vars => IndInv'` (over the full finite state space satisfying `IndInv`, reaching depth 1 with zero escaping transitions).

## Specifications

### 1. `SockWakeup.tla`

Models `SockWakeup::Wake()`, `SockWakeup::Drain()` (`src/util/sock.cpp:476-502`), `CConnman::PushMessage()` (`src/net.cpp:4733-4771`), and `CConnman::ThreadIoShard()` (`src/net.cpp:2417-2473`), including `PushMessage`'s `queue_was_empty` coalescing optimization and `WaitMany()` with no polling timeout fallback.

- `SockWakeup.cfg` verifies `BoundedWakeupBytes` (`buf + in_flight_sends <= 1`), `TokenConservation`, `NoLostSendWakeup`, `NoLostDiscWakeup`, `WakeupEventuallyDrained`, and `PendingEventuallyClears` with `wakeup.Drain()` placed before the interrupt check and `DisconnectNodes()`.
- `SockWakeupInductive.cfg` and `SockWakeupSendFailInductive.cfg` verify `IndInv` inductively, including when `Send()` fails and resets `m_pending = FALSE`.
- `SockWakeupDisconnectBug.cfg` is a regression counterexample (`DrainBeforeChecks = FALSE`) showing that calling `DisconnectNodes()` or the interrupt check before `wakeup.Drain()` causes an 8-state lost wakeup for concurrent `fDisconnect` or `Interrupt()` notifications.

### 2. `ParallelHeadersRedownload.tla`

Models `ParallelHeadersRedownload` (`src/headerssync.cpp:372-506`) and its `PeerManagerImpl` integration (`src/net_processing.cpp:2221, 3794-3817, 3960-4081`) across `TriggerPeer`, honest peers, fork peers sending wrong-chain or empty headers, and Byzantine peers sending invalid headers or stalling silently.

- `ParallelHeadersRedownload.cfg` verifies all 12 safety invariants (`WindowBound`, `StrictPrefixOrder`, `SingleAssignmentPerPeer`, `TriggerPeerNeverExcluded`, and related predicates) plus `EventualCompletion` under weak fairness alone (`ExcludeOnTimeout = TRUE`, matching `ReclaimTimedOut()`).
- `ParallelHeadersRedownloadInductive.cfg` verifies all 12 safety invariants as a strictly inductive invariant `IndInv`.
- `ParallelHeadersRedownloadTimeoutStarvation.cfg` is a regression counterexample (`ExcludeOnTimeout = FALSE`) showing the 3-state silent-staller re-assignment livelock if `ReclaimTimedOut()` omits excluding timed-out non-trigger peers.

### 3. `BlockDownloadScheduler.tla`

Models `node::BlockDownloadScheduler` (`src/node/block_download.cpp:107-746`) and its `HandOffBlock` / `SendMessages` integration (`src/net_processing.cpp:1532, 4513, 4666, 7795-7823`), including primary assignment, duplicate-budgeted speculative hedging, receive-pool handoff (`stored = false`), cancellation, `RestoreSlotState()`, staller detection ignoring `is_hedged` entries, peer removal, temp-helper rotation, and tip advancement.

- `BlockDownloadScheduler.cfg` verifies `SafetyFull` (exact incremental wire accounting `on_wire_blocks`, `on_wire_bytes`, `global_inflight_bytes`, `MaxTwoOwners`, `HedgeBudgetRespected`, `PermanentPeersNeverRotated`, `InFlightHasWireOwner`, and `ReceivedOwnerConsistent`) across variable block sizes and arbitrary cancellations.
- `BlockDownloadSchedulerLiveness.cfg` verifies `SafetyFull` plus `EventualSync` (`<>(tip = H_MAX)`) against an active frontier staller and rotatable temp helper.
- `BlockDownloadSchedulerInductive.cfg` verifies `IndInv` (full safety + exact wire accounting + `InFlightHasWireOwner`) inductively.
- `BlockDownloadSchedulerReceiveBug.cfg` is a regression counterexample (`FixReceivePoolFallback = FALSE`) showing the 7-state failure if cancelling or removing the second receive-pool deliverer reverts a slot to `IN_FLIGHT` while the first deliverer still has `on_wire == false`.

### 4. `AsyncBlockServing.tla`

Models `PeerManagerImpl`'s asynchronous `MSG_WITNESS_BLOCK` serving path on `BlockManager::RunBlockIO` (`src/net_processing.cpp:2223-2226, 3224-3488, 4802-4809, 6569-6615`), including per-peer and global concurrency caps, arbitrary out-of-order worker completion, pruned read failures, `fPauseSend` backpressure, synchronous TX / cached-block / `PING` barriers, map erasure on full drain, `FinalizeNode`, and `FinishBlockTasks` shutdown draining.

- `AsyncBlockServing.cfg` verifies all safety invariants (`StrictFifoWireOrder`, `BoundedConcurrency`, `InflightAccountingExact`, `NoStaleSeqCollision`, `QueueOrderConsistent`, `NoSendAfterDisconnect`) across two concurrent peers sharing `MAX_TOTAL = 3` and `MAX_PER_PEER = 2`.
- `AsyncBlockServingDeep.cfg` checks 3-request single-peer mixed streams exercising full queue drain, `m_peer_block_sends` erasure, sequence-number reset to `0`, and re-creation alongside all three liveness properties.
- `AsyncBlockServingLiveness.cfg` checks two-peer contention (`MAX_TOTAL = 1`) for `CleanShutdownDrain`, `WorkersAlwaysFinish`, and `NoIndefiniteBlockWait`.
- `AsyncBlockServingInductive.cfg` verifies `IndInv` inductively across all typed states satisfying `IndInv`.
