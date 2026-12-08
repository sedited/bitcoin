----------------------- MODULE BlockDownloadScheduler -----------------------
(*
 * TLA+ specification and inductive invariant proof for BlockDownloadScheduler
 * and its staller/hedging/rotation integration in PeerManagerImpl.
 *
 * Source references on branch p2p-ibd-arch:
 *   - src/node/block_download.h, src/node/block_download.cpp
 *     (RecordBlockRequested, OnBlockReceived, MarkBlockStored,
 *      OnBlockRequestCancelled, RemovePeer, AdvanceTip,
 *      SelectBlocksForPeer, SelectSlowTempPeerToRotate)
 *   - src/net_processing.cpp
 *     (HandOffBlock line 4666, SendMessages staller check lines 7795-7823)
 *
 * Key properties checked:
 *   1. AccountingExact: Incremental on_wire_blocks[p], on_wire_bytes[p], and
 *      global_inflight_bytes ALWAYS equal the exact sums over slot owners
 *      across all interleavings of request, hedge, receive-pool handoff,
 *      storage, cancellation, peer removal, and tip advancement.
 *   2. MaxTwoOwners: Every slot holds at most 2 owners (primary + 1 hedge).
 *   3. HedgeBudgetRespected: total_hedged_bytes never exceeds the duplicate-byte
 *      burst + fraction budget enforced by CanHedgeBytes().
 *   4. PermanentPeersNeverRotated: SelectSlowTempPeerToRotate only ever selects
 *      temporary IBD helper peers (TempPeers), never permanent peers.
 *   5. InFlightHasWireOwner: Every IN_FLIGHT slot has all owners still on the
 *      wire (matching RestoreSlotState in src/node/block_download.cpp when
 *      FixReceivePoolFallback = TRUE). Setting FixReceivePoolFallback = FALSE
 *      reproduces the pre-fix dual receive-pool cancellation bug as a
 *      regression counterexample.
 *   6. EventualSync: Even with an adversarial staller holding the frontier
 *      block, hedging and/or staller detection (ignoring is_hedged entries in
 *      no_primary_inflight) always advances tip to H_MAX.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    H_MAX,                  \* Chain tip height to sync (e.g. 4)
    WINDOW,                 \* Download lookahead window (e.g. 2)
    FastPeers,              \* Permanent honest fast peers
    StallerPeers,           \* Permanent peers that may stall without delivering
    TempPeers,              \* Temporary IBD helper peers eligible for rotation
    BLOCK_SIZES,            \* Allowed block size units (e.g. {1, 2})
    HEDGE_BURST,            \* Initial hedge burst budget in size units (e.g. 2)
    HEDGE_DIVISOR,          \* Hedge fraction 1/HEDGE_DIVISOR (e.g. 4)
    MAX_DELIVERED_CAP,      \* Finite cap on tracked delivered bytes for TLC
    NONE,                   \* Sentinel PeerId (-1 in C++)
    FixReceivePoolFallback  \* FALSE = current C++ lines 173,403; TRUE = keep RECEIVED if another owner has !on_wire

Peers == FastPeers \cup StallerPeers \cup TempPeers
PermanentPeers == FastPeers \cup StallerPeers
Heights == 1..H_MAX
SlotStates == {"EMPTY", "NEEDED", "IN_FLIGHT", "RECEIVED", "STORED"}
OwnerStates == {"NONE", "WIRE_PRIM", "WIRE_HEDGE", "POOL_PRIM", "POOL_HEDGE"}

ASSUME
    /\ H_MAX \in Nat /\ H_MAX >= 1
    /\ WINDOW \in Nat /\ WINDOW >= 1 /\ WINDOW <= H_MAX
    /\ FastPeers # {}
    /\ NONE \notin Peers
    /\ FastPeers \cap StallerPeers = {}
    /\ FastPeers \cap TempPeers = {}
    /\ StallerPeers \cap TempPeers = {}
    /\ BLOCK_SIZES \subseteq (1..4) /\ BLOCK_SIZES # {}
    /\ HEDGE_BURST \in Nat
    /\ HEDGE_DIVISOR \in Nat /\ HEDGE_DIVISOR >= 1
    /\ MAX_DELIVERED_CAP \in Nat
    /\ FixReceivePoolFallback \in BOOLEAN

RECURSIVE SumOverSet(_, _)
SumOverSet(S, f) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumOverSet(S \ {x}, f)

Min(a, b) == IF a <= b THEN a ELSE b
MaxBlockSize == CHOOSE m \in BLOCK_SIZES : \A x \in BLOCK_SIZES : x <= m
MaxHedgeBudget == HEDGE_BURST + (MAX_DELIVERED_CAP \div HEDGE_DIVISOR)

VARIABLES
    tip,                   \* Active connected tip height (0..H_MAX)
    active_peers,          \* Currently connected peers in m_peers
    stalling,              \* Peers currently marked is_stalling = TRUE
    draining,              \* Temporary helpers marked draining_for_rotation = TRUE
    slot_state,            \* [Heights -> SlotStates]
    owner_state,           \* [Heights -> [Peers -> OwnerStates]]
    owner_bytes,           \* [Heights -> [Peers -> 0..MaxBlockSize]]
    primary_owner,         \* [Heights -> Peers \cup {NONE}] (owners[0].peer_id)
    received_from,         \* [Heights -> Peers \cup {NONE}]
    on_wire_blocks,        \* [Peers -> Nat]: incrementally maintained
    on_wire_bytes,         \* [Peers -> Nat]: incrementally maintained
    global_inflight_bytes, \* Nat: incrementally maintained
    total_delivered_bytes, \* Nat (capped at MAX_DELIVERED_CAP)
    total_hedged_bytes,    \* Nat
    rotated_peers          \* SUBSET Peers: peers ever chosen by SelectSlowTempPeerToRotate

vars == <<tip, active_peers, stalling, draining, slot_state, owner_state,
          owner_bytes, primary_owner, received_from, on_wire_blocks,
          on_wire_bytes, global_inflight_bytes, total_delivered_bytes,
          total_hedged_bytes, rotated_peers>>

WindowEnd == Min(H_MAX, tip + WINDOW)
WindowHeights == (tip + 1)..WindowEnd

IsOwner(h, p) == owner_state[h][p] # "NONE"
IsOnWire(h, p) == owner_state[h][p] \in {"WIRE_PRIM", "WIRE_HEDGE"}
IsPoolOwner(h, p) == owner_state[h][p] \in {"POOL_PRIM", "POOL_HEDGE"}
IsPrimary(h, p) == owner_state[h][p] \in {"WIRE_PRIM", "POOL_PRIM"}
IsHedged(h, p) == owner_state[h][p] \in {"WIRE_HEDGE", "POOL_HEDGE"}

SlotOwners(h) == {p \in Peers : IsOwner(h, p)}
WireOwners(h) == {p \in Peers : IsOnWire(h, p)}
PoolOwners(h) == {p \in Peers : IsPoolOwner(h, p)}

ExpectedPeerWireBlocks(p) ==
    Cardinality({h \in WindowHeights : IsOnWire(h, p)})

ExpectedPeerWireBytes(p) ==
    SumOverSet({h \in WindowHeights : IsOnWire(h, p)}, [h \in Heights |-> owner_bytes[h][p]])

ExpectedGlobalWireBytes ==
    SumOverSet(active_peers, [p \in Peers |-> ExpectedPeerWireBytes(p)])

HedgeAllowed(delivered) ==
    HEDGE_BURST + (delivered \div HEDGE_DIVISOR)

CanHedgeBytes(b) ==
    total_hedged_bytes + b <= HedgeAllowed(total_delivered_bytes)

FirstInFlightHeight ==
    LET inf == {h \in WindowHeights : slot_state[h] = "IN_FLIGHT" /\ SlotOwners(h) # {}}
    IN IF inf = {} THEN 0
       ELSE CHOOSE h \in inf : \A k \in inf : h <= k

FirstInFlightOwner ==
    IF FirstInFlightHeight = 0 THEN NONE
    ELSE primary_owner[FirstInFlightHeight]

HasPrimaryInFlight(p) ==
    \E h \in WindowHeights : IsPrimary(h, p)

AnyNeededInWindow ==
    \E h \in WindowHeights : slot_state[h] = "NEEDED"

Init ==
    /\ tip = 0
    /\ active_peers = Peers
    /\ stalling = {}
    /\ draining = {}
    /\ slot_state = [h \in Heights |-> IF h <= WINDOW THEN "NEEDED" ELSE "EMPTY"]
    /\ owner_state = [h \in Heights |-> [p \in Peers |-> "NONE"]]
    /\ owner_bytes = [h \in Heights |-> [p \in Peers |-> 0]]
    /\ primary_owner = [h \in Heights |-> NONE]
    /\ received_from = [h \in Heights |-> NONE]
    /\ on_wire_blocks = [p \in Peers |-> 0]
    /\ on_wire_bytes = [p \in Peers |-> 0]
    /\ global_inflight_bytes = 0
    /\ total_delivered_bytes = 0
    /\ total_hedged_bytes = 0
    /\ rotated_peers = {}

-----------------------------------------------------------------------------
(* Protocol actions *)

\* SelectBlocksForPeer primary assignment (src/node/block_download.cpp:634-669)
\* -> RecordBlockRequested(p, h, bytes, hedged=false).
RequestPrimary(p, h, b) ==
    /\ tip < H_MAX
    /\ p \in active_peers
    /\ p \notin draining
    /\ h \in WindowHeights
    /\ b \in BLOCK_SIZES
    /\ slot_state[h] = "NEEDED"
    /\ ~IsOwner(h, p)
    /\ Cardinality(SlotOwners(h)) = 0
    /\ slot_state' = [slot_state EXCEPT ![h] = "IN_FLIGHT"]
    /\ owner_state' = [owner_state EXCEPT ![h][p] = "WIRE_PRIM"]
    /\ owner_bytes' = [owner_bytes EXCEPT ![h][p] = b]
    /\ primary_owner' = [primary_owner EXCEPT ![h] = p]
    /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = @ + 1]
    /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = @ + b]
    /\ global_inflight_bytes' = global_inflight_bytes + b
    /\ UNCHANGED <<tip, active_peers, stalling, draining, received_from,
                   total_delivered_bytes, total_hedged_bytes, rotated_peers>>

\* SelectBlocksForPeer speculative hedging (src/node/block_download.cpp:581-628)
\* -> RecordBlockRequested(p, h, bytes, hedged=true).
\* Enforces: num_owners == 1, owners[0].peer != p, !(head_stalling && h > first_inflight_height),
\* !owner_stalling, CanHedgeBytes(slot_bytes).
RequestHedge(p, h) ==
    /\ tip < H_MAX
    /\ p \in (active_peers \cap FastPeers)
    /\ h \in WindowHeights
    /\ slot_state[h] = "IN_FLIGHT"
    /\ Cardinality(SlotOwners(h)) = 1
    /\ primary_owner[h] # NONE
    /\ primary_owner[h] # p
    /\ LET owner == primary_owner[h]
           head_owner == FirstInFlightOwner
           head_stalling == (head_owner # NONE /\ head_owner \in stalling)
           b == owner_bytes[h][owner]
       IN /\ ~(head_stalling /\ h > FirstInFlightHeight)
          /\ owner \notin stalling
          /\ CanHedgeBytes(b)
          /\ owner_state' = [owner_state EXCEPT ![h][p] = "WIRE_HEDGE"]
          /\ owner_bytes' = [owner_bytes EXCEPT ![h][p] = b]
          /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = @ + 1]
          /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = @ + b]
          /\ global_inflight_bytes' = global_inflight_bytes + b
          /\ total_hedged_bytes' = total_hedged_bytes + b
          /\ UNCHANGED <<tip, active_peers, stalling, draining, slot_state,
                         primary_owner, received_from, total_delivered_bytes,
                         rotated_peers>>

\* HandOffBlock -> OnBlockReceived(p, h, bytes, stored=false)
\* (src/net_processing.cpp:4666, src/node/block_download.cpp:328-389).
\* Frees p's wire budget immediately and moves slot to RECEIVED while receive pool validates.
ReceiveToPool(p, h) ==
    /\ tip < H_MAX
    /\ p \in (active_peers \ StallerPeers)
    /\ h \in WindowHeights
    /\ slot_state[h] \in {"IN_FLIGHT", "RECEIVED"}
    /\ IsOnWire(h, p)
    /\ LET b == owner_bytes[h][p]
           new_ost == IF owner_state[h][p] = "WIRE_PRIM" THEN "POOL_PRIM" ELSE "POOL_HEDGE"
       IN /\ slot_state' = [slot_state EXCEPT ![h] = "RECEIVED"]
          /\ owner_state' = [owner_state EXCEPT ![h][p] = new_ost]
          /\ received_from' = [received_from EXCEPT ![h] = p]
          /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = @ - 1]
          /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = @ - b]
          /\ global_inflight_bytes' = global_inflight_bytes - b
          /\ total_delivered_bytes' = Min(MAX_DELIVERED_CAP, total_delivered_bytes + b)
          /\ stalling' = stalling \ {p}
          /\ UNCHANGED <<tip, active_peers, draining, owner_bytes, primary_owner,
                         total_hedged_bytes, rotated_peers>>

\* MarkBlockStored(h) (src/node/block_download.cpp:262-282, src/net_processing.cpp:4513):
\* Decrements wire accounting for ALL remaining on_wire owners, clears all owners, marks STORED.
MarkStored(h) ==
    /\ tip < H_MAX
    /\ h \in WindowHeights
    /\ slot_state[h] = "RECEIVED"
    /\ LET wire_ps == WireOwners(h)
           wire_bytes_sum == SumOverSet(wire_ps, [q \in Peers |-> owner_bytes[h][q]])
       IN /\ slot_state' = [slot_state EXCEPT ![h] = "STORED"]
          /\ owner_state' = [owner_state EXCEPT ![h] = [q \in Peers |-> "NONE"]]
          /\ owner_bytes' = [owner_bytes EXCEPT ![h] = [q \in Peers |-> 0]]
          /\ primary_owner' = [primary_owner EXCEPT ![h] = NONE]
          /\ received_from' = [received_from EXCEPT ![h] = NONE]
          /\ on_wire_blocks' = [q \in Peers |->
                 IF q \in wire_ps THEN on_wire_blocks[q] - 1 ELSE on_wire_blocks[q]]
          /\ on_wire_bytes' = [q \in Peers |->
                 IF q \in wire_ps THEN on_wire_bytes[q] - owner_bytes[h][q] ELSE on_wire_bytes[q]]
          /\ global_inflight_bytes' = global_inflight_bytes - wire_bytes_sum
          /\ UNCHANGED <<tip, active_peers, stalling, draining,
                         total_delivered_bytes, total_hedged_bytes, rotated_peers>>

\* Helper: state of a slot after removing owner p (used by CancelRequest and RemovePeer).
RemainingOwnersAfter(h, p) == SlotOwners(h) \ {p}
RemainingPoolAfter(h, p) == PoolOwners(h) \ {p}

NextPrimaryAfter(h, p) ==
    IF primary_owner[h] # p THEN primary_owner[h]
    ELSE IF RemainingOwnersAfter(h, p) = {} THEN NONE
         ELSE CHOOSE q \in RemainingOwnersAfter(h, p) : TRUE

NextReceivedFromAfter(h, p) ==
    IF received_from[h] # p THEN received_from[h]
    ELSE IF FixReceivePoolFallback /\ RemainingPoolAfter(h, p) # {}
         THEN CHOOSE q \in RemainingPoolAfter(h, p) : TRUE
         ELSE NONE

NextSlotStateAfter(h, p) ==
    IF slot_state[h] \notin {"IN_FLIGHT", "RECEIVED"} THEN slot_state[h]
    ELSE IF NextReceivedFromAfter(h, p) # NONE THEN "RECEIVED"
    ELSE IF RemainingOwnersAfter(h, p) # {} THEN "IN_FLIGHT"
    ELSE "NEEDED"

\* OnBlockRequestCancelled(p, h) (src/node/block_download.cpp:391-408):
\* E.g. invalid block or receive-pool task rejection for non-fast peer / duplicate.
CancelRequest(p, h) ==
    /\ tip < H_MAX
    /\ p \in active_peers
    /\ h \in WindowHeights
    /\ slot_state[h] \in {"IN_FLIGHT", "RECEIVED"}
    /\ IsOwner(h, p)
    /\ LET dec_b == IF IsOnWire(h, p) THEN owner_bytes[h][p] ELSE 0
           dec_cnt == IF IsOnWire(h, p) THEN 1 ELSE 0
       IN /\ slot_state' = [slot_state EXCEPT ![h] = NextSlotStateAfter(h, p)]
          /\ owner_state' = [owner_state EXCEPT ![h][p] = "NONE"]
          /\ owner_bytes' = [owner_bytes EXCEPT ![h][p] = 0]
          /\ primary_owner' = [primary_owner EXCEPT ![h] = NextPrimaryAfter(h, p)]
          /\ received_from' = [received_from EXCEPT ![h] = NextReceivedFromAfter(h, p)]
          /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = @ - dec_cnt]
          /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = @ - dec_b]
          /\ global_inflight_bytes' = global_inflight_bytes - dec_b
          /\ stalling' = stalling \ {p}
          /\ UNCHANGED <<tip, active_peers, draining, total_delivered_bytes,
                         total_hedged_bytes, rotated_peers>>

\* Staller detection in SendMessages (src/net_processing.cpp:7810-7822) +
\* SelectBlocksForPeer (src/node/block_download.cpp:692-701):
\* Triggered when window has no NEEDED slots, more blocks exist beyond WindowEnd
\* (WindowEnd < H_MAX), observer p has no primary in-flight blocks (hedged entries
\* are ignored!), and another peer owns the first in-flight slot.
DetectStaller(observer) ==
    /\ tip < H_MAX
    /\ observer \in active_peers
    /\ ~AnyNeededInWindow
    /\ ~HasPrimaryInFlight(observer)
    /\ WindowEnd < H_MAX
    /\ FirstInFlightOwner # NONE
    /\ FirstInFlightOwner # observer
    /\ FirstInFlightOwner \notin stalling
    /\ stalling' = stalling \cup {FirstInFlightOwner}
    /\ UNCHANGED <<tip, active_peers, draining, slot_state, owner_state, owner_bytes,
                   primary_owner, received_from, on_wire_blocks, on_wire_bytes,
                   global_inflight_bytes, total_delivered_bytes, total_hedged_bytes,
                   rotated_peers>>

\* Disconnect a stalling peer (via stalling timeout mid-IBD), a TempPeer, or
\* via Bitcoin Core's per-block BLOCK_DOWNLOAD_TIMEOUT when at the chain tail
\* (WindowEnd = H_MAX, where window-full staller detection does not trigger).
RemovePeer(p) ==
    /\ tip < H_MAX
    /\ p \in active_peers
    /\ (p \in stalling \/ p \in TempPeers \/
        (p \in (StallerPeers \cup TempPeers) /\ WindowEnd = H_MAX /\ on_wire_blocks[p] > 0))
    /\ p \notin FastPeers   \* Keep at least FastPeers connected for sync liveness
    /\ LET wire_hs == {h \in WindowHeights : IsOnWire(h, p)}
           wire_bytes_sum == SumOverSet(wire_hs, [h \in Heights |-> owner_bytes[h][p]])
       IN /\ active_peers' = active_peers \ {p}
          /\ stalling' = stalling \ {p}
          /\ draining' = draining \ {p}
          /\ slot_state' = [h \in Heights |->
                 IF h \in WindowHeights /\ slot_state[h] \in {"IN_FLIGHT", "RECEIVED"}
                 THEN NextSlotStateAfter(h, p)
                 ELSE slot_state[h]]
          /\ owner_state' = [h \in Heights |->
                 [q \in Peers |-> IF h \in WindowHeights /\ q = p THEN "NONE" ELSE owner_state[h][q]]]
          /\ owner_bytes' = [h \in Heights |->
                 [q \in Peers |-> IF h \in WindowHeights /\ q = p THEN 0 ELSE owner_bytes[h][q]]]
          /\ primary_owner' = [h \in Heights |->
                 IF h \in WindowHeights THEN NextPrimaryAfter(h, p) ELSE primary_owner[h]]
          /\ received_from' = [h \in Heights |->
                 IF h \in WindowHeights THEN NextReceivedFromAfter(h, p) ELSE received_from[h]]
          /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = 0]
          /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = 0]
          /\ global_inflight_bytes' = global_inflight_bytes - wire_bytes_sum
          /\ UNCHANGED <<tip, total_delivered_bytes, total_hedged_bytes, rotated_peers>>

\* SelectSlowTempPeerToRotate phase 1 (src/node/block_download.cpp:925-929):
\* Marks a busy temporary IBD helper draining_for_rotation = true instead of
\* refusing rotation whenever on_wire_blocks > 0. Never touches permanent peers.
StartDrainTempHelper(p) ==
    /\ tip < H_MAX
    /\ p \in (active_peers \cap TempPeers)
    /\ draining = {}
    /\ on_wire_blocks[p] > 0
    /\ draining' = {p}
    /\ UNCHANGED <<tip, active_peers, stalling, slot_state, owner_state,
                   owner_bytes, primary_owner, received_from, on_wire_blocks,
                   on_wire_bytes, global_inflight_bytes, total_delivered_bytes,
                   total_hedged_bytes, rotated_peers>>

\* SelectSlowTempPeerToRotate phase 2 (src/node/block_download.cpp:851-860, 920-923):
\* Disconnects a temporary IBD helper either when idle (on_wire_blocks = 0) or
\* when already draining after the 30s grace timeout even if on_wire_blocks > 0.
\* Always cleans up wire accounting and restores affected slots via RemovePeer.
RotateTempHelper(p) ==
    /\ tip < H_MAX
    /\ p \in (active_peers \cap TempPeers)
    /\ (on_wire_blocks[p] = 0 \/ p \in draining)
    /\ LET wire_hs == {h \in WindowHeights : IsOnWire(h, p)}
           wire_bytes_sum == SumOverSet(wire_hs, [h \in Heights |-> owner_bytes[h][p]])
       IN /\ rotated_peers' = rotated_peers \cup {p}
          /\ active_peers' = active_peers \ {p}
          /\ stalling' = stalling \ {p}
          /\ draining' = draining \ {p}
          /\ slot_state' = [h \in Heights |->
                 IF h \in WindowHeights /\ slot_state[h] \in {"IN_FLIGHT", "RECEIVED"}
                 THEN NextSlotStateAfter(h, p)
                 ELSE slot_state[h]]
          /\ owner_state' = [h \in Heights |->
                 [q \in Peers |-> IF h \in WindowHeights /\ q = p THEN "NONE" ELSE owner_state[h][q]]]
          /\ owner_bytes' = [h \in Heights |->
                 [q \in Peers |-> IF h \in WindowHeights /\ q = p THEN 0 ELSE owner_bytes[h][q]]]
          /\ primary_owner' = [h \in Heights |->
                 IF h \in WindowHeights THEN NextPrimaryAfter(h, p) ELSE primary_owner[h]]
          /\ received_from' = [h \in Heights |->
                 IF h \in WindowHeights THEN NextReceivedFromAfter(h, p) ELSE received_from[h]]
          /\ on_wire_blocks' = [on_wire_blocks EXCEPT ![p] = 0]
          /\ on_wire_bytes' = [on_wire_bytes EXCEPT ![p] = 0]
          /\ global_inflight_bytes' = global_inflight_bytes - wire_bytes_sum
          /\ UNCHANGED <<tip, total_delivered_bytes, total_hedged_bytes>>

\* AdvanceTip (src/node/block_download.cpp:214-251):
\* Advances tip by 1 when tip + 1 is STORED, clears slot tip + 1, opens tip + 1 + WINDOW.
AdvanceTip ==
    /\ tip < H_MAX
    /\ slot_state[tip + 1] = "STORED"
    /\ LET old_h == tip + 1
           new_h == tip + 1 + WINDOW
       IN /\ tip' = tip + 1
          /\ slot_state' = [h \in Heights |->
                 IF h = old_h THEN "EMPTY"
                 ELSE IF h = new_h THEN "NEEDED"
                 ELSE slot_state[h]]
          /\ owner_state' = [owner_state EXCEPT ![old_h] = [q \in Peers |-> "NONE"]]
          /\ owner_bytes' = [owner_bytes EXCEPT ![old_h] = [q \in Peers |-> 0]]
          /\ primary_owner' = [primary_owner EXCEPT ![old_h] = NONE]
          /\ received_from' = [received_from EXCEPT ![old_h] = NONE]
          /\ UNCHANGED <<active_peers, stalling, draining, on_wire_blocks,
                         on_wire_bytes, global_inflight_bytes,
                         total_delivered_bytes, total_hedged_bytes, rotated_peers>>

Done ==
    /\ tip = H_MAX
    /\ UNCHANGED vars

Next ==
    \/ Done
    \/ \E p \in Peers, h \in Heights, b \in BLOCK_SIZES : RequestPrimary(p, h, b)
    \/ \E p \in Peers, h \in Heights : RequestHedge(p, h)
    \/ \E p \in Peers, h \in Heights : ReceiveToPool(p, h)
    \/ \E h \in Heights : MarkStored(h)
    \/ \E p \in Peers, h \in Heights : CancelRequest(p, h)
    \/ \E p \in Peers : DetectStaller(p)
    \/ \E p \in Peers : RemovePeer(p)
    \/ \E p \in Peers : StartDrainTempHelper(p)
    \/ \E p \in Peers : RotateTempHelper(p)
    \/ AdvanceTip

\* Liveness fairness: honest fast peers keep requesting/delivering/hedging,
\* stored blocks connect, and stalling peers are eventually detected & disconnected.
\* Note: CancelRequest is restricted to non-FastPeers in liveness mode via
\* SF/WF on ReceiveToPool + MarkStored (or FastPeers do not cancel infinitely).
DisconnectStalledOrTimedOut(p) ==
    /\ (p \in stalling \/ (WindowEnd = H_MAX /\ on_wire_blocks[p] > 0))
    /\ RemovePeer(p)

Fairness ==
    /\ WF_vars(AdvanceTip)
    /\ WF_vars(\E h \in Heights : MarkStored(h))
    /\ \A p \in FastPeers :
           /\ SF_vars(\E h \in Heights, b \in BLOCK_SIZES : RequestPrimary(p, h, b))
           /\ SF_vars(\E h \in Heights : RequestHedge(p, h))
           /\ SF_vars(\E h \in Heights : ReceiveToPool(p, h))
           /\ SF_vars(DetectStaller(p))
    /\ \A p \in (StallerPeers \cup TempPeers) : WF_vars(DisconnectStalledOrTimedOut(p))

\* Liveness spec without spurious cancellation of FastPeers' own honest blocks
\* (models valid blocks from honest peers; stallers/temps may still cancel/disconnect).
NextHonestFast ==
    \/ Done
    \/ \E p \in Peers, h \in Heights, b \in BLOCK_SIZES : RequestPrimary(p, h, b)
    \/ \E p \in Peers, h \in Heights : RequestHedge(p, h)
    \/ \E p \in Peers, h \in Heights : ReceiveToPool(p, h)
    \/ \E h \in Heights : MarkStored(h)
    \/ \E p \in (StallerPeers \cup TempPeers), h \in Heights : CancelRequest(p, h)
    \/ \E p \in Peers : DetectStaller(p)
    \/ \E p \in Peers : RemovePeer(p)
    \/ \E p \in Peers : StartDrainTempHelper(p)
    \/ \E p \in Peers : RotateTempHelper(p)
    \/ AdvanceTip

SpecSafety == Init /\ [][Next]_vars
SpecLiveness == Init /\ [][NextHonestFast]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Safety invariants & Inductive Invariant *)

TypeOK ==
    /\ tip \in 0..H_MAX
    /\ active_peers \in SUBSET Peers
    /\ stalling \in SUBSET active_peers
    /\ draining \in SUBSET (active_peers \cap TempPeers)
    /\ Cardinality(draining) <= 1
    /\ slot_state \in [Heights -> SlotStates]
    /\ owner_state \in [Heights -> [Peers -> OwnerStates]]
    /\ owner_bytes \in [Heights -> [Peers -> 0..MaxBlockSize]]
    /\ primary_owner \in [Heights -> Peers \cup {NONE}]
    /\ received_from \in [Heights -> Peers \cup {NONE}]
    /\ on_wire_blocks \in [Peers -> 0..WINDOW]
    /\ on_wire_bytes \in [Peers -> 0..(WINDOW * MaxBlockSize)]
    /\ global_inflight_bytes \in 0..(Cardinality(Peers) * WINDOW * MaxBlockSize)
    /\ total_delivered_bytes \in 0..MAX_DELIVERED_CAP
    /\ total_hedged_bytes \in 0..MaxHedgeBudget
    /\ rotated_peers \in SUBSET TempPeers

WindowSlotStructure ==
    \A h \in Heights :
        IF h \in WindowHeights
        THEN slot_state[h] \in {"NEEDED", "IN_FLIGHT", "RECEIVED", "STORED"}
        ELSE slot_state[h] = "EMPTY"

OwnerMetadataConsistent ==
    \A h \in Heights :
        /\ \A p \in Peers :
               /\ (owner_bytes[h][p] > 0) <=> IsOwner(h, p)
               /\ IsOwner(h, p) => (p \in active_peers /\ h \in WindowHeights)
        /\ Cardinality(SlotOwners(h)) <= 2
        /\ (slot_state[h] \in {"EMPTY", "NEEDED", "STORED"}) =>
               (SlotOwners(h) = {} /\ primary_owner[h] = NONE /\ received_from[h] = NONE)
        /\ (slot_state[h] = "IN_FLIGHT") =>
               (SlotOwners(h) # {} /\ primary_owner[h] \in SlotOwners(h) /\ received_from[h] = NONE)
        /\ (slot_state[h] = "RECEIVED") =>
               (received_from[h] \in active_peers /\
                (SlotOwners(h) = {} => primary_owner[h] = NONE) /\
                (SlotOwners(h) # {} => primary_owner[h] \in SlotOwners(h)))

\* Exact wire accounting invariant: incremental counters NEVER drift from slot table.
AccountingExact ==
    /\ \A p \in active_peers :
           /\ on_wire_blocks[p] = ExpectedPeerWireBlocks(p)
           /\ on_wire_bytes[p] = ExpectedPeerWireBytes(p)
    /\ \A p \in (Peers \ active_peers) :
           /\ on_wire_blocks[p] = 0
           /\ on_wire_bytes[p] = 0
    /\ global_inflight_bytes = ExpectedGlobalWireBytes

HedgeBudgetRespected ==
    total_hedged_bytes <= HedgeAllowed(total_delivered_bytes)

PermanentPeersNeverRotated ==
    /\ rotated_peers \cap PermanentPeers = {}
    /\ draining \cap PermanentPeers = {}

\* Critical slot liveness-safety invariant: every owner of an IN_FLIGHT slot
\* MUST still be on the wire (otherwise no peer will deliver it, or a pool owner
\* is misclassified as IN_FLIGHT).
InFlightHasWireOwner ==
    \A h \in WindowHeights :
        slot_state[h] = "IN_FLIGHT" => (WireOwners(h) # {} /\ PoolOwners(h) = {})

\* Extra consistency for FixReceivePoolFallback = TRUE: received_from is a pool owner
\* whenever SlotOwners(h) is non-empty and FixReceivePoolFallback holds.
ReceivedOwnerConsistent ==
    \A h \in WindowHeights :
        (slot_state[h] = "RECEIVED") => (received_from[h] \in PoolOwners(h))

SafetyCore ==
    /\ TypeOK
    /\ WindowSlotStructure
    /\ OwnerMetadataConsistent
    /\ AccountingExact
    /\ HedgeBudgetRespected
    /\ PermanentPeersNeverRotated

SafetyFull ==
    /\ SafetyCore
    /\ InFlightHasWireOwner
    /\ ReceivedOwnerConsistent

\* Tight finite domain generators for INIT IndInv (exact same state set as SafetyFull/SafetyCore,
\* avoids enumerating invalid per-slot tuples before OwnerMetadataConsistent filters them).
ValidSlotStates(t) ==
    {ss \in [Heights -> SlotStates] :
        \A h \in Heights :
            IF h \in (t + 1)..Min(H_MAX, t + WINDOW)
            THEN ss[h] \in {"NEEDED", "IN_FLIGHT", "RECEIVED", "STORED"}
            ELSE ss[h] = "EMPTY"}

ValidOwnerMapForSlot(st, act) ==
    IF st \in {"EMPTY", "NEEDED", "STORED"}
    THEN {[p \in Peers |-> "NONE"]}
    ELSE IF st = "IN_FLIGHT" /\ FixReceivePoolFallback
    THEN {m \in [Peers -> {"NONE", "WIRE_PRIM", "WIRE_HEDGE"}] :
              (\A p \in Peers : m[p] # "NONE" => p \in act) /\
              Cardinality({p \in Peers : m[p] # "NONE"}) \in {1, 2}}
    ELSE IF st = "RECEIVED" /\ FixReceivePoolFallback
    THEN {m \in [Peers -> OwnerStates] :
              (\A p \in Peers : m[p] # "NONE" => p \in act) /\
              Cardinality({p \in Peers : m[p] # "NONE"}) \in {1, 2} /\
              (\E p \in Peers : m[p] \in {"POOL_PRIM", "POOL_HEDGE"})}
    ELSE {m \in [Peers -> OwnerStates] :
              (\A p \in Peers : m[p] # "NONE" => p \in act) /\
              Cardinality({p \in Peers : m[p] # "NONE"}) <= 2 /\
              (st = "IN_FLIGHT" => Cardinality({p \in Peers : m[p] # "NONE"}) >= 1)}

ValidPrimaryForSlot(st, om) ==
    LET owners == {p \in Peers : om[p] # "NONE"}
    IN IF owners = {} THEN {NONE} ELSE owners

ValidReceivedForSlot(st, om, act) ==
    IF st # "RECEIVED" THEN {NONE}
    ELSE IF FixReceivePoolFallback THEN {p \in Peers : om[p] \in {"POOL_PRIM", "POOL_HEDGE"}}
    ELSE act

\* Inductive invariant (identical state set to SafetyFull / SafetyCore, ordered
\* so TLC binds derived wire counters and per-slot domains directly).
IndInv ==
    /\ tip \in 0..H_MAX
    /\ active_peers \in SUBSET Peers
    /\ stalling \in SUBSET active_peers
    /\ draining \in {S \in SUBSET (active_peers \cap TempPeers) : Cardinality(S) <= 1}
    /\ slot_state \in ValidSlotStates(tip)
    /\ owner_state \in {os \in [Heights -> [Peers -> OwnerStates]] :
                           \A h \in Heights : os[h] \in ValidOwnerMapForSlot(slot_state[h], active_peers)}
    /\ owner_bytes \in {ob \in [Heights -> [Peers -> 0..MaxBlockSize]] :
                           \A h \in Heights, p \in Peers :
                               IF owner_state[h][p] = "NONE" THEN ob[h][p] = 0 ELSE ob[h][p] \in BLOCK_SIZES}
    /\ primary_owner \in {po \in [Heights -> Peers \cup {NONE}] :
                             \A h \in Heights : po[h] \in ValidPrimaryForSlot(slot_state[h], owner_state[h])}
    /\ received_from \in {rf \in [Heights -> Peers \cup {NONE}] :
                             \A h \in Heights : rf[h] \in ValidReceivedForSlot(slot_state[h], owner_state[h], active_peers)}
    /\ on_wire_blocks = [p \in Peers |-> IF p \in active_peers THEN ExpectedPeerWireBlocks(p) ELSE 0]
    /\ on_wire_bytes = [p \in Peers |-> IF p \in active_peers THEN ExpectedPeerWireBytes(p) ELSE 0]
    /\ global_inflight_bytes = ExpectedGlobalWireBytes
    /\ total_delivered_bytes \in 0..MAX_DELIVERED_CAP
    /\ total_hedged_bytes \in 0..HedgeAllowed(total_delivered_bytes)
    /\ rotated_peers \in SUBSET TempPeers
    /\ TypeOK
    /\ WindowSlotStructure
    /\ OwnerMetadataConsistent
    /\ AccountingExact
    /\ HedgeBudgetRespected
    /\ PermanentPeersNeverRotated
    /\ (FixReceivePoolFallback => (InFlightHasWireOwner /\ ReceivedOwnerConsistent))

-----------------------------------------------------------------------------
(* Temporal liveness property *)

EventualSync ==
    <>(tip = H_MAX)

=============================================================================
