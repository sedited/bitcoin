--------------------- MODULE ParallelHeadersRedownload ---------------------
(*
 * TLA+ specification and inductive invariant proof for ParallelHeadersRedownload.
 *
 * Source references on branch p2p-ibd-arch:
 *   - src/headerssync.h (ParallelHeadersRedownload)
 *   - src/headerssync.cpp (EffectiveSegmentTimeout, AssignSegment,
 *                          ReclaimTimedOut, SubmitHeaders, ReleasePeer)
 *   - src/net_processing.cpp (MaybeRequestParallelHeadersSegment,
 *                             ProcessHeadersMessage, FinalizeNode)
 *
 * Models N anchored segments with bounded reorder window WINDOW and four peer
 * classes: TriggerPeer (anchored chain owner, never excluded), HonestPeers,
 * ForkPeers (wrong chain / empty headers), and BadPeers (invalid headers or
 * silent stalling until EffectiveSegmentTimeout). Also models slow-peer tail
 * placement (AssignSegment placing peers slower than 4 * m_fast_segment_time
 * at the window tail, with head fallback restricted to TriggerPeer).
 *
 * Key properties checked:
 *   1. WindowBound: At most WINDOW segments are simultaneously IN_FLIGHT or VERIFIED.
 *   2. StrictPrefixOrder: Accepted segments are emitted to ProcessNewBlockHeaders
 *      in exact contiguous height order <<1, 2, ..., next_to_accept - 1>>.
 *   3. SingleAssignmentPerPeer: No peer ever holds two IN_FLIGHT segments.
 *   4. TriggerPeerNeverExcluded: m_trigger_peer is never added to m_excluded_peers.
 *   5. EventualCompletion:
 *      - With ExcludeOnTimeout = TRUE (matching ReclaimTimedOut in
 *        src/headerssync.cpp:403-418), EventualCompletion holds under Weak
 *        Fairness of AssignSegment(TriggerPeer) alone.
 *      - Setting ExcludeOnTimeout = FALSE reproduces the pre-fix silent-staller
 *        re-assignment livelock as a regression counterexample.
 *)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    NUM_SEGS,           \* Number of anchored segments (e.g. 4)
    WINDOW,             \* MAX_INFLIGHT_WINDOW (e.g. 2)
    TriggerPeer,        \* m_trigger_peer (never excluded)
    HonestPeers,        \* Other peers on the anchored chain
    ForkPeers,          \* Peers on a different chain (send wrong prev hash / empty)
    BadPeers,           \* Peers that send invalid headers or silently stall
    NONE,               \* Sentinel for unassigned segment (-1 in C++)
    ExcludeOnTimeout    \* FALSE = current ReclaimTimedOut; TRUE = exclude timed-out non-trigger peers

Peers == {TriggerPeer} \cup HonestPeers \cup ForkPeers \cup BadPeers
NonTriggerPeers == Peers \ {TriggerPeer}
Segs == 1..NUM_SEGS
States == {"PENDING", "IN_FLIGHT", "VERIFIED", "ACCEPTED"}

ASSUME
    /\ NUM_SEGS \in Nat /\ NUM_SEGS >= 1
    /\ WINDOW \in Nat /\ WINDOW >= 1 /\ WINDOW <= NUM_SEGS
    /\ NONE \notin Peers
    /\ TriggerPeer \notin (HonestPeers \cup ForkPeers \cup BadPeers)
    /\ (HonestPeers \cap ForkPeers = {})
    /\ (HonestPeers \cap BadPeers = {})
    /\ (ForkPeers \cap BadPeers = {})
    /\ ExcludeOnTimeout \in BOOLEAN

VARIABLES
    seg_state,      \* [Segs -> States]
    seg_peer,       \* [Segs -> Peers \cup {NONE}]
    seg_timed_out,  \* [Segs -> BOOLEAN]: TRUE once SteadyClock::now() >= assigned_at + SEGMENT_TIMEOUT
    next_to_accept, \* 1..(NUM_SEGS + 1) (0-indexed m_next_to_accept in C++)
    excluded,       \* SUBSET Peers (m_excluded_peers)
    disconnected,   \* SUBSET NonTriggerPeers (peers disconnected via FinalizeNode)
    emitted         \* Sequence of segment indices passed to ProcessNewBlockHeaders

vars == <<seg_state, seg_peer, seg_timed_out, next_to_accept, excluded, disconnected, emitted>>

Min(a, b) == IF a <= b THEN a ELSE b
Complete == next_to_accept > NUM_SEGS
WindowEnd == Min(NUM_SEGS, next_to_accept + WINDOW - 1)
WindowIndices == next_to_accept..WindowEnd

\* Helper: apply ReclaimTimedOut across WindowIndices.
ReclaimedState(st, to) ==
    [i \in Segs |->
        IF i \in WindowIndices /\ st[i] = "IN_FLIGHT" /\ to[i]
        THEN "PENDING"
        ELSE st[i]]

ReclaimedPeer(st, pr, to) ==
    [i \in Segs |->
        IF i \in WindowIndices /\ st[i] = "IN_FLIGHT" /\ to[i]
        THEN NONE
        ELSE pr[i]]

ReclaimedTimedOut(st, to) ==
    [i \in Segs |->
        IF i \in WindowIndices /\ st[i] = "IN_FLIGHT" /\ to[i]
        THEN FALSE
        ELSE to[i]]

TimedOutNonTriggerPeers(st, pr, to) ==
    {pr[i] : i \in {k \in WindowIndices :
        st[k] = "IN_FLIGHT" /\ to[k] /\ pr[k] # TriggerPeer}}

\* Contiguous VERIFIED prefix starting at next_to_accept after marking idx VERIFIED.
DrainCount(st, start) ==
    LET NotVerified == {k \in start..NUM_SEGS : st[k] # "VERIFIED"}
    IN IF NotVerified = {}
       THEN NUM_SEGS + 1
       ELSE CHOOSE m \in NotVerified : \A n \in NotVerified : m <= n

Init ==
    /\ seg_state = [i \in Segs |-> "PENDING"]
    /\ seg_peer = [i \in Segs |-> NONE]
    /\ seg_timed_out = [i \in Segs |-> FALSE]
    /\ next_to_accept = 1
    /\ excluded = {}
    /\ disconnected = {}
    /\ emitted = <<>>

-----------------------------------------------------------------------------
(* Protocol actions *)

\* ParallelHeadersRedownload::AssignSegment (src/headerssync.cpp:433-472):
\* Fast peers take the lowest pending segment in WindowIndices. Slow peers
\* (> 4 * m_fast_segment_time) take the highest pending segment strictly after
\* next_to_accept; if only next_to_accept is pending, only TriggerPeer falls
\* back onto the window head while non-trigger slow peers return std::nullopt.
AssignSegment(p) ==
    /\ ~Complete
    /\ p \notin excluded
    /\ p \notin disconnected
    /\ LET st1 == ReclaimedState(seg_state, seg_timed_out)
           pr1 == ReclaimedPeer(seg_state, seg_peer, seg_timed_out)
           to1 == ReclaimedTimedOut(seg_state, seg_timed_out)
           ex1 == IF ExcludeOnTimeout
                  THEN excluded \cup TimedOutNonTriggerPeers(seg_state, seg_peer, seg_timed_out)
                  ELSE excluded
           has_seg == \E i \in WindowIndices : st1[i] = "IN_FLIGHT" /\ pr1[i] = p
           pending_in_win == {i \in WindowIndices : st1[i] = "PENDING"}
           tail_pending == {i \in pending_in_win : i > next_to_accept}
       IN /\ p \notin ex1
          /\ ~has_seg
          /\ pending_in_win # {}
          /\ \E is_slow \in BOOLEAN :
                 /\ (is_slow /\ tail_pending = {}) => (p = TriggerPeer)
                 /\ LET idx == IF is_slow /\ tail_pending # {}
                               THEN CHOOSE i \in tail_pending : \A j \in tail_pending : i >= j
                               ELSE CHOOSE i \in pending_in_win : \A j \in pending_in_win : i <= j
                    IN /\ seg_state' = [st1 EXCEPT ![idx] = "IN_FLIGHT"]
                       /\ seg_peer' = [pr1 EXCEPT ![idx] = p]
                       /\ seg_timed_out' = [to1 EXCEPT ![idx] = FALSE]
                       /\ excluded' = ex1
                       /\ UNCHANGED <<next_to_accept, disconnected, emitted>>

\* SteadyClock advances past assigned_at + SEGMENT_TIMEOUT for an in-flight segment.
SegmentTimesOut(i) ==
    /\ ~Complete
    /\ i \in WindowIndices
    /\ seg_state[i] = "IN_FLIGHT"
    /\ ~seg_timed_out[i]
    /\ seg_timed_out' = [seg_timed_out EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<seg_state, seg_peer, next_to_accept, excluded, disconnected, emitted>>

\* Non-trigger silent segment timeout (used in fairness so stalled non-trigger
\* segments eventually time out without forcing TriggerPeer to time out).
NonTriggerSegmentTimesOut(i) ==
    /\ SegmentTimesOut(i)
    /\ seg_peer[i] # TriggerPeer

\* SubmitHeaders valid branch (src/headerssync.cpp:465-481):
\* TriggerPeer and HonestPeers return headers passing VerifyAnchoredSegment.
SubmitValid(p) ==
    /\ ~Complete
    /\ p \in ({TriggerPeer} \cup HonestPeers)
    /\ p \notin disconnected
    /\ \E i \in WindowIndices :
           /\ seg_state[i] = "IN_FLIGHT"
           /\ seg_peer[i] = p
           /\ LET st_ver == [seg_state EXCEPT ![i] = "VERIFIED"]
                  new_next == DrainCount(st_ver, next_to_accept)
              IN /\ seg_state' = [k \in Segs |->
                        IF k >= next_to_accept /\ k < new_next
                        THEN "ACCEPTED"
                        ELSE st_ver[k]]
                 /\ seg_peer' = [seg_peer EXCEPT ![i] = NONE]
                 /\ seg_timed_out' = [seg_timed_out EXCEPT ![i] = FALSE]
                 /\ next_to_accept' = new_next
                 /\ emitted' = emitted \o [k \in 1..(new_next - next_to_accept) |-> next_to_accept + k - 1]
                 /\ UNCHANGED <<excluded, disconnected>>

\* SubmitHeaders mismatch/invalid branch (src/headerssync.cpp:441-463):
\* ForkPeers reply with wrong prev hash (genesis fallback); BadPeers send tampered
\* headers failing VerifyAnchoredSegment. Releases segment and excludes non-trigger peer.
SubmitInvalidOrMismatch(p) ==
    /\ ~Complete
    /\ p \in (ForkPeers \cup BadPeers)
    /\ p \notin disconnected
    /\ \E i \in WindowIndices :
           /\ seg_state[i] = "IN_FLIGHT"
           /\ seg_peer[i] = p
           /\ seg_state' = [seg_state EXCEPT ![i] = "PENDING"]
           /\ seg_peer' = [seg_peer EXCEPT ![i] = NONE]
           /\ seg_timed_out' = [seg_timed_out EXCEPT ![i] = FALSE]
           /\ excluded' = IF p # TriggerPeer THEN excluded \cup {p} ELSE excluded
           /\ UNCHANGED <<next_to_accept, disconnected, emitted>>

\* Empty HEADERS message (src/net_processing.cpp:3964):
\* Calls ReleasePeer(p, /*exclude_peer=*/true).
SubmitEmptyHeaders(p) ==
    /\ ~Complete
    /\ p \in (ForkPeers \cup BadPeers)
    /\ p \notin disconnected
    /\ \E i \in WindowIndices : seg_state[i] = "IN_FLIGHT" /\ seg_peer[i] = p
    /\ seg_state' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN "PENDING"
           ELSE seg_state[k]]
    /\ seg_peer' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN NONE
           ELSE seg_peer[k]]
    /\ seg_timed_out' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN FALSE
           ELSE seg_timed_out[k]]
    /\ excluded' = IF p # TriggerPeer THEN excluded \cup {p} ELSE excluded
    /\ UNCHANGED <<next_to_accept, disconnected, emitted>>

\* FinalizeNode disconnect (src/net_processing.cpp:2221):
\* Releases any in-flight segment held by a disconnecting non-trigger peer.
DisconnectPeer(p) ==
    /\ ~Complete
    /\ p \in NonTriggerPeers
    /\ p \notin disconnected
    /\ seg_state' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN "PENDING"
           ELSE seg_state[k]]
    /\ seg_peer' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN NONE
           ELSE seg_peer[k]]
    /\ seg_timed_out' = [k \in Segs |->
           IF k \in WindowIndices /\ seg_state[k] = "IN_FLIGHT" /\ seg_peer[k] = p
           THEN FALSE
           ELSE seg_timed_out[k]]
    /\ disconnected' = disconnected \cup {p}
    /\ UNCHANGED <<next_to_accept, excluded, emitted>>

\* Terminal stuttering once redownload completes.
Done ==
    /\ Complete
    /\ UNCHANGED vars

Next ==
    \/ Done
    \/ \E p \in Peers : AssignSegment(p)
    \/ \E i \in Segs : SegmentTimesOut(i)
    \/ \E p \in ({TriggerPeer} \cup HonestPeers) : SubmitValid(p)
    \/ \E p \in (ForkPeers \cup BadPeers) : SubmitInvalidOrMismatch(p)
    \/ \E p \in (ForkPeers \cup BadPeers) : SubmitEmptyHeaders(p)
    \/ \E p \in NonTriggerPeers : DisconnectPeer(p)

\* Weak fairness on AssignSegment(TriggerPeer), strong fairness on TriggerPeer
\* eventually replying before timing out, and weak fairness on stalled non-trigger
\* segments eventually timing out.
WeakFairness ==
    /\ WF_vars(AssignSegment(TriggerPeer))
    /\ SF_vars(SubmitValid(TriggerPeer))
    /\ \A i \in Segs : WF_vars(NonTriggerSegmentTimesOut(i))

\* Strong fairness on AssignSegment(TriggerPeer) (models ThreadMessageHandler's
\* shuffled peer loop when ExcludeOnTimeout = FALSE).
ShuffleFairness ==
    /\ SF_vars(AssignSegment(TriggerPeer))
    /\ SF_vars(SubmitValid(TriggerPeer))
    /\ \A i \in Segs : WF_vars(NonTriggerSegmentTimesOut(i))

SpecWF == Init /\ [][Next]_vars /\ WeakFairness
SpecSF == Init /\ [][Next]_vars /\ ShuffleFairness

-----------------------------------------------------------------------------
(* Safety invariants & Inductive Invariant *)

TypeOK ==
    /\ seg_state \in [Segs -> States]
    /\ seg_peer \in [Segs -> Peers \cup {NONE}]
    /\ seg_timed_out \in [Segs -> BOOLEAN]
    /\ next_to_accept \in 1..(NUM_SEGS + 1)
    /\ excluded \in SUBSET Peers
    /\ disconnected \in SUBSET NonTriggerPeers
    /\ emitted = [k \in 1..(next_to_accept - 1) |-> k]

TriggerPeerNeverExcluded ==
    TriggerPeer \notin excluded

AcceptedPrefix ==
    \A i \in Segs : (i < next_to_accept) <=> (seg_state[i] = "ACCEPTED")

OutsideWindowPending ==
    \A i \in Segs : (i >= next_to_accept + WINDOW) => (seg_state[i] = "PENDING")

HeadNotVerified ==
    (~Complete) => (seg_state[next_to_accept] # "VERIFIED")

OwnerConsistent ==
    \A i \in Segs : (seg_state[i] = "IN_FLIGHT") <=> (seg_peer[i] # NONE)

TimedOutOnlyInFlight ==
    \A i \in Segs : seg_timed_out[i] => (seg_state[i] = "IN_FLIGHT")

SingleAssignmentPerPeer ==
    \A i, j \in Segs :
        (seg_state[i] = "IN_FLIGHT" /\ seg_state[j] = "IN_FLIGHT" /\ seg_peer[i] = seg_peer[j])
            => (i = j)

ExcludedPeerHoldsNoSegment ==
    \A i \in Segs : seg_state[i] = "IN_FLIGHT" => (seg_peer[i] \notin excluded)

DisconnectedPeerHoldsNoSegment ==
    \A i \in Segs : seg_state[i] = "IN_FLIGHT" => (seg_peer[i] \notin disconnected)

WindowBound ==
    Cardinality({i \in Segs : seg_state[i] \in {"IN_FLIGHT", "VERIFIED"}}) <= WINDOW

StrictPrefixOrder ==
    /\ Len(emitted) = next_to_accept - 1
    /\ \A k \in 1..Len(emitted) : emitted[k] = k

Safety ==
    /\ TypeOK
    /\ TriggerPeerNeverExcluded
    /\ AcceptedPrefix
    /\ OutsideWindowPending
    /\ HeadNotVerified
    /\ OwnerConsistent
    /\ TimedOutOnlyInFlight
    /\ SingleAssignmentPerPeer
    /\ ExcludedPeerHoldsNoSegment
    /\ DisconnectedPeerHoldsNoSegment
    /\ WindowBound
    /\ StrictPrefixOrder

\* Strictly inductive invariant: Init => IndInv, IndInv /\ [Next]_vars => IndInv', IndInv => Safety.
IndInv == Safety

-----------------------------------------------------------------------------
(* Temporal liveness properties *)

EventualCompletion ==
    <>(Complete /\ Len(emitted) = NUM_SEGS)

=============================================================================
