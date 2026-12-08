------------------------- MODULE AsyncBlockServing -------------------------
(*
 * TLA+ specification and inductive invariant proof for asynchronous witness
 * block serving on BlockManager::RunBlockIO.
 *
 * Source references on branch p2p-ibd-arch-v2:
 *   - src/net_processing.cpp:
 *       AsyncBlockSendPeerByteLimit / AsyncBlockSendGlobalByteLimit
 *       HasPendingBlockSends
 *       DrainReadyBlockSends
 *       TryDispatchAsyncWitnessBlock
 *       ProcessGetData
 *       ProcessMessages
 *       FinalizeNode
 *       FinishBlockTasks
 *
 * Key properties checked:
 *   1. StrictFifoWireOrder: For every peer, responses emitted onto the wire
 *      form an exact contiguous prefix <<1, 2, ..., k>> of the peer's incoming
 *      request stream (mixing async witness blocks, global-cap sync fallbacks,
 *      pruned read failures, and sync barriers), despite out-of-order disk I/O
 *      completion and map erasure/re-creation when queues drain.
 *   2. BoundedConcurrency: active worker I/O satisfies global_inflight <= MAX_TOTAL
 *      and peer_inflight[p] <= MAX_PER_PEER, decoupled from ready-byte buffering.
 *   3. ReadyBytesAccountingExact & BoundedReadyBytes: incremental per-peer and
 *      global ready_bytes always equal exact sums over buffered ready items across
 *      out-of-order WorkerComplete, DrainReadyBlock, FinalizeNode (with workers
 *      still in flight), and FinishBlockTasks, and obey the inductive byte bound.
 *   4. InflightAccountingExact: global_inflight equals the exact count of live
 *      worker tasks across all peers (including finalized peers).
 *   5. NoStaleSeqCollision: Whenever a non-finalized peer's map entry is absent,
 *      zero worker tasks exist for that peer.
 *   6. NoSendAfterDisconnect: Once fDisconnect is set, wire_sent[p] never grows.
 *   7. Liveness & NoCrossPeerStarvation:
 *      - CleanShutdownDrain, WorkersAlwaysFinish, NoIndefiniteBlockWait.
 *      - With AllowGlobalFallback = TRUE (matching TryDispatchAsyncWitnessBlock
 *        returning NOT_APPLICABLE when global_ready_bytes >= global_byte_limit),
 *        a permanently paused peer pinning the global ready-byte cap cannot
 *        starve a healthy peer. Setting AllowGlobalFallback = FALSE reproduces
 *        the pre-fix cross-peer starvation counterexample.
 *)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Peers,                  \* Set of peers (e.g. {p1, p2})
    MAX_PER_PEER,           \* MAX_BLOCK_SEND_IO_PER_PEER (e.g. 2)
    MAX_TOTAL,              \* MAX_BLOCK_SEND_IO_TOTAL (e.g. 3)
    BLOCK_SIZES,            \* Allowed accounted block sizes (e.g. {1, 2})
    MAX_PEER_READY_BYTES,   \* AsyncBlockSendPeerByteLimit() (e.g. 2)
    MAX_GLOBAL_READY_BYTES, \* AsyncBlockSendGlobalByteLimit() (e.g. 3)
    MAX_REQS,               \* Max requests per peer in bounded trace (e.g. 3)
    AllowGlobalFallback     \* TRUE = fall back to sync on global ready cap; FALSE = AT_CAPACITY

ASSUME
    /\ IsFiniteSet(Peers) /\ Peers # {}
    /\ MAX_PER_PEER \in Nat /\ MAX_PER_PEER >= 1
    /\ MAX_TOTAL \in Nat /\ MAX_TOTAL >= 1
    /\ BLOCK_SIZES \subseteq (1..4) /\ BLOCK_SIZES # {}
    /\ MAX_PEER_READY_BYTES \in Nat /\ MAX_PEER_READY_BYTES >= 1
    /\ MAX_GLOBAL_READY_BYTES \in Nat /\ MAX_GLOBAL_READY_BYTES >= 1
    /\ MAX_REQS \in Nat /\ MAX_REQS >= 1
    /\ AllowGlobalFallback \in BOOLEAN

ReqKinds == {"ASYNC_OK", "ASYNC_FAIL", "SYNC_BARRIER"}

MaxBlockSize == CHOOSE m \in BLOCK_SIZES : \A x \in BLOCK_SIZES : x <= m
MaxPeerReadyBound == (MAX_PEER_READY_BYTES - 1) + MAX_PER_PEER * MaxBlockSize
MaxGlobalReadyBound == (MAX_GLOBAL_READY_BYTES - 1) + MAX_TOTAL * MaxBlockSize

RECURSIVE SumOverSet(_, _)
SumOverSet(S, f) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumOverSet(S \ {x}, f)

RECURSIVE SumReadyBytes(_)
SumReadyBytes(R) ==
    IF R = {} THEN 0
    ELSE LET r == CHOOSE x \in R : TRUE
         IN r.sz + SumReadyBytes(R \ {r})

VARIABLES
    next_req_id,        \* [Peers -> 1..(MAX_REQS + 1)]
    req_q,              \* [Peers -> Seq([id: 1..MAX_REQS, kind: ReqKinds])]
    active_maps,        \* SUBSET Peers: keys currently present in m_peer_block_sends
    next_submit_seq,    \* [Peers -> 0..MAX_REQS]
    next_emit_seq,      \* [Peers -> 0..MAX_REQS]
    peer_inflight,      \* [Peers -> 0..MAX_PER_PEER]
    peer_ready,         \* [Peers -> SUBSET [seq: 0..(MAX_REQS-1), id: 1..MAX_REQS, ok: BOOLEAN, sz: BLOCK_SIZES]]
    peer_ready_bytes,   \* [Peers -> Nat]: incrementally maintained queue.ready_bytes
    worker_tasks,       \* [Peers -> SUBSET [seq: 0..(MAX_REQS-1), id: 1..MAX_REQS, ok: BOOLEAN]]
    global_inflight,    \* Nat (m_block_send_inflight)
    global_ready_bytes, \* Nat (m_block_send_ready_bytes)
    stopping,           \* BOOLEAN (m_block_send_stopping)
    shutdown_done,      \* BOOLEAN (FinishBlockTasks returned)
    pause_send,         \* [Peers -> BOOLEAN] (fPauseSend)
    disconnected,       \* [Peers -> BOOLEAN] (fDisconnect)
    finalized,          \* [Peers -> BOOLEAN] (FinalizeNode ran)
    wire_sent,          \* [Peers -> Seq(1..MAX_REQS)]: request IDs pushed on wire
    wire_at_disc        \* [Peers -> 0..MAX_REQS]: Len(wire_sent[p]) snapshot when disconnected[p] became TRUE

vars == <<next_req_id, req_q, active_maps, next_submit_seq, next_emit_seq,
          peer_inflight, peer_ready, peer_ready_bytes, worker_tasks,
          global_inflight, global_ready_bytes, stopping, shutdown_done,
          pause_send, disconnected, finalized, wire_sent, wire_at_disc>>

HasPendingBlockSends(p) ==
    p \in active_maps /\ (peer_inflight[p] > 0 \/ peer_ready[p] # {})

ReadySeqs(p) == {r.seq : r \in peer_ready[p]}
TaskSeqs(p)  == {t.seq : t \in worker_tasks[p]}

ExpectedPeerReadyBytes(p) == SumReadyBytes(peer_ready[p])
ExpectedGlobalReadyBytes ==
    SumOverSet(active_maps, [p \in Peers |-> ExpectedPeerReadyBytes(p)])

Init ==
    /\ next_req_id = [p \in Peers |-> 1]
    /\ req_q = [p \in Peers |-> <<>>]
    /\ active_maps = {}
    /\ next_submit_seq = [p \in Peers |-> 0]
    /\ next_emit_seq = [p \in Peers |-> 0]
    /\ peer_inflight = [p \in Peers |-> 0]
    /\ peer_ready = [p \in Peers |-> {}]
    /\ peer_ready_bytes = [p \in Peers |-> 0]
    /\ worker_tasks = [p \in Peers |-> {}]
    /\ global_inflight = 0
    /\ global_ready_bytes = 0
    /\ stopping = FALSE
    /\ shutdown_done = FALSE
    /\ pause_send = [p \in Peers |-> FALSE]
    /\ disconnected = [p \in Peers |-> FALSE]
    /\ finalized = [p \in Peers |-> FALSE]
    /\ wire_sent = [p \in Peers |-> <<>>]
    /\ wire_at_disc = [p \in Peers |-> 0]

-----------------------------------------------------------------------------
(* Protocol actions *)

\* Peer enqueues a request (GETDATA item or trailing PING) into its stream.
EnqueueReq(p, kind) ==
    /\ ~stopping
    /\ ~disconnected[p]
    /\ next_req_id[p] <= MAX_REQS
    /\ kind \in ReqKinds
    /\ req_q' = [req_q EXCEPT ![p] = Append(@, [id |-> next_req_id[p], kind |-> kind])]
    /\ next_req_id' = [next_req_id EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<active_maps, next_submit_seq, next_emit_seq, peer_inflight,
                   peer_ready, peer_ready_bytes, worker_tasks, global_inflight,
                   global_ready_bytes, stopping, shutdown_done, pause_send,
                   disconnected, finalized, wire_sent, wire_at_disc>>

\* TryDispatchAsyncWitnessBlock (src/net_processing.cpp):
\* Dispatches the head MSG_WITNESS_BLOCK request to RunBlockIO under separate
\* active-I/O concurrency caps and per-peer/global ready-byte caps.
DispatchAsyncBlock(p) ==
    /\ ~stopping
    /\ ~disconnected[p]
    /\ ~pause_send[p]
    /\ req_q[p] # <<>>
    /\ Head(req_q[p]).kind \in {"ASYNC_OK", "ASYNC_FAIL"}
    /\ global_inflight < MAX_TOTAL
    /\ global_ready_bytes < MAX_GLOBAL_READY_BYTES
    /\ LET cur_in == IF p \in active_maps THEN peer_inflight[p] ELSE 0
           cur_rb == IF p \in active_maps THEN peer_ready_bytes[p] ELSE 0
           seq == IF p \in active_maps THEN next_submit_seq[p] ELSE 0
           req == Head(req_q[p])
           ok_val == (req.kind = "ASYNC_OK")
           task == [seq |-> seq, id |-> req.id, ok |-> ok_val]
       IN /\ cur_in < MAX_PER_PEER
          /\ cur_rb < MAX_PEER_READY_BYTES
          /\ req_q' = [req_q EXCEPT ![p] = Tail(@)]
          /\ active_maps' = active_maps \cup {p}
          /\ next_submit_seq' = [next_submit_seq EXCEPT ![p] = seq + 1]
          /\ next_emit_seq' = [next_emit_seq EXCEPT ![p] = IF p \in active_maps THEN @ ELSE 0]
          /\ peer_inflight' = [peer_inflight EXCEPT ![p] = cur_in + 1]
          /\ worker_tasks' = [worker_tasks EXCEPT ![p] = @ \cup {task}]
          /\ global_inflight' = global_inflight + 1
          /\ UNCHANGED <<next_req_id, peer_ready, peer_ready_bytes,
                         global_ready_bytes, stopping, shutdown_done,
                         pause_send, disconnected, finalized, wire_sent,
                         wire_at_disc>>

\* Synchronous fallback in ProcessGetData when other paused peers fill the
\* shared global ready-byte budget (TryDispatchAsyncWitnessBlock returns
\* NOT_APPLICABLE, so once p's own pending async reads drain, p serves the
\* block synchronously via ProcessGetBlockData while preserving strict FIFO).
FallbackSyncBlock(p) ==
    /\ AllowGlobalFallback
    /\ ~stopping
    /\ ~disconnected[p]
    /\ ~pause_send[p]
    /\ ~HasPendingBlockSends(p)
    /\ global_ready_bytes >= MAX_GLOBAL_READY_BYTES
    /\ req_q[p] # <<>>
    /\ Head(req_q[p]).kind \in {"ASYNC_OK", "ASYNC_FAIL"}
    /\ LET req == Head(req_q[p])
       IN /\ req_q' = [req_q EXCEPT ![p] = Tail(@)]
          /\ IF req.kind = "ASYNC_OK"
             THEN /\ wire_sent' = [wire_sent EXCEPT ![p] = Append(@, req.id)]
                  /\ UNCHANGED <<disconnected, wire_at_disc>>
             ELSE /\ disconnected' = [disconnected EXCEPT ![p] = TRUE]
                  /\ wire_at_disc' = [wire_at_disc EXCEPT ![p] = Len(wire_sent[p])]
                  /\ UNCHANGED wire_sent
          /\ UNCHANGED <<next_req_id, active_maps, next_submit_seq, next_emit_seq,
                         peer_inflight, peer_ready, peer_ready_bytes,
                         worker_tasks, global_inflight, global_ready_bytes,
                         stopping, shutdown_done, pause_send, finalized>>

\* Worker thread on BlockManager::RunBlockIO completes ANY task out of order,
\* discovering its accounted_bytes (modeled as sz \in BLOCK_SIZES) on read.
WorkerComplete(p) ==
    /\ \E task \in worker_tasks[p], sz \in BLOCK_SIZES :
           /\ worker_tasks' = [worker_tasks EXCEPT ![p] = @ \ {task}]
           /\ IF p \in active_maps
              THEN LET res == [seq |-> task.seq, id |-> task.id, ok |-> task.ok, sz |-> sz]
                   IN /\ peer_ready' = [peer_ready EXCEPT ![p] = @ \cup {res}]
                      /\ peer_ready_bytes' = [peer_ready_bytes EXCEPT ![p] = @ + sz]
                      /\ global_ready_bytes' = global_ready_bytes + sz
                      /\ peer_inflight' = [peer_inflight EXCEPT ![p] = IF @ > 0 THEN @ - 1 ELSE 0]
              ELSE UNCHANGED <<peer_ready, peer_ready_bytes, global_ready_bytes, peer_inflight>>
           /\ global_inflight' = global_inflight - 1
           /\ UNCHANGED <<next_req_id, req_q, active_maps, next_submit_seq,
                          next_emit_seq, stopping, shutdown_done, pause_send,
                          disconnected, finalized, wire_sent, wire_at_disc>>

\* DrainReadyBlockSends: emits the next contiguous sequence number when ready
\* and neither paused nor disconnected; decrements peer & global ready_bytes
\* and erases peer from m_peer_block_sends when fully drained.
DrainReadyBlock(p) ==
    /\ ~stopping
    /\ ~pause_send[p]
    /\ ~disconnected[p]
    /\ p \in active_maps
    /\ \E res \in peer_ready[p] :
           /\ res.seq = next_emit_seq[p]
           /\ LET rem_ready == peer_ready[p] \ {res}
                  drain_empty == (peer_inflight[p] = 0 /\ rem_ready = {})
              IN /\ IF drain_empty
                    THEN /\ active_maps' = active_maps \ {p}
                         /\ next_submit_seq' = [next_submit_seq EXCEPT ![p] = 0]
                         /\ next_emit_seq' = [next_emit_seq EXCEPT ![p] = 0]
                         /\ peer_ready' = [peer_ready EXCEPT ![p] = {}]
                         /\ peer_ready_bytes' = [peer_ready_bytes EXCEPT ![p] = 0]
                    ELSE /\ UNCHANGED <<active_maps, next_submit_seq>>
                         /\ next_emit_seq' = [next_emit_seq EXCEPT ![p] = @ + 1]
                         /\ peer_ready' = [peer_ready EXCEPT ![p] = rem_ready]
                         /\ peer_ready_bytes' = [peer_ready_bytes EXCEPT ![p] = @ - res.sz]
                 /\ global_ready_bytes' = global_ready_bytes - res.sz
                 /\ IF res.ok
                    THEN /\ wire_sent' = [wire_sent EXCEPT ![p] = Append(@, res.id)]
                         /\ UNCHANGED <<disconnected, wire_at_disc>>
                    ELSE /\ disconnected' = [disconnected EXCEPT ![p] = TRUE]
                         /\ wire_at_disc' = [wire_at_disc EXCEPT ![p] = Len(wire_sent[p])]
                         /\ UNCHANGED wire_sent
                 /\ UNCHANGED <<next_req_id, req_q, peer_inflight, worker_tasks,
                                global_inflight, stopping, shutdown_done,
                                pause_send, finalized>>

\* Synchronous response in ProcessGetData (TX / cached block) or ProcessMessages
\* (PING -> PONG): strictly blocked while HasPendingBlockSends(p) is TRUE.
ProcessSyncItem(p) ==
    /\ ~stopping
    /\ ~disconnected[p]
    /\ ~pause_send[p]
    /\ ~HasPendingBlockSends(p)
    /\ req_q[p] # <<>>
    /\ Head(req_q[p]).kind = "SYNC_BARRIER"
    /\ LET req == Head(req_q[p])
       IN /\ req_q' = [req_q EXCEPT ![p] = Tail(@)]
          /\ wire_sent' = [wire_sent EXCEPT ![p] = Append(@, req.id)]
          /\ UNCHANGED <<next_req_id, active_maps, next_submit_seq, next_emit_seq,
                         peer_inflight, peer_ready, peer_ready_bytes,
                         worker_tasks, global_inflight, global_ready_bytes,
                         stopping, shutdown_done, pause_send, disconnected,
                         finalized, wire_at_disc>>

\* Backpressure on outbound send buffer (fPauseSend).
SetPauseSend(p, val) ==
    /\ ~stopping
    /\ ~disconnected[p]
    /\ pause_send[p] # val
    /\ pause_send' = [pause_send EXCEPT ![p] = val]
    /\ UNCHANGED <<next_req_id, req_q, active_maps, next_submit_seq, next_emit_seq,
                   peer_inflight, peer_ready, peer_ready_bytes, worker_tasks,
                   global_inflight, global_ready_bytes, stopping, shutdown_done,
                   disconnected, finalized, wire_sent, wire_at_disc>>

\* External peer disconnect (sets fDisconnect = true).
DisconnectPeer(p) ==
    /\ ~stopping
    /\ ~disconnected[p]
    /\ disconnected' = [disconnected EXCEPT ![p] = TRUE]
    /\ wire_at_disc' = [wire_at_disc EXCEPT ![p] = Len(wire_sent[p])]
    /\ UNCHANGED <<next_req_id, req_q, active_maps, next_submit_seq, next_emit_seq,
                   peer_inflight, peer_ready, peer_ready_bytes, worker_tasks,
                   global_inflight, global_ready_bytes, stopping, shutdown_done,
                   pause_send, finalized, wire_sent>>

\* FinalizeNode: erases nodeid from m_peer_block_sends and subtracts its
\* buffered ready_bytes from m_block_send_ready_bytes while in-flight worker
\* tasks continue draining global m_block_send_inflight.
FinalizeNode(p) ==
    /\ ~stopping
    /\ disconnected[p]
    /\ ~finalized[p]
    /\ finalized' = [finalized EXCEPT ![p] = TRUE]
    /\ active_maps' = active_maps \ {p}
    /\ next_submit_seq' = [next_submit_seq EXCEPT ![p] = 0]
    /\ next_emit_seq' = [next_emit_seq EXCEPT ![p] = 0]
    /\ peer_inflight' = [peer_inflight EXCEPT ![p] = 0]
    /\ peer_ready' = [peer_ready EXCEPT ![p] = {}]
    /\ peer_ready_bytes' = [peer_ready_bytes EXCEPT ![p] = 0]
    /\ global_ready_bytes' = global_ready_bytes - peer_ready_bytes[p]
    /\ UNCHANGED <<next_req_id, req_q, worker_tasks, global_inflight, stopping,
                   shutdown_done, pause_send, disconnected, wire_sent,
                   wire_at_disc>>

\* FinishBlockTasks phase 1: sets m_block_send_stopping = true.
StartShutdown ==
    /\ ~stopping
    /\ stopping' = TRUE
    /\ UNCHANGED <<next_req_id, req_q, active_maps, next_submit_seq, next_emit_seq,
                   peer_inflight, peer_ready, peer_ready_bytes, worker_tasks,
                   global_inflight, global_ready_bytes, shutdown_done,
                   pause_send, disconnected, finalized, wire_sent, wire_at_disc>>

\* FinishBlockTasks phase 2: waits for m_block_send_inflight == 0, clears maps & ready_bytes.
CompleteShutdown ==
    /\ stopping
    /\ ~shutdown_done
    /\ global_inflight = 0
    /\ shutdown_done' = TRUE
    /\ active_maps' = {}
    /\ next_submit_seq' = [p \in Peers |-> 0]
    /\ next_emit_seq' = [p \in Peers |-> 0]
    /\ peer_inflight' = [p \in Peers |-> 0]
    /\ peer_ready' = [p \in Peers |-> {}]
    /\ peer_ready_bytes' = [p \in Peers |-> 0]
    /\ global_ready_bytes' = 0
    /\ UNCHANGED <<next_req_id, req_q, worker_tasks, global_inflight, stopping,
                   pause_send, disconnected, finalized, wire_sent, wire_at_disc>>

Done ==
    /\ shutdown_done
    /\ UNCHANGED vars

Next ==
    \/ Done
    \/ \E p \in Peers, k \in ReqKinds : EnqueueReq(p, k)
    \/ \E p \in Peers : DispatchAsyncBlock(p)
    \/ \E p \in Peers : FallbackSyncBlock(p)
    \/ \E p \in Peers : WorkerComplete(p)
    \/ \E p \in Peers : DrainReadyBlock(p)
    \/ \E p \in Peers : ProcessSyncItem(p)
    \/ \E p \in Peers, v \in BOOLEAN : SetPauseSend(p, v)
    \/ \E p \in Peers : DisconnectPeer(p)
    \/ \E p \in Peers : FinalizeNode(p)
    \/ StartShutdown
    \/ CompleteShutdown

Fairness ==
    /\ WF_vars(CompleteShutdown)
    /\ \A p \in Peers :
           /\ WF_vars(WorkerComplete(p))
           /\ WF_vars(SetPauseSend(p, FALSE))
           /\ SF_vars(DrainReadyBlock(p))
           /\ SF_vars(DispatchAsyncBlock(p))
           /\ SF_vars(FallbackSyncBlock(p))
           /\ SF_vars(ProcessSyncItem(p))

Spec == Init /\ [][Next]_vars /\ Fairness

\* Adversarial paused-peer liveness model: one peer may stay paused forever
\* while pinning MAX_GLOBAL_READY_BYTES, and we verify another unpaused peer
\* still serves all of its queued requests without starvation.
FairnessAdversarialPause ==
    /\ WF_vars(CompleteShutdown)
    /\ \A p \in Peers :
           /\ WF_vars(WorkerComplete(p))
           /\ SF_vars(DrainReadyBlock(p))
           /\ SF_vars(DispatchAsyncBlock(p))
           /\ SF_vars(FallbackSyncBlock(p))
           /\ SF_vars(ProcessSyncItem(p))

SpecAdversarialPause == Init /\ [][Next]_vars /\ FairnessAdversarialPause

-----------------------------------------------------------------------------
(* Safety invariants & Inductive Invariant *)

TypeOK ==
    /\ next_req_id \in [Peers -> 1..(MAX_REQS + 1)]
    /\ active_maps \in SUBSET Peers
    /\ next_submit_seq \in [Peers -> 0..MAX_REQS]
    /\ next_emit_seq \in [Peers -> 0..MAX_REQS]
    /\ peer_inflight \in [Peers -> 0..MAX_PER_PEER]
    /\ peer_ready_bytes \in [Peers -> 0..MaxPeerReadyBound]
    /\ global_inflight \in 0..MAX_TOTAL
    /\ global_ready_bytes \in 0..MaxGlobalReadyBound
    /\ stopping \in BOOLEAN
    /\ shutdown_done \in BOOLEAN
    /\ pause_send \in [Peers -> BOOLEAN]
    /\ disconnected \in [Peers -> BOOLEAN]
    /\ finalized \in [Peers -> BOOLEAN]
    /\ wire_at_disc \in [Peers -> 0..MAX_REQS]
    /\ \A p \in Peers :
           /\ Len(req_q[p]) <= MAX_REQS
           /\ Len(wire_sent[p]) <= MAX_REQS

StrictFifoWireOrder ==
    \A p \in Peers :
        /\ Len(wire_sent[p]) <= next_req_id[p] - 1
        /\ \A i \in 1..Len(wire_sent[p]) : wire_sent[p][i] = i

BoundedConcurrency ==
    /\ global_inflight <= MAX_TOTAL
    /\ \A p \in Peers : peer_inflight[p] <= MAX_PER_PEER

BoundedReadyBytes ==
    /\ global_ready_bytes + global_inflight * MaxBlockSize <= MaxGlobalReadyBound
    /\ \A p \in Peers :
           peer_ready_bytes[p] + peer_inflight[p] * MaxBlockSize <= MaxPeerReadyBound

InflightAccountingExact ==
    /\ global_inflight = SumOverSet(Peers, [p \in Peers |-> Cardinality(worker_tasks[p])])
    /\ \A p \in Peers :
           IF p \in active_maps
           THEN peer_inflight[p] = Cardinality(worker_tasks[p])
           ELSE peer_inflight[p] = 0 /\ peer_ready[p] = {} /\
                next_submit_seq[p] = 0 /\ next_emit_seq[p] = 0

ReadyBytesAccountingExact ==
    /\ global_ready_bytes = ExpectedGlobalReadyBytes
    /\ \A p \in Peers :
           IF p \in active_maps
           THEN peer_ready_bytes[p] = ExpectedPeerReadyBytes(p)
           ELSE peer_ready_bytes[p] = 0

NoStaleSeqCollision ==
    \A p \in Peers :
        (p \notin active_maps /\ ~finalized[p] /\ ~shutdown_done) => (worker_tasks[p] = {})

QueueOrderConsistent ==
    \A p \in Peers :
        /\ finalized[p] => disconnected[p]
        /\ finalized[p] => p \notin active_maps
        /\ shutdown_done => (stopping /\ global_inflight = 0 /\ active_maps = {} /\ global_ready_bytes = 0)
        /\ (~disconnected[p] /\ ~shutdown_done) =>
               /\ LET k == Len(wire_sent[p])
                      m == IF p \in active_maps THEN next_submit_seq[p] - next_emit_seq[p] ELSE 0
                      qlen == Len(req_q[p])
                  IN /\ k + m + qlen = next_req_id[p] - 1
                     /\ \A i \in 1..qlen : req_q[p][i].id = k + m + i
                     /\ IF p \in active_maps
                        THEN /\ next_emit_seq[p] <= next_submit_seq[p]
                             /\ next_emit_seq[p] <= k
                             /\ TaskSeqs(p) \cap ReadySeqs(p) = {}
                             /\ TaskSeqs(p) \cup ReadySeqs(p) = next_emit_seq[p]..(next_submit_seq[p] - 1)
                             /\ \A t \in worker_tasks[p] :
                                    t.id = k + (t.seq - next_emit_seq[p]) + 1
                             /\ \A r \in peer_ready[p] :
                                    r.id = k + (r.seq - next_emit_seq[p]) + 1
                             /\ \A a, b \in worker_tasks[p] : a.seq = b.seq => a = b
                             /\ \A a, b \in peer_ready[p] : a.seq = b.seq => a = b
                             /\ (peer_inflight[p] > 0 \/ peer_ready[p] # {})
                        ELSE TRUE

NoSendAfterDisconnect ==
    \A p \in Peers :
        disconnected[p] => (Len(wire_sent[p]) = wire_at_disc[p])

Safety ==
    /\ TypeOK
    /\ StrictFifoWireOrder
    /\ BoundedConcurrency
    /\ BoundedReadyBytes
    /\ InflightAccountingExact
    /\ ReadyBytesAccountingExact
    /\ NoStaleSeqCollision
    /\ QueueOrderConsistent
    /\ NoSendAfterDisconnect

TaskRecords == [seq: 0..(MAX_REQS - 1), id: 1..MAX_REQS, ok: BOOLEAN]
ReadyRecords == [seq: 0..(MAX_REQS - 1), id: 1..MAX_REQS, ok: BOOLEAN, sz: BLOCK_SIZES]
ReqRecords == [id: 1..MAX_REQS, kind: ReqKinds]
SeqsUpTo(S, n) == UNION {[1..k -> S] : k \in 0..n}

RECURSIVE SubsetsUpTo(_, _)
SubsetsUpTo(S, k) ==
    IF k = 0 THEN {{}}
    ELSE LET prev == SubsetsUpTo(S, k - 1)
         IN prev \cup UNION {{A \cup {x} : x \in S} : A \in prev}

IndInv ==
    /\ stopping \in BOOLEAN
    /\ shutdown_done \in BOOLEAN
    /\ (shutdown_done => stopping)
    /\ next_req_id \in [Peers -> 1..(MAX_REQS + 1)]
    /\ disconnected \in [Peers -> BOOLEAN]
    /\ finalized \in [Peers -> BOOLEAN]
    /\ \A p \in Peers : finalized[p] => disconnected[p]
    /\ pause_send \in [Peers -> BOOLEAN]
    /\ active_maps \in SUBSET {p \in Peers : ~finalized[p] /\ ~shutdown_done}
    /\ next_submit_seq \in [Peers -> 0..MAX_REQS]
    /\ next_emit_seq \in [Peers -> 0..MAX_REQS]
    /\ wire_sent \in [Peers -> {[i \in 1..k |-> i] : k \in 0..MAX_REQS}]
    /\ \A p \in Peers :
           IF p \in active_maps
           THEN next_emit_seq[p] <= next_submit_seq[p] /\ (~disconnected[p] => next_emit_seq[p] <= Len(wire_sent[p]))
           ELSE next_submit_seq[p] = 0 /\ next_emit_seq[p] = 0
    /\ wire_at_disc \in [Peers -> 0..MAX_REQS]
    /\ NoSendAfterDisconnect
    /\ StrictFifoWireOrder
    /\ worker_tasks \in [Peers -> {S \in SubsetsUpTo(TaskRecords, MAX_PER_PEER) :
                                      \A a, b \in S : a.seq = b.seq => a = b}]
    /\ peer_ready \in [Peers -> {S \in SubsetsUpTo(ReadyRecords, MAX_REQS) :
                                    SumReadyBytes(S) <= MaxPeerReadyBound /\
                                    \A a, b \in S : a.seq = b.seq => a = b}]
    /\ \A p \in Peers :
           IF p \in active_maps
           THEN TaskSeqs(p) \cap ReadySeqs(p) = {}
           ELSE peer_ready[p] = {}
    /\ peer_inflight = [p \in Peers |-> IF p \in active_maps THEN Cardinality(worker_tasks[p]) ELSE 0]
    /\ peer_ready_bytes = [p \in Peers |-> IF p \in active_maps THEN ExpectedPeerReadyBytes(p) ELSE 0]
    /\ global_inflight = SumOverSet(Peers, [p \in Peers |-> Cardinality(worker_tasks[p])])
    /\ global_ready_bytes = ExpectedGlobalReadyBytes
    /\ BoundedConcurrency
    /\ BoundedReadyBytes
    /\ (shutdown_done => (global_inflight = 0 /\ global_ready_bytes = 0))
    /\ NoStaleSeqCollision
    /\ req_q \in [Peers -> SeqsUpTo(ReqRecords, MAX_REQS)]
    /\ QueueOrderConsistent
    /\ TypeOK
    /\ InflightAccountingExact
    /\ ReadyBytesAccountingExact

-----------------------------------------------------------------------------
(* Temporal liveness properties *)

CleanShutdownDrain ==
    [](stopping ~> (global_inflight = 0 /\ shutdown_done))

WorkersAlwaysFinish ==
    [](global_inflight > 0 ~> global_inflight = 0)

NoIndefiniteBlockWait ==
    \A p \in Peers :
        []((\E r \in peer_ready[p] : r.seq = next_emit_seq[p])
            ~> (disconnected[p] \/ stopping \/ ~(\E r \in peer_ready[p] : r.seq = next_emit_seq[p])))

NoIndefiniteBlockWaitUnpaused ==
    \A p \in Peers :
        [](((\E r \in peer_ready[p] : r.seq = next_emit_seq[p]) /\ ~pause_send[p])
            ~> (pause_send[p] \/ disconnected[p] \/ stopping \/ ~(\E r \in peer_ready[p] : r.seq = next_emit_seq[p])))

\* Even if another peer stays paused forever while holding MAX_GLOBAL_READY_BYTES,
\* an unpaused connected peer always drains its queued requests.
NoCrossPeerStarvation ==
    \A p \in Peers :
        []((req_q[p] # <<>> /\ ~pause_send[p] /\ ~disconnected[p] /\ ~stopping)
            ~> (req_q[p] = <<>> \/ pause_send[p] \/ disconnected[p] \/ stopping))

=============================================================================
