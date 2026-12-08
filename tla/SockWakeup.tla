----------------------------- MODULE SockWakeup -----------------------------
(*
 * TLA+ specification and inductive invariant proof for SockWakeup and
 * CConnman::ThreadIoShard wakeup coalescing.
 *
 * Source references on branch p2p-ibd-arch:
 *   - src/util/sock.h, src/util/sock.cpp (SockWakeup::Wake, SockWakeup::Drain)
 *   - src/net.cpp (CConnman::ThreadIoShard, CConnman::PushMessage,
 *                  CConnman::WakeIoShard, CConnman::WakeAllIoShards)
 *
 * Key properties checked:
 *   1. BoundedWakeupBytes: At most 1 byte is ever in-flight or buffered in the
 *      socketpair (buf + in_flight_sends <= 1), so non-blocking Send(1 byte)
 *      never overflows the kernel socket buffer.
 *   2. TokenConservation: m_pending is TRUE iff exactly one wakeup token exists
 *      across {producer in Send, byte in socket buffer, consumer in DrainClear}.
 *   3. NoLostSendWakeup: Even with PushMessage's queue_was_empty coalescing
 *      optimization and NO polling timeout fallback in WaitMany, any queued
 *      outbound message is eventually serviced by SocketSendData.
 *   4. NoLostDiscWakeup: Because ThreadIoShard calls wakeup.Drain() before
 *      checking m_interrupt_net->interrupted() and DisconnectNodes()
 *      (DrainBeforeChecks = TRUE, src/net.cpp:2425-2437), cross-shard
 *      fDisconnect and Interrupt() wakeups are never lost either. Setting
 *      DrainBeforeChecks = FALSE reproduces the pre-fix lost-wakeup window as a
 *      regression counterexample.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Producers,          \* Set of producer threads (e.g. {p1, p2})
    MAX_WORK,           \* Max queued outbound messages per peer (e.g. 2)
    DrainBeforeChecks,  \* FALSE = current ThreadIoShard order; TRUE = Drain() first
    AllowSendFail       \* TRUE = allow OS send() failure in safety/inductive checks

ASSUME
    /\ IsFiniteSet(Producers)
    /\ Producers # {}
    /\ MAX_WORK \in Nat /\ MAX_WORK >= 1
    /\ DrainBeforeChecks \in BOOLEAN
    /\ AllowSendFail \in BOOLEAN

VARIABLES
    pending,      \* SockWakeup::m_pending (std::atomic<bool>)
    buf,          \* Bytes currently buffered in socketpair (0..2 to catch overflow)
    send_work,    \* Number of queued outbound messages in vSendMsg (0..MAX_WORK)
    disc_work,    \* Pending fDisconnect / m_interrupt_net flag for this shard
    polled_send,  \* Whether GenerateWaitSockets armed SendEvent for this iteration
    p_pc,         \* Per-producer PC: "Idle" | "NeedWake" | "Sending"
    c_pc          \* Consumer (ThreadIoShard) PC

vars == <<pending, buf, send_work, disc_work, polled_send, p_pc, c_pc>>

ProducerPCs == {"Idle", "NeedWake", "Sending"}
ConsumerPCs == {"CheckDisc", "DrainRecv", "DrainClear", "ScanSend", "Wait", "Service"}

InFlightSends == Cardinality({p \in Producers : p_pc[p] = "Sending"})
NeedWakeCount == Cardinality({p \in Producers : p_pc[p] = "NeedWake"})
InDrainClear  == IF c_pc = "DrainClear" THEN 1 ELSE 0
WakeupTokens  == InFlightSends + buf + InDrainClear

StartConsumerPC == IF DrainBeforeChecks THEN "DrainRecv" ELSE "CheckDisc"

TypeOK ==
    /\ pending \in BOOLEAN
    /\ buf \in 0..2
    /\ send_work \in 0..MAX_WORK
    /\ disc_work \in BOOLEAN
    /\ polled_send \in BOOLEAN
    /\ p_pc \in [Producers -> ProducerPCs]
    /\ c_pc \in ConsumerPCs

Init ==
    /\ pending = FALSE
    /\ buf = 0
    /\ send_work = 0
    /\ disc_work = FALSE
    /\ polled_send = FALSE
    /\ p_pc = [p \in Producers |-> "Idle"]
    /\ c_pc = StartConsumerPC

-----------------------------------------------------------------------------
(* Producer actions: PushMessage, fDisconnect/Interrupt, SockWakeup::Wake *)

\* CConnman::PushMessage (src/net.cpp:4737-4769):
\* Under cs_vSend, appends a message and sets need_wake_shard iff queue_was_empty.
\* WakeIoShard() is called after releasing cs_vSend (modeled as separate steps).
PublishSend(p) ==
    /\ p_pc[p] = "Idle"
    /\ send_work < MAX_WORK
    /\ send_work' = send_work + 1
    /\ p_pc' = [p_pc EXCEPT ![p] = IF send_work = 0 THEN "NeedWake" ELSE "Idle"]
    /\ UNCHANGED <<pending, buf, disc_work, polled_send, c_pc>>

\* Setting fDisconnect = true + WakeIoShard(0), or Interrupt() + WakeAllIoShards().
PublishDisc(p) ==
    /\ p_pc[p] = "Idle"
    /\ ~disc_work
    /\ disc_work' = TRUE
    /\ p_pc' = [p_pc EXCEPT ![p] = "NeedWake"]
    /\ UNCHANGED <<pending, buf, send_work, polled_send, c_pc>>

\* SockWakeup::Wake() line 479: if (!m_pending.exchange(true, seq_cst))
WakeExchange(p) ==
    /\ p_pc[p] = "NeedWake"
    /\ IF ~pending
       THEN /\ pending' = TRUE
            /\ p_pc' = [p_pc EXCEPT ![p] = "Sending"]
       ELSE /\ UNCHANGED pending
            /\ p_pc' = [p_pc EXCEPT ![p] = "Idle"]
    /\ UNCHANGED <<buf, send_work, disc_work, polled_send, c_pc>>

\* SockWakeup::Wake() line 483: m_write_sock->Send(&byte, 1, MSG_NOSIGNAL) succeeds.
WakeSend(p) ==
    /\ p_pc[p] = "Sending"
    /\ buf < 2
    /\ buf' = buf + 1
    /\ p_pc' = [p_pc EXCEPT ![p] = "Idle"]
    /\ UNCHANGED <<pending, send_work, disc_work, polled_send, c_pc>>

\* SockWakeup::Wake() lines 485-487: Send() returns <= 0, clears m_pending.
WakeSendFail(p) ==
    /\ AllowSendFail
    /\ p_pc[p] = "Sending"
    /\ pending' = FALSE
    /\ p_pc' = [p_pc EXCEPT ![p] = "Idle"]
    /\ UNCHANGED <<buf, send_work, disc_work, polled_send, c_pc>>

-----------------------------------------------------------------------------
(* Consumer actions: ThreadIoShard + SockWakeup::Drain *)

\* DisconnectNodes() / interrupt check.
ConsumerCheckDisc ==
    /\ c_pc = "CheckDisc"
    /\ disc_work' = FALSE
    /\ c_pc' = IF DrainBeforeChecks THEN "ScanSend" ELSE "DrainRecv"
    /\ UNCHANGED <<pending, buf, send_work, polled_send, p_pc>>

\* SockWakeup::Drain() line 497: m_read_sock->Recv(&byte, 1, MSG_DONTWAIT)
ConsumerDrainRecv ==
    /\ c_pc = "DrainRecv"
    /\ IF buf > 0
       THEN /\ buf' = buf - 1
            /\ c_pc' = "DrainClear"
       ELSE /\ UNCHANGED buf
            /\ c_pc' = IF DrainBeforeChecks THEN "CheckDisc" ELSE "ScanSend"
    /\ UNCHANGED <<pending, send_work, disc_work, polled_send, p_pc>>

\* SockWakeup::Drain() line 500: m_pending.store(false, seq_cst)
ConsumerDrainClear ==
    /\ c_pc = "DrainClear"
    /\ pending' = FALSE
    /\ c_pc' = IF DrainBeforeChecks THEN "CheckDisc" ELSE "ScanSend"
    /\ UNCHANGED <<buf, send_work, disc_work, polled_send, p_pc>>

\* GenerateWaitSockets() (src/net.cpp:2184-2216): inspects vSendMsg under cs_vSend.
ConsumerScanSend ==
    /\ c_pc = "ScanSend"
    /\ polled_send' = (send_work > 0)
    /\ c_pc' = "Wait"
    /\ UNCHANGED <<pending, buf, send_work, disc_work, p_pc>>

\* WaitMany() WITHOUT timeout fallback: unblocks only if SendEvent is armed
\* or the wakeup socketpair has a readable byte (buf > 0).
ConsumerWait ==
    /\ c_pc = "Wait"
    /\ (polled_send \/ buf > 0)
    /\ c_pc' = "Service"
    /\ UNCHANGED <<pending, buf, send_work, disc_work, polled_send, p_pc>>

\* SocketHandlerConnected() -> ServiceNodeIo() -> SocketSendData():
\* When sendSet was armed, drains at least 1 message (modeling partial or full send).
ConsumerService ==
    /\ c_pc = "Service"
    /\ IF polled_send /\ send_work > 0
       THEN \E rem \in 0..(send_work - 1) : send_work' = rem
       ELSE UNCHANGED send_work
    /\ polled_send' = FALSE
    /\ c_pc' = StartConsumerPC
    /\ UNCHANGED <<pending, buf, disc_work, p_pc>>

ConsumerStep ==
    \/ ConsumerCheckDisc
    \/ ConsumerDrainRecv
    \/ ConsumerDrainClear
    \/ ConsumerScanSend
    \/ ConsumerWait
    \/ ConsumerService

ProducerStep(p) ==
    \/ PublishSend(p)
    \/ PublishDisc(p)
    \/ WakeExchange(p)
    \/ WakeSend(p)
    \/ WakeSendFail(p)

Next ==
    \/ ConsumerStep
    \/ \E p \in Producers : ProducerStep(p)

\* Weak fairness on completing in-progress Wake() calls and consumer steps.
\* Producers are NOT required to publish new work (they may go quiet at any time).
Fairness ==
    /\ WF_vars(ConsumerStep)
    /\ \A p \in Producers :
           /\ WF_vars(WakeExchange(p))
           /\ WF_vars(WakeSend(p))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Safety invariants *)

BoundedWakeupBytes == InFlightSends + buf <= 1

TokenConservation ==
    /\ WakeupTokens <= 1
    /\ pending <=> (WakeupTokens = 1)

PolledSendConsistent ==
    polled_send => (send_work > 0 /\ c_pc \in {"Wait", "Service"})

\* No-lost-wakeup safety invariant for send_work (holds for BOTH DrainBeforeChecks values
\* whenever OS send() does not fail).
SendWakeupObligation ==
    (~AllowSendFail /\ c_pc = "Wait" /\ ~polled_send /\ send_work > 0)
        => (buf > 0 \/ InFlightSends > 0 \/ NeedWakeCount > 0)

\* No-lost-wakeup safety invariant for disc_work (holds ONLY when DrainBeforeChecks = TRUE).
DiscWakeupObligation ==
    (DrainBeforeChecks /\ ~AllowSendFail /\ c_pc \in {"ScanSend", "Wait", "Service"} /\ disc_work)
        => (buf > 0 \/ InFlightSends > 0 \/ NeedWakeCount > 0)

Safety ==
    /\ TypeOK
    /\ BoundedWakeupBytes
    /\ TokenConservation
    /\ PolledSendConsistent
    /\ SendWakeupObligation
    /\ DiscWakeupObligation

\* Inductive invariant: IndInv => Safety, Init => IndInv, IndInv /\ [Next]_vars => IndInv'.
IndInv == Safety

-----------------------------------------------------------------------------
(* Temporal liveness properties *)

\* Any queued outbound message is eventually serviced by SocketSendData.
NoLostSendWakeup ==
    [](send_work > 0 ~> (c_pc = "Service" /\ polled_send))

\* Any pending disconnect/interrupt flag is eventually processed by CheckDisc.
NoLostDiscWakeup ==
    [](disc_work ~> ~disc_work)

\* Every buffered wakeup byte is eventually drained.
WakeupEventuallyDrained ==
    [](buf > 0 ~> buf = 0)

\* m_pending never latches permanently TRUE.
PendingEventuallyClears ==
    [](pending ~> ~pending)

=============================================================================
