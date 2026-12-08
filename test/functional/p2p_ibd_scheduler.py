#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the byte-budgeted ETA IBD block download scheduler end-to-end."""

import time

from test_framework.blocktools import (
    TIME_GENESIS_BLOCK,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlockHeader,
    MSG_BLOCK,
    MSG_TYPE_MASK,
    msg_block,
    msg_headers,
)
from test_framework.p2p import (
    P2PInterface,
    p2p_lock,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class RecordingPeer(P2PInterface):
    def __init__(self, blocks_by_hash, auto_serve=False):
        super().__init__()
        self.blocks_by_hash = blocks_by_hash
        self.auto_serve = auto_serve
        self.requested = []

    def on_getdata(self, message):
        for inv in message.inv:
            if (inv.type & MSG_TYPE_MASK) == MSG_BLOCK:
                self.requested.append(inv.hash)
                if self.auto_serve and inv.hash in self.blocks_by_hash:
                    self.send_without_ping(msg_block(self.blocks_by_hash[inv.hash]))

    def pop_requested(self):
        with p2p_lock:
            reqs = list(self.requested)
            self.requested.clear()
            return reqs


class P2PIBDSchedulerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-prevoutfetchthreads=4"]]

    def build_chain(self, prev_hash, start_height, count):
        blocks = []
        blocks_by_hash = {}
        for h in range(start_height, start_height + count):
            block = create_block(prev_hash, create_coinbase(h), ntime=TIME_GENESIS_BLOCK + h)
            block.solve()
            blocks.append(block)
            blocks_by_hash[block.hash_int] = block
            prev_hash = block.hash_int
        return blocks, blocks_by_hash

    def run_test(self):
        node = self.nodes[0]
        mocktime = int(time.time())
        node.setmocktime(mocktime)

        blocks, by_hash = self.build_chain(int(node.getbestblockhash(), 16), 1, 260)

        self.log.info("Test 1: fast peer ramps above legacy 16-block cap")
        fast = node.add_outbound_p2p_connection(RecordingPeer(by_hash, auto_serve=False), p2p_idx=0, connection_type="outbound-full-relay")
        fast.send_and_ping(msg_headers([CBlockHeader(blocks[0])]))
        self.wait_until(lambda: len(fast.requested) == 1)
        first_req = fast.pop_requested()
        assert_equal(first_req[0], blocks[0].hash_int)
        # Deliver first block immediately so fast peer scales up.
        fast.send_and_ping(msg_block(blocks[0]))
        self.wait_until(lambda: node.getblockcount() == 1)

        # Announce next 60 blocks: fast peer should request > 16 blocks at once.
        fast.send_and_ping(msg_headers([CBlockHeader(b) for b in blocks[1:61]]))
        self.wait_until(lambda: len(fast.requested) > 16)
        batch = fast.pop_requested()
        self.log.info(f"Fast peer requested {len(batch)} blocks in a single IBD wave")
        assert len(batch) > 16
        for h in batch:
            fast.send_without_ping(msg_block(by_hash[h]))
        fast.sync_with_ping()
        fast.auto_serve = True
        self.wait_until(lambda: node.getblockcount() == 61)
        fast.auto_serve = False
        fast.pop_requested()

        self.log.info("Test 2: glacial permanent peer stays idle off the critical path without disconnecting")
        slow = node.add_outbound_p2p_connection(RecordingPeer(by_hash, auto_serve=False), p2p_idx=1, connection_type="outbound-full-relay")
        # Measure slow peer as taking 12s for 1 block.
        slow.send_and_ping(msg_headers([CBlockHeader(blocks[61])]))
        self.wait_until(lambda: len(slow.requested) == 1)
        slow_first = slow.pop_requested()[0]
        mocktime += 12
        node.setmocktime(mocktime)
        slow.send_and_ping(msg_block(by_hash[slow_first]))
        self.wait_until(lambda: node.getblockcount() == 62)

        # Announce 180 blocks (63..242) to fast first so fast saturates its 128-block wire cap
        # while 52 blocks remain NEEDED. Then announce the same headers to slow: because slow's
        # 12s ETA exceeds T_need for every remaining height, slow must take 0 blocks and stay connected.
        hdrs_wave = msg_headers([CBlockHeader(b) for b in blocks[62:242]])
        fast.send_and_ping(hdrs_wave)
        self.wait_until(lambda: len(fast.requested) == 128)
        slow.send_and_ping(hdrs_wave)
        slow.sync_with_ping()

        slow_reqs = slow.pop_requested()
        assert_equal(len(slow_reqs), 0)
        assert slow.is_connected

        # Fast peer delivers the entire wave cleanly.
        fast.auto_serve = True
        for h in fast.pop_requested():
            fast.send_without_ping(msg_block(by_hash[h]))
        self.wait_until(lambda: node.getblockcount() == 242)
        fast.auto_serve = False
        fast.pop_requested()

        self.log.info("Test 3: speculative hedging rescues a stuck frontier block without disconnecting the slow peer")
        # Announce block 243 to slow only so slow is the sole peer with that height and gets assigned it.
        slow.send_and_ping(msg_headers([CBlockHeader(blocks[242])]))
        self.wait_until(lambda: blocks[242].hash_int in slow.requested)
        slow.pop_requested()

        # Now fast announces blocks 243..252 while slow withholds block 243 (window is NOT full).
        hdrs_tail = msg_headers([CBlockHeader(b) for b in blocks[242:252]])
        fast.send_and_ping(hdrs_tail)
        self.wait_until(lambda: len(fast.requested) == 9)
        initial_fast = fast.pop_requested()
        assert blocks[242].hash_int not in initial_fast
        for h in initial_fast:
            fast.send_without_ping(msg_block(by_hash[h]))
        fast.sync_with_ping()

        # Advance mocktime past hedge_min_elapsed (4s) -> fast peer hedges block 243 and advances tip.
        with node.assert_debug_log(expected_msgs=["Hedging block"]):
            mocktime += 5
            node.setmocktime(mocktime)
            fast.auto_serve = True
            fast.sync_with_ping()
            self.wait_until(lambda: node.getblockcount() == 252)

        assert slow.is_connected
        assert node.getblockchaininfo()["initialblockdownload"]


if __name__ == '__main__':
    P2PIBDSchedulerTest(__file__).main()
