#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the block tree store in blocks/index.

- The files it keeps.
- What a start makes good: a slot that does not hold, bytes beyond what was
  published, a records file that no slot names.
- What a start refuses, with the advice to reindex and without a change to
  any file: a changed byte in what was published, a records file that is
  short or missing, two slots that do not hold.
- A reindex recovers from what was refused.
"""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SLOTS = ["superblock.0", "superblock.1"]
LOCK = "writer.lock"


class BlockTreeStoreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def snapshot(self):
        return {path.name: path.read_bytes() for path in self.index.iterdir()}

    def flip(self, path, offset):
        data = bytearray(path.read_bytes())
        data[offset] ^= 0x01
        path.write_bytes(data)

    def block_tree(self):
        node = self.nodes[0]
        hashes = [node.getblockhash(height) for height in range(node.getblockcount() + 1)]
        return {
            "tips": node.getchaintips(),
            "headers": [node.getblockheader(block) for block in hashes],
            "blocks": [node.getblock(block, 0) for block in hashes],
        }

    def assert_starts(self):
        self.start_node(0)
        assert_equal(self.block_tree(), self.expected)
        self.stop_node(0)

    def assert_reindexes(self):
        self.start_node(0, extra_args=["-reindex"])
        self.wait_until(lambda: self.nodes[0].getblockcount() == self.height)
        found = self.block_tree()
        # A reindex connects the chain again and nothing else: of the block beside the chain
        # it knows less than the node that received it.
        tips = lambda view: sorted((tip["hash"], tip["height"]) for tip in view["tips"])
        assert_equal(tips(found), tips(self.expected))
        assert_equal(found["headers"], self.expected["headers"])
        assert_equal(found["blocks"], self.expected["blocks"])
        self.expected = found
        self.stop_node(0)

    def assert_refused(self):
        before = self.snapshot()
        self.nodes[0].assert_start_raises_init_error(
            expected_msg=f"Error opening block database.{os.linesep}"
            "Please restart with -reindex or -reindex-chainstate to recover.",
        )
        assert_equal(self.snapshot(), before)

    def records_file(self):
        records = [path for path in self.index.iterdir() if path.name.startswith("records.")]
        assert_equal(len(records), 1)
        return records[0]

    def run_test(self):
        node = self.nodes[0]
        self.index = node.blocks_path / "index"

        # A block that is not in the active chain, for an index that holds more than the chain.
        self.generate(node, 10)
        stale = node.getbestblockhash()
        node.invalidateblock(stale)
        self.generatetodescriptor(node, 2, "raw(51)")
        node.reconsiderblock(stale)
        self.height = node.getblockcount()
        self.expected = self.block_tree()
        assert_equal(len(self.expected["tips"]), 2)
        self.stop_node(0)

        self.log.info("The store keeps one records file, two slots and a lock file")
        records = self.records_file()
        assert_equal(sorted(self.snapshot()), sorted([records.name, LOCK] + SLOTS))

        self.log.info("A slot that does not hold is written again")
        # The second start has only the slot left that the first one wrote again.
        for slot in SLOTS:
            self.flip(self.index / slot, 5)
            self.assert_starts()

        self.log.info("Bytes beyond the published length are dropped")
        published = records.read_bytes()
        torn = b"\xff" * 100
        with open(records, "ab") as file:
            file.write(torn)
        self.assert_starts()
        after = records.read_bytes()
        assert_equal(after[:len(published)], published)
        assert after[len(published):len(published) + len(torn)] != torn

        self.log.info("A records file that no slot names is removed, a file of another name is not")
        number = int(records.name.split(".")[1])
        unnamed = self.index / f"records.{number + 7}"
        unnamed.write_bytes(records.read_bytes())
        other = self.index / "records.bak"
        other.write_bytes(b"not of the store")
        self.assert_starts()
        assert not unnamed.exists()
        assert_equal(other.read_bytes(), b"not of the store")
        other.unlink()

        self.log.info("A changed byte in what was published is refused")
        size = records.stat().st_size
        for offset in [0, size // 2, size - 1]:
            self.flip(records, offset)
            self.assert_refused()
            self.flip(records, offset)
        self.assert_starts()

        self.log.info("A records file that is shorter than what was published is refused")
        published = records.read_bytes()
        records.write_bytes(published[:-1])
        self.assert_refused()
        records.write_bytes(published)
        self.assert_starts()

        self.log.info("Two slots that do not hold are refused, and a reindex recovers")
        for slot in SLOTS:
            self.flip(self.index / slot, 5)
        self.assert_refused()
        self.assert_reindexes()
        # The reindex is over for the store as well.
        self.assert_starts()

        self.log.info("A missing records file is refused, and a reindex recovers")
        self.records_file().unlink()
        self.assert_refused()
        self.assert_reindexes()
        self.assert_starts()
        assert_equal(sorted(self.snapshot()), sorted([self.records_file().name, LOCK] + SLOTS))


if __name__ == '__main__':
    BlockTreeStoreTest(__file__).main()
