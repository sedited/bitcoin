#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The coins database takes a LevelDB coins database over.

A node keeps its coins in LevelDB (-coinsdbleveldb) and is stopped. Started
without the option it finds LevelDB's database in the chainstate directory,
takes its coins over and removes LevelDB's files: the UTXO set is the same
before and after. LevelDB does not open on a directory that holds the other
kind of database, and rebuilds its own with -reindex-chainstate.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LEVELDB = ["-coinsdbleveldb"]
TAKE_OVER_MSGS = ["Taking over the coins of the LevelDB database", "Removing the files of the LevelDB database"]


class CoinsDbTakeOverTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [LEVELDB]

    def utxo_hashes(self, node):
        return node.gettxoutsetinfo()["hash_serialized_3"], node.gettxoutsetinfo("muhash")["muhash"]

    def files(self, node):
        """Whether the chainstate directory holds a LevelDB database, and whether one of the other kind."""
        names = [path.name for path in (node.chain_path / "chainstate").iterdir()]
        return "CURRENT" in names, any(name.startswith("superblock.") for name in names)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        self.log.info("A chain with spent and unspent coins, in LevelDB")
        self.generate(wallet, 120)
        for _ in range(15):
            wallet.send_self_transfer_multi(from_node=node, num_outputs=3)
        self.generate(node, 1)
        height = node.getblockcount()
        hashes = self.utxo_hashes(node)
        self.stop_node(0)
        assert_equal(self.files(node), (True, False))

        self.log.info("Without the option the coins are taken over and LevelDB's files removed")
        with node.assert_debug_log(TAKE_OVER_MSGS):
            self.start_node(0, extra_args=[])
        assert_equal(node.getblockcount(), height)
        assert_equal(self.utxo_hashes(node), hashes)
        assert_equal(self.files(node), (False, True))

        self.log.info("The node goes on from there, and takes nothing over at the next start")
        for _ in range(5):
            wallet.send_self_transfer_multi(from_node=node, num_outputs=2)
        self.generate(node, 3)
        height = node.getblockcount()
        hashes = self.utxo_hashes(node)
        with node.assert_debug_log(["Opening the coins database"], unexpected_msgs=TAKE_OVER_MSGS):
            self.restart_node(0, extra_args=[])
        assert_equal(self.utxo_hashes(node), hashes)

        self.log.info("LevelDB does not open on the directory")
        self.stop_node(0)
        node.assert_start_raises_init_error(LEVELDB, "Error opening coins database.", match=ErrorMatch.PARTIAL_REGEX)
        assert_equal(self.files(node), (False, True))

        self.log.info("With -reindex-chainstate it builds its own, and the other is gone")
        self.start_node(0, extra_args=LEVELDB + ["-reindex-chainstate"])
        self.wait_until(lambda: node.getblockcount() == height)
        assert_equal(self.utxo_hashes(node), hashes)
        self.stop_node(0)
        assert_equal(self.files(node), (True, False))

        self.log.info("Which is taken over as the first was")
        with node.assert_debug_log(TAKE_OVER_MSGS):
            self.start_node(0, extra_args=[])
        assert_equal(node.getblockcount(), height)
        assert_equal(self.utxo_hashes(node), hashes)
        assert_equal(self.files(node), (False, True))


if __name__ == '__main__':
    CoinsDbTakeOverTest(__file__).main()
