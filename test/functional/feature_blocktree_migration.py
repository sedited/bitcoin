#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the block index database of a previous release is carried over to the block tree store.

The database is one of a pruned node, with several block files and a block that is not in the
active chain.

Previous releases are required by this test, see test/README.md.
"""
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

ARGS = ["-fastprune", "-prune=1"]
BLOCKS = 700


class BlockTreeMigrationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_previous_releases()

    def setup_network(self):
        self.add_nodes(
            self.num_nodes,
            versions=[
                310100,  # Last release with the block index in a LevelDB database
                None,
            ],
        )

    def block_tree(self, node):
        info = node.getblockchaininfo()
        hashes = [node.getblockhash(height) for height in range(info["blocks"] + 1)]
        return {
            "tips": node.getchaintips(),
            "info": {key: info[key] for key in ["blocks", "headers", "bestblockhash", "chainwork", "pruned", "pruneheight"]},
            "headers": [node.getblockheader(block, False) for block in hashes],
            "transactions": [node.getblockheader(block)["nTx"] for block in hashes],
            "blocks": [node.getblock(block, 0) for block in hashes[info["pruneheight"]:]],
        }

    def assert_store_alone(self, index):
        names = sorted(path.name for path in index.iterdir())
        records = [name for name in names if name.startswith("records.")]
        assert_equal(len(records), 1)
        assert_equal(names, sorted(records + ["superblock.0", "superblock.1", "writer.lock"]))

    def run_test(self):
        legacy, node = self.nodes

        self.log.info("Create the block index database of a pruned node with the previous release")
        self.start_node(0, extra_args=ARGS)
        self.generate(legacy, BLOCKS, sync_fun=self.no_op)
        stale = legacy.getbestblockhash()
        legacy.invalidateblock(stale)
        self.generatetodescriptor(legacy, 2, "raw(51)", sync_fun=self.no_op)
        legacy.reconsiderblock(stale)
        assert_greater_than(legacy.pruneblockchain(BLOCKS), 0)
        expected = self.block_tree(legacy)
        assert_equal(len(expected["tips"]), 2)
        assert_equal(expected["info"]["pruned"], True)
        self.stop_node(0)

        self.log.info("Start this version on it")
        shutil.copytree(legacy.blocks_path, node.blocks_path)
        shutil.copytree(legacy.chain_path / "chainstate", node.chain_path / "chainstate")
        index = node.blocks_path / "index"
        assert (index / "CURRENT").exists()
        # The node has no log yet to watch from.
        self.start_node(1, extra_args=ARGS)
        log = node.debug_log_path.read_text(encoding="utf-8")
        assert "Migrating the block index database" in log
        # Every block that was mined, and the genesis block.
        assert f"Migrated {BLOCKS + 3} blocks and" in log
        assert_equal(self.block_tree(node), expected)

        self.log.info("Of the database nothing is left")
        self.assert_store_alone(index)

        self.log.info("The store is written to and opened again")
        self.generate(node, 1, sync_fun=self.no_op)
        expected = self.block_tree(node)
        with node.assert_debug_log(expected_msgs=["Loading block index"], unexpected_msgs=["Migrating the block index database"]):
            self.restart_node(1, extra_args=ARGS)
        assert_equal(self.block_tree(node), expected)

        self.log.info("The previous release started on the store leaves a database of the genesis block, and the store is kept")
        self.stop_node(1)
        for name in ["blocks", "chainstate"]:
            shutil.rmtree(legacy.chain_path / name)
        shutil.copytree(node.blocks_path, legacy.blocks_path)
        shutil.copytree(node.chain_path / "chainstate", legacy.chain_path / "chainstate")
        legacy.assert_start_raises_init_error(extra_args=ARGS)
        assert (legacy.blocks_path / "index" / "CURRENT").exists()
        # This version on everything the previous release left.
        for name in ["blocks", "chainstate"]:
            shutil.rmtree(node.chain_path / name)
        shutil.copytree(legacy.blocks_path, node.blocks_path)
        shutil.copytree(legacy.chain_path / "chainstate", node.chain_path / "chainstate")
        with node.assert_debug_log(expected_msgs=["holds no block beyond the genesis block and is removed"], unexpected_msgs=["Migrating the block index database"]):
            self.start_node(1, extra_args=ARGS)
        assert_equal(self.block_tree(node), expected)
        self.assert_store_alone(index)


if __name__ == '__main__':
    BlockTreeMigrationTest(__file__).main()
