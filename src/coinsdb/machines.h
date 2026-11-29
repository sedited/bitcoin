// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_MACHINES_H
#define BITCOIN_COINSDB_MACHINES_H

#include <util/machine.h>

/**
 * The orders a coins database relies on, each as a table. The engine steps a machine before it
 * does what the step names, so that a change of the code that takes the steps in another order
 * stops at the table and not at a power cut.
 */
namespace coinsdb {
/**
 * One publish: the write of a superblock that lists files it did not list before, or names other
 * heads.
 *
 *   Open --SyncFiles--> FilesSynced --WriteSuperblock--> Listed
 *
 * - every file the superblock will list is synced by the call that wrote it, and SyncFiles makes
 *   their names durable: a superblock never names a file that a power cut could take;
 * - the superblock goes to the slot that does not hold the database, and is the database once
 *   it is synced; only then (Listed) does anything in memory count the files as listed.
 *
 * A step that fails ends the publish where it stands. Nothing was listed, and the files are
 * unlisted files, which the next open removes.
 */
enum class PublishState {
    Open,
    FilesSynced,
    Listed,
};

enum class PublishStep {
    SyncFiles,
    WriteSuperblock,
};

inline constexpr auto PUBLISH_TABLE{util::MakeTransitionTable<PublishState, PublishStep>({
    {PublishState::Open, PublishStep::SyncFiles, PublishState::FilesSynced},
    {PublishState::FilesSynced, PublishStep::WriteSuperblock, PublishState::Listed},
})};

/**
 * The open of a database.
 *
 *   Start --ReadSlots--> SlotsRead --Choose--> Chosen --OpenFiles--> Checked --Clean--> Open
 *                            |                   ^
 *                            +------Create-------+
 *
 * - the database is the superblock of the higher generation among the slots that hold (Choose),
 *   or a new one if no slot holds and no file of coins is there (Create);
 * - the files it lists are opened and checked (OpenFiles);
 * - only once they all hold, every file of coins the chosen superblock does not list is removed
 *   (Clean): what a run that did not publish left, what a merge that did not commit left, and what
 *   was retired and not yet removed. An open that fails has removed nothing.
 */
enum class RecoverState {
    Start,
    SlotsRead,
    Chosen,
    Checked,
    Open,
};

enum class RecoverStep {
    ReadSlots,
    Choose,
    Create,
    OpenFiles,
    Clean,
};

inline constexpr auto RECOVER_TABLE{util::MakeTransitionTable<RecoverState, RecoverStep>({
    {RecoverState::Start, RecoverStep::ReadSlots, RecoverState::SlotsRead},
    {RecoverState::SlotsRead, RecoverStep::Choose, RecoverState::Chosen},
    {RecoverState::SlotsRead, RecoverStep::Create, RecoverState::Chosen},
    {RecoverState::Chosen, RecoverStep::OpenFiles, RecoverState::Checked},
    {RecoverState::Checked, RecoverStep::Clean, RecoverState::Open},
})};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_MACHINES_H
