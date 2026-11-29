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
 *
 * A file that only the superblock of the other slot lists is kept as well: that superblock is what
 * the database falls back to if the chosen one is ever unreadable. Such a file is retired again,
 * and goes with the next superblock written.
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

/**
 * One merge: sections of one partition, all of them listed by the superblock on disk, written
 * again as one section of a new file.
 *
 *   Planned --Write--> Written --SyncNames--> NamesSynced --WriteSuperblock--> Listed --Retire--> Done
 *
 * - the output is written and synced beside the files it will replace, which stay what readers
 *   and the disk use (Write);
 * - its name is made durable (SyncNames) before the superblock that lists it in place of its
 *   inputs is written (WriteSuperblock); that superblock changes nothing else: the files of a run
 *   in flight stay unlisted in it, and the heads stay those of the last publish;
 * - only when it is the database (Listed) do readers get the output, and only then an input that
 *   has no live section left enters retirement (Retire).
 *
 * A merge that stops before Listed has changed nothing: its output is an unlisted file.
 */
enum class MergeState {
    Planned,
    Written,
    NamesSynced,
    Listed,
    Done,
};

enum class MergeStep {
    Write,
    SyncNames,
    WriteSuperblock,
    Retire,
};

inline constexpr auto MERGE_TABLE{util::MakeTransitionTable<MergeState, MergeStep>({
    {MergeState::Planned, MergeStep::Write, MergeState::Written},
    {MergeState::Written, MergeStep::SyncNames, MergeState::NamesSynced},
    {MergeState::NamesSynced, MergeStep::WriteSuperblock, MergeState::Listed},
    {MergeState::Listed, MergeStep::Retire, MergeState::Done},
})};

/**
 * The end of a file whose sections were all merged away.
 *
 *   Unlisted --Release--> Released --Remove--> Removed
 *
 * - the file is Unlisted from the superblock that is the first not to list it. It stays on disk
 *   while the superblock in either slot lists it, so that the superblock before the newest can
 *   still be opened, and while a reader holds a set that names it;
 * - Release is taken when neither is the case any more, and nothing can name the file again;
 * - only then it is removed. Nothing but this machine removes a file of an open database, and it
 *   is stepped by merges, never by the end of a reader.
 */
enum class RetireState {
    Unlisted,
    Released,
    Removed,
};

enum class RetireStep {
    Release,
    Remove,
};

inline constexpr auto RETIRE_TABLE{util::MakeTransitionTable<RetireState, RetireStep>({
    {RetireState::Unlisted, RetireStep::Release, RetireState::Released},
    {RetireState::Released, RetireStep::Remove, RetireState::Removed},
})};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_MACHINES_H
