// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_FILES_NODE_H
#define BITCOIN_COINSDB_FILES_NODE_H

#include <coinsdb/files.h>
#include <util/fs.h>

#include <memory>
#include <string>
#include <vector>

namespace coinsdb {
/**
 * The files of a coins database in a directory of the node's, over the helpers the node writes its
 * other files with. A file is read at an offset with the plain call of the system for that, and the
 * system's cache is the only one: no mapping, no advice, nothing asked of the system beyond the
 * seven operations of the interface.
 */
class NodeFiles final : public Files
{
public:
    //! The directory is created if it is not there.
    explicit NodeFiles(fs::path directory);

    std::unique_ptr<AppendFile> Create(const std::string& name) override;
    std::unique_ptr<ReadFile> Open(const std::string& name) override;
    void SyncDirectory() override;
    void Remove(const std::string& name) override;
    std::vector<std::string> List() override;

private:
    const fs::path m_directory;
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_FILES_NODE_H
