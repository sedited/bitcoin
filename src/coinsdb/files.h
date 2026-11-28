// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINSDB_FILES_H
#define BITCOIN_COINSDB_FILES_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * The files of a coins database, as the embedder provides them. This is everything the database
 * asks of a system: create a file, append to it, sync it, read it at an offset, sync the directory,
 * remove a file, list the files. The node implements it over its file helpers, the tests in memory
 * with power cuts, and a database that lives in memory only is the same implementation without them.
 *
 * A failure is a FileError. The database does not retry: an operation that failed leaves the
 * database on disk as the last superblock describes it.
 */
namespace coinsdb {
class FileError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

//! A file open for reading. Reads may come from several threads at once.
class ReadFile
{
public:
    virtual ~ReadFile() = default;
    //! Fill `out` from `offset`. A read that reaches over the end of the file is a FileError.
    virtual void Read(uint64_t offset, std::span<std::byte> out) const = 0;
    virtual uint64_t Size() const = 0;
};

//! A file being written, from its start. What was appended can be read at once (Files::Open());
//! it survives a power cut only after Sync().
class AppendFile
{
public:
    virtual ~AppendFile() = default;
    virtual void Append(std::span<const std::byte> bytes) = 0;
    virtual void Sync() = 0;
};

//! The directory of one database.
class Files
{
public:
    virtual ~Files() = default;
    //! Create an empty file, in place of one of this name if there is one.
    virtual std::unique_ptr<AppendFile> Create(const std::string& name) = 0;
    virtual std::unique_ptr<ReadFile> Open(const std::string& name) = 0;
    //! Make the creations and removals so far survive a power cut.
    virtual void SyncDirectory() = 0;
    virtual void Remove(const std::string& name) = 0;
    virtual std::vector<std::string> List() = 0;
};
} // namespace coinsdb

#endif // BITCOIN_COINSDB_FILES_H
