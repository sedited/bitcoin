// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsdb/files_node.h>

#include <tinyformat.h>
#include <util/fs_helpers.h>
#include <util/syserror.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <system_error>

#ifdef WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace coinsdb {
namespace {
class NodeReadFile final : public ReadFile
{
    const fs::path m_path;
    FILE* const m_file;

public:
    NodeReadFile(fs::path path, FILE* file) : m_path{std::move(path)}, m_file{file} {}
    ~NodeReadFile() override { std::fclose(m_file); }

    void Read(uint64_t offset, std::span<std::byte> out) const override
    {
        // The one call that is not the same everywhere: a read at an offset that does not move a
        // position shared between threads.
        size_t done{0};
        while (done < out.size()) {
#ifdef WIN32
            OVERLAPPED at{};
            at.Offset = static_cast<DWORD>(offset + done);
            at.OffsetHigh = static_cast<DWORD>((offset + done) >> 32);
            DWORD got{0};
            const DWORD want{static_cast<DWORD>(std::min<size_t>(out.size() - done, 1 << 30))};
            if (!::ReadFile(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(m_file))), out.data() + done, want, &got, &at)) {
                const DWORD error{GetLastError()};
                if (error != ERROR_HANDLE_EOF) throw FileError{strprintf("read of %s at %u failed: %s", fs::PathToString(m_path), offset + done, Win32ErrorString(error))};
                got = 0;
            }
#else
            const ssize_t got{::pread(fileno(m_file), out.data() + done, out.size() - done, static_cast<off_t>(offset + done))};
            if (got < 0) {
                if (errno == EINTR) continue;
                throw FileError{strprintf("read of %s at %u failed: %s", fs::PathToString(m_path), offset + done, SysErrorString(errno))};
            }
#endif
            if (got == 0) throw FileError{strprintf("read of %u bytes at %u over the end of %s", out.size(), offset, fs::PathToString(m_path))};
            done += got;
        }
    }

    uint64_t Size() const override
    {
        std::error_code error;
        const auto size{fs::file_size(m_path, error)};
        if (error) throw FileError{strprintf("size of %s: %s", fs::PathToString(m_path), error.message())};
        return size;
    }
};

class NodeAppendFile final : public AppendFile
{
    const fs::path m_path;
    FILE* const m_file;

public:
    NodeAppendFile(fs::path path, FILE* file) : m_path{std::move(path)}, m_file{file}
    {
        // The database appends whole buffers, and what it appended is read through another handle.
        std::setvbuf(m_file, nullptr, _IONBF, 0);
    }
    ~NodeAppendFile() override { std::fclose(m_file); }

    void Append(std::span<const std::byte> bytes) override
    {
        if (bytes.empty()) return;
        if (std::fwrite(bytes.data(), 1, bytes.size(), m_file) != bytes.size()) {
            throw FileError{strprintf("write of %u bytes to %s failed: %s", bytes.size(), fs::PathToString(m_path), SysErrorString(errno))};
        }
    }

    void Sync() override
    {
        if (!FileCommit(m_file)) throw FileError{strprintf("sync of %s failed", fs::PathToString(m_path))};
    }
};
} // namespace

NodeFiles::NodeFiles(fs::path directory) : m_directory{std::move(directory)}
{
    std::error_code error;
    fs::create_directories(m_directory, error);
    if (error) throw FileError{strprintf("cannot create %s: %s", fs::PathToString(m_directory), error.message())};
}

std::unique_ptr<AppendFile> NodeFiles::Create(const std::string& name)
{
    const fs::path path{m_directory / fs::PathFromString(name)};
    FILE* const file{fsbridge::fopen(path, "wb")};
    if (!file) throw FileError{strprintf("cannot create %s: %s", fs::PathToString(path), SysErrorString(errno))};
    return std::make_unique<NodeAppendFile>(path, file);
}

std::unique_ptr<ReadFile> NodeFiles::Open(const std::string& name)
{
    const fs::path path{m_directory / fs::PathFromString(name)};
    FILE* const file{fsbridge::fopen(path, "rb")};
    if (!file) throw FileError{strprintf("cannot open %s: %s", fs::PathToString(path), SysErrorString(errno))};
    return std::make_unique<NodeReadFile>(path, file);
}

void NodeFiles::SyncDirectory()
{
    DirectoryCommit(m_directory);
}

void NodeFiles::Remove(const std::string& name)
{
    const fs::path path{m_directory / fs::PathFromString(name)};
    std::error_code error;
    if (!fs::remove(path, error)) {
        throw FileError{strprintf("cannot remove %s: %s", fs::PathToString(path), error ? error.message() : "no such file")};
    }
}

std::vector<std::string> NodeFiles::List()
{
    std::vector<std::string> names;
    std::error_code error;
    for (fs::directory_iterator it{m_directory, error}; !error && it != fs::directory_iterator{}; it.increment(error)) {
        if (it->is_regular_file()) names.push_back(fs::PathToString(it->path().filename()));
    }
    if (error) throw FileError{strprintf("cannot list %s: %s", fs::PathToString(m_directory), error.message())};
    return names;
}
} // namespace coinsdb
