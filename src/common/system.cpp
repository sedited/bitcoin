// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h>

#include <common/system.h>

#include <util/byte_units.h>
#include <util/log.h>
#include <util/string.h>
#include <util/time.h>

#ifdef WIN32
#include <compat/compat.h>
#include <util/check.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#ifdef __linux__
#include <sched.h>
#endif

#ifdef HAVE_MALLOPT_ARENA_MAX
#include <malloc.h>
#endif

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

using util::ReplaceAll;

#ifndef WIN32
std::string ShellEscape(const std::string& arg)
{
    std::string escaped = arg;
    ReplaceAll(escaped, "'", "'\"'\"'");
    return "'" + escaped + "'";
}
#endif

#if HAVE_SYSTEM
void runCommand(const std::string& strCommand)
{
    if (strCommand.empty()) return;
    int nErr = ::system(strCommand.c_str());
    if (nErr) {
        LogWarning("runCommand error: system(%s) returned %d", strCommand, nErr);
    }
}
#endif

void SetupEnvironment()
{
#ifdef HAVE_MALLOPT_ARENA_MAX
    // glibc-specific: On 32-bit systems set the number of arenas to 1.
    // By default, since glibc 2.10, the C library will create up to eight heap
    // arenas per core on 64-bit hosts, which can bloat RSS by several GiB across
    // many worker/I/O threads on memory-constrained systems (e.g. 8-32 GiB laptops
    // or cgroup-limited containers). Cap arenas proportionally when RAM < 64 GiB
    // unless the user explicitly set MALLOC_ARENA_MAX.
    if (sizeof(void*) == 4) {
        mallopt(M_ARENA_MAX, 1);
    } else if (std::getenv("MALLOC_ARENA_MAX") == nullptr) {
        if (const auto total_ram{TryGetTotalRam()}; total_ram && *total_ram < 64_GiB) {
            const int cores{std::max(1, GetNumCores())};
            int arena_cap{std::clamp(cores / 2, 8, 16)};
            if (*total_ram <= 16_GiB) {
                arena_cap = std::clamp(cores / 2, 2, 4);
            } else if (*total_ram <= 32_GiB) {
                arena_cap = std::clamp(cores / 2, 4, 8);
            }
            mallopt(M_ARENA_MAX, arena_cap);
        }
    }
#endif

#if defined(WIN32)
    assert(GetACP() == CP_UTF8);
    // Set the default input/output charset is utf-8
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
#endif

#ifndef WIN32
    constexpr mode_t private_umask = 0077;
    umask(private_umask);
#endif
}

bool SetupNetworking()
{
#ifdef WIN32
    // Initialize Windows Sockets
    WSADATA wsadata;
    int ret = WSAStartup(MAKEWORD(2,2), &wsadata);
    if (ret != NO_ERROR || LOBYTE(wsadata.wVersion ) != 2 || HIBYTE(wsadata.wVersion) != 2)
        return false;
#endif
    return true;
}

std::optional<uint64_t> ParseCgroupMemoryLimit(std::string_view content)
{
    while (!content.empty() && (content.front() == ' ' || content.front() == '\t' || content.front() == '\n' || content.front() == '\r')) {
        content.remove_prefix(1);
    }
    while (!content.empty() && (content.back() == ' ' || content.back() == '\t' || content.back() == '\n' || content.back() == '\r')) {
        content.remove_suffix(1);
    }
    if (content.empty() || content == "max") return std::nullopt;
    uint64_t val{0};
    const auto [ptr, ec] = std::from_chars(content.data(), content.data() + content.size(), val);
    if (ec != std::errc{} || ptr != content.data() + content.size() || val == 0) return std::nullopt;
    // Ignore cgroup v1 unlimited sentinels (e.g. PAGE_COUNTER_MAX ~ 9.2e18).
    if (val >= (uint64_t{1} << 60)) return std::nullopt;
    return val;
}

std::optional<int> ParseCgroupCpuMax(std::string_view content)
{
    while (!content.empty() && (content.front() == ' ' || content.front() == '\t' || content.front() == '\n' || content.front() == '\r')) {
        content.remove_prefix(1);
    }
    const auto sp = content.find_first_of(" \t");
    if (sp == std::string_view::npos) return std::nullopt;
    const std::string_view quota_sv = content.substr(0, sp);
    if (quota_sv.empty() || quota_sv == "max") return std::nullopt;
    std::string_view rest = content.substr(sp);
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    const auto end = rest.find_first_of(" \t\r\n");
    const std::string_view period_sv = (end == std::string_view::npos) ? rest : rest.substr(0, end);
    int64_t quota{0}, period{0};
    const auto [p1, ec1] = std::from_chars(quota_sv.data(), quota_sv.data() + quota_sv.size(), quota);
    const auto [p2, ec2] = std::from_chars(period_sv.data(), period_sv.data() + period_sv.size(), period);
    if (ec1 != std::errc{} || p1 != quota_sv.data() + quota_sv.size() ||
        ec2 != std::errc{} || p2 != period_sv.data() + period_sv.size() ||
        quota <= 0 || period <= 0) {
        return std::nullopt;
    }
    const int64_t cores = (quota + period - 1) / period;
    return static_cast<int>(std::clamp<int64_t>(cores, 1, 1024));
}

#ifdef __linux__
namespace {
std::optional<std::string> ReadSmallTextFile(const std::string& path)
{
    std::ifstream f(path);
    if (!f.is_open()) return std::nullopt;
    std::string line;
    if (!std::getline(f, line)) return std::nullopt;
    return line;
}

bool HasController(std::string_view controllers, std::string_view target)
{
    while (!controllers.empty()) {
        const auto comma = controllers.find(',');
        const std::string_view tok = (comma == std::string_view::npos) ? controllers : controllers.substr(0, comma);
        if (tok == target) return true;
        if (comma == std::string_view::npos) break;
        controllers.remove_prefix(comma + 1);
    }
    return false;
}

template <typename Fn>
void WalkCgroupHierarchy(const std::string& root, const std::string& rel_path, Fn&& visit)
{
    std::string cur = rel_path.empty() || rel_path.front() != '/' ? "/" : rel_path;
    while (true) {
        const std::string dir = (cur == "/") ? root : (root + cur);
        visit(dir);
        if (cur == "/") break;
        const auto slash = cur.rfind('/');
        cur = (slash == 0 || slash == std::string::npos) ? "/" : cur.substr(0, slash);
    }
}

std::optional<uint64_t> TryGetLinuxCgroupMemoryLimit()
{
    std::ifstream cg("/proc/self/cgroup");
    if (!cg.is_open()) return std::nullopt;
    std::optional<std::string> v2_rel;
    std::optional<std::pair<std::string, std::string>> v1_mem;
    std::string line;
    while (std::getline(cg, line)) {
        const auto c1 = line.find(':');
        if (c1 == std::string::npos) continue;
        const auto c2 = line.find(':', c1 + 1);
        if (c2 == std::string::npos) continue;
        const std::string_view id = std::string_view{line}.substr(0, c1);
        const std::string_view ctrl = std::string_view{line}.substr(c1 + 1, c2 - c1 - 1);
        const std::string rel = line.substr(c2 + 1);
        if (id == "0" && ctrl.empty()) {
            v2_rel = rel;
        } else if (HasController(ctrl, "memory")) {
            v1_mem = {std::string{ctrl}, rel};
        }
    }
    std::optional<uint64_t> min_limit;
    if (v2_rel) {
        WalkCgroupHierarchy("/sys/fs/cgroup", *v2_rel, [&](const std::string& dir) {
            if (const auto txt = ReadSmallTextFile(dir + "/memory.max")) {
                if (const auto lim = ParseCgroupMemoryLimit(*txt)) {
                    min_limit = min_limit ? std::min(*min_limit, *lim) : *lim;
                }
            }
        });
    }
    if (!min_limit && v1_mem) {
        WalkCgroupHierarchy("/sys/fs/cgroup/" + v1_mem->first, v1_mem->second, [&](const std::string& dir) {
            if (const auto txt = ReadSmallTextFile(dir + "/memory.limit_in_bytes")) {
                if (const auto lim = ParseCgroupMemoryLimit(*txt)) {
                    min_limit = min_limit ? std::min(*min_limit, *lim) : *lim;
                }
            }
        });
    }
    return min_limit;
}

std::optional<int> TryGetLinuxCgroupCpuQuota()
{
    std::ifstream cg("/proc/self/cgroup");
    if (!cg.is_open()) return std::nullopt;
    std::optional<std::string> v2_rel;
    std::optional<std::pair<std::string, std::string>> v1_cpu;
    std::string line;
    while (std::getline(cg, line)) {
        const auto c1 = line.find(':');
        if (c1 == std::string::npos) continue;
        const auto c2 = line.find(':', c1 + 1);
        if (c2 == std::string::npos) continue;
        const std::string_view id = std::string_view{line}.substr(0, c1);
        const std::string_view ctrl = std::string_view{line}.substr(c1 + 1, c2 - c1 - 1);
        const std::string rel = line.substr(c2 + 1);
        if (id == "0" && ctrl.empty()) {
            v2_rel = rel;
        } else if (HasController(ctrl, "cpu")) {
            v1_cpu = {std::string{ctrl}, rel};
        }
    }
    std::optional<int> min_cores;
    if (v2_rel) {
        WalkCgroupHierarchy("/sys/fs/cgroup", *v2_rel, [&](const std::string& dir) {
            if (const auto txt = ReadSmallTextFile(dir + "/cpu.max")) {
                if (const auto c = ParseCgroupCpuMax(*txt)) {
                    min_cores = min_cores ? std::min(*min_cores, *c) : *c;
                }
            }
        });
    }
    if (!min_cores && v1_cpu) {
        WalkCgroupHierarchy("/sys/fs/cgroup/" + v1_cpu->first, v1_cpu->second, [&](const std::string& dir) {
            const auto q_txt = ReadSmallTextFile(dir + "/cpu.cfs_quota_us");
            const auto p_txt = ReadSmallTextFile(dir + "/cpu.cfs_period_us");
            if (q_txt && p_txt) {
                if (const auto c = ParseCgroupCpuMax(*q_txt + " " + *p_txt)) {
                    min_cores = min_cores ? std::min(*min_cores, *c) : *c;
                }
            }
        });
    }
    return min_cores;
}
} // namespace
#endif

int GetNumCores()
{
    static const int effective_cores{[]() -> int {
        int cores{static_cast<int>(std::thread::hardware_concurrency())};
#ifdef __linux__
        cpu_set_t set;
        CPU_ZERO(&set);
        if (sched_getaffinity(0, sizeof(set), &set) == 0) {
            const int aff{CPU_COUNT(&set)};
            if (aff > 0) {
                cores = (cores > 0) ? std::min(cores, aff) : aff;
            }
        }
        if (const auto quota_cores{TryGetLinuxCgroupCpuQuota()}) {
            cores = (cores > 0) ? std::min(cores, *quota_cores) : *quota_cores;
        }
#endif
        return cores;
    }()};
    return effective_cores;
}

std::optional<uint64_t> TryGetTotalRam()
{
    static const auto total_ram{[]() -> std::optional<uint64_t> {
        std::optional<uint64_t> phys_ram;
#ifdef WIN32
        if (MEMORYSTATUSEX m{}; (m.dwLength = sizeof(m), GlobalMemoryStatusEx(&m))) phys_ram = m.ullTotalPhys;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__illumos__) || defined(__linux__)
        if (long p{sysconf(_SC_PHYS_PAGES)}, s{sysconf(_SC_PAGESIZE)}; p > 0 && s > 0) phys_ram = 1ULL * p * s;
#endif
#ifdef __linux__
        if (const auto cg_lim{TryGetLinuxCgroupMemoryLimit()}) {
            phys_ram = phys_ram ? std::min(*phys_ram, *cg_lim) : *cg_lim;
        }
#endif
        return phys_ram;
    }()};
    return total_ram;
}

namespace {
    const auto g_startup_time{SteadyClock::now()};
} // namespace

SteadyClock::duration GetUptime() { return SteadyClock::now() - g_startup_time; }
