// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COMMON_SYSTEM_H
#define BITCOIN_COMMON_SYSTEM_H

#include <bitcoin-build-config.h>

#include <util/time.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

/// Monotonic uptime (not affected by system time changes).
SteadyClock::duration GetUptime();

void SetupEnvironment();
[[nodiscard]] bool SetupNetworking();
#ifndef WIN32
std::string ShellEscape(const std::string& arg);
#endif
#if HAVE_SYSTEM
void runCommand(const std::string& strCommand);
#endif

/**
 * Parse a Linux cgroup memory limit file (`memory.max` or `memory.limit_in_bytes`).
 * Returns std::nullopt when unconstrained ("max", empty, invalid, or kernel sentinel).
 */
std::optional<uint64_t> ParseCgroupMemoryLimit(std::string_view content);

/**
 * Parse a Linux cgroup v2 `cpu.max` file ("<quota> <period>").
 * Returns the effective core count (rounded up, at least 1), or std::nullopt when unconstrained.
 */
std::optional<int> ParseCgroupCpuMax(std::string_view content);

/**
 * Return the number of cores available on the current system (respecting CPU affinity
 * and Linux cgroup CPU quotas when present).
 * @note This does count virtual cores, such as those provided by HyperThreading.
 */
int GetNumCores();

/**
 * Return the total RAM available on the current system, if detectable (respecting
 * Linux cgroup memory limits when present).
 */
std::optional<uint64_t> TryGetTotalRam();

#endif // BITCOIN_COMMON_SYSTEM_H
