// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_CACHES_H
#define BITCOIN_NODE_CACHES_H

#include <kernel/caches.h>
#include <util/byte_units.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>

class ArgsManager;

//! Reserved non-dbcache memory usage.
inline constexpr uint64_t DBCACHE_WARNING_RESERVED_RAM{2_GiB};

namespace node {
uint64_t GetDefaultDBCache();
uint64_t CalculateDbCacheBytes(const ArgsManager& args);
/**
 * Default connect-side block cache budget when `-blockcache` is not explicitly set.
 * Scales smoothly with available RAM headroom (`total_ram - dbcache`) up to 1 GiB
 * on high-RAM hosts while staying bounded by `coins_cache_bytes` (floor 32 MiB).
 */
size_t DefaultBlockCacheBytes(uint64_t coins_cache_bytes, std::optional<uint64_t> total_ram_bytes, uint64_t total_dbcache_bytes);
struct IndexCacheSizes {
    uint64_t tx_index{0};
    uint64_t filter_index{0};
    uint64_t txospender_index{0};
};
struct CacheSizes {
    IndexCacheSizes index;
    kernel::CacheSizes kernel;
};
CacheSizes CalculateCacheSizes(const ArgsManager& args, size_t n_indexes = 0);
constexpr bool ShouldWarnOversizedDbCache(uint64_t dbcache, uint64_t total_ram) noexcept
{
    const uint64_t available_ram{total_ram > DBCACHE_WARNING_RESERVED_RAM ? total_ram - DBCACHE_WARNING_RESERVED_RAM : 0};
    const uint64_t cap{std::max(DEFAULT_KERNEL_CACHE, (available_ram / 4) * 3)};
    return dbcache > cap;
}

void LogOversizedDbCache(const ArgsManager& args) noexcept;
} // namespace node

#endif // BITCOIN_NODE_CACHES_H
