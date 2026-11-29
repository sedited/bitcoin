// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_BACKEND_H
#define BITCOIN_TXDB_BACKEND_H

#include <coins.h>
#include <uint256.h>

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

struct CoinsViewOptions;
struct DBParams;

/**
 * What CCoinsViewDB keeps the coins in. The members are CCoinsViewDB's own, which say what each
 * does; a backend throws std::runtime_error where the database fails.
 */
class CoinsDbBackend
{
public:
    virtual ~CoinsDbBackend() = default;

    virtual std::optional<Coin> GetCoin(const COutPoint& outpoint) const = 0;
    virtual bool HaveCoin(const COutPoint& outpoint) const = 0;
    virtual uint256 GetBestBlock() const = 0;
    virtual std::vector<uint256> GetHeadBlocks() const = 0;
    virtual void BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) = 0;
    virtual void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) = 0;
    virtual void WriteCoins(const std::vector<CoinWrite>& writes) = 0;
    virtual std::unique_ptr<CCoinsViewCursor> Cursor() const = 0;
    virtual bool NeedsUpgrade() = 0;
    virtual size_t EstimateSize() const = 0;
    //! Returns when the database is as compact as it gets, or when that has been asked for.
    virtual void CompactFull() = 0;
    virtual std::optional<std::string> GetProperty(const std::string& property) = 0;
    //! Set by a database that keeps the coins in parts by the leading bits of a SipHash of the txid:
    //! the keys of that hash.
    virtual std::optional<std::pair<uint64_t, uint64_t>> ShardSalt() const { return std::nullopt; }
    //! How many those parts are, each written to on its own; 0 without them.
    virtual uint32_t ShardParts() const { return 0; }
    //! The write calls of one run that a database of parts has room for; 0 for any number.
    virtual uint32_t RunCalls() const { return 0; }
};

//! The coins as keys of a LevelDB database.
std::unique_ptr<CoinsDbBackend> MakeLevelDbCoins(const DBParams& db_params, const CoinsViewOptions& options);
//! The coins in a coins database of pages (coinsdb::Engine). Of the parameters it takes where the
//! files are or that they are in memory, whether to wipe them, whether to obfuscate, and whether
//! to compact at once; it keeps no cache of its own.
std::unique_ptr<CoinsDbBackend> MakeEngineCoins(const DBParams& db_params, const CoinsViewOptions& options);

#endif // BITCOIN_TXDB_BACKEND_H
