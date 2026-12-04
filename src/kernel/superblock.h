// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_SUPERBLOCK_H
#define BITCOIN_KERNEL_SUPERBLOCK_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * The commit point of a store that keeps its own files: two files, the slots. Each holds the id of
 * the store, a generation and a payload, which says what the store is, under a checksum. A change
 * of the store is made by writing the slot that does not hold it, with the next generation, so
 * that at any moment one slot holds, whatever becomes of the write:
 *
 *   slot = magic (4) | layout version (4) | store id (8) | generation (8) | payload length (4) |
 *          payload | crc32c (4)
 *
 * The store is the slot that holds with the higher generation. A slot that does not hold, torn by
 * a power cut or damaged since, is passed over; the store is then what the other slot says, which
 * is what it was before the write that did not finish. Two slots that hold with one generation, or
 * of two stores, are something no write leaves, and are refused.
 *
 * The payload is the store's own, of any length up to SUPERBLOCK_MAX_PAYLOAD_SIZE. A slot is
 * written whole into a file of its own, and the checksum covers every byte in front of it, so a
 * write that is torn anywhere leaves a slot that does not hold.
 *
 * What is here works on bytes alone; the store that keeps the slots reads and writes them.
 */
namespace kernel {
class SuperblockError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

//! What the slots of one kind of store look like.
struct SuperblockFormat {
    //! The slots are the files <name>.0 and <name>.1.
    std::string name;
    std::array<std::byte, 4> magic;
};

inline constexpr uint32_t SUPERBLOCK_LAYOUT_VERSION{1};
//! The bytes of a slot around its payload.
inline constexpr size_t SUPERBLOCK_OVERHEAD{4 + 4 + 8 + 8 + 4 + 4};
//! A file of a slot's name that is longer than a slot with a payload of this size is no slot.
inline constexpr size_t SUPERBLOCK_MAX_PAYLOAD_SIZE{size_t{1} << 24};

struct SuperblockSlot {
    uint64_t store_id{0};
    uint64_t generation{0};
    std::vector<std::byte> payload;
};

//! One slot as it was read.
struct SuperblockRead {
    //! What the slot holds, if it holds.
    std::optional<SuperblockSlot> slot;
    //! Whether there is a file of the slot's name.
    bool exists{false};
    //! Why the slot does not hold.
    std::string reason;
};
using Superblock = std::array<SuperblockRead, 2>;

std::string SlotName(const SuperblockFormat& format, int index);
std::vector<std::byte> EncodeSlot(const SuperblockFormat& format, const SuperblockSlot& slot);
//! What `bytes` hold as a slot, or nullopt and the reason.
std::optional<SuperblockSlot> DecodeSlot(const SuperblockFormat& format, std::span<const std::byte> bytes, std::string& reason);

//! The slot that is the store. Throws SuperblockError if neither holds, or both with one generation
//! or of two stores.
int ChooseSlot(const Superblock& superblock);
} // namespace kernel

#endif // BITCOIN_KERNEL_SUPERBLOCK_H
