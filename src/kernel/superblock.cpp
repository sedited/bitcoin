// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/superblock.h>

#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>
#include <cstring>

namespace kernel {
namespace {
uint32_t Checksum(std::span<const std::byte> bytes)
{
    return crc32c_value(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}
} // namespace

std::string SlotName(const SuperblockFormat& format, int index)
{
    Assert(index == 0 || index == 1);
    return strprintf("%s.%d", format.name, index);
}

std::vector<std::byte> EncodeSlot(const SuperblockFormat& format, const SuperblockSlot& slot)
{
    Assert(slot.payload.size() <= SUPERBLOCK_MAX_PAYLOAD_SIZE);
    std::vector<std::byte> bytes(SUPERBLOCK_OVERHEAD + slot.payload.size());
    std::memcpy(bytes.data(), format.magic.data(), 4);
    WriteLE32(bytes.data() + 4, SUPERBLOCK_LAYOUT_VERSION);
    WriteLE64(bytes.data() + 8, slot.store_id);
    WriteLE64(bytes.data() + 16, slot.generation);
    WriteLE32(bytes.data() + 24, uint32_t(slot.payload.size()));
    if (!slot.payload.empty()) std::memcpy(bytes.data() + 28, slot.payload.data(), slot.payload.size());
    WriteLE32(bytes.data() + bytes.size() - 4, Checksum(std::span{bytes}.first(bytes.size() - 4)));
    return bytes;
}

std::optional<SuperblockSlot> DecodeSlot(const SuperblockFormat& format, std::span<const std::byte> bytes, std::string& reason)
{
    if (bytes.size() < SUPERBLOCK_OVERHEAD) {
        reason = strprintf("has %u bytes, fewer than a slot has", bytes.size());
        return std::nullopt;
    }
    if (!std::equal(format.magic.begin(), format.magic.end(), bytes.begin())) {
        reason = "does not start with the magic bytes";
        return std::nullopt;
    }
    // The checksum first: a slot torn or damaged anywhere fails it, whatever its fields say.
    if (ReadLE32(bytes.data() + bytes.size() - 4) != Checksum(bytes.first(bytes.size() - 4))) {
        reason = "checksum mismatch";
        return std::nullopt;
    }
    if (const uint32_t version{ReadLE32(bytes.data() + 4)}; version != SUPERBLOCK_LAYOUT_VERSION) {
        reason = strprintf("is of layout version %u, not %u", version, SUPERBLOCK_LAYOUT_VERSION);
        return std::nullopt;
    }
    if (const uint32_t length{ReadLE32(bytes.data() + 24)}; length != bytes.size() - SUPERBLOCK_OVERHEAD) {
        reason = strprintf("says its payload has %u bytes, in a slot of %u", length, bytes.size());
        return std::nullopt;
    }
    SuperblockSlot slot;
    slot.store_id = ReadLE64(bytes.data() + 8);
    slot.generation = ReadLE64(bytes.data() + 16);
    slot.payload.assign(bytes.begin() + 28, bytes.end() - 4);
    return slot;
}

int ChooseSlot(const Superblock& superblock)
{
    const auto& [first, second]{superblock};
    if (!first.slot && !second.slot) {
        throw SuperblockError{strprintf("neither slot holds: slot 0 %s, slot 1 %s", first.reason, second.reason)};
    }
    if (!first.slot) return 1;
    if (!second.slot) return 0;
    if (first.slot->store_id != second.slot->store_id) {
        throw SuperblockError{"the slots are of two stores"};
    }
    if (first.slot->generation == second.slot->generation) {
        throw SuperblockError{strprintf("both slots hold generation %u", first.slot->generation)};
    }
    return first.slot->generation > second.slot->generation ? 0 : 1;
}
} // namespace kernel
