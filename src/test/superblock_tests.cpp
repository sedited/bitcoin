// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <kernel/superblock.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

using kernel::ChooseSlot;
using kernel::DecodeSlot;
using kernel::EncodeSlot;
using kernel::SlotName;
using kernel::SUPERBLOCK_OVERHEAD;
using kernel::Superblock;
using kernel::SuperblockError;
using kernel::SuperblockFormat;
using kernel::SuperblockSlot;

namespace {
const SuperblockFormat FORMAT{
    .name = "superblock",
    .magic = {std::byte{'t'}, std::byte{'e'}, std::byte{'s'}, std::byte{'t'}},
};
constexpr uint64_t STORE_ID{0x0102030405060708};
//! The bytes of a slot of the tests, with its payload of eight bytes.
constexpr size_t SLOT_SIZE{SUPERBLOCK_OVERHEAD + 8};

SuperblockSlot Slot(uint64_t generation, uint64_t value, uint64_t store_id = STORE_ID)
{
    SuperblockSlot slot{.store_id = store_id, .generation = generation, .payload = std::vector<std::byte>(8)};
    WriteLE64(slot.payload.data(), value);
    return slot;
}

//! Write the checksum of a slot anew, over what it now holds.
void Reseal(std::vector<std::byte>& bytes)
{
    WriteLE32(bytes.data() + bytes.size() - 4, crc32c_value(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size() - 4));
}

uint64_t Value(const SuperblockSlot& slot)
{
    BOOST_REQUIRE_EQUAL(slot.payload.size(), 8U);
    return ReadLE64(slot.payload.data());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(superblock_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(slot_encoding)
{
    BOOST_CHECK_EQUAL(SlotName(FORMAT, 0), "superblock.0");
    BOOST_CHECK_EQUAL(SlotName(FORMAT, 1), "superblock.1");
    BOOST_CHECK_EQUAL(SUPERBLOCK_OVERHEAD, 32U);

    const std::vector<std::byte> bytes{EncodeSlot(FORMAT, Slot(7, 0x0123456789abcdef))};
    BOOST_CHECK_EQUAL(bytes.size(), SLOT_SIZE);
    // Where a slot has what.
    BOOST_CHECK(std::equal(FORMAT.magic.begin(), FORMAT.magic.end(), bytes.begin()));
    BOOST_CHECK_EQUAL(ReadLE32(bytes.data() + 4), kernel::SUPERBLOCK_LAYOUT_VERSION);
    BOOST_CHECK_EQUAL(ReadLE64(bytes.data() + 8), STORE_ID);
    BOOST_CHECK_EQUAL(ReadLE64(bytes.data() + 16), 7U);
    BOOST_CHECK_EQUAL(ReadLE32(bytes.data() + 24), 8U);
    BOOST_CHECK_EQUAL(ReadLE64(bytes.data() + 28), 0x0123456789abcdefU);
    std::string reason;
    const auto slot{DecodeSlot(FORMAT, bytes, reason)};
    BOOST_REQUIRE(slot);
    BOOST_CHECK(reason.empty());
    BOOST_CHECK_EQUAL(slot->store_id, STORE_ID);
    BOOST_CHECK_EQUAL(slot->generation, 7U);
    BOOST_CHECK_EQUAL(Value(*slot), 0x0123456789abcdefU);

    // No single bit of a slot can change and the slot still hold.
    for (size_t bit{0}; bit < bytes.size() * 8; ++bit) {
        std::vector<std::byte> flipped{bytes};
        flipped[bit / 8] ^= std::byte(1 << (bit % 8));
        reason.clear();
        BOOST_CHECK(!DecodeSlot(FORMAT, flipped, reason));
        BOOST_CHECK(!reason.empty());
    }
    // Nor does a slot of another length hold, whatever it holds.
    for (size_t size{0}; size < bytes.size(); ++size) {
        BOOST_CHECK(!DecodeSlot(FORMAT, std::span{bytes}.first(size), reason));
    }
    std::vector<std::byte> longer{bytes};
    longer.push_back(std::byte{0});
    BOOST_CHECK(!DecodeSlot(FORMAT, longer, reason));
    BOOST_CHECK(!DecodeSlot(FORMAT, std::vector<std::byte>(SLOT_SIZE), reason));

    // The slots of another kind of store do not hold as slots of this one.
    SuperblockFormat other{FORMAT};
    other.magic[0] = std::byte{'r'};
    BOOST_CHECK(!DecodeSlot(other, bytes, reason));

    // A slot of another layout, or whose payload length is not its own, does not hold, though its
    // checksum does.
    std::vector<std::byte> version{bytes};
    WriteLE32(version.data() + 4, 2);
    Reseal(version);
    BOOST_CHECK(!DecodeSlot(FORMAT, version, reason));
    BOOST_CHECK_EQUAL(reason, "is of layout version 2, not 1");
    for (const uint32_t length : {0U, 7U, 9U, 0xffffffffU}) {
        std::vector<std::byte> said{bytes};
        WriteLE32(said.data() + 24, length);
        Reseal(said);
        BOOST_CHECK(!DecodeSlot(FORMAT, said, reason));
        BOOST_CHECK_EQUAL(reason, strprintf("says its payload has %u bytes, in a slot of %u", length, SLOT_SIZE));
    }
}

BOOST_AUTO_TEST_CASE(payloads_of_any_length)
{
    // A payload is the store's own: none, a few bytes, more than a sector.
    for (const size_t size : {size_t{0}, size_t{1}, size_t{500}, size_t{4096}, size_t{70000}}) {
        SuperblockSlot slot{.store_id = STORE_ID, .generation = 3, .payload = std::vector<std::byte>(size)};
        for (size_t i{0}; i < size; ++i) slot.payload[i] = std::byte(i * 13 + 1);
        const std::vector<std::byte> bytes{EncodeSlot(FORMAT, slot)};
        BOOST_CHECK_EQUAL(bytes.size(), SUPERBLOCK_OVERHEAD + size);
        std::string reason;
        const auto decoded{DecodeSlot(FORMAT, bytes, reason)};
        BOOST_REQUIRE(decoded);
        BOOST_CHECK(decoded->payload == slot.payload);
        // A slot cut short anywhere does not hold.
        for (const size_t cut : {size_t{0}, size_t{4}, size_t{28}, bytes.size() / 2, bytes.size() - 1}) {
            BOOST_CHECK(!DecodeSlot(FORMAT, std::span{bytes}.first(cut), reason));
        }
    }
}

BOOST_AUTO_TEST_CASE(choice)
{
    Superblock superblock;
    superblock[0].reason = "is missing";
    superblock[1].reason = "checksum mismatch";
    BOOST_CHECK_EXCEPTION(ChooseSlot(superblock), SuperblockError, HasReason{"neither slot holds: slot 0 is missing, slot 1 checksum mismatch"});

    superblock[1].slot = Slot(5, 0);
    BOOST_CHECK_EQUAL(ChooseSlot(superblock), 1);
    superblock[0].slot = Slot(4, 0);
    BOOST_CHECK_EQUAL(ChooseSlot(superblock), 1);
    superblock[0].slot = Slot(6, 0);
    BOOST_CHECK_EQUAL(ChooseSlot(superblock), 0);
    superblock[1].slot.reset();
    BOOST_CHECK_EQUAL(ChooseSlot(superblock), 0);

    // No write leaves two slots of one generation, whether they say the same or not.
    superblock[1].slot = Slot(6, 0);
    BOOST_CHECK_EXCEPTION(ChooseSlot(superblock), SuperblockError, HasReason{"both slots hold generation 6"});
    superblock[1].slot = Slot(6, 1);
    BOOST_CHECK_THROW(ChooseSlot(superblock), SuperblockError);

    // Nor does it leave two slots of two stores, whatever their generations.
    superblock[1].slot = Slot(7, 0, STORE_ID + 1);
    BOOST_CHECK_EXCEPTION(ChooseSlot(superblock), SuperblockError, HasReason{"the slots are of two stores"});
    superblock[1].slot = Slot(5, 0, STORE_ID + 1);
    BOOST_CHECK_EXCEPTION(ChooseSlot(superblock), SuperblockError, HasReason{"the slots are of two stores"});
    // A slot alone is the store, whichever store it is of.
    superblock[0].slot.reset();
    BOOST_CHECK_EQUAL(ChooseSlot(superblock), 1);
}

BOOST_AUTO_TEST_SUITE_END()
