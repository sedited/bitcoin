// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <common/system.h>
#include <util/byte_units.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(system_ram_tests)

BOOST_AUTO_TEST_CASE(total_ram)
{
    const auto total{TryGetTotalRam()};
    BOOST_REQUIRE(total);
    BOOST_CHECK_GE(*total, 1_GiB);
    BOOST_CHECK_LT(*total, 10'000_GiB); // ~10 TiB memory is unlikely
    BOOST_CHECK_GE(GetNumCores(), 1);
}

BOOST_AUTO_TEST_CASE(cgroup_parsers)
{
    BOOST_CHECK(!ParseCgroupMemoryLimit(""));
    BOOST_CHECK(!ParseCgroupMemoryLimit("max\n"));
    BOOST_CHECK(!ParseCgroupMemoryLimit("0"));
    BOOST_CHECK(!ParseCgroupMemoryLimit("9223372036854771712\n")); // cgroup v1 unlimited sentinel
    BOOST_CHECK(!ParseCgroupMemoryLimit("abc"));
    const auto mem_12g = ParseCgroupMemoryLimit("12884901888\n");
    BOOST_REQUIRE(mem_12g);
    BOOST_CHECK_EQUAL(*mem_12g, 12_GiB);

    BOOST_CHECK(!ParseCgroupCpuMax(""));
    BOOST_CHECK(!ParseCgroupCpuMax("max 100000\n"));
    BOOST_CHECK(!ParseCgroupCpuMax("0 100000"));
    BOOST_CHECK(!ParseCgroupCpuMax("-1 100000"));
    BOOST_CHECK(!ParseCgroupCpuMax("800000 0"));
    BOOST_CHECK_EQUAL(ParseCgroupCpuMax("800000 100000\n").value_or(0), 8);
    BOOST_CHECK_EQUAL(ParseCgroupCpuMax("450000 100000").value_or(0), 5);
    BOOST_CHECK_EQUAL(ParseCgroupCpuMax("50000 100000").value_or(0), 1);
}

BOOST_AUTO_TEST_SUITE_END()
