// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <compat/compat.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <netbase.h>
#include <netgroup.h>
#include <node/connection_types.h>
#include <node/protocol_version.h>
#include <protocol.h>
#include <random.h>
#include <test/util/logging.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/chaintype.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <semaphore>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

struct LogIPsTestingSetup : public TestingSetup {
    LogIPsTestingSetup()
        : TestingSetup{ChainType::MAIN, {.extra_args = {"-logips"}}} {}
};

BOOST_FIXTURE_TEST_SUITE(net_peer_connection_tests, LogIPsTestingSetup)

static CService ip(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CService{CNetAddr{s}, Params().GetDefaultPort()};
}

struct PeerTest : LogIPsTestingSetup {
/** Create a peer and connect to it. If the optional `address` (IP/CJDNS only) isn't passed, a random address is created. */
void AddPeer(NodeId& id, std::vector<CNode*>& nodes, PeerManager& peerman, ConnmanTestMsg& connman, ConnectionType conn_type, bool onion_peer = false, std::optional<std::string> address = std::nullopt)
{
    CAddress addr{};

    if (address.has_value()) {
        addr = CAddress{MaybeFlipIPv6toCJDNS(LookupNumeric(address.value(), Params().GetDefaultPort())), NODE_NONE};
    } else if (onion_peer) {
        auto tor_addr{m_rng.randbytes(ADDR_TORV3_SIZE)};
        BOOST_REQUIRE(addr.SetSpecial(OnionToString(tor_addr)));
    }

    while (!addr.IsLocal() && !addr.IsRoutable()) {
        addr = CAddress{ip(m_rng.randbits(32)), NODE_NONE};
    }

    BOOST_REQUIRE(addr.IsValid());

    const bool inbound_onion{onion_peer && conn_type == ConnectionType::INBOUND};

    nodes.emplace_back(new CNode{++id,
                                 /*sock=*/nullptr,
                                 addr,
                                 /*nKeyedNetGroupIn=*/0,
                                 /*nLocalHostNonceIn=*/0,
                                 CAddress{},
                                 /*addrNameIn=*/"",
                                 conn_type,
                                 /*inbound_onion=*/inbound_onion,
                                 /*network_key=*/0});
    CNode& node = *nodes.back();
    node.SetCommonVersion(PROTOCOL_VERSION);

    peerman.InitializeNode(node, ServiceFlags(NODE_NETWORK | NODE_WITNESS));
    node.fSuccessfullyConnected = true;

    connman.AddTestNode(node);
}
}; // struct PeerTest

BOOST_FIXTURE_TEST_CASE(test_addnode_getaddednodeinfo_and_connection_detection, PeerTest)
{
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});
    NodeId id{0};
    std::vector<CNode*> nodes;

    // Connect a localhost peer.
    {
        ASSERT_DEBUG_LOG("Added connection to 127.0.0.1:8333 peer=1");
        AddPeer(id, nodes, *peerman, *connman, ConnectionType::MANUAL, /*onion_peer=*/false, /*address=*/"127.0.0.1");
        BOOST_REQUIRE(nodes.back() != nullptr);
    }

    // Call ConnectNode(), which is also called by RPC addnode onetry, for a localhost
    // address that resolves to multiple IPs, including that of the connected peer.
    // The connection attempt should consistently fail due to the check in ConnectNode().
    for (int i = 0; i < 10; ++i) {
        ASSERT_DEBUG_LOG("Not opening a connection to localhost, already connected to 127.0.0.1:8333");
        BOOST_CHECK(!connman->ConnectNodePublic(*peerman, "localhost", ConnectionType::MANUAL));
    }

    // Add 3 more peer connections.
    AddPeer(id, nodes, *peerman, *connman, ConnectionType::OUTBOUND_FULL_RELAY);
    AddPeer(id, nodes, *peerman, *connman, ConnectionType::BLOCK_RELAY, /*onion_peer=*/true);
    AddPeer(id, nodes, *peerman, *connman, ConnectionType::INBOUND);

    // Add a CJDNS peer connection.
    AddPeer(id, nodes, *peerman, *connman, ConnectionType::INBOUND, /*onion_peer=*/false,
            /*address=*/"[fc00:3344:5566:7788:9900:aabb:ccdd:eeff]:1234");
    BOOST_CHECK(nodes.back()->IsInboundConn());
    BOOST_CHECK_EQUAL(nodes.back()->ConnectedThroughNetwork(), Network::NET_CJDNS);

    BOOST_TEST_MESSAGE("Call AddNode() for all the peers");
    for (auto node : connman->TestNodes()) {
        BOOST_CHECK(connman->AddNode({/*m_added_node=*/node->addr.ToStringAddrPort(), /*m_use_v2transport=*/true}));
        BOOST_TEST_MESSAGE(strprintf("peer id=%s addr=%s", node->GetId(), node->addr.ToStringAddrPort()));
    }

    BOOST_TEST_MESSAGE("\nCall AddNode() with 2 addrs resolving to existing localhost addnode entry; neither should be added");
    BOOST_CHECK(!connman->AddNode({/*m_added_node=*/"127.0.0.1", /*m_use_v2transport=*/true}));
    // OpenBSD doesn't support the IPv4 shorthand notation with omitted zero-bytes.
#if !defined(__OpenBSD__)
    BOOST_CHECK(!connman->AddNode({/*m_added_node=*/"127.1", /*m_use_v2transport=*/true}));
#endif

    BOOST_TEST_MESSAGE("\nExpect GetAddedNodeInfo to return expected number of peers with `include_connected` true/false");
    BOOST_CHECK_EQUAL(connman->GetAddedNodeInfo(/*include_connected=*/true).size(), nodes.size());
    BOOST_CHECK(connman->GetAddedNodeInfo(/*include_connected=*/false).empty());

    // Test AddedNodesContain()
    for (auto node : connman->TestNodes()) {
        BOOST_CHECK(connman->AddedNodesContain(node->addr));
    }
    AddPeer(id, nodes, *peerman, *connman, ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(!connman->AddedNodesContain(nodes.back()->addr));

    BOOST_TEST_MESSAGE("\nPrint GetAddedNodeInfo contents:");
    for (const auto& info : connman->GetAddedNodeInfo(/*include_connected=*/true)) {
        BOOST_TEST_MESSAGE(strprintf("\nadded node: %s", info.m_params.m_added_node));
        BOOST_TEST_MESSAGE(strprintf("connected: %s", info.fConnected));
        if (info.fConnected) {
            BOOST_TEST_MESSAGE(strprintf("IP address: %s", info.resolvedAddress.ToStringAddrPort()));
            BOOST_TEST_MESSAGE(strprintf("direction: %s", info.fInbound ? "inbound" : "outbound"));
        }
    }

    BOOST_TEST_MESSAGE("\nCheck that all connected peers are correctly detected as connected");
    for (const auto& node : connman->TestNodes()) {
        BOOST_CHECK(connman->AlreadyConnectedToAddressPublic(node->addr));
    }

    // Clean up
    for (auto node : connman->TestNodes()) {
        peerman->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_FIXTURE_TEST_CASE(test_temp_ibd_helper_batch_dial, PeerTest)
{
    auto make_loopback_listener = [](const std::string& ip_str) -> std::pair<std::unique_ptr<Sock>, CService> {
        CService bind_addr{LookupNumeric(ip_str, 0)};
        if (!bind_addr.IsValid()) return {};
        auto sock = CreateSockOS(bind_addr.GetSAFamily(), SOCK_STREAM, IPPROTO_TCP);
        if (!sock) return {};
        struct sockaddr_storage sa;
        socklen_t len = sizeof(sa);
        if (!bind_addr.GetSockAddr(reinterpret_cast<struct sockaddr*>(&sa), &len)) return {};
        if (sock->Bind(reinterpret_cast<const struct sockaddr*>(&sa), len) != 0) return {};
        if (sock->Listen(4) != 0) return {};
        CService bound{GetBindAddress(*sock)};
        if (!bound.IsValid() || bound.GetPort() == 0) return {};
        return {std::move(sock), bound};
    };

    auto [listener1, addr1] = make_loopback_listener("127.0.0.1");
    BOOST_REQUIRE(listener1 != nullptr);

    // Use a second distinct loopback IPv4 address on Linux, or IPv6 ::1 as fallback.
    auto [listener2, addr2] = make_loopback_listener("127.0.0.2");
    if (!listener2) {
        std::tie(listener2, addr2) = make_loopback_listener("::1");
    }
    BOOST_REQUIRE(listener2 != nullptr);

    // Reserve an ephemeral port on a distinct loopback IP and immediately close it so
    // non-blocking connect() gets connection refused without blocking live dials.
    CService refused_addr;
    {
        auto [tmp_sock, tmp_addr] = make_loopback_listener("127.0.0.3");
        if (!tmp_sock && addr2.IsIPv4()) {
            std::tie(tmp_sock, tmp_addr) = make_loopback_listener("::1");
        }
        if (!tmp_sock) {
            std::tie(tmp_sock, tmp_addr) = make_loopback_listener("127.0.0.1");
        }
        BOOST_REQUIRE(tmp_sock != nullptr);
        refused_addr = tmp_addr;
    }

    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});
    CConnman::Options opts;
    opts.m_msgproc = peerman.get();
    opts.nReceiveFloodSize = DEFAULT_MAXRECEIVEBUFFER * 1000;
    opts.nSendBufferMaxSize = DEFAULT_MAXSENDBUFFER * 1000;
    connman->Init(opts);

    std::counting_semaphore<> ibd_sem{4};
    std::vector<ConnmanTestMsg::TempIBDDialCandidate> candidates;
    candidates.push_back(ConnmanTestMsg::TempIBDDialCandidate{
        .addr = CAddress{addr1, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
        .grant = CountingSemaphoreGrant<>(ibd_sem, /*fTry=*/true),
        .use_v2transport = false,
        .count_failure = false,
    });
    candidates.push_back(ConnmanTestMsg::TempIBDDialCandidate{
        .addr = CAddress{refused_addr, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
        .grant = CountingSemaphoreGrant<>(ibd_sem, /*fTry=*/true),
        .use_v2transport = false,
        .count_failure = false,
    });
    candidates.push_back(ConnmanTestMsg::TempIBDDialCandidate{
        .addr = CAddress{addr2, ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_P2P_V2)},
        .grant = CountingSemaphoreGrant<>(ibd_sem, /*fTry=*/true),
        .use_v2transport = true,
        .count_failure = false,
    });
    // Duplicate IP of listener1 must be skipped and release its semaphore grant cleanly.
    candidates.push_back(ConnmanTestMsg::TempIBDDialCandidate{
        .addr = CAddress{addr1, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
        .grant = CountingSemaphoreGrant<>(ibd_sem, /*fTry=*/true),
        .use_v2transport = false,
        .count_failure = false,
    });
    for (const auto& cand : candidates) {
        BOOST_REQUIRE(cand.grant);
    }

    const size_t connected{connman->DialTempIBDHelpersBatchPublic(candidates, std::chrono::milliseconds{2000})};
    candidates.clear();
    BOOST_CHECK_EQUAL(connected, 2U);

    // Both live listeners should have accepted connections and created temporary IBD helper nodes.
    BOOST_REQUIRE(listener1->Wait(std::chrono::milliseconds{1000}, Sock::RecvEvent));
    BOOST_CHECK(listener1->Accept(nullptr, nullptr) != nullptr);
    BOOST_REQUIRE(listener2->Wait(std::chrono::milliseconds{1000}, Sock::RecvEvent));
    BOOST_CHECK(listener2->Accept(nullptr, nullptr) != nullptr);

    const auto nodes{connman->TestNodes()};
    BOOST_REQUIRE_EQUAL(nodes.size(), 2U);
    for (CNode* node : nodes) {
        BOOST_CHECK(node->IsBlockOnlyConn());
        BOOST_CHECK(node->IsTempIBDHelperConn());
        BOOST_CHECK(!node->IsFullOutboundConn());
    }

    // Two grants belong to the two live helper nodes; the refused and duplicate candidates
    // must have already released their permits back to ibd_sem.
    {
        CountingSemaphoreGrant<> g1(ibd_sem, /*fTry=*/true);
        CountingSemaphoreGrant<> g2(ibd_sem, /*fTry=*/true);
        CountingSemaphoreGrant<> g3(ibd_sem, /*fTry=*/true);
        BOOST_CHECK(g1);
        BOOST_CHECK(g2);
        BOOST_CHECK(!g3);
    }

    // Inactive network must immediately decline dials and release all grants.
    connman->SetNetworkActive(false);
    {
        std::vector<ConnmanTestMsg::TempIBDDialCandidate> inactive_batch;
        inactive_batch.push_back(ConnmanTestMsg::TempIBDDialCandidate{
            .addr = CAddress{addr1, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
            .grant = CountingSemaphoreGrant<>(ibd_sem, /*fTry=*/true),
            .use_v2transport = false,
            .count_failure = false,
        });
        BOOST_CHECK_EQUAL(connman->DialTempIBDHelpersBatchPublic(inactive_batch, std::chrono::milliseconds{500}), 0U);
    }

    for (auto node : connman->TestNodes()) {
        peerman->FinalizeNode(*node);
    }
    connman->ClearTestNodes();

    // All four semaphore permits must now be available again.
    std::vector<CountingSemaphoreGrant<>> final_grants;
    for (int i = 0; i < 4; ++i) {
        final_grants.emplace_back(ibd_sem, /*fTry=*/true);
        BOOST_CHECK(final_grants.back());
    }
}

BOOST_AUTO_TEST_SUITE_END()
