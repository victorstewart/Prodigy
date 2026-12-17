// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// This executable is intentionally privileged. Its wrapper supplies an empty
// private bpffs mounted at /sys/fs/bpf and a private network namespace.
#include <net/if.h>
#include <prodigy/dev/tests/test_signal.h>
#include <prodigy/dev/tests/test_host_path_guard.h>
#include <arpa/inet.h>
#include <networking/includes.h>
#include <services/debug.h>

#include <ebpf/program.h>
#include <networking/netlink.h>
#include <networking/veth.h>

#include <bpf/bpf.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <switchboard/host.tcx.retention.h>
#include <switchboard/container.link.ingress.retention.h>

#include <atomic>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <filesystem>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

class TestSuite {
public:
  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

class SwitchboardRingTestAccess {
public:
  static bool warmPrimary(Switchboard& board, uint32_t programID, String& object)
  {
    return board.handoffRetainedPrimaryBalancer(XDP_FLAGS_SKB_MODE, programID, object);
  }

  static bool primaryUsesMaps(Switchboard& board, BPFProgram& prior)
  {
    return board.bpf_router &&
           Switchboard::programMapIDsEqual(board.bpf_router->prog_fd, prior.prog_fd);
  }

  static bool matchBTF(const btf *left, uint32_t leftID, const btf *right, uint32_t rightID)
  {
    return Switchboard::retainedPrimaryBalancerBTFTypeMatches(left, leftID, right, rightID);
  }

  static void installFixtureOwner(Switchboard& board, BPFProgram& owner, EthDevice& secondary, uint32_t programID)
  {
    board.bpf_router = &owner;
    board.additionalIngressEth = &secondary;
    board.additionalIngressIfidx = secondary.ifidx;
    board.additionalIngressXDPProgramID = programID;
    board.additionalIngressXDPAttached = true;
  }
};

static bool verifiedDisposableKVMBoundary()
{
  if (!verifiedDisposableLinuxMarker()) return false;

  FILE *virt = ::popen("/usr/bin/systemd-detect-virt --vm", "r");
  char virtualization[32] = {};
  const bool kvm = virt && std::fgets(virtualization, sizeof(virtualization), virt) &&
                   std::strcmp(virtualization, "kvm\n") == 0;
  const int virtStatus = virt ? ::pclose(virt) : -1;
  return kvm && virtStatus == 0;
}

static bool createPrivateVeth(VethPair& pair, const char *hostName = "hosttcx0", const char *peerName = "hosttcx1")
{
  pair.host.ifidx = 0;
  pair.peer.ifidx = 0;
  std::memset(pair.host.mac, 0, sizeof(pair.host.mac));
  std::memset(pair.peer.mac, 0, sizeof(pair.peer.mac));
  pair.host.name.assign(hostName);
  pair.peer.name.assign(peerName);
  pair.socket.configure();
  pair.createPair(-1);
  if (pair.host.ifidx == 0 || pair.peer.ifidx == 0) return false;
  pair.host.socket.configure();
  pair.peer.socket.configure();
  pair.host.bringUp();
  pair.peer.bringUp();
  return true;
}

static bool attachHostRouters(NetDevice& device, String& ingressObjectPath, String& egressObjectPath)
{
  BPFProgram *egress = device.attachBPF(BPF_TCX_EGRESS, egressObjectPath, "host_egress"_ctv,
                                        [](struct bpf_object *object, Vector<int>&) {
                                          switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
                                        });
  if (egress == nullptr || switchboardPinWormholeFlowMaps(egress, device.ifidx) == false) return false;

  BPFProgram *ingress = device.attachBPF(BPF_TCX_INGRESS, ingressObjectPath, "host_ingress"_ctv,
                                         [&device](struct bpf_object *object, Vector<int>& innerMapFDs) {
                                           switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
                                           (void)switchboardReusePinnedWormholeFlowMaps(object, device.ifidx, innerMapFDs);
                                         });
  return ingress != nullptr && switchboardProgramUsesPinnedWormholeFlowMaps(ingress, device.ifidx);
}

// AF_PACKET verifies delivery on the attached veth, and the map counter
// independently identifies the program executed by each marked frame.
static bool exchangeVethFrame(const VethPair& pair, uint8_t marker, int counterFD, uint32_t expected)
{
  constexpr uint16_t protocol = 0x88b5; // IEEE local experimental EtherType
  const int receiver = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(protocol));
  const int sender = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(protocol));
  sockaddr_ll host = {};
  host.sll_family = AF_PACKET;
  host.sll_protocol = htons(protocol);
  host.sll_ifindex = int(pair.host.ifidx);
  sockaddr_ll peer = host;
  peer.sll_ifindex = int(pair.peer.ifidx);
  peer.sll_halen = ETH_ALEN;
  std::memcpy(peer.sll_addr, pair.host.mac, ETH_ALEN);
  struct Frame {
    ethhdr ethernet;
    uint8_t payload[46];
  } frame = {}, received = {};
  std::memcpy(frame.ethernet.h_dest, pair.host.mac, ETH_ALEN);
  std::memcpy(frame.ethernet.h_source, pair.peer.mac, ETH_ALEN);
  frame.ethernet.h_proto = htons(protocol);
  frame.payload[0] = marker;
  pollfd poller = {.fd = receiver, .events = POLLIN, .revents = 0};
  const bool delivered = receiver >= 0 && sender >= 0 &&
      ::bind(receiver, reinterpret_cast<sockaddr *>(&host), sizeof(host)) == 0 &&
      ::sendto(sender, &frame, sizeof(frame), 0, reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) == ssize_t(sizeof(frame)) &&
      ::poll(&poller, 1, 1000) == 1 &&
      ::recv(receiver, &received, sizeof(received), 0) == ssize_t(sizeof(received)) &&
      std::memcmp(&frame, &received, sizeof(frame)) == 0;
  uint32_t key = 0, count = 0;
  const bool counted = delivered && bpf_map_lookup_elem(counterFD, &key, &count) == 0 && count == expected;
  if (sender >= 0) ::close(sender);
  if (receiver >= 0) ::close(receiver);
  return counted;
}

// The test runs in a disposable network namespace. Bound-socket route rules
// send locally addressed traffic across the veth instead of shortcutting over lo.
class HandoffFlow {
  int client = -1, listener = -1, accepted = -1;
public:
  ~HandoffFlow()
  {
    if (accepted >= 0) ::close(accepted);
    if (client >= 0) ::close(client);
    if (listener >= 0) ::close(listener);
  }

  static bool configurePrivateRoutes()
  {
    return ::system(R"(set -e
ip link set lo up
ip -6 addr add fd00:4321::1/64 dev handoff0 nodad
ip -6 addr add fd00:4321::2/64 dev handoff1 nodad
ip -6 route add fd00:4321::2/128 dev handoff0 table 101
ip -6 route add fd00:4321::1/128 dev handoff1 table 102
ip -6 rule add pref 1 oif handoff0 table 101
ip -6 rule add pref 2 oif handoff1 table 102
ip -6 rule add pref 5 table local
ip -6 rule del pref 0)") == 0;
  }

  bool open(int type = SOCK_STREAM)
  {
    auto bindEndpoint = [type](int& sock, const char *device, const char *address, sockaddr_in6& endpoint) {
      endpoint.sin6_family = AF_INET6;
      sock = ::socket(AF_INET6, type | SOCK_CLOEXEC, 0);
      timeval timeout = {.tv_sec = 2, .tv_usec = 0};
      return sock >= 0 && ::inet_pton(AF_INET6, address, &endpoint.sin6_addr) == 1 &&
          ::setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, device, std::strlen(device) + 1) == 0 &&
          ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0 &&
          ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
          ::bind(sock, reinterpret_cast<sockaddr *>(&endpoint), sizeof(endpoint)) == 0;
    };
    sockaddr_in6 server = {}, peer = {};
    socklen_t length = sizeof(server);
    if (!bindEndpoint(listener, "handoff0", "fd00:4321::1", server) ||
        (type == SOCK_STREAM && ::listen(listener, 1) != 0) ||
        ::getsockname(listener, reinterpret_cast<sockaddr *>(&server), &length) != 0 ||
        !bindEndpoint(client, "handoff1", "fd00:4321::2", peer) ||
        ::connect(client, reinterpret_cast<sockaddr *>(&server), sizeof(server)) != 0) return false;
    if (type == SOCK_STREAM)
      return (accepted = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC)) >= 0;

    // Connect both directions of the same UDP tuple for the entire handoff.
    accepted = listener;
    listener = -1;
    return ::getsockname(client, reinterpret_cast<sockaddr *>(&peer), &length) == 0 &&
        ::connect(accepted, reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) == 0;
  }

  bool exchange(uint32_t marker)
  {
    uint32_t value = 0;
    // MSG_TRUNC reports the actual datagram length, including oversized echoes.
    const int flags = listener < 0 ? MSG_TRUNC : MSG_WAITALL;
    return ::send(client, &marker, sizeof(marker), MSG_NOSIGNAL) == sizeof(marker) &&
        ::recv(accepted, &value, sizeof(value), flags) == sizeof(value) && value == marker &&
        ::send(accepted, &value, sizeof(value), MSG_NOSIGNAL) == sizeof(value) &&
        ::recv(client, &value, sizeof(value), flags) == sizeof(value) && value == marker;
  }
};

static bool testPrimaryBalancerWarmReuse(TestSuite& suite, const char *balancerPath, const char *hostPath)
{
  const auto makeBTF = [](uint32_t memberOffset, bool precedingType) {
    using BTF = std::unique_ptr<btf, decltype(&btf__free)>;
    BTF result(btf__new_empty(), btf__free);
    if (libbpf_get_error(result.get())) (void)result.release();
    if (result == nullptr) return std::pair{std::move(result), -1};
    if (precedingType && btf__add_int(result.get(), "different_object_prefix", 1, 0) < 0)
      return std::pair{std::move(result), -1};
    const int integer = btf__add_int(result.get(), "uint32", 4, 0);
    const int structure = btf__add_struct(result.get(), "fixture_reply", 8);
    const int field = btf__add_field(result.get(), "owner", integer, memberOffset, 0);
    return std::pair{std::move(result), integer > 0 && field == 0 ? structure : -1};
  };
  auto [first, firstID] = makeBTF(0, false);
  auto [equivalent, equivalentID] = makeBTF(0, true);
  auto [wrongLayout, wrongID] = makeBTF(32, true);
  suite.expect(firstID > 0 && equivalentID > 0 && wrongID > 0 && firstID != equivalentID &&
                 SwitchboardRingTestAccess::matchBTF(first.get(), firstID, equivalent.get(), equivalentID) &&
                 !SwitchboardRingTestAccess::matchBTF(first.get(), firstID, wrongLayout.get(), wrongID),
               "warm_primary_compares_structural_btf_and_rejects_same_size_wrong_layout");
  if (suite.failed != 0) return false;

  VethPair pair = {};
  if (!createPrivateVeth(pair, "handoff0", "handoff1")) return false;
  EthDevice primary;
  primary.setDevice(pair.host.name);
  String balancer, host;
  balancer.assign(balancerPath);
  host.assign(hostPath);
  BPFProgram hostReplyOwner = {};
  if (!hostReplyOwner.load(host, "host_egress"_ctv, [](bpf_object *object, Vector<int>&) {
        switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
      }) || !switchboardPinWhiteholeReplyFlowMap(&hostReplyOwner, primary.ifidx)) return false;

  const auto loadBalancer = [&](BPFProgram& program, bool reusePinnedReply, uint32_t& id) {
    bool reused = !reusePinnedReply;
    uint64_t tag = 0;
    return program.load(balancer, "bal_ingress"_ctv, [&](bpf_object *object, Vector<int>& retainedFDs) {
      switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
      if (reusePinnedReply)
        reused = switchboardReusePinnedWhiteholeReplyFlowMap(object, primary.ifidx, retainedFDs);
    }) && reused && Switchboard::primaryBalancerProgramIdentity(program.prog_fd, id, tag);
  };
  uint32_t wrongMapProgramID = 0, expectedProgramID = 0;
  BPFProgram wrongMapProgram = {};
  BPFProgram predecessor = {};
  if (!loadBalancer(wrongMapProgram, false, wrongMapProgramID) || !loadBalancer(predecessor, true, expectedProgramID))
    return false;
  if (bpf_xdp_attach(primary.ifidx, wrongMapProgram.prog_fd, XDP_FLAGS_SKB_MODE, nullptr) != 0) return false;
  Switchboard rejected(primary);
  uint32_t attached = 0;
  suite.expect(!SwitchboardRingTestAccess::warmPrimary(rejected, wrongMapProgramID, balancer) &&
                 bpf_xdp_query_id(primary.ifidx, XDP_FLAGS_SKB_MODE, &attached) == 0 && attached == wrongMapProgramID,
               "warm_primary_rejects_wrong_pinned_map_identity_and_keeps_predecessor");
  if (suite.failed != 0) return false;
  bpf_xdp_attach_opts replace = {};
  replace.sz = sizeof(replace);
  replace.old_prog_fd = wrongMapProgram.prog_fd;
  if (bpf_xdp_attach(primary.ifidx, predecessor.prog_fd, XDP_FLAGS_SKB_MODE, &replace) != 0) return false;

  Switchboard adopted(primary);
  const bool handedOff = SwitchboardRingTestAccess::warmPrimary(adopted, expectedProgramID, balancer);
  suite.expect(handedOff && bpf_xdp_query_id(primary.ifidx, XDP_FLAGS_SKB_MODE, &attached) == 0 &&
                 attached != expectedProgramID && SwitchboardRingTestAccess::primaryUsesMaps(adopted, predecessor),
               "warm_primary_reuses_every_live_map_with_sparse_development_and_shared_reply_abi");
  return suite.failed == 0;
}

static bool testDurablePrimaryBalancerHandoff(TestSuite& suite, const char *sourcePath, const char *targetPath, bool commit,
                                             const char *installedSource = nullptr)
{
  VethPair pair = {};
  if (!createPrivateVeth(pair, "handoff0", "handoff1")) return false;
  EthDevice primary, secondary;
  primary.setDevice(pair.host.name);
  secondary.setDevice(pair.peer.name);
  String source, target, sourceSHA, targetSHA, failure, bindingSHA;
  source.assign(sourcePath); target.assign(targetPath);
  const bool approved = prodigyComputeFileSHA256Hex(source, sourceSHA, &failure) &&
      prodigyComputeFileSHA256Hex(target, targetSHA, &failure) && sourceSHA != targetSHA &&
      prodigyComputeSHA256Hex("private-bpf-handoff-journal-test"_ctv, bindingSHA, &failure);
  suite.expect(approved, "primary_handoff_uses_distinct_exact_approved_object_bytes");
  if (!approved) return false;

  BPFProgram predecessor = {};
  String installedPath;
  installedPath.assign(installedSource ? installedSource : sourcePath);
  String installedSHA;
  if (!prodigyComputeFileSHA256Hex(installedPath, installedSHA, &failure) || installedSHA != sourceSHA ||
      !predecessor.load(installedPath, "bal_ingress"_ctv, [](bpf_object *object, Vector<int>&) {
        switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
      })) return false;
  uint32_t predecessorID = 0;
  uint64_t predecessorTag = 0;
  const bool installed = Switchboard::primaryBalancerProgramIdentity(predecessor.prog_fd, predecessorID, predecessorTag) &&
      bpf_xdp_attach(primary.ifidx, predecessor.prog_fd, XDP_FLAGS_SKB_MODE, nullptr) == 0 &&
      bpf_xdp_attach(secondary.ifidx, predecessor.prog_fd, XDP_FLAGS_SKB_MODE, nullptr) == 0;
  suite.expect(installed, "primary_handoff_private_interfaces_share_original_program");
  if (!installed) return false;

  HandoffFlow established;
  const bool connected = HandoffFlow::configurePrivateRoutes() && established.open() && established.exchange(1);
  suite.expect(connected, "primary_handoff_predecessor_serves_real_tcp");
  if (!connected) return false;

  std::string journalPathTemplate = prodigyTestScratchTemplate("prodigy-primary-balancer-handoff-XXXXXX");
  char *journalPath = journalPathTemplate.data();
  const int created = ::mkstemp(journalPath);
  if (created < 0) return false;
  (void)::close(created);
  String path;
  path.assign(journalPath);
  using Journal = ProdigyPrimaryBalancerHandoffJournal;
  const uint128_t operationID = 0xbfb0;
  const pid_t child = ::fork();
  if (child == 0)
  {
    Switchboard sourceOwner(primary);
    SwitchboardRingTestAccess::installFixtureOwner(sourceOwner, predecessor, secondary, predecessorID);
    Journal journal;
    journal.sourceBundleSHA256 = sourceSHA;
    journal.targetBundleSHA256 = targetSHA;
    journal.sourceObjectSHA256 = sourceSHA;
    if (!sourceOwner.preparePrimaryBalancerHandoff(operationID, bindingSHA, source, sourceSHA, target, targetSHA,
                                                   journal.receipt, &failure) ||
        journal.receipt.predecessorTag == journal.receipt.successorTag ||
        !journal.persist(path, failure) ||
        !sourceOwner.reconcilePrimaryBalancerHandoff(journal.receipt, true, target, &failure))
    {
      std::fprintf(stderr, "primary handoff child failed: %s\n", failure.c_str());
      _exit(3);
    }
    // A process death after readback and before persisting the new phase
    // leaves the prepared journal and the live successor to reconcile.
    ::raise(SIGKILL);
    _exit(4);
  }

  int status = 0;
  const bool childDied = child > 0 && ::waitpid(child, &status, 0) == child &&
      WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
  suite.expect(childDied, "primary_handoff_process_dies_after_kernel_readback_before_journal_update");
  Journal journal;
  const bool recovered = Journal::load(path, journal, failure) == Journal::LoadResult::valid &&
      journal.receipt.operationID == operationID &&
      journal.receipt.phase == Switchboard::PrimaryBalancerHandoffReceipt::Phase::prepared;
  using Phase = Switchboard::PrimaryBalancerHandoffReceipt::Phase;
  String pinRoot = Switchboard::primaryBalancerHandoffPin(operationID, "");
  String oldPin = Switchboard::primaryBalancerHandoffPin(operationID, "/predecessor");
  String newPin = Switchboard::primaryBalancerHandoffPin(operationID, "/successor");
  const auto pinsMatch = [&] {
    const Switchboard::PrimaryBalancerProgramFD oldProgram{bpf_obj_get(oldPin.c_str())};
    const Switchboard::PrimaryBalancerProgramFD newProgram{bpf_obj_get(newPin.c_str())};
    return Switchboard::primaryBalancerProgramMatches(oldProgram.fd, journal.receipt.predecessorPrimaryProgramID,
                                                       journal.receipt.predecessorTag) &&
           Switchboard::primaryBalancerProgramMatches(newProgram.fd, journal.receipt.successorPrimaryProgramID,
                                                       journal.receipt.successorTag);
  };
  const auto pinsGone = [&] {
    struct stat metadata = {};
    return ::lstat(pinRoot.c_str(), &metadata) != 0 && errno == ENOENT;
  };

  Switchboard recoveredOwner(primary);
  const bool liveSuccessor = childDied && recovered && recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, true, &failure);
  HandoffFlow fresh;
  suite.expect(liveSuccessor && established.exchange(2) && fresh.open() && fresh.exchange(3),
               "primary_handoff_successor_readback_and_established_fresh_tcp_survive_process_loss");
  // Give the interface its ordinary XDP owner as well. Without the journal
  // guard a reset can now detach the real attachment, not just clear a pointer.
  const bool interfaceOwnsXDP = liveSuccessor && primary.loadPreattachedProgram(BPF_XDP, target) != nullptr;
  const bool replayed = interfaceOwnsXDP && pinsMatch() &&
      recoveredOwner.reconcilePrimaryBalancerHandoff(journal.receipt, true, target, &failure) &&
      journal.persist(path, failure) && recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, true, &failure);
  suite.expect(replayed, "primary_handoff_same_operation_replay_keeps_the_exact_successor");
  bool retainedThroughReset = false;
  HandoffFlow freshAfterReset;
  if (replayed)
  {
    // Brain replay can reset every ordinary router consumer while this
    // verified journal still owns the exact successor attachment.
    recoveredOwner.resetState(false);
    retainedThroughReset = SwitchboardRingTestAccess::primaryUsesMaps(recoveredOwner, predecessor) &&
        recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, true, &failure) && pinsMatch() && established.exchange(4) && fresh.exchange(5) &&
        freshAfterReset.open() && freshAfterReset.exchange(6);
  }
  suite.expect(retainedThroughReset, "primary_handoff_empty_brain_replay_keeps_journal_successor_and_tcp");
  if (!retainedThroughReset) return false;

  String overlapFailure;
  Switchboard::PrimaryBalancerHandoffReceipt overlapping;
  auto unrelatedTerminal = journal.receipt;
  unrelatedTerminal.operationID++;
  unrelatedTerminal.phase = Phase::committed;
  suite.expect(!recoveredOwner.preparePrimaryBalancerHandoff(operationID + 1, bindingSHA, target, targetSHA,
                  source, sourceSHA, overlapping, &overlapFailure) && !overlapFailure.empty() &&
               !recoveredOwner.releasePrimaryBalancerHandoff(unrelatedTerminal) &&
               !recoveredOwner.releasePrimaryBalancerHandoff(journal.receipt) && pinsMatch(),
               "primary_handoff_only_the_active_terminal_operation_can_retire_its_pins");
  if (commit)
  {
    String rejection;
    const bool rejected = replayed &&
        !journal.commitForNextAdmission(recoveredOwner, path, sourceSHA, operationID + 1, rejection) &&
        !journal.commitForNextAdmission(recoveredOwner, path, targetSHA, operationID, rejection);
    suite.expect(rejected && pinsMatch() && recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, true, &failure),
                 "primary_handoff_keeps_pins_for_wrong_source_or_current_operation");
    const bool committed = rejected &&
        journal.commitForNextAdmission(recoveredOwner, path, targetSHA, operationID + 1, failure);
    HandoffFlow freshAfterCommit;
    suite.expect(committed && pinsGone() && Journal::load(path, journal, failure) == Journal::LoadResult::absent &&
                 established.exchange(7) && freshAfterCommit.open() && freshAfterCommit.exchange(8),
                 "primary_handoff_next_admitted_source_retires_old_journal_with_tcp_intact");
    // Simulate the terminal record surviving its pin removals. Recovery must
    // validate the live successor and complete without reopening either pin.
    suite.expect(committed && journal.persist(path, failure) &&
                 journal.retire(recoveredOwner, path, failure) &&
                 pinsGone() && Journal::load(path, journal, failure) == Journal::LoadResult::absent &&
                 established.exchange(9),
                 "primary_handoff_resumes_committed_cleanup_after_pin_removal");
    return suite.failed == 0;
  }
  const bool rolledBack = replayed &&
      recoveredOwner.reconcilePrimaryBalancerHandoff(journal.receipt, false, source, &failure) &&
      journal.persist(path, failure) && recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, false, &failure);
  HandoffFlow freshAfterRollback;
  suite.expect(rolledBack && pinsMatch() && established.exchange(7) && fresh.exchange(8) &&
               freshAfterRollback.open() && freshAfterRollback.exchange(9),
               "primary_handoff_durable_rollback_restores_both_exact_predecessors_without_tcp_loss");
  suite.expect(rolledBack && journal.retire(recoveredOwner, path, failure) &&
               pinsGone() && Journal::load(path, journal, failure) == Journal::LoadResult::absent &&
               recoveredOwner.verifyPrimaryBalancerHandoff(journal.receipt, false, &failure) &&
               established.exchange(10),
               "primary_handoff_retires_pins_and_journal_after_durable_rollback");
  (void)::unlink(path.c_str());
  if (!failure.empty()) std::fprintf(stderr, "primary handoff receipt: %s\n", failure.c_str());
  return suite.failed == 0;
}

static bool testLiveTCXReplace(TestSuite& suite)
{
  VethPair pair = {};
  if (!createPrivateVeth(pair, "handoff0", "handoff1"))
  {
    suite.expect(false, "host_tcx_handoff_creates_private_tcp_namespace_and_veth");
    return false;
  }
  std::error_code error;
  const auto exe = std::filesystem::read_symlink("/proc/self/exe", error);
  const auto path = exe.parent_path() / "test-fixtures" / "tcx_handoff_fixture.ebpf.o";
  using Object = std::unique_ptr<bpf_object, decltype(&bpf_object__close)>;
  Object source(bpf_object__open_file(path.c_str(), nullptr), bpf_object__close);
  Object other(bpf_object__open_file(path.c_str(), nullptr), bpf_object__close);
  if (error || !source || !other || bpf_object__load(source.get()) || bpf_object__load(other.get()))
  {
    suite.expect(false, "host_tcx_handoff_loads_two_fixture_objects");
    return false;
  }
  auto programFD = [](bpf_object *object, const char *name) {
    auto *program = bpf_object__find_program_by_name(object, name);
    return program ? bpf_program__fd(program) : -1;
  };
  const int beforeFD = programFD(source.get(), "before");
  const int afterFD = programFD(source.get(), "after");
  const int otherFD = programFD(other.get(), "after");
  const int xdpBeforeFD = programFD(source.get(), "xdp_before");
  const int xdpAfterFD = programFD(source.get(), "xdp_after");
  const int xdpOtherFD = programFD(other.get(), "xdp_after");
  const int counterFD = bpf_object__find_map_fd_by_name(source.get(), "handoff_packets");
  auto info = [](int fd, bpf_prog_info &result) {
    __u32 length = sizeof(result);
    return bpf_prog_get_info_by_fd(fd, &result, &length) == 0;
  };
  bpf_prog_info before = {}, after = {}, xdpBefore = {}, xdpAfter = {};
  if (counterFD < 0 || !info(beforeFD, before) || !info(afterFD, after) || !info(xdpBeforeFD, xdpBefore) || !info(xdpAfterFD, xdpAfter) ||
      std::memcmp(xdpBefore.tag, xdpAfter.tag, sizeof(xdpBefore.tag)) == 0 ||
      std::memcmp(before.tag, after.tag, sizeof(before.tag)) == 0)
  {
    suite.expect(false, "host_tcx_handoff_requires_distinct_instructions_and_live_map");
    return false;
  }
  EthDevice ingress = {};
  ingress.setDevice(pair.host.name);
  Switchboard owner(ingress);
  String failure = {};
  BPFProgram::TCXIdentity original = {}, current = {};
  const bool attached = owner.configureAdditionalIngressHooks(ingress, xdpBeforeFD, beforeFD, &failure) &&
      BPFProgram::openTCXIdentity(ingress.ifidx, BPF_TCX_INGRESS, before.id, original);
  if (!attached)
  {
    std::fprintf(stderr, "Unable to attach source on %s (ifindex %u), errno %d, %s\n",
                 ingress.name.c_str(), ingress.ifidx, errno, failure.c_str());
    suite.expect(false, "host_tcx_handoff_opens_source_link");
    return false;
  }
  std::fprintf(stderr, "Live handoff ifindex=%u link=%u sourceProgram=%u targetProgram=%u\n",
               ingress.ifidx, original.linkID, before.id, after.id);
  HandoffFlow tcp;
  const bool connected = HandoffFlow::configurePrivateRoutes() && tcp.open();
  if (!connected) std::perror("Opening established veth TCP connection");
  suite.expect(connected && tcp.exchange(1) && exchangeVethFrame(pair, 1, counterFD, 11), "host_tcx_handoff_source_executes_on_veth");
  auto currentXDP = [&](uint32_t expected) {
    __u32 id = 0;
    return bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &id) == 0 && id == expected;
  };
  auto sameLink = [&](uint32_t id) {
    BPFProgram::closeTCXIdentity(current);
    return BPFProgram::openTCXIdentity(ingress.ifidx, BPF_TCX_INGRESS, id, current) &&
           current.linkID == original.linkID;
  };
  const bool updated = attached && owner.configureAdditionalIngressHooks(ingress, xdpAfterFD, afterFD, &failure) &&
      sameLink(after.id) && currentXDP(xdpAfter.id);
  suite.expect(updated && connected && tcp.exchange(2) && exchangeVethFrame(pair, 2, counterFD, 33), "host_tcx_handoff_target_executes_on_same_link_and_map");
  suite.expect(updated && !Switchboard::replaceTCXLinkCAS(original.linkFD, ingress.ifidx, BPF_TCX_INGRESS,
               beforeFD, before.id, afterFD, after.id) && sameLink(after.id), "host_tcx_handoff_rejects_stale_predecessor");
  suite.expect(updated && !owner.configureAdditionalIngressHooks(ingress, xdpOtherFD, afterFD, &failure) &&
               currentXDP(xdpAfter.id) && sameLink(after.id), "host_tcx_handoff_rejects_new_xdp_map");
  // XDP can advance. The incompatible TCX map must restore that XDP change.
  suite.expect(updated && !owner.configureAdditionalIngressHooks(ingress, xdpBeforeFD, otherFD, &failure) &&
               currentXDP(xdpAfter.id) && sameLink(after.id) && connected && tcp.exchange(3) && exchangeVethFrame(pair, 3, counterFD, 55), "host_tcx_handoff_rejects_fresh_map_and_preserves_traffic");
  const bool restored = updated && owner.configureAdditionalIngressHooks(ingress, xdpBeforeFD, beforeFD, &failure) &&
      sameLink(before.id) && currentXDP(xdpBefore.id);
  suite.expect(restored && connected && tcp.exchange(4) && exchangeVethFrame(pair, 4, counterFD, 66), "host_tcx_handoff_rollback_executes_on_same_link_and_map");
  BPFProgram::closeTCXIdentity(current);
  BPFProgram::closeTCXIdentity(original);
  return suite.failed == 0;
}

static bool pinWrongDirectionLink(uint32_t ifindex)
{
  BPFProgram::TCXIdentity ingress = {};
  if (BPFProgram::openTCXIdentity(ifindex, BPF_TCX_INGRESS, 0, ingress) == false) return false;
  String wrongPath = {};
  switchboardHostTCXRetentionPath(wrongPath, "/sys/fs/bpf"_ctv, ifindex, SwitchboardHostTCXDirection::egress);
  const bool pinned = bpf_obj_pin(ingress.linkFD, wrongPath.c_str()) == 0;
  BPFProgram::closeTCXIdentity(ingress);
  return pinned;
}

class CrashRetentionNeuron final : public Neuron {
public:
  bool retainPrimaryForCrashTest(const String& device, bool& created)
  {
    eth.setDevice(device);
    return retainExactHostTCXForUnexpectedRestart(eth, retainedPrimaryHostTCX,
                                                   retainedPrimaryHostTCXPresent, nullptr, &created);
  }

  const SwitchboardHostTCXRetentionPair& retainedPrimaryForCrashTest(void) const
  {
    return retainedPrimaryHostTCX;
  }

  void releasePrimaryForCrashTest(void)
  {
    releaseExactHostTCXForGracefulShutdown(retainedPrimaryHostTCX,
                                            retainedPrimaryHostTCXPresent, "crash-test-primary");
  }
};

struct CrashRetentionReceipt {
  uint32_t ifindex = 0;
  SwitchboardHostTCXRetentionPair pair = {};
  uint8_t retained = 0;
};

static bool writeCrashRetentionReceipt(int fd, const CrashRetentionReceipt& receipt)
{
  size_t written = 0;
  while (written < sizeof(receipt))
  {
    const ssize_t result = ::write(fd, reinterpret_cast<const char *>(&receipt) + written, sizeof(receipt) - written);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    written += size_t(result);
  }
  return true;
}

static bool readCrashRetentionReceipt(int fd, CrashRetentionReceipt& receipt)
{
  size_t read = 0;
  while (read < sizeof(receipt))
  {
    pollfd poller = {.fd = fd, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&poller, 1, 2'000);
    if (ready < 0 && errno == EINTR) continue;
    if (ready <= 0 || (poller.revents & (POLLERR | POLLNVAL))) return false;
    const ssize_t result = ::read(fd, reinterpret_cast<char *>(&receipt) + read, sizeof(receipt) - read);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    read += size_t(result);
  }
  return true;
}

static bool waitForCrashRetentionChild(pid_t child, int& status)
{
  for (uint32_t attempt = 0; attempt != 200; ++attempt)
  {
    const pid_t waited = ::waitpid(child, &status, WNOHANG);
    if (waited == child) return true;
    if (waited < 0 && errno != EINTR) return false;
    ::usleep(10'000);
  }
  return false;
}

static bool sameRetentionPair(const SwitchboardHostTCXRetentionPair& left,
                              const SwitchboardHostTCXRetentionPair& right)
{
  return switchboardHostTCXIdentityEquals(left.ingress, right.ingress) &&
         switchboardHostTCXIdentityEquals(left.egress, right.egress);
}

static bool testCrashRetainsAndNewNeuronAdopts(TestSuite& suite,
                                               String& ingressObjectPath,
                                               String& egressObjectPath)
{
  int pipeFDs[2] = {-1, -1};
  if (::pipe2(pipeFDs, O_CLOEXEC) != 0)
  {
    suite.expect(false, "host_tcx_retention_crash_opens_private_receipt_pipe");
    return false;
  }
  const pid_t parent = ::getpid();
  const pid_t child = ::fork();
  if (child == 0)
  {
    if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() != parent) _exit(EXIT_FAILURE);
    ::close(pipeFDs[0]);
    CrashRetentionReceipt receipt = {};
    VethPair childPair = {};
    // Keep the exact owning Neuron and its veth/router FDs live until the
    // parent sends SIGKILL. `_exit` then avoids its graceful pin release.
    CrashRetentionNeuron neuron = {};
    bool created = false;
    if (createPrivateVeth(childPair, "handoff0", "handoff1") &&
        attachHostRouters(childPair.host, ingressObjectPath, egressObjectPath))
    {
      receipt.retained = neuron.retainPrimaryForCrashTest(childPair.host.name, created) && created;
      receipt.ifindex = childPair.host.ifidx;
      receipt.pair = neuron.retainedPrimaryForCrashTest();
    }
    const bool sent = writeCrashRetentionReceipt(pipeFDs[1], receipt);
    ::close(pipeFDs[1]);
    if (!sent || !receipt.retained) _exit(EXIT_FAILURE);
    for (;;) ::pause();
  }
  ::close(pipeFDs[1]);
  CrashRetentionReceipt receipt = {};
  const bool received = child > 0 && readCrashRetentionReceipt(pipeFDs[0], receipt);
  ::close(pipeFDs[0]);
  suite.expect(received && receipt.retained && receipt.ifindex != 0,
               "host_tcx_retention_crash_child_retains_exact_pair_before_kill");
  if (!received || !receipt.retained || receipt.ifindex == 0)
  {
    if (child > 0) { (void)prodigyTestKill(child, SIGKILL); int status = 0; (void)waitForCrashRetentionChild(child, status); }
    return false;
  }
  // Open only after the owner fork. The sockets outlive that process, and
  // SO_BINDTODEVICE plus the private rules route both directions via its veth.
  HandoffFlow tcp, udp;
  const bool connected = ::if_nametoindex("handoff0") == receipt.ifindex &&
      HandoffFlow::configurePrivateRoutes() && tcp.open() && udp.open(SOCK_DGRAM);
  std::atomic<uint32_t> completed = 0;
  std::atomic<bool> failed = !connected;
  std::jthread traffic([&](std::stop_token stop) {
    for (uint32_t sequence = 1; connected && !stop.stop_requested(); ++sequence)
    {
      if (!tcp.exchange(sequence) || !udp.exchange(sequence))
      {
        failed = true;
        return;
      }
      completed = sequence;
      ::usleep(1'000);
    }
  });
  // Two completions ensure at least one whole round began in this phase,
  // even if the first was already in flight when the phase changed.
  const auto flowing = [&]() {
    const uint32_t start = completed.load();
    for (unsigned attempt = 0; attempt < 2000 && !failed; ++attempt)
    {
      if (completed.load() - start >= 2) return true;
      ::usleep(1'000);
    }
    return false;
  };
  suite.expect(flowing(), "host_tcx_retention_held_tcp_and_udp_before_crash");
  suite.expect(prodigyTestKill(child, SIGKILL) == 0, "host_tcx_retention_crash_kills_retaining_process");
  int status = 0;
  const bool reaped = waitForCrashRetentionChild(child, status);
  suite.expect(reaped && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
               "host_tcx_retention_crash_child_exits_without_graceful_release");
  if (!reaped) return false;

  EthDevice adoptedDevice = {};
  adoptedDevice.setDevice("handoff0"_ctv);
  suite.expect(adoptedDevice.ifidx == receipt.ifindex &&
               switchboardHostTCXVerifyRetainedPair(adoptedDevice, "/sys/fs/bpf"_ctv, receipt.pair),
               "host_tcx_retention_crash_pins_keep_exact_links_and_maps_alive");

  suite.expect(flowing(), "host_tcx_retention_held_tcp_and_udp_without_owner");
  CrashRetentionNeuron successor = {};
  bool created = true;
  const bool adopted = adoptedDevice.ifidx == receipt.ifindex &&
      successor.retainPrimaryForCrashTest(adoptedDevice.name, created);
  suite.expect(adopted && created == false && sameRetentionPair(successor.retainedPrimaryForCrashTest(), receipt.pair),
               "host_tcx_retention_crash_new_neuron_adopts_without_new_link_ids");
  const bool continued = flowing();
  traffic.request_stop();
  traffic.join();
  suite.expect(continued && !failed, "host_tcx_retention_held_tcp_and_udp_after_adoption");
  successor.releasePrimaryForCrashTest();
  SwitchboardHostTCXRetentionPair afterRelease = {};
  bool present = true;
  BPFProgram::TCXIdentity ingress = {}, egress = {};
  const bool released = switchboardHostTCXReadRetainedPair(adoptedDevice, "/sys/fs/bpf"_ctv, afterRelease, present) && !present &&
      !BPFProgram::openTCXIdentity(receipt.ifindex, BPF_TCX_INGRESS, receipt.pair.ingress.programID, ingress) &&
      !BPFProgram::openTCXIdentity(receipt.ifindex, BPF_TCX_EGRESS, receipt.pair.egress.programID, egress);
  BPFProgram::closeTCXIdentity(ingress);
  BPFProgram::closeTCXIdentity(egress);
  suite.expect(released, "host_tcx_retention_crash_graceful_release_removes_last_exact_links");
  if (released && adopted)
  {
    String targetPin = {};
    switchboardWormholeTargetPinPath(targetPin, receipt.ifindex);
    suite.expect(::unlink(targetPin.c_str()) == 0, "host_tcx_retention_removes_crash_fixture_target_pin");
  }
  return received && reaped && adopted && created == false && released;
}

static uint32_t attachedTCXProgramCount(uint32_t ifindex, enum bpf_attach_type attachType)
{
  __u32 programID = 0;
  struct bpf_prog_query_opts options = {};
  options.sz = sizeof(options);
  options.prog_ids = &programID;
  options.prog_cnt = 1;
  return bpf_prog_query_opts(ifindex, attachType, &options) == 0 ? options.prog_cnt : UINT32_MAX;
}

// A Neuron exec closes every descriptor except its carrier. The container's
// ct_link_ingress hook must outlive that, or the container's direct overlay
// egress is dropped until its successor restores it (serial-upgrade gate r29).
static bool testContainerLinkIngressSurvivesProcessReplacement(TestSuite& suite, const char *hostIngressObjectPath)
{
  String objectPath = {};
  const char *slash = std::strrchr(hostIngressObjectPath, '/');
  if (slash) objectPath.assign(hostIngressObjectPath, uint64_t(slash - hostIngressObjectPath + 1));
  objectPath.append("container.egress.router.ebpf.o"_ctv);
  VethPair pair = {};
  suite.expect(createPrivateVeth(pair, "ctlink0", "ctlink1"), "container_link_ingress_creates_private_veth");
  if (pair.host.ifidx == 0) return false;
  const uint32_t ifindex = pair.host.ifidx;

  // A stale pin left for a destroyed device with a reused index is replaced.
  String pin = {};
  switchboardContainerLinkIngressPinPath(pin, ifindex);
  const int staleFD = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
  suite.expect(staleFD >= 0 && bpf_obj_pin(staleFD, pin.c_str()) == 0, "container_link_ingress_seeds_stale_pin");
  if (staleFD >= 0) ::close(staleFD);

  const pid_t owner = ::fork();
  if (owner == 0)
  {
    EthDevice host = {};
    host.setDevice("ctlink0"_ctv);
    BPFProgram *attached = switchboardAttachRetainedContainerLinkIngress(host, objectPath);
    // Exit without detaching: every descriptor closes as it would across exec.
    _exit(attached != nullptr && attachedTCXProgramCount(host.ifidx, BPF_TCX_INGRESS) == 1 ? EXIT_SUCCESS : EXIT_FAILURE);
  }
  int status = 0;
  const bool reaped = owner > 0 && ::waitpid(owner, &status, 0) == owner;
  suite.expect(reaped && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS,
               "container_link_ingress_owner_attaches_and_retains_hook");
  suite.expect(attachedTCXProgramCount(ifindex, BPF_TCX_INGRESS) == 1,
               "container_link_ingress_hook_survives_owner_process_exit");

  EthDevice successor = {};
  successor.setDevice("ctlink0"_ctv);
  BPFProgram *adopted = successor.loadPreattachedProgram(BPF_TCX_INGRESS, objectPath);
  suite.expect(adopted != nullptr && adopted->prog != nullptr &&
                   std::strcmp(bpf_program__name(adopted->prog), "ct_link_ingress") == 0,
               "container_link_ingress_successor_adopts_retained_hook");

  // Teardown releases the pin first; the adopted program holds no link.
  switchboardReleaseContainerLinkIngress(ifindex);
  if (adopted) successor.detachBPF(BPF_TCX_INGRESS);
  struct stat pinStat = {};
  suite.expect(attachedTCXProgramCount(ifindex, BPF_TCX_INGRESS) == 0 &&
                   ::stat(pin.c_str(), &pinStat) != 0 && errno == ENOENT,
               "container_link_ingress_release_detaches_adopted_hook");
  return suite.failed == 0;
}

int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  const bool handoffOnly = argc == 2 && std::strcmp(argv[1], "--live-handoff") == 0;
  const bool commit = argc == 4 && std::strcmp(argv[1], "--primary-transaction-commit") == 0;
  const bool primaryTransaction = commit || (argc == 4 && std::strcmp(argv[1], "--primary-transaction") == 0);
  const bool approvedBundles = argc == 5 && std::strcmp(argv[1], "--approved-primary-bundles") == 0;
  const bool primaryWarm = argc == 4 && std::strcmp(argv[1], "--primary-warm") == 0;
  if (argc != 3 && !handoffOnly && !primaryTransaction && !approvedBundles && !primaryWarm)
  {
    std::fprintf(stderr, "usage: %s <host.ingress.router.dev.ebpf.o> <host.egress.router.ebpf.o>\n", argv[0]);
    return 2;
  }

  TestSuite suite = {};
  struct stat ownNet = {}, initNet = {}, ownMount = {}, initMount = {};
  const char *boundary = std::getenv("PRODIGY_DEV_TEST_BOUNDARY");
  const bool supportedGuest = boundary &&
      (std::strcmp(boundary, "apple-container") == 0 ||
       (std::strcmp(boundary, "disposable-kvm") == 0 && verifiedDisposableKVMBoundary()) ||
       (std::strcmp(boundary, "sacrificial-host") == 0 && verifiedDisposableLinuxMarker()));
  suite.expect(supportedGuest &&
               ::stat("/proc/self/ns/net", &ownNet) == 0 && ::stat("/proc/1/ns/net", &initNet) == 0 &&
               ::stat("/proc/self/ns/mnt", &ownMount) == 0 && ::stat("/proc/1/ns/mnt", &initMount) == 0 &&
               (ownNet.st_dev != initNet.st_dev || ownNet.st_ino != initNet.st_ino) &&
               (ownMount.st_dev != initMount.st_dev || ownMount.st_ino != initMount.st_ino),
               "host_tcx_retention_requires_guest_and_private_namespaces");
  suite.expect(::geteuid() == 0, "host_tcx_retention_requires_privileged_wrapper");
  suite.expect(switchboardHostTCXValidBPFFSRoot("/sys/fs/bpf"_ctv), "host_tcx_retention_requires_private_bpffs");
  if (suite.failed != 0) return 1;

  (void)::setenv("PRODIGY_DEV_MODE", "1", 1);
  if (approvedBundles)
  {
    String before, after, failure;
    before.assign(argv[2]);
    after.assign(argv[3]);
    ProdigyApprovedUpgradeBundle source, target;
    ProdigyAdmittedUpdateRequest request;
    if (!prodigyApproveBundleUpgradeContract(before, source, &failure) ||
        !prodigyApproveBundleUpgradeContract(after, target, &failure) ||
        !prodigyClassifySameClusterRuntimeBPFDelta(source, target, request.runtimeBPFDelta, &failure))
    {
      std::fprintf(stderr, "bundle approval failed: %s\n", failure.c_str());
      return 1;
    }
    request.version = 3;
    request.operationID.assignItoh(uint128_t(0xbfb0));
    request.sourceBundleSHA256 = source.bundleSHA256;
    request.targetBundleSHA256 = target.bundleSHA256;
    request.targetContractSHA256 = target.contract.contractSHA256;
    ProdigyPreparedPrimaryRuntimeBPFHandoff handoff;
    if (!prodigyPreparePrimaryRuntimeBPFHandoff(request, 1, 0xbfb0, source, target, handoff, failure))
    {
      std::fprintf(stderr, "bundle preparation failed: %s\n", failure.c_str());
      return 1;
    }
    return testDurablePrimaryBalancerHandoff(suite, handoff.sourceObjectPath.c_str(),
        handoff.targetObjectPath.c_str(), true, argv[4]) ? 0 : 1;
  }
  if (handoffOnly) return testLiveTCXReplace(suite) ? 0 : 1;
  if (primaryWarm) return testPrimaryBalancerWarmReuse(suite, argv[2], argv[3]) ? 0 : 1;
  if (primaryTransaction) return testDurablePrimaryBalancerHandoff(suite, argv[2], argv[3], commit) ? 0 : 1;
  VethPair pair = {};
  suite.expect(createPrivateVeth(pair), "host_tcx_retention_creates_private_veth");
  if (suite.failed != 0) return 1;

  String ingressObjectPath = {};
  String egressObjectPath = {};
  ingressObjectPath.assign(argv[1]);
  egressObjectPath.assign(argv[2]);
  SwitchboardHostTCXRetentionPair retained = {};
  bool present = true;
  suite.expect(switchboardHostTCXReadRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained, present) && present == false,
               "host_tcx_retention_admits_cold_missing_pins");
  suite.expect(switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_accepts_cleanly_absent_primary_pair");
  // A failed attach-point query is not absence.  UINT32_MAX cannot name this
  // private veth and reaches the read-only kernel query after the pin checks.
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(uint32_t(-1), "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_unqueryable_interface_as_absent");
  const pid_t handoffChild = ::fork();
  if (handoffChild == 0)
  {
    if (::unshare(CLONE_NEWNET) == 0)
      ::execl("/proc/self/exe", argv[0], "--live-handoff", static_cast<char *>(nullptr));
    _exit(EXIT_FAILURE);
  }
  int status = 0;
  const bool reaped = handoffChild > 0 && ::waitpid(handoffChild, &status, 0) == handoffChild;
  suite.expect(reaped && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS,
               "host_tcx_handoff_preserves_established_tcp_during_update_and_rollback");
  if (suite.failed) return 1;
  suite.expect(attachHostRouters(pair.host, ingressObjectPath, egressObjectPath), "host_tcx_retention_attaches_real_host_pair");
  if (suite.failed != 0) return 1;
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_live_unretained_pair_as_absent");

  String ingressPin = {};
  switchboardHostTCXRetentionPath(ingressPin, "/sys/fs/bpf"_ctv, pair.host.ifidx, SwitchboardHostTCXDirection::ingress);
  suite.expect(::mkdir(ingressPin.c_str(), 0700) == 0, "host_tcx_retention_creates_wrong_type_pin_path");
  suite.expect(switchboardHostTCXReadRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained, present) == false,
               "host_tcx_retention_rejects_wrong_type_pin_path");
  suite.expect(switchboardHostTCXRetainCurrentPair(pair.host, "/sys/fs/bpf"_ctv, retained) == false,
               "host_tcx_retention_rejects_wrong_type_pin_during_admission");
  suite.expect(::rmdir(ingressPin.c_str()) == 0, "host_tcx_retention_removes_wrong_type_pin_path");

  suite.expect(pinWrongDirectionLink(pair.host.ifidx), "host_tcx_retention_pins_wrong_direction_link_for_negative_case");
  suite.expect(switchboardHostTCXReadRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained, present) == false,
               "host_tcx_retention_rejects_partial_or_mismatched_pin");
  suite.expect(switchboardHostTCXRetainCurrentPair(pair.host, "/sys/fs/bpf"_ctv, retained) == false,
               "host_tcx_retention_rejects_mismatched_pin_during_admission");
  String egressPin = {};
  switchboardHostTCXRetentionPath(egressPin, "/sys/fs/bpf"_ctv, pair.host.ifidx, SwitchboardHostTCXDirection::egress);
  suite.expect(::unlink(egressPin.c_str()) == 0, "host_tcx_retention_removes_mismatched_pin");

  suite.expect(switchboardHostTCXRetainCurrentPair(pair.host, "/sys/fs/bpf"_ctv, retained),
               "host_tcx_retention_retains_exact_live_pair");
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_complete_retained_pair_as_absent");
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained),
               "host_tcx_retention_verifies_exact_live_pair");

  // The runtime owner attaches the exact primary program FDs on a second
  // ifindex; it never creates a second map authority or retention pins.
  BPFProgram primaryIngress = {}, primaryEgress = {};
  EthDevice primaryEth = {}, overlayEth = {};
  primaryEth.setDevice(pair.host.name);
  overlayEth.setDevice(pair.peer.name);
  const bool primaryOpen =
      primaryIngress.loadPreattached(BPF_TCX_INGRESS, pair.host.ifidx, retained.ingress.programID, ingressObjectPath) &&
      primaryEgress.loadPreattached(BPF_TCX_EGRESS, pair.host.ifidx, retained.egress.programID, egressObjectPath);
  suite.expect(primaryOpen, "host_tcx_retention_opens_primary_pair_for_shared_overlay_links");
  String overlayFailure = {};
  {
    Switchboard overlayRouting(primaryEth);
    const bool configured = primaryOpen &&
        overlayRouting.configurePrivateOverlayHostRouting(overlayEth, &primaryIngress, &primaryEgress, &overlayFailure);
    suite.expect(configured, "host_tcx_retention_runtime_owner_attaches_shared_programs_on_second_ifindex");
    BPFProgram::TCXIdentity overlayIngressIdentity = {}, overlayEgressIdentity = {};
    suite.expect(configured &&
                 BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, overlayIngressIdentity) &&
                 BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_EGRESS, retained.egress.programID, overlayEgressIdentity),
                 "host_tcx_retention_runtime_owner_preserves_exact_overlay_identity");
    const uint32_t overlayIngressLinkID = overlayIngressIdentity.linkID;
    const uint32_t overlayEgressLinkID = overlayEgressIdentity.linkID;
    BPFProgram::closeTCXIdentity(overlayIngressIdentity);
    BPFProgram::closeTCXIdentity(overlayEgressIdentity);
    suite.expect(configured &&
                 overlayRouting.configurePrivateOverlayHostRouting(overlayEth, &primaryIngress, &primaryEgress, &overlayFailure) &&
                 BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, overlayIngressIdentity) &&
                 BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_EGRESS, retained.egress.programID, overlayEgressIdentity) &&
                 overlayIngressIdentity.linkID == overlayIngressLinkID && overlayEgressIdentity.linkID == overlayEgressLinkID,
                 "host_tcx_retention_runtime_owner_reconfigure_does_not_stack_overlay_links");
    BPFProgram::closeTCXIdentity(overlayIngressIdentity);
    BPFProgram::closeTCXIdentity(overlayEgressIdentity);
    {
      Switchboard adoptedOverlayRouting(primaryEth);
      suite.expect(configured &&
                   adoptedOverlayRouting.configurePrivateOverlayHostRouting(overlayEth, &primaryIngress, &primaryEgress, &overlayFailure) &&
                   BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, overlayIngressIdentity) &&
                   BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_EGRESS, retained.egress.programID, overlayEgressIdentity) &&
                   overlayIngressIdentity.linkID == overlayIngressLinkID && overlayEgressIdentity.linkID == overlayEgressLinkID,
                   "host_tcx_retention_runtime_owner_adopts_existing_overlay_links");
      BPFProgram::closeTCXIdentity(overlayIngressIdentity);
      BPFProgram::closeTCXIdentity(overlayEgressIdentity);
    }
    suite.expect(BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, overlayIngressIdentity) &&
                 BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_EGRESS, retained.egress.programID, overlayEgressIdentity) &&
                 overlayIngressIdentity.linkID == overlayIngressLinkID && overlayEgressIdentity.linkID == overlayEgressLinkID,
                 "host_tcx_retention_adopted_owner_close_preserves_original_overlay_links");
    BPFProgram::closeTCXIdentity(overlayIngressIdentity);
    BPFProgram::closeTCXIdentity(overlayEgressIdentity);
  BPFProgram overlayEgress = {}, overlayIngress = {};
  const bool overlayOpened = configured &&
      overlayEgress.loadPreattached(BPF_TCX_EGRESS, pair.peer.ifidx, retained.egress.programID, egressObjectPath) &&
      overlayIngress.loadPreattached(BPF_TCX_INGRESS, pair.peer.ifidx, retained.ingress.programID, ingressObjectPath);
  suite.expect(overlayOpened, "host_tcx_retention_adopts_shared_overlay_programs");
  suite.expect(overlayOpened && switchboardAliasPinnedWormholeFlowMaps(pair.host.ifidx, pair.peer.ifidx) &&
               switchboardProgramUsesPinnedWormholeFlowMaps(&overlayEgress, pair.peer.ifidx),
               "host_tcx_retention_aliases_primary_overlay_maps_per_ifindex");
  SwitchboardHostTCXRetentionPair overlayRetained = {};
  bool overlayRetentionPresent = true;
  suite.expect(overlayOpened &&
               switchboardHostTCXReadRetainedPair(pair.peer, "/sys/fs/bpf"_ctv, overlayRetained, overlayRetentionPresent) &&
               overlayRetentionPresent == false,
               "host_tcx_retention_runtime_owner_does_not_create_overlay_retention_pins");
  if (overlayOpened && switchboardProgramUsesPinnedWormholeTargets(&overlayEgress, pair.peer.ifidx))
  {
    String targetPin = {};
    switchboardWormholeTargetPinPath(targetPin, pair.peer.ifidx);
    suite.expect(::unlink(targetPin.c_str()) == 0, "host_tcx_retention_removes_overlay_target_alias");
  }
  overlayEgress.close();
  overlayIngress.close();
  }
  BPFProgram::TCXIdentity afterOverlayIngress = {}, afterOverlayEgress = {};
  suite.expect(BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, afterOverlayIngress) == false &&
               BPFProgram::openTCXIdentity(pair.peer.ifidx, BPF_TCX_EGRESS, retained.egress.programID, afterOverlayEgress) == false,
               "host_tcx_retention_runtime_owner_close_releases_overlay_links");
  BPFProgram::closeTCXIdentity(afterOverlayIngress);
  BPFProgram::closeTCXIdentity(afterOverlayEgress);
  primaryIngress.close();
  primaryEgress.close();

  // Exercise kernel-ID adoption, not the original object which also owns
  // declared maps that this program does not consume.
  BPFProgram reopenedEgress = {};
  suite.expect(reopenedEgress.loadPreattached(BPF_TCX_EGRESS, pair.host.ifidx,
                                             retained.egress.programID, egressObjectPath),
               "host_tcx_retention_reopens_exact_egress_program_and_link");
  suite.expect(switchboardProgramUsesPinnedWormholeFlowMaps(&reopenedEgress, pair.host.ifidx),
               "host_tcx_retention_reopened_egress_preserves_consumed_maps");
  suite.expect(switchboardPinWormholeFlowMaps(&reopenedEgress, pair.host.ifidx),
               "host_tcx_retention_reopened_egress_reuses_authoritative_pins");
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained),
               "host_tcx_retention_reopening_and_pin_reuse_preserve_identity");
  reopenedEgress.close();

  SwitchboardHostTCXRetentionPair wrong = retained;
  wrong.ingress.linkID += 1;
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, wrong) == false,
               "host_tcx_retention_rejects_wrong_link_identity");
  wrong = retained;
  wrong.egress.wormholeFlowMapID += 1;
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, wrong) == false,
               "host_tcx_retention_rejects_wrong_map_identity");
  wrong = retained;
  wrong.ingress.programTag[0] ^= 0x80;
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, wrong) == false,
               "host_tcx_retention_rejects_wrong_program_tag");
  wrong = retained;
  wrong.egress.interfaceIndex += 1;
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, wrong) == false,
               "host_tcx_retention_rejects_wrong_interface");
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained),
               "host_tcx_retention_negative_checks_do_not_mutate_pair");

  BPFProgram::TCXIdentity borrowed = {};
  suite.expect(BPFProgram::openTCXIdentity(pair.host.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, borrowed),
               "host_tcx_retention_opens_borrowed_live_link");
  BPFProgram::closeTCXIdentity(borrowed);
  suite.expect(switchboardHostTCXVerifyRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained),
               "host_tcx_retention_close_borrowed_link_keeps_pair_live");

  suite.expect(switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, retained.ingress),
               "host_tcx_retention_releases_exact_ingress_pin");
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_partial_retention_pin_as_absent");
  suite.expect(switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, retained.egress),
               "host_tcx_retention_releases_exact_egress_pin");
  present = true;
  suite.expect(switchboardHostTCXReadRetainedPair(pair.host, "/sys/fs/bpf"_ctv, retained, present) && present == false,
               "host_tcx_retention_release_restores_cold_state");

  // Preserve private map FDs only long enough to construct the two partial
  // states below.  Neither state may be mistaken for a clean absent pair.
  String flowPin = {}, pendingPin = {};
  switchboardHostTCXMapPinPath(flowPin, "/sys/fs/bpf"_ctv, pair.host.ifidx, false);
  switchboardHostTCXMapPinPath(pendingPin, "/sys/fs/bpf"_ctv, pair.host.ifidx, true);
  const int flowFD = bpf_obj_get(flowPin.c_str());
  const int pendingFD = bpf_obj_get(pendingPin.c_str());
  suite.expect(flowFD >= 0 && pendingFD >= 0,
               "host_tcx_retention_opens_authoritative_maps_for_partial_absence_cases");
  pair.host.detachBPF(BPF_TCX_INGRESS);
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_egress_only_live_direction_as_absent");
  pair.host.detachBPF(BPF_TCX_EGRESS);
  suite.expect(BPFProgram::openTCXIdentity(pair.host.ifidx, BPF_TCX_INGRESS, retained.ingress.programID, borrowed) == false,
               "host_tcx_retention_explicit_detach_removes_live_ingress_link");
  const bool mapPinsRemoved = (::unlink(flowPin.c_str()) == 0 || errno == ENOENT) &&
                              (::unlink(pendingPin.c_str()) == 0 || errno == ENOENT);
  suite.expect(mapPinsRemoved && flowFD >= 0 && pendingFD >= 0 &&
               bpf_obj_pin(flowFD, flowPin.c_str()) == 0 && bpf_obj_pin(pendingFD, pendingPin.c_str()) == 0,
               "host_tcx_retention_constructs_map_only_partial_absence_state");
  suite.expect(!switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_rejects_map_only_state_as_absent");
  String targetPin = {};
  switchboardWormholeTargetPinPath(targetPin, pair.host.ifidx);
  suite.expect(::unlink(flowPin.c_str()) == 0 && ::unlink(pendingPin.c_str()) == 0 &&
               ::unlink(targetPin.c_str()) == 0 &&
               switchboardHostTCXPairCleanlyAbsent(pair.host.ifidx, "/sys/fs/bpf"_ctv),
               "host_tcx_retention_accepts_only_complete_interface_bound_absence");
  if (flowFD >= 0) ::close(flowFD);
  if (pendingFD >= 0) ::close(pendingFD);

  (void)testCrashRetainsAndNewNeuronAdopts(suite, ingressObjectPath, egressObjectPath);
  (void)testContainerLinkIngressSurvivesProcessReplacement(suite, argv[1]);

  return suite.failed == 0 ? 0 : 1;
}
