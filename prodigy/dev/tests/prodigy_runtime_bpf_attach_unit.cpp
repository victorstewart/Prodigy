// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// The kernel backend of the live runtime BPF handoff on real hooks: XDP and
// TCX ingress and egress links on a veth, and netkit primary and peer
// programs on a netkit pair. Every hook moves from its predecessor to its
// successor by compare-and-swap, a stale expectation changes nothing, and
// recovery under the source bundle puts every predecessor back. Marked
// frames show which program ran after each step.
//
// Privileged: run only in a disposable guest, inside a private network
// namespace with a private bpffs (prodigy_runtime_bpf_attach_unit.sh).
#include <net/if.h>
#include <arpa/inet.h>
#include <networking/includes.h>
#include <services/debug.h>
#include <ebpf/program.h>
#include <networking/netlink.h>
#include <prodigy/neuron/neuron.h>
#include <switchboard/runtime.bpf.attach.h>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/socket.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>

namespace {

unsigned failures = 0;

void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "ok" : "FAIL", name);
  if (!ok) ++failures;
}

uint32_t programID(int fd)
{
  bpf_prog_info info = {};
  __u32 length = sizeof(info);
  return fd >= 0 && bpf_prog_get_info_by_fd(fd, &info, &length) == 0 ? info.id : 0;
}

// Sends one marked frame from rb1 to rb0 and returns the counter's change.
uint32_t markedFrameDelta(int counterFD, uint32_t ifindexFrom, uint32_t ifindexTo)
{
  constexpr uint16_t protocol = 0x88b5;
  uint32_t key = 0, before = 0, after = 0;
  (void)bpf_map_lookup_elem(counterFD, &key, &before);
  const int sender = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(protocol));
  sockaddr_ll peer = {};
  peer.sll_family = AF_PACKET;
  peer.sll_protocol = htons(protocol);
  peer.sll_ifindex = int(ifindexFrom);
  peer.sll_halen = ETH_ALEN;
  struct Frame {
    ethhdr ethernet;
    uint8_t payload[46];
  } frame = {};
  std::memset(frame.ethernet.h_dest, 0xff, ETH_ALEN);
  frame.ethernet.h_proto = htons(protocol);
  (void)ifindexTo;
  if (sender >= 0) (void)::sendto(sender, &frame, sizeof(frame), 0, reinterpret_cast<sockaddr *>(&peer), sizeof(peer));
  if (sender >= 0) ::close(sender);
  ::usleep(50'000);
  (void)bpf_map_lookup_elem(counterFD, &key, &after);
  return after - before;
}

} // namespace

int main(void)
{
  if (std::system("set -e; ip link set lo up; ip link add rb0 type veth peer name rb1; ip link set rb0 up; ip link set rb1 up; "
                  "ip link add nk0 type netkit; ip link set nk0 up") != 0)
  {
    std::printf("FAIL: private devices\n");
    return 1;
  }
  const uint32_t veth = if_nametoindex("rb0"), vethPeer = if_nametoindex("rb1"), netkit = if_nametoindex("nk0");
  std::error_code error;
  const auto path = std::filesystem::read_symlink("/proc/self/exe", error).parent_path() / "test-fixtures" / "tcx_handoff_fixture.ebpf.o";
  using Object = std::unique_ptr<bpf_object, decltype(&bpf_object__close)>;
  Object object(bpf_object__open_file(path.c_str(), nullptr), bpf_object__close);
  if (error || !object || bpf_object__load(object.get()) != 0)
  {
    std::printf("FAIL: fixture object\n");
    return 1;
  }
  auto fd = [&](const char *name) {
    auto *program = bpf_object__find_program_by_name(object.get(), name);
    return program ? bpf_program__fd(program) : -1;
  };
  const int counterFD = bpf_object__find_map_fd_by_name(object.get(), "handoff_packets");

  // Predecessors attached as Prodigy attaches them.
  struct bpf_xdp_attach_opts xdpOptions = {};
  xdpOptions.sz = sizeof(xdpOptions);
  bool attached = bpf_xdp_attach(int(veth), fd("xdp_before"), XDP_FLAGS_SKB_MODE, &xdpOptions) == 0;
  struct bpf_link *ingress = bpf_program__attach_tcx(bpf_object__find_program_by_name(object.get(), "before"), int(veth), nullptr);
  struct bpf_link *egress = bpf_program__attach_tcx(bpf_object__find_program_by_name(object.get(), "egress_before"), int(veth), nullptr);
  attached = attached && ingress && egress;
  struct bpf_prog_attach_opts netkitOptions = {};
  netkitOptions.sz = sizeof(netkitOptions);
  attached = attached && bpf_prog_attach_opts(fd("primary_before"), int(netkit), BPF_NETKIT_PRIMARY, &netkitOptions) == 0 &&
             bpf_prog_attach_opts(fd("peer_before"), int(netkit), BPF_NETKIT_PEER, &netkitOptions) == 0;
  expect(attached, "predecessors_attach_to_every_hook_kind");

  ProdigyRuntimeBPFHandoffJournal journal = {};
  journal.operationID = 0x71;
  journal.operationBindingSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  journal.sourceBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  journal.targetBundleSHA256.assign("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  auto hook = [&](uint8_t object, ProdigyRuntimeBPFAttachKind kind, uint32_t ifindex, const char *from, const char *to) {
    journal.hooks.push_back({object, kind, ifindex, 0, programID(fd(from)), programID(fd(to))});
  };
  hook(0, ProdigyRuntimeBPFAttachKind::xdp, veth, "xdp_before", "xdp_after");
  hook(1, ProdigyRuntimeBPFAttachKind::tcxIngress, veth, "before", "after");
  hook(2, ProdigyRuntimeBPFAttachKind::tcxEgress, veth, "egress_before", "egress_after");
  hook(3, ProdigyRuntimeBPFAttachKind::netkitPrimary, netkit, "primary_before", "primary_after");
  hook(5, ProdigyRuntimeBPFAttachKind::netkitPeer, netkit, "peer_before", "peer_after");

  String durable = {};
  SwitchboardRuntimeBPFKernelBackend backend;
  backend.persistJournal = [&](const ProdigyRuntimeBPFHandoffJournal& record, String&) {
    durable.clear();
    return BitseryEngine::serialize(durable, const_cast<ProdigyRuntimeBPFHandoffJournal&>(record));
  };
  bool holdsPredecessors = true;
  for (const auto& each : journal.hooks) holdsPredecessors = holdsPredecessors && backend.attached(each) == each.predecessorProgramID;
  expect(holdsPredecessors, "backend_reads_each_predecessor");
  // rb1 -> rb0 crosses rb0's XDP and TCX ingress.
  expect(markedFrameDelta(counterFD, vethPeer, veth) == 11, "predecessors_run_on_the_veth");

  // A stale expectation changes nothing.
  expect(!backend.exchange(journal.hooks[1], journal.hooks[1].successorProgramID, journal.hooks[1].predecessorProgramID) &&
             !backend.exchange(journal.hooks[3], journal.hooks[3].successorProgramID, journal.hooks[3].predecessorProgramID) &&
             !backend.exchange(journal.hooks[0], journal.hooks[0].successorProgramID, journal.hooks[0].predecessorProgramID) &&
             backend.attached(journal.hooks[1]) == journal.hooks[1].predecessorProgramID,
         "a_stale_compare_and_swap_changes_no_hook");

  String failure = {};
  const auto outcome = prodigyApplyRuntimeBPFHandoff(journal, backend, failure);
  bool holdsSuccessors = outcome == ProdigyRuntimeBPFHandoffOutcome::successor;
  for (const auto& each : journal.hooks) holdsSuccessors = holdsSuccessors && backend.attached(each) == each.successorProgramID;
  expect(holdsSuccessors, "every_hook_kind_swaps_to_its_successor");
  if (!failure.empty()) std::printf("  %s\n", failure.c_str());
  expect(markedFrameDelta(counterFD, vethPeer, veth) == 22, "successors_run_on_the_veth");
  uint32_t links[64] = {}, programs[64] = {}, count = 0;
  expect(SwitchboardRuntimeBPFKernelBackend::queryHook(veth, BPF_TCX_INGRESS, programs, links, count) && count == 1 &&
             links[0] != 0 && bpf_link__fd(ingress) >= 0,
         "the_tcx_link_is_updated_in_place");

  ProdigyRuntimeBPFHandoffJournal recovered = {};
  const bool loaded = BitseryEngine::deserializeSafe(durable, recovered) && recovered.phase == ProdigyRuntimeBPFHandoffPhase::verified;
  expect(loaded && prodigyRecoverRuntimeBPFHandoff(recovered, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::predecessor,
         "recovery_under_the_source_bundle_restores_predecessors");
  holdsPredecessors = true;
  for (const auto& each : journal.hooks) holdsPredecessors = holdsPredecessors && backend.attached(each) == each.predecessorProgramID;
  expect(holdsPredecessors && markedFrameDelta(counterFD, vethPeer, veth) == 11, "predecessors_run_again_after_rollback");

  bpf_link__destroy(egress);
  bpf_link__destroy(ingress);
  std::printf("failures=%u\n", failures);
  return failures == 0 ? 0 : 1;
}
