// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// The kernel backend of the live runtime BPF handoff on real hooks: XDP and
// TCX ingress and egress links on a veth, and netkit primary and peer
// programs on a netkit pair. Every hook moves from its predecessor to its
// successor by compare-and-swap, a stale expectation changes nothing, and
// recovery under the source bundle puts every predecessor back. Marked
// frames show which program ran after each step. A retained map's state is
// then converted under concurrent predecessor writes and caught up after the
// swap without losing a write of either generation.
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
#include <switchboard/runtime.bpf.successor.h>

#include <atomic>
#include <thread>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/socket.h>
#include <linux/magic.h>
#include <sys/statfs.h>
#include <sys/utsname.h>
#include <string_view>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>

namespace {

// Refuse direct execution in the guest's own namespaces even if all four
// authorization variables are present. Read the guest view through PID 1.
bool isolatedAppleGuest()
{
  auto matches = [](const char *key, std::string_view expected) {
    const char *value = std::getenv(key);
    return value && !expected.empty() && value == expected;
  };
  struct utsname system = {};
  std::error_code error;
  if (::geteuid() || ::uname(&system) != 0 || std::string_view(system.machine) != "aarch64" ||
      std::string_view(system.release) != "7.1.3-appledev" ||
      !matches("PRODIGY_DEV_TEST_BOUNDARY", "apple-container") ||
      !matches("PRODIGY_DEV_APPLE_CONTAINER_ID", system.nodename) ||
      !matches("PRODIGY_DEV_ALLOW_BPF_ATTACH", "1") || !matches("PRODIGY_BPF_AUTHORIZATION", "guest-only") ||
      std::filesystem::read_symlink("/proc/1/exe", error) != "/.cz-init" || error)
    return false;

  auto distinct = [](const char *local, const char *guest) {
    struct stat a = {}, b = {};
    return ::stat(local, &a) == 0 && ::stat(guest, &b) == 0 && a.st_dev == b.st_dev && a.st_ino != b.st_ino;
  };
  struct stat local = {}, guest = {};
  struct statfs filesystem = {};
  String digest = {};
  return distinct("/proc/self/ns/net", "/proc/1/ns/net") && distinct("/proc/self/ns/mnt", "/proc/1/ns/mnt") &&
         ::statfs("/sys/fs/bpf", &filesystem) == 0 && filesystem.f_type == BPF_FS_MAGIC &&
         ::stat("/sys/fs/bpf", &local) == 0 && ::stat("/proc/1/root/sys/fs/bpf", &guest) == 0 &&
         local.st_dev != guest.st_dev && std::filesystem::is_empty("/sys/fs/bpf", error) && !error &&
         prodigyComputeFileSHA256Hex(String("/sys/kernel/notes"), digest) &&
         digest == "3759f7b906d6948f7f75cb98eb89795d8f253059f3a4fdbc7714e61b9efd55ba"_ctv;
}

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

struct FlowV0 {
  uint32_t packets;
  int32_t delta;
  uint32_t ring, generation;
  uint32_t retired;
};

struct FlowV1 {
  uint64_t packets;
  int64_t delta;
  uint32_t ring, generation;
  uint32_t weight;
  uint32_t fresh;
};

struct Key {
  uint32_t address;
  uint16_t port, pad;
};

// A predecessor writes the old map throughout the copy; after the swap a
// successor writes the new one. No write of either may be lost.
void testStateCopyUnderLoad(const char *v0, const char *v1)
{
  std::vector<ProdigyBPFMapLayout> from, to;
  std::string failure;
  if (!prodigyReadBPFObjectMapLayouts(v0, from, failure) || !prodigyReadBPFObjectMapLayouts(v1, to, failure))
  {
    expect(false, "state_copy_reads_fixture_layouts");
    return;
  }
  auto layout = [](const std::vector<ProdigyBPFMapLayout>& layouts) {
    return *std::find_if(layouts.begin(), layouts.end(), [](const auto& each) { return each.name == "fixture_flows"; });
  };
  const ProdigyBPFMapLayout oldLayout = layout(from), newLayout = layout(to);
  ProdigyBPFMapConversion conversion;
  const bool planned = prodigyPlanBPFMapConversion(oldLayout, newLayout, conversion, failure) == ProdigyBPFMapChange::convertible;
  const int oldFD = bpf_map_create(BPF_MAP_TYPE_HASH, "old_flows", sizeof(Key), sizeof(FlowV0), oldLayout.maxEntries, nullptr);
  const int newFD = bpf_map_create(BPF_MAP_TYPE_HASH, "new_flows", sizeof(Key), sizeof(FlowV1), newLayout.maxEntries, nullptr);
  if (!planned || oldFD < 0 || newFD < 0)
  {
    expect(false, "state_copy_creates_both_generations");
    return;
  }
  constexpr uint32_t keys = 1000;
  std::vector<uint32_t> lastOld(keys, 0); // the last packets value the predecessor wrote, 0 for none
  for (uint32_t address = 0; address < keys / 2; ++address)
  {
    Key key = {address, 80, 0};
    FlowV0 value = {address + 1, -int32_t(address), address % 7, 1, 0};
    (void)bpf_map_update_elem(oldFD, &key, &value, BPF_ANY);
    lastOld[address] = value.packets;
  }
  std::atomic<bool> predecessorRuns {true};
  std::atomic<uint64_t> writes {0};
  std::thread predecessor([&] {
    uint32_t round = 1;
    while (predecessorRuns.load())
    {
      for (uint32_t address = 0; address < keys && predecessorRuns.load(); address += 3)
      {
        Key key = {address, 80, 0};
        FlowV0 value = {round * 100'000 + address, -int32_t(round), address % 7, round, 0};
        // Every 4th written key of this pass is deleted instead.
        if (address % 4 == 0 && round % 2 == 0)
        {
          if (bpf_map_delete_elem(oldFD, &key) == 0 || errno == ENOENT) lastOld[address] = 0;
        }
        else if (bpf_map_update_elem(oldFD, &key, &value, BPF_ANY) == 0) lastOld[address] = value.packets;
        writes.fetch_add(1);
      }
      ++round;
    }
  });
  while (writes.load() < 2'000) std::this_thread::yield();
  ProdigyBPFMapCopy copy;
  const bool copied = prodigyCopyBPFMap(oldFD, oldLayout, newFD, newLayout, conversion, copy, failure);
  while (writes.load() < 6'000) std::this_thread::yield(); // more writes after the copy, before the swap
  predecessorRuns.store(false); // the swap: the predecessor stops writing
  predecessor.join();

  // The successor writes some keys before the catch-up.
  std::vector<uint64_t> successorWrote(keys, 0);
  for (uint32_t address = 1; address < keys; address += 5)
  {
    Key key = {address, 80, 0};
    FlowV1 value = {9'000'000ull + address, 0, 0, 0, 7, 1};
    (void)bpf_map_update_elem(newFD, &key, &value, BPF_ANY);
    successorWrote[address] = value.packets;
  }
  const bool caught = copied && prodigyCatchUpBPFMap(oldFD, oldLayout, newFD, newLayout, conversion, copy, failure);
  uint32_t lostPredecessor = 0, lostSuccessor = 0, missing = 0, resurrected = 0;
  for (uint32_t address = 0; address < keys; ++address)
  {
    Key key = {address, 80, 0};
    FlowV1 value = {};
    const bool present = bpf_map_lookup_elem(newFD, &key, &value) == 0;
    if (successorWrote[address] != 0)
    {
      if (!present || value.packets != successorWrote[address]) ++lostSuccessor;
    }
    else if (lastOld[address] != 0)
    {
      if (!present) ++missing;
      else if (value.packets != lastOld[address] || value.weight != 7) ++lostPredecessor;
    }
    else if (present)
    {
      ++resurrected; // deleted by the predecessor, never written by the successor
    }
  }
  std::printf("  state copy: predecessor writes=%llu copied=%llu inserted=%llu recopied=%llu removed=%llu kept successor=%llu\n",
              (unsigned long long)writes.load(), (unsigned long long)copy.copied, (unsigned long long)copy.inserted,
              (unsigned long long)copy.recopied, (unsigned long long)copy.removed, (unsigned long long)copy.keptSuccessorWrites);
  expect(caught && copy.recopied + copy.inserted > 0, "writes_during_the_copy_are_caught_up");
  expect(caught && lostPredecessor == 0 && missing == 0, "no_predecessor_write_is_lost");
  expect(caught && lostSuccessor == 0, "no_successor_write_is_overwritten");
  expect(caught && copy.removed > 0 && resurrected == 0, "an_entry_deleted_during_the_copy_is_not_resurrected");
  ::close(oldFD);
  ::close(newFD);
}

// A successor loaded against a live predecessor: the unchanged map is the
// predecessor's own, the changed one is converted from it, and a layout
// change to a shared map is refused before anything loads.
void testSuccessorFromLivePredecessor(const char *v0, const char *v1)
{
  BPFProgram predecessor;
  if (!predecessor.load(String(v0), String("fixture_program")))
  {
    expect(false, "successor_test_loads_the_predecessor");
    return;
  }
  int flowsFD = -1, configFD = -1;
  predecessor.openMap(String("fixture_flows"), [&](int fd) { flowsFD = fd; });
  predecessor.openMap(String("fixture_config"), [&](int fd) { configFD = fd; });
  for (uint32_t address = 0; address < 100; ++address)
  {
    Key key = {address, 0, 0};
    FlowV0 value = {address * 3, -int32_t(address), 1, 2, 99};
    (void)bpf_map_update_elem(flowsFD, &key, &value, BPF_ANY);
  }
  uint32_t zero = 0;
  uint64_t config = 0xfeed;
  (void)bpf_map_update_elem(configFD, &zero, &config, BPF_ANY);

  static constexpr const char *flowsShared[] = {"fixture_flows"};
  SwitchboardRuntimeBPFSuccessor refused;
  std::string failure;
  expect(!switchboardLoadRuntimeBPFSuccessor(String(v1), String("fixture_program"), predecessor.prog_fd, flowsShared, refused, failure) &&
             failure.find("shared map fixture_flows") != std::string::npos && refused.programID() == 0,
         "a_shared_map_layout_change_is_refused_before_loading");

  static constexpr const char *noneShared[] = {"unrelated"};
  SwitchboardRuntimeBPFSuccessor successor;
  failure.clear();
  const bool loaded = switchboardLoadRuntimeBPFSuccessor(String(v1), String("fixture_program"), predecessor.prog_fd, noneShared, successor, failure);
  if (!loaded) std::printf("  successor failure: %s\n", failure.c_str());
  expect(loaded && successor.programID() != 0 && successor.converted.size() == 1 && successor.converted[0].name == "fixture_flows",
         "the_successor_loads_and_converts_only_the_changed_map");
  if (!loaded) return;

  // A write after the copy, before the swap, is caught up.
  Key late = {7, 0, 0};
  FlowV0 lateValue = {123456, -5, 1, 2, 0};
  (void)bpf_map_update_elem(flowsFD, &late, &lateValue, BPF_ANY);
  expect(successor.catchUp(failure), "the_successor_catches_up");

  int newFlowsFD = -1, newConfigFD = -1;
  successor.program->openMap(String("fixture_flows"), [&](int fd) { newFlowsFD = fd; });
  successor.program->openMap(String("fixture_config"), [&](int fd) { newConfigFD = fd; });
  auto mapID = [](int fd) {
    bpf_map_info info = {};
    __u32 length = sizeof(info);
    return fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &length) == 0 ? info.id : 0u;
  };
  expect(mapID(newConfigFD) != 0 && mapID(newConfigFD) == mapID(configFD), "an_unchanged_map_is_the_predecessors_own");
  expect(mapID(newFlowsFD) != 0 && mapID(newFlowsFD) != mapID(flowsFD), "a_changed_map_is_new");
  uint32_t wrong = 0;
  for (uint32_t address = 0; address < 100; ++address)
  {
    Key key = {address, 0, 0};
    FlowV1 value = {};
    const uint64_t expected = address == 7 ? 123456 : address * 3;
    if (bpf_map_lookup_elem(newFlowsFD, &key, &value) != 0 || value.packets != expected || value.weight != 7 || value.fresh != 0 ||
        value.ring != 1 || value.generation != 2)
      ++wrong;
  }
  expect(wrong == 0, "every_entry_converts_with_late_writes_and_defaults");
}

void testPinnedTransaction(const std::filesystem::path& path, const ProdigyRuntimeBPFHandoffJournal& original,
                           int counter, uint32_t from, uint32_t to)
{
  using namespace ProdigyRuntimeBPFUpgrade;
  Prepared prepared;
  prepared.ownsObjectPaths = false;
  prepared.clusterUUID = original.clusterUUID;
  prepared.operationID = original.operationID;
  prepared.bindingSHA256 = original.operationBindingSHA256;
  prepared.sourceBundleSHA256 = original.sourceBundleSHA256;
  prepared.targetBundleSHA256 = original.targetBundleSHA256;
  auto& delta = prepared.objects.emplace_back();
  delta.object = prodigyRetainedRuntimeObjects[1];
  delta.convertsState = true;
  delta.sourcePath.assign(path.c_str());
  delta.targetPath.assign((path.parent_path() / "tcx_handoff_fixture.next.ebpf.o").c_str());
  BPFProgram owner;
  auto hook = original.hooks[1];
  hook.phase = ProdigyRuntimeBPFHookPhase::prepared;
  hook.successorProgramID = 0;
  String failure;
  Journal journal;
  const bool ready = prodigyComputeFileSHA256Hex(delta.sourcePath, delta.sourceSHA256) &&
      prodigyComputeFileSHA256Hex(delta.targetPath, delta.targetSHA256) &&
      owner.loadPreattached(BPF_TCX_INGRESS, int(to), hook.predecessorProgramID, delta.sourcePath) &&
      prepare(prepared, {{hook, "before", &owner}}, journal, failure) && pinsCurrent(journal, failure);
  expect(ready, "production_preparation_pins_both_programs_with_a_new_private_map");
  if (!ready)
  {
    std::printf("  %s\n", failure.c_str());
    return;
  }
  const auto orphan = "/sys/fs/bpf/" + directory(0xfeed);
  expect(::mkdir(orphan.c_str(), 0700) == 0 &&
             bpf_obj_pin(owner.prog_fd, pinPath(0xfeed, hook.predecessorProgramID).c_str()) == 0 &&
             sweep(journal.operationID, failure) && !std::filesystem::exists(orphan) && pinsCurrent(journal, failure),
         "restart_sweeps_only_orphaned_pins");
  char name[] = "/tmp/runtime-bpf-attach-unit.XXXXXX";
  int fd = ::mkstemp(name);
  String record(name);
  if (fd >= 0) ::close(fd);
  Kernel kernel;
  kernel.persistJournal = [&](const Journal& next, String& report) { return Store::persist(record, next, report); };
  // Model process death between a successful exchange and its journal update.
  bool found = false;
  Journal recovered;
  int policy = -1;
  owner.openMap("handoff_policy"_ctv, [&](int map) { policy = map; });
  uint32_t key = 0, value = 5;
  const uint32_t stagedID = journal.hooks[0].successorProgramID;
  expect(fd >= 0 && Store::persist(record, journal, failure) &&
             bpf_map_update_elem(policy, &key, &value, BPF_ANY) == 0 &&
             Store::load(record, journal, found, failure) && found &&
             refreshPrepared(journal, [&](uint8_t) { return delta.targetPath; }, failure) &&
             journal.hooks[0].successorProgramID != stagedID && pinsCurrent(journal, failure),
         "staged_policy_is_refreshed_after_the_last_writer_stops");
  const auto& live = journal.hooks[0];
  journal.phase = Phase::applying;
  expect(fd >= 0 && Store::persist(record, journal, failure) &&
             kernel.exchange(live, live.predecessorProgramID, live.successorProgramID) &&
             Store::load(record, recovered, found, failure) && found && pinsCurrent(recovered, failure) &&
             prodigyRecoverRuntimeBPFHandoff(recovered, true, kernel, failure) == Outcome::successor &&
             markedFrameDelta(counter, from, to) == 18,
         "restart_after_unrecorded_exchange_keeps_the_live_counter");
  expect(Store::load(record, recovered, found, failure) && found && recovered.phase == Phase::verified &&
             prodigyRecoverRuntimeBPFHandoff(recovered, false, kernel, failure) == Outcome::predecessor &&
             markedFrameDelta(counter, from, to) == 16,
         "durable_rollback_restores_the_prior_program_and_counter");
  expect(fd >= 0 && Store::remove(record, failure) && sweep(0, failure) &&
             std::filesystem::is_empty("/sys/fs/bpf"), "retirement_releases_all_program_pins");
  if (!failure.empty()) std::printf("  %s\n", failure.c_str());
}

void testRuntimeObjects(const std::filesystem::path& root)
{
  constexpr const char *names[] = {"bal_ingress", "host_ingress", "host_egress", "ct_ingress",
                                   "ct_ingress", "ct_egress", "ct_egress", "host_ingress"};
  static_assert(std::size(names) == ProdigyRuntimeBPFHandoffMaximumObjects);
  for (size_t i = 0; i < std::size(names); ++i)
  {
    String path((root / prodigyRetainedRuntimeObjects[i]).c_str());
    std::string reason;
    std::vector<ProdigyBPFMapLayout> layouts;
    BPFProgram predecessor;
    bool ok = prodigyReadBPFObjectMapLayouts(path.c_str(), layouts, reason) && !layouts.empty();
    String target(path);
    if (i == 3)
    {
      target.assign((root / "test-fixtures" / prodigyRetainedRuntimeObjects[i]).c_str());
      std::vector<ProdigyRuntimeBPFObjectDelta> changes;
      ProdigyRuntimeBPFDelta delta;
      String failure;
      auto resolve = [&](size_t index, bool successor, String& result) {
        if (index == i) result = successor ? target : path;
        return true;
      };
      ok = ok && prodigyClassifyRuntimeBPFObjectDeltas(resolve, false, true, false, changes, delta, &failure) &&
           delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects && changes.size() == 1 && !changes[0].convertsState;
      expect(ok, "real_container_ingress_debug_change_is_admitted");
      if (!ok) std::printf("  %s\n", failure.c_str());
    }
    for (const char *entry : {names[i], (i == 5 || i == 6) ? "ct_link_ingress" : nullptr})
    {
      if (!entry || !ok) break;
      SwitchboardRuntimeBPFSuccessor next;
      ok = predecessor.load(path, String(entry), [](bpf_object *obj, Vector<int>&) {
             switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
           }) &&
           switchboardLoadRuntimeBPFSuccessor(target, String(entry), predecessor.prog_fd,
                                             prodigyRuntimeBPFSharedMaps, next, reason) &&
           next.converted.empty() && next.programID() != programID(predecessor.prog_fd);
      if (!ok) break;
      // Compare only maps the selected predecessor program actually uses.
      for (int oldFD : next.predecessorMapFDs)
      {
        bpf_map_info info = {};
        __u32 bytes = sizeof(info);
        if (bpf_map_get_info_by_fd(oldFD, &info, &bytes) != 0) { ok = false; break; }
        auto *map = bpf_object__find_map_by_name(next.program->obj, info.name);
        if (!map && i == 3 && (!std::strcmp(info.name, "pkt_counter") || !std::strcmp(info.name, "packet_map"))) continue;
        if (!map || switchboardKernelMapID(bpf_map__fd(map)) != info.id)
        {
          reason = std::string("lost map identity: ") + info.name;
          ok = false;
          break;
        }
      }
    }
    expect(ok, prodigyRetainedRuntimeObjects[i]);
    if (!ok) std::printf("  %s\n", reason.c_str());
  }
}

} // namespace

int main(void)
{
  if (!isolatedAppleGuest())
  {
    std::fprintf(stderr, "FAIL: run prodigy_runtime_bpf_attach_unit.sh in the verified Apple guest\n");
    return 1;
  }
  if (std::system("set -e; ip link set lo up; ip link add rb0 type veth peer name rb1; ip link set rb0 up; ip link set rb1 up; "
                  "ip link add nk0 type netkit peer name nk1; ip link set nk0 up; ip link set nk1 up") != 0)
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
  journal.clusterUUID = 0xc1;
  journal.operationID = 0x71;
  journal.operationBindingSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  journal.sourceBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  journal.targetBundleSHA256.assign("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  auto hook = [&](uint8_t object, ProdigyRuntimeBPFAttachKind kind, uint32_t ifindex, const char *from, const char *to) {
    journal.objects.push_back({object, journal.sourceBundleSHA256, journal.targetBundleSHA256});
    const uint128_t containerUUID = ifindex == netkit ? 0x77 : 0;
    journal.hooks.push_back({object, kind, ifindex, containerUUID, programID(fd(from)), programID(fd(to))});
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

  testPinnedTransaction(path, journal, counterFD, vethPeer, veth);

  // A live device with no program must stop recovery. Only ENODEV
  // after deleting the pair lets the two container hooks close.
  expect(bpf_prog_detach_opts(fd("primary_before"), int(netkit), BPF_NETKIT_PRIMARY, nullptr) == 0 &&
             if_nametoindex("nk0") == netkit && backend.attached(journal.hooks[3]) == ProdigyRuntimeBPFHookUnreadable &&
             prodigyRecoverRuntimeBPFHandoff(recovered, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed,
         "detached_program_on_a_live_device_blocks_recovery");
  failure.clear();
  expect(std::system("ip link delete nk0") == 0 && if_nametoindex("nk0") == 0 &&
             backend.attached(journal.hooks[3]) == 0 && backend.attached(journal.hooks[4]) == 0 &&
             prodigyRecoverRuntimeBPFHandoff(recovered, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::predecessor &&
             recovered.hooks[3].phase == ProdigyRuntimeBPFHookPhase::closed &&
             recovered.hooks[4].phase == ProdigyRuntimeBPFHookPhase::closed,
         "gone_container_device_closes_both_hooks");

  bpf_link__destroy(egress);
  bpf_link__destroy(ingress);

  const auto fixtures = path.parent_path();
  testRuntimeObjects(fixtures.parent_path());
  testStateCopyUnderLoad((fixtures / "runtime_bpf_layout_fixture.v0.ebpf.o").c_str(),
                         (fixtures / "runtime_bpf_layout_fixture.v1.ebpf.o").c_str());
  testSuccessorFromLivePredecessor((fixtures / "runtime_bpf_layout_fixture.v0.ebpf.o").c_str(),
                                   (fixtures / "runtime_bpf_layout_fixture.v1.ebpf.o").c_str());
  std::printf("failures=%u\n", failures);
  return failures == 0 ? 0 : 1;
}
