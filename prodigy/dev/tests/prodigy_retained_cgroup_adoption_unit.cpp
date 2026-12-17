#include <networking/includes.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>

#include <cassert>
#include <filesystem>
#include <fstream>
#include <unistd.h>

class RetainedCgroupNeuron final : public Neuron {
public:
  String cgroupRoot = {};
  bool restoreSucceeds = false;
  uint32_t published = 0;

  void seed(const String& root, uint8_t datacenterFragment, uint32_t machineFragment)
  {
    cgroupRoot = root;
    lcsubnet6 = {};
    lcsubnet6.dpfx = datacenterFragment;
    lcsubnet6.mpfx[0] = uint8_t((machineFragment >> 16) & 0xffu);
    lcsubnet6.mpfx[1] = uint8_t((machineFragment >> 8) & 0xffu);
    lcsubnet6.mpfx[2] = uint8_t(machineFragment & 0xffu);
    brain = new NeuronBrainControlStream();
    brain->isFixedFile = true;
    brain->fslot = 1;
    brain->connected = true;
  }

  bool inventoryComplete()
  {
    String failure = {};
    return liveContainerInventoryComplete(failure);
  }

  bool publishedExact(uint128_t uuid, pid_t pid) const
  {
    auto found = containers.find(uuid);
    return found != containers.end() && found->second != nullptr &&
        found->second->pid == pid && containerByPid.find(pid) != containerByPid.end() &&
        containerByPid.find(pid)->second == found->second;
  }

  void setFragment(uint8_t datacenterFragment, uint32_t machineFragment)
  {
    lcsubnet6 = {};
    lcsubnet6.dpfx = datacenterFragment;
    lcsubnet6.mpfx[0] = uint8_t((machineFragment >> 16) & 0xffu);
    lcsubnet6.mpfx[1] = uint8_t((machineFragment >> 8) & 0xffu);
    lcsubnet6.mpfx[2] = uint8_t(machineFragment & 0xffu);
  }

  void receiveBootstrap(const ContainerPlan& plan)
  {
    NeuronContainerBootstrap bootstrap = {};
    bootstrap.plan = plan;
    String serialized = {};
    assert(BitseryEngine::serialize(serialized, bootstrap));
    String frame = {};
    uint32_t header = Message::appendHeader(frame, NeuronTopic::stateUpload);
    Message::appendAlignedBuffer<Alignment::one>(
        frame, reinterpret_cast<const uint8_t *>(&lcsubnet6), sizeof(lcsubnet6));
    Message::appendValue(frame, serialized);
    Message::finish(frame, header);
    neuronHandler(reinterpret_cast<Message *>(frame.data()));
  }

protected:
  String containerCgroupInventoryRoot(void) const override { return cgroupRoot; }

  ProdigyHostTask<bool> restoreStateUploadNetworkAsync(
      Container *, CoroutineStack *, String *, std::function<bool()> current) override
  {
    co_return restoreSucceeds && current();
  }

  void queueRestoredStateUploadContainerWaitid(Container *) override {}

  void pushContainer(Container *container) override
  {
    assert(container != nullptr);
    containers.insert_or_assign(container->plan.uuid, container);
    containerByPid.insert_or_assign(container->pid, container);
    ++published;
  }
};

static ContainerPlan retainedPlan(uint128_t uuid, uint8_t fragment)
{
  ContainerPlan plan = {};
  plan.uuid = uuid;
  plan.fragment = fragment;
  plan.state = ContainerState::scheduled;
  plan.config.applicationID = uint16_t(400 + fragment);
  plan.config.versionID = 1;
  plan.config.memoryMB = 64;
  plan.config.nLogicalCores = 1;
  plan.config.runAsID = 0;
  plan.config.type = ApplicationType::stateless;
  return plan;
}

static void writeRetainedCgroup(const std::filesystem::path& root, uint128_t uuid, pid_t pid)
{
  const auto leaf = root / (std::to_string(uint64_t(uuid)) + ".slice") / "leaf";
  std::filesystem::create_directories(leaf);
  std::ofstream(leaf.parent_path() / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(leaf.parent_path() / "cpuset.cpus") << "0\n";
  std::ofstream(leaf.parent_path() / "cpuset.cpus.effective") << "0\n";
  std::ofstream(leaf / "cgroup.procs") << pid << "\n";
}

static String makeRoot(const char *suffix)
{
  const auto base = std::filesystem::current_path() / ".run";
  std::filesystem::create_directories(base);
  std::string pattern = (base / (std::string("prodigy-retained-cgroup-") + suffix + "-XXXXXX")).string();
  char *created = mkdtemp(pattern.data());
  assert(created != nullptr);
  return String(created);
}

static void testThreeNeuronAuthenticatedPendingOwners()
{
  const pid_t self = getpid();
  Vector<std::unique_ptr<RetainedCgroupNeuron>> neurons = {};
  Vector<String> roots = {};
  Vector<ContainerPlan> plans = {};
  for (uint8_t index = 0; index < 3; ++index)
  {
    roots.push_back(makeRoot("three"));
    plans.push_back(retainedPlan(uint128_t(0x771100 + index), uint8_t(index + 1)));
    writeRetainedCgroup(std::filesystem::path(roots.back().c_str()), plans.back().uuid, self);
    auto neuron = std::make_unique<RetainedCgroupNeuron>();
    neuron->seed(roots.back(), 1, uint32_t(0x120000 + index));
    neuron->receiveBootstrap(plans.back());
    assert(neuron->inventoryComplete()); // Exact authenticated pending owner holds the fence.
    assert(!neuron->publishedExact(plans.back().uuid, self));
    neurons.push_back(std::move(neuron));
  }

  for (uint32_t index = 0; index < neurons.size(); ++index)
  {
    neurons[index]->restoreSucceeds = true;
    neurons[index]->receiveBootstrap(plans[index]);
    assert(neurons[index]->publishedExact(plans[index].uuid, self));
    assert(neurons[index]->inventoryComplete());
    assert(neurons[index]->published == 1);
    neurons[index]->receiveBootstrap(plans[index]);
    assert(neurons[index]->published == 1); // exact replay never schedules a duplicate
  }
  for (String& root : roots) std::filesystem::remove_all(root.c_str());
}

static void testRejectsUnprovenCgroupVariants()
{
  const pid_t self = getpid();

  String absentRoot = makeRoot("absent");
  const ContainerPlan absent = retainedPlan(0x771201, 1);
  writeRetainedCgroup(std::filesystem::path(absentRoot.c_str()), absent.uuid, self);
  RetainedCgroupNeuron absentNeuron = {};
  absentNeuron.seed(absentRoot, 1, 0x130001);
  assert(!absentNeuron.inventoryComplete()); // No authoritative bootstrap.

  String pidRoot = makeRoot("pid");
  const ContainerPlan pidPlan = retainedPlan(0x771202, 2);
  writeRetainedCgroup(std::filesystem::path(pidRoot.c_str()), pidPlan.uuid, self);
  RetainedCgroupNeuron pidNeuron = {};
  pidNeuron.seed(pidRoot, 1, 0x130002);
  pidNeuron.receiveBootstrap(pidPlan);
  const auto pidLeaf = std::filesystem::path(pidRoot.c_str()) /
      (std::to_string(uint64_t(pidPlan.uuid)) + ".slice") / "leaf";
  std::ofstream(pidLeaf / "cgroup.procs", std::ios::trunc) << self + 1 << "\n";
  assert(!pidNeuron.inventoryComplete()); // Exact PID, not merely UUID/name, is required.

  String nameRoot = makeRoot("name");
  const ContainerPlan namePlan = retainedPlan(0x771203, 3);
  const auto namePath = std::filesystem::path(nameRoot.c_str()) /
      (std::to_string(uint64_t(namePlan.uuid)) + ".slice");
  const auto differentNamePath = std::filesystem::path(nameRoot.c_str()) /
      (std::to_string(uint64_t(namePlan.uuid + 1)) + ".slice");
  writeRetainedCgroup(std::filesystem::path(nameRoot.c_str()), namePlan.uuid, self);
  RetainedCgroupNeuron nameNeuron = {};
  nameNeuron.seed(nameRoot, 1, 0x130003);
  nameNeuron.receiveBootstrap(namePlan);
  std::filesystem::rename(namePath, differentNamePath);
  assert(!nameNeuron.inventoryComplete()); // Bootstrap cannot open a different cgroup.

  String fragmentRoot = makeRoot("fragment");
  const ContainerPlan fragmentPlan = retainedPlan(0x771204, 4);
  writeRetainedCgroup(std::filesystem::path(fragmentRoot.c_str()), fragmentPlan.uuid, self);
  RetainedCgroupNeuron fragmentNeuron = {};
  fragmentNeuron.seed(fragmentRoot, 1, 0x130004);
  fragmentNeuron.receiveBootstrap(fragmentPlan);
  assert(fragmentNeuron.inventoryComplete());
  fragmentNeuron.setFragment(1, 0x1300ff);
  assert(!fragmentNeuron.inventoryComplete()); // Pending owner is scoped to the admitted fragment.

  std::filesystem::remove_all(absentRoot.c_str());
  std::filesystem::remove_all(pidRoot.c_str());
  std::filesystem::remove_all(nameRoot.c_str());
  std::filesystem::remove_all(fragmentRoot.c_str());
}

// A shared-CPU container created by an older Neuron carries a one-second
// quota period and no cpu.weight. Adoption after a Neuron restart reapplies
// its grant: the 100 ms ceiling and the proportional floor.
static void testAdoptionReappliesSharedCPUGrant()
{
  const pid_t self = getpid();
  String root = makeRoot("shared");
  ContainerPlan plan = retainedPlan(0x771301, 5);
  plan.config.cpuMode = ApplicationCPUMode::shared;
  plan.config.nLogicalCores = 2;
  plan.config.sharedCPUMillis = 1'250;
  writeRetainedCgroup(std::filesystem::path(root.c_str()), plan.uuid, self);
  const auto slice = std::filesystem::path(root.c_str()) / (std::to_string(uint64_t(plan.uuid)) + ".slice");
  std::ofstream(slice / "cpu.max") << "1250000 1000000\n";
  std::ofstream(slice / "cpu.weight") << "100\n";
  auto read = [&](const char *name) {
    std::ifstream file(slice / name);
    std::string value;
    std::getline(file, value);
    return value;
  };

  RetainedCgroupNeuron neuron = {};
  neuron.seed(root, 1, 0x140001);
  neuron.restoreSucceeds = true;
  neuron.receiveBootstrap(plan);
  assert(neuron.publishedExact(plan.uuid, self));
  assert(read("cpu.max") == "125000 100000");
  assert(read("cpu.weight") == "125");
  std::filesystem::remove_all(root.c_str());
}

// A Neuron that dies while it moves a dedicated container's cores leaves the
// container's slice frozen. The next Neuron thaws it when it adopts the
// container, so a container is never left frozen.
static void testAdoptionThawsAContainerLeftFrozen()
{
  const pid_t self = getpid();
  String root = makeRoot("frozen");
  ContainerPlan plan = retainedPlan(0x771401, 6);
  writeRetainedCgroup(std::filesystem::path(root.c_str()), plan.uuid, self);
  const auto slice = std::filesystem::path(root.c_str()) / (std::to_string(uint64_t(plan.uuid)) + ".slice");
  std::ofstream(slice / "cgroup.freeze") << "1\n";
  std::ofstream(slice / "leaf" / "cgroup.freeze") << "1\n";
  auto read = [&](const std::filesystem::path& path) {
    std::ifstream file(path);
    std::string value;
    std::getline(file, value);
    return value;
  };

  RetainedCgroupNeuron neuron = {};
  neuron.seed(root, 1, 0x150001);
  neuron.restoreSucceeds = true;
  neuron.receiveBootstrap(plan);
  assert(neuron.publishedExact(plan.uuid, self));
  assert(read(slice / "cgroup.freeze") == "0");
  assert(read(slice / "leaf" / "cgroup.freeze") == "0");
  std::filesystem::remove_all(root.c_str());
}

// A member adopted after a Neuron restart reopens its background and
// isolated child cgroups exactly as a launch does. Without them every later
// resize of the member fails on the missing background child.
static void testAdoptionReopensChildCgroups()
{
  const pid_t self = getpid();
  String root = makeRoot("adopt-children");
  ContainerPlan plan = retainedPlan(0x771501, 7);
  plan.config.memoryMB = 1'024;
  plan.config.backgroundChildMemoryPercent = 25;
  plan.config.isolatedChildCgroups = 1;
  plan.config.isolatedChildMemoryMB = 192;
  writeRetainedCgroup(std::filesystem::path(root.c_str()), plan.uuid, self);
  const auto slice = std::filesystem::path(root.c_str()) / (std::to_string(uint64_t(plan.uuid)) + ".slice");
  std::filesystem::create_directory(slice / "background");
  std::filesystem::create_directory(slice / "isolated.0");

  RetainedCgroupNeuron neuron = {};
  neuron.seed(root, 1, 0x160001);
  neuron.restoreSucceeds = true;
  neuron.receiveBootstrap(plan);
  assert(neuron.publishedExact(plan.uuid, self));
  const Container *adopted = neuron.containers.find(plan.uuid)->second;
  assert(adopted->backgroundChildCgroup >= 0);
  assert(std::filesystem::equivalent("/proc/self/fd/" + std::to_string(adopted->backgroundChildCgroup), slice / "background"));
  assert(adopted->isolatedChildCgroups.size() == 1);
  assert(std::filesystem::equivalent("/proc/self/fd/" + std::to_string(adopted->isolatedChildCgroups[0]), slice / "isolated.0"));
  std::filesystem::remove_all(root.c_str());
}

static void testRetainedIsolatedChildDescriptors()
{
  String root = makeRoot("children");
  const std::filesystem::path slice = std::filesystem::path(root.c_str()) / "55.slice";
  const auto leaf = slice / "leaf";
  std::filesystem::create_directories(leaf);
  std::filesystem::create_directory(slice / "isolated.0");
  Container owner;
  owner.cgroup = open(leaf.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  assert(owner.cgroup >= 0);
  owner.plan.config.isolatedChildCgroups = 2;
  owner.plan.config.isolatedChildMemoryMB = 192;
  String failure;
  // A third sibling on disk is not the plan's: exactly isolatedChildCgroups open.
  std::filesystem::create_directory(slice / "isolated.2");
  assert(!ContainerManager::ensureIsolatedChildCgroupDescriptors(&owner, &failure));
  assert(owner.isolatedChildCgroups.empty());
  std::filesystem::create_directory_symlink(leaf, slice / "isolated.1");
  assert(!ContainerManager::ensureIsolatedChildCgroupDescriptors(&owner, &failure));
  assert(owner.isolatedChildCgroups.empty());
  std::filesystem::remove(slice / "isolated.1");
  std::filesystem::create_directory(slice / "isolated.1");
  assert(ContainerManager::ensureIsolatedChildCgroupDescriptors(&owner, &failure));
  assert(ContainerManager::ensureIsolatedChildCgroupDescriptors(&owner, &failure));
  assert(owner.isolatedChildCgroups.size() == 2);
  for (size_t i = 0; i < owner.isolatedChildCgroups.size(); ++i)
  {
    const int fd = owner.isolatedChildCgroups[i];
    assert(std::filesystem::equivalent("/proc/self/fd/" + std::to_string(fd),
                                       slice / ("isolated." + std::to_string(i))));
    close(fd);
  }

  // An inconsistent plan never opens a descriptor: 0 with memory, more than
  // the bound, or any without memory.
  for (const auto& [memoryMB, cgroups] : {std::pair<uint32_t, uint32_t> {192, 0},
                                          {192, prodigyContainerRuntimeLimits.maxIsolatedChildCgroups + 1},
                                          {0, 1}})
  {
    Container invalid;
    invalid.cgroup = owner.cgroup;
    invalid.plan.config.isolatedChildMemoryMB = memoryMB;
    invalid.plan.config.isolatedChildCgroups = cgroups;
    failure.clear();
    assert(!ContainerManager::ensureIsolatedChildCgroupDescriptors(&invalid, &failure));
    assert(invalid.isolatedChildCgroups.empty() && failure.size() > 0);
    invalid.cgroup = -1;
  }
  Container none;
  none.cgroup = owner.cgroup;
  assert(ContainerManager::ensureIsolatedChildCgroupDescriptors(&none, &failure));
  assert(none.isolatedChildCgroups.empty());
  none.cgroup = -1;

  close(owner.cgroup);
  std::filesystem::remove_all(root.c_str());
}

// After a Neuron state upload the background child's descriptor is reopened
// beside the leaf, only when the plan has one and never through a symlink.
static void testRetainedBackgroundChildDescriptor()
{
  String root = makeRoot("background");
  const std::filesystem::path slice = std::filesystem::path(root.c_str()) / "56.slice";
  const auto leaf = slice / "leaf";
  std::filesystem::create_directories(leaf);
  Container owner;
  owner.cgroup = open(leaf.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  assert(owner.cgroup >= 0);
  owner.plan.config.memoryMB = 1'024;
  owner.plan.config.backgroundChildMemoryPercent = 25;
  String failure;
  assert(!ContainerManager::ensureBackgroundChildCgroupDescriptor(&owner, &failure));
  assert(owner.backgroundChildCgroup < 0 && failure.size() > 0);
  std::filesystem::create_directory_symlink(leaf, slice / "background");
  failure.clear();
  assert(!ContainerManager::ensureBackgroundChildCgroupDescriptor(&owner, &failure));
  assert(owner.backgroundChildCgroup < 0);
  std::filesystem::remove(slice / "background");
  std::filesystem::create_directory(slice / "background");
  assert(ContainerManager::ensureBackgroundChildCgroupDescriptor(&owner, &failure));
  const int recovered = owner.backgroundChildCgroup;
  assert(recovered >= 0 && std::filesystem::equivalent("/proc/self/fd/" + std::to_string(recovered), slice / "background"));
  assert(ContainerManager::ensureBackgroundChildCgroupDescriptor(&owner, &failure) && owner.backgroundChildCgroup == recovered);
  close(recovered);
  owner.backgroundChildCgroup = -1;

  // Below the 64 MB floor the plan is invalid and nothing is opened.
  Container invalid;
  invalid.cgroup = owner.cgroup;
  invalid.plan.config.memoryMB = 1'024;
  invalid.plan.config.backgroundChildMemoryPercent = 6;
  failure.clear();
  assert(!ContainerManager::ensureBackgroundChildCgroupDescriptor(&invalid, &failure));
  assert(invalid.backgroundChildCgroup < 0 && failure.size() > 0);
  invalid.cgroup = -1;
  Container none;
  none.cgroup = owner.cgroup;
  assert(ContainerManager::ensureBackgroundChildCgroupDescriptor(&none, &failure));
  assert(none.backgroundChildCgroup < 0);
  none.cgroup = -1;

  close(owner.cgroup);
  std::filesystem::remove_all(root.c_str());
}

// A crash between pinning a handoff's programs and persisting its journal
// leaves pins no journal names. Start removes them, and only them.
static void testOrphanPrimaryBalancerPinsAreSwept()
{
  String root = makeRoot("orphan-balancer-pins");
  const auto base = std::filesystem::path(root.c_str());
  auto pins = [&](const char *operation) {
    const auto directory = base / (std::string("prodigy-primary-balancer-") + operation);
    std::filesystem::create_directory(directory);
    std::ofstream(directory / "predecessor") << "p";
    std::ofstream(directory / "successor") << "s";
    return directory;
  };
  String journalOperation = {};
  journalOperation.assignItoh(uint128_t(0xabc123));
  const auto kept = pins(journalOperation.c_str());
  const auto orphan = pins("def456");
  const auto halfPinned = base / "prodigy-primary-balancer-0777";
  std::filesystem::create_directory(halfPinned);
  std::ofstream(halfPinned / "predecessor") << "p";
  std::filesystem::create_directory(base / "prodigy_host_tcx_ingress_2");
  String failure = {};
  assert(prodigySweepOrphanPrimaryBalancerHandoffPins(root, 0xabc123, failure));
  assert(std::filesystem::exists(kept / "successor"));
  assert(!std::filesystem::exists(orphan) && !std::filesystem::exists(halfPinned));
  assert(std::filesystem::exists(base / "prodigy_host_tcx_ingress_2"));

  // No journal: every handoff directory is an orphan. One holding anything
  // but the two pins is left and reported.
  std::ofstream(kept / "unexpected") << "x";
  pins("0999");
  assert(!prodigySweepOrphanPrimaryBalancerHandoffPins(root, 0, failure));
  assert(std::filesystem::exists(kept / "unexpected") && !std::filesystem::exists(base / "prodigy-primary-balancer-0999"));
  std::filesystem::remove_all(root.c_str());
}

int main()
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  testRetainedIsolatedChildDescriptors();
  testRetainedBackgroundChildDescriptor();
  testThreeNeuronAuthenticatedPendingOwners();
  testRejectsUnprovenCgroupVariants();
  testAdoptionReappliesSharedCPUGrant();
  testAdoptionThawsAContainerLeftFrozen();
  testAdoptionReopensChildCgroups();
  testOrphanPrimaryBalancerPinsAreSwept();
  return 0;
}
