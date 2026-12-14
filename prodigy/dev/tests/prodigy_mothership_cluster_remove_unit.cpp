#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.remove.h>
#include <prodigy/mothership/mothership.additional.ingress.retire.h>
#include <prodigy/mothership/mothership.machine.resize.h>
#include <prodigy/additional.ingress.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static MothershipProdigyClusterMachine makeAdoptedMachine(const String& sshAddress, bool isBrain, ClusterMachineBacking backing = ClusterMachineBacking::owned)
{
  MothershipProdigyClusterMachine machine = {};
  machine.source = MothershipClusterMachineSource::adopted;
  machine.backing = backing;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = (backing == ClusterMachineBacking::cloud) ? MachineLifetime::reserved : MachineLifetime::owned;
  machine.isBrain = isBrain;
  machine.ssh.address = sshAddress;
  machine.ssh.port = 22;
  machine.ssh.user = "root"_ctv;
  machine.ssh.privateKeyPath = "/root/.ssh/test"_ctv;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, sshAddress);
  if (backing == ClusterMachineBacking::cloud)
  {
    machine.cloud.schema = "vm"_ctv;
    machine.cloud.cloudID = sshAddress;
    machine.cloud.providerMachineType = "provider-type"_ctv;
  }
  return machine;
}

static ClusterMachine makeTopologyMachine(const String& sshAddress, ClusterMachineSource source, ClusterMachineBacking backing)
{
  ClusterMachine machine = {};
  machine.source = source;
  machine.backing = backing;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = (backing == ClusterMachineBacking::cloud) ? MachineLifetime::reserved : MachineLifetime::owned;
  machine.isBrain = true;
  machine.ssh.address = sshAddress;
  machine.ssh.port = 22;
  machine.ssh.user = "root"_ctv;
  machine.ssh.privateKeyPath = "/root/.ssh/test"_ctv;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, sshAddress);
  if (backing == ClusterMachineBacking::cloud)
  {
    machine.cloud.schema = "vm"_ctv;
    machine.cloud.cloudID = sshAddress;
    machine.cloud.providerMachineType = "provider-type"_ctv;
  }
  return machine;
}

class FakeRemoveHooks final : public MothershipClusterRemoveHooks {
public:

  bool failDNSCleanup = false;
  bool failAdoptedWipe = false;
  bool failAdoptedTagCleanup = false;
  uint32_t dnsRecordsToRemove = 0;

  uint32_t removeDNSCalls = 0;
  uint32_t stopTestClusterCalls = 0;
  uint32_t stopLocalCalls = 0;
  uint32_t stopAdoptedCalls = 0;
  uint32_t clearAdoptedProviderTagsCalls = 0;
  uint32_t destroyCreatedCalls = 0;

  Vector<String> stoppedAdoptedSSHAddresses = {};
  Vector<String> clearedAdoptedProviderCloudIDs = {};
  Vector<String> destroyedCreatedCloudIDs = {};
  Vector<String> callOrder = {};

  bool removeDNSBindings(const MothershipProdigyCluster& cluster, uint32_t& removed, String *failure = nullptr) override
  {
    (void)cluster;
    removeDNSCalls += 1;
    callOrder.push_back("dns"_ctv);
    if (failDNSCleanup)
    {
      if (failure)
      {
        failure->assign("dns cleanup failed"_ctv);
      }
      return false;
    }

    removed = dnsRecordsToRemove;
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopTestCluster(const MothershipProdigyCluster& cluster, String *failure = nullptr) override
  {
    (void)cluster;
    stopTestClusterCalls += 1;
    callOrder.push_back("test"_ctv);
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopAndWipeLocalMachine(const MothershipProdigyCluster& cluster, String *failure = nullptr) override
  {
    (void)cluster;
    stopLocalCalls += 1;
    callOrder.push_back("local"_ctv);
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopAndWipeAdoptedMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) override
  {
    (void)cluster;
    stopAdoptedCalls += 1;
    stoppedAdoptedSSHAddresses.push_back(machine.ssh.address);
    callOrder.push_back("adopted"_ctv);
    if (failAdoptedWipe)
    {
      if (failure)
      {
        failure->assign("adopted wipe failed"_ctv);
      }
      return false;
    }

    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool clearReleasedAdoptedMachineProviderTags(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) override
  {
    (void)cluster;
    clearAdoptedProviderTagsCalls += 1;
    clearedAdoptedProviderCloudIDs.push_back(machine.cloud.cloudID);
    callOrder.push_back("clear-provider-tags"_ctv);
    if (failAdoptedTagCleanup)
    {
      if (failure) failure->assign("adopted provider tag cleanup failed"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  bool destroyCreatedCloudMachines(const MothershipProdigyCluster& cluster, const Vector<ClusterMachine>& machines, uint32_t& destroyed, String *failure = nullptr) override
  {
    (void)cluster;
    destroyCreatedCalls += 1;
    callOrder.push_back("destroy"_ctv);
    destroyed = uint32_t(machines.size());
    for (const ClusterMachine& machine : machines)
    {
      destroyedCreatedCloudIDs.push_back(machine.cloud.cloudID);
    }
    if (failure)
    {
      failure->clear();
    }
    return true;
  }
};

class FakeOfflineDNSRecoveryHooks final : public MothershipOfflineDNSRecoveryHooks {
public:
  bool failExport = false;
  bool failDNS = false;
  uint32_t failWipeCall = 0;
  uint32_t wipeCalls = 0;
  MothershipOfflineDNSCleanupInventory inventory = {};
  Vector<MothershipOfflineDNSCleanupInventory> inventories = {};
  uint32_t exportCalls = 0;
  Vector<String> callOrder = {};
  bool quiesce(const MothershipProdigyClusterMachine&, String *failure) override { callOrder.push_back("quiesce"_ctv); if (failure) failure->clear(); return true; }
  bool exportInventory(const MothershipProdigyClusterMachine&, MothershipOfflineDNSCleanupInventory& result, String *failure) override { callOrder.push_back("export"_ctv); if (failExport) { if (failure) failure->assign("export failed"_ctv); return false; } result = inventories.empty() ? inventory : inventories[exportCalls < inventories.size() ? exportCalls : inventories.size() - 1]; exportCalls += 1; if (failure) failure->clear(); return true; }
  bool removeDNS(const MothershipOfflineDNSCleanupInventory&, uint32_t& removed, String *failure) override { callOrder.push_back("dns"_ctv); if (failDNS) { if (failure) failure->assign("dns failed"_ctv); return false; } removed = 1; if (failure) failure->clear(); return true; }
  bool wipe(const MothershipProdigyClusterMachine&, String *failure) override { callOrder.push_back("wipe"_ctv); if (++wipeCalls == failWipeCall) { if (failure) failure->assign("wipe failed"_ctv); return false; } if (failure) failure->clear(); return true; }
};

static bool writeOfflinePublicRecoveryState(const String& statePath, const ProdigyPersistentBrainSnapshot& snapshot, const ProdigyPersistentLocalBrainState *localState, String& failure)
{
  TidesDB db(statePath);
  ProdigyPersistentStoredBrainSnapshot storedSnapshot = {};
  storedSnapshot.state = snapshot;
  String serialized = {};
  BitseryEngine::serialize(serialized, storedSnapshot);
  if (db.write("brain", "snapshot", serialized, &failure) == false) return false;
  if (localState == nullptr) return true;
  ProdigyPersistentStoredLocalBrainState storedLocal = {};
  storedLocal.state = *localState;
  serialized.clear();
  BitseryEngine::serialize(serialized, storedLocal);
  return db.write("brain", "local_brain_state", serialized, &failure);
}

static bool cleanupOfflinePublicRecoveryState(const String& statePath)
{
  std::error_code error = {};
  std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(statePath.data()), statePath.size()), error);
  return !error;
}

static bool equalStrings(const Vector<String>& values, std::initializer_list<const char *> expected)
{
  if (values.size() != expected.size())
  {
    return false;
  }

  uint32_t index = 0;
  for (const char *item : expected)
  {
    String expectedValue = {};
    expectedValue.assign(item);
    if (values[index] != expectedValue)
    {
      return false;
    }

    index += 1;
  }

  return true;
}

static bool stringContains(const String& haystack, const char *needle)
{
  String haystackText = {};
  haystackText.assign(haystack);
  return std::strstr(haystackText.c_str(), needle) != nullptr;
}

static std::string shellQuote(const std::string& value)
{
  std::string quoted = "'";
  for (char c : value)
  {
    if (c == '\'') quoted += "'\\''";
    else quoted += c;
  }
  return quoted + "'";
}

// Wraps a shell command line that runs a generated removal or cleanup script.
// The script's literal host paths are rewritten into the fixture, but a path
// it builds at run time is not. So the command runs in a private mount
// namespace where every mount except the fixture root is remounted read-only,
// and the namespace refuses to start the command unless the host paths the
// scripts name (/, /containers, /run, /var/lib, /etc, /tmp) are read-only
// there. A missed rewrite then fails with EROFS instead of changing the host.
static std::string removalSandboxCommand(const std::string& writableRoot, const std::string& commandLine)
{
  static const char *prelude = R"SH(set -eu
writable=$1
mount --bind "$writable" "$writable"
findmnt -rn -o TARGET | while IFS= read -r target; do
  case "$target" in "$writable"|"$writable"/*) continue;; esac
  mount -o remount,bind,ro "$target" 2>/dev/null || :
done
for host_path in / /containers /run /var/lib /etc /tmp; do
  [ -e "$host_path" ] || continue
  if [ -w "$host_path" ]; then echo "removal sandbox: $host_path is still writable" >&2; exit 125; fi
done
[ -w "$writable" ] || { echo 'removal sandbox: fixture root is not writable' >&2; exit 125; }
exec /bin/sh -c "$2"
)SH";
  const std::string user = ::geteuid() == 0 ? "" : " --user --map-root-user";
  return "unshare --mount --propagation private" + user + " -- /bin/sh -c " + shellQuote(prelude) +
         " prodigy-removal-sandbox " + shellQuote(writableRoot) + " " + shellQuote(commandLine);
}

static void replaceAll(std::string& value, const std::string& from, const std::string& to)
{
  size_t offset = 0;
  while ((offset = value.find(from, offset)) != std::string::npos)
  {
    value.replace(offset, from.size(), to);
    offset += to.size();
  }
}

static bool runStorageCleanupScript(const String& rendered, const char *scenario, bool expectSuccess, bool expectUnmount, bool expectWipe, bool expectContainerKill = false, bool expectNativeCleanup = false, int expectedUnmountCalls = -1)
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-remove-unit-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath);
  std::string fake = root + "/fake";
  std::string state = root + "/state";
  std::string containers = root + "/containers";
  std::string cgroups = root + "/cgroups";
  std::string run = root + "/run";
  std::string proc = root + "/proc";
  const bool nativeScenario = std::string(scenario) == "native" || std::string(scenario) == "nativebusy" || std::string(scenario) == "nativeabsentruntime";
  ::mkdir(fake.c_str(), 0700); ::mkdir(state.c_str(), 0700); ::mkdir((state + "/fdinfo").c_str(), 0700); ::mkdir(containers.c_str(), 0700); ::mkdir(cgroups.c_str(), 0700); ::mkdir(run.c_str(), 0700); ::mkdir(proc.c_str(), 0700);
  if (std::string(scenario) != "external" && !nativeScenario) std::ofstream(state + "/containers.btrfs.loop").put('x');
  auto write = [&](const char *name, const char *body) { std::ofstream file(fake + "/" + name); file << "#!/bin/sh\n" << body; file.close(); ::chmod((fake + "/" + name).c_str(), 0700); };
  std::filesystem::create_symlink("/usr/bin/awk", fake + "/awk");
  write("systemctl", R"SH(case "$*" in
  *LoadState*) echo loaded;;
  *ActiveState*) { [ "$MOCK_SCENARIO" = stoppedfailed ] || [ "$MOCK_SCENARIO" = failedrunning ]; } && echo failed || echo inactive;;
  *MainPID*) [ "$MOCK_SCENARIO" = failedrunning ] && echo 935 || echo 0;;
  *stop*) echo stop >>"$MOCK_ROOT/log"; [ "$MOCK_SCENARIO" = stopfail ] && exit 1;;
esac
exit 0
)SH");
  write("mountpoint", "[ \"$2\" = \"$MOCK_CONTAINERS\" ] && [ -f \"$MOCK_ROOT/mounted\" ]\n");
  write("findmnt", R"SH(case "$*" in
  *FSTYPE*) echo btrfs;;
  *--target*) case "$MOCK_SCENARIO" in external) echo /dev/sda;; native|nativebusy|nativeabsentruntime) echo /dev/vda3;; *) echo /dev/loop7;; esac;;
  *) echo /dev/sda; [ "$MOCK_SCENARIO" = elsewhere ] && echo /dev/loop7;;
esac
exit 0
)SH");
  write("btrfs", R"SH(case "$*" in
  *"subvolume list"*) case "$MOCK_SCENARIO" in native|nativeabsentruntime) echo "ID 9 gen 1 top level 5 path containers/child"; echo "ID 10 gen 1 top level 5 path containers/child/nested";; esac;;
  *"subvolume delete"*) echo "btrfs-delete $*" >>"$MOCK_ROOT/log";;
esac
exit 0
)SH");
  write("losetup", R"SH(if [ "$1" = -j ]; then
  [ "$MOCK_SCENARIO" = lookupfail ] && exit 1;
  [ "$MOCK_SCENARIO" = ambiguous ] && exit 0;
  [ "$MOCK_SCENARIO" = lostassociation ] && [ -f "$MOCK_ROOT/umount-count" ] && exit 0;
  [ "$MOCK_SCENARIO" = loopchange ] && [ -f "$MOCK_ROOT/umount-count" ] && { echo /dev/loop8; exit 0; };
  [ -f "$MOCK_ROOT/associated" ] && echo /dev/loop7;
else
  echo detach >>"$MOCK_ROOT/log";
  /bin/rm -f "$MOCK_ROOT/associated";
fi
exit 0
)SH");
  write("umount", R"SH(echo umount >>"$MOCK_ROOT/log";
count=0; [ -f "$MOCK_ROOT/umount-count" ] && count=$(cat "$MOCK_ROOT/umount-count"); count=$((count + 1)); echo "$count" >"$MOCK_ROOT/umount-count";
[ "$MOCK_SCENARIO" = umountfail ] && exit 1;
[ "$MOCK_SCENARIO" = persistentbusy ] && exit 1;
[ "$MOCK_SCENARIO" = transientbusy ] && [ "$count" = 1 ] && exit 1;
[ "$MOCK_SCENARIO" = loopchange ] && exit 1;
[ "$MOCK_SCENARIO" = ownerchange ] && { : >"$MOCK_ROOT/owner-changed"; printf '43 1 0:3 / %s rw - ext4 /dev/vda2 rw\n' "$MOCK_CONTAINERS" >"$MOCK_PROC/mountinfo"; printf 'mnt_id:\t43\n' >"$MOCK_ROOT/state/fdinfo/9"; exit 1; };
[ "$MOCK_SCENARIO" = lostassociation ] && {
  /bin/rm -f "$MOCK_ROOT/mounted";
  printf '42 1 0:2 / /elsewhere rw - btrfs /dev/loop7 rw\n' >"$MOCK_PROC/mountinfo";
  exit 1;
};
[ "$MOCK_SCENARIO" = goneafterbusy ] && { /bin/rm -f "$MOCK_ROOT/mounted"; printf '1 0 0:1 / / rw - ext4 /dev/root rw\n' >"$MOCK_PROC/mountinfo"; exit 1; };
/bin/rm -f "$MOCK_ROOT/mounted";
[ "$MOCK_SCENARIO" = autoclear ] && /bin/rm -f "$MOCK_ROOT/associated";
exit 0
)SH");
  write("rm", "case \"$3\" in \"$MOCK_RUN\"/.owned-native-subvolumes.*) exit 0;; esac\necho rm >>\"$MOCK_ROOT/log\"\n");
  write("mkdir", "exec /bin/mkdir \"$@\"\n");
  write("sync", "exit 0\n");
  write("sleep", "exit 0\n");
  write("cat", R"SH(case "$1" in
  "$MOCK_CGROUP"/*.slice/leaf/cgroup.procs)
    case "$MOCK_SCENARIO" in
      cgroup-populated)
        if [ -s "${1%/cgroup.procs}/cgroup.kill" ]; then
          if [ ! -f "$MOCK_ROOT/cgroup-kill-logged" ]; then echo kill >>"$MOCK_ROOT/log"; : >"$MOCK_ROOT/cgroup-kill-logged"; fi;
        else
          echo 123;
        fi;;
      cgroup-remains) echo 123;;
      cgroup-read-fail) exit 1;;
      *) exec /bin/cat "$@";;
    esac;;
  *) exec /bin/cat "$@";;
esac
)SH");
  std::string leaf = cgroups + "/retained.slice/leaf";
  if (std::string(scenario) == "cgroup-populated")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700);
    std::ofstream(leaf + "/cgroup.kill");
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  else if (std::string(scenario) == "cgroup-kill-fail")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700); ::mkdir((leaf + "/cgroup.kill").c_str(), 0700);
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  else if (std::string(scenario) == "cgroup-remains" || std::string(scenario) == "cgroup-read-fail")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700);
    std::ofstream(leaf + "/cgroup.kill");
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  if (!nativeScenario) std::ofstream(root + "/mounted").put('x');
  if (std::string(scenario) == "nativebusy") std::ofstream(root + "/mounted").put('x');
  if (std::string(scenario) != "external" && !nativeScenario) std::ofstream(root + "/associated").put('x');
  if (nativeScenario)
  {
    ::mkdir((containers + "/child").c_str(), 0700); ::mkdir((containers + "/child/nested").c_str(), 0700);
    ::mkdir((containers + "/store").c_str(), 0700); ::mkdir((containers + "/storage").c_str(), 0700); ::mkdir((containers + "/system-store").c_str(), 0700);
  }
  std::ofstream(state + "/fdinfo/9") << "mnt_id:\t42\n";
  std::ofstream(proc + "/mountinfo") << "42 1 0:2 / " << containers << " rw - " << (std::string(scenario) == "external" ? "ext4 /dev/sda" : (nativeScenario ? "btrfs /dev/vda3" : "btrfs /dev/loop7")) << " rw\n";
  String renderedCopy = rendered;
  std::string command(renderedCopy.c_str());
  replaceAll(command, "/var/lib/prodigy/containers.btrfs.loop", "@OWNED_LOOP_IMAGE@");
  replaceAll(command, "/sys/fs/cgroup/containers.slice", cgroups);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/containers", containers);
  replaceAll(command, "/run/prodigy", run);
  replaceAll(command, "/usr/bin/stat -c %d /)", "/usr/bin/stat -c %d " + root + ")");
  replaceAll(command, "/proc/self/fdinfo/9", state + "/fdinfo/9");
  replaceAll(command, "/proc/self/mountinfo", proc + "/mountinfo");
  replaceAll(command, "@OWNED_LOOP_IMAGE@", state + "/containers.btrfs.loop");
  if (std::string(scenario) == "nativeabsentruntime") ::rmdir(run.c_str());
  // A missing mock must fail closed rather than invoke a real host command.
  std::string invoke = "PATH=" + shellQuote(fake) + " MOCK_ROOT=" + shellQuote(root) + " MOCK_RUN=" + shellQuote(run) + " MOCK_CONTAINERS=" + shellQuote(containers) + " MOCK_CGROUP=" + shellQuote(cgroups) + " MOCK_PROC=" + shellQuote(proc) + " MOCK_SCENARIO=" + shellQuote(scenario) + " /bin/sh -c " + shellQuote(command);
  bool success = ::system(removalSandboxCommand(root, invoke).c_str()) == 0;
  std::ifstream log(root + "/log"); std::string lines((std::istreambuf_iterator<char>(log)), {});
  const size_t stop = lines.find("stop");
  const size_t kill = lines.find("kill");
  const size_t unmount = lines.find("umount");
  const size_t wipe = lines.find("rm");
  int unmountCalls = 0;
  for (size_t offset = 0; (offset = lines.find("umount", offset)) != std::string::npos; offset += 6) ++unmountCalls;
  bool killOrder = expectContainerKill == false || (kill != std::string::npos && unmount != std::string::npos && wipe != std::string::npos && stop != std::string::npos && stop < kill && kill < unmount && unmount < wipe);
  const bool nativeCleanup = lines.find("btrfs-delete") != std::string::npos;
  bool okay = stop != std::string::npos && success == expectSuccess && (unmount != std::string::npos) == expectUnmount && (wipe != std::string::npos) == expectWipe && nativeCleanup == expectNativeCleanup && killOrder && (expectedUnmountCalls < 0 || unmountCalls == expectedUnmountCalls);
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

static bool runMigrationResetCleanupFixture(const char *scenario)
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-migration-reset-unit-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath);
  std::string state = root + "/varlib";
  std::string retained = root + "/retained";
  std::string dropins = root + "/dropins";
  std::string fake = root + "/fake";
  std::string source = state + "/state.retained10-0123456789abcdef";
  std::string destination = retained + "/0x1234/state.retained10-0123456789abcdef";
  ::mkdir(state.c_str(), 0700); ::mkdir(dropins.c_str(), 0700); ::mkdir(fake.c_str(), 0700);
  std::ofstream systemctl(fake + "/systemctl"); systemctl << "#!/bin/sh\necho \"$*\" >>\"$MIGRATION_TEST_ROOT/systemctl.log\"\n"; systemctl.close();
  ::chmod((fake + "/systemctl").c_str(), 0700);
  std::ofstream crashEvidence(dropins + "/20-nametag-crash-evidence.conf"); crashEvidence << "[Service]\nEnvironment=keep=1\n"; crashEvidence.close();
  const bool localAuthorityFence = std::string(scenario) == "local-authority";
  std::ofstream migrationFence(dropins + "/99-tidesdb-migration-0123456789abcdef.conf");
  migrationFence << "[Unit]\nConditionPathExists=!" <<
    (localAuthorityFence ? state + "/mothership-local-authority-runtime/0x0123456789abcdef0123456789abcdef/writers-fenced" : root + "/migration/guest/writers-fenced") << "\n";
  migrationFence.close();

  if (std::string(scenario) == "symlink")
  {
    std::string target = root + "/outside";
    ::mkdir(target.c_str(), 0700);
    if (::symlink(target.c_str(), source.c_str()) != 0) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  }
  else
  {
    ::mkdir(source.c_str(), 0700);
    std::ofstream payload(source + "/payload", std::ios::binary); payload << "retained migration bytes"; payload.close();
  }
  if (std::string(scenario) == "collision")
  {
    ::mkdir(retained.c_str(), 0700); ::mkdir((retained + "/0x1234").c_str(), 0700); ::mkdir(destination.c_str(), 0700);
  }

  struct stat before = {};
  bool captured = (std::string(scenario) == "normal" || localAuthorityFence) && ::stat((source + "/payload").c_str(), &before) == 0;
  String reset = {}, fence = {};
  mothershipAppendProdigyMigrationResetCleanupCommand(uint128_t(0x1234), reset);
  mothershipAppendProdigyMigrationFenceCleanupCommand(fence);
  std::string command = "set -eu; "; String resetCopy = reset, fenceCopy = fence; command += resetCopy.c_str(); command += "; "; command += fenceCopy.c_str();
  replaceAll(command, "/var/lib/prodigy-retained", retained);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
  auto invoke = [&]() { return ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin MIGRATION_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0; };
  bool first = invoke();
  bool okay = false;
  if (std::string(scenario) == "normal" || localAuthorityFence)
  {
    struct stat after = {};
    std::ifstream payload(destination + "/payload", std::ios::binary); std::string bytes((std::istreambuf_iterator<char>(payload)), {});
    bool firstState = captured && first && ::stat((destination + "/payload").c_str(), &after) == 0 && before.st_ino == after.st_ino && bytes == "retained migration bytes" &&
                      ::access(source.c_str(), F_OK) != 0 && ::access((dropins + "/99-tidesdb-migration-0123456789abcdef.conf").c_str(), F_OK) != 0 &&
                      ::access((dropins + "/20-nametag-crash-evidence.conf").c_str(), F_OK) == 0;
    struct stat retry = {};
    bool simulatedWipe = ::rmdir(state.c_str()) == 0;
    okay = firstState && simulatedWipe && invoke() && ::stat((destination + "/payload").c_str(), &retry) == 0 && retry.st_ino == before.st_ino;
  }
  else if (std::string(scenario) == "symlink")
  {
    okay = first == false && ::access(source.c_str(), F_OK) == 0 && ::access(destination.c_str(), F_OK) != 0;
  }
  else
  {
    okay = first == false && ::access(source.c_str(), F_OK) == 0 && ::access(destination.c_str(), F_OK) == 0;
  }
  if (!okay) std::fprintf(stderr, "migration reset fixture failed scenario=%s first=%d command=%s\n", scenario, int(first), command.c_str());
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

static bool runRemoteRecoveryCleanupFixture(bool malformedDropin, bool stagingOnly = false, bool partialDropinArchive = false, const char *rejection = "")
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-runtime-recovery-remove-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath), state = root + "/varlib", retained = root + "/retained", dropins = root + "/dropins", fake = root + "/fake";
  const std::string operation = "0x0123456789abcdef0123456789abcdef";
  const std::string operationRoot = state + "/runtime-recovery/" + operation;
  ::mkdir(state.c_str(), 0700); ::mkdir((state + "/runtime-recovery").c_str(), 0700); ::mkdir(operationRoot.c_str(), 0700);
  ::mkdir(dropins.c_str(), 0700); ::mkdir(fake.c_str(), 0700);
  if (stagingOnly) { std::ofstream upload(operationRoot + "/request.upload", std::ios::binary); upload << "staged evidence"; }
  else { std::ofstream request(operationRoot + "/request.bin", std::ios::binary); request << "immutable request bytes"; request.close(); ::chmod((operationRoot + "/request.bin").c_str(), 0600); }
  if (stagingOnly)
  {
    String cleanup = {}; mothershipAppendRemoteRuntimeRecoveryCleanupCommand(uint128_t(0x1234), cleanup);
    std::string command(cleanup.c_str()); replaceAll(command, "/var/lib/prodigy-retained", retained); replaceAll(command, "/var/lib/prodigy", state); replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
    const std::string archived = retained + "/0x1234/runtime-recovery/" + operation;
    const bool okay = ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin RECOVERY_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0 && ::access((archived + "/request.upload").c_str(), F_OK) == 0;
    (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return okay;
  }
  FILE *pipe = ::popen(("sha256sum " + shellQuote(operationRoot + "/request.bin")).c_str(), "r");
  char digest[80] = {}; const bool gotDigest = pipe != nullptr && std::fgets(digest, sizeof(digest), pipe) != nullptr && ::pclose(pipe) == 0;
  if (!gotDigest) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  const std::string prefix(digest, 16);
  const std::string dropin = dropins + "/99-tidesdb-migration-" + prefix + ".conf";
  std::ofstream fence(dropin); fence << "[Unit]\nConditionPathExists=!" << operationRoot << "/writers-fenced\n[Service]\nRestart=" << (malformedDropin ? "always" : "no") << "\n"; fence.close(); ::chmod(dropin.c_str(), 0600);
  if (partialDropinArchive && ::rename(dropin.c_str(), (operationRoot + "/startup-fence-" + prefix + ".conf.removed").c_str()) != 0) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  std::ofstream systemctl(fake + "/systemctl"); systemctl << "#!/bin/sh\necho reload >>\"$RECOVERY_TEST_ROOT/log\"\n"; systemctl.close(); ::chmod((fake + "/systemctl").c_str(), 0700);
  String cleanup = {}; mothershipAppendRemoteRuntimeRecoveryCleanupCommand(uint128_t(0x1234), cleanup);
  std::string command(cleanup.c_str());
  replaceAll(command, "/var/lib/prodigy-retained", retained);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
  auto invoke = [&]() { return ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin RECOVERY_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0; };
  const std::string archived = retained + "/0x1234/runtime-recovery/" + operation;
  const std::string archivedDropin = archived + "/startup-fence-" + prefix + ".conf.removed";
  const bool collision = std::string(rejection) == "collision";
  const bool symlink = std::string(rejection) == "symlink";
  if (collision) std::filesystem::create_directories(archived);
  if (symlink) {
    std::filesystem::rename(operationRoot, operationRoot + ".original");
    std::filesystem::create_directory_symlink(operationRoot + ".original", operationRoot);
  }
  const bool first = invoke();
  const bool okay = malformedDropin || collision || symlink
      ? !first && ::access(operationRoot.c_str(), F_OK) == 0 && ::access(dropin.c_str(), F_OK) == 0
      : first && ::access(operationRoot.c_str(), F_OK) != 0 && ::access(archivedDropin.c_str(), F_OK) == 0 &&
          ::access(dropin.c_str(), F_OK) != 0 && invoke();
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

int main(void)
{
  TestSuite suite;

  {
    // The removal sandbox keeps everything outside the fixture root intact
    // when a script names a host path the rewrite missed. The canary sits
    // beside the fixture, outside its writable root. The real /containers,
    // when the host has one, is the path form the removal scripts use.
    std::string rootPath = prodigyTestScratchTemplate("prodigy-removal-sandbox-XXXXXX");
    const bool created = ::mkdtemp(rootPath.data()) != nullptr;
    const std::string canary = rootPath + "-canary";
    const bool canaryCreated = created && ::mkdir(canary.c_str(), 0700) == 0;
    struct stat before = {}, after = {};
    const bool hostContainers = ::lstat("/containers", &before) == 0;
    const bool fixtureWritable = canaryCreated &&
        ::system(removalSandboxCommand(rootPath, ": > " + shellQuote(rootPath + "/written")).c_str()) == 0 &&
        ::access((rootPath + "/written").c_str(), F_OK) == 0;
    const bool canaryRefused = canaryCreated &&
        ::system(removalSandboxCommand(rootPath, "rmdir " + shellQuote(canary) + " 2>/dev/null").c_str()) != 0;
    const bool containersRefused =
        ::system(removalSandboxCommand(rootPath, "rmdir /containers 2>/dev/null").c_str()) != 0;
    const bool containersSurvive = hostContainers == false ||
        (::lstat("/containers", &after) == 0 && after.st_ino == before.st_ino && after.st_dev == before.st_dev);
    suite.expect(fixtureWritable && canaryRefused && ::access(canary.c_str(), F_OK) == 0 &&
                     containersRefused && containersSurvive,
                 "removal_sandbox_keeps_paths_outside_the_fixture_root");
    ::rmdir(canary.c_str());
    std::error_code ignored;
    std::filesystem::remove_all(rootPath, ignored);
  }

  {
    MothershipOfflineDNSCleanupInventory first = {};
    first.clusterUUID = 77;
    first.machines.push_back({.uuid = 101, .sshAddress = "2001:db8::1"_ctv});
    RoutableResourceLease lease = {};
    lease.kind = RoutableResourceLeaseKind::dnsRecord;
    lease.dnsProvider = "cloudflare"_ctv;
    lease.dnsCredentialName = "credential-reference"_ctv;
    lease.dnsZone = "example.test"_ctv;
    lease.dnsName = "app.example.test"_ctv;
    lease.dnsType = "AAAA"_ctv;
    lease.address.is6 = true;
    first.dnsRecordLeases.push_back(lease);
    MothershipOfflineDNSCleanupInventory same = first;
    MothershipOfflineDNSCleanupInventory wrongUUID = first;
    wrongUUID.clusterUUID = 78;
    MothershipOfflineDNSCleanupInventory wrongMembership = first;
    wrongMembership.machines[0].uuid = 102;
    MothershipOfflineDNSCleanupInventory wrongDNS = first;
    wrongDNS.dnsRecordLeases[0].dnsName = "other.example.test"_ctv;
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, same), "offline_inventory_matching_records_accepted");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongUUID) == false, "offline_inventory_wrong_uuid_rejected_before_dns_or_wipe");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongMembership) == false, "offline_inventory_wrong_machine_uuid_mapping_rejected_before_dns_or_wipe");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongDNS) == false, "offline_inventory_mismatching_dns_rejected_before_dns_or_wipe");
  }

  {
    std::string temporaryPath = prodigyTestScratchTemplate("prodigy-offline-public-recovery-XXXXXX"); char *temporary = temporaryPath.data();
    char *directory = ::mkdtemp(temporary);
    suite.expect(directory != nullptr, "offline_public_recovery_creates_temporary_state");
    if (directory != nullptr)
    {
      String statePath = {}; statePath.assign(directory); statePath.append("/state"_ctv);
      const uint128_t clusterUUID = 77;
      ProdigyPersistentBrainSnapshot snapshot = {};
      snapshot.brainConfig.clusterUUID = clusterUUID;
      ClusterMachine machine = makeTopologyMachine("10.0.3.1"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned);
      machine.uuid = 101;
      snapshot.topology.machines.push_back(machine);
      ProdigyPersistentLocalBrainState local = {};
      local.ownerClusterUUID = clusterUUID;
      local.uuid = machine.uuid;
      String failure = {};
      MothershipOfflineDNSCleanupInventory inventory = {};
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, false, inventory, failure) &&
                   inventory.sourceSnapshotClusterUUID == clusterUUID && inventory.sourceLocalMachineUUID == 0 &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) &&
                   inventory.sourceOwnerClusterUUID == clusterUUID && inventory.sourceLocalMachineUUID == machine.uuid,
                   "offline_public_recovery_strict_configured_and_selected_public_owner_pass");
      String secretsPath = {}; resolveProdigyPersistentSecretsDBPath(statePath, secretsPath);
      suite.expect(::access(secretsPath.c_str(), F_OK) != 0, "offline_public_recovery_never_creates_or_opens_secret_sidecar");

      snapshot.brainConfig.clusterUUID = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, false, inventory, failure) == false &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure),
                   "offline_public_recovery_zero_snapshot_strict_rejects_selected_accepts");
      suite.expect(mothershipBuildOfflineDNSCleanupInventory(statePath, 0, false, inventory, failure) == false &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, 0, true, inventory, failure) == false,
                   "offline_public_recovery_zero_requested_uuid_rejected");

      local.ownerClusterUUID = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_zero_owner_rejected");
      local.ownerClusterUUID = clusterUUID + 1;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_wrong_owner_rejected");
      local.ownerClusterUUID = clusterUUID;
      local.uuid = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_zero_local_uuid_rejected");
      local.uuid = machine.uuid;

      String missingPath = {}; missingPath.assign(directory); missingPath.append("/missing-local"_ctv);
      suite.expect(writeOfflinePublicRecoveryState(missingPath, snapshot, nullptr, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(missingPath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_missing_local_record_rejected");
      String malformedPath = {}; malformedPath.assign(directory); malformedPath.append("/malformed-local"_ctv);
      const String malformedRecord = "not-a-persistent-local-state"_ctv;
      bool wroteMalformedLocalRecord = false;
      if (writeOfflinePublicRecoveryState(malformedPath, snapshot, nullptr, failure))
      {
        TidesDB malformedDB(malformedPath);
        wroteMalformedLocalRecord = malformedDB.write("brain", "local_brain_state", malformedRecord, &failure);
      }
      suite.expect(wroteMalformedLocalRecord &&
                   mothershipBuildOfflineDNSCleanupInventory(malformedPath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_malformed_local_record_rejected");

      snapshot.brainConfig.clusterUUID = clusterUUID + 1;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_foreign_snapshot_rejected");
      snapshot.brainConfig.clusterUUID = 0;
      snapshot.masterAuthority.deploymentPlans.insert_or_assign(1, DeploymentPlan{});
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_deployment_plan_rejected");
      snapshot.masterAuthority.deploymentPlans.clear();
      RoutableResourceLease dnsLease = {}; dnsLease.kind = RoutableResourceLeaseKind::dnsRecord;
      snapshot.masterAuthority.runtimeState.routableResourceLeases.push_back(dnsLease);
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_dns_lease_rejected");
      suite.expect(cleanupOfflinePublicRecoveryState(statePath) && cleanupOfflinePublicRecoveryState(missingPath) &&
                   cleanupOfflinePublicRecoveryState(malformedPath),
                   "offline_public_recovery_cleans_temporary_public_state");
      std::error_code error = {}; std::filesystem::remove_all(directory, error);
    }
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.clusterUUID = 77;
    cluster.includeLocalMachine = false;
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines.push_back(makeAdoptedMachine("10.0.3.1"_ctv, true));
    cluster.machines.push_back(makeAdoptedMachine("10.0.3.2"_ctv, false));
    ClusterMachine topologyA = makeTopologyMachine("10.0.3.1"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned); topologyA.uuid = 101;
    ClusterMachine topologyB = makeTopologyMachine("10.0.3.2"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned); topologyB.uuid = 102;
    cluster.topology.machines.push_back(topologyA); cluster.topology.machines.push_back(topologyB);
    FakeOfflineDNSRecoveryHooks hooks = {};
    hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID;
    hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv});
    String failure = {};
    MothershipClusterRemoveSummary summary = {};
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure), "offline_recovery_happy_path");
    suite.expect(equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export", "export", "dns", "wipe", "wipe"}), "offline_recovery_quiesces_all_before_export_dns_and_wipe");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failExport = true;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false, "offline_recovery_export_failure_rejected");
    suite.expect(equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export"}), "offline_recovery_export_failure_preserves_roots");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failDNS = true;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false, "offline_recovery_dns_failure_rejected");
    suite.expect(equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export", "export", "dns"}), "offline_recovery_dns_failure_preserves_roots");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failWipeCall = 2;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted && summary.wipedAdoptedMachines == 1, "offline_recovery_partial_wipe_records_completed_dns_and_progress");
    for (uint32_t invalidCase = 0; invalidCase < 5; ++invalidCase)
    {
      MothershipProdigyCluster invalid = cluster;
      if (invalidCase == 0) invalid.topology.machines.clear();
      if (invalidCase == 1) invalid.topology.machines[0].uuid = 0;
      if (invalidCase == 2) invalid.topology.machines[1].uuid = invalid.topology.machines[0].uuid;
      if (invalidCase == 3) invalid.topology.machines[1].ssh.address = invalid.topology.machines[0].ssh.address;
      if (invalidCase == 4) invalid.includeLocalMachine = true;
      FakeOfflineDNSRecoveryHooks invalidHooks = {};
      suite.expect(mothershipRunOfflineDNSRecovery(invalid, invalidHooks, summary, &failure) == false && invalidHooks.callOrder.empty(),
                   "offline_recovery_invalid_preflight_never_quiesces");
    }
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID + 1;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false &&
                 equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export"}) && summary.dnsTeardownCompleted == false,
                 "offline_recovery_foreign_snapshot_never_deletes_dns_or_roots");

    // The explicit configuration-defect mode remains bounded by a public
    // per-machine owner/local-UUID witness and a configured snapshot witness.
    hooks = {};
    MothershipOfflineDNSCleanupInventory configured = {};
    configured.clusterUUID = cluster.clusterUUID;
    configured.sourceSnapshotClusterUUID = cluster.clusterUUID;
    configured.sourceOwnerClusterUUID = cluster.clusterUUID;
    configured.sourceLocalMachineUUID = 101;
    configured.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv});
    configured.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv});
    MothershipOfflineDNSCleanupInventory unconfigured = configured;
    unconfigured.sourceSnapshotClusterUUID = 0;
    unconfigured.sourceLocalMachineUUID = 102;
    hooks.inventories.push_back(configured);
    hooks.inventories.push_back(unconfigured);
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure,
                                                 MothershipOfflineDNSRecoveryMode::strict) == false &&
                 equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export", "export"}) && summary.dnsTeardownCompleted == false,
                 "offline_strict_rejects_unconfigured_snapshot_before_dns_or_wipe");

    hooks = {}; hooks.inventories.push_back(configured); hooks.inventories.push_back(unconfigured);
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure,
                                                 MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot) &&
                 equalStrings(hooks.callOrder, {"quiesce", "quiesce", "export", "export", "dns", "wipe", "wipe"}),
                 "offline_unconfigured_recovery_requires_public_owner_and_configured_witness");

    auto rejectsUnconfigured = [&](MothershipOfflineDNSCleanupInventory first, MothershipOfflineDNSCleanupInventory second) {
      FakeOfflineDNSRecoveryHooks rejected = {};
      rejected.inventories.push_back(std::move(first)); rejected.inventories.push_back(std::move(second));
      return mothershipRunOfflineDNSRecovery(cluster, rejected, summary, &failure,
                                              MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot) == false &&
             equalStrings(rejected.callOrder, {"quiesce", "quiesce", "export", "export"}) &&
             summary.dnsTeardownCompleted == false;
    };
    MothershipOfflineDNSCleanupInventory zeroOwner = unconfigured; zeroOwner.sourceOwnerClusterUUID = 0;
    suite.expect(rejectsUnconfigured(configured, zeroOwner), "offline_unconfigured_zero_owner_preserves_roots");
    MothershipOfflineDNSCleanupInventory wrongOwner = unconfigured; wrongOwner.sourceOwnerClusterUUID = cluster.clusterUUID + 1;
    suite.expect(rejectsUnconfigured(configured, wrongOwner), "offline_unconfigured_wrong_owner_preserves_roots");
    MothershipOfflineDNSCleanupInventory foreignSnapshot = unconfigured; foreignSnapshot.sourceSnapshotClusterUUID = cluster.clusterUUID + 1;
    suite.expect(rejectsUnconfigured(configured, foreignSnapshot), "offline_unconfigured_foreign_snapshot_preserves_roots");
    MothershipOfflineDNSCleanupInventory missingLocal = unconfigured; missingLocal.sourceLocalMachineUUID = 0;
    suite.expect(rejectsUnconfigured(configured, missingLocal), "offline_unconfigured_missing_local_uuid_preserves_roots");
    MothershipOfflineDNSCleanupInventory wrongLocal = unconfigured; wrongLocal.sourceLocalMachineUUID = 101;
    suite.expect(rejectsUnconfigured(configured, wrongLocal), "offline_unconfigured_wrong_local_uuid_preserves_roots");
    MothershipOfflineDNSCleanupInventory allZero = configured; allZero.sourceSnapshotClusterUUID = 0;
    suite.expect(rejectsUnconfigured(allZero, unconfigured), "offline_unconfigured_no_authoritative_witness_preserves_roots");
    MothershipOfflineDNSCleanupInventory mismatchedTopology = unconfigured; mismatchedTopology.machines[1].sshAddress = "10.0.3.9"_ctv;
    suite.expect(rejectsUnconfigured(configured, mismatchedTopology), "offline_unconfigured_inventory_mismatch_preserves_roots");
    MothershipOfflineDNSCleanupInventory configuredDNS = configured;
    MothershipOfflineDNSCleanupInventory unconfiguredDNS = unconfigured;
    RoutableResourceLease fakeDNSLease = {}; fakeDNSLease.kind = RoutableResourceLeaseKind::dnsRecord;
    configuredDNS.dnsRecordLeases.push_back(fakeDNSLease);
    unconfiguredDNS.dnsRecordLeases.push_back(fakeDNSLease);
    suite.expect(rejectsUnconfigured(configuredDNS, unconfiguredDNS), "offline_unconfigured_controller_rejects_dns_inventory_preserves_roots");

  }

  {
    String command = {};
    mothershipBuildProdigyStopAndDrainCommand(command);
    suite.expect(runStorageCleanupScript(command, "detach", true, false, false), "offline_quiesce_executes_stop_without_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "stopfail", false, false, false), "offline_quiesce_stop_failure_prevents_inventory_export");
    mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, command);
    suite.expect(runStorageCleanupScript(command, "autoclear", true, true, true), "remove_owned_loop_autoclear_before_wipe");
    suite.expect(runStorageCleanupScript(command, "detach", true, true, true), "remove_owned_loop_explicit_detach_before_wipe");
    suite.expect(runStorageCleanupScript(command, "external", false, false, false), "remove_external_containers_refuse_wipe");
    suite.expect(runStorageCleanupScript(command, "native", true, false, true, false, true), "remove_native_btrfs_children_and_owned_storage_after_drain");
    suite.expect(runStorageCleanupScript(command, "nativeabsentruntime", true, false, true, false, true), "remove_native_btrfs_initializes_missing_runtime_root");
    suite.expect(runStorageCleanupScript(command, "nativebusy", false, false, false), "remove_busy_native_btrfs_root_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "ambiguous", false, false, false), "remove_ambiguous_loop_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "umountfail", false, true, false), "remove_failed_unmount_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "stopfail", false, false, false), "remove_failed_stop_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "stoppedfailed", true, true, true), "remove_stopped_failed_unit_allows_owned_cleanup");
    suite.expect(runStorageCleanupScript(command, "failedrunning", false, false, false), "remove_failed_unit_with_live_pid_refuses_cleanup");
    suite.expect(runStorageCleanupScript(command, "lookupfail", false, false, false), "remove_failed_loop_lookup_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "elsewhere", false, true, false), "remove_loop_mounted_elsewhere_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "transientbusy", true, true, true, false, false, 2), "remove_owned_loop_retries_transient_busy_only_after_same_mount_revalidation");
    suite.expect(runStorageCleanupScript(command, "ownerchange", false, true, false, false, false, 1), "remove_owned_loop_changed_owner_after_busy_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "loopchange", false, true, false, false, false, 1), "remove_owned_loop_changed_association_after_busy_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "persistentbusy", false, true, false, false, false, 3), "remove_owned_loop_persistent_busy_refuses_wipe_after_bounded_retries");
    suite.expect(runStorageCleanupScript(command, "lostassociation", false, true, false, false, false, 1), "remove_lost_loop_mapping_with_visible_original_device_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "goneafterbusy", true, true, true, false, false, 1), "remove_owned_loop_already_gone_after_busy_requires_no_remaining_owned_mount");
    suite.expect(runStorageCleanupScript(command, "cgroup-populated", true, true, true, true), "remove_populated_owned_cgroup_kills_before_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-kill-fail", false, false, false), "remove_owned_cgroup_kill_failure_refuses_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-remains", false, false, false), "remove_owned_cgroup_remaining_processes_refuse_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-read-fail", false, false, false), "remove_owned_cgroup_read_failure_refuses_storage_wipe");
  }

  {
    suite.expect(runMigrationResetCleanupFixture("normal"), "remove_reset_preserves_backup_bytes_and_inode_removes_only_fence_and_is_idempotent");
    suite.expect(runMigrationResetCleanupFixture("local-authority"), "remove_reset_accepts_exact_local_authority_migration_fence");
    suite.expect(runMigrationResetCleanupFixture("symlink"), "remove_reset_rejects_retained_backup_symlink");
    suite.expect(runMigrationResetCleanupFixture("collision"), "remove_reset_rejects_retained_backup_collision");
    suite.expect(runRemoteRecoveryCleanupFixture(false), "remove_remote_runtime_recovery_archives_authenticated_fence_and_evidence_idempotently");
    suite.expect(runRemoteRecoveryCleanupFixture(true), "remove_remote_runtime_recovery_rejects_unowned_fence_before_wipe");
    suite.expect(runRemoteRecoveryCleanupFixture(false, true), "remove_remote_runtime_recovery_preserves_staging_only_evidence");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, true), "remove_remote_runtime_recovery_resumes_after_own_dropin_archive");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, false, "collision"), "remove_remote_runtime_recovery_collision_preserves_active_fence");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, false, "symlink"), "remove_remote_runtime_recovery_symlink_preserves_active_fence");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.clusterUUID = 0x1234;
    cluster.remoteProdigyPath = "/srv/prodigy/current"_ctv;
    cluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/srv/prodigy/run/control.sock"_ctv});

    String command = {};
    suite.expect(mothershipBuildRemoteProdigyUninstallCommand(cluster, command), "remove_remote_uninstall_accepts_custom_prodigy_root");
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_remote_uninstall_complete_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "systemctl show --property=LoadState --value prodigy") && stringContains(command, "failed to stop prodigy"), "remove_remote_uninstall_stops_and_verifies");
    suite.expect(stringContains(command, "/etc/systemd/system/prodigy.service"), "remove_remote_uninstall_removes_unit");
    suite.expect(stringContains(command, "/srv/prodigy/current"), "remove_remote_uninstall_removes_install_root");
    suite.expect(stringContains(command, "/srv/prodigy/current.new"), "remove_remote_uninstall_removes_install_root_temp");
    suite.expect(stringContains(command, "/srv/prodigy/current.prev"), "remove_remote_uninstall_removes_install_root_previous");
    suite.expect(stringContains(command, "/srv/prodigy/prodigy.service.tmp"), "remove_remote_uninstall_removes_unit_temp");
    suite.expect(stringContains(command, "/srv/prodigy/prodigy.bundle.tar.zst.tmp"), "remove_remote_uninstall_removes_bundle_temp");
    suite.expect(stringContains(command, "/srv/prodigy/run/control.sock"), "remove_remote_uninstall_removes_control_socket");
    suite.expect(stringContains(command, "/root/prodigy.bundle.new.tar.zst"), "remove_remote_uninstall_removes_staged_bundle");
    suite.expect(stringContains(command, "/run/prodigy /var/lib/prodigy /var/log/prodigy"), "remove_remote_uninstall_removes_runtime_state_and_logs");
    suite.expect(stringContains(command, "/var/lib/prodigy-retained/0x1234/runtime-recovery"), "remove_remote_uninstall_preserves_runtime_recovery_evidence");
    suite.expect(stringContains(command, "sync -f \"$prodigy_removed_parent\"") &&
                     stringContains(command, "'/var/lib'") && stringContains(command, "'/etc/systemd/system'"),
                 "remove_remote_uninstall_syncfs_barriers_surviving_state_and_unit_parents");
    suite.expect(stringContains(command, "systemctl daemon-reload || true; systemctl reset-failed prodigy || true"), "remove_remote_uninstall_reloads_systemd");
    suite.expect(stringContains(command, "'/srv/prodigy/run'"), "remove_uninstall_syncs_separate_socket_parent");
    cluster.controls[0].path = "/run/prodigy/control.sock"_ctv;
    mothershipBuildRemoteProdigyUninstallCommand(cluster, command);
    suite.expect(!stringContains(command, "'/run/prodigy'") && stringContains(command, "'/run'"),
                 "remove_uninstall_syncs_surviving_run_for_owned_socket");
    cluster.controls[0].path = "/srv/prodigy/current/run/control.sock"_ctv;
    mothershipBuildRemoteProdigyUninstallCommand(cluster, command);
    suite.expect(!stringContains(command, "'/srv/prodigy/current/run'") && stringContains(command, "'/srv/prodigy'"),
                 "remove_uninstall_syncs_surviving_install_parent_for_nested_socket");

    mothershipBuildProdigyRemovalPostconditionCommand(cluster, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_remote_postcondition_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "mothership-prodigy-removal-postcondition-complete"),
                 "remove_remote_postcondition_emits_positive_completion_receipt");
    suite.expect(mothershipProdigyRemovalPostconditionProof("mothership-prodigy-removal-postcondition-complete\n"_ctv),
                 "remove_remote_postcondition_accepts_only_completed_independent_readback");
    suite.expect(mothershipProdigyRemovalPostconditionProof(""_ctv) == false &&
                 mothershipProdigyRemovalPostconditionProof("mothership-prodigy-removal-postcondition-complete"_ctv) == false &&
                 mothershipProdigyRemovalPostconditionProof("unexpected\n"_ctv) == false,
                 "remove_remote_postcondition_rejects_interrupted_empty_or_wrong_readback");
    suite.expect(stringContains(command, "test ! -e \"$removed_path\" && test ! -L \"$removed_path\""),
                 "remove_remote_postcondition_rejects_remaining_state_or_symlink");
    suite.expect(stringContains(command, "state.secrets") == false && stringContains(command, "/var/lib/prodigy") &&
                 stringContains(command, "LoadState") && stringContains(command, "not-found"),
                 "remove_remote_postcondition_covers_secrets_via_state_root_and_removed_unit");

    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    mothershipBuildProdigyRemovalPostconditionCommand(cluster, command);
    suite.expect(stringContains(command, "mothership-prodigy-removal-postcondition-complete") &&
                 stringContains(command, "LoadState") == false && stringContains(command, "/srv/prodigy/current") == false,
                 "remove_local_postcondition_does_not_claim_remote_unit_or_install_removal");
    std::string directoryPath = prodigyTestScratchTemplate("prodigy-empty-install-XXXXXX"); char *directory = directoryPath.data();
    suite.expect(::mkdtemp(directory) != nullptr, "empty_uninstall_fixture_created");
    const std::filesystem::path fixture(directory);
    const auto containers = fixture / "containers";
    const auto dropins = fixture / "prodigy.service.d";
    std::filesystem::create_directories(containers / "storage");
    std::filesystem::create_directories(containers / "store");
    std::filesystem::create_directory(dropins);
    std::ofstream(containers / "store" / "keep") << "retained";
    String cleanup = {};
    mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(cleanup);
    std::string script(cleanup.c_str());
    replaceAll(script, "/containers", containers.string());
    replaceAll(script, "/etc/systemd/system/prodigy.service.d", dropins.string());
    const auto run = [&]() { return ::system(removalSandboxCommand(fixture.string(), "/bin/sh -c " + shellQuote(script)).c_str()) == 0; };
    suite.expect(run() && !std::filesystem::exists(containers / "storage") &&
                 !std::filesystem::exists(dropins) && std::filesystem::exists(containers / "store" / "keep"),
                 "uninstall_preserves_nonempty_container_storage");
    std::filesystem::remove(containers / "store" / "keep");
    suite.expect(run() && !std::filesystem::exists(containers / "storage") && !std::filesystem::exists(containers / "store") &&
                     std::filesystem::is_directory(containers) && run() && std::filesystem::is_directory(containers),
                 "uninstall_clears_empty_storage_directories_idempotently");
    // /containers belongs to the host (tmpfiles, an operator, or /); removal
    // clears only the directories below it. Outside the three guards that
    // inspect it, every path the command names lies below /containers.
    std::string unsubstituted(cleanup.c_str());
    for (const char *guard : {"test -d /containers ", "test ! -L /containers ", "mountpoint -q /containers;"})
      replaceAll(unsubstituted, guard, "@GUARD@");
    bool onlyChildren = true;
    for (size_t at = unsubstituted.find("/containers"); at != std::string::npos; at = unsubstituted.find("/containers", at + 1))
      onlyChildren = onlyChildren && at + 11 < unsubstituted.size() && unsubstituted[at + 11] == '/';
    suite.expect(onlyChildren, "uninstall_never_removes_the_containers_root");
    std::filesystem::remove_all(fixture);
  }

  {
    constexpr uint128_t clusterUUID = 0x1234;
    String command = {};
    mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, clusterUUID, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_local_state_wipe_complete_default_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "/var/lib/prodigy-retained/0x1234") &&
                 stringContains(command, "rm -rf /run/prodigy /var/lib/prodigy"),
                 "remove_local_state_wipe_default_command_preserves_then_wipes_owned_state");
    suite.expect(stringContains(command, "sync -f \"$prodigy_removed_parent\"") &&
                     stringContains(command, "'/run'") && stringContains(command, "'/var/lib'"),
                 "remove_local_state_wipe_syncfs_barriers_surviving_default_parents");

    mothershipBuildProdigyStateWipeCommand("/srv/prodigy/state"_ctv, clusterUUID, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_local_state_wipe_complete_external_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "'/srv/prodigy'") &&
                     stringContains(command, "sync -f \"$prodigy_removed_parent\""),
                 "remove_local_state_wipe_syncfs_barriers_external_state_parent");
    suite.expect(stringContains(command, "'/srv/prodigy/state'") &&
                 stringContains(command, "rm -rf /run/prodigy /var/lib/prodigy"),
                 "remove_local_state_wipe_external_command_removes_bound_external_state");
  }

  {
    // Recursive-delete targets taken from PRODIGY_STATE_DB or the registry
    // must be canonical Prodigy-owned trees; anything else fails closed.
    String command = {};
    String failure = {};
    suite.expect(mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, 0x1234, command, &failure) &&
                     failure.empty() && command.size() > 0,
                 "remove_local_state_wipe_accepts_default_state_root");
    suite.expect(mothershipBuildProdigyStateWipeCommand("/srv/prodigy/state"_ctv, 0x1234, command, &failure) &&
                     stringContains(command, "'/srv/prodigy/state'"),
                 "remove_local_state_wipe_accepts_prodigy_named_override");
    for (const char *hostile : {"/", "/home/alice", "/home/prodigy", "/root", "/tmp/state", "/var/lib/x",
                                "/var/lib/prodigy/../../etc", "/srv/prodigy/../../home/alice", "/srv/./prodigy/state",
                                "/srv//prodigy/state", "/srv/prodigy/state/", "relative/prodigy/state", "",
                                "/etc/prodigy", "/proc/prodigy", "/srv/prodigy\n/state"})
    {
      std::string label = std::string("remove_local_state_wipe_refuses_hostile_path:") + hostile;
      failure.clear();
      command.assign("stale"_ctv);
      const bool built = mothershipBuildProdigyStateWipeCommand(String(hostile), 0x1234, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove local prodigy state"),
                   label.c_str());
    }
    String newline = {};
    newline.assign("/srv/prodigy"_ctv);
    newline.append('\n');
    newline.append("/state"_ctv);
    suite.expect(mothershipBuildProdigyStateWipeCommand(newline, 0x1234, command, &failure) == false,
                 "remove_local_state_wipe_refuses_control_bytes");

    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.clusterUUID = 0x1234;
    cluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/run/prodigy/control.sock"_ctv});
    suite.expect(mothershipBuildRemoteProdigyUninstallCommand(cluster, command, &failure) &&
                     stringContains(command, "'/root/prodigy'") && stringContains(command, "'/root/prodigy.prev'"),
                 "remove_remote_uninstall_accepts_default_install_root");
    suite.expect(stringContains(command, "if test -S '/run/prodigy/control.sock'; then rm -f -- '/run/prodigy/control.sock'; fi"),
                 "remove_remote_uninstall_removes_control_path_only_while_socket");
    for (const char *hostile : {"/", "/root", "/home/alice", "/home/prodigy", "/opt/app", "/usr",
                                "/root/prodigy/../outside", "/srv/prodigy/../../etc", "/etc/prodigy", "/sys/prodigy",
                                "/root/prodigy/", "relative/prodigy", "/root//prodigy"})
    {
      std::string label = std::string("remove_remote_uninstall_refuses_hostile_install_root:") + hostile;
      MothershipProdigyCluster hostileCluster = cluster;
      hostileCluster.remoteProdigyPath = String(hostile);
      failure.clear();
      command.assign("stale"_ctv);
      const bool built = mothershipBuildRemoteProdigyUninstallCommand(hostileCluster, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove remote prodigy install root"),
                   label.c_str());
    }
    for (const char *hostile : {"relative.sock", "/run/prodigy/../../etc/passwd", "/run//control.sock"})
    {
      std::string label = std::string("remove_remote_uninstall_refuses_hostile_control_socket:") + hostile;
      MothershipProdigyCluster hostileCluster = cluster;
      hostileCluster.controls[0].path = String(hostile);
      failure.clear();
      const bool built = mothershipBuildRemoteProdigyUninstallCommand(hostileCluster, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove remote control socket"),
                   label.c_str());
    }

    // The runtime refuses before DNS teardown or any machine wipe.
    MothershipProdigyCluster hostileRemote = cluster;
    hostileRemote.remoteProdigyPath = "/home/alice"_ctv;
    hostileRemote.machines.push_back(makeAdoptedMachine("10.0.9.10"_ctv, true));
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    failure.clear();
    suite.expect(mothershipRemoveClusterRuntime(hostileRemote, hooks, summary, &failure) == false &&
                     hooks.removeDNSCalls == 0 && hooks.stopAdoptedCalls == 0 && hooks.destroyCreatedCalls == 0 &&
                     summary.dnsTeardownCompleted == false &&
                     stringContains(failure, "refusing to remove remote prodigy install root"),
                 "remove_runtime_refuses_hostile_remote_root_before_any_side_effect");

    MothershipProdigyCluster hostileLocal = {};
    hostileLocal.deploymentMode = MothershipClusterDeploymentMode::local;
    hostileLocal.includeLocalMachine = true;
    const char *previousStateDB = std::getenv("PRODIGY_STATE_DB");
    const std::string savedStateDB = previousStateDB ? previousStateDB : "";
    ::setenv("PRODIGY_STATE_DB", "/home/alice", 1);
    FakeRemoveHooks localHooks = {};
    failure.clear();
    const bool localRemoved = mothershipRemoveClusterRuntime(hostileLocal, localHooks, summary, &failure);
    if (previousStateDB) ::setenv("PRODIGY_STATE_DB", savedStateDB.c_str(), 1); else ::unsetenv("PRODIGY_STATE_DB");
    suite.expect(localRemoved == false && localHooks.removeDNSCalls == 0 && localHooks.stopLocalCalls == 0 &&
                     stringContains(failure, "refusing to remove local prodigy state /home/alice"),
                 "remove_runtime_refuses_hostile_state_db_env_before_any_side_effect");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_test_cluster_ok");
    suite.expect(failure.size() == 0, "remove_test_cluster_no_failure");
    suite.expect(hooks.removeDNSCalls == 1, "remove_test_cluster_dns_cleanup_called_once");
    suite.expect(hooks.stopTestClusterCalls == 1, "remove_test_cluster_stops_runner");
    suite.expect(hooks.stopLocalCalls == 0, "remove_test_cluster_no_local_wipe");
    suite.expect(hooks.stopAdoptedCalls == 0, "remove_test_cluster_no_adopted_wipe");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_test_cluster_no_cloud_destroy");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "test"}), "remove_test_cluster_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    cluster.includeLocalMachine = true;
    cluster.machines.push_back(makeAdoptedMachine("10.0.0.20"_ctv, true));

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_local_cluster_ok");
    suite.expect(failure.size() == 0, "remove_local_cluster_no_failure");
    suite.expect(summary.removedDNSRecords == 0, "remove_local_cluster_no_dns_records");
    suite.expect(summary.stoppedLocalMachine, "remove_local_cluster_stopped_local");
    suite.expect(summary.wipedAdoptedMachines == 1, "remove_local_cluster_wiped_adopted_count");
    suite.expect(summary.destroyedCreatedCloudMachines == 0, "remove_local_cluster_no_cloud_destroy");
    suite.expect(hooks.stopLocalCalls == 1, "remove_local_cluster_local_called_once");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_local_cluster_adopted_called_once");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_local_cluster_destroy_not_called");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "local", "adopted"}), "remove_local_cluster_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.10"_ctv, true, ClusterMachineBacking::cloud));

    ClusterMachine adoptedTopologyMachine = makeTopologyMachine("10.0.1.11"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned);
    cluster.topology.machines.push_back(adoptedTopologyMachine);

    ClusterMachine createdMachineA = makeTopologyMachine("i-created-1"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachineA.cloud.cloudID = "i-created-1"_ctv;
    cluster.topology.machines.push_back(createdMachineA);

    ClusterMachine createdMachineADuplicate = createdMachineA;
    cluster.topology.machines.push_back(createdMachineADuplicate);

    ClusterMachine createdMachineB = makeTopologyMachine("i-created-2"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachineB.cloud.cloudID = "i-created-2"_ctv;
    cluster.topology.machines.push_back(createdMachineB);

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_remote_mixed_cluster_ok");
    suite.expect(failure.size() == 0, "remove_remote_mixed_cluster_no_failure");
    suite.expect(summary.stoppedLocalMachine == false, "remove_remote_mixed_cluster_no_local_machine");
    suite.expect(summary.wipedAdoptedMachines == 2, "remove_remote_mixed_cluster_wiped_two_adopted");
    suite.expect(summary.destroyedCreatedCloudMachines == 2, "remove_remote_mixed_cluster_destroyed_two_created");
    suite.expect(hooks.stopAdoptedCalls == 2, "remove_remote_mixed_cluster_adopted_called_twice");
    suite.expect(hooks.destroyCreatedCalls == 1, "remove_remote_mixed_cluster_destroy_called_once");
    suite.expect(equalStrings(hooks.stoppedAdoptedSSHAddresses, {"10.0.1.10", "10.0.1.11"}), "remove_remote_mixed_cluster_adopted_targets");
    suite.expect(equalStrings(hooks.destroyedCreatedCloudIDs, {"i-created-1", "i-created-2"}), "remove_remote_mixed_cluster_created_targets");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "adopted", "adopted", "destroy"}), "remove_remote_mixed_cluster_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.dnsProvider = MothershipClusterProvider::cloudflare;

    ClusterMachine createdMachine = makeTopologyMachine("i-created-dns"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-dns"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.dnsRecordsToRemove = 1;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_cluster_reports_dns_cleanup_ok");
    suite.expect(summary.removedDNSRecords == 1, "remove_cluster_reports_aaaa_dns_cleanup_count");
    suite.expect(hooks.destroyCreatedCalls == 1, "remove_cluster_destroys_after_dns_cleanup");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "destroy"}), "remove_cluster_dns_cleanup_before_destroy");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_vultr_cluster_without_recorded_machines_ok");
    suite.expect(failure.empty(), "remove_vultr_cluster_without_recorded_machines_no_failure");
    suite.expect(hooks.destroyCreatedCalls == 1,
                 "remove_vultr_cluster_without_recorded_machines_runs_provider_sweep");
    suite.expect(hooks.destroyedCreatedCloudIDs.empty(),
                 "remove_vultr_cluster_without_recorded_machines_passes_empty_durable_set");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "destroy"}),
                 "remove_vultr_cluster_without_recorded_machines_cleanup_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.20"_ctv, true, ClusterMachineBacking::cloud));

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_adopted_only_vultr_cluster_ok");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_adopted_only_vultr_cluster_wipes_adopted_machine");
    suite.expect(hooks.destroyCreatedCalls == 0,
                 "remove_adopted_only_vultr_cluster_never_runs_tagged_machine_sweep");
    suite.expect(summary.clearedAdoptedProviderTags == 1,
                 "remove_adopted_only_vultr_cluster_records_exact_provider_tag_cleanup");
    suite.expect(hooks.clearAdoptedProviderTagsCalls == 1 &&
                     equalStrings(hooks.clearedAdoptedProviderCloudIDs, {"10.0.1.20"}),
                 "remove_adopted_only_vultr_cluster_clears_only_registered_vm_tag");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "adopted", "clear-provider-tags"}),
                 "remove_adopted_only_vultr_cluster_cleanup_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.21"_ctv, true, ClusterMachineBacking::cloud));
    FakeRemoveHooks hooks = {};
    hooks.failAdoptedTagCleanup = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false,
                 "remove_adopted_vultr_cluster_fails_closed_when_tag_cleanup_is_unproven");
    suite.expect(failure == "adopted provider tag cleanup failed"_ctv &&
                     summary.wipedAdoptedMachines == 0 && summary.clearedAdoptedProviderTags == 0,
                 "remove_adopted_vultr_cluster_does_not_complete_registry_removal_before_tag_cleanup");
    suite.expect(hooks.destroyCreatedCalls == 0 &&
                     equalStrings(hooks.callOrder, {"dns", "adopted", "clear-provider-tags"}),
                 "remove_adopted_vultr_cluster_never_destroys_vm_on_tag_cleanup_failure");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.22"_ctv, true, ClusterMachineBacking::owned));
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure),
                 "remove_adopted_noncloud_machine_ok");
    suite.expect(hooks.clearAdoptedProviderTagsCalls == 0 && summary.clearedAdoptedProviderTags == 0 &&
                     equalStrings(hooks.callOrder, {"dns", "adopted"}),
                 "remove_adopted_noncloud_machine_never_patches_provider_tags");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.dnsProvider = MothershipClusterProvider::cloudflare;

    ClusterMachine createdMachine = makeTopologyMachine("i-created-skipped"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-skipped"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.failDNSCleanup = true;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok == false, "remove_cluster_fails_when_dns_cleanup_fails");
    suite.expect(failure == "dns cleanup failed"_ctv, "remove_cluster_dns_cleanup_failure_reason");
    suite.expect(summary.destroyedCreatedCloudMachines == 0, "remove_cluster_no_destroy_after_dns_cleanup_failure");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_cluster_destroy_not_called_after_dns_cleanup_failure");
    suite.expect(equalStrings(hooks.callOrder, {"dns"}), "remove_cluster_dns_cleanup_failure_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));

    ClusterMachine createdMachine = makeTopologyMachine("i-created-3"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-3"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.failAdoptedWipe = true;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok == false, "remove_remote_cluster_fails_when_adopted_wipe_fails");
    suite.expect(failure == "adopted wipe failed"_ctv, "remove_remote_cluster_failure_reason");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_remote_cluster_failed_after_first_adopted");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_remote_cluster_no_destroy_after_adopted_failure");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.name = "reused-name"_ctv;
    cluster.clusterUUID = 91;
    cluster.includeLocalMachine = false;
    cluster.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));
    FakeRemoveHooks hooks = {};
    hooks.failAdoptedWipe = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted,
                 "remove_partial_failure_reports_completed_dns");
    hooks.failDNSCleanup = true;
    hooks.failAdoptedWipe = false;
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted == false,
                 "remove_normal_retry_requires_dns_confirmation");
    const uint32_t dnsCalls = hooks.removeDNSCalls;
    const uint32_t wipeCalls = hooks.stopAdoptedCalls;
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &cluster.name) == false,
                 "remove_resume_rejects_reusable_cluster_name");
    String completedUUID = {};
    completedUUID.assignItoh(90);
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &completedUUID) == false,
                 "remove_resume_rejects_different_cluster_uuid");
    suite.expect(hooks.stopAdoptedCalls == wipeCalls && hooks.removeDNSCalls == dnsCalls,
                 "remove_resume_invalid_identity_has_no_side_effects");
    completedUUID.assignItoh(cluster.clusterUUID);
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &completedUUID),
                 "remove_resume_finishes_after_confirmed_dns_and_offline_control");
    suite.expect(summary.dnsTeardownCompleted && hooks.removeDNSCalls == dnsCalls && hooks.stopAdoptedCalls == wipeCalls + 1,
                 "remove_resume_uses_existing_wipe_without_repeating_dns");
  }

  {
    uint8_t parsedTag[BPF_TAG_SIZE] = {};
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_accepts_exact_hex_tag");
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f023+", parsedTag, sizeof(parsedTag)) == false,
                 "additional_ingress_retirement_rejects_non_hex_tag");
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231x", parsedTag, sizeof(parsedTag)) == false,
                 "additional_ingress_retirement_rejects_wrong_tag_length");
    suite.expect(!mothershipAdditionalIngressRetirementHex("8e35cc6f412f02+1", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_rejects_signed_hex_pair");
    suite.expect(!mothershipAdditionalIngressRetirementHex("8e35cc6f412f02 1", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_rejects_space_hex_pair");
    MothershipAdditionalIngressRetirement request = {};
    request.programID = 12347; request.mapCount = 15;
    mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231", request.tag, sizeof(request.tag));
    struct bpf_prog_info info = {};
    info.id = request.programID; info.type = BPF_PROG_TYPE_XDP; info.nr_map_ids = request.mapCount;
    std::strcpy(reinterpret_cast<char *>(info.name), "bal_ingress");
    std::memcpy(info.tag, request.tag, sizeof(request.tag));
    suite.expect(mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_accepts_exact_program_identity");
    info.id++;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_replaced_program");
    info.id--; info.tag[0] ^= 1;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_changed_program_tag");
    info.tag[0] ^= 1; info.nr_map_ids--;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_changed_map_inventory");
  }

  {
    MothershipMachineResizePlan plan = {};
    plan.schema = "prodigy.mothership.kvm-resize.v1"_ctv; plan.clusterUUID = "0x1"_ctv; plan.targetMachineUUID = "0x2"_ctv;
    plan.controllerMachineID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv; plan.guestMachineID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv; plan.expectedGuestBootID = "01234567-0123-0123-0123-0123456789ab"_ctv;
    plan.hypervisorAddress = "fd72:6e61:6d65::2"_ctv; plan.hypervisorPort = 22; plan.hypervisorUser = "root"_ctv; plan.hypervisorPrivateKeyPath = "/root/.ssh/nuc.ed25519"_ctv; plan.hypervisorHostPublicKey = "ssh-ed25519 AAAA"_ctv; plan.hypervisorNativeID = "cccccccccccccccccccccccccccccccc"_ctv;
    plan.supervisorPath = "/opt/nametag/kvm-supervisor"_ctv; plan.supervisorSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
    plan.configPath = "/opt/nametag/guest.json"_ctv; plan.configSHA256 = plan.supervisorSHA256; plan.ingressPolicyPath = "/opt/nametag/ingress.json"_ctv; plan.ingressPolicySHA256 = plan.supervisorSHA256; plan.unit = "nametag-nuc2.service"_ctv; plan.expectedPID = 9; plan.expectedStarttime = 10; plan.targetCPUs = 16; plan.targetMemoryMiB = 22528; plan.operationID = "abcd0000-0000-4000-8000-000000000001"_ctv;
    String failure = {}, command = {};
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::preflight, command, &failure) && stringContains(command, " preflight") && stringContains(command, "--operation-id 'abcd0000-0000-4000-8000-000000000001'"),
                 "machine_resize_builds_pinned_preflight_command");
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::prepare, command, &failure) && stringContains(command, " prepare"),
                 "machine_resize_builds_pinned_prepare_command");
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure) && stringContains(command, " resize"),
                 "machine_resize_builds_pinned_resize_command");
    suite.expect(mothershipBuildMachineResizeGuestShutdownCommand(plan, command, &failure) && stringContains(command, "systemd-detect-virt") && stringContains(command, "prodigy-mothership-resize-abcd0000-0000-4000-8000-000000000001") && stringContains(command, "systemctl poweroff"),
                 "machine_resize_builds_guarded_guest_shutdown_command");
    // The plan's fields are literal views, which an in-place assign would
    // empty. Replace them, and check each rejected value really is in place.
    plan.supervisorSHA256 = "not-a-digest"_ctv;
    suite.expect(plan.supervisorSHA256 == "not-a-digest"_ctv &&
                     !mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure),
                 "machine_resize_rejects_unpinned_executable");
    plan.supervisorSHA256 = plan.configSHA256; plan.configPath = "relative.json"_ctv;
    suite.expect(plan.configPath == "relative.json"_ctv &&
                     !mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure),
                 "machine_resize_rejects_relative_config_path");
  }

  {
    MothershipMachineResizePlan plan = {}; plan.targetMachineUUID = "0x2"_ctv; plan.targetCPUs = 16; plan.targetMemoryMiB = 22528;
    ClusterStatusReport report = {}; report.nMachines = 1; report.nApplications = 1; MachineStatusReport machine = {}; machine.machineUUID = "0x2"_ctv; machine.controlPlaneReachable = true; machine.runtimeReady = true; machine.totalLogicalCores = 14; machine.totalMemoryMB = 16384; report.machineReports.push_back(machine);
    ApplicationStatusReport application = {}; application.applicationID = 6; DeploymentStatusReport deployment = {}; deployment.versionID = 9; deployment.state = DeploymentState::running; deployment.nTarget = 2; deployment.nHealthy = 2; application.deploymentReports.push_back(deployment); report.applicationReports.push_back(application);
    MothershipMachineResizeHealthWitness before = {}, after = {}; String failure = {};
    suite.expect(mothershipCaptureMachineResizeHealthWitness(report, plan, false, before, failure), "machine_resize_captures_healthy_preflight_witness");
    report.machineReports[0].totalLogicalCores = 16; report.machineReports[0].totalMemoryMB = 22150;
    suite.expect(mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure) && mothershipMachineResizeHealthWitnessMatches(before, after, failure), "machine_resize_accepts_same_members_and_replicas_after_recovery");
    report.applicationReports[0].deploymentReports[0].nHealthy = 1;
    suite.expect(!mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure), "machine_resize_rejects_replica_deficit");
    report.applicationReports[0].deploymentReports[0].nHealthy = 2; report.machineReports[0].machineUUID = "0x3"_ctv;
    suite.expect(!mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure), "machine_resize_rejects_missing_member");
  }


  {
    const char *json = R"JSON({"schema":"prodigy.mothership.kvm-resize.v1","clusterUUID":"0x1","targetMachineUUID":"0x2","controllerMachineID":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","guestMachineID":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","expectedGuestBootID":"abcd0000-0000-4000-8000-000000000002","hypervisorAddress":"10.0.0.25","hypervisorPort":22,"hypervisorUser":"root","hypervisorPrivateKeyPath":"/root/key","hypervisorHostPublicKey":"ssh-ed25519 AAAA","hypervisorNativeID":"cccccccccccccccccccccccccccccccc","supervisorPath":"/opt/supervisor","supervisorSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","configPath":"/opt/config.json","configSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ingressPolicyPath":"/opt/ingress.json","ingressPolicySHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","unit":"test.service","expectedPID":42,"expectedStarttime":100,"targetCPUs":16,"targetMemoryMiB":22528,"operationID":"abcd0000-0000-4000-8000-000000000001"})JSON";
    MothershipMachineResizePlan parsed = {}; String failure = {}, command = {};
    suite.expect(parseMothershipMachineResizePlanJSON(json, parsed, failure), "machine_resize_parses_small_positive_json_numbers");
    suite.expect(mothershipBuildMachineResizeCommand(parsed, MothershipMachineResizePhase::resize, command, &failure) && stringContains(command, "--cpus '16'") && parsed.hypervisorAddress.equals("10.0.0.25"_ctv), "machine_resize_parsed_strings_survive_parser_destruction");
    std::string duplicate(json); duplicate.pop_back(); duplicate += ",\"targetCPUs\":2}";
    MothershipMachineResizePlan rejected = {};
    suite.expect(!parseMothershipMachineResizePlanJSON(duplicate.c_str(), rejected, failure), "machine_resize_rejects_duplicate_plan_fields");
    String receipt = {};
    receipt.assign(R"JSON({"schema":"nametag.kvm-resize.v1","state":"COMPLETE","operationID":"abcd0000-0000-4000-8000-000000000001","nativeID":"cccccccccccccccccccccccccccccccc","unit":"test.service","configPath":"/opt/config.json","requested":{"cpus":16,"memoryMiB":22528},"before":{"pid":42,"starttime":"100","configSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"after":{"pid":43,"starttime":"200","configSHA256":"1111111111111111111111111111111111111111111111111111111111111111"}})JSON");
    suite.expect(mothershipValidateMachineResizeReceipt(receipt, parsed, MothershipMachineResizePhase::resize, failure), "machine_resize_accepts_bound_new_runtime_receipt");
    parsed.expectedPID = 99;
    suite.expect(!mothershipValidateMachineResizeReceipt(receipt, parsed, MothershipMachineResizePhase::resize, failure), "machine_resize_rejects_receipt_for_other_process");
  }

  {
    auto appendNIC = [](MachineHardwareProfile& hardware, const char *name, const char *busAddress,
                        const char *linkLocal, bool internetReachable) {
      MachineNicHardwareProfile& nic = hardware.network.nics.emplace_back();
      nic.name.assign(name); nic.busAddress.assign(busAddress); nic.up = true;
      MachineNicSubnetHardwareProfile& subnet = nic.subnets.emplace_back();
      subnet.address = IPAddress(linkLocal, true); subnet.internetReachable = internetReachable;
    };
    MachineHardwareProfile hardware = {};
    hardware.inventoryComplete = true;
    appendNIC(hardware, "enp1s0", "0000:01:00.0", "fe80::101", true);
    appendNIC(hardware, "netkit0", "", "fe80::102", false);
    appendNIC(hardware, "enp8s0", "0000:08:00.0", "fe80::108", false);
    IPAddress selectedLinkLocal = {};
    const MachineNicHardwareProfile *selected = prodigyFleetPrivateOverlayNIC(hardware, selectedLinkLocal);
    suite.expect(selected != nullptr && selected->name == "enp8s0"_ctv && selectedLinkLocal.equals(IPAddress("fe80::108", true)),
                 "private_overlay_selects_unique_attested_nonpublic_physical_nic");

    MachineHardwareProfile netkitOnly = {};
    netkitOnly.inventoryComplete = true;
    appendNIC(netkitOnly, "netkit0", "", "fe80::109", false);
    suite.expect(prodigyFleetPrivateOverlayNIC(netkitOnly, selectedLinkLocal) == nullptr,
                 "private_overlay_rejects_virtual_netkit_link_local");

    appendNIC(hardware, "lan0", "virtio1", "fe80::103", false);
    suite.expect(prodigyFleetPrivateOverlayNIC(hardware, selectedLinkLocal) == nullptr,
                 "private_overlay_rejects_ambiguous_private_physical_nics");

    std::string temporaryPath = prodigyTestScratchTemplate("prodigy-private-overlay-policy-XXXXXX"); char *temporary = temporaryPath.data();
    char *directory = ::mkdtemp(temporary);
    suite.expect(directory != nullptr, "private_overlay_policy_creates_isolated_temporary_directory");
    if (directory != nullptr)
    {
      String configured = {};
      std::string policy = std::string(directory) + "/private-overlay-interface";
      const bool installed = prodigyInstallFleetPrivateOverlayDevice(directory, "enp8s0"_ctv) &&
          prodigyResolveOptionalInterfaceDevice(policy.c_str(), configured) && configured == "enp8s0"_ctv;
      suite.expect(installed, "private_overlay_policy_atomically_installs_selected_physical_nic");
      suite.expect(prodigyInstallFleetPrivateOverlayDevice(directory, "enp8s0"_ctv),
                   "private_overlay_policy_replay_keeps_identical_selection");
      bool onlyFinalPolicy = true;
      for (const auto& entry : std::filesystem::directory_iterator(directory))
        if (entry.path().filename() != "private-overlay-interface") onlyFinalPolicy = false;
      suite.expect(onlyFinalPolicy, "private_overlay_policy_replay_leaves_no_temporary_selection_file");
      std::error_code error = {}; std::filesystem::remove_all(directory, error);
    }

    std::string conflictTemporaryPath = prodigyTestScratchTemplate("prodigy-private-overlay-conflict-XXXXXX"); char *conflictTemporary = conflictTemporaryPath.data();
    char *conflictDirectory = ::mkdtemp(conflictTemporary);
    suite.expect(conflictDirectory != nullptr, "private_overlay_policy_creates_explicit_conflict_directory");
    if (conflictDirectory != nullptr)
    {
      std::string policy = std::string(conflictDirectory) + "/private-overlay-interface";
      std::ofstream explicitPolicy(policy); explicitPolicy << "operator0\n"; explicitPolicy.close();
      ::chmod(policy.c_str(), 0644);
      String configured = {};
      suite.expect(!prodigyInstallFleetPrivateOverlayDevice(conflictDirectory, "enp8s0"_ctv) &&
                       prodigyResolveOptionalInterfaceDevice(policy.c_str(), configured) && configured == "operator0"_ctv,
                   "private_overlay_policy_preserves_explicit_conflicting_selection");
      std::error_code error = {}; std::filesystem::remove_all(conflictDirectory, error);
    }
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
