#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <services/debug.h>
#include <prodigy/neuron/containers.h>

static_assert(std::is_same_v<
              decltype(&ContainerManager::spinContainer),
              void (*)(ContainerPlan, uint128_t, NeuronContainerMetricPolicy)>,
              "suspending container launch must own its metric policy");

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <sched.h>
#include <linux/magic.h>
#include <sys/capability.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/wait.h>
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
      // basics_log compiles out without BASICS_DEBUG; a failure must always name itself.
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static void testRestoredCgroupPIDParsing(TestSuite& suite)
{
  pid_t pid = -1;
  suite.expect(prodigyParseFirstCgroupPID(String("662176\n"), pid) && pid == 662176,
               "restored_cgroup_pid_trims_newline");
  suite.expect(prodigyParseFirstCgroupPID(String("42\n43\n"), pid) && pid == 42,
               "restored_cgroup_pid_uses_first_process");
  suite.expect(!prodigyParseFirstCgroupPID(String("12x\n"), pid),
               "restored_cgroup_pid_rejects_malformed");
  suite.expect(!prodigyParseFirstCgroupPID(String("99999999999999999999\n"), pid),
               "restored_cgroup_pid_rejects_overflow");
}

static int firstAllowedCPU(void)
{
  cpu_set_t allowed {};
  CPU_ZERO(&allowed);
  if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
  {
    return -1;
  }

  for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
  {
    if (CPU_ISSET(cpu, &allowed))
    {
      return cpu;
    }
  }

  return -1;
}

static bool effectiveCapabilityEnabled(cap_value_t capability)
{
  cap_t current = cap_get_proc();
  if (current == nullptr)
  {
    return false;
  }

  cap_flag_value_t flag = CAP_CLEAR;
  bool ok = (cap_get_flag(current, capability, CAP_EFFECTIVE, &flag) == 0);
  cap_free(current);
  return ok && flag == CAP_SET;
}

enum class ProbeKind : uint8_t {
  schedSetAffinity = 0,
  pthreadSetAffinity,
  ptraceTraceMe,
  unshareFiles,
  pidfdOpenSelf
};

struct HelperThreadContext {
  int blockFD = -1;
  std::atomic<bool> ready {false};
};

static void *waitOnPipeThread(void *opaque)
{
  auto *context = static_cast<HelperThreadContext *>(opaque);
  context->ready.store(true, std::memory_order_release);

  char byte = 0;
  while (read(context->blockFD, &byte, sizeof(byte)) < 0 && errno == EINTR)
  {
  }

  return nullptr;
}

static int runSeccompProbe(bool installFilter, bool sharedCPUMode, ProbeKind probe)
{
  pid_t pid = fork();
  if (pid < 0)
  {
    return 200;
  }

  if (pid == 0)
  {
    Container container {};
    container.plan.uuid = 0xA11F17EULL;
    container.plan.config.cpuMode = sharedCPUMode ? ApplicationCPUMode::shared : ApplicationCPUMode::isolated;

    int cpu = firstAllowedCPU();
    if (cpu < 0)
    {
      _exit(101);
    }

    cpu_set_t singleton {};
    CPU_ZERO(&singleton);
    CPU_SET(cpu, &singleton);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
      _exit(102);
    }

    if (installFilter && ContainerManager::restrictContainerSyscalls(&container) == false)
    {
      _exit(103);
    }

    switch (probe)
    {
      case ProbeKind::schedSetAffinity:
        {
          cpu_set_t verify {};
          CPU_ZERO(&verify);
          if (sched_getaffinity(0, sizeof(verify), &verify) != 0)
          {
            _exit(104);
          }

          errno = 0;
          int rc = sched_setaffinity(0, sizeof(singleton), &singleton);
          if (installFilter && sharedCPUMode)
          {
            _exit((rc == -1 && errno == EPERM) ? 0 : 120);
          }

          _exit(rc == 0 ? 0 : 121);
        }

      case ProbeKind::pthreadSetAffinity:
        {
          cpu_set_t verify {};
          CPU_ZERO(&verify);
          if (sched_getaffinity(0, sizeof(verify), &verify) != 0)
          {
            _exit(105);
          }

          int rc = pthread_setaffinity_np(pthread_self(), sizeof(singleton), &singleton);
          if (installFilter && sharedCPUMode)
          {
            _exit(rc == EPERM ? 0 : 110);
          }

          _exit(rc == 0 ? 0 : 111);
        }

      case ProbeKind::ptraceTraceMe:
        {
          errno = 0;
          long rc = ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
          if (installFilter)
          {
            _exit((rc == -1 && errno == EPERM) ? 0 : 130);
          }

          _exit(rc == 0 ? 0 : 131);
        }

      case ProbeKind::unshareFiles:
        {
          errno = 0;
          int rc = unshare(CLONE_FILES);
          if (installFilter)
          {
            _exit((rc == -1 && errno == EPERM) ? 0 : 140);
          }

          _exit(rc == 0 ? 0 : 141);
        }

      case ProbeKind::pidfdOpenSelf:
        {
          errno = 0;
          int fd = int(syscall(SYS_pidfd_open, getpid(), 0));
          if (installFilter)
          {
            if (fd >= 0)
            {
              close(fd);
            }
            _exit((fd == -1 && errno == EPERM) ? 0 : 150);
          }

          if (fd < 0)
          {
            _exit(151);
          }

          close(fd);
          _exit(0);
        }
    }

    _exit(199);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) != pid)
  {
    return 201;
  }

  if (!WIFEXITED(status))
  {
    return 202;
  }

  return WEXITSTATUS(status);
}

static int runPrebuiltSeccompProbe(bool sharedCPUMode, ProbeKind probe)
{
  int helperPipe[2] = {-1, -1};
  if (pipe2(helperPipe, O_CLOEXEC) != 0)
  {
    return 200;
  }

  HelperThreadContext helperContext {};
  helperContext.blockFD = helperPipe[0];

  pthread_t helperThread {};
  if (pthread_create(&helperThread, nullptr, waitOnPipeThread, &helperContext) != 0)
  {
    close(helperPipe[0]);
    close(helperPipe[1]);
    return 201;
  }

  while (helperContext.ready.load(std::memory_order_acquire) == false)
  {
    sched_yield();
  }

  Container container {};
  container.plan.uuid = 0xA11F18EULL;
  container.plan.config.cpuMode = sharedCPUMode ? ApplicationCPUMode::shared : ApplicationCPUMode::isolated;

  String failure = {};
  scmp_filter_ctx filter = ContainerManager::debugBuildContainerSyscallFilter(&container, &failure);
  if (filter == nullptr)
  {
    close(helperPipe[1]);
    pthread_join(helperThread, nullptr);
    close(helperPipe[0]);
    close(helperPipe[1]);
    return 202;
  }

  pid_t pid = fork();
  if (pid < 0)
  {
    seccomp_release(filter);
    close(helperPipe[1]);
    pthread_join(helperThread, nullptr);
    close(helperPipe[0]);
    close(helperPipe[1]);
    return 203;
  }

  if (pid == 0)
  {
    close(helperPipe[0]);
    close(helperPipe[1]);

    int cpu = firstAllowedCPU();
    if (cpu < 0)
    {
      _exit(101);
    }

    cpu_set_t singleton {};
    CPU_ZERO(&singleton);
    CPU_SET(cpu, &singleton);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
      _exit(102);
    }

    String childFailure = {};
    if (ContainerManager::debugLoadContainerSyscallFilter(&container, filter, &childFailure) == false)
    {
      _exit(103);
    }

    switch (probe)
    {
      case ProbeKind::schedSetAffinity:
        {
          errno = 0;
          int rc = sched_setaffinity(0, sizeof(singleton), &singleton);
          if (sharedCPUMode)
          {
            _exit((rc == -1 && errno == EPERM) ? 0 : 120);
          }

          _exit(rc == 0 ? 0 : 121);
        }

      case ProbeKind::pthreadSetAffinity:
        {
          int rc = pthread_setaffinity_np(pthread_self(), sizeof(singleton), &singleton);
          if (sharedCPUMode)
          {
            _exit(rc == EPERM ? 0 : 110);
          }

          _exit(rc == 0 ? 0 : 111);
        }

      case ProbeKind::ptraceTraceMe:
        {
          errno = 0;
          long rc = ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
          _exit((rc == -1 && errno == EPERM) ? 0 : 130);
        }

      case ProbeKind::unshareFiles:
        {
          errno = 0;
          int rc = unshare(CLONE_FILES);
          _exit((rc == -1 && errno == EPERM) ? 0 : 140);
        }

      case ProbeKind::pidfdOpenSelf:
        {
          errno = 0;
          int fd = int(syscall(SYS_pidfd_open, getpid(), 0));
          if (fd >= 0)
          {
            close(fd);
          }
          _exit((fd == -1 && errno == EPERM) ? 0 : 150);
        }
    }

    _exit(199);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) != pid)
  {
    seccomp_release(filter);
    close(helperPipe[1]);
    pthread_join(helperThread, nullptr);
    close(helperPipe[0]);
    close(helperPipe[1]);
    return 204;
  }

  seccomp_release(filter);
  close(helperPipe[1]);
  pthread_join(helperThread, nullptr);
  close(helperPipe[0]);
  close(helperPipe[1]);

  if (WIFEXITED(status) == false)
  {
    return 205;
  }

  return WEXITSTATUS(status);
}

static int runPostMountExecutionSecurityPolicyProbe(void)
{
  pid_t pid = fork();
  if (pid < 0)
  {
    return 200;
  }

  if (pid == 0)
  {
    Container container {};
    container.plan.uuid = 0xC0FFEEULL;
    String failure = {};

    if (ContainerManager::debugSetContainerNoNewPrivileges(&container, &failure) == false)
    {
      std::fprintf(stderr, "debugSetContainerNoNewPrivileges failed: %s\n", failure.c_str());
      _exit(101);
    }

    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
    {
      _exit(102);
    }

    if (ContainerManager::debugApplyContainerPostMountExecutionSecurityPolicy(&container, &failure) == false)
    {
      std::fprintf(stderr, "debugApplyContainerPostMountExecutionSecurityPolicy failed: %s\n", failure.c_str());
      _exit(103);
    }

    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
    {
      _exit(104);
    }

    if (effectiveCapabilityEnabled(CAP_SYS_ADMIN))
    {
      std::fprintf(stderr, "CAP_SYS_ADMIN remained effective after policy\n");
      _exit(105);
    }

    errno = 0;
    long ptraceResult = ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
    if (ptraceResult != -1 || errno != EPERM)
    {
      std::fprintf(stderr, "ptrace probe failed result=%ld errno=%d\n", ptraceResult, errno);
      _exit(106);
    }

    errno = 0;
    int pidfd = int(syscall(SYS_pidfd_open, getpid(), 0));
    if (pidfd >= 0)
    {
      std::fprintf(stderr, "pidfd_open unexpectedly succeeded fd=%d\n", pidfd);
      close(pidfd);
      _exit(107);
    }

    if (errno != EPERM)
    {
      std::fprintf(stderr, "pidfd_open failed with unexpected errno=%d\n", errno);
      _exit(108);
    }

    _exit(0);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) != pid)
  {
    return 201;
  }

  if (WIFEXITED(status) == false)
  {
    return 202;
  }

  return WEXITSTATUS(status);
}

static int runChildPrivilegedFDCloseProbe(void)
{
  pid_t pid = fork();
  if (pid < 0)
  {
    return 200;
  }

  if (pid == 0)
  {
    int pidfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int cgroupfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (pidfd < 0 || cgroupfd < 0)
    {
      _exit(101);
    }

    Container container {};
    container.plan.uuid = 0xBADFDU;
    container.pidfd = pidfd;
    container.cgroup = cgroupfd;

    String failure = {};
    if (ContainerManager::debugCloseContainerChildPrivilegedFDs(&container, &failure) == false)
    {
      _exit(102);
    }

    if (container.pidfd != -1 || container.cgroup != -1)
    {
      _exit(103);
    }

    errno = 0;
    if (fcntl(pidfd, F_GETFD) != -1 || errno != EBADF)
    {
      _exit(104);
    }

    errno = 0;
    if (fcntl(cgroupfd, F_GETFD) != -1 || errno != EBADF)
    {
      _exit(105);
    }

    _exit(0);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) != pid)
  {
    return 201;
  }

  if (WIFEXITED(status) == false)
  {
    return 202;
  }

  return WEXITSTATUS(status);
}

static int runContainerEnvironmentSanitizationProbe(void)
{
  pid_t pid = fork();
  if (pid < 0)
  {
    return 200;
  }

  if (pid == 0)
  {
    if (setenv("PRODIGY_TEST_INHERITED_SECRET", "must-not-survive", 1) != 0)
    {
      _exit(101);
    }
    if (prodigyClearInheritedContainerEnvironment() == false)
    {
      _exit(102);
    }
    if (getenv("PRODIGY_TEST_INHERITED_SECRET") != nullptr)
    {
      _exit(103);
    }
    if (setenv("PRODIGY_TEST_DECLARED", "allowed", 1) != 0)
    {
      _exit(104);
    }
    const char *declared = getenv("PRODIGY_TEST_DECLARED");
    if (declared == nullptr || std::strcmp(declared, "allowed") != 0)
    {
      _exit(105);
    }
    _exit(0);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) != pid)
  {
    return 201;
  }
  if (WIFEXITED(status) == false)
  {
    return 202;
  }
  return WEXITSTATUS(status);
}

class RootCgroupProbeNeuron final : public NeuronBase {
public:
  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String *) override { return false; }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
};

// A fixture Neuron reaching container launch must not seed the cgroup root it
// runs under: on a bare host that isolates every non-reserved CPU and starves
// the machine. The child overlays /sys/fs/cgroup with a private tmpfs in its
// own mount namespace first, so a regressed guard writes only into the tmpfs.
static int runNonDaemonNeuronRootCgroupProbe()
{
  if (unshare(CLONE_NEWNS) != 0) return 40;
  if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) return 41;
  if (mount("prodigy-root-cgroup-probe", "/sys/fs/cgroup", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
            "size=64k,mode=0755") != 0) return 42;
  struct statfs overlay = {};
  if (statfs("/sys/fs/cgroup", &overlay) != 0 || overlay.f_type != TMPFS_MAGIC) return 43;
  // Give a regressed seed a writable controller file so its first write
  // lands, and its containers.slice mkdir is observable.
  const int subtree = open("/sys/fs/cgroup/cgroup.subtree_control", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  if (subtree < 0) return 44;
  close(subtree);

  RootCgroupProbeNeuron neuron = {};
  neuron.uuid = uint128_t(0x5eed);
  neuron.lcoreCount = 4;
  thisNeuron = &neuron;
  String failure = {};
  const bool seeded = ContainerManager::ensureRootCgroupReady(&failure);
  thisNeuron = nullptr;

  struct stat observed = {};
  const bool sliceCreated = stat("/sys/fs/cgroup/containers.slice", &observed) == 0;
  const bool controllersWritten = stat("/sys/fs/cgroup/cgroup.subtree_control", &observed) == 0 && observed.st_size != 0;
  if (seeded || sliceCreated || controllersWritten) return 1;
  return failure == "root cgroup initialization requires the Prodigy daemon's Neuron"_ctv ? 0 : 2;
}

static bool nonDaemonNeuronRootCgroupProbe()
{
  const pid_t child = fork();
  if (child < 0) return false;
  if (child == 0) _exit(runNonDaemonNeuronRootCgroupProbe());
  int status = 0;
  return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  (void)argv;
  TestSuite suite;
  if (argc != 1) return 2;
  testRestoredCgroupPIDParsing(suite);


  ProdigyLinuxCPUList cpus = {};
  String formattedCPUs = {};
  suite.expect(
      prodigyParseLinuxCPUList(String("0-3,8-11\n"_ctv), cpus) &&
          cpus.count == 8 && cpus.maxPlusOne == 12 && cpus.contains[0] &&
          cpus.contains[3] && cpus.contains[8] && cpus.contains[11] &&
          cpus.contains[4] == 0 &&
          prodigyFormatLinuxCPUList(cpus, formattedCPUs) &&
          formattedCPUs == "0-3,8-11"_ctv,
      "linux_cpulist_preserves_sparse_ranges");
  suite.expect(
      prodigyParseLinuxCPUList(String("8"_ctv), cpus) && cpus.count == 1 &&
          cpus.maxPlusOne == 9 && cpus.contains[8] && cpus.contains[0] == 0,
      "linux_cpulist_single_cpu_does_not_invent_lower_cpus");
  suite.expect(
      prodigyParseLinuxCPUList(String("0-3,3-4"_ctv), cpus) == false &&
          prodigyParseLinuxCPUList(String("4-2"_ctv), cpus) == false &&
          prodigyParseLinuxCPUList(String("0,256"_ctv), cpus) == false &&
          prodigyParseLinuxCPUList(String("0,"_ctv), cpus) == false,
      "linux_cpulist_rejects_overlap_reversal_overflow_and_trailing_separator");
  suite.expect(prodigyContainerCPUDiscovery(String("0-7"_ctv), String("member\n"_ctv), String(""_ctv), String("0-255"_ctv), cpus) &&
                   cpus.count == 8 && cpus.maxPlusOne == 8,
               "container_cpu_discovery_first_launch");
  suite.expect(prodigyContainerCPUDiscovery(String("0-1"_ctv), String("isolated\n"_ctv), String("2-7"_ctv), String("0-255"_ctv), cpus) &&
                   cpus.count == 8 && cpus.maxPlusOne == 8 && cpus.contains[2] && cpus.contains[7],
               "container_cpu_discovery_reclaims_owned_partition_and_descendants_on_restart");
  suite.expect(prodigyContainerCPUDiscovery(String("0-1,6"_ctv), String("root"_ctv), String("3-4,9"_ctv), String("0-255"_ctv), cpus) &&
                   cpus.count == 6 && cpus.maxPlusOne == 10 && !cpus.contains[2] &&
                   !cpus.contains[5] && !cpus.contains[7] && cpus.contains[9],
               "container_cpu_discovery_preserves_sparse_and_excludes_foreign_partitions");
  suite.expect(!prodigyContainerCPUDiscovery(String("0-1"_ctv), String("isolated invalid (no CPUs)"_ctv), String("2-7"_ctv), String("0-255"_ctv), cpus) &&
                   !prodigyContainerCPUDiscovery(String("0-1"_ctv), String("isolated"_ctv), String(""_ctv), String("0-255"_ctv), cpus) &&
                   !prodigyContainerCPUDiscovery(String("0-1"_ctv), String("root"_ctv), String("2,256"_ctv), String("0-255"_ctv), cpus) &&
                   !prodigyContainerCPUDiscovery(String("0-1"_ctv), String(""_ctv), String("2-7"_ctv), String("0-255"_ctv), cpus),
               "container_cpu_discovery_rejects_invalid_or_ambiguous_partitions");
  suite.expect(prodigyContainerCPUDiscovery(String("0-1"_ctv), String("isolated"_ctv), String("2-7"_ctv), String("0-5"_ctv), cpus) &&
                   cpus.count == 6 && cpus.maxPlusOne == 6 && !cpus.contains[6] && !cpus.contains[7],
               "container_cpu_discovery_excludes_offline_owned_cpus");
  suite.expect(!prodigyContainerCPUDiscovery(String("0-1"_ctv), String("member"_ctv), String(), String(), cpus) &&
                   !prodigyContainerCPUDiscovery(String("0-1"_ctv), String("isolated"_ctv), String("2-7"_ctv), String("0,256"_ctv), cpus),
               "container_cpu_discovery_rejects_missing_or_invalid_online_cpus");
  std::array<uint16_t, 4> restoredLogicalCores = {};
  suite.expect(
      prodigyResolveRestoredLogicalCores(
          String(),
          String("4-7"_ctv),
          2,
          restoredLogicalCores.data(),
          restoredLogicalCores.size()) &&
          restoredLogicalCores[0] == 4 && restoredLogicalCores[1] == 5,
      "restore_cpulist_uses_effective_assignment_when_configured_list_is_empty");
  suite.expect(
      prodigyResolveRestoredLogicalCores(
          String(),
          String(),
          2,
          restoredLogicalCores.data(),
          restoredLogicalCores.size()) == false,
      "restore_cpulist_rejects_missing_configured_and_effective_assignments");

  suite.expect(
      prodigyCgroupWriteComplete(4, 4) &&
          prodigyCgroupWriteComplete(3, 4) == false &&
          prodigyCgroupWriteComplete(-1, 4) == false,
      "cgroup_setting_requires_complete_successful_write");
  suite.expect(
      prodigyCgroupEventsFrozen(String("populated 1\nfrozen 1\n"_ctv)) &&
          prodigyCgroupEventsFrozen(String("populated 1\nfrozen 0\n"_ctv)) == false &&
          prodigyCgroupEventsFrozen(String("notfrozen 1\n"_ctv)) == false,
      "cgroup_freeze_completion_requires_exact_kernel_event");
  suite.expect(
      ContainerManager::freezeRunningContainer(-1) == false &&
          ContainerManager::unfreezeRunningContainer(-1) == false,
      "cgroup_freeze_operations_reject_invalid_descriptor");

  ContainerPlan missingRootPlan = {};
  Container *missingRootContainer = nullptr;
  String missingRootFailure = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = nullptr;
  auto rejectMissingRoot = [&]() -> void {
    co_await ContainerManager::createContainer(
        missingRootPlan, String("/unused"_ctv), missingRootContainer, &missingRootFailure);
  };
  rejectMissingRoot();
  thisNeuron = savedNeuron;
  suite.expect(
      missingRootContainer == nullptr && missingRootFailure.size() > 0,
      "container_creation_requires_ready_root_cgroup");
  suite.expect(nonDaemonNeuronRootCgroupProbe(),
               "root_cgroup_seed_refuses_non_daemon_neuron_without_touching_cgroup_root");

  Container missingCgroup = {};
  String missingCgroupFailure = {};
  suite.expect(
      ContainerManager::startContainer(
          &missingCgroup, false, &missingCgroupFailure) == false &&
          missingCgroupFailure == "startup failed before exec: cgroup container cgroup is unavailable (errno 9 EBADF)"_ctv,
      "container_start_rejects_missing_mandatory_cgroup");

  ApplicationConfig sharedCPUConfig {};
  sharedCPUConfig.cpuMode = ApplicationCPUMode::shared;
  sharedCPUConfig.nLogicalCores = 2;
  sharedCPUConfig.sharedCPUMillis = 1'250;
  String cpuMax;
  suite.expect(prodigySharedCPUQuotaText(sharedCPUConfig, cpuMax), "shared_cpu_quota_formats");
  suite.expect(cpuMax == "125000 100000"_ctv, "shared_cpu_quota_preserves_fractional_request");

  sharedCPUConfig.sharedCPUMillis = 0;
  suite.expect(prodigySharedCPUQuotaText(sharedCPUConfig, cpuMax), "shared_cpu_quota_falls_back_to_core_hint");
  suite.expect(cpuMax == "200000 100000"_ctv, "shared_cpu_quota_core_hint_value");

  sharedCPUConfig.nLogicalCores = 0;
  suite.expect(prodigySharedCPUQuotaText(sharedCPUConfig, cpuMax) == false, "shared_cpu_quota_rejects_zero_request");

  sharedCPUConfig.cpuMode = ApplicationCPUMode::isolated;
  sharedCPUConfig.nLogicalCores = 2;
  suite.expect(prodigySharedCPUQuotaText(sharedCPUConfig, cpuMax) == false, "isolated_cpu_has_no_shared_quota");

  suite.expect(prodigyContainerReservedCoreCount(1) == 0, "small_cpuset_reserves_zero_container_cores_one_cpu");
  suite.expect(prodigyContainerReservedCoreCount(2) == 0, "small_cpuset_reserves_zero_container_cores_two_cpus");
  suite.expect(prodigyContainerReservedCoreCount(3) == nReservedCores, "larger_cpuset_keeps_default_reserved_cores");

  // The Brain never owns a core the Neuron keeps for the host, whatever the
  // cluster's reservation profile: smoke reserves no memory or storage, but
  // the Neuron still keeps its cores. A larger configured reserve still wins.
  bool ownedMatchesNeuron = true;
  for (uint32_t total = 1; total <= 64; ++total)
  {
    for (const ProdigyMachineReservedResources& reserve : {prodigySmokeMachineReservedResources, prodigyMachineReservedResources})
    {
      uint32_t cores = 0, memoryMB = 0, storageMB = 0;
      ownedMatchesNeuron = ownedMatchesNeuron &&
          clusterMachineResolveOwnedResources(ClusterMachineOwnership {}, total, 8192, 8192, cores, memoryMB, storageMB, reserve) &&
          cores == clusterMachineResolveDistributableResourcePool(total, std::max<uint32_t>(reserve.logicalCores, prodigyContainerReservedCoreCount(total))) &&
          cores <= total - prodigyContainerReservedCoreCount(total);
    }
  }
  suite.expect(ownedMatchesNeuron, "brain_owned_cores_never_include_the_neurons_reserved_cores");
  uint32_t cores = 0, memoryMB = 0, storageMB = 0;
  suite.expect(clusterMachineResolveOwnedResources(ClusterMachineOwnership {}, 8, 8192, 8192, cores, memoryMB, storageMB, prodigySmokeMachineReservedResources) &&
                   cores == 6 && memoryMB == 8192 && storageMB == 8192,
               "smoke_profile_owns_all_memory_and_storage_but_not_the_neurons_cores");
  ProdigyMachineReservedResources larger = {4, 0, 0};
  suite.expect(clusterMachineResolveOwnedResources(ClusterMachineOwnership {}, 8, 8192, 8192, cores, memoryMB, storageMB, larger) && cores == 4,
               "a_larger_configured_core_reserve_still_applies");

  const char *savedDevMode = getenv("PRODIGY_DEV_MODE");
  const char *savedOvercommit = getenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS");
  String savedDevModeText;
  String savedOvercommitText;
  bool hadDevMode = savedDevMode != nullptr;
  bool hadOvercommit = savedOvercommit != nullptr;
  if (hadDevMode)
  {
    savedDevModeText.assign(savedDevMode);
  }
  if (hadOvercommit)
  {
    savedOvercommitText.assign(savedOvercommit);
  }

  unsetenv("PRODIGY_DEV_MODE");
  unsetenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS");
  suite.expect(prodigyTestClusterOvercommitsCPUs() == false, "production_cpuset_partitions_remain_exclusive");
  setenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS", "1", 1);
  suite.expect(prodigyTestClusterOvercommitsCPUs() == false, "cpu_overcommit_requires_dev_mode");
  setenv("PRODIGY_DEV_MODE", "1", 1);
  suite.expect(prodigyTestClusterOvercommitsCPUs(), "test_cluster_can_overcommit_host_cpus");
  setenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS", "true", 1);
  suite.expect(prodigyTestClusterOvercommitsCPUs() == false, "cpu_overcommit_requires_exact_opt_in");

  hadDevMode ? setenv("PRODIGY_DEV_MODE", savedDevModeText.c_str(), 1) : unsetenv("PRODIGY_DEV_MODE");
  hadOvercommit ? setenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS", savedOvercommitText.c_str(), 1) : unsetenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS");

  suite.expect(runSeccompProbe(false, false, ProbeKind::ptraceTraceMe) == 0, "unfiltered_ptrace_traceme_succeeds");
  suite.expect(runSeccompProbe(true, false, ProbeKind::ptraceTraceMe) == 0, "default_filter_blocks_ptrace_traceme");
  suite.expect(runSeccompProbe(false, false, ProbeKind::unshareFiles) == 0, "unfiltered_unshare_files_succeeds");
  suite.expect(runSeccompProbe(true, false, ProbeKind::unshareFiles) == 0, "default_filter_blocks_unshare_files");
  suite.expect(runSeccompProbe(false, false, ProbeKind::pidfdOpenSelf) == 0, "unfiltered_pidfd_open_succeeds");
  suite.expect(runSeccompProbe(true, false, ProbeKind::pidfdOpenSelf) == 0, "default_filter_blocks_pidfd_open");
  suite.expect(runSeccompProbe(false, true, ProbeKind::schedSetAffinity) == 0, "unfiltered_sched_setaffinity_succeeds");
  suite.expect(runSeccompProbe(false, true, ProbeKind::pthreadSetAffinity) == 0, "unfiltered_pthread_setaffinity_succeeds");
  suite.expect(runSeccompProbe(true, true, ProbeKind::schedSetAffinity) == 0, "shared_cpu_filter_blocks_sched_setaffinity");
  suite.expect(runSeccompProbe(true, true, ProbeKind::pthreadSetAffinity) == 0, "shared_cpu_filter_blocks_pthread_setaffinity");
  suite.expect(runPrebuiltSeccompProbe(false, ProbeKind::ptraceTraceMe) == 0, "prebuilt_filter_blocks_ptrace_after_multithreaded_fork");
  suite.expect(runPrebuiltSeccompProbe(true, ProbeKind::schedSetAffinity) == 0, "prebuilt_shared_cpu_filter_blocks_sched_setaffinity_after_multithreaded_fork");
  suite.expect(runChildPrivilegedFDCloseProbe() == 0, "child_security_hardening_closes_inherited_privileged_fds");
  suite.expect(runContainerEnvironmentSanitizationProbe() == 0, "container_exec_environment_excludes_parent_process_state");
  suite.expect(runPostMountExecutionSecurityPolicyProbe() == 0, "post_mount_security_policy_sets_no_new_privs_drops_caps_and_loads_seccomp");

  return suite.failed == 0 ? 0 : 1;
}
