#include <prodigy/dev/tests/test_host_path_guard.h>
#include <prodigy/neuron/container.memory.limit.h>
#include <prodigy/dev/tests/test_signal.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <linux/sched.h>
#include <sstream>
#include <string>
#include <algorithm>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <vector>

// The background child cgroup on a real cgroup v2 hierarchy, through the
// functions the Neuron uses: creation, in-place resize, the scaler's working
// set, the OOM count, the crash-backoff slice kill and drain, and a
// descriptor reopened the way adoption does it.
//
// Run in a delegated cgroup subtree containing only this test. Keep the
// PID namespace's reaping init in a sibling cgroup so the subtree can
// delegate controllers. Without PRODIGY_BACKGROUND_CHILD_CGROUP=1 the
// test skips (77).

static constexpr int skipped = 77;
static constexpr uid_t executionID = 65534;
static constexpr uint64_t MiB = 1024 * 1024;

static std::string readFile(const std::string& path)
{
  std::ifstream file(path);
  std::stringstream text;
  text << file.rdbuf();
  std::string value = text.str();
  while (!value.empty() && value.back() == '\n') value.pop_back();
  return value;
}

static bool writeFile(const std::string& path, const std::string& value)
{
  const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const ssize_t written = write(fd, value.data(), value.size());
  close(fd);
  return written == ssize_t(value.size());
}

// Touch `bytes` of anonymous memory, report through `ready`, then sleep until
// killed. A child that cannot hold the memory is OOM-killed while touching;
// one started without `ready` exits instead of sleeping if it survives.
[[noreturn]] static void holdMemory(uint64_t bytes, int ready)
{
  void *memory = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (memory == MAP_FAILED) _exit(3);
  std::memset(memory, 0x5a, bytes);
  if (ready < 0) _exit(4);
  if (ready >= 0)
  {
    (void)!write(ready, "r", 1);
    close(ready);
  }
  for (;;) pause();
}

// Start a process directly in the cgroup `cgroupFD` names (CLONE_INTO_CGROUP),
// as the main process starts its background child.
static pid_t spawnInto(int cgroupFD, uint64_t bytes, int ready)
{
  struct clone_args args = {};
  args.flags = CLONE_INTO_CGROUP;
  args.exit_signal = SIGCHLD;
  args.cgroup = uint64_t(cgroupFD);
  const long pid = syscall(SYS_clone3, &args, sizeof(args));
  if (pid == 0) holdMemory(bytes, ready);
  return pid_t(pid);
}

// A process in a cgroup given by path, ready once its memory is touched.
static pid_t spawnHolding(int cgroupFD, uint64_t bytes)
{
  int pipeFDs[2] = {-1, -1};
  if (pipe2(pipeFDs, O_CLOEXEC) != 0) return -1;
  const pid_t pid = spawnInto(cgroupFD, bytes, pipeFDs[1]);
  close(pipeFDs[1]);
  char byte = 0;
  const bool ready = pid > 1 && read(pipeFDs[0], &byte, 1) == 1;
  close(pipeFDs[0]);
  if (pid > 1 && !ready)
  {
    prodigyTestKill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    return -1;
  }
  return pid;
}

// Reap one started process and forget it, so cleanup never signals a pid
// that may have been reused.
static bool reapOne(std::vector<pid_t>& pids, pid_t pid, int& status)
{
  if (pid <= 1 || waitpid(pid, &status, 0) != pid) return false;
  std::erase(pids, pid);
  return true;
}

static void reap(std::vector<pid_t>& pids)
{
  // Only processes this test started; never a pid at or below 1.
  for (pid_t pid : pids)
    if (pid > 1) prodigyTestKill(pid, SIGKILL);
  for (pid_t pid : pids)
    if (pid > 1) waitpid(pid, nullptr, 0);
  pids.clear();
}

static bool waitEmpty(int cgroupFD, std::chrono::milliseconds bound)
{
  const auto deadline = std::chrono::steady_clock::now() + bound;
  for (;;)
  {
    bool populated = true;
    if (prodigyCgroupPopulatedAt(cgroupFD, populated) && populated == false) return true;
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

int main()
{
  const char *enabled = getenv("PRODIGY_BACKGROUND_CHILD_CGROUP");
  if (enabled == nullptr || std::strcmp(enabled, "1") != 0)
  {
    std::puts("SKIP: set PRODIGY_BACKGROUND_CHILD_CGROUP=1 inside a delegated cgroup scope");
    return skipped;
  }

  // Our own cgroup is the delegated scope; nothing outside it is written.
  const std::string self = readFile("/proc/self/cgroup");
  if (self.rfind("0::/", 0) != 0 || self.find('\n') != std::string::npos)
  {
    std::fprintf(stderr, "FAIL: not on a pure cgroup v2 hierarchy: %s\n", self.c_str());
    return EXIT_FAILURE;
  }
  const std::string relative = self.substr(3);
  if (relative.find(".scope") == std::string::npos || relative.find("..") != std::string::npos)
  {
    std::fprintf(stderr, "FAIL: run inside a systemd-run --scope with Delegate: cgroup=%s\n", relative.c_str());
    return EXIT_FAILURE;
  }
  const std::string scope = "/sys/fs/cgroup" + relative;
  prodigyTestRequireCgroupBoundary(scope.c_str());
  const std::string controllers = readFile(scope + "/cgroup.controllers");
  for (const char *controller : {"cpu", "memory", "pids"})
  {
    if ((" " + controllers + " ").find(std::string(" ") + controller + " ") == std::string::npos)
    {
      std::fprintf(stderr, "FAIL: scope %s has no delegated %s controller (%s)\n", scope.c_str(), controller,
                   controllers.c_str());
      return EXIT_FAILURE;
    }
  }

  // The Neuron's layout: a slice with the main process's leaf, one isolated
  // child and the background child. No internal processes: this process
  // moves into a runner first.
  const std::string runner = scope + "/runner", slice = scope + "/c.slice";
  const char *step = nullptr;
  auto setup = [&](bool done, const char *name) {
    if (!done && step == nullptr) step = name;
    return done;
  };
  bool ok = setup(mkdir(runner.c_str(), 0755) == 0, "mkdir runner") &&
            setup(writeFile(runner + "/cgroup.procs", "0"), "enter runner") &&
            setup(writeFile(scope + "/cgroup.subtree_control", "+cpu +memory +pids"), "scope controllers") &&
            setup(mkdir(slice.c_str(), 0755) == 0, "mkdir slice") &&
            setup(writeFile(slice + "/cgroup.subtree_control", "+cpu +memory +pids"), "slice controllers") &&
            setup(mkdir((slice + "/leaf").c_str(), 0755) == 0, "mkdir leaf") &&
            setup(mkdir((slice + "/isolated.0").c_str(), 0755) == 0, "mkdir isolated.0") &&
            setup(writeFile(slice + "/isolated.0/pids.max", "1"), "isolated pids.max");
  const int sliceFD = open(slice.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  ok = ok && setup(sliceFD >= 0, "open slice") &&
       setup(prodigyApplyContainerMemoryLimitAt(sliceFD, 512) == nullptr, "slice memory limits") &&
       setup(writeFile(slice + "/memory.swap.max", "0"), "slice memory.swap.max");
  if (!ok)
  {
    std::fprintf(stderr, "FAIL: building the delegated hierarchy under %s at %s: %s\n", scope.c_str(),
                 step ? step : "?", std::strerror(errno));
    return EXIT_FAILURE;
  }

  unsigned failures = 0;
  auto expect = [&](bool okay, const char *name) {
    std::printf("%s: %s\n", okay ? "ok" : "FAIL", name);
    if (!okay) ++failures;
  };
  std::vector<pid_t> started;

  // 1. Settings read back: a 25% share of 512 MB.
  const int childFD = prodigyCreateBackgroundChildCgroupAt(sliceFD, 128, executionID);
  const std::string background = slice + "/background";
  struct stat procs = {};
  expect(childFD >= 0 && readFile(background + "/pids.max") == "1" &&
             readFile(background + "/memory.max") == std::to_string(128 * MiB) &&
             readFile(background + "/memory.high") == std::to_string((128 * MiB / 8) * 7) &&
             readFile(background + "/memory.swap.max") == "0" && readFile(background + "/cpu.idle") == "1" &&
             readFile(background + "/cpu.max").rfind("max ", 0) == 0,
         "the kernel takes one process, the share, seven eighths high, no swap, cpu.idle and no cpu.max");
  expect(stat((background + "/cgroup.procs").c_str(), &procs) == 0 && procs.st_uid == executionID &&
             procs.st_gid == executionID,
         "the background cgroup.procs belongs to the execution ID");

  // 2. In-place resize rescales the child; a share change alone does too.
  expect(prodigyApplyContainerMemoryWithBackgroundChildAt(sliceFD, childFD, 1'024, 25, 512) == nullptr &&
             readFile(slice + "/memory.max") == std::to_string(1'024 * MiB) &&
             readFile(background + "/memory.max") == std::to_string(256 * MiB) &&
             readFile(background + "/memory.high") == std::to_string((256 * MiB / 8) * 7),
         "container growth rescales the background child");
  expect(prodigyApplyContainerMemoryWithBackgroundChildAt(sliceFD, childFD, 1'024, 50, 1'024) == nullptr &&
             readFile(background + "/memory.max") == std::to_string(512 * MiB),
         "a share change in place rewrites the child's limit");
  expect(prodigyApplyContainerMemoryWithBackgroundChildAt(sliceFD, childFD, 512, 25, 1'024) == nullptr &&
             readFile(slice + "/memory.max") == std::to_string(512 * MiB) &&
             readFile(background + "/memory.max") == std::to_string(128 * MiB),
         "container shrink rescales the background child back");

  // 6 (first, since every later step relies on it). Adoption reopens the
  // child beside the leaf with O_PATH; that descriptor starts the child.
  const int leafFD = open((slice + "/leaf").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  const int adoptedFD = openat(leafFD, "../background", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat adopted = {}, created = {};
  expect(adoptedFD >= 0 && fstat(adoptedFD, &adopted) == 0 && fstat(childFD, &created) == 0 &&
             adopted.st_ino == created.st_ino && adopted.st_dev == created.st_dev &&
             prodigyApplyBackgroundChildMemoryLimitAt(adoptedFD, 128) == nullptr,
         "the reopened descriptor is the background cgroup and still sets its limits");

  // 3. The child's OOM kill spares the main process. The main process holds
  // 32 MB in the leaf; the child tries to touch 256 MB under a 128 MB limit.
  const int leafDirFD = open((slice + "/leaf").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const pid_t mainProcess = spawnHolding(leafDirFD, 32 * MiB);
  if (mainProcess > 1) started.push_back(mainProcess);
  uint64_t killsBefore = 0;
  (void)prodigyCgroupOOMKills(prodigyReadCgroupTextAt(adoptedFD, "memory.events"), killsBefore);
  const pid_t greedy = spawnInto(adoptedFD, 256 * MiB, -1);
  int status = 0;
  const bool greedyReaped = greedy > 1 && waitpid(greedy, &status, 0) == greedy;
  uint64_t killsAfter = 0;
  const bool countRead = prodigyCgroupOOMKills(prodigyReadCgroupTextAt(adoptedFD, "memory.events"), killsAfter);
  bool leafPopulated = false;
  expect(mainProcess > 1 && greedyReaped && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && countRead &&
             killsAfter == killsBefore + 1 && prodigyTestKill(mainProcess, 0) == 0 &&
             prodigyCgroupPopulatedAt(leafDirFD, leafPopulated) && leafPopulated,
         "the background child is OOM-killed, memory.events counts it and the main process keeps running");
  uint64_t sliceOOMKills = 0;
  (void)prodigyCgroupOOMKills(prodigyReadCgroupTextAt(leafDirFD, "memory.events"), sliceOOMKills);
  expect(sliceOOMKills == 0, "the main process's cgroup records no OOM kill");

  // 4. The scaler's sample leaves out the child's charge.
  const pid_t holder = spawnHolding(adoptedFD, 96 * MiB);
  if (holder > 1) started.push_back(holder);
  uint64_t sliceBytes = 0, scalerBytes = 0, childBytes = 0;
  bool childPopulated = false;
  const bool sampled = holder > 1 && prodigyCgroupWorkingSetBytesAt(sliceFD, sliceBytes) &&
                       prodigyContainerScalerWorkingSetBytesAt(sliceFD, adoptedFD, scalerBytes) &&
                       prodigyCgroupWorkingSetBytesAt(adoptedFD, childBytes) &&
                       prodigyCgroupPopulatedAt(adoptedFD, childPopulated);
  std::printf("slice working set %llu MB, background %llu MB, scaler sample %llu MB\n",
              (unsigned long long)(sliceBytes / MiB), (unsigned long long)(childBytes / MiB),
              (unsigned long long)(scalerBytes / MiB));
  const uint64_t summed = scalerBytes + childBytes;
  const uint64_t drift = summed > sliceBytes ? summed - sliceBytes : sliceBytes - summed;
  expect(sampled && childPopulated && childBytes >= 90 * MiB && drift < 4 * MiB &&
             scalerBytes >= 30 * MiB && scalerBytes < 90 * MiB,
         "the scaler sample is the slice's working set without the background child's");
  uint64_t since = 0;
  bool reported = false, report = false;
  expect(prodigyBackgroundChildAdmitsMemorySample(childPopulated, 1'000'000'000ULL, since, reported, report) == false,
         "a sample taken while the child is populated stays out of the scaler window");

  // Simulate losing the child's descriptor during growth while both
  // processes are resident. The parent write succeeds before the child
  // rejects the update. Its rollback must restore all three controls.
  const char *rejected = prodigyApplyContainerMemoryWithBackgroundChildAt(sliceFD, -1, 1'024, 25, 512);
  expect(rejected && std::strcmp(rejected, "the background child cgroup is unavailable") == 0 &&
             readFile(slice + "/memory.max") == std::to_string(512 * MiB) &&
             readFile(slice + "/memory.high") == std::to_string(512 * MiB) &&
             readFile(slice + "/memory.low") == std::to_string(512 * MiB) &&
             readFile(background + "/memory.max") == std::to_string(128 * MiB) &&
             readFile(background + "/memory.high") == std::to_string(112 * MiB) &&
             prodigyCgroupPopulatedAt(adoptedFD, childPopulated) && childPopulated &&
             prodigyCgroupPopulatedAt(leafDirFD, leafPopulated) && leafPopulated,
         "a missing child descriptor rolls back live parent growth and preserves both processes");

  // 5. Crash-backoff reuse: the main process dies, the background child and
  // an isolated child live on. The leaf alone reads empty; the slice does
  // not. The handoff kills the slice and proceeds only once it is empty.
  const int isolatedFD = open((slice + "/isolated.0").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const pid_t isolated = spawnHolding(isolatedFD, 8 * MiB);
  if (isolated > 1) started.push_back(isolated);
  int mainStatus = 0;
  if (mainProcess > 1 && prodigyTestKill(mainProcess, SIGKILL) == 0) (void)reapOne(started, mainProcess, mainStatus);
  bool slicePopulated = false;
  expect(isolated > 1 && waitEmpty(leafDirFD, std::chrono::seconds(5)) &&
             prodigyCgroupPopulatedAt(sliceFD, slicePopulated) && slicePopulated,
         "after the main process dies its leaf is empty while the children still populate the slice");
  const auto killStarted = std::chrono::steady_clock::now();
  const bool killed = prodigyKillCgroupTreeAt(sliceFD);
  const bool drained = waitEmpty(sliceFD, std::chrono::seconds(10));
  std::printf("slice drained in %lld ms\n",
              (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                                              killStarted).count());
  int holderStatus = 0, isolatedStatus = 0;
  expect(killed && drained && reapOne(started, holder, holderStatus) && WIFSIGNALED(holderStatus) &&
             reapOne(started, isolated, isolatedStatus) && WIFSIGNALED(isolatedStatus),
         "killing the slice ends the background and isolated children and the slice empties within the bound");

  reap(started);
  close(isolatedFD);
  close(leafDirFD);
  close(adoptedFD);
  close(leafFD);
  close(childFD);
  close(sliceFD);
  const bool cleaned = rmdir(background.c_str()) == 0 && rmdir((slice + "/isolated.0").c_str()) == 0 &&
                       rmdir((slice + "/leaf").c_str()) == 0 && rmdir(slice.c_str()) == 0;
  expect(cleaned, "the test's cgroups are removed");

  if (failures == 0) std::puts("PASS: background child cgroup on a real cgroup v2 hierarchy");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
