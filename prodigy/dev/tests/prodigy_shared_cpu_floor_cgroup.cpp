#include <prodigy/dev/tests/test_host_path_guard.h>
#include <prodigy/neuron/container.cpu.quota.h>
#include <prodigy/dev/tests/test_signal.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <vector>

// The shared-CPU floor on a real cgroup v2 hierarchy. Two sibling slices get
// their grants through prodigyApplySharedCPUQuotaAt, the function the Neuron
// uses at creation, in-place steps and adoption: 3000 and 1000 millicores on
// a pool confined to 2 CPUs, so admission's ratio is 2.0. Under contention the
// shares must be about 3:1 and each slice must get at least request / 2. Run
// alone, the 1000-millicore slice must reach its 1-core ceiling and no more.
//
// It runs only inside a delegated scope, for example
//   systemd-run --scope -p Delegate="cpuset cpu" prodigy_shared_cpu_floor_cgroup
// and writes only below that scope's own cgroup. Without
// PRODIGY_SHARED_CPU_FLOOR_CGROUP=1 it skips (77), so ctest never runs it.

static constexpr int skipped = 77;

static std::string readFile(const std::string& path)
{
  std::ifstream file(path);
  std::stringstream text;
  text << file.rdbuf();
  return text.str();
}

static bool writeFile(const std::string& path, const std::string& value)
{
  const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const ssize_t written = write(fd, value.data(), value.size());
  close(fd);
  return written == ssize_t(value.size());
}

static uint64_t statField(const std::string& slice, const char *field)
{
  std::istringstream text(readFile(slice + "/cpu.stat"));
  std::string name;
  uint64_t value = 0;
  while (text >> name >> value)
    if (name == field) return value;
  return 0;
}

// The first two CPUs of a Linux cpu list such as "0-3,8".
static std::string firstTwoCPUs(const std::string& list)
{
  std::vector<int> cpus;
  std::stringstream text(list);
  std::string range;
  while (std::getline(text, range, ',') && cpus.size() < 2)
  {
    const size_t dash = range.find('-');
    const int low = std::atoi(range.c_str());
    const int high = dash == std::string::npos ? low : std::atoi(range.c_str() + dash + 1);
    for (int cpu = low; cpu <= high && cpus.size() < 2; ++cpu) cpus.push_back(cpu);
  }
  if (cpus.size() < 2) return {};
  return std::to_string(cpus[0]) + "," + std::to_string(cpus[1]);
}

static std::vector<pid_t> spinIn(const std::string& leaf, int count)
{
  std::vector<pid_t> pids;
  for (int index = 0; index < count; ++index)
  {
    const pid_t pid = fork();
    if (pid == 0)
    {
      if (!writeFile(leaf + "/cgroup.procs", "0")) _exit(1);
      volatile uint64_t spin = 0;
      for (;;) spin = spin + 1;
    }
    if (pid > 0) pids.push_back(pid);
  }
  return pids;
}

static void stop(std::vector<pid_t>& pids)
{
  // spinIn keeps only forked children; prodigyTestKill never signals a pid
  // at or below 1.
  for (pid_t pid : pids) (void)prodigyTestKill(pid, SIGKILL);
  for (pid_t pid : pids)
    if (pid > 1) waitpid(pid, nullptr, 0);
  pids.clear();
}

int main()
{
  const char *enabled = getenv("PRODIGY_SHARED_CPU_FLOOR_CGROUP");
  if (enabled == nullptr || std::strcmp(enabled, "1") != 0)
  {
    std::puts("SKIP: set PRODIGY_SHARED_CPU_FLOOR_CGROUP=1 inside a delegated cgroup scope");
    return skipped;
  }

  // Our own cgroup is the delegated scope; nothing outside it is written.
  const std::string self = readFile("/proc/self/cgroup");
  if (self.rfind("0::/", 0) != 0 || self.find('\n') != self.size() - 1)
  {
    std::fprintf(stderr, "FAIL: not on a pure cgroup v2 hierarchy: %s\n", self.c_str());
    return EXIT_FAILURE;
  }
  const std::string relative = self.substr(3, self.size() - 4);
  if (relative.find(".scope") == std::string::npos || relative.find("..") != std::string::npos)
  {
    std::fprintf(stderr, "FAIL: run inside a systemd-run --scope with Delegate: cgroup=%s\n", relative.c_str());
    return EXIT_FAILURE;
  }
  const std::string scope = "/sys/fs/cgroup" + relative;
  prodigyTestRequireCgroupBoundary(scope.c_str());
  const std::string controllers = readFile(scope + "/cgroup.controllers");
  if (controllers.find("cpu ") == std::string::npos && controllers.find("cpu\n") == std::string::npos)
  {
    std::fprintf(stderr, "FAIL: scope %s has no delegated cpu controller (%s)\n", scope.c_str(), controllers.c_str());
    return EXIT_FAILURE;
  }
  if (controllers.find("cpuset") == std::string::npos)
  {
    std::fprintf(stderr, "FAIL: scope %s has no delegated cpuset controller\n", scope.c_str());
    return EXIT_FAILURE;
  }
  const std::string cpus = firstTwoCPUs(readFile(scope + "/cpuset.cpus.effective"));
  if (cpus.empty())
  {
    std::fprintf(stderr, "FAIL: scope has fewer than 2 CPUs\n");
    return EXIT_FAILURE;
  }

  // No internal processes: move this process into a child before enabling
  // controllers for the scope's children.
  const std::string runner = scope + "/runner", pool = scope + "/pool";
  const std::string a = pool + "/a.slice", b = pool + "/b.slice";
  bool ok = mkdir(runner.c_str(), 0755) == 0 && writeFile(runner + "/cgroup.procs", "0") &&
            writeFile(scope + "/cgroup.subtree_control", "+cpu +cpuset") &&
            mkdir(pool.c_str(), 0755) == 0 && writeFile(pool + "/cpuset.cpus", cpus) &&
            writeFile(pool + "/cgroup.subtree_control", "+cpu") &&
            mkdir(a.c_str(), 0755) == 0 && mkdir(b.c_str(), 0755) == 0 &&
            mkdir((a + "/leaf").c_str(), 0755) == 0 && mkdir((b + "/leaf").c_str(), 0755) == 0;
  if (!ok)
  {
    std::fprintf(stderr, "FAIL: building the delegated hierarchy under %s: %s\n", scope.c_str(), std::strerror(errno));
    return EXIT_FAILURE;
  }

  unsigned failures = 0;
  auto expect = [&](bool okay, const char *name) {
    std::printf("%s: %s\n", okay ? "ok" : "FAIL", name);
    if (!okay) ++failures;
  };

  const int aFD = open(a.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const int bFD = open(b.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const char *aFailure = prodigyApplySharedCPUQuotaAt(aFD, 3'000);
  const char *bFailure = prodigyApplySharedCPUQuotaAt(bFD, 1'000);
  expect(aFailure == nullptr && bFailure == nullptr, "the kernel takes and reads back both grants");
  std::printf("a cpu.max=%s cpu.weight=%s", readFile(a + "/cpu.max").c_str(), readFile(a + "/cpu.weight").c_str());
  std::printf("b cpu.max=%s cpu.weight=%s", readFile(b + "/cpu.max").c_str(), readFile(b + "/cpu.weight").c_str());
  std::printf("pool cpuset.cpus.effective=%s", readFile(pool + "/cpuset.cpus.effective").c_str());

  using Clock = std::chrono::steady_clock;
  // The Neuron's cpu_util_pct over each window, from the same parser and
  // formula: usage alone (the old metric) and usage plus waiting.
  auto waitTotal = [&](const std::string& slice) {
    uint64_t total = 0;
    return prodigyParseCpuPressureSomeTotalUsec(readFile(slice + "/cpu.pressure"), total) ? total : 0;
  };
  uint64_t aUsagePct = 0, bUsagePct = 0, aDemandPct = 0, bDemandPct = 0;
  auto measure = [&](double seconds, double& aCores, double& bCores) {
    const uint64_t a0 = statField(a, "usage_usec"), b0 = statField(b, "usage_usec");
    const uint64_t aw0 = waitTotal(a), bw0 = waitTotal(b);
    const auto t0 = Clock::now();
    std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
    const double wallUS = std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
    const uint64_t aUsed = statField(a, "usage_usec") - a0, bUsed = statField(b, "usage_usec") - b0;
    const uint64_t aWaited = waitTotal(a) - aw0, bWaited = waitTotal(b) - bw0;
    aCores = double(aUsed) / wallUS;
    bCores = double(bUsed) / wallUS;
    aUsagePct = prodigyContainerCpuDemandPct(aUsed, 0, wallUS, 3.0);
    bUsagePct = prodigyContainerCpuDemandPct(bUsed, 0, wallUS, 1.0);
    aDemandPct = prodigyContainerCpuDemandPct(aUsed, aWaited, wallUS, 3.0);
    bDemandPct = prodigyContainerCpuDemandPct(bUsed, bWaited, wallUS, 1.0);
    std::printf("  cpu_util_pct usage-only a=%llu b=%llu, with waiting a=%llu b=%llu (waited a=%.0f%% b=%.0f%% of wall)\n",
                (unsigned long long)aUsagePct, (unsigned long long)bUsagePct, (unsigned long long)aDemandPct,
                (unsigned long long)bDemandPct, 100.0 * double(aWaited) / wallUS, 100.0 * double(bWaited) / wallUS);
  };

  // Contention: eight spinners each, far more than the pool's two CPUs can
  // serve. Weights divide each CPU's runqueue; across CPUs the split also
  // depends on where the load balancer leaves the tasks. With one or two
  // tasks per slice the balancer can settle on one slice per CPU, and the
  // shares come out 1:1 (observed); enough tasks per slice let it spread.
  const char *spinnersText = getenv("PRODIGY_SHARED_CPU_FLOOR_SPINNERS");
  const int spinners = spinnersText ? std::atoi(spinnersText) : 8;
  const char *secondsText = getenv("PRODIGY_SHARED_CPU_FLOOR_SECONDS");
  const double seconds = secondsText ? std::atof(secondsText) : 6.0;
  std::vector<pid_t> aPids = spinIn(a + "/leaf", spinners), bPids = spinIn(b + "/leaf", spinners);
  std::this_thread::sleep_for(std::chrono::seconds(1));
  double aCores = 0, bCores = 0;
  measure(seconds, aCores, bCores);
  std::printf("contended: a=%.3f cores b=%.3f cores ratio=%.2f\n", aCores, bCores, bCores > 0 ? aCores / bCores : 0.0);
  expect(aCores + bCores > 1.9, "contention keeps both CPUs busy");
  expect(bCores > 0 && aCores / bCores > 2.6 && aCores / bCores < 3.4, "shares follow the 3:1 requests");
  expect(aCores >= 1.5 * 0.95, "3000 millicores gets at least request / 2 = 1.5 cores");
  expect(bCores >= 0.5 * 0.95, "1000 millicores gets at least request / 2 = 0.5 cores");
  expect(aUsagePct < 80 && bUsagePct < 80, "held to their floors, usage alone reads both slices below an 80% rule");
  expect(aDemandPct >= 95 && bDemandPct >= 95, "counting the waiting, both starved slices read saturated");
  stop(aPids);

  // Reopen the retained slice through its populated leaf, as on adoption.
  // Change both controls and restore the grant before measuring enforcement.
  const int retained = open((b + "/leaf/..").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  struct stat original = {}, reopened = {};
  expect(retained >= 0 && fstat(bFD, &original) == 0 && fstat(retained, &reopened) == 0 &&
             original.st_dev == reopened.st_dev && original.st_ino == reopened.st_ino &&
             !readFile(b + "/leaf/cgroup.procs").empty() &&
             prodigyApplySharedCPUQuotaAt(retained, 500) == nullptr &&
             readFile(b + "/cpu.max") == "50000 100000\n" && readFile(b + "/cpu.weight") == "50\n" &&
             prodigyApplySharedCPUQuotaAt(retained, 1'000) == nullptr &&
             readFile(b + "/cpu.max") == "100000 100000\n" && readFile(b + "/cpu.weight") == "100\n",
         "a reopened populated slice accepts both a reduced and a restored grant");
  if (retained >= 0) close(retained);

  // Alone: the 1000-millicore slice reaches its ceiling and stops there.
  const uint64_t throttled0 = statField(b, "nr_throttled");
  std::this_thread::sleep_for(std::chrono::seconds(1));
  measure(5.0, aCores, bCores);
  const uint64_t throttled = statField(b, "nr_throttled") - throttled0;
  std::printf("alone: b=%.3f cores throttled periods=%llu\n", bCores, (unsigned long long)throttled);
  expect(bCores >= 0.95 && bCores <= 1.03, "alone, 1000 millicores reaches its 1-core ceiling");
  expect(throttled >= 40, "the ceiling is enforced every 100 ms period");
  expect(bUsagePct >= 95 && bDemandPct >= 95, "at its ceiling the slice reads saturated either way");
  stop(bPids);

  // Quiet: one thread in the 3000-millicore slice never waits, so the metric
  // is its usage alone, about a third of its grant, exactly as before.
  aPids = spinIn(a + "/leaf", 1);
  std::this_thread::sleep_for(std::chrono::seconds(1));
  measure(4.0, aCores, bCores);
  expect(aUsagePct >= 30 && aUsagePct <= 36 && aDemandPct <= aUsagePct + 1,
         "a slice that never waits reads its usage alone");
  stop(aPids);

  close(aFD);
  close(bFD);
  bool cleaned = rmdir((a + "/leaf").c_str()) == 0 && rmdir((b + "/leaf").c_str()) == 0 &&
                 rmdir(a.c_str()) == 0 && rmdir(b.c_str()) == 0 && rmdir(pool.c_str()) == 0;
  expect(cleaned, "the test's cgroups are removed");

  if (failures == 0) std::puts("PASS: shared CPU floor and ceiling on a real cgroup v2 hierarchy");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
