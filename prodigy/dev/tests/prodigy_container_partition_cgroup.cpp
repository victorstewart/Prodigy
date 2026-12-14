#include <prodigy/dev/tests/test_host_path_guard.h>
#include <prodigy/neuron/container.cpu.quota.h>
#include <prodigy/dev/tests/test_signal.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <vector>

// The containers.slice cpuset arrangement on a real cgroup v2 root.
//
// It builds the shape an older Neuron left on a machine: containers.slice an
// "isolated" partition, two shared slices listing the whole container CPU
// set, and one isolated container's slice written as a root partition, all
// running. It records what the kernel reports, then runs the Neuron's
// prodigyArrangeContainerCPUPartitions over it and requires: containers.slice
// a valid root, the isolated container's partition valid and exclusive, the
// shared slices off its cores, their threads spread over the shared cores,
// and the 3:1 shares and request / 2 floors of the shared-CPU policy. A new
// isolated container created afterwards beside running shared slices must
// also get a valid partition.
//
// It writes at the cgroup root, so it runs only on a sacrificial host under
// that host's cluster lock, with PRODIGY_CONTAINER_PARTITION_CGROUP=1; it
// skips (77) otherwise. It removes every cgroup it creates and restores the
// root's cpuset controller state.

static constexpr int skipped = 77;
static const std::string root = "/sys/fs/cgroup";
static const std::string base = root + "/prodigy-partition-test.slice";

static std::string readFile(const std::string& path)
{
  std::ifstream file(path);
  std::stringstream text;
  text << file.rdbuf();
  std::string value = text.str();
  while (!value.empty() && (value.back() == '\n' || value.back() == ' ')) value.pop_back();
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

static std::vector<int> parseCPUs(const std::string& list)
{
  std::vector<int> cpus;
  std::stringstream text(list);
  std::string range;
  while (std::getline(text, range, ','))
  {
    if (range.empty()) continue;
    const size_t dash = range.find('-');
    const int low = std::atoi(range.c_str());
    const int high = dash == std::string::npos ? low : std::atoi(range.c_str() + dash + 1);
    for (int cpu = low; cpu <= high; ++cpu) cpus.push_back(cpu);
  }
  return cpus;
}

static std::string listCPUs(const std::vector<int>& cpus)
{
  std::string text;
  for (int cpu : cpus) text += (text.empty() ? "" : ",") + std::to_string(cpu);
  return text;
}

static uint64_t usage(const std::string& slice)
{
  std::istringstream text(readFile(slice + "/cpu.stat"));
  std::string name;
  uint64_t value = 0;
  while (text >> name >> value)
    if (name == "usage_usec") return value;
  return 0;
}

// One process with `threads` spinning threads in slice/leaf.
static pid_t spinIn(const std::string& slice, int threads)
{
  const pid_t pid = fork();
  if (pid == 0)
  {
    if (!writeFile(slice + "/leaf/cgroup.procs", "0")) _exit(1);
    for (int index = 1; index < threads; ++index)
      std::thread([] { volatile uint64_t spin = 0; for (;;) spin = spin + 1; }).detach();
    volatile uint64_t spin = 0;
    for (;;) spin = spin + 1;
  }
  return pid;
}

// CPUs the slice's threads were last seen on, sampled for about a second.
static std::set<int> threadCPUs(const std::string& slice)
{
  std::set<int> cpus;
  for (int sample = 0; sample < 8; ++sample)
  {
    std::istringstream threads(readFile(slice + "/leaf/cgroup.threads"));
    std::string tid;
    while (threads >> tid)
    {
      std::istringstream stat(readFile("/proc/" + tid + "/stat"));
      std::string field;
      for (int index = 1; index <= 39 && (stat >> field); ++index)
        if (index == 39) cpus.insert(std::atoi(field.c_str()));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(125));
  }
  return cpus;
}

static std::vector<pid_t> pids;
static bool addedCpuset = false;

static void cleanup()
{
  // Only children this test forked: a failed fork leaves -1, and kill(-1)
  // would signal every process the caller may reach. prodigyTestKill refuses
  // pids at or below 1.
  for (pid_t pid : pids) (void)prodigyTestKill(pid, SIGKILL);
  for (pid_t pid : pids)
    if (pid > 1) waitpid(pid, nullptr, 0);
  pids.clear();
  for (const char *child : {"/A.slice/leaf", "/A.slice", "/B.slice/leaf", "/B.slice", "/C.slice/leaf", "/C.slice",
                            "/iso.slice/leaf", "/iso.slice", "/iso2.slice/leaf", "/iso2.slice", ""})
    rmdir((base + child).c_str());
  if (addedCpuset) writeFile(root + "/cgroup.subtree_control", "-cpuset");
}

int main()
{
  const char *enabled = getenv("PRODIGY_CONTAINER_PARTITION_CGROUP");
  if (enabled == nullptr || std::strcmp(enabled, "1") != 0)
  {
    std::puts("SKIP: set PRODIGY_CONTAINER_PARTITION_CGROUP=1 on a sacrificial host under its cluster lock");
    return skipped;
  }
  prodigyTestRequireCgroupBoundary(root.c_str());
  if (access(base.c_str(), F_OK) == 0)
  {
    std::fprintf(stderr, "FAIL: %s already exists\n", base.c_str());
    return EXIT_FAILURE;
  }

  // The host keeps its first 3 CPUs; the rest are the container set. The
  // last is one isolated container's core, the others are shared.
  const std::vector<int> all = parseCPUs(readFile(root + "/cpuset.cpus.effective"));
  if (all.size() < 6)
  {
    std::fprintf(stderr, "FAIL: need at least 6 CPUs, have %zu\n", all.size());
    return EXIT_FAILURE;
  }
  const std::vector<int> container(all.begin() + 3, all.end());
  const std::vector<int> shared(container.begin(), container.end() - 1);
  const int isolatedCPU = container.back();
  const int nShared = int(shared.size());

  unsigned failures = 0;
  auto expect = [&](bool okay, const std::string& name) {
    std::printf("%s: %s\n", okay ? "ok" : "FAIL", name.c_str());
    if (!okay) ++failures;
  };

  std::string controllers = readFile(root + "/cgroup.subtree_control");
  if (controllers.find("cpuset") == std::string::npos)
  {
    if (!writeFile(root + "/cgroup.subtree_control", "+cpuset"))
    {
      std::fprintf(stderr, "FAIL: cannot enable cpuset at the cgroup root: %s\n", std::strerror(errno));
      return EXIT_FAILURE;
    }
    addedCpuset = true;
  }
  std::atexit(cleanup);
  std::signal(SIGINT, [](int) { std::exit(EXIT_FAILURE); });
  std::signal(SIGTERM, [](int) { std::exit(EXIT_FAILURE); });

  // The shape an older Neuron left behind.
  bool built = mkdir(base.c_str(), 0755) == 0 && writeFile(base + "/cpuset.cpus", listCPUs(container)) &&
               writeFile(base + "/cpuset.cpus.partition", "isolated") &&
               writeFile(base + "/cgroup.subtree_control", "+cpuset +cpu");
  for (const char *name : {"/A.slice", "/B.slice"})
    built = built && mkdir((base + name).c_str(), 0755) == 0 && mkdir((base + name + "/leaf").c_str(), 0755) == 0 &&
            writeFile(base + name + "/cpuset.cpus", listCPUs(container));
  built = built && mkdir((base + "/iso.slice").c_str(), 0755) == 0 && mkdir((base + "/iso.slice/leaf").c_str(), 0755) == 0 &&
          writeFile(base + "/iso.slice/cpuset.cpus", std::to_string(isolatedCPU)) &&
          writeFile(base + "/iso.slice/cpuset.cpus.partition", "root");
  // Requests sum to the shared cores times the 2.0 ratio, 3:1.
  const uint64_t aMillis = 1'500 * nShared, bMillis = 500 * nShared;
  const int aFD = open((base + "/A.slice").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const int bFD = open((base + "/B.slice").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  built = built && prodigyApplySharedCPUQuotaAt(aFD, aMillis) == nullptr && prodigyApplySharedCPUQuotaAt(bFD, bMillis) == nullptr;
  close(aFD);
  close(bFD);
  if (!built)
  {
    std::fprintf(stderr, "FAIL: building the legacy shape: %s\n", std::strerror(errno));
    return EXIT_FAILURE;
  }
  pids.push_back(spinIn(base + "/iso.slice", 1));
  pids.push_back(spinIn(base + "/A.slice", 2 * nShared));
  pids.push_back(spinIn(base + "/B.slice", 2 * nShared));
  std::this_thread::sleep_for(std::chrono::seconds(1));

  auto measure = [&](double seconds, double& aCores, double& bCores) {
    const uint64_t a0 = usage(base + "/A.slice"), b0 = usage(base + "/B.slice");
    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
    const double wall = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    aCores = double(usage(base + "/A.slice") - a0) / wall;
    bCores = double(usage(base + "/B.slice") - b0) / wall;
  };
  auto report = [&](const char *when) {
    std::printf("%s: containers=[%s] iso=[%s] iso.exclusive=%s A.effective=%s\n", when,
                readFile(base + "/cpuset.cpus.partition").c_str(), readFile(base + "/iso.slice/cpuset.cpus.partition").c_str(),
                readFile(base + "/iso.slice/cpuset.cpus.exclusive.effective").c_str(),
                readFile(base + "/A.slice/cpuset.cpus.effective").c_str());
  };

  double aCores = 0, bCores = 0;
  report("legacy");
  std::set<int> legacyCPUs = threadCPUs(base + "/A.slice");
  measure(4.0, aCores, bCores);
  std::printf("legacy: A=%.3f B=%.3f cores, A threads on %zu CPUs (observed, not required)\n", aCores, bCores, legacyCPUs.size());

  // The new Neuron's seed.
  std::string failure, childFailures;
  const int containersFD = open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const bool arranged = prodigyArrangeContainerCPUPartitions(containersFD, failure, childFailures);
  close(containersFD);
  std::this_thread::sleep_for(std::chrono::seconds(1));
  report("arranged");
  expect(arranged && failure.empty(), "containers.slice becomes a valid root partition " + failure);
  expect(childFailures.empty(), "every child partition revalidates " + childFailures);
  expect(readFile(base + "/iso.slice/cpuset.cpus.partition") == "root", "the isolated container's partition is valid");
  expect(readFile(base + "/iso.slice/cpuset.cpus.exclusive.effective") == std::to_string(isolatedCPU),
         "the isolated container holds its core exclusively");
  expect(readFile(base + "/A.slice/cpuset.cpus").empty() && readFile(base + "/B.slice/cpuset.cpus").empty(),
         "shared slices inherit their CPUs");
  expect(parseCPUs(readFile(base + "/A.slice/cpuset.cpus.effective")) == shared &&
             parseCPUs(readFile(base + "/B.slice/cpuset.cpus.effective")) == shared,
         "shared slices run only on the cores no isolated container holds");

  const std::set<int> aCPUs = threadCPUs(base + "/A.slice"), bCPUs = threadCPUs(base + "/B.slice");
  measure(8.0, aCores, bCores);
  const double aFloor = double(aMillis) / 2'000.0, bFloor = double(bMillis) / 2'000.0;
  std::printf("arranged: A=%.3f B=%.3f cores ratio=%.2f, A threads on %zu CPUs, B on %zu\n", aCores, bCores,
              bCores > 0 ? aCores / bCores : 0.0, aCPUs.size(), bCPUs.size());
  expect(aCPUs.size() >= size_t(nShared - 1) && !aCPUs.contains(isolatedCPU) && !bCPUs.contains(isolatedCPU),
         "the scheduler spreads shared threads over the shared cores and off the isolated one");
  expect(bCores > 0 && aCores / bCores > 2.6 && aCores / bCores < 3.4, "shares follow the 3:1 requests");
  expect(aCores >= aFloor * 0.95 && bCores >= bFloor * 0.95, "each shared slice gets at least request / 2");

  // A shared slice created the new way, then an isolated container beside
  // running shared slices: its partition must still be valid.
  bool created = mkdir((base + "/C.slice").c_str(), 0755) == 0 && mkdir((base + "/C.slice/leaf").c_str(), 0755) == 0;
  pids.push_back(spinIn(base + "/C.slice", 2));
  const std::vector<int> isolated2 = {shared.back()};
  created = created && mkdir((base + "/iso2.slice").c_str(), 0755) == 0 && mkdir((base + "/iso2.slice/leaf").c_str(), 0755) == 0 &&
            writeFile(base + "/iso2.slice/cpuset.cpus", listCPUs(isolated2));
  std::string observed;
  const int iso2FD = open((base + "/iso2.slice").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  expect(created && prodigyRequireRootPartitionAt(iso2FD, observed) == nullptr,
         "an isolated container created beside running shared slices gets a valid partition [" + observed + "]");
  close(iso2FD);
  const std::vector<int> cEffective = parseCPUs(readFile(base + "/C.slice/cpuset.cpus.effective"));
  expect(!cEffective.empty() && std::find(cEffective.begin(), cEffective.end(), isolated2[0]) == cEffective.end(),
         "a new shared slice leaves the new isolated core");

  // When the isolated container leaves, its core returns to the shared slices.
  const bool left = rmdir((base + "/iso2.slice/leaf").c_str()) == 0 && rmdir((base + "/iso2.slice").c_str()) == 0;
  const std::vector<int> cReturned = parseCPUs(readFile(base + "/C.slice/cpuset.cpus.effective"));
  expect(left && std::find(cReturned.begin(), cReturned.end(), isolated2[0]) != cReturned.end(),
         "the core returns to the shared slices when the isolated container leaves");

  cleanup();
  expect(access(base.c_str(), F_OK) != 0, "every test cgroup is removed");
  expect(readFile(root + "/cgroup.subtree_control") == controllers, "the root's controllers are restored");
  if (failures == 0) std::puts("PASS: containers.slice root partition balances shared slices and keeps isolated partitions valid");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
