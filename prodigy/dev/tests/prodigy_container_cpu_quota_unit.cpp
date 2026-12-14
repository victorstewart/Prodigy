#include <prodigy/neuron/container.cpu.quota.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

// A shared-CPU container's grant is its slice's cpu.max ceiling over a 100 ms
// period and its cpu.weight floor, 100 per requested core. Creation, an
// in-place core step and adoption all write both through
// prodigyApplySharedCPUQuotaAt and read both back; the Neuron refuses the step
// when either cannot be applied.
int main()
{
  char directory[] = "/tmp/prodigy-cpu-quota.XXXXXX";
  if (mkdtemp(directory) == nullptr) return EXIT_FAILURE;

  const std::filesystem::path root(directory);
  const int fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  auto set = [&](const char *name, const char *value) { std::ofstream(root / name) << value << '\n'; };
  auto get = [&](const char *name) {
    std::ifstream file(root / name);
    std::string value((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (!value.empty() && value.back() == '\n') value.pop_back();
    return value;
  };
  unsigned failures = 0;
  auto expect = [&](bool okay, const char *name) {
    if (okay) return;
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
  };

  expect(prodigySharedCPUQuotaPeriodUS == 100'000, "the shared quota period is 100 ms");
  expect(prodigySharedCPUQuotaString(1'250) == "125000 100000", "quota keeps a fractional-core budget");
  expect(prodigySharedCPUQuotaString(3'000) == "300000 100000", "three cores is three periods of quota");
  expect(prodigySharedCPUQuotaString(10) == "1000 100000", "ten millicores is the kernel's 1 ms minimum");
  expect(prodigySharedCPUQuotaString(3) == "1000 100000", "a request under ten millicores is raised to the 1 ms minimum");

  expect(prodigySharedCPUWeight(1'000) == 100, "one core is the default weight");
  expect(prodigySharedCPUWeight(3'000) == 300 && prodigySharedCPUWeight(1'250) == 125, "weight is proportional to the request");
  expect(prodigySharedCPUWeight(1'255) == 126 && prodigySharedCPUWeight(1'254) == 125, "weight rounds to the nearest unit");
  expect(prodigySharedCPUWeight(4) == 1 && prodigySharedCPUWeight(1) == 1, "tiny requests clamp to weight 1");
  expect(prodigySharedCPUWeight(100'000) == 10'000 && prodigySharedCPUWeight(250'000) == 10'000,
         "requests over 100 cores clamp to weight 10000");

  set("cpu.max", "250000 100000");
  set("cpu.weight", "250");
  expect(fd >= 0 && prodigyApplySharedCPUQuotaAt(fd, 4'500) == nullptr && get("cpu.max") == "450000 100000" &&
             get("cpu.weight") == "450",
         "a core step up rewrites cpu.max and cpu.weight to the larger grant");
  expect(prodigyApplySharedCPUQuotaAt(fd, 3'500) == nullptr && get("cpu.max") == "350000 100000" && get("cpu.weight") == "350",
         "a core step down rewrites cpu.max and cpu.weight to the smaller grant");
  expect(prodigyApplySharedCPUQuotaAt(fd, 0) != nullptr && get("cpu.max") == "350000 100000" && get("cpu.weight") == "350",
         "a zero budget is refused and keeps the prior grant");
  expect(prodigyApplySharedCPUQuotaAt(-1, 3'000) != nullptr, "a missing slice is refused");

  std::filesystem::remove(root / "cpu.weight");
  expect(prodigyApplySharedCPUQuotaAt(fd, 3'000) != nullptr && !std::filesystem::exists(root / "cpu.weight"),
         "a slice without cpu.weight fails closed");

  std::filesystem::remove(root / "cpu.max");
  set("cpu.weight", "350");
  expect(prodigyApplySharedCPUQuotaAt(fd, 3'000) != nullptr && !std::filesystem::exists(root / "cpu.max") &&
             get("cpu.weight") == "350",
         "a slice without cpu.max fails closed before the weight moves");

  // cpu.pressure parsing for runtime.container.cpu_util_pct.
  uint64_t total = 0;
  expect(prodigyParseCpuPressureSomeTotalUsec("some avg10=1.00 avg60=0.50 avg300=0.10 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=7\n", total) &&
             total == 123'456,
         "the some total is read from cpu.pressure");
  expect(!prodigyParseCpuPressureSomeTotalUsec("full avg10=0.00 avg60=0.00 avg300=0.00 total=7\n", total) &&
             !prodigyParseCpuPressureSomeTotalUsec("some avg10=0.00 total=x\n", total),
         "a cpu.pressure without a numeric some total is refused");
  expect(prodigyContainerCpuDemandPct(500'000, 0, 1'000'000.0, 1.0) == 50 &&
             prodigyContainerCpuDemandPct(500'000, 400'000, 1'000'000.0, 1.0) == 90 &&
             prodigyContainerCpuDemandPct(1'500'000, 1'000'000, 1'000'000.0, 3.0) == 100 &&
             prodigyContainerCpuDemandPct(1'000'000, 0, 1'000'000.0, 3.0) == 33,
         "waiting adds its share of wall time to usage against the grant, capped at 100");

  // containers.slice arrangement over a plain-file fixture: a member child's
  // cpuset.cpus is cleared, the slice and each child partition are written
  // root and read back.
  const std::filesystem::path containers = root / "containers.slice";
  std::filesystem::create_directories(containers / "shared.slice");
  std::filesystem::create_directories(containers / "dedicated.slice");
  std::filesystem::create_directories(containers / "empty.slice");
  auto put = [&](const std::filesystem::path& path, const char *value) { std::ofstream(path) << value << '\n'; };
  auto take = [&](const std::filesystem::path& path) {
    std::ifstream file(path);
    std::string value;
    std::getline(file, value);
    return value;
  };
  put(containers / "cpuset.cpus.partition", "isolated");
  put(containers / "shared.slice/cpuset.cpus.partition", "member");
  put(containers / "shared.slice/cpuset.cpus", "2-7");
  put(containers / "dedicated.slice/cpuset.cpus.partition", "root invalid (Root partition is not allowed with isolated parent)");
  put(containers / "dedicated.slice/cpuset.cpus", "6-7");
  put(containers / "empty.slice/cpuset.cpus.partition", "member");
  put(containers / "empty.slice/cpuset.cpus", "");
  const int containersFD = open(containers.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  std::string failure, childFailures;
  expect(prodigyArrangeContainerCPUPartitions(containersFD, failure, childFailures) && failure.empty() && childFailures.empty(),
         "the arrangement succeeds over the fixture");
  expect(take(containers / "cpuset.cpus.partition") == "root", "containers.slice becomes a root partition, not isolated");
  expect(take(containers / "shared.slice/cpuset.cpus").empty(), "a shared slice from an older Neuron stops listing the container set");
  expect(take(containers / "dedicated.slice/cpuset.cpus.partition") == "root" && take(containers / "dedicated.slice/cpuset.cpus") == "6-7",
         "a dedicated slice's partition is rewritten for revalidation and keeps its cores");
  std::string observed;
  expect(prodigyRequireRootPartitionAt(containersFD, observed) == nullptr && observed == "root", "a root read-back is valid");
  std::filesystem::remove(containers / "cpuset.cpus.partition");
  expect(!prodigyArrangeContainerCPUPartitions(containersFD, failure, childFailures) && !failure.empty(),
         "a containers.slice that cannot take a root partition fails the arrangement");
  if (containersFD >= 0) close(containersFD);

  // A dedicated partition must hold exactly its requested cores.
  std::vector<uint16_t> listed;
  expect(prodigyParseCPUListText("3-4,6", listed) && listed == std::vector<uint16_t>({3, 4, 6}) &&
             prodigyParseCPUListText("", listed) && listed.empty() && !prodigyParseCPUListText("4-3", listed) &&
             !prodigyParseCPUListText("2,x", listed) && !prodigyParseCPUListText("1-", listed),
         "Linux CPU lists parse, and malformed ones are refused");
  const std::filesystem::path dedicated = root / "dedicated-cores.slice";
  std::filesystem::create_directories(dedicated);
  put(dedicated / "cpuset.cpus.partition", "member");
  const int dedicatedFD = open(dedicated.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  put(dedicated / "cpuset.cpus.exclusive.effective", "3-4");
  expect(prodigyRequireDedicatedCoresAt(dedicatedFD, 3, 2, observed) == nullptr, "a valid partition holding every requested core passes");
  put(dedicated / "cpuset.cpus.exclusive.effective", "4");
  expect(prodigyRequireDedicatedCoresAt(dedicatedFD, 3, 2, observed) != nullptr && observed.find("4") != std::string::npos,
         "a valid partition that lost a core to a sibling is refused");
  put(dedicated / "cpuset.cpus.exclusive.effective", "3-5");
  expect(prodigyRequireDedicatedCoresAt(dedicatedFD, 3, 2, observed) != nullptr, "a partition holding other cores is refused");
  // A dedicated-core move re-pins only thread IDs read strictly from the
  // container's own cgroup.threads: one decimal ID above 1 per line.
  auto threadIDs = [&](const char *text, std::vector<pid_t>& tids) {
    std::ofstream(dedicated / "cgroup.threads", std::ios::trunc) << text;
    const int threadsFD = open(dedicated.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    std::string threadFailure;
    const bool parsed = prodigyReadCgroupThreadIDsAt(threadsFD, tids, threadFailure);
    if (threadsFD >= 0) close(threadsFD);
    return parsed;
  };
  std::vector<pid_t> tids;
  expect(threadIDs("42\n2147483647\n2\n", tids) && tids == std::vector<pid_t>({42, 2147483647, 2}) && threadIDs("", tids) && tids.empty(),
         "cgroup.threads lists parse");
  for (const char *malformed : {"0\n", "1\n", "-5\n", "12a\n", "12", " 12\n", "12 \n", "\n", "2147483648\n", "99999999999999999999\n", "7\n\n"})
  {
    expect(!threadIDs(malformed, tids), "a cgroup.threads list with tid 0, 1, a sign, junk, no newline or an overflow is refused");
  }
  const int threadsFD = open(dedicated.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  std::vector<ProdigyPinnedThread> stillPinned = {{40, 3}, {41, 4}, {43, 3}};
  std::ofstream(dedicated / "cgroup.threads", std::ios::trunc) << "43\n40\n";
  expect(prodigyKeepThreadsStillInCgroupAt(threadsFD, stillPinned, failure) && stillPinned.size() == 2 && stillPinned[0].tid == 40 &&
             stillPinned[1].tid == 43,
         "a pinned thread no longer in the cgroup is not re-pinned");
  if (threadsFD >= 0) close(threadsFD);

  // A container left frozen by an interrupted move is thawed.
  bool thawed = false;
  put(dedicated / "cgroup.freeze", "1");
  expect(prodigyThawCgroupAt(dedicatedFD, thawed) == nullptr && thawed && take(dedicated / "cgroup.freeze") == "0", "a frozen cgroup is thawed");
  expect(prodigyThawCgroupAt(dedicatedFD, thawed) == nullptr && !thawed, "a thawed cgroup is left alone");
  expect(prodigyThawCgroupAt(-1, thawed) != nullptr, "a missing cgroup is reported");
  if (dedicatedFD >= 0) close(dedicatedFD);

  if (fd >= 0) close(fd);
  std::filesystem::remove_all(root);
  if (failures == 0) std::puts("PASS: shared CPU ceiling and floor rewrite, readback and refusal");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
