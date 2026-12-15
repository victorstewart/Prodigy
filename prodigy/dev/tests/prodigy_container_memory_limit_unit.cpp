#include <prodigy/neuron/container.memory.limit.h>
#include <prodigy/dev/tests/test_scratch.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

int main()
{
  auto directory = prodigyTestScratchTemplate("prodigy-memory-limit.XXXXXX");
  if (mkdtemp(directory.data()) == nullptr) return EXIT_FAILURE;

  const std::filesystem::path root(directory);
  const int fd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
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

  expect(prodigyContainerMemoryCurrentMiB("0") == 0 &&
             prodigyContainerMemoryCurrentMiB("503316480\n") == 480 &&
             prodigyContainerMemoryCurrentMiB("503316481") == 481 &&
             prodigyContainerMemoryCurrentMiB("18446744073709551615") == (uint64_t(1) << 44),
         "resize rollback rounds charged bytes up without overflow");
  expect(prodigyContainerMemoryCurrentMiB("") == UINT64_MAX &&
             prodigyContainerMemoryCurrentMiB("0x") == UINT64_MAX &&
             prodigyContainerMemoryCurrentMiB("18446744073709551616") == UINT64_MAX,
         "resize rollback rejects missing or malformed charges");

  set("memory.low", "268435456");
  set("memory.high", "268435456");
  set("memory.max", "268435456");
  set("memory.current", "201326592");
  set("memory.stat", "anon 201326592\nfile 0\ninactive_file 0\nactive_file 0");

  expect(fd >= 0 && prodigyApplyContainerMemoryLimitAt(fd, 512) == nullptr &&
             get("memory.low") == "536870912" && get("memory.high") == "536870912" &&
             get("memory.max") == "536870912",
         "growth updates the hard memory limit and reads it back");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "536870912",
         "shrink below current usage keeps the prior hard limit");

  // 480 MiB charged, 400 MiB of it inactive page cache: the 80 MiB working set
  // fits under 256 MiB, so the shrink proceeds and the kernel reclaims cache.
  set("memory.current", "503316480");
  set("memory.stat", "anon 83886080\nfile 419430400\ninactive_file 419430400\nactive_file 0");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 256) == nullptr && get("memory.max") == "268435456" &&
             get("memory.high") == "268435456" && get("memory.low") == "268435456",
         "shrink judges the working set, not reclaimable page cache");
  // Hot (active) file pages stay in the working set and still refuse it.
  set("memory.stat", "anon 83886080\nfile 419430400\ninactive_file 0\nactive_file 419430400");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "268435456",
         "shrink below the active working set keeps the prior hard limit");
  std::filesystem::remove(root / "memory.stat");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "268435456",
         "shrink fails closed without memory.stat");
  set("memory.current", "201326592");
  set("memory.stat", "anon 201326592\nfile 0\ninactive_file 0\nactive_file 0");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 512) == nullptr && get("memory.max") == "536870912",
         "growth restores the fixture limit");

  std::filesystem::remove(root / "memory.max");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 768) != nullptr &&
             !std::filesystem::exists(root / "memory.max") &&
             get("memory.low") == "536870912" && get("memory.high") == "536870912",
         "growth fails if the hard limit cannot be read");

  set("memory.max", "536870912");
  auto changeThenLoseReadback = [&](const char *name, const std::string& value) {
    set(name, value.c_str());
    return std::string_view(name) != "memory.max" || value == "536870912";
  };
  const char *failure = prodigyApplyContainerMemoryLimit(768, get, changeThenLoseReadback);
  expect(failure != nullptr && std::string_view(failure) == "could not apply and verify the container memory limits" &&
             get("memory.max") == "536870912" && get("memory.high") == "536870912" && get("memory.low") == "536870912",
         "failed hard-limit verification restores all prior controls after the write took effect");

  auto refuseHardLimitRollback = [&](const char *name, const std::string& value) {
    if (std::string_view(name) != "memory.max" || value != "536870912") set(name, value.c_str());
    return std::string_view(name) != "memory.max";
  };
  failure = prodigyApplyContainerMemoryLimit(768, get, refuseHardLimitRollback);
  expect(failure != nullptr && std::string_view(failure) == "could not restore and verify the original container memory limits" &&
             get("memory.high") == "536870912" && get("memory.low") == "536870912",
         "failed hard-limit restoration still restores both soft controls and reports the remaining failure");

  // The background child's limits are its share of the container: memory.max
  // at the share, memory.high at seven eighths of it, both read back.
  set("memory.high", "max");
  set("memory.max", "max");
  expect(prodigyApplyBackgroundChildMemoryLimitAt(fd, 128) == nullptr &&
             get("memory.max") == "134217728" && get("memory.high") == "117440512",
         "background child limits are the share and seven eighths of it");
  expect(prodigyApplyBackgroundChildMemoryLimitAt(fd, 96) == nullptr &&
             get("memory.max") == "100663296" && get("memory.high") == "88080384",
         "background child limits are rewritten when the container's memory changes");
  expect(prodigyApplyBackgroundChildMemoryLimitAt(-1, 96) != nullptr &&
             prodigyApplyBackgroundChildMemoryLimitAt(fd, 0) != nullptr,
         "background child limits fail closed without the cgroup or a share");
  std::filesystem::remove(root / "memory.max");
  expect(prodigyApplyBackgroundChildMemoryLimitAt(fd, 128) != nullptr,
         "background child limits fail closed when memory.max cannot be read back");

  expect(get("memory.high") == "88080384",
         "a missing child hard limit leaves the prior soft limit intact");

  uint64_t kills = 0;
  expect(prodigyCgroupOOMKills("low 0\nhigh 3\nmax 2\noom 1\noom_kill 1\noom_group_kill 0", kills) && kills == 1,
         "background child oom_kill count is read from memory.events, not oom_group_kill");

  // The scaler's sample window, at the 5 s cadence. The steady container is at
  // 40%; while the background child runs, copy-on-write growth reads 90%.
  // Against an 80% growth threshold the decision is the window's peak.
  constexpr uint64_t second = 1'000'000'000ULL;
  struct Run {
    uint64_t peak = 0;
    uint32_t reports = 0;
    uint32_t admittedPopulated = 0;
  };
  auto window = [&](uint64_t populatedFromS, uint64_t populatedForS, uint64_t spanS) {
    Run run;
    uint64_t since = 0;
    bool reported = false;
    for (uint64_t t = 5; t <= spanS; t += 5)
    {
      const bool populated = t >= populatedFromS && t < populatedFromS + populatedForS;
      bool report = false;
      const bool admitted = prodigyBackgroundChildAdmitsMemorySample(populated, t * second, since, reported, report);
      run.reports += report ? 1 : 0;
      if (admitted)
      {
        run.peak = std::max<uint64_t>(run.peak, populated ? 90 : 40);
        run.admittedPopulated += populated ? 1 : 0;
      }
    }
    return run;
  };
  const Run quiet = window(0, 0, 600);
  const Run shortRun = window(100, 120, 600);
  expect(quiet.peak == 40 && shortRun.peak == quiet.peak && shortRun.reports == 0 &&
             shortRun.admittedPopulated == 0,
         "a populated run shorter than one scaler window leaves the scaling decision unchanged");
  const Run longRun = window(100, 400, 600);
  expect(longRun.peak == 90 && longRun.reports == 1 && longRun.admittedPopulated == (400 - 300) / 5,
         "past one scaler window sampling resumes and the report fires once");
  const Run twoRuns = [&] {
    Run run;
    uint64_t since = 0;
    bool reported = false;
    for (uint64_t t = 5; t <= 1'200; t += 5)
    {
      const bool populated = (t >= 10 && t < 400) || (t >= 500 && t < 900);
      bool report = false;
      (void)prodigyBackgroundChildAdmitsMemorySample(populated, t * second, since, reported, report);
      run.reports += report ? 1 : 0;
    }
    return run;
  }();
  expect(twoRuns.reports == 2, "each populated run past one window reports once");

  if (fd >= 0) close(fd);
  std::filesystem::remove_all(root);
  if (failures == 0) std::puts("PASS: container memory limit growth, working-set shrink refusal and missing control");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
