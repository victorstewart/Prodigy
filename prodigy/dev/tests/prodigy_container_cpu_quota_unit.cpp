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

  if (fd >= 0) close(fd);
  std::filesystem::remove_all(root);
  if (failures == 0) std::puts("PASS: shared CPU ceiling and floor rewrite, readback and refusal");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
