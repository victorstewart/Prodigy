#include <prodigy/machine.hardware.h>
#include <services/debug.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/types.h>
#include <prodigy/neuron/container.storage.layout.h>

#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <utility>
#include <prodigy/dev/tests/test_scratch.h>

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
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  String text = {};
  text.assign(haystack);
  return std::strstr(text.c_str(), needle) != nullptr;
}

static bool stringContains(const String& haystack, const String& needle)
{
  String ownedNeedle = {};
  ownedNeedle.assign(needle);
  return stringContains(haystack, ownedNeedle.c_str());
}

class ScopedEnvironmentValue {
  String name = {};
  String value = {};
  bool wasSet = false;

public:
  ScopedEnvironmentValue(const char *environmentName, const char *replacement)
  {
    name.assign(environmentName);
    if (const char *existing = std::getenv(environmentName); existing != nullptr)
    {
      wasSet = true;
      value.assign(existing);
    }
    ::setenv(environmentName, replacement, 1);
  }

  ~ScopedEnvironmentValue()
  {
    if (wasSet) ::setenv(name.c_str(), value.c_str(), 1);
    else ::unsetenv(name.c_str());
  }
};

// Ookla CLI stand-in. It answers --version like the official tool and prints
// one recorded JSON result (latency 5 ms, download 498 Mbps, upload 512 Mbps).
static constexpr const char *fakeSpeedtestResultJSON =
    "{\"type\":\"result\",\"ping\":{\"jitter\":0.127,\"latency\":4.788},\"download\":{\"bandwidth\":62286607,\"bytes\":906883468,\"elapsed\":15004},"
    "\"upload\":{\"bandwidth\":63986117,\"bytes\":406138155,\"elapsed\":6302},\"interface\":{\"internalIp\":\"192.0.2.10\",\"name\":\"eth0\"},"
    "\"server\":{\"id\":56485,\"name\":\"Frontier\",\"location\":\"Secaucus, NJ\"}}";

static bool writeFakeSpeedtest(String& directory, String& toolPath, const char *body)
{
  std::string patternTemplate = prodigyTestScratchTemplate("prodigy-inetbench-XXXXXX");
  char *pattern = patternTemplate.data();
  if (::mkdtemp(pattern) == nullptr)
  {
    return false;
  }
  directory.assign(pattern);
  toolPath.assign(directory);
  toolPath.append("/speedtest"_ctv);

  FILE *file = std::fopen(toolPath.c_str(), "w");
  if (file == nullptr)
  {
    return false;
  }
  std::fprintf(file, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Speedtest by Ookla 1.2.0.84 (prodigy unit)'; exit 0; fi\n%s\n", body);
  std::fclose(file);
  return ::chmod(toolPath.c_str(), 0700) == 0;
}

static void removeFakeSpeedtest(String& directory, String& toolPath)
{
  if (toolPath.size() > 0) (void)::unlink(toolPath.c_str());
  if (directory.size() > 0) (void)::rmdir(directory.c_str());
}

static void testInternetBenchmarkPolicyEnvironment(TestSuite& suite)
{
  auto load = [](std::initializer_list<std::pair<const char *, const char *>> values) {
    ProdigyInternetBenchmarkPolicy policy = {};
    prodigyLoadInternetBenchmarkPolicy(policy, [&](const char *name) -> const char * {
      for (const auto& [key, value] : values)
      {
        if (std::strcmp(key, name) == 0) return value;
      }
      return nullptr;
    });
    return policy;
  };

  ProdigyInternetBenchmarkPolicy policy = load({});
  suite.expect(policy.enabled, "internet_benchmark_policy_enabled_by_default_in_production");
  suite.expect(policy.refreshIntervalMs >= 60LL * 60LL * 1000LL, "internet_benchmark_policy_refresh_is_hours_apart");
  suite.expect(policy.refreshJitterMs > 0, "internet_benchmark_policy_refresh_has_jitter");
  suite.expect(policy.maxBytes > 0 && policy.timeoutSeconds > 0, "internet_benchmark_policy_has_byte_and_duration_caps");
  suite.expect(policy.serverID.size() == 0 && policy.host.size() == 0, "internet_benchmark_policy_default_endpoint_is_cli_selection");

  suite.expect(load({{"PRODIGY_INTERNET_BENCHMARK", "0"}}).enabled == false, "internet_benchmark_policy_env_disables");
  suite.expect(load({{"PRODIGY_DEV_MODE", "1"}}).enabled == false, "internet_benchmark_policy_dev_mode_disables");
  suite.expect(load({{"PRODIGY_DEV_MODE", "1"}, {"PRODIGY_INTERNET_BENCHMARK", "1"}}).enabled, "internet_benchmark_policy_env_forces_enable");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_SERVER_ID", "56485"}, {"PRODIGY_INTERNET_BENCHMARK_HOST", "speed.example.net:8080"}});
  suite.expect(policy.serverID == "56485"_ctv, "internet_benchmark_policy_env_server_id");
  suite.expect(policy.host == "speed.example.net:8080"_ctv, "internet_benchmark_policy_env_host");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_SERVER_ID", "56485; reboot"}, {"PRODIGY_INTERNET_BENCHMARK_HOST", "x' && rm -rf /"}});
  suite.expect(policy.serverID.size() == 0 && policy.host.size() == 0, "internet_benchmark_policy_env_rejects_unsafe_endpoint");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_INTERVAL_SECONDS", "60"}, {"PRODIGY_INTERNET_BENCHMARK_MAX_BYTES", "12"}});
  suite.expect(policy.refreshIntervalMs == ProdigyInternetBenchmarkPolicy {}.refreshIntervalMs, "internet_benchmark_policy_env_rejects_sub_hour_interval");
  suite.expect(policy.maxBytes == ProdigyInternetBenchmarkPolicy {}.maxBytes, "internet_benchmark_policy_env_rejects_tiny_byte_cap");

  ProdigyInternetBenchmarkPolicy endpoint = {};
  endpoint.serverID.assign("56485");
  String command = {};
  prodigyAppendInternetBenchmarkCommand(command, "/opt/prodigy/tools/speedtest"_ctv, endpoint);
  suite.expect(stringContains(command, "--server-id=56485"), "internet_benchmark_command_pins_configured_server");
  suite.expect(stringContains(command, "--format=json"), "internet_benchmark_command_requests_json");
}

static void testInternetBenchmarkSchedule(TestSuite& suite)
{
  ProdigyInternetBenchmarkSchedule schedule = {};
  schedule.seedJitter(7);
  const ProdigyInternetBenchmarkPolicy& policy = schedule.policy;
  const int64_t joinMs = 1'000'000;

  suite.expect(schedule.poll(joinMs, false) == ProdigyInternetBenchmarkDecision::idle, "internet_benchmark_schedule_idle_before_join");
  schedule.noteJoined(joinMs);
  suite.expect(schedule.armed && schedule.nextDueMs == joinMs + policy.joinDelayMs, "internet_benchmark_schedule_join_arms_first_measurement");
  suite.expect(schedule.wakeDelayMs(joinMs) == policy.joinDelayMs, "internet_benchmark_schedule_join_wakes_after_settle_delay");
  suite.expect(schedule.poll(joinMs, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_waits_for_join_delay");

  int64_t nowMs = schedule.nextDueMs;
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_schedule_starts_at_join");
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_one_run_at_a_time");
  schedule.noteJoined(nowMs);
  suite.expect(schedule.inFlight, "internet_benchmark_schedule_rejoin_does_not_disturb_run");

  const int64_t finishMs = nowMs + 30'000;
  schedule.noteFinished(finishMs, ProdigyInternetBenchmarkOutcome::measured);
  suite.expect(schedule.runs == 1, "internet_benchmark_schedule_counts_run");
  suite.expect(schedule.nextDueMs >= finishMs + policy.refreshIntervalMs &&
                   schedule.nextDueMs < finishMs + policy.refreshIntervalMs + policy.refreshJitterMs,
               "internet_benchmark_schedule_refresh_hours_apart_with_jitter");
  suite.expect(schedule.poll(finishMs + 60'000, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_no_refresh_before_due");

  // Refresh happens.
  nowMs = schedule.nextDueMs;
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_schedule_refresh_starts_when_due");
  schedule.noteFinished(nowMs + 1'000, ProdigyInternetBenchmarkOutcome::measured);
  suite.expect(schedule.runs == 2, "internet_benchmark_schedule_refresh_counts_run");

  // Jitter differs between cycles and machines.
  ProdigyInternetBenchmarkSchedule other = {};
  other.seedJitter(8);
  suite.expect(other.nextJitterMs() != schedule.nextJitterMs(), "internet_benchmark_schedule_jitter_differs_by_seed");

  // Rate limit: a failure retry or a fresh join never starts a run closer than minimumSpacingMs.
  ProdigyInternetBenchmarkSchedule limited = {};
  limited.policy.failureRetryMs = 1'000;
  limited.policy.joinDelayMs = 0;
  limited.noteJoined(0);
  suite.expect(limited.poll(0, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_rate_limit_first_run_starts");
  limited.noteFinished(5'000, ProdigyInternetBenchmarkOutcome::failed);
  suite.expect(limited.nextDueMs == limited.policy.minimumSpacingMs, "internet_benchmark_rate_limit_failure_retry_respects_spacing");
  suite.expect(limited.poll(limited.policy.minimumSpacingMs - 1, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_rate_limit_blocks_early_retry");
  suite.expect(limited.poll(limited.policy.minimumSpacingMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_rate_limit_allows_retry_after_spacing");

  // Busy: postpone, then skip the cycle after the postponement budget.
  ProdigyInternetBenchmarkSchedule busy = {};
  busy.policy.joinDelayMs = 0;
  busy.noteJoined(0);
  int64_t busyNow = 0;
  for (uint32_t i = 0; i < busy.policy.maxBusyPostponements; ++i)
  {
    suite.expect(busy.poll(busyNow, true) == ProdigyInternetBenchmarkDecision::postponeBusy, "internet_benchmark_busy_link_postpones");
    suite.expect(busy.nextDueMs == busyNow + busy.policy.busyPostponeMs, "internet_benchmark_busy_postpone_delay");
    busyNow = busy.nextDueMs;
  }
  suite.expect(busy.poll(busyNow, true) == ProdigyInternetBenchmarkDecision::skipBusy, "internet_benchmark_busy_link_skips_cycle");
  suite.expect(busy.nextDueMs >= busyNow + busy.policy.refreshIntervalMs, "internet_benchmark_busy_skip_waits_full_interval");
  suite.expect(busy.runs == 0, "internet_benchmark_busy_never_counts_as_run");

  // A worker that found the link busy sent nothing: postpone without counting a run.
  ProdigyInternetBenchmarkSchedule workerBusy = {};
  workerBusy.policy.joinDelayMs = 0;
  workerBusy.noteJoined(0);
  (void)workerBusy.poll(0, false);
  suite.expect(workerBusy.noteFinished(2'000, ProdigyInternetBenchmarkOutcome::busy) == ProdigyInternetBenchmarkDecision::postponeBusy &&
                   workerBusy.runs == 0 && workerBusy.inFlight == false,
               "internet_benchmark_worker_busy_postpones_without_run");

  ProdigyInternetBenchmarkSchedule disabled = {};
  disabled.policy.enabled = false;
  disabled.noteJoined(0);
  suite.expect(disabled.poll(1LL << 40, false) == ProdigyInternetBenchmarkDecision::idle && disabled.wakeDelayMs(0) == -1,
               "internet_benchmark_disabled_never_runs");
}

static void testInternetBenchmarkMeasurement(TestSuite& suite)
{
  const String procNetDev =
      "Inter-|   Receive                                                |  Transmit\n"
      " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
      "    lo: 5000 10 0 0 0 0 0 0 5000 10 0 0 0 0 0 0\n"
      "  eth0: 1000 10 0 0 0 0 0 0 200 3 0 0 0 0 0 0\n"
      "  eth1: 30 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n"_ctv;
  uint64_t bytes = 0;
  Vector<String> eth0Only = {};
  eth0Only.push_back("eth0"_ctv);
  suite.expect(prodigyParseProcNetDevBytes(procNetDev, eth0Only, bytes) && bytes == 1200, "internet_benchmark_proc_net_dev_selected_interface");
  suite.expect(prodigyParseProcNetDevBytes(procNetDev, {}, bytes) && bytes == 1237, "internet_benchmark_proc_net_dev_all_but_loopback");
  suite.expect(prodigyNetworkRateMbps(250'000'000, 1'000) == 2000, "internet_benchmark_rate_mbps");

  // Duration cap.
  {
    String output = {};
    String failure = {};
    const int64_t startNs = prodigyMonotonicNs();
    const bool ok = prodigyRunBoundedLocalCommandCaptureStdout("sleep 5"_ctv, 300, UINT64_MAX, {}, output, failure);
    const int64_t elapsedMs = (prodigyMonotonicNs() - startNs) / 1'000'000LL;
    suite.expect(ok == false && stringContains(failure, "duration cap"), "internet_benchmark_bounded_runner_enforces_duration_cap");
    suite.expect(elapsedMs < 2'000, "internet_benchmark_bounded_runner_kills_promptly_on_duration_cap");
  }

  // Byte cap: the counters climb past the budget while the command runs.
  {
    uint64_t counter = 0;
    ProdigyNetworkByteSampler climbing = [&](uint64_t& value) -> bool {
      value = counter;
      counter += 64ULL * 1024ULL * 1024ULL;
      return true;
    };
    String output = {};
    String failure = {};
    const int64_t startNs = prodigyMonotonicNs();
    const bool ok = prodigyRunBoundedLocalCommandCaptureStdout("sleep 5"_ctv, 10'000, 128ULL * 1024ULL * 1024ULL, climbing, output, failure);
    const int64_t elapsedMs = (prodigyMonotonicNs() - startNs) / 1'000'000LL;
    suite.expect(ok == false && stringContains(failure, "byte cap"), "internet_benchmark_bounded_runner_enforces_byte_cap");
    suite.expect(elapsedMs < 3'000, "internet_benchmark_bounded_runner_kills_promptly_on_byte_cap");
  }

  String directory = {};
  String toolPath = {};
  String body = {};
  body.assign("cat <<'JSON'\n"_ctv);
  body.append(fakeSpeedtestResultJSON, std::strlen(fakeSpeedtestResultJSON));
  body.append("\nJSON"_ctv);
  suite.expect(writeFakeSpeedtest(directory, toolPath, body.c_str()), "internet_benchmark_fake_speedtest_written");

  ProdigyInternetBenchmarkPolicy policy = {};
  policy.toolPathOverride = toolPath;
  policy.timeoutSeconds = 10;
  policy.busySampleMs = 0;

  MachineInternetBenchmarkProfile benchmark = {};
  suite.expect(prodigyMeasureInternetBenchmark(benchmark, policy, {}), "internet_benchmark_measure_succeeds");
  suite.expect(benchmark.attempted && benchmark.failure.size() == 0, "internet_benchmark_measure_records_attempt");
  suite.expect(benchmark.latencyMs == 5 && benchmark.downloadMbps == 498 && benchmark.uploadMbps == 512, "internet_benchmark_measure_produces_values");
  suite.expect(prodigyMachineInternetBenchmarkMeasured(benchmark), "internet_benchmark_measure_is_known");

  prodigySanitizeInternetBenchmarkForPublication(benchmark);
  suite.expect(benchmark.captures.empty() && benchmark.sourceAddress.isNull(), "internet_benchmark_publication_drops_captures_and_source");
  suite.expect(benchmark.downloadMbps == 498, "internet_benchmark_publication_keeps_values");

  // Busy link: the worker declines before any speedtest bytes.
  uint64_t traffic = 0;
  ProdigyNetworkByteSampler busyLink = [&](uint64_t& value) -> bool {
    value = traffic;
    traffic += 1'000'000'000ULL;
    return true;
  };
  ProdigyInternetBenchmarkPolicy busyPolicy = policy;
  busyPolicy.busySampleMs = 10;
  MachineInternetBenchmarkProfile busyBenchmark = {};
  suite.expect(prodigyRunInternetBenchmarkWorker(busyBenchmark, busyPolicy, busyLink, [](uint32_t ms) { ::usleep(ms * 1000); }) == ProdigyInternetBenchmarkOutcome::busy &&
                   busyBenchmark.attempted == false,
               "internet_benchmark_worker_declines_busy_link");

  ProdigyNetworkByteSampler idleLink = [](uint64_t& value) -> bool {
    value = 42;
    return true;
  };
  MachineInternetBenchmarkProfile idleBenchmark = {};
  suite.expect(prodigyRunInternetBenchmarkWorker(idleBenchmark, busyPolicy, idleLink, [](uint32_t ms) { ::usleep(ms * 1000); }) == ProdigyInternetBenchmarkOutcome::measured &&
                   idleBenchmark.downloadMbps == 498,
               "internet_benchmark_worker_measures_idle_link");
  removeFakeSpeedtest(directory, toolPath);

  // Failure is unknown, not zero.
  suite.expect(writeFakeSpeedtest(directory, toolPath, "echo 'network unreachable' >&2; exit 2"), "internet_benchmark_failing_speedtest_written");
  policy.toolPathOverride = toolPath;
  MachineInternetBenchmarkProfile failed = {};
  suite.expect(prodigyMeasureInternetBenchmark(failed, policy, {}) == false, "internet_benchmark_failed_measure_reports_failure");
  suite.expect(failed.attempted && failed.failure.size() > 0, "internet_benchmark_failed_measure_records_reason");
  suite.expect(prodigyMachineInternetBenchmarkMeasured(failed) == false, "internet_benchmark_failed_measure_is_unknown");
  removeFakeSpeedtest(directory, toolPath);

  policy.toolPathOverride.assign("/nonexistent/prodigy/speedtest");
  MachineInternetBenchmarkProfile missing = {};
  suite.expect(prodigyMeasureInternetBenchmark(missing, policy, {}) == false && missing.failure == "official speedtest unavailable"_ctv &&
                   prodigyMachineInternetBenchmarkMeasured(missing) == false,
               "internet_benchmark_missing_tool_is_unknown");
}

static MachineHardwareProfile internetBenchmarkTestHardware(void)
{
  MachineHardwareProfile hardware = {};
  hardware.inventoryComplete = true;
  hardware.collectedAtMs = 1234;
  hardware.cpu.logicalCores = 8;
  hardware.memory.totalMB = 16'384;
  MachineDiskHardwareProfile disk = {};
  disk.sizeMB = 512'000;
  hardware.disks.push_back(disk);
  MachineNicHardwareProfile nic = {};
  nic.name = "eth0"_ctv;
  nic.up = true;
  MachineNicSubnetHardwareProfile subnet = {};
  subnet.address = IPAddress("192.0.2.10", false);
  subnet.internetReachable = true;
  nic.subnets.push_back(subnet);
  hardware.network.nics.push_back(nic);
  return hardware;
}

// A plain-file copy of /sys/kernel/mm/transparent_hugepage in the state a
// stock kernel boots with: anonymous THP always, one mTHP size inheriting and
// one forced on, which a top-level never alone would leave enabled.
class TransparentHugepageFixture {
public:
  std::string root;

  bool create(void)
  {
    const char *base = std::getenv("TMPDIR");
    std::string pattern = std::string(base && base[0] ? base : "/tmp") + "/prodigy-thp-XXXXXX";
    if (::mkdtemp(pattern.data()) == nullptr) return false;
    root = pattern;
    std::error_code error;
    std::filesystem::create_directory(root + "/hugepages-64kB", error);
    std::filesystem::create_directory(root + "/hugepages-2048kB", error);
    return write("enabled", "[always] madvise never\n") &&
           write("defrag", "always defer defer+madvise [madvise] never\n") &&
           write("shmem_enabled", "always within_size advise [never] deny force\n") &&
           write("hugepages-64kB/enabled", "always [inherit] madvise never\n") &&
           write("hugepages-64kB/shmem_enabled", "always inherit within_size advise [never]\n") &&
           write("hugepages-2048kB/enabled", "[always] inherit madvise never\n");
  }

  bool write(const char *name, const char *text)
  {
    FILE *file = std::fopen((root + "/" + name).c_str(), "w");
    if (file == nullptr) return false;
    const bool ok = std::fputs(text, file) >= 0;
    return std::fclose(file) == 0 && ok;
  }

  std::string read(const char *name) const
  {
    std::string text;
    if (FILE *file = std::fopen((root + "/" + name).c_str(), "r"))
    {
      char buffer[256] = {};
      const size_t got = std::fread(buffer, 1, sizeof(buffer), file);
      text.assign(buffer, got);
      std::fclose(file);
    }
    return text;
  }

  String path(void) const
  {
    String value = {};
    value.assign(root.c_str());
    return value;
  }

  ~TransparentHugepageFixture()
  {
    std::error_code error;
    if (root.empty() == false) std::filesystem::remove_all(root, error);
  }
};

static void testTransparentHugepagePolicy(TestSuite& suite)
{
  // As root this binary runs only in a private PID namespace (the linked test
  // guard), so the Neuron's ownership test must refuse it before any knob.
  if (::geteuid() == 0)
  {
    suite.expect(prodigyProcessInInitialKernelNamespaces() == false,
                 "transparent_hugepage_owner_refused_outside_initial_namespaces");
  }

  {
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_owned_fixture_created");
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(true, fixture.path(), capture);
    suite.expect(ok && capture.attempted && capture.succeeded && capture.failure.size() == 0,
                 "transparent_hugepage_owned_machine_disables_and_verifies");
    suite.expect(fixture.read("enabled") == "never" && fixture.read("defrag") == "never" &&
                 fixture.read("hugepages-64kB/enabled") == "never" && fixture.read("hugepages-2048kB/enabled") == "never",
                 "transparent_hugepage_owned_machine_writes_never_to_every_enabled_knob");
    // A knob that already reads never is verified, not rewritten.
    suite.expect(fixture.read("shmem_enabled") == "always within_size advise [never] deny force\n" &&
                 fixture.read("hugepages-64kB/shmem_enabled") == "always inherit within_size advise [never]\n",
                 "transparent_hugepage_owned_machine_leaves_never_knobs_untouched");
    suite.expect(stringContains(capture.output, "enabled=never\ndefrag=never\nshmem_enabled=never\n") &&
                 stringContains(capture.output, "hugepages-2048kB/enabled=never\n"),
                 "transparent_hugepage_owned_machine_reports_each_knob");

    // The result survives the strip that removes raw tool dumps from the
    // Brain transport and the cluster report, and prints in the report.
    MachineHardwareProfile hardware = {};
    MachineToolCapture dmidecode = {};
    dmidecode.tool.assign("dmidecode"_ctv);
    hardware.memory.captures.push_back(dmidecode);
    hardware.memory.captures.push_back(capture);
    prodigyStripMachineHardwareCapturesForBrainTransport(hardware);
    suite.expect(hardware.memory.captures.size() == 1 && hardware.memory.captures[0].tool == "transparent_hugepage"_ctv,
                 "transparent_hugepage_result_survives_report_strip");
    String report = {};
    prodigyStringifyMachineToolCaptures(hardware.memory.captures, report, 1);
    std::fprintf(stderr, "transparent hugepage report:\n%s", report.c_str());
    suite.expect(stringContains(report, "tool=transparent_hugepage phase=disable attempted=1 succeeded=1 exitCode=0"),
                 "transparent_hugepage_report_line");
  }

  {
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_unowned_fixture_created");
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(false, fixture.path(), capture);
    suite.expect(ok && capture.attempted == false && stringContains(capture.output, "skipped"),
                 "transparent_hugepage_unowned_machine_reports_skip");
    suite.expect(fixture.read("enabled") == "[always] madvise never\n" &&
                 fixture.read("defrag") == "always defer defer+madvise [madvise] never\n" &&
                 fixture.read("hugepages-2048kB/enabled") == "[always] inherit madvise never\n",
                 "transparent_hugepage_unowned_machine_writes_nothing");
  }

  {
    // RLIMIT_FSIZE binds root too, so every knob write fails with EFBIG.
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_failure_fixture_created");
    struct rlimit previous = {};
    ::getrlimit(RLIMIT_FSIZE, &previous);
    struct rlimit zero = previous;
    zero.rlim_cur = 0;
    auto previousHandler = std::signal(SIGXFSZ, SIG_IGN);
    const bool limited = ::setrlimit(RLIMIT_FSIZE, &zero) == 0;
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(true, fixture.path(), capture);
    ::setrlimit(RLIMIT_FSIZE, &previous);
    std::signal(SIGXFSZ, previousHandler);
    suite.expect(limited && ok == false && capture.attempted && capture.succeeded == false && capture.exitCode == 1 &&
                 stringContains(capture.failure, "enabled write failed") && stringContains(capture.failure, "was always"),
                 "transparent_hugepage_write_failure_is_reported");
    String report = {};
    Vector<MachineToolCapture> captures = {};
    captures.push_back(capture);
    prodigyStringifyMachineToolCaptures(captures, report, 1);
    std::fprintf(stderr, "transparent hugepage failure report:\n%s", report.c_str());
  }

  {
    MachineToolCapture capture = {};
    String absent = {};
    absent.assign("/nonexistent/prodigy-thp-absent"_ctv);
    suite.expect(prodigyConfigureTransparentHugepages(true, absent, capture) && capture.succeeded &&
                 stringContains(capture.output, "no transparent hugepage support"),
                 "transparent_hugepage_kernel_without_thp_is_already_disabled");
  }
}

static void testInternetBenchmarkMachineRecord(TestSuite& suite)
{
  MachineHardwareProfile unmeasured = internetBenchmarkTestHardware();
  Machine machine = {};
  prodigyApplyHardwareProfileToMachine(machine, unmeasured);
  suite.expect(machine.memoryMB_available == int32_t(machine.ownedMemoryMB), "internet_benchmark_record_initial_capacity");

  // A container holds resources on the machine.
  machine.memoryMB_available -= 4096;
  machine.storageMB_available -= 1024;
  const int32_t heldMemory = machine.memoryMB_available;
  const int32_t heldStorage = machine.storageMB_available;

  MachineHardwareProfile measured = unmeasured;
  measured.network.internet.attempted = true;
  measured.network.internet.latencyMs = 12;
  measured.network.internet.downloadMbps = 940;
  measured.network.internet.uploadMbps = 880;
  suite.expect(prodigyMachineHardwareDiffersOnlyInInternetBenchmark(machine.hardware, measured), "internet_benchmark_record_detects_benchmark_only_refresh");
  prodigyApplyHardwareProfileToMachine(machine, measured);
  suite.expect(machine.hardware.network.internet.downloadMbps == 940, "internet_benchmark_record_applies_refresh");
  suite.expect(machine.memoryMB_available == heldMemory && machine.storageMB_available == heldStorage,
               "internet_benchmark_record_refresh_preserves_live_accounting");

  // A restarted Neuron reports inventory before it re-measures.
  MachineHardwareProfile restarted = unmeasured;
  restarted.collectedAtMs = 5678;
  prodigyApplyHardwareProfileToMachine(machine, restarted);
  suite.expect(machine.hardware.collectedAtMs == 5678 && machine.hardware.network.internet.downloadMbps == 940,
               "internet_benchmark_record_retains_measurement_across_neuron_restart");

  // A newer failed attempt replaces it as unknown.
  MachineHardwareProfile failed = machine.hardware;
  failed.network.internet = {};
  failed.network.internet.attempted = true;
  failed.network.internet.failure.assign("speedtest failed");
  prodigyApplyHardwareProfileToMachine(machine, failed);
  suite.expect(prodigyMachineInternetBenchmarkMeasured(machine.hardware.network.internet) == false, "internet_benchmark_record_failed_refresh_is_unknown");

  // Brain failover: the authoritative topology round-trips the measurement and
  // a restoring Brain seeds it before the Neuron reports.
  ClusterTopology topology = {};
  ClusterMachine& clusterMachine = topology.machines.emplace_back();
  prodigyApplyHardwareProfileToClusterMachine(clusterMachine, measured);
  prodigyStripMachineHardwareCapturesFromClusterTopology(topology);
  String serialized = {};
  BitseryEngine::serialize(serialized, topology);
  ClusterTopology restored = {};
  suite.expect(BitseryEngine::deserializeSafe(serialized, restored) && restored.machines.size() == 1, "internet_benchmark_topology_roundtrip");
  suite.expect(restored.machines[0].hardware.network.internet.downloadMbps == 940 &&
                   prodigyMachineInternetBenchmarkMeasured(restored.machines[0].hardware.network.internet),
               "internet_benchmark_topology_persists_measurement");

  Machine failoverMachine = {};
  prodigySeedMachineHardwareFromClusterMachine(failoverMachine, restored.machines[0]);
  prodigyApplyHardwareProfileToMachine(failoverMachine, unmeasured);
  suite.expect(failoverMachine.hardware.inventoryComplete && failoverMachine.hardware.network.internet.downloadMbps == 940 &&
                   failoverMachine.hasInternetAccess,
               "internet_benchmark_failover_keeps_measurement_until_neuron_remeasures");
}

int main(void)
{
  TestSuite suite;

  testInternetBenchmarkPolicyEnvironment(suite);
  testInternetBenchmarkSchedule(suite);
  testInternetBenchmarkMeasurement(suite);
  testInternetBenchmarkMachineRecord(suite);
  testTransparentHugepagePolicy(suite);

  {
    String output = {};
    int exitStatus = -1;
    String failure = {};
    suite.expect(
        prodigyRunBlockingLocalCommandCaptureStdout("printf prodigy-spawn-ok"_ctv, output, &exitStatus, &failure),
        "machine_hardware_command_spawn_success");
    suite.expect(output == "prodigy-spawn-ok"_ctv, "machine_hardware_command_spawn_stdout");
    suite.expect(exitStatus == 0, "machine_hardware_command_spawn_exit_zero");
    suite.expect(failure.size() == 0, "machine_hardware_command_spawn_success_no_failure");

    output.clear();
    exitStatus = -1;
    failure.clear();
    suite.expect(
        prodigyRunBlockingLocalCommandCaptureStdout("printf prodigy-spawn-fail; exit 7"_ctv, output, &exitStatus, &failure) == false,
        "machine_hardware_command_spawn_reports_failure");
    suite.expect(output == "prodigy-spawn-fail"_ctv, "machine_hardware_command_spawn_failure_stdout");
    suite.expect(exitStatus == 7, "machine_hardware_command_spawn_failure_status");
    suite.expect(failure.size() > 0, "machine_hardware_command_spawn_failure_message");
  }

  {
    constexpr const char *sentinelName = "PRODIGY_HARDWARE_INVENTORY_SHELL_SENTINEL";
    ScopedEnvironmentValue restoreSentinel(sentinelName, "outer snapshot value with whitespace");
    ProdigyHardwareInventoryShell outer = {};
    const bool outerStarted = outer.start();
    if (outerStarted)
    {
      ::setenv(sentinelName, "parent changed after outer snapshot", 1);
      String prefix = {};
      prodigyAppendCommandPrefix(prefix, 2);
      suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 2s sh -c "),
                   "machine_hardware_inventory_shell_active_uses_nonlogin_shell");

      auto childSeesSnapshot = [] {
        String output;
        return prodigyRunBlockingLocalCommandCaptureStdout(
                   "printf '%s' \"$PRODIGY_HARDWARE_INVENTORY_SHELL_SENTINEL\""_ctv, output) &&
               output == "outer snapshot value with whitespace"_ctv;
      };
      suite.expect(childSeesSnapshot(), "machine_hardware_inventory_shell_child_sees_outer_snapshot");
      suite.expect(std::strcmp(std::getenv(sentinelName), "parent changed after outer snapshot") == 0,
                   "machine_hardware_inventory_shell_preserves_parent_mutation");
      {
        ProdigyHardwareInventoryShell inner;
        suite.expect(inner.start() && childSeesSnapshot(), "machine_hardware_inventory_shell_nested_scope_shares_outer_snapshot");
      }
      suite.expect(childSeesSnapshot(), "machine_hardware_inventory_shell_nested_scope_restores_outer_snapshot");

      String output, failure;
      int exitStatus = -1;
      suite.expect(!prodigyRunBlockingLocalCommandCaptureStdout("printf snapshot-stdout; exit 7"_ctv, output, &exitStatus, &failure) &&
                       output == "snapshot-stdout"_ctv && exitStatus == 7 && failure.size() > 0,
                   "machine_hardware_inventory_shell_failure_stdout_and_status");
    }
    else
    {
      String prefix;
      prodigyAppendCommandPrefix(prefix, 2);
      suite.expect(stringContains(prefix, "2s sh -lc "), "unsupported_inventory_environment_keeps_login_probes");
    }
  }

  {
    String prefix = {};
    prodigyAppendCommandPrefix(prefix, 2);
    suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 2s sh -lc "),
                 "machine_hardware_inventory_shell_destruction_restores_login_shell");
  }

  {
    MachineHardwareProfile hardware = {};
    ProdigyMachineHardwareCollectorOptions options = {};
    options.allowLocalCommands = false;
    options.collectOptionalBenchmarks = false;
    prodigyCollectMachineHardwareProfile(hardware, options);
    suite.expect(hardware.cpu.logicalCores > 0, "machine_hardware_commandless_inventory_cpu");
    suite.expect(hardware.memory.totalMB > 0, "machine_hardware_commandless_inventory_memory");
    suite.expect(hardware.disks.empty() == false, "machine_hardware_commandless_inventory_disk");
    suite.expect(hardware.network.nics.empty() == false, "machine_hardware_commandless_inventory_nics");
    suite.expect(hardware.inventoryComplete, "machine_hardware_commandless_inventory_complete");
  }

  {
    const char *savedHome = std::getenv("HOME");
    const char *savedConfigHome = std::getenv("XDG_CONFIG_HOME");
    String savedHomeText = {};
    String savedConfigHomeText = {};
    if (savedHome != nullptr)
    {
      savedHomeText.assign(savedHome);
    }
    if (savedConfigHome != nullptr)
    {
      savedConfigHomeText.assign(savedConfigHome);
    }

    ::setenv("HOME", "/tmp/prodigy-home", 1);
    ::setenv("XDG_CONFIG_HOME", "/tmp/prodigy-config", 1);

    String prefix = {};
    prodigyAppendCommandPrefix(prefix, 7);
    suite.expect(stringContains(prefix, "HOME='/tmp/prodigy-home'"), "command_prefix_includes_home_env");
    suite.expect(stringContains(prefix, "XDG_CONFIG_HOME='/tmp/prodigy-config'"), "command_prefix_includes_xdg_config_env");
    suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 7s sh -lc "), "command_prefix_includes_timeout");

    if (savedHome != nullptr)
    {
      ::setenv("HOME", savedHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("HOME");
    }
    if (savedConfigHome != nullptr)
    {
      ::setenv("XDG_CONFIG_HOME", savedConfigHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("XDG_CONFIG_HOME");
    }
  }

  {
    const char *savedHome = std::getenv("HOME");
    const char *savedConfigHome = std::getenv("XDG_CONFIG_HOME");
    String savedHomeText = {};
    String savedConfigHomeText = {};
    if (savedHome != nullptr)
    {
      savedHomeText.assign(savedHome);
    }
    if (savedConfigHome != nullptr)
    {
      savedConfigHomeText.assign(savedConfigHome);
    }

    ::unsetenv("HOME");
    ::unsetenv("XDG_CONFIG_HOME");

    struct passwd *user = ::getpwuid(::geteuid());
    suite.expect(user != nullptr && user->pw_dir != nullptr && user->pw_dir[0] != '\0', "command_prefix_passwd_home_available");

    if (user != nullptr && user->pw_dir != nullptr && user->pw_dir[0] != '\0')
    {
      String prefix = {};
      prodigyAppendCommandPrefix(prefix, 3);

      String expectedHome = {};
      expectedHome.assign(user->pw_dir);
      String expectedHomeNeedle = {};
      expectedHomeNeedle.snprintf<"HOME='{}'"_ctv>(expectedHome);
      suite.expect(stringContains(prefix, expectedHomeNeedle), "command_prefix_falls_back_to_passwd_home");

      String expectedConfigHome = {};
      expectedConfigHome.assign(expectedHome);
      if (expectedConfigHome.size() > 0 && expectedConfigHome[expectedConfigHome.size() - 1] != '/')
      {
        expectedConfigHome.append('/');
      }
      expectedConfigHome.append(".config"_ctv);
      String expectedConfigNeedle = {};
      expectedConfigNeedle.snprintf<"XDG_CONFIG_HOME='{}'"_ctv>(expectedConfigHome);
      suite.expect(stringContains(prefix, expectedConfigNeedle), "command_prefix_falls_back_to_passwd_config_home");
    }

    if (savedHome != nullptr)
    {
      ::setenv("HOME", savedHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("HOME");
    }
    if (savedConfigHome != nullptr)
    {
      ::setenv("XDG_CONFIG_HOME", savedConfigHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("XDG_CONFIG_HOME");
    }
  }

  {
    MachineCpuHardwareProfile cpu = {};
    prodigyPopulateCpuIdentityFromCpuinfo(
        "x86_64"_ctv,
        "vendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\nflags\t\t: fpu sse sse2 ssse3 sse4_2 avx avx2 avx512f\n"_ctv,
        cpu);
    suite.expect(cpu.architecture == MachineCpuArchitecture::x86_64, "parse_cpu_arch_x86_64");
    suite.expect(cpu.architectureVersion == "x86_64"_ctv, "parse_cpu_arch_version_x86_64");
    suite.expect(cpu.vendor == "GenuineIntel"_ctv, "parse_cpu_vendor_x86");
    suite.expect(cpu.isaFeatures.size() == 8, "parse_cpu_features_x86_count");
    suite.expect(cpu.isaFeatures[6] == "avx2"_ctv, "parse_cpu_features_x86_avx2");
    suite.expect(cpu.isaFeatures[7] == "avx512f"_ctv, "parse_cpu_features_x86_avx512f");
  }

  {
    MachineCpuHardwareProfile cpu = {};
    prodigyPopulateCpuIdentityFromCpuinfo(
        "aarch64"_ctv,
        "CPU implementer\t: 0x41\nCPU architecture: 8\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics sve\n"_ctv,
        cpu);
    suite.expect(cpu.architecture == MachineCpuArchitecture::aarch64, "parse_cpu_arch_aarch64");
    suite.expect(cpu.architectureVersion == "armv8"_ctv, "parse_cpu_arch_version_armv8");
    suite.expect(cpu.vendor == "0x41"_ctv, "parse_cpu_vendor_arm");
    suite.expect(cpu.isaFeatures.size() == 10, "parse_cpu_features_arm_count");
    suite.expect(cpu.isaFeatures[1] == "asimd"_ctv, "parse_cpu_features_arm_neon");
    suite.expect(cpu.isaFeatures[9] == "sve"_ctv, "parse_cpu_features_arm_sve");
  }

  {
    ProdigyCpuInventorySnapshot snapshot = {};
    suite.expect(
        prodigyParseLscpuJSON(
            "{\"lscpu\":[{\"field\":\"Architecture:\",\"data\":\"x86_64\"},{\"field\":\"Vendor ID:\",\"data\":\"GenuineIntel\"},{\"field\":\"Model name:\",\"data\":\"Intel(R) Xeon(R)\"},{\"field\":\"Thread(s) per core:\",\"data\":\"2\"},{\"field\":\"Socket(s):\",\"data\":\"2\"},{\"field\":\"NUMA node(s):\",\"data\":\"2\"},{\"field\":\"L3 cache:\",\"data\":\"60 MiB\"}]}"_ctv,
            snapshot),
        "parse_lscpu_json");
    suite.expect(
        prodigyParseLscpuTopologyCSV(
            "# comment\n0,yes,0,0,0\n1,yes,0,0,0\n2,yes,0,0,1\n3,yes,0,0,1\n4,yes,1,1,0\n5,yes,1,1,0\n"_ctv,
            snapshot),
        "parse_lscpu_topology_csv");
    suite.expect(snapshot.logicalCores == 6, "parse_lscpu_topology_logical_cores");
    suite.expect(snapshot.physicalCores == 3, "parse_lscpu_topology_physical_cores");
    suite.expect(snapshot.sockets == 2, "parse_lscpu_topology_sockets");
    suite.expect(snapshot.numaNodes == 2, "parse_lscpu_topology_numa_nodes");
    suite.expect(snapshot.threadsPerCore == 2, "parse_lscpu_topology_threads_per_core");
    suite.expect(snapshot.l3CacheMB == 60, "parse_lscpu_json_l3_cache");
    suite.expect(snapshot.architecture == MachineCpuArchitecture::x86_64, "parse_lscpu_json_architecture");
  }

  {
    uint64_t score = 0;
    suite.expect(
        prodigyParseSysbenchCpuOutput(
            "events per second:  4123.44\n"_ctv,
            score),
        "parse_sysbench_events_per_second");
    suite.expect(score == 4123, "parse_sysbench_events_per_second_value");

    suite.expect(
        prodigyParseSysbenchCpuOutput(
            "total number of events: 12345\n\ntotal time: 3.00s\n"_ctv,
            score),
        "parse_sysbench_total_events");
    suite.expect(score == 4115, "parse_sysbench_total_events_value");
  }

  {
    MachineMemoryHardwareProfile memory = {};
    prodigyParseDmidecodeMemoryDevices(
        "Memory Device\n"
        "\tSize: 16384 MB\n"
        "\tLocator: DIMM_A1\n"
        "\tBank Locator: BANK 0\n"
        "\tType: DDR5\n"
        "\tSpeed: 5600 MT/s\n"
        "\tManufacturer: Micron\n"
        "\tSerial Number: 12345678\n"
        "\tPart Number: MTC20F2085S1RC48BA1R\n\n"
        "Memory Device\n"
        "\tSize: No Module Installed\n"
        "\tLocator: DIMM_A2\n"_ctv,
        memory);
    suite.expect(memory.technology == MachineMemoryTechnology::ddr5, "parse_memory_modules_technology");
    suite.expect(memory.modules.size() == 1, "parse_memory_modules_count");
    suite.expect(memory.modules[0].locator == "DIMM_A1"_ctv, "parse_memory_module_locator");
    suite.expect(memory.modules[0].manufacturer == "Micron"_ctv, "parse_memory_module_manufacturer");
    suite.expect(memory.modules[0].partNumber == "MTC20F2085S1RC48BA1R"_ctv, "parse_memory_module_part_number");
    suite.expect(memory.modules[0].sizeMB == 16'384, "parse_memory_module_size_mb");
    suite.expect(memory.modules[0].speedMTps == 5600, "parse_memory_module_speed_mtps");

    uint32_t latencyNs = 0;
    suite.expect(prodigyParseLatMemRdOutput("\"stride=128\\n\"\n0.00097656 82.14\n"_ctv, latencyNs), "parse_lat_mem_rd_output");
    suite.expect(latencyNs == 82, "parse_lat_mem_rd_output_value");

    uint32_t bandwidthMBps = 0;
    suite.expect(prodigyParseBwMemOutput("0.0 182345.88\n"_ctv, bandwidthMBps), "parse_bw_mem_output");
    suite.expect(bandwidthMBps == 182'346, "parse_bw_mem_output_value");
  }

  {
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(
        prodigyParseLsblkJSON(
            "{\"blockdevices\":[{\"name\":\"nvme0n1\",\"kname\":\"nvme0n1\",\"path\":\"/dev/nvme0n1\",\"type\":\"disk\",\"size\":21474836480,\"model\":\"Amazon Elastic Block Store\",\"serial\":\"vol0123\",\"wwn\":\"eui.abc\",\"rota\":0,\"tran\":\"nvme\",\"log-sec\":512,\"phy-sec\":4096,\"mountpoints\":[null],\"children\":[{\"name\":\"nvme0n1p1\",\"path\":\"/dev/nvme0n1p1\",\"type\":\"part\",\"size\":21473787904,\"mountpoints\":[\"/\"]}]}]}"_ctv,
            rows),
        "parse_lsblk_json");
    suite.expect(rows.size() == 2, "parse_lsblk_json_rows");
    suite.expect(rows[0].name == "nvme0n1"_ctv, "parse_lsblk_json_name");
    suite.expect(rows[0].path == "/dev/nvme0n1"_ctv, "parse_lsblk_json_path");
    suite.expect(rows[0].transport == "nvme"_ctv, "parse_lsblk_json_transport");
    suite.expect(rows[0].wwn == "eui.abc"_ctv, "parse_lsblk_json_wwn");
    suite.expect(rows[0].logicalSectorBytes == 512, "parse_lsblk_json_log_sec");
    suite.expect(rows[0].physicalSectorBytes == 4096, "parse_lsblk_json_phy_sec");
    suite.expect(prodigyParseDiskBus(rows[0].transport, rows[0].name) == MachineDiskBus::pcie, "parse_disk_bus_pcie");
    suite.expect(prodigyParseDiskKind(rows[0]) == MachineDiskKind::nvme, "parse_disk_kind_nvme");
  }

  {
    const char *savedDevMode = std::getenv("PRODIGY_DEV_MODE");
    const char *savedStorageMounts = std::getenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
    String savedDevModeText = {};
    String savedStorageMountsText = {};
    if (savedDevMode != nullptr)
    {
      savedDevModeText.assign(savedDevMode);
    }
    if (savedStorageMounts != nullptr)
    {
      savedStorageMountsText.assign(savedStorageMounts);
    }

    ::unsetenv("PRODIGY_DEV_MODE");
    ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", "/tmp:/var/tmp", 1);
    Vector<MachineDiskHardwareProfile> disks = {};
    prodigyAppendDevContainerStorageMountPaths(disks);
    suite.expect(disks.empty(), "dev_storage_mounts_ignored_without_dev_mode");

    ::setenv("PRODIGY_DEV_MODE", "1", 1);
    ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", "/tmp:/tmp:relative:/var/tmp", 1);
    prodigyAppendDevContainerStorageMountPaths(disks);
    suite.expect(disks.size() == 2, "dev_storage_mounts_append_absolute_deduped");
    suite.expect(disks.size() >= 1 && disks[0].mountPath == "/tmp"_ctv, "dev_storage_mounts_first_path");
    suite.expect(disks.size() >= 2 && disks[1].mountPath == "/var/tmp"_ctv, "dev_storage_mounts_second_path");
    suite.expect(disks.size() >= 1 && disks[0].benchmark.failure == "dev injected storage mount"_ctv, "dev_storage_mounts_mark_benchmark");

    if (savedDevMode != nullptr)
    {
      ::setenv("PRODIGY_DEV_MODE", savedDevModeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_DEV_MODE");
    }
    if (savedStorageMounts != nullptr)
    {
      ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", savedStorageMountsText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
    }
  }

  {
    MachineDiskBenchmarkProfile benchmark = {};
    suite.expect(
        prodigyParseFioBenchmarkJSON(
            "{\"jobs\":[{\"read\":{\"bw_bytes\":104857600},\"write\":{\"bw_bytes\":52428800}}]}"_ctv,
            benchmark,
            true),
        "parse_fio_sequential_output");
    suite.expect(benchmark.sequentialReadMBps == 100, "parse_fio_sequential_read_bw");
    suite.expect(benchmark.sequentialWriteMBps == 50, "parse_fio_sequential_write_bw");

    MachineDiskBenchmarkProfile randomBenchmark = {};
    suite.expect(
        prodigyParseFioBenchmarkJSON(
            "{\"jobs\":[{\"read\":{\"iops\":1024.0,\"clat_ns\":{\"percentile\":{\"50.000000\":1000,\"95.000000\":2000,\"99.000000\":3000,\"99.900000\":4000}}},\"write\":{\"iops\":512.0,\"clat_ns\":{\"percentile\":{\"50.000000\":5000,\"95.000000\":6000,\"99.000000\":7000,\"99.900000\":8000}}}}]}"_ctv,
            randomBenchmark,
            false),
        "parse_fio_random_output");
    suite.expect(randomBenchmark.randomReadIops == 1024, "parse_fio_random_read_iops");
    suite.expect(randomBenchmark.randomWriteIops == 512, "parse_fio_random_write_iops");
    suite.expect(randomBenchmark.randomReadLatencyP99Us == 3, "parse_fio_random_read_p99");
    suite.expect(randomBenchmark.randomWriteLatencyP999Us == 8, "parse_fio_random_write_p999");
  }

  {
    uint32_t sentMbps = 0;
    uint32_t receivedMbps = 0;
    suite.expect(
        prodigyParseIperf3JSON(
            "{\"end\":{\"sum_sent\":{\"bits_per_second\":1234000000.0},\"sum_received\":{\"bits_per_second\":987000000.0}}}"_ctv,
            sentMbps,
            receivedMbps),
        "parse_iperf3_json");
    suite.expect(sentMbps == 1234, "parse_iperf3_sent_mbps");
    suite.expect(receivedMbps == 987, "parse_iperf3_received_mbps");
  }

  {
    uint32_t latencyMs = 0;
    uint32_t downloadMbps = 0;
    uint32_t uploadMbps = 0;
    String serverName = {};
    String interfaceName = {};
    IPAddress sourceAddress = {};
    suite.expect(
        prodigyParseSpeedtestJSON(
            "{\"type\":\"result\",\"timestamp\":\"2026-03-11T02:05:19Z\",\"ping\":{\"jitter\":0.127,\"latency\":4.788,\"low\":4.752,\"high\":5.156},\"download\":{\"bandwidth\":62286607,\"bytes\":906883468,\"elapsed\":15004,\"latency\":{\"iqm\":131.438,\"low\":4.626,\"high\":1847.744,\"jitter\":57.964}},\"upload\":{\"bandwidth\":63986117,\"bytes\":406138155,\"elapsed\":6302,\"latency\":{\"iqm\":6.503,\"low\":4.627,\"high\":15.696,\"jitter\":1.068}},\"packetLoss\":0,\"isp\":\"Cloudflare Warp\",\"interface\":{\"internalIp\":\"2606:4700:cf1:1000::3\",\"name\":\"CloudflareWARP\",\"macAddr\":\"00:00:00:00:00:00\",\"isVpn\":false,\"externalIp\":\"2a09:bac1:7680:1378::3ed:3\"},\"server\":{\"id\":56485,\"host\":\"secaucus.nj.speedtest.frontier.com\",\"port\":8080,\"name\":\"Frontier\",\"location\":\"Secaucus, NJ\",\"country\":\"United States\",\"ip\":\"2001:1960:3780::3\"},\"result\":{\"id\":\"e98feef5-a5ec-420d-a775-e3b9a9ceabc5\",\"url\":\"https://www.speedtest.net/result/c/e98feef5-a5ec-420d-a775-e3b9a9ceabc5\",\"persisted\":true}}"_ctv,
            latencyMs,
            downloadMbps,
            uploadMbps,
            &serverName,
            &interfaceName,
            &sourceAddress),
        "parse_speedtest_json");
    suite.expect(latencyMs == 5, "parse_speedtest_latency_ms");
    suite.expect(downloadMbps == 498, "parse_speedtest_download_mbps");
    suite.expect(uploadMbps == 512, "parse_speedtest_upload_mbps");
    suite.expect(serverName == "Frontier / Secaucus, NJ"_ctv, "parse_speedtest_server_name");
    suite.expect(interfaceName == "CloudflareWARP"_ctv, "parse_speedtest_interface_name");
    suite.expect(sourceAddress.equals(IPAddress("2606:4700:cf1:1000::3", true)), "parse_speedtest_source_address");
  }

  {
    MachineHardwareProfile hardware = {};
    prodigyDeferOptionalMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete == false, "defer_optional_hardware_benchmarks_marks_incomplete");
    suite.expect(hardware.benchmarkFailure == "optional hardware benchmarks deferred from boot path"_ctv, "defer_optional_hardware_benchmarks_reason");

    hardware = {};
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 7;
    hardware.network.internet.downloadMbps = 900;
    hardware.network.internet.uploadMbps = 800;
    prodigyFinalizeMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete, "finalize_optional_hardware_benchmarks_success");
    suite.expect(hardware.benchmarkFailure.size() == 0, "finalize_optional_hardware_benchmarks_clears_failure");

    hardware = {};
    hardware.network.internet.attempted = true;
    hardware.network.internet.failure = "speedtest failed"_ctv;
    prodigyFinalizeMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete == false, "finalize_optional_hardware_benchmarks_marks_failure");
    suite.expect(hardware.benchmarkFailure == "one or more optional hardware benchmarks were unavailable or failed"_ctv, "finalize_optional_hardware_benchmarks_reason");
  }

  {
    Vector<MachineNicHardwareProfile> nics = {};
    MachineNicHardwareProfile packetNic = {};
    struct sockaddr_ll packetAddress = {};
    packetAddress.sll_family = AF_PACKET;
    packetAddress.sll_halen = 6;
    packetAddress.sll_addr[0] = 0x0a;
    packetAddress.sll_addr[1] = 0x11;
    packetAddress.sll_addr[2] = 0x22;
    packetAddress.sll_addr[3] = 0x33;
    packetAddress.sll_addr[4] = 0x44;
    packetAddress.sll_addr[5] = 0x55;
    suite.expect(prodigyAssignNicMacFromSockaddr(reinterpret_cast<const struct sockaddr *>(&packetAddress), packetNic),
                 "assign_nic_mac_from_packet_sockaddr");
    suite.expect(packetNic.mac == "0a:11:22:33:44:55"_ctv, "assign_nic_mac_from_packet_sockaddr_value");

    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(
            nics,
            "[{\"ifname\":\"ens5\",\"address\":\"0a:11:22:33:44:55\",\"operstate\":\"UP\"},{\"ifname\":\"lo\",\"address\":\"00:00:00:00:00:00\",\"operstate\":\"UNKNOWN\"}]"_ctv),
        "populate_nics_from_ip_link_json");
    suite.expect(nics.size() == 1, "populate_nics_from_ip_link_json_count");
    suite.expect(nics[0].name == "ens5"_ctv, "populate_nics_from_ip_link_json_name");
    suite.expect(nics[0].mac == "0a:11:22:33:44:55"_ctv, "populate_nics_from_ip_link_json_mac");
    suite.expect(nics[0].up, "populate_nics_from_ip_link_json_up");

    {
      // wizard's ip -j link: operstate UNKNOWN on a carrying tun and USB NIC,
      // and an administratively up port without a cable.
      Vector<MachineNicHardwareProfile> linkNics = {};
      suite.expect(prodigyPopulateNicsFromIpLinkJSON(
                       linkNics,
                       "[{\"ifname\":\"enp173s0u6u3c2\",\"flags\":[\"BROADCAST\",\"MULTICAST\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UNKNOWN\",\"address\":\"ae:41:c1:3c:28:b5\"},"
                       "{\"ifname\":\"enp211s0f0np0\",\"flags\":[\"BROADCAST\",\"MULTICAST\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UP\",\"address\":\"a0:ad:9f:d0:a9:8d\"},"
                       "{\"ifname\":\"enp211s0f1np1\",\"flags\":[\"NO-CARRIER\",\"BROADCAST\",\"MULTICAST\",\"UP\"],\"operstate\":\"DOWN\",\"address\":\"a0:ad:9f:d0:a9:8e\"},"
                       "{\"ifname\":\"eno9\",\"flags\":[\"BROADCAST\",\"MULTICAST\"],\"operstate\":\"DOWN\",\"address\":\"a0:ad:9f:d0:a9:8f\"},"
                       "{\"ifname\":\"CloudflareWARP\",\"flags\":[\"POINTOPOINT\",\"MULTICAST\",\"NOARP\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UNKNOWN\"}]"_ctv) &&
                       linkNics.size() == 5,
                   "ip_link_flags_parse");
      suite.expect(linkNics.size() == 5 && linkNics[0].up, "ip_link_operstate_unknown_usb_nic_with_carrier_is_up");
      suite.expect(linkNics.size() == 5 && linkNics[1].up, "ip_link_operstate_up_nic_is_up");
      suite.expect(linkNics.size() == 5 && linkNics[2].up == false, "ip_link_admin_up_without_carrier_is_down");
      suite.expect(linkNics.size() == 5 && linkNics[3].up == false, "ip_link_admin_down_is_down");
      suite.expect(linkNics.size() == 5 && linkNics[4].up, "ip_link_operstate_unknown_tun_with_carrier_is_up");

      // The same states through sysfs (flags hex, carrier), operstate only as a fallback.
      suite.expect(prodigyNicLinkUpFromSysfs("0x1091"_ctv, "1"_ctv, "unknown"_ctv), "sysfs_operstate_unknown_tun_with_carrier_is_up");
      suite.expect(prodigyNicLinkUpFromSysfs("0x1003"_ctv, "0"_ctv, "down"_ctv) == false, "sysfs_admin_up_without_carrier_is_down");
      suite.expect(prodigyNicLinkUpFromSysfs("0x1002"_ctv, "1"_ctv, "down"_ctv) == false, "sysfs_admin_down_is_down");
      suite.expect(prodigyNicLinkUpFromSysfs(""_ctv, ""_ctv, "up"_ctv), "sysfs_without_flags_falls_back_to_operstate");
    }

    prodigyParseEthtoolOutput("Speed: 10000Mb/s\nDuplex: Full\n"_ctv, nics[0]);
    suite.expect(nics[0].linkSpeedMbps == 10'000, "parse_ethtool_speed");
    prodigyParseEthtoolDriverInfoOutput("driver: ena\nversion: 1.2.3\nbus-info: 0000:00:05.0\n"_ctv, nics[0]);
    suite.expect(nics[0].driver == "ena"_ctv, "parse_ethtool_driver");
    suite.expect(nics[0].busAddress == "0000:00:05.0"_ctv, "parse_ethtool_bus_info");
    {
      // Software devices name their driver in bus-info. They have no bus.
      MachineNicHardwareProfile tun = {};
      prodigyParseEthtoolDriverInfoOutput("driver: tun\nversion: 1.6\nbus-info: tun\n"_ctv, tun);
      suite.expect(tun.driver == "tun"_ctv && tun.busAddress.empty(), "parse_ethtool_tun_has_no_bus_address");
      MachineNicHardwareProfile bridge = {};
      prodigyParseEthtoolDriverInfoOutput("driver: bridge\nversion: 2.3\nbus-info: N/A\n"_ctv, bridge);
      suite.expect(bridge.busAddress.empty(), "parse_ethtool_bridge_has_no_bus_address");
      MachineNicHardwareProfile netkit = {};
      prodigyParseEthtoolDriverInfoOutput("driver: netkit\nbus-info: \n"_ctv, netkit);
      suite.expect(netkit.busAddress.empty(), "parse_ethtool_netkit_has_no_bus_address");
      // The sysfs device link already named this USB adapter's interface.
      MachineNicHardwareProfile usb = {};
      usb.busAddress = "7-6.3:2.0"_ctv;
      prodigyParseEthtoolDriverInfoOutput("driver: cdc_ether\nbus-info: usb-0000:ad:00.0-6.3\n"_ctv, usb);
      suite.expect(usb.busAddress == "7-6.3:2.0"_ctv, "parse_ethtool_keeps_sysfs_bus_address");

      MachineHardwareProfile hardware = {};
      hardware.inventoryComplete = true;
      MachineNicHardwareProfile& uplink = hardware.network.nics.emplace_back();
      prodigyParseEthtoolDriverInfoOutput("driver: i40e\nbus-info: 0000:d3:00.0\n"_ctv, uplink);
      uplink.up = true;
      MachineNicSubnetHardwareProfile& uplinkSubnet = uplink.subnets.emplace_back();
      uplinkSubnet.address = IPAddress("fe80::1", true);
      uplinkSubnet.internetReachable = false;
      MachineNicHardwareProfile& bridgeNic = hardware.network.nics.emplace_back();
      prodigyParseEthtoolDriverInfoOutput("driver: bridge\nbus-info: N/A\n"_ctv, bridgeNic);
      bridgeNic.up = true;
      bridgeNic.subnets.emplace_back().address = IPAddress("fe80::2", true);
      IPAddress linkLocal = {};
      const MachineNicHardwareProfile *overlay = prodigyFleetPrivateOverlayNIC(hardware, linkLocal);
      suite.expect(overlay == &hardware.network.nics[0] && linkLocal.equals(IPAddress("fe80::1", true)),
                   "private_overlay_nic_ignores_bridge_with_link_local");
    }

    const String addressJSON = "[{\"ifname\":\"ens5\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.0.2.15\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fd72:6e61:6d65:1::10\",\"prefixlen\":64},{\"family\":\"inet6\",\"local\":\"fdf8:42::10\",\"prefixlen\":120},{\"family\":\"inet6\",\"local\":\"fe80::10\",\"prefixlen\":64}]}]"_ctv;
    suite.expect(prodigyPopulateNicSubnetsFromJSON(nics, addressJSON), "populate_nic_subnets_from_json");
    suite.expect(nics[0].subnets.size() == 4, "populate_nic_subnets_count");
    suite.expect(nics[0].subnets[0].subnet.cidr == 24, "populate_nic_subnets_ipv4_cidr");
    suite.expect(nics[0].subnets[0].subnet.network.equals(IPAddress("10.0.2.0", false)), "populate_nic_subnets_ipv4_network");
    suite.expect(nics[0].subnets[0].gateway.isNull(), "populate_nic_subnets_defers_ipv4_gateway_until_source_selection");
    suite.expect(nics[0].subnets[1].subnet.cidr == 64, "populate_nic_subnets_ipv6_cidr");
    suite.expect(nics[0].subnets[1].gateway.isNull(), "populate_nic_subnets_defers_ipv6_gateway_until_source_selection");

    Vector<ProdigyNicGatewayMapping> defaultGateways = {};
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"10.0.2.2\",\"dev\":\"ens5\"}]"_ctv, false, defaultGateways);
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"fd72:6e61:6d65:1::1\",\"dev\":\"ens5\"}]"_ctv, true, defaultGateways);
    suite.expect(prodigyApplyNicDefaultRouteSource(nics, defaultGateways, "[{\"dst\":\"1.1.1.1\",\"gateway\":\"10.0.2.2\",\"dev\":\"ens5\",\"src\":\"10.0.2.15\"}]"_ctv, false), "apply_ipv4_default_route_selected_source");
    suite.expect(prodigyApplyNicDefaultRouteSource(nics, defaultGateways, "[{\"dst\":\"2606:4700:4700::1111\",\"gateway\":\"fd72:6e61:6d65:1::1\",\"dev\":\"ens5\",\"prefsrc\":\"fd72:6e61:6d65:1::10\"}]"_ctv, true), "apply_ipv6_default_route_selected_source");
    suite.expect(nics[0].subnets[0].gateway.equals(IPAddress("10.0.2.2", false)), "apply_ipv4_default_route_selected_gateway");
    suite.expect(nics[0].subnets[1].gateway.equals(IPAddress("fd72:6e61:6d65:1::1", true)), "apply_ipv6_default_route_selected_gateway");
    suite.expect(nics[0].subnets[2].internetReachable == false, "apply_ipv6_default_route_excludes_container_overlay_source");
    suite.expect(nics[0].subnets[3].internetReachable == false, "apply_ipv6_default_route_excludes_link_local_source");

    {
      // wizard and nuc1: a VPN steers 1.1.1.1 through its own table to an
      // interface without a default route. The uplink's default route and
      // its preferred source still carry Internet egress.
      Vector<MachineNicHardwareProfile> vpnNics = {};
      suite.expect(prodigyPopulateNicsFromIpLinkJSON(vpnNics,
                       "[{\"ifname\":\"enp211s0f0np0\",\"address\":\"a0:ad:9f:d0:a9:8d\",\"operstate\":\"UP\"},"
                       "{\"ifname\":\"CloudflareWARP\",\"operstate\":\"UNKNOWN\"}]"_ctv),
                   "populate_vpn_policy_nics");
      suite.expect(prodigyPopulateNicSubnetsFromJSON(vpnNics,
                       "[{\"ifname\":\"enp211s0f0np0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.0.0.18\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fe80::8b47:c710:cea3:73a3\",\"prefixlen\":64}]},"
                       "{\"ifname\":\"CloudflareWARP\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"100.96.0.2\",\"prefixlen\":32},{\"family\":\"inet6\",\"local\":\"2606:4700:cf1:1000::2\",\"prefixlen\":128}]}]"_ctv),
                   "populate_vpn_policy_subnets");
      Vector<ProdigyNicGatewayMapping> vpnDefaults = {};
      prodigyCollectNicDefaultRouteGateways(
          "[{\"dst\":\"default\",\"gateway\":\"10.0.0.1\",\"dev\":\"enp211s0f0np0\",\"protocol\":\"dhcp\",\"prefsrc\":\"10.0.0.18\",\"metric\":20100,\"flags\":[]},"
          "{\"dst\":\"0.0.0.0/1\",\"dev\":\"CloudflareWARP\",\"table\":\"65743\",\"flags\":[]}]"_ctv,
          false, vpnDefaults);
      suite.expect(prodigyApplyNicDefaultRouteSource(vpnNics, vpnDefaults,
                       "[{\"dst\":\"1.1.1.1\",\"dev\":\"CloudflareWARP\",\"table\":\"65743\",\"prefsrc\":\"100.96.0.2\",\"flags\":[],\"uid\":0,\"cache\":[]}]"_ctv,
                       false) == false,
                   "vpn_policy_route_get_selects_no_default_route");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(vpnNics, vpnDefaults, false), "vpn_policy_default_route_source_fallback");
      suite.expect(vpnNics[0].subnets[0].internetReachable && vpnNics[0].subnets[0].gateway.equals(IPAddress("10.0.0.1", false)),
                   "vpn_policy_default_route_source_marks_uplink");
      suite.expect(vpnNics[1].subnets[0].internetReachable == false && vpnNics[1].subnets[1].internetReachable == false,
                   "vpn_policy_default_route_source_leaves_vpn_unmarked");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(vpnNics, vpnDefaults, true) == false &&
                       vpnNics[0].subnets[1].internetReachable == false,
                   "vpn_policy_default_route_source_needs_family_default_route");
      MachineHardwareProfile vpnHardware = {};
      vpnHardware.network.nics = vpnNics;
      suite.expect(prodigyMachineHardwareHasInternetAccess(vpnHardware), "vpn_policy_default_route_grants_internet_access");

      // Without prefsrc the gateway's subnet names the source. The lower
      // metric wins, and a link-local IPv6 gateway names no source.
      Vector<MachineNicHardwareProfile> pairNics = {};
      (void)prodigyPopulateNicsFromIpLinkJSON(pairNics,
          "[{\"ifname\":\"eth0\",\"operstate\":\"UP\"},{\"ifname\":\"eth1\",\"operstate\":\"UP\"}]"_ctv);
      (void)prodigyPopulateNicSubnetsFromJSON(pairNics,
          "[{\"ifname\":\"eth0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"192.0.2.10\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"2001:db8::10\",\"prefixlen\":64}]},"
          "{\"ifname\":\"eth1\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"198.51.100.10\",\"prefixlen\":24}]}]"_ctv);
      Vector<ProdigyNicGatewayMapping> pairDefaults = {};
      prodigyCollectNicDefaultRouteGateways(
          "[{\"dst\":\"default\",\"gateway\":\"192.0.2.1\",\"dev\":\"eth0\",\"metric\":200},{\"dst\":\"default\",\"gateway\":\"198.51.100.1\",\"dev\":\"eth1\",\"metric\":100}]"_ctv,
          false, pairDefaults);
      prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"fe80::1\",\"dev\":\"eth0\"}]"_ctv, true, pairDefaults);
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(pairNics, pairDefaults, false) &&
                       pairNics[1].subnets[0].internetReachable && pairNics[0].subnets[0].internetReachable == false,
                   "default_route_source_fallback_prefers_lowest_metric_gateway_subnet");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(pairNics, pairDefaults, true) == false &&
                       pairNics[0].subnets[1].internetReachable == false,
                   "default_route_source_fallback_skips_link_local_ipv6_gateway");
    }

    MachineNetworkHardwareProfile network = {};
    network.nics = nics;
    prodigyTagInternetReachableNicSubnets(network);
    suite.expect(network.nics[0].subnets[0].internetReachable, "tag_internet_reachable_nic_subnet_marks_ipv4_default_route");
    suite.expect(network.nics[0].subnets[1].internetReachable, "tag_internet_reachable_nic_subnet_marks_ipv6_default_route");
    suite.expect(network.nics[0].subnets[2].internetReachable == false, "tag_internet_reachable_nic_subnet_excludes_container_overlay_source");
    suite.expect(network.nics[0].subnets[3].internetReachable == false, "tag_internet_reachable_nic_subnet_excludes_link_local_source");

    MachineHardwareProfile defaultRouteHardware = {};
    defaultRouteHardware.network = network;
    suite.expect(prodigyMachineHardwareHasInternetAccess(defaultRouteHardware), "hardware_internet_access_accepts_default_route_without_benchmark");

    Vector<MachineNicHardwareProfile> privateOverlayNics = {};
    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(
            privateOverlayNics,
            "[{\"ifname\":\"overlay0\",\"address\":\"0a:11:22:33:44:66\",\"operstate\":\"UP\"}]"_ctv),
        "populate_private_overlay_nic");
    suite.expect(
        prodigyPopulateNicSubnetsFromJSON(
            privateOverlayNics,
            "[{\"ifname\":\"overlay0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.42.0.2\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fd72:6e61:6d65::2\",\"prefixlen\":64}]}]"_ctv),
        "populate_private_overlay_nic_subnets_without_default_route");
    MachineNetworkHardwareProfile privateOverlayNetwork = {};
    privateOverlayNetwork.nics = privateOverlayNics;
    prodigyTagInternetReachableNicSubnets(privateOverlayNetwork);
    suite.expect(privateOverlayNetwork.nics[0].subnets[0].internetReachable == false, "tag_internet_reachable_nic_subnet_rejects_ipv4_nondefault_route");
    suite.expect(privateOverlayNetwork.nics[0].subnets[1].internetReachable == false, "tag_internet_reachable_nic_subnet_rejects_ipv6_nondefault_route");
    MachineHardwareProfile privateOverlayHardware = {};
    privateOverlayHardware.network = privateOverlayNetwork;
    suite.expect(prodigyMachineHardwareHasInternetAccess(privateOverlayHardware) == false, "hardware_internet_access_rejects_private_overlay_without_default_route");

    Vector<MachineNicHardwareProfile> onlinkNics = {};
    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(onlinkNics, "[{\"ifname\":\"onlink0\",\"address\":\"0a:11:22:33:44:77\",\"operstate\":\"UP\"}]"_ctv),
        "populate_onlink_default_nic");
    suite.expect(
        prodigyPopulateNicSubnetsFromJSON(onlinkNics, "[{\"ifname\":\"onlink0\",\"addr_info\":[{\"family\":\"inet6\",\"local\":\"2001:db8::2\",\"prefixlen\":64}]}]"_ctv),
        "populate_onlink_default_nic_subnet");
    Vector<ProdigyNicGatewayMapping> onlinkDefaults = {};
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"dev\":\"onlink0\"}]"_ctv, true, onlinkDefaults);
    suite.expect(prodigyApplyNicDefaultRouteSource(onlinkNics, onlinkDefaults, "[{\"dst\":\"2606:4700:4700::1111\",\"dev\":\"onlink0\",\"src\":\"2001:db8::2\"}]"_ctv, true), "apply_ipv6_onlink_default_route_selected_source");
    suite.expect(onlinkNics[0].subnets[0].internetReachable, "apply_ipv6_onlink_default_route_marks_source");
    suite.expect(onlinkNics[0].subnets[0].gateway.isNull(), "apply_ipv6_onlink_default_route_keeps_gateway_empty");
    MachineNetworkHardwareProfile onlinkNetwork = {};
    onlinkNetwork.nics = onlinkNics;
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv,
        .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true,
        .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_from_retained_kernel_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"ra\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_accepts_ra_unicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"static\",\"type\":\"unicast\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_accepts_static_unicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"type\":\"blackhole\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_nonunicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\",\"gateway\":\"fe80::1\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_gateway_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::2/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_noncanonical_prefix");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64junk\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_malformed_prefix_length");
  }

  {
    Vector<MachineNicHardwareProfile> liveNics = {};
    Vector<MachineToolCapture> captures = {};
    suite.expect(prodigyCollectNicInventoryFromProcess(liveNics), "collect_commandless_nics_before_route_collection");
    suite.expect(prodigyCollectNicSubnets(liveNics, captures), "collect_nic_subnets_records_default_route_commands");
    auto captureForPhase = [&](const String& phase) -> const MachineToolCapture * {
      for (const MachineToolCapture& capture : captures)
      {
        if (capture.phase == phase)
        {
          return &capture;
        }
      }
      return nullptr;
    };
    const MachineToolCapture *routeShow4 = captureForPhase("route-show-ipv4"_ctv);
    const MachineToolCapture *routeShow6 = captureForPhase("route-show-ipv6"_ctv);
    const MachineToolCapture *routeGet4 = captureForPhase("route-get-ipv4"_ctv);
    const MachineToolCapture *routeGet6 = captureForPhase("route-get-ipv6"_ctv);
    suite.expect(routeShow4 && routeShow4->succeeded && prodigyStringContains(routeShow4->command, "sh -lc 'ip -j -4 route show table all'"), "collect_nic_subnets_quotes_ipv4_default_route_inventory");
    suite.expect(routeShow6 && routeShow6->succeeded && prodigyStringContains(routeShow6->command, "sh -lc 'ip -j -6 route show table all'"), "collect_nic_subnets_quotes_ipv6_default_route_inventory");
    suite.expect(routeGet4 && prodigyStringContains(routeGet4->command, "sh -lc ") && prodigyStringContains(routeGet4->command, "ip -j -4 route get"), "collect_nic_subnets_quotes_ipv4_default_route_lookup");
    suite.expect(routeGet6 && prodigyStringContains(routeGet6->command, "sh -lc ") && prodigyStringContains(routeGet6->command, "ip -j -6 route get"), "collect_nic_subnets_quotes_ipv6_default_route_lookup");

    Vector<ProdigyNicGatewayMapping> liveDefaults = {};
    if (routeShow4 && routeShow4->succeeded)
    {
      prodigyCollectNicDefaultRouteGateways(routeShow4->output, false, liveDefaults);
    }
    if (routeShow6 && routeShow6->succeeded)
    {
      prodigyCollectNicDefaultRouteGateways(routeShow6->output, true, liveDefaults);
    }
    auto hasSelectedSource = [&](bool is6) -> bool {
      for (const MachineNicHardwareProfile& nic : liveNics)
      {
        for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
        {
          if (subnet.internetReachable && subnet.address.is6 == is6)
          {
            return true;
          }
        }
      }
      return false;
    };
    // Recompute the authority on fresh subnets: the kernel-selected source of
    // a default route, else the default route's own source.
    Vector<MachineNicHardwareProfile> authorityNics = liveNics;
    for (MachineNicHardwareProfile& nic : authorityNics)
    {
      for (MachineNicSubnetHardwareProfile& subnet : nic.subnets)
      {
        subnet.internetReachable = false;
        subnet.gateway = {};
      }
    }
    auto routeAuthority = [&](const MachineToolCapture *routeGet, bool is6) -> bool {
      return (routeGet && routeGet->succeeded && prodigyApplyNicDefaultRouteSource(authorityNics, liveDefaults, routeGet->output, is6)) ||
          prodigyApplyNicDefaultRoutePreferredSource(authorityNics, liveDefaults, is6);
    };
    suite.expect(routeAuthority(routeGet4, false) == hasSelectedSource(false),
                 "collect_nic_subnets_ipv4_selected_source_matches_default_route_authority");
    suite.expect(routeAuthority(routeGet6, true) == hasSelectedSource(true),
                 "collect_nic_subnets_ipv6_selected_source_matches_default_route_authority");
  }

  {
    // wizard's layout: each boot disk carries an ESP and two md members, and
    // two data disks hold one md array under LUKS and LVM.
    const String lsblk =
        "{\"blockdevices\":["
        "{\"name\":\"nvme0n1\",\"type\":\"disk\",\"size\":2000398934016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"nvme0n1p1\",\"type\":\"part\",\"mountpoints\":[\"/boot/efi\"]},"
        "{\"name\":\"nvme0n1p2\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"mountpoints\":[\"/boot\"]}]},"
        "{\"name\":\"nvme0n1p3\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"mountpoints\":[\"/\"]}]}]},"
        "{\"name\":\"nvme1n1\",\"type\":\"disk\",\"size\":2000398934016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"nvme1n1p1\",\"type\":\"part\",\"mountpoints\":[null]},"
        "{\"name\":\"nvme1n1p2\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"mountpoints\":[\"/boot\"]}]},"
        "{\"name\":\"nvme1n1p3\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"mountpoints\":[\"/\"]}]}]},"
        "{\"name\":\"nvme2n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"md125\",\"type\":\"raid1\",\"mountpoints\":[null],\"children\":[{\"name\":\"data_crypt\",\"type\":\"crypt\",\"mountpoints\":[null],\"children\":["
        "{\"name\":\"vg-data\",\"type\":\"lvm\",\"mountpoints\":[\"/srv/data\"]}]}]}]},"
        "{\"name\":\"nvme3n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"md125\",\"type\":\"raid1\",\"mountpoints\":[null],\"children\":[{\"name\":\"data_crypt\",\"type\":\"crypt\",\"mountpoints\":[null],\"children\":["
        "{\"name\":\"vg-data\",\"type\":\"lvm\",\"mountpoints\":[\"/srv/data\"]}]}]}]},"
        "{\"name\":\"nvme4n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null]}"
        "]}"_ctv;
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(prodigyParseLsblkJSON(lsblk, rows), "parse_stacked_lsblk_json");
    Vector<MachineDiskHardwareProfile> disks = {};
    for (const ProdigyLsblkRow& row : rows)
    {
      if (row.type == "disk"_ctv)
      {
        disks.emplace_back().name = row.name;
      }
    }
    prodigyAssignDiskMountPathsFromLsblkRows(rows, disks);
    suite.expect(disks.size() == 5, "stacked_lsblk_disk_count");
    suite.expect(disks.size() == 5 && disks[0].mountPath == "/boot/efi"_ctv, "stacked_lsblk_direct_partition_mount");
    suite.expect(disks.size() == 5 && disks[1].mountPath == "/boot"_ctv, "stacked_lsblk_md_member_mount");
    suite.expect(disks.size() == 5 && disks[2].mountPath == "/srv/data"_ctv && disks[3].mountPath == "/srv/data"_ctv,
                 "stacked_lsblk_lvm_on_crypt_on_md_mount_reaches_every_member");
    suite.expect(disks.size() == 5 && disks[4].mountPath.empty(), "stacked_lsblk_unmounted_disk_has_no_mount");
    Vector<String> storageMounts = {};
    prodigyCollectUniqueContainerStorageMountPaths(disks, storageMounts);
    suite.expect(storageMounts.size() == 1 && storageMounts[0] == "/srv/data"_ctv, "stacked_lsblk_data_volume_offers_container_storage");
  }

  {
    // wizard's real lsblk and df: four SN8100 boot disks hold md127 (/boot)
    // and md126 RAID5 xfs (/, 5713079 MB), four SN7100 4 TB disks are ZFS
    // members with no imported pool, and the BMC exposes an empty 0-byte
    // virtual disk. /containers is a directory on /.
    const String lsblk =
        "{\"blockdevices\":[{\"name\":\"sda\",\"type\":\"disk\",\"size\":0,\"model\":\"Virtual HDisk0\",\"tran\":\"usb\",\"mountpo"
        "ints\":[]},{\"name\":\"sr0\",\"type\":\"rom\",\"size\":1073741312,\"model\":\"Virtual CDROM0\",\"tran\":\"usb\",\"mountp"
        "oints\":[]},{\"name\":\"nvme1n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tr"
        "an\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme1n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"n"
        "vme\",\"mountpoints\":[]},{\"name\":\"nvme1n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoint"
        "s\":[],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name"
        "\":\"nvme1n1p3\",\"type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":"
        "\"md126\",\"type\":\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme0n1\",\"type\":\"disk\""
        ",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\""
        "name\":\"nvme0n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"nvme\",\"mountpoints\":[\"/boot/efi\"]},{\"name\":"
        "\"nvme0n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md12"
        "7\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name\":\"nvme0n1p3\",\"type\":\"part\",\"si"
        "ze\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"size\":5"
        "992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme7n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\""
        "WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme7n1p1\",\"type\":\"part\""
        ",\"size\":536870912,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme7n1p2\",\"type\":\"part\",\"size\":214748364"
        "8,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mount"
        "points\":[\"/boot\"]}]},{\"name\":\"nvme7n1p3\",\"type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoin"
        "ts\":[],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"na"
        "me\":\"nvme6n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mou"
        "ntpoints\":[],\"children\":[{\"name\":\"nvme6n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"nvme\",\"mountpoin"
        "ts\":[]},{\"name\":\"nvme6n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoints\":[],\"children"
        "\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name\":\"nvme6n1p3\",\""
        "type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md126\",\"type\":"
        "\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme2n1\",\"type\":\"disk\",\"size\":4000787"
        "030016,\"model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme2n1p1\","
        "\"type\":\"part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme2n1p9\",\"type\":\"part\""
        ",\"size\":8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme5n1\",\"type\":\"disk\",\"size\":40007870300"
        "16,\"model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme5n1p1\",\"typ"
        "e\":\"part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme5n1p9\",\"type\":\"part\",\"si"
        "ze\":8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme3n1\",\"type\":\"disk\",\"size\":4000787030016,\""
        "model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme3n1p1\",\"type\":\""
        "part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme3n1p9\",\"type\":\"part\",\"size\":"
        "8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme4n1\",\"type\":\"disk\",\"size\":4000787030016,\"mode"
        "l\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme4n1p1\",\"type\":\"part"
        "\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme4n1p9\",\"type\":\"part\",\"size\":8388"
        "608,\"tran\":\"nvme\",\"mountpoints\":[]}]}]}"_ctv;
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(prodigyParseLsblkJSON(lsblk, rows), "wizard_lsblk_parses");
    MachineHardwareProfile hardware = {};
    prodigyBuildDisksFromLsblkRows(rows, hardware.disks);
    bool sawEmptyVirtualDisk = false;
    uint64_t rawMB = 0;
    for (const MachineDiskHardwareProfile& disk : hardware.disks)
    {
      sawEmptyVirtualDisk = sawEmptyVirtualDisk || disk.name == "sda"_ctv;
      rawMB += disk.sizeMB;
    }
    suite.expect(hardware.disks.size() == 8 && sawEmptyVirtualDisk == false, "wizard_disks_exclude_empty_virtual_media");
    suite.expect(rawMB == 22'892'704, "wizard_raw_disk_sum");
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 22'892'704,
                 "container_storage_falls_back_to_raw_sum_for_neuron_without_filesystem_entries");

    auto wizardStat = [](const String& path, uint64_t& sizeMB, uint64_t& deviceID) -> bool {
      if (path == "/containers"_ctv)
      {
        sizeMB = 5'713'079;
        deviceID = 2430;
        return true;
      }
      return false;
    };
    prodigyAppendContainerStorageFilesystems(hardware.disks, wizardStat);
    suite.expect(hardware.disks.size() == 9 && prodigyDiskIsContainerStorageFilesystem(hardware.disks[8]) &&
                     hardware.disks[8].mountPath == "/containers"_ctv,
                 "wizard_container_store_filesystem_entry");
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 5'713'079, "wizard_container_storage_is_the_data_volume");

    hardware.inventoryComplete = true;
    hardware.cpu.logicalCores = 48;
    hardware.memory.totalMB = 257'067;
    ClusterMachine clusterMachine = {};
    prodigyApplyHardwareProfileToClusterMachine(clusterMachine, hardware);
    suite.expect(clusterMachine.totalStorageMB == 5'713'079, "wizard_brain_total_storage_is_container_capacity");
    Machine machine = {};
    prodigyApplyHardwareProfileToMachine(machine, hardware);
    suite.expect(machine.totalStorageMB == 5'713'079, "wizard_machine_total_storage_is_container_capacity");
  }

  {
    // A separate data volume adds its filesystem once; a mount on the same
    // device as /containers adds nothing.
    Vector<MachineDiskHardwareProfile> disks = {};
    MachineDiskHardwareProfile root = {};
    root.name = "nvme0n1"_ctv;
    root.sizeMB = 1'907'729;
    root.mountPath = "/"_ctv;
    disks.push_back(root);
    MachineDiskHardwareProfile dataA = {};
    dataA.name = "nvme2n1"_ctv;
    dataA.sizeMB = 3'815'447;
    dataA.mountPath = "/srv/data"_ctv;
    disks.push_back(dataA);
    MachineDiskHardwareProfile dataB = dataA;
    dataB.name = "nvme3n1"_ctv;
    disks.push_back(dataB);
    MachineDiskHardwareProfile sameDevice = {};
    sameDevice.name = "nvme4n1"_ctv;
    sameDevice.sizeMB = 3'815'447;
    sameDevice.mountPath = "/srv/scratch"_ctv;
    disks.push_back(sameDevice);
    auto stat = [](const String& path, uint64_t& sizeMB, uint64_t& deviceID) -> bool {
      if (path == "/containers"_ctv) { sizeMB = 1'800'000; deviceID = 1; return true; }
      if (path == "/srv/data"_ctv) { sizeMB = 3'700'000; deviceID = 2; return true; }
      if (path == "/srv/scratch"_ctv) { sizeMB = 1'800'000; deviceID = 1; return true; }
      return false;
    };
    prodigyAppendContainerStorageFilesystems(disks, stat);
    MachineHardwareProfile hardware = {};
    hardware.disks = disks;
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 5'500'000,
                 "container_storage_counts_each_filesystem_once");

    auto verified = [](uint64_t rawMB, uint64_t device) { return rawMB == 1'800'000 && device == 1; };
    for (unsigned refresh = 0; refresh != 2; ++refresh)
    {
      Vector<MachineDiskHardwareProfile> sample = {root, dataA, dataB, sameDevice};
      prodigyAppendContainerStorageFilesystems(sample, stat, verified);
      hardware.disks = sample;
      suite.expect(sample.size() == 6 && prodigyDiskIsContainerQuotaRoot(sample[4]) &&
                       sample[4].sizeMB == 1'800'000 && sample[5].sizeMB == 3'700'000 &&
                       !prodigyDiskIsContainerQuotaRoot(sample[5]) &&
                       prodigyMachineHardwareContainerStorageMB(hardware) == 5'500'000,
                   "verified_quota_root_reports_its_whole_fresh_sample");
    }
  }

  {
    for (uint64_t physical : {4096ULL, 8192ULL, 16384ULL, 17408ULL})
    {
      auto read = [physical](const String& path, uint64_t& raw, uint64_t& device) {
        if (path != "/containers"_ctv) return false;
        raw = physical;
        device = 5;
        return true;
      };
      MachineHardwareProfile hardware = {};
      prodigyAppendContainerStorageFilesystems(hardware.disks, read,
          [](uint64_t, uint64_t device) { return device == 5; });
      suite.expect(hardware.disks.size() == 1 && prodigyDiskIsContainerQuotaRoot(hardware.disks[0]) &&
                       prodigyMachineHardwareContainerStorageMB(hardware) == physical,
                   "verified_quota_root_withholds_nothing_by_size");
      hardware.disks.clear();
      prodigyAppendContainerStorageFilesystems(hardware.disks, read,
          [](uint64_t, uint64_t device) { return device == 9; });
      suite.expect(hardware.disks.size() == 1 && !prodigyDiskIsContainerQuotaRoot(hardware.disks[0]) &&
                       hardware.disks[0].sizeMB == physical, "unverified_sample_never_publishes_artifact_grant");
    }
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.logicalCores = 48;
    prodigyDescribeIncompleteHardwareInventory(hardware, false, true);
    suite.expect(hardware.inventoryFailure == "hardware inventory incomplete: no memory no storage"_ctv,
                 "incomplete_inventory_names_each_missing_part");
    hardware.memory.totalMB = 257'067;
    prodigyDescribeIncompleteHardwareInventory(hardware, true, false);
    suite.expect(hardware.inventoryFailure == "hardware inventory incomplete: no addressed network interface"_ctv,
                 "incomplete_inventory_names_missing_network_addressing");
  }

  {
    String command = {};
    prodigyBuildDiskInventoryLsblkCommand(command);
    suite.expect(prodigyStringContains(command, "lsblk -J -e7 -b"), "disk_inventory_lsblk_excludes_loop_devices");
    suite.expect(prodigyStringContains(command, "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,WWN,ROTA,TRAN,LOG-SEC,PHY-SEC,MOUNTPOINTS"), "disk_inventory_lsblk_keeps_required_columns");
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.model = "Intel(R) Xeon(R)"_ctv;
    hardware.cpu.logicalCores = 8;
    hardware.memory.totalMB = 32'768;
    hardware.inventoryComplete = true;
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 12;
    hardware.network.internet.downloadMbps = 500;
    hardware.network.internet.uploadMbps = 500;
    hardware.network.internet.sourceAddress = IPAddress("10.0.0.10", false);
    hardware.captures.push_back(MachineToolCapture {
        .tool = "lsblk"_ctv,
        .phase = "inventory"_ctv,
        .command = "lsblk -J"_ctv,
        .output = "{\"blockdevices\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});

    MachineDiskHardwareProfile disk = {};
    disk.name = "nvme0n1"_ctv;
    disk.sizeMB = 512'000;
    disk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "randread"_ctv,
        .output = "{\"jobs\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});
    hardware.disks.push_back(disk);

    ClusterMachine clusterMachine = {};
    clusterMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
    prodigyApplyHardwareProfileToClusterMachine(clusterMachine, hardware);

    suite.expect(prodigyMachineHardwareInventoryReady(clusterMachine.hardware), "cluster_machine_hardware_ready");
    suite.expect(clusterMachine.totalLogicalCores == 8, "cluster_machine_total_cores_from_hardware");
    suite.expect(clusterMachine.totalMemoryMB == 32'768, "cluster_machine_total_memory_from_hardware");
    suite.expect(clusterMachine.totalStorageMB == 512'000, "cluster_machine_total_storage_from_hardware");
    suite.expect(clusterMachine.ownedLogicalCores == 6, "cluster_machine_owned_cores_reserved");
    suite.expect(clusterMachine.ownedMemoryMB == (32'768 - 4096), "cluster_machine_owned_memory_reserved");
    suite.expect(clusterMachine.ownedStorageMB == (512'000 - 4096), "cluster_machine_owned_storage_reserved");
    suite.expect(clusterMachine.hardware.captures.size() == 1, "cluster_machine_preserves_global_captures");
    suite.expect(clusterMachine.hardware.disks[0].benchmark.captures.size() == 1, "cluster_machine_preserves_disk_captures");
    suite.expect(clusterMachine.hasInternetAccess, "cluster_machine_has_internet_access_from_hardware");
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.logicalCores = 16;
    hardware.memory.totalMB = 65'536;
    hardware.inventoryComplete = true;

    MachineDiskHardwareProfile disk = {};
    disk.sizeMB = 1'024'000;
    hardware.disks.push_back(disk);
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 9;
    hardware.network.internet.downloadMbps = 800;
    hardware.network.internet.uploadMbps = 700;
    hardware.network.internet.sourceAddress = IPAddress("192.168.1.20", false);

    Machine machine = {};
    machine.ownershipMode = uint8_t(ClusterMachineOwnershipMode::hardCaps);
    machine.ownershipLogicalCoresCap = 4;
    machine.ownershipMemoryMBCap = 8192;
    machine.ownershipStorageMBCap = 204'800;
    prodigyApplyHardwareProfileToMachine(machine, hardware);

    suite.expect(machine.totalLogicalCores == 16, "machine_total_cores_from_hardware");
    suite.expect(machine.totalMemoryMB == 65'536, "machine_total_memory_from_hardware");
    suite.expect(machine.totalStorageMB == 1'024'000, "machine_total_storage_from_hardware");
    suite.expect(machine.ownedLogicalCores == 4, "machine_owned_cores_hardcap");
    suite.expect(machine.ownedMemoryMB == 8192, "machine_owned_memory_hardcap");
    suite.expect(machine.ownedStorageMB == 204'800, "machine_owned_storage_hardcap");
    suite.expect(machine.hasInternetAccess, "machine_has_internet_access_from_hardware");
  }

  {
    Machine machine = {};
    machine.totalLogicalCores = 2;
    machine.totalMemoryMB = 8192;
    machine.totalStorageMB = 51'200;
    machine.ownedLogicalCores = 0;
    machine.ownedMemoryMB = 4096;
    machine.ownedStorageMB = 47'104;

    suite.expect(prodigyMachineReadyResourcesAvailable(machine), "machine_ready_resources_use_total_cores_when_owned_zero");
  }

  {
    ClusterStatusReport report = {};
    MachineStatusReport& machine = report.machineReports.emplace_back();
    machine.cloud.schema = "aws-brain-vm"_ctv;
    machine.state = "healthy"_ctv;
    machine.isBrain = true;
    machine.cloud.cloudID = "i-0abc"_ctv;
    machine.ssh.address = "54.0.0.10"_ctv;
    machine.ssh.port = 22;
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, "54.0.0.10"_ctv, 24, "54.0.0.1"_ctv);
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
    machine.deployedContainers.push_back("c-1"_ctv);
    machine.applicationNames.push_back("radar"_ctv);
    machine.deploymentIDs.push_back("101"_ctv);
    machine.shardGroups.push_back("7"_ctv);
    machine.activeContainers = 1;
    machine.activeIsolatedLogicalCores = 2;
    machine.activeMemoryMB = 2048;
    machine.activeStorageMB = 8192;
    machine.reservedContainers = 1;
    machine.reservedIsolatedLogicalCores = 2;
    machine.reservedSharedCPUMillis = 500;
    machine.reservedMemoryMB = 1024;
    machine.reservedStorageMB = 4096;
    machine.approvedBundleSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
    machine.updateStage = "idle"_ctv;
    machine.hardware.inventoryComplete = true;
    // A Unix-epoch millisecond stamp no longer fits in 32 bits.
    machine.hardware.collectedAtMs = 1'796'776'868'186;
    machine.hardware.cpu.model = "Intel(R) Xeon(R)"_ctv;
    machine.hardware.cpu.logicalCores = 8;
    machine.hardware.memory.totalMB = 32'768;
    machine.hardware.network.internet.latencyMs = 12;
    machine.hardware.network.internet.downloadMbps = 940;
    machine.hardware.network.internet.uploadMbps = 880;
    machine.hardware.network.internet.serverName = "Example Fiber / Ashburn, VA"_ctv;
    machine.hardware.network.internet.attempted = true;
    machine.hardware.network.internet.failure = "speedtest timed out"_ctv;
    machine.hardware.benchmarkFailure = "optional hardware benchmarks deferred from boot path"_ctv;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "lsblk"_ctv,
        .phase = "inventory"_ctv,
        .output = "{\"blockdevices\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});

    String text = {};
    report.stringify(text);
    suite.expect(stringContains(text, "Machine: state=healthy role=brain cloudSchema=aws-brain-vm"), "cluster_report_includes_machine_schema");
    suite.expect(stringContains(text, "role=brain"), "cluster_report_includes_machine_role");
    suite.expect(stringContains(text, "collectedAtMs=1796776868186 inventoryComplete=1"), "cluster_report_prints_full_hardware_collection_time");
    suite.expect(stringContains(text, "benchmarksComplete=0 inventoryFailure= benchmarkFailure=optional hardware benchmarks deferred from boot path\n"),
                 "cluster_report_names_why_benchmark_figures_are_zero");
    suite.expect(stringContains(text, "attempted=1 failure=speedtest timed out\n"), "cluster_report_names_internet_benchmark_failure");
    suite.expect(stringContains(text, "placement containers=c-1 applications=radar deploymentIDs=101 shardGroups=7"), "cluster_report_includes_placement");
    suite.expect(stringContains(text, "capacity active containers=1 isolatedLogicalCores=2 sharedCPUMillis=0 memoryMB=2048 storageMB=8192 reserved containers=1 isolatedLogicalCores=2 sharedCPUMillis=500 memoryMB=1024 storageMB=4096"), "cluster_report_includes_capacity");
    suite.expect(stringContains(text, "maintenance runningProdigyVersion= approvedBundleSHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa updateStage=idle stagedBundleSHA256="), "cluster_report_includes_maintenance");
    suite.expect(stringContains(text, "tool=lsblk phase=inventory"), "cluster_report_includes_tool_capture");
    suite.expect(stringContains(text, "{\"blockdevices\":[]}"), "cluster_report_includes_tool_output");
    suite.expect(stringContains(text, "internet latencyMs=12 downloadMbps=940 uploadMbps=880 server=Example Fiber / Ashburn, VA"), "cluster_report_includes_internet_benchmark");
  }

  {
    ClusterStatusReport report = {};
    report.hasTopology = true;

    ClusterMachine& topologyMachine = report.topology.machines.emplace_back();
    topologyMachine.hardware.inventoryComplete = true;
    topologyMachine.hardware.cpu.model = "topology-cpu"_ctv;
    topologyMachine.hardware.captures.push_back(MachineToolCapture {
        .tool = "lspci"_ctv,
        .phase = "inventory"_ctv,
        .output = "topology-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile topologyDisk = {};
    topologyDisk.name = "nvme-topology"_ctv;
    topologyDisk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "topology-disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    topologyMachine.hardware.disks.push_back(topologyDisk);

    MachineStatusReport& machine = report.machineReports.emplace_back();
    machine.hardware.inventoryComplete = true;
    machine.hardware.cpu.model = "machine-cpu"_ctv;
    machine.hardware.network.internet.downloadMbps = 1234;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "dmidecode"_ctv,
        .phase = "inventory"_ctv,
        .output = "machine-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile machineDisk = {};
    machineDisk.name = "nvme-machine"_ctv;
    machineDisk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "machine-disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.disks.push_back(machineDisk);

    prodigyPrepareClusterStatusReportForTransport(report);

    suite.expect(report.topology.machines[0].hardware.captures.size() == 0, "cluster_report_transport_strips_topology_global_captures");
    suite.expect(report.topology.machines[0].hardware.disks[0].benchmark.captures.size() == 0, "cluster_report_transport_strips_topology_disk_captures");
    suite.expect(report.machineReports[0].hardware.captures.size() == 0, "cluster_report_transport_strips_machine_global_captures");
    suite.expect(report.machineReports[0].hardware.disks[0].benchmark.captures.size() == 0, "cluster_report_transport_strips_machine_disk_captures");
    suite.expect(report.topology.machines[0].hardware.cpu.model == "topology-cpu"_ctv, "cluster_report_transport_keeps_topology_summary");
    suite.expect(report.machineReports[0].hardware.cpu.model == "machine-cpu"_ctv, "cluster_report_transport_keeps_machine_summary");
    suite.expect(report.machineReports[0].hardware.network.internet.downloadMbps == 1234, "cluster_report_transport_keeps_machine_internet_summary");

    String serialized = {};
    BitseryEngine::serialize(serialized, report);
    ClusterStatusReport roundtrip = {};
    suite.expect(BitseryEngine::deserializeSafe(serialized, roundtrip), "cluster_report_transport_roundtrip");
    suite.expect(roundtrip.topology.machines.size() == 1, "cluster_report_transport_roundtrip_topology_machine_count");
    suite.expect(roundtrip.machineReports.size() == 1, "cluster_report_transport_roundtrip_machine_report_count");
    suite.expect(roundtrip.topology.machines[0].hardware.captures.size() == 0, "cluster_report_transport_roundtrip_topology_captures_cleared");
    suite.expect(roundtrip.machineReports[0].hardware.captures.size() == 0, "cluster_report_transport_roundtrip_machine_captures_cleared");
  }

  {
    ClusterTopology topology = {};
    ClusterMachine& machine = topology.machines.emplace_back();
    machine.hardware.inventoryComplete = true;
    machine.hardware.cpu.model = "topology-cpu"_ctv;
    machine.hardware.cpu.logicalCores = 12;
    machine.hardware.memory.totalMB = 65'536;
    machine.hardware.network.internet.downloadMbps = 1500;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "dmidecode"_ctv,
        .phase = "inventory"_ctv,
        .output = "global-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.cpu.captures.push_back(MachineToolCapture {
        .tool = "lscpu"_ctv,
        .phase = "inventory"_ctv,
        .output = "cpu-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile disk = {};
    disk.name = "nvme-authoritative"_ctv;
    disk.sizeMB = 2'048'000;
    disk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.disks.push_back(disk);

    String dirty = {};
    BitseryEngine::serialize(dirty, topology);

    prodigyStripMachineHardwareCapturesFromClusterTopology(topology);

    String clean = {};
    BitseryEngine::serialize(clean, topology);

    suite.expect(topology.machines[0].hardware.captures.empty(), "authoritative_topology_transport_strips_global_captures");
    suite.expect(topology.machines[0].hardware.cpu.captures.empty(), "authoritative_topology_transport_strips_cpu_captures");
    suite.expect(topology.machines[0].hardware.disks[0].benchmark.captures.empty(), "authoritative_topology_transport_strips_disk_captures");
    suite.expect(topology.machines[0].hardware.cpu.model == "topology-cpu"_ctv, "authoritative_topology_transport_keeps_cpu_summary");
    suite.expect(topology.machines[0].hardware.cpu.logicalCores == 12, "authoritative_topology_transport_keeps_core_summary");
    suite.expect(topology.machines[0].hardware.memory.totalMB == 65'536, "authoritative_topology_transport_keeps_memory_summary");
    suite.expect(topology.machines[0].hardware.network.internet.downloadMbps == 1500, "authoritative_topology_transport_keeps_network_summary");
    suite.expect(clean.size() < dirty.size(), "authoritative_topology_transport_shrinks_serialized_payload");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
