// The Mothership daemon is the single owner of Mothership's control stores.
// Every case here runs real daemon processes (this binary re-executed with
// --daemon, exactly as the mothership binary starts its own) against private
// temporary state and daemon directories, and drives them from separate
// client processes.  Nothing here needs privileges; the different-uid case
// runs only as root and otherwise reports a skip.
#include <prodigy/dev/tests/test_signal.h>
#include <prodigy/mothership/mothership.daemon.hooks.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

extern char **environ;

namespace {

struct TestSuite {
  int failed = 0;
  void expect(bool condition, const char *name)
  {
    std::fprintf(condition ? stdout : stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    std::fflush(condition ? stdout : stderr);
    if (!condition) failed += 1;
  }
};

constexpr const char *self = "/proc/self/exe";

int64_t nowMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

std::string slurp(const std::string& path)
{
  std::ifstream in(path);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

size_t occurrences(const std::string& text, const std::string& needle)
{
  size_t count = 0;
  for (size_t at = text.find(needle); at != std::string::npos; at = text.find(needle, at + needle.size())) ++count;
  return count;
}

// Signals one known child or daemon. A PID read from a missing pid file or a
// failed spawn is -1, so every signal goes through prodigyTestKill, which
// refuses PIDs at or below 1.
bool signalProcess(pid_t pid, int signal)
{
  return prodigyTestKill(pid, signal) == 0;
}

bool alive(pid_t pid)
{
  if (pid <= 0) return false;
  const std::string stat = slurp("/proc/" + std::to_string(pid) + "/stat");
  const size_t close = stat.rfind(')');
  return close != std::string::npos && close + 2 < stat.size() && stat[close + 2] != 'Z' && stat[close + 2] != 'X';
}

template <typename Predicate>
bool waitFor(int64_t timeoutMs, Predicate&& predicate)
{
  const int64_t deadline = nowMs() + timeoutMs;
  for (;;)
  {
    if (predicate()) return true;
    if (nowMs() >= deadline) return false;
    ::usleep(10'000);
  }
}

pid_t spawn(const std::vector<std::string>& arguments, const std::string& output = {})
{
  std::vector<char *> argv;
  std::string program = self;
  argv.push_back(program.data());
  std::vector<std::string> copies = arguments;
  for (std::string& argument : copies) argv.push_back(argument.data());
  argv.push_back(nullptr);
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  if (!output.empty()) posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, output.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  // Each command starts like one typed at a terminal, even when this test
  // itself runs in the background with SIGINT ignored.
  posix_spawnattr_t attributes;
  posix_spawnattr_init(&attributes);
  sigset_t defaults;
  sigemptyset(&defaults);
  sigaddset(&defaults, SIGINT);
  sigaddset(&defaults, SIGTERM);
  posix_spawnattr_setsigdefault(&attributes, &defaults);
  posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSIGDEF);
  pid_t child = -1;
  const int rc = ::posix_spawn(&child, self, &actions, &attributes, argv.data(), environ);
  posix_spawnattr_destroy(&attributes);
  posix_spawn_file_actions_destroy(&actions);
  return rc == 0 ? child : -1;
}

pid_t spawnProgram(const std::string& program, const std::vector<std::string>& arguments)
{
  std::vector<char *> argv;
  std::string name = program;
  argv.push_back(name.data());
  std::vector<std::string> copies = arguments;
  for (std::string& argument : copies) argv.push_back(argument.data());
  argv.push_back(nullptr);
  pid_t child = -1;
  return ::posix_spawn(&child, program.c_str(), nullptr, nullptr, argv.data(), environ) == 0 ? child : -1;
}

// A stand-in for the virtual-datacenter provider of one workspace: this binary
// re-executed with the provider's argv shape (`bash /proc/self/fd/N --serve
// <workspace>`), so its /proc cmdline is what the daemon checks.  It publishes
// its PID where the provider does and then waits to be killed.
pid_t spawnFakeProvider(const std::string& workspace)
{
  std::filesystem::create_directories(workspace);
  std::string bash = "bash", fd = "/proc/self/fd/3", serve = "--serve", root = workspace;
  char *argv[] = {bash.data(), fd.data(), serve.data(), root.data(), nullptr};
  pid_t child = -1;
  if (::posix_spawn(&child, self, nullptr, nullptr, argv, environ) != 0) return -1;
  std::ofstream(workspace + "/virtual-datacenter.pid") << child << "\n";
  return child;
}

int waitStatus(pid_t child)
{
  int status = 0;
  if (child <= 0) return -1;
  while (::waitpid(child, &status, 0) < 0)
    if (errno != EINTR) return -1;
  return status;
}

// Waits at most timeoutMs, then kills the child and reports it as failed.
int waitStatusFor(pid_t child, int64_t timeoutMs)
{
  if (child <= 0) return -1;
  const int64_t deadline = nowMs() + timeoutMs;
  int status = 0;
  for (;;)
  {
    const pid_t done = ::waitpid(child, &status, WNOHANG);
    if (done == child) return status;
    if (done < 0 && errno != EINTR) return -1;
    if (nowMs() >= deadline)
    {
      (void)signalProcess(child, SIGKILL);
      (void)::waitpid(child, &status, 0);
      return -1;
    }
    ::usleep(10'000);
  }
}

bool exitedZero(int status)
{
  return status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// One disposable state directory and daemon directory per case.
struct Case {
  std::string root;
  std::string state;
  std::string daemon;

  Case(const std::string& base, const char *name)
  {
    root = base + "/" + name;
    state = root + "/state";
    daemon = root + "/daemon";
    std::filesystem::create_directories(state);
    ::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", state.c_str(), 1);
    ::setenv("PRODIGY_MOTHERSHIP_DAEMON_DIR", daemon.c_str(), 1);
    ::setenv("PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS", "300", 1);
    ::setenv("PRODIGY_MOTHERSHIP_DAEMON_SECTION_WAIT_SECONDS", "60", 1);
    ::unsetenv("PRODIGY_MOTHERSHIP_DAEMON_TEST_SHUTDOWN_HOLD_MS");
  }

  std::string log(void) const { return slurp(daemon + "/daemon.log"); }
  size_t starts(void) const { return occurrences(log(), "start pid="); }

  pid_t daemonPid(void) const
  {
    const std::string text = slurp(daemon + "/daemon.pid");
    return text.empty() ? -1 : pid_t(std::strtol(text.c_str(), nullptr, 10));
  }

  // Leaves no daemon behind, whatever the case did.
  void stop(void) const
  {
    const pid_t pid = daemonPid();
    const pid_t stopper = ::fork();
    if (stopper == 0)
    {
      const int null = ::open("/dev/null", O_WRONLY);
      if (null >= 0) ::dup2(null, STDOUT_FILENO);
      ::_exit(MothershipDaemon::stopCommand());
    }
    (void)waitStatusFor(stopper, 15'000);
    if (alive(pid)) (void)signalProcess(pid, SIGKILL);
    (void)waitFor(5'000, [&] { return !alive(pid); });
  }
};

String text(const std::string& value)
{
  String result;
  result.assign(value.c_str());
  return result;
}

MothershipProdigyCluster testCluster(const char *name)
{
  MothershipProdigyCluster cluster = {};
  cluster.name.assign(name);
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.nBrains = 2;
  cluster.test.specified = true;
  cluster.test.machineCount = 3;
  cluster.test.storageDeviceCount = 2;
  cluster.test.storageDeviceMB = 768;
  cluster.test.brainBootstrapFamily = MothershipClusterTestBootstrapFamily::private6;
  cluster.test.enableFakeIpv4Boundary = false;
  cluster.sharedCPUOvercommitPermille = 1250;
  cluster.bgp.specified = true;
  cluster.bgp.config.enabled = false;
  cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  return cluster;
}

// ---- client modes (each is one Mothership-like command process) -------------

bool readAbsent(const std::string& state, String& failure)
{
  MothershipClusterRegistry registry(text(state + "/clusters"));
  MothershipProdigyCluster cluster = {};
  return !registry.getCluster("absent"_ctv, cluster, &failure) && failure == "record not found"_ctv;
}

int clientRead(const std::string& state)
{
  MothershipDaemon::installClient();
  String failure;
  if (!readAbsent(state, failure))
  {
    std::fprintf(stderr, "client-read failure: %s\n", failure.c_str());
    return 1;
  }
  std::printf("client-read ok\n");
  return 0;
}

// Many store operations over several families of each store.
int clientChurn(const std::string& state, const char *rounds)
{
  MothershipDaemon::installClient();
  MothershipClusterRegistry registry(text(state + "/clusters"));
  MothershipProviderCredentialRegistry credentials(text(state + "/provider_credentials"));
  MothershipACMEAccountRegistry accounts(text(state + "/acme_accounts"));
  const unsigned long count = std::strtoul(rounds, nullptr, 10);
  for (unsigned long round = 0; round < count; ++round)
  {
    String failure;
    Vector<MothershipProdigyCluster> clusters;
    Vector<MothershipProviderCredential> credentialList;
    Vector<MothershipACMEAccount> accountList;
    MothershipProdigyCluster cluster = {};
    if (!registry.listClusters(clusters, &failure) ||
        !credentials.listCredentials(credentialList, &failure) ||
        !accounts.listAccounts(accountList, &failure))
    {
      std::fprintf(stderr, "client-churn list failure: %s\n", failure.c_str());
      return 1;
    }
    if (registry.getClusterByIdentity("0x00000000000000000000000000000001"_ctv, cluster, &failure) ||
        std::strstr(failure.c_str(), "daemon") != nullptr || std::strstr(failure.c_str(), "locked") != nullptr)
    {
      std::fprintf(stderr, "client-churn lookup failure: %s\n", failure.c_str());
      return 1;
    }
  }
  return 0;
}

// One write to (or read of) a key in a one-family store of its own, so a case
// can hold that store's open behind its format lock.  Exit 0 written (or
// present), 2 refused as held past the section wait, 3 absent, 1 otherwise.
int clientStoreWrite(const std::string& store, const char *key)
{
  MothershipDaemon::installClient();
  MothershipInlineTidesDB db(text(store), TidesDB::Durability::inherit, {"values"});
  String failure;
  if (db.write("values"_ctv, text(key), "written"_ctv, &failure)) return 0;
  std::fprintf(stderr, "client-store-write %s: %s\n", key, failure.c_str());
  return std::strstr(failure.c_str(), "past the section wait") != nullptr ? 2 : 1;
}

int clientStoreRead(const std::string& store, const char *key)
{
  MothershipDaemon::installClient();
  MothershipInlineTidesDB db(text(store), TidesDB::Durability::inherit, {"values"});
  String failure, value;
  if (db.read("values"_ctv, text(key), value, &failure)) return value == "written"_ctv ? 0 : 1;
  if (failure == "record not found"_ctv) return 3;
  std::fprintf(stderr, "client-store-read %s: %s\n", key, failure.c_str());
  return 1;
}

// A long command: it keeps its daemon connection (outside any section) for
// holdMs between two store operations.
int clientHold(const std::string& state, const char *holdMs, const char *ready)
{
  MothershipDaemon::installClient();
  String failure;
  if (!readAbsent(state, failure)) { std::fprintf(stderr, "client-hold first: %s\n", failure.c_str()); return 1; }
  if (ready[0] != '\0')
  {
    FILE *marker = std::fopen(ready, "w");
    if (marker) std::fclose(marker);
  }
  ::usleep(useconds_t(std::strtoul(holdMs, nullptr, 10) * 1000));
  if (!readAbsent(state, failure)) { std::fprintf(stderr, "client-hold second: %s\n", failure.c_str()); return 1; }
  std::printf("client-hold ok\n");
  return 0;
}

// Opens a registry section and then never finishes: the case kills it.
int clientSectionHang(const std::string& state, const char *ready)
{
  MothershipDaemon::installClient();
  String failure;
  if (!readAbsent(state, failure)) return 1;
  MothershipStoreSection section;
  if (!readAbsent(state, failure)) return 1;
  FILE *marker = std::fopen(ready, "w");
  if (marker) std::fclose(marker);
  for (;;) ::pause();
}

int clientCreateTestCluster(const std::string& state, const char *name)
{
  MothershipDaemon::installClient();
  MothershipClusterRegistry registry(text(state + "/clusters"));
  String failure;
  MothershipProdigyCluster stored = {};
  if (!registry.createCluster(testCluster(name), &stored, &failure))
  {
    std::fprintf(stderr, "createCluster failure: %s\n", failure.c_str());
    return 1;
  }
  return 0;
}

int clientRemoveCluster(const std::string& state, const char *name)
{
  MothershipDaemon::installClient();
  MothershipClusterRegistry registry(text(state + "/clusters"));
  String failure;
  if (!registry.removeCluster(text(name), &failure))
  {
    std::fprintf(stderr, "removeCluster failure: %s\n", failure.c_str());
    return 1;
  }
  return 0;
}

// A clusterReport that read the record before its Brain round trip, while
// setTestClusterMachineCount changed the record meanwhile: the refresh must
// persist only what it observed.
int clientRefreshRace(const std::string& state)
{
  MothershipDaemon::installClient();
  MothershipClusterRegistry registry(text(state + "/clusters"));
  String failure;
  MothershipProdigyCluster created = {};
  if (!registry.createCluster(testCluster("race"), &created, &failure)) { std::fprintf(stderr, "create: %s\n", failure.c_str()); return 1; }

  MothershipProdigyCluster reportSnapshot = {};
  if (!registry.getCluster("race"_ctv, reportSnapshot, &failure)) return 1;

  const pid_t resize = ::fork();
  if (resize == 0)
  {
    MothershipClusterRegistry other(text(state + "/clusters"));
    MothershipProdigyCluster current = {};
    String why;
    if (!other.getCluster("race"_ctv, current, &why)) ::_exit(1);
    current.test.machineCount = 4;
    if (!other.upsertCluster(current, nullptr, &why)) { std::fprintf(stderr, "resize: %s\n", why.c_str()); ::_exit(1); }
    ::_exit(0);
  }
  if (!exitedZero(waitStatus(resize))) return 1;

  reportSnapshot.lastRefreshMs = 12'345;
  reportSnapshot.lastRefreshFailure.assign("brain unreachable");
  if (!registry.persistClusterObservation(reportSnapshot, false, nullptr, &failure)) { std::fprintf(stderr, "observe: %s\n", failure.c_str()); return 1; }

  MothershipProdigyCluster after = {};
  if (!registry.getCluster("race"_ctv, after, &failure)) return 1;
  std::printf("machineCount=%u lastRefreshMs=%llu failure=%s\n", unsigned(after.test.machineCount),
              (unsigned long long)after.lastRefreshMs, after.lastRefreshFailure.c_str());
  return after.test.machineCount == 4 && after.lastRefreshMs == 12'345 && after.lastRefreshFailure == "brain unreachable"_ctv ? 0 : 2;
}

// Speaks the protocol without the client's own peer check, so only the
// daemon's check stands between a foreign uid and the stores.
int rawHello(const std::string& socketPath)
{
  ::signal(SIGPIPE, SIG_IGN);
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
  if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr *>(&address), socklen_t(sizeof(address))) != 0) return 10;
  MothershipDaemon::Writer out;
  out.u8(uint8_t(MothershipDaemon::Op::hello));
  out.u32(MothershipDaemon::protocolVersion);
  out.text(MothershipDaemon::executableIdentity());
  out.text(MothershipDaemon::executableDigest());
  out.text(std::string());
  out.u8(uint8_t(MothershipDaemon::Intent::session));
  struct timeval timeout = {5, 0};
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  std::string reply;
  const bool answered = MothershipDaemon::sendFrame(fd, out.bytes) && MothershipDaemon::receiveFrame(fd, reply);
  ::close(fd);
  return answered ? 11 : 0;
}

// ---- cases ------------------------------------------------------------------

void testSingleInstanceRace(TestSuite& suite, const std::string& base)
{
  Case c(base, "single-instance");
  std::vector<pid_t> clients;
  for (int index = 0; index < 24; ++index) clients.push_back(spawn({"client-read", c.state}));
  int succeeded = 0;
  for (pid_t client : clients) succeeded += exitedZero(waitStatus(client)) ? 1 : 0;
  suite.expect(succeeded == 24, "24 concurrent commands on a cold state directory all reach the stores");
  suite.expect(c.starts() == 1, "the concurrent commands started exactly one daemon");

  // Daemons launched directly (a crash-recovery restart racing another) also
  // resolve to one: only the lock holder serves.
  const pid_t first = c.daemonPid();
  std::vector<pid_t> daemons;
  for (int index = 0; index < 8; ++index) daemons.push_back(spawn({"--daemon", c.daemon}));
  for (pid_t daemon : daemons) (void)waitStatus(daemon);
  suite.expect(c.starts() == 1 && alive(first), "directly launched rival daemons leave the lock holder as the only daemon");
  c.stop();
}

// Each command gets its own daemon connection thread; every one of them must
// reach the same store handles safely.
void testManyConnectionThreads(TestSuite& suite, const std::string& base)
{
  Case c(base, "many-threads");
  std::vector<pid_t> clients;
  for (int index = 0; index < 32; ++index) clients.push_back(spawn({"client-churn", c.state, "40"}));
  int succeeded = 0;
  for (pid_t client : clients) succeeded += exitedZero(waitStatusFor(client, 60'000)) ? 1 : 0;
  suite.expect(succeeded == 32, "32 concurrent commands of 40 rounds each over every store all complete");
  suite.expect(exitedZero(waitStatusFor(spawn({"client-read", c.state}), 10'000)), "the daemon still serves afterwards");
  const pid_t daemon = c.daemonPid();
  c.stop();
  if (alive(daemon)) (void)signalProcess(daemon, SIGKILL);
}

void testCrashRecovery(TestSuite& suite, const std::string& base)
{
  Case c(base, "crash-recovery");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the daemon");
  const pid_t first = c.daemonPid();
  (void)signalProcess(first, SIGKILL);
  (void)waitFor(5'000, [&] { return !alive(first); });
  suite.expect(std::filesystem::exists(c.daemon + "/sock"), "a killed daemon leaves its socket behind");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "the next command recovers past the stale socket");
  suite.expect(c.starts() == 2 && c.daemonPid() != first && alive(c.daemonPid()), "a fresh daemon replaced the killed one");
  c.stop();
}

void testStatusDuringLongCommand(TestSuite& suite, const std::string& base)
{
  Case c(base, "concurrent");
  const std::string ready = c.root + "/hold.ready";
  const pid_t holder = spawn({"client-hold", c.state, "3000", ready});
  (void)waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  const int64_t started = nowMs();
  const bool read = exitedZero(waitStatus(spawn({"client-read", c.state})));
  const int64_t took = nowMs() - started;
  std::printf("INFO: read during a long command took %lld ms\n", (long long)took);
  suite.expect(read && took < 1'500 && alive(holder), "a status read completes while a long command runs");
  suite.expect(exitedZero(waitStatus(holder)), "the long command completes too");
  c.stop();
}

void testDisconnectReleasesSection(TestSuite& suite, const std::string& base)
{
  Case c(base, "disconnect");
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_SECTION_WAIT_SECONDS", "8", 1);
  const std::string ready = c.root + "/section.ready";
  const pid_t hung = spawn({"client-section-hang", c.state, ready});
  const bool holding = waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  (void)signalProcess(hung, SIGKILL);
  (void)waitStatus(hung);
  const int64_t started = nowMs();
  const bool read = exitedZero(waitStatus(spawn({"client-read", c.state})));
  const int64_t took = nowMs() - started;
  std::printf("INFO: read after a killed section holder took %lld ms\n", (long long)took);
  suite.expect(holding && read && took < 3'000, "a command killed inside a registry section releases it at once");
  c.stop();
}

void testIdleExit(TestSuite& suite, const std::string& base)
{
  Case c(base, "idle");
  // Test clusters' provider workspaces live under this case, by cluster name.
  const std::string workspaces = c.root + "/workspaces";
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_WORKSPACES", workspaces.c_str(), 1);
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS", "1", 1);
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the idle-test daemon");
  const pid_t first = c.daemonPid();
  suite.expect(waitFor(8'000, [&] { return !alive(first); }) && c.log().find("reason=idle") != std::string::npos,
               "an idle daemon exits after the idle timeout");
  suite.expect(!std::filesystem::exists(c.daemon + "/sock") && !std::filesystem::exists(c.daemon + "/daemon.pid"),
               "an idle exit removes its socket and pid file");

  // A running command keeps it up however long it runs.
  const std::string ready = c.root + "/idle.ready";
  const pid_t holder = spawn({"client-hold", c.state, "4000", ready});
  (void)waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  const pid_t second = c.daemonPid();
  ::usleep(3'000'000);
  suite.expect(alive(second), "the daemon does not idle out while a command is connected");
  suite.expect(exitedZero(waitStatus(holder)), "the long command completed");
  suite.expect(waitFor(8'000, [&] { return !alive(second); }), "the daemon idles out once the command has finished");

  // A test cluster record alone runs nothing (its provider never started, or
  // exited and left the record for removeCluster): it must not hold the
  // daemon, or every such record leaks one for good.
  suite.expect(exitedZero(waitStatus(spawn({"client-create-test-cluster", c.state, "idle-record"}))),
               "a test cluster record without a provider is registered");
  const pid_t third = c.daemonPid();
  suite.expect(waitFor(12'000, [&] { return !alive(third); }) && occurrences(c.log(), "reason=idle") == 3,
               "the daemon idles out while its only test cluster runs no provider");

  // A test cluster whose provider runs keeps it up.
  const pid_t provider = spawnFakeProvider(workspaces + "/idle-owner");
  suite.expect(provider > 0, "a stand-in provider runs for the second test cluster");
  suite.expect(exitedZero(waitStatus(spawn({"client-create-test-cluster", c.state, "idle-owner"}))),
               "a test cluster with a running provider is registered");
  const pid_t fourth = c.daemonPid();
  ::usleep(3'500'000);
  suite.expect(alive(fourth), "the daemon does not idle out while a registered test cluster's provider runs");

  // A PID that names some other process is not this workspace's provider.
  std::ofstream(workspaces + "/idle-owner/virtual-datacenter.pid") << ::getpid() << "\n";
  suite.expect(waitFor(12'000, [&] { return !alive(fourth); }),
               "the daemon idles out once the published PID is no longer the workspace's provider");
  std::ofstream(workspaces + "/idle-owner/virtual-datacenter.pid") << provider << "\n";

  // And the provider's exit releases it, though the record remains.
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts a daemon beside the running provider");
  const pid_t fifth = c.daemonPid();
  ::usleep(3'500'000);
  suite.expect(alive(fifth), "the restarted daemon again outlives the running provider");
  (void)signalProcess(provider, SIGKILL);
  (void)waitStatus(provider);
  suite.expect(waitFor(12'000, [&] { return !alive(fifth); }),
               "the daemon idles out once the provider has exited, though its record remains");
  c.stop();
  ::unsetenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_WORKSPACES");
}

// Deleting a state directory ends its daemon at once, even one that a running
// test cluster provider would otherwise hold past its idle timeout.
void testStateDirectoryRemoved(TestSuite& suite, const std::string& base)
{
  Case c(base, "state-removed");
  const std::string workspaces = c.root + "/workspaces";
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_WORKSPACES", workspaces.c_str(), 1);
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS", "1", 1);
  const pid_t provider = spawnFakeProvider(workspaces + "/state-owner");
  suite.expect(exitedZero(waitStatus(spawn({"client-create-test-cluster", c.state, "state-owner"}))),
               "a test cluster with a running provider is registered");
  const pid_t daemon = c.daemonPid();
  ::usleep(2'500'000);
  suite.expect(alive(daemon), "the running provider holds the daemon past its idle timeout");
  std::error_code ignored;
  std::filesystem::remove_all(c.state, ignored);
  suite.expect(waitFor(3'000, [&] { return !alive(daemon); }) &&
                   c.log().find("reason=state directory removed") != std::string::npos,
               "the daemon exits once its state directory is deleted");
  (void)signalProcess(provider, SIGKILL);
  (void)waitStatus(provider);
  c.stop();
  ::unsetenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_WORKSPACES");
}

void testShutdownRace(TestSuite& suite, const std::string& base)
{
  Case c(base, "shutdown-race");
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS", "1", 1);
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_TEST_SHUTDOWN_HOLD_MS", "1500", 1);
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the shutdown-race daemon");
  const pid_t first = c.daemonPid();
  ::unsetenv("PRODIGY_MOTHERSHIP_DAEMON_TEST_SHUTDOWN_HOLD_MS");
  const bool shuttingDown = waitFor(8'000, [&] { return c.log().find("shutdown pid=") != std::string::npos; });
  // The daemon is still listening but refusing: this command must wait for it
  // to finish and start a successor instead of failing.
  const bool read = exitedZero(waitStatus(spawn({"client-read", c.state})));
  suite.expect(shuttingDown && read, "a command arriving during a daemon's shutdown succeeds");
  suite.expect(!alive(first) && c.starts() == 2, "a successor daemon serves it after the old one exits");
  c.stop();
}

void testTerminateCancelsCommands(TestSuite& suite, const std::string& base)
{
  Case c(base, "terminate");
  const std::string ready = c.root + "/terminate.ready";
  const pid_t holder = spawn({"client-hold", c.state, "30000", ready});
  (void)waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  const pid_t daemon = c.daemonPid();
  const int64_t started = nowMs();
  (void)signalProcess(daemon, SIGTERM);
  const int status = waitStatus(holder);
  const bool exited = waitFor(12'000, [&] { return !alive(daemon); });
  std::printf("INFO: SIGTERM ended the daemon in %lld ms\n", (long long)(nowMs() - started));
  suite.expect(status >= 0 && WIFSIGNALED(status) && WTERMSIG(status) == SIGINT, "SIGTERM interrupts each running command like Ctrl-C");
  suite.expect(exited && c.log().find("reason=terminated") != std::string::npos, "the terminated daemon then exits");
  c.stop();
}

void testVersionMismatchDrains(TestSuite& suite, const std::string& base)
{
  Case c(base, "version");
  const std::string other = c.root + "/mothership-next";
  std::filesystem::copy_file(self, other);
  {
    std::ofstream append(other, std::ios::app | std::ios::binary);
    append.put('\n');
  }
  ::chmod(other.c_str(), 0700);

  const std::string ready = c.root + "/version.ready";
  const std::string done = c.root + "/version.old-done";
  const pid_t oldCommand = spawn({"client-hold", c.state, "2000", ready});
  (void)waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  const pid_t oldDaemon = c.daemonPid();
  const int64_t started = nowMs();
  const pid_t newCommand = spawnProgram(other, {"client-read", c.state});
  const bool oldOk = exitedZero(waitStatus(oldCommand));
  const int64_t oldFinished = nowMs();
  const bool newOk = exitedZero(waitStatus(newCommand));
  const int64_t newFinished = nowMs();
  const std::string log = c.log();
  std::printf("INFO: old command finished at +%lld ms, new command at +%lld ms\n",
              (long long)(oldFinished - started), (long long)(newFinished - started));
  suite.expect(oldOk, "a draining daemon serves its admitted command to completion");
  suite.expect(newOk && newFinished >= oldFinished, "a command from a different binary waits for the drain, then succeeds");
  suite.expect(log.find("drain requested") != std::string::npos && !alive(oldDaemon) && c.starts() == 2,
               "a binary mismatch drains the old daemon and starts a new one");
  const std::string oldDigest = MothershipDaemon::executableDigest();
  std::string newDigest;
  (void)MothershipDaemon::sha256File(other, newDigest);
  suite.expect(occurrences(log, "sha256=" + oldDigest) == 1 && occurrences(log, "sha256=" + newDigest) == 1,
               "the successor daemon runs the new binary");
  c.stop();
}

// Holds a store's format lock the way a predecessor daemon still closing it
// would, so the daemon's open of that store waits (up to its 30 s handoff
// bound) on that store's thread.
struct StoreFormatLock {
  int fd = -1;
  explicit StoreFormatLock(const std::string& store)
  {
    fd = ::open((store + ".store-format.lock").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0 && ::flock(fd, LOCK_EX | LOCK_NB) != 0) { ::close(fd); fd = -1; }
  }
  void release(void) { if (fd >= 0) { ::close(fd); fd = -1; } }
  ~StoreFormatLock() { release(); }
};

// While one store's open is held (a rewrite, a repair or a predecessor's lock
// handoff), a command on another store is served at once.
void testStoreIsolation(TestSuite& suite, const std::string& base)
{
  Case c(base, "store-isolation");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the isolation-test daemon");
  const std::string slow = c.state + "/slow";
  StoreFormatLock held(slow);
  suite.expect(held.fd >= 0, "the slow store's format lock is held");
  const pid_t blocked = spawn({"client-store-write", slow, "first"});
  ::usleep(300'000);
  const int64_t started = nowMs();
  const int status = waitStatusFor(spawn({"client-read", c.state}), 6'000);
  const int64_t took = nowMs() - started;
  const bool stillBlocked = alive(blocked);
  std::printf("store-isolation: other-store read took %lld ms, slow store still opening=%d\n", (long long)took, int(stillBlocked));
  suite.expect(exitedZero(status) && took < 1'500 && stillBlocked,
               "a command on another store completes while one store's open is held");
  held.release();
  suite.expect(exitedZero(waitStatusFor(blocked, 35'000)), "the held store's command completes once its open does");
  c.stop();
}

// A queued command whose deadline passes before its operation starts is told
// the store was held past the section wait, and its operation never runs; one
// that started completes.  The release of the held open is swept across the
// queued command's deadline so both outcomes, and the boundary, occur.
void testCancelledOperationNeverRuns(TestSuite& suite, const std::string& base)
{
  Case c(base, "cancel-race");
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_SECTION_WAIT_SECONDS", "1", 1);
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the cancel-race daemon");
  const int64_t offsets[] = {600, 850, 950, 1'000, 1'050, 1'100, 1'200, 1'600};
  uint32_t refused = 0, written = 0, consistent = 0, rounds = 0;
  for (int64_t offset : offsets)
  {
    const std::string store = c.state + "/race" + std::to_string(rounds);
    StoreFormatLock held(store);
    if (held.fd < 0) break;
    const pid_t head = spawn({"client-store-write", store, "head"});
    ::usleep(200'000);
    const pid_t queued = spawn({"client-store-write", store, "queued"});
    ::usleep(useconds_t(offset * 1000));
    held.release();
    const int headStatus = waitStatusFor(head, 35'000);
    const int queuedStatus = waitStatusFor(queued, 35'000);
    const int present = waitStatusFor(spawn({"client-store-read", store, "queued"}), 10'000);
    const bool queuedWrote = WIFEXITED(queuedStatus) && WEXITSTATUS(queuedStatus) == 0;
    const bool queuedRefused = WIFEXITED(queuedStatus) && WEXITSTATUS(queuedStatus) == 2;
    const bool keyPresent = WIFEXITED(present) && WEXITSTATUS(present) == 0;
    const bool keyAbsent = WIFEXITED(present) && WEXITSTATUS(present) == 3;
    std::printf("cancel-race: release at %lld ms: head=%d queued=%s key=%s\n", (long long)offset, int(exitedZero(headStatus)),
                queuedWrote ? "written" : (queuedRefused ? "refused" : "other"), keyPresent ? "present" : (keyAbsent ? "absent" : "unknown"));
    if (exitedZero(headStatus) && ((queuedWrote && keyPresent) || (queuedRefused && keyAbsent))) ++consistent;
    refused += queuedRefused ? 1 : 0;
    written += queuedWrote ? 1 : 0;
    ++rounds;
  }
  suite.expect(rounds == 8 && consistent == rounds, "every refused queued write left no record and every accepted one is stored");
  suite.expect(refused > 0 && written > 0, "the sweep produced both refused and completed queued writes");
  c.stop();
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_SECTION_WAIT_SECONDS", "60", 1);
}

// A daemon that holds the lock and whose socket takes connections but never
// answers (stuck, or still warming its stores): a command must give up after
// its start wait instead of waiting in its hello forever.
void testSilentDaemon(TestSuite& suite, const std::string& base)
{
  Case c(base, "silent-daemon");
  ::setenv("PRODIGY_MOTHERSHIP_DAEMON_START_WAIT_SECONDS", "2", 1);
  std::filesystem::create_directories(c.daemon);
  ::chmod(c.daemon.c_str(), 0700);
  int lockFD = -1;
  const bool locked = MothershipDaemon::tryLock(c.daemon + "/lock", lockFD);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  const std::string socketPath = c.daemon + "/sock";
  std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
  const bool listening = listener >= 0 && ::bind(listener, reinterpret_cast<sockaddr *>(&address), socklen_t(sizeof(address))) == 0 &&
                         ::listen(listener, 64) == 0;
  suite.expect(locked && listening, "a silent stand-in daemon holds the lock and listens");
  const int64_t started = nowMs();
  const int status = waitStatusFor(spawn({"client-read", c.state}), 20'000);
  const int64_t took = nowMs() - started;
  suite.expect(status != -1 && !exitedZero(status) && took < 15'000,
               "a command gives up on a daemon that never answers its hello");
  if (listener >= 0) ::close(listener);
  if (lockFD >= 0) ::close(lockFD);
  (void)::unlink(socketPath.c_str());
  ::unsetenv("PRODIGY_MOTHERSHIP_DAEMON_START_WAIT_SECONDS");
}

void testPermissions(TestSuite& suite, const std::string& base)
{
  {
    Case c(base, "private-dir");
    std::filesystem::create_directories(c.daemon);
    ::chmod(c.daemon.c_str(), 0755);
    const std::string output = c.root + "/out";
    const bool read = exitedZero(waitStatus(spawn({"client-read", c.state}, output)));
    suite.expect(!read && c.starts() == 0, "a command refuses a daemon directory other users can enter");
  }

  if (::geteuid() != 0)
  {
    std::printf("SKIP: different-uid rejection needs root to switch uid\n");
    return;
  }
  Case c(base, "foreign-uid");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the uid-test daemon");
  // Open the filesystem path to everyone: only the peer-credential check is left.
  ::chmod(base.c_str(), 0711);
  ::chmod(c.root.c_str(), 0755);
  ::chmod(c.daemon.c_str(), 0711);
  ::chmod((c.daemon + "/sock").c_str(), 0777);
  const pid_t foreign = ::fork();
  if (foreign == 0)
  {
    if (::setgid(65534) != 0 || ::setuid(65534) != 0) ::_exit(20);
    ::_exit(rawHello(c.daemon + "/sock"));
  }
  const int status = waitStatus(foreign);
  suite.expect(exitedZero(status), "the daemon refuses a peer with a different uid before answering");
  suite.expect(c.log().find("refused a peer with a different uid") != std::string::npos, "the refusal is logged");
  ::chmod(c.daemon.c_str(), 0700);
  ::chmod(base.c_str(), 0700);
  c.stop();
}

void testStoreDescriptorsCloseOnExec(TestSuite& suite, const std::string& base)
{
  Case c(base, "cloexec");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the cloexec-test daemon");
  // Writes make TidesDB's background threads open more files.
  suite.expect(exitedZero(waitStatus(spawn({"client-create-test-cluster", c.state, "cloexec"}))), "a write lands");
  suite.expect(exitedZero(waitStatus(spawn({"client-remove-cluster", c.state, "cloexec"}))), "a removal lands");
  const pid_t daemon = c.daemonPid();
  size_t storeDescriptors = 0;
  std::vector<std::string> inheritable;
  auto inspect = [&] {
    storeDescriptors = 0;
    inheritable.clear();
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/" + std::to_string(daemon) + "/fd", error))
    {
      std::error_code ignored;
      const std::string target = std::filesystem::read_symlink(entry.path(), ignored).string();
      if (target.rfind(c.state, 0) != 0) continue;
      ++storeDescriptors;
      const std::string info = slurp("/proc/" + std::to_string(daemon) + "/fdinfo/" + entry.path().filename().string());
      const size_t at = info.find("flags:");
      const unsigned long flags = at == std::string::npos ? 0 : std::strtoul(info.c_str() + at + 6, nullptr, 8);
      if ((flags & O_CLOEXEC) == 0) inheritable.push_back(target);
    }
    return storeDescriptors > 0 && inheritable.empty();
  };
  // The daemon marks descriptors its stores' background threads open within
  // one service-loop pass.
  const bool marked = waitFor(3'000, inspect);
  for (const std::string& target : inheritable) std::fprintf(stderr, "inheritable store descriptor: %s\n", target.c_str());
  std::printf("INFO: daemon holds %zu store descriptors\n", storeDescriptors);
  suite.expect(marked, "every store descriptor the daemon holds is close-on-exec");

  // A command itself never holds a store descriptor.
  const std::string ready = c.root + "/cloexec.ready";
  const pid_t holder = spawn({"client-hold", c.state, "1000", ready});
  (void)waitFor(10'000, [&] { return std::filesystem::exists(ready); });
  size_t commandStoreDescriptors = 0;
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator("/proc/" + std::to_string(holder) + "/fd", error))
  {
    std::error_code ignored;
    if (std::filesystem::read_symlink(entry.path(), ignored).string().rfind(c.state, 0) == 0) ++commandStoreDescriptors;
  }
  suite.expect(exitedZero(waitStatus(holder)) && commandStoreDescriptors == 0, "a running command holds no store descriptor");
  c.stop();
}

void testRefreshKeepsConcurrentChange(TestSuite& suite, const std::string& base)
{
  Case c(base, "refresh-race");
  const std::string output = c.root + "/out";
  const int status = waitStatus(spawn({"client-refresh-race", c.state}, output));
  std::printf("INFO: %s", slurp(output).c_str());
  suite.expect(exitedZero(status), "a refresh persisted after a concurrent machine-count change keeps that change");
  c.stop();
}

void testFreshStoreDirectory(TestSuite& suite, const std::string& base)
{
  // The first command against a state directory that does not exist yet takes
  // a registry file lock before the daemon has created the store directory.
  Case c(base, "fresh-store");
  const std::string fresh = c.root + "/never-created/mothership.tidesdb";
  ::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", fresh.c_str(), 1);
  const std::string output = c.root + "/out";
  const int created = waitStatus(spawn({"client-create-test-cluster", fresh, "fresh"}, output));
  std::printf("INFO: %s", slurp(output).c_str());
  suite.expect(exitedZero(created), "the first createCluster in a fresh state directory takes its registry locks");
  suite.expect(exitedZero(waitStatus(spawn({"client-remove-cluster", fresh, "fresh"}))), "the fresh-store cluster is removed");
  c.stop();
}

// The stop command waits for the daemon process to finish. The daemon is not
// the command's child: it is adopted by whatever reaps orphans, which inside a
// PID namespace is that namespace's init and need not reap at all. This test
// makes itself the adopter (a child subreaper) and does not reap, so the
// exited daemon stays a zombie that kill(pid, 0) still finds.
void testStopTreatsZombieDaemonAsExited(TestSuite& suite, const std::string& base)
{
  // The check itself, on a zombie this test owns.
  const pid_t zombie = ::fork();
  if (zombie == 0) ::_exit(0);
  (void)waitFor(5'000, [&] { return !alive(zombie); });
  suite.expect(zombie > 1 && prodigyTestKill(zombie, 0) == 0 && prodigyProcessFinished(zombie),
               "a zombie still answers a signal-0 probe but counts as finished");
  (void)waitStatus(zombie);
  suite.expect(prodigyProcessFinished(zombie), "a reaped pid counts as finished");
  suite.expect(!prodigyProcessFinished(::getpid()), "a running process does not count as finished");

  if (::prctl(PR_SET_CHILD_SUBREAPER, 1) != 0)
  {
    std::printf("SKIP: cannot become a child subreaper: %s\n", std::strerror(errno));
    return;
  }
  Case c(base, "zombie-stop");
  suite.expect(exitedZero(waitStatus(spawn({"client-read", c.state}))), "a command starts the zombie-test daemon");
  const pid_t daemon = c.daemonPid();
  const std::string status = slurp("/proc/" + std::to_string(daemon) + "/status");
  suite.expect(daemon > 1 && status.find("PPid:\t" + std::to_string(::getpid()) + "\n") != std::string::npos,
               "this test, which does not reap, adopted the daemon");
  const std::string output = c.root + "/stop.out";
  const int64_t started = nowMs();
  const pid_t stopper = ::fork();
  if (stopper == 0)
  {
    const int out = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out >= 0) ::dup2(out, STDOUT_FILENO);
    const int rc = MothershipDaemon::stopCommand();
    std::fflush(stdout);
    ::_exit(rc);
  }
  const int stopped = waitStatusFor(stopper, 15'000);
  const int64_t elapsed = nowMs() - started;
  const bool leftZombie = daemon > 1 && prodigyTestKill(daemon, 0) == 0 && !alive(daemon);
  std::printf("INFO: stop returned after %lld ms; %s", (long long)elapsed, slurp(output).c_str());
  suite.expect(exitedZero(stopped) && slurp(output).find("stop success=1 running=1") != std::string::npos,
               "stop reports the daemon stopped");
  suite.expect(leftZombie, "the exited daemon is still an unreaped zombie when stop returns");
  // The wait is bounded at 10 s; an exited daemon must end it long before.
  suite.expect(elapsed < 5'000, "stop does not wait out its bound on a zombie daemon");
  if (daemon > 1) (void)::waitpid(daemon, nullptr, WNOHANG);
  (void)::prctl(PR_SET_CHILD_SUBREAPER, 0);
  c.stop();
}

} // namespace

int main(int argc, char **argv)
{
  if (prodigyTestSelectorsKnown("PRODIGY_MOTHERSHIP_DAEMON_UNIT_ONLY", {
        "cancel-race",
        "cloexec",
        "concurrent",
        "crash-recovery",
        "disconnect",
        "fresh-store",
        "idle",
        "many-threads",
        "permissions",
        "refresh-race",
        "shutdown-race",
        "silent-daemon",
        "single-instance",
        "state-removed",
        "store-isolation",
        "terminate",
        "version",
        "zombie-stop"}) == false) return 2;
  if (argc >= 2 && std::strcmp(argv[1], MothershipDaemon::daemonFlag) == 0)
  {
    // The production hooks, except that a case may place its test clusters'
    // provider workspaces in its own directory, by cluster name (Mothership
    // derives them under the root-owned /var/lib/prodigy-test-clusters).
    const char *workspaces = std::getenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_WORKSPACES");
    if (workspaces == nullptr || workspaces[0] == '\0') return MothershipDaemon::daemonMain(argc, argv, mothershipDaemonHooks());
    const std::string root = workspaces;
    return MothershipDaemon::daemonMain(argc, argv, mothershipDaemonHooks([root](const MothershipProdigyCluster& cluster) {
      return root + "/" + std::string(reinterpret_cast<const char *>(cluster.name.data()), cluster.name.size());
    }));
  }
  if (argc == 4 && std::strcmp(argv[2], "--serve") == 0)
  {
    for (;;) ::pause();
  }
  if (argc == 3 && std::strcmp(argv[1], "client-read") == 0) return clientRead(argv[2]);
  if (argc == 4 && std::strcmp(argv[1], "client-churn") == 0) return clientChurn(argv[2], argv[3]);
  if (argc == 5 && std::strcmp(argv[1], "client-hold") == 0) return clientHold(argv[2], argv[3], argv[4]);
  if (argc == 4 && std::strcmp(argv[1], "client-section-hang") == 0) return clientSectionHang(argv[2], argv[3]);
  if (argc == 4 && std::strcmp(argv[1], "client-create-test-cluster") == 0) return clientCreateTestCluster(argv[2], argv[3]);
  if (argc == 4 && std::strcmp(argv[1], "client-remove-cluster") == 0) return clientRemoveCluster(argv[2], argv[3]);
  if (argc == 3 && std::strcmp(argv[1], "client-refresh-race") == 0) return clientRefreshRace(argv[2]);
  if (argc == 4 && std::strcmp(argv[1], "client-store-write") == 0) return clientStoreWrite(argv[2], argv[3]);
  if (argc == 4 && std::strcmp(argv[1], "client-store-read") == 0) return clientStoreRead(argv[2], argv[3]);

  (void)tidesdb_raise_open_file_limit(16'384);
  // Fixed short root, not TMPDIR: each case's daemon socket lives at
  // <base>/<case>/daemon/sock and must fit sockaddr_un::sun_path.
  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-mothership-daemon-unit-XXXXXX");
  char *scratch = scratchTemplate.data();
  if (::mkdtemp(scratch) == nullptr) return EXIT_FAILURE;
  const std::string base = scratch;
  ::chmod(base.c_str(), 0700);

  TestSuite suite;
  // Signal 0 only probes, so this check is harmless even if the guard is gone.
  suite.expect(!signalProcess(-1, 0) && !signalProcess(0, 0) && !signalProcess(1, 0),
               "the test never signals PID -1, 0 or 1, whatever a missing pid file yields");
  const char *only = std::getenv("PRODIGY_MOTHERSHIP_DAEMON_UNIT_ONLY");
  auto run = [&](const char *name, void (*test)(TestSuite&, const std::string&)) {
    if (only && only[0] != '\0' && std::strcmp(only, name) != 0) return;
    std::printf("CASE: %s\n", name);
    std::fflush(stdout);
    test(suite, base);
  };
  run("single-instance", testSingleInstanceRace);
  run("many-threads", testManyConnectionThreads);
  run("crash-recovery", testCrashRecovery);
  run("concurrent", testStatusDuringLongCommand);
  run("disconnect", testDisconnectReleasesSection);
  run("refresh-race", testRefreshKeepsConcurrentChange);
  run("fresh-store", testFreshStoreDirectory);
  run("cloexec", testStoreDescriptorsCloseOnExec);
  run("permissions", testPermissions);
  run("silent-daemon", testSilentDaemon);
  run("store-isolation", testStoreIsolation);
  run("cancel-race", testCancelledOperationNeverRuns);
  run("version", testVersionMismatchDrains);
  run("terminate", testTerminateCancelsCommands);
  run("shutdown-race", testShutdownRace);
  run("idle", testIdleExit);
  run("state-removed", testStateDirectoryRemoved);
  run("zombie-stop", testStopTreatsZombieDaemonAsExited);

  std::error_code ignored;
  std::filesystem::remove_all(base, ignored);
  std::printf("%s\n", suite.failed == 0 ? "ALL PASS" : "FAILURES");
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
