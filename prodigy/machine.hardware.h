#pragma once

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <future>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <random>
#include <simdjson.h>
#include <spawn.h>
#include <string>
#include <linux/if_packet.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <thread>
#include <sys/utsname.h>
#include <unistd.h>
#include <vector>

#include <prodigy/bundle.artifact.h>
#include <prodigy/child.process.signal.h>
#include <prodigy/machine.hardware.types.h>
#include <prodigy/neuron/container.storage.layout.h>
#include <services/filesystem.h>
#include <services/time.h>

class ProdigyMachineHardwareCollectorOptions {
public:

  // Supplied by Neuron's storage owner on the deferred inventory worker.
  // Size-only statvfs samples must never establish image capacity.
  using QuotaRootVerifier = bool (*)(uint64_t rawMB, uint64_t deviceID);
  bool allowLocalCommands = true;
  uint32_t cpuBenchmarkWarmupSeconds = 1;
  uint32_t cpuBenchmarkSeconds = 3;
  uint32_t memoryBenchmarkWarmupSeconds = 1;
  uint32_t memoryBenchmarkIterations = 3;
  uint32_t diskBenchmarkSeconds = 2;
  uint32_t diskBenchmarkLimit = 2;
  uint32_t internetBenchmarkTimeoutSeconds = 30;
  bool collectOptionalBenchmarks = true;
  QuotaRootVerifier verifyQuotaRoot = nullptr;
};

enum class MachineNicSubnetKernelOnLinkRoute : uint8_t {
  unknown = 0,
  absent = 1,
  present = 2
};

static inline int64_t prodigyMonotonicNs(void)
{
  struct timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return Time::secToNs(ts.tv_sec) + int64_t(ts.tv_nsec);
}

static inline bool prodigyStringStartsWith(const String& text, const char *prefix)
{
  if (prefix == nullptr)
  {
    return false;
  }

  size_t prefixLength = std::strlen(prefix);
  if (text.size() < prefixLength)
  {
    return false;
  }

  return std::memcmp(text.data(), prefix, prefixLength) == 0;
}

static inline bool prodigyStringContains(const String& text, const char *needle)
{
  if (needle == nullptr)
  {
    return false;
  }

  String owned = {};
  owned.assign(text);
  return std::strstr(owned.c_str(), needle) != nullptr;
}

static inline void prodigyPushUniqueString(Vector<String>& values, const String& value)
{
  if (value.size() == 0)
  {
    return;
  }

  for (const String& existing : values)
  {
    if (existing.equals(value))
    {
      return;
    }
  }

  values.push_back(value);
}

static inline bool prodigyParseIPAddressLiteral(const String& text, IPAddress& address)
{
  address = {};
  String owned = {};
  owned.assign(text);
  if (inet_pton(AF_INET, owned.c_str(), address.v6) == 1)
  {
    address.is6 = false;
    return true;
  }

  if (inet_pton(AF_INET6, owned.c_str(), address.v6) == 1)
  {
    address.is6 = true;
    return true;
  }

  address = {};
  return false;
}

static inline void prodigyComputePrefixNetwork(const IPAddress& address, uint8_t cidr, IPPrefix& prefix)
{
  prefix = {};
  prefix.network = address;
  prefix.cidr = cidr;

  if (address.is6 == false)
  {
    uint32_t hostOrder = ntohl(address.v4);
    uint32_t mask = (cidr == 0) ? 0 : (0xFFFFFFFFu << (32 - cidr));
    prefix.network.v4 = htonl(hostOrder & mask);
    return;
  }

  uint32_t bitsRemaining = cidr;
  for (uint32_t i = 0; i < 16; ++i)
  {
    if (bitsRemaining >= 8)
    {
      bitsRemaining -= 8;
      continue;
    }

    if (bitsRemaining == 0)
    {
      prefix.network.v6[i] = 0;
      continue;
    }

    uint8_t mask = uint8_t(0xFFu << (8 - bitsRemaining));
    prefix.network.v6[i] &= mask;
    bitsRemaining = 0;
  }
}

static inline void prodigyTrimString(String& text)
{
  uint64_t start = 0;
  while (start < text.size() && std::isspace(unsigned(text[start])))
  {
    start += 1;
  }

  uint64_t end = text.size();
  while (end > start && std::isspace(unsigned(text[end - 1])))
  {
    end -= 1;
  }

  if (start == 0 && end == text.size())
  {
    return;
  }

  if (end <= start)
  {
    text.clear();
    return;
  }

  text.assign(text.substr(start, end - start, Copy::yes));
}

static inline bool prodigyReadTextFile(const String& path, String& output)
{
  output.clear();
  String ownedPath = {};
  ownedPath.assign(path);
  Filesystem::openReadAtClose(-1, ownedPath, output);
  prodigyTrimString(output);
  return output.size() > 0;
}

static inline void prodigyEraseFileBestEffort(const String& path)
{
  String ownedPath = {};
  ownedPath.assign(path);
  Filesystem::eraseFile(ownedPath);
}

static inline void prodigyEnsureMachineHardwareCommandSigchldWaitable(void)
{
  (void)prodigyEnsureSigchldDefaultWaitable();
}

// Keep probe settings local to a report. Its bounded network worker borrows
// the same immutable environment and finishes before the owning scope exits.
class ProdigyHardwareInventoryShell final {
  String exported;
  std::vector<char *> entries;
  static inline thread_local char **active = nullptr;
  char **previous = active;

public:
  ProdigyHardwareInventoryShell() = default;
  explicit ProdigyHardwareInventoryShell(char **environment) { active = environment; }
  ProdigyHardwareInventoryShell(const ProdigyHardwareInventoryShell&) = delete;
  ProdigyHardwareInventoryShell& operator=(const ProdigyHardwareInventoryShell&) = delete;
  static char **environment() { return active; }
  bool start();
  ~ProdigyHardwareInventoryShell()
  {
    active = previous;
    if (exported.size()) explicit_bzero(exported.data(), exported.size());
  }
};

static inline bool prodigyDecodeMachineHardwareCommandStatus(int rawStatus, int savedErrno, int *exitStatus = nullptr, String *failure = nullptr)
{
  if (exitStatus)
  {
    *exitStatus = -1;
  }
  if (failure)
  {
    failure->clear();
  }

  if (rawStatus < 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to reap local command: {}"_ctv>(String(strerror(savedErrno)));
    }
    return false;
  }

  if (WIFEXITED(rawStatus))
  {
    int code = WEXITSTATUS(rawStatus);
    if (exitStatus)
    {
      *exitStatus = code;
    }
    if (code == 0)
    {
      return true;
    }

    if (failure)
    {
      failure->snprintf<"local command exited with status {itoa}"_ctv>(uint32_t(code));
    }
    return false;
  }

  if (WIFSIGNALED(rawStatus))
  {
    int signalNumber = WTERMSIG(rawStatus);
    if (exitStatus)
    {
      *exitStatus = 128 + signalNumber;
    }
    if (failure)
    {
      failure->snprintf<"local command terminated by signal {itoa}"_ctv>(uint32_t(signalNumber));
    }
    return false;
  }

  if (exitStatus)
  {
    *exitStatus = rawStatus;
  }
  if (failure)
  {
    failure->snprintf<"local command ended with unexpected wait status {itoa}"_ctv>(uint32_t(rawStatus));
  }
  return false;
}

static inline bool prodigyRunBlockingLocalCommandCaptureStdout(const String& command, String& output, int *exitStatus = nullptr, String *failure = nullptr)
{
  output.clear();
  if (exitStatus)
  {
    *exitStatus = -1;
  }
  if (failure)
  {
    failure->clear();
  }

  prodigyEnsureMachineHardwareCommandSigchldWaitable();

  String ownedCommand = {};
  ownedCommand.assign(command);
  const char *shellPath = "/bin/sh";
  if (access(shellPath, X_OK) != 0)
  {
    shellPath = "/usr/bin/sh";
  }

  if (access(shellPath, X_OK) != 0)
  {
    if (failure)
    {
      failure->assign("failed to launch local command: missing shell"_ctv);
    }
    return false;
  }

  int pipeFDs[2] = {-1, -1};
  if (pipe2(pipeFDs, O_CLOEXEC) != 0)
  {
    if (failure)
    {
      failure->assign("failed to launch local command"_ctv);
    }
    return false;
  }

  posix_spawn_file_actions_t actions = {};
  posix_spawnattr_t attrs = {};
  int spawnSetupRC = posix_spawn_file_actions_init(&actions);
  bool actionsInitialized = (spawnSetupRC == 0);
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDOUT_FILENO);
  }
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawn_file_actions_addclose(&actions, pipeFDs[0]);
  }
#ifdef __GLIBC__
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
  }
#endif
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawnattr_init(&attrs);
  }
  bool attrsInitialized = (spawnSetupRC == 0);
  sigset_t emptyMask = {};
  sigemptyset(&emptyMask);
  sigset_t defaultSignals = {};
  sigemptyset(&defaultSignals);
  sigaddset(&defaultSignals, SIGCHLD);
  sigaddset(&defaultSignals, SIGTERM);
  sigaddset(&defaultSignals, SIGINT);
  sigaddset(&defaultSignals, SIGHUP);
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawnattr_setsigmask(&attrs, &emptyMask);
  }
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawnattr_setsigdefault(&attrs, &defaultSignals);
  }
  if (spawnSetupRC == 0)
  {
    spawnSetupRC = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
  }

  pid_t pid = -1;
  char *argv[] = {
      const_cast<char *>("sh"),
      const_cast<char *>("-c"),
      const_cast<char *>(ownedCommand.c_str()),
      nullptr};
  extern char **environ;
  char **probeEnvironment = ProdigyHardwareInventoryShell::environment();
  int spawnRC = (spawnSetupRC == 0) ? posix_spawn(&pid, shellPath, &actions, &attrs, argv,
                                                  probeEnvironment ? probeEnvironment : environ) : spawnSetupRC;
  if (actionsInitialized)
  {
    posix_spawn_file_actions_destroy(&actions);
  }
  if (attrsInitialized)
  {
    posix_spawnattr_destroy(&attrs);
  }

  if (spawnRC != 0)
  {
    (void)::close(pipeFDs[0]);
    (void)::close(pipeFDs[1]);
    if (failure)
    {
      failure->snprintf<"failed to launch local command: {}"_ctv>(String(strerror(spawnRC)));
    }
    return false;
  }

  (void)::close(pipeFDs[1]);

  char buffer[4096];
  for (;;)
  {
    ssize_t got = ::read(pipeFDs[0], buffer, sizeof(buffer));
    if (got > 0)
    {
      output.append(buffer, uint64_t(got));
      continue;
    }

    if (got == 0)
    {
      break;
    }

    if (errno == EINTR)
    {
      continue;
    }

    break;
  }
  (void)::close(pipeFDs[0]);

  int rc = -1;
  int savedErrno = errno;
  for (;;)
  {
    if (waitpid(pid, &rc, 0) == pid)
    {
      savedErrno = 0;
      break;
    }

    if (errno == EINTR)
    {
      continue;
    }

    savedErrno = errno;
    rc = -1;
    break;
  }

  return prodigyDecodeMachineHardwareCommandStatus(rc, savedErrno, exitStatus, failure);
}

static inline void prodigyAppendCommandPrefix(String& command, uint32_t timeoutSeconds);
static inline void prodigyAppendMachineHardwareShellSingleQuoted(String& command, const String& text);

static inline bool prodigyResolveSystemToolPath(const String& toolName, String& toolPath)
{
  toolPath.clear();

  String command = {};
  prodigyAppendCommandPrefix(command, 2);
  String inner = {};
  inner.append("command -v "_ctv);
  inner.append(toolName);
  prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

  String output = {};
  if (prodigyRunBlockingLocalCommandCaptureStdout(command, output, nullptr, nullptr) == false)
  {
    return false;
  }

  prodigyTrimString(output);
  if (output.size() == 0)
  {
    return false;
  }

  toolPath.assign(output);
  return true;
}

static inline bool prodigyResolveMachineHardwareToolPath(const String& toolName, String& toolPath)
{
  toolPath.clear();

  String executablePath = {};
  if (prodigyResolveCurrentExecutablePath(executablePath))
  {
    if (prodigyResolveBundledToolPathForExecutable(executablePath, toolName, toolPath))
    {
      return true;
    }
  }

  return prodigyResolveSystemToolPath(toolName, toolPath);
}

static inline bool prodigyResolveMachineHardwareToolCommand(const String& toolName, String& toolCommand)
{
  toolCommand.clear();

  String toolPath = {};
  if (prodigyResolveMachineHardwareToolPath(toolName, toolPath) == false)
  {
    return false;
  }

  prodigyAppendMachineHardwareShellSingleQuoted(toolCommand, toolPath);
  return true;
}

static inline bool prodigyResolveMachineHardwareCommandHomeDirectory(String& homeDirectory)
{
  homeDirectory.clear();

  const char *home = std::getenv("HOME");
  if (home != nullptr && home[0] != '\0')
  {
    homeDirectory.assign(home);
    return true;
  }

  struct passwd *user = ::getpwuid(::geteuid());
  if (user != nullptr && user->pw_dir != nullptr && user->pw_dir[0] != '\0')
  {
    homeDirectory.assign(user->pw_dir);
    return true;
  }

  return false;
}

static inline bool prodigyResolveMachineHardwareCommandConfigHome(String& configHome)
{
  configHome.clear();

  const char *xdgConfigHome = std::getenv("XDG_CONFIG_HOME");
  if (xdgConfigHome != nullptr && xdgConfigHome[0] != '\0')
  {
    configHome.assign(xdgConfigHome);
    return true;
  }

  String homeDirectory = {};
  if (prodigyResolveMachineHardwareCommandHomeDirectory(homeDirectory) == false)
  {
    return false;
  }

  configHome.assign(homeDirectory);
  if (configHome.size() > 0 && configHome[configHome.size() - 1] != '/')
  {
    configHome.append('/');
  }
  configHome.append(".config"_ctv);
  return true;
}

static inline void prodigyRecordMachineToolCapture(
    Vector<MachineToolCapture>& captures,
    const String& tool,
    const String& phase,
    const String& command,
    const String& output,
    bool attempted,
    bool succeeded,
    int exitCode,
    const String& failure = {})
{
  MachineToolCapture& capture = captures.emplace_back();
  capture.tool.assign(tool);
  capture.phase.assign(phase);
  capture.command.assign(command);
  capture.output.assign(output);
  capture.failure.assign(failure);
  capture.attempted = attempted;
  capture.succeeded = succeeded;
  capture.exitCode = exitCode;
}

static inline bool prodigyRunRecordedLocalCommand(
    const String& tool,
    const String& phase,
    const String& command,
    Vector<MachineToolCapture>& captures,
    String& output,
    int *exitStatus = nullptr,
    String *failure = nullptr)
{
  String commandFailure = {};
  bool ok = prodigyRunBlockingLocalCommandCaptureStdout(command, output, exitStatus, &commandFailure);
  if (failure)
  {
    failure->assign(commandFailure);
  }

  prodigyRecordMachineToolCapture(
      captures,
      tool,
      phase,
      command,
      output,
      true,
      ok,
      exitStatus ? *exitStatus : (ok ? 0 : -1),
      commandFailure);
  return ok;
}

static inline void prodigyAppendCommandPrefix(String& command, uint32_t timeoutSeconds)
{
  if (ProdigyHardwareInventoryShell::environment())
  {
    command.snprintf<"timeout --preserve-status -k 1s {itoa}s sh -c "_ctv>(timeoutSeconds);
    return;
  }
  command.assign("env"_ctv);

  String homeDirectory = {};
  if (prodigyResolveMachineHardwareCommandHomeDirectory(homeDirectory))
  {
    command.append(" HOME="_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(command, homeDirectory);
  }

  String configHome = {};
  if (prodigyResolveMachineHardwareCommandConfigHome(configHome))
  {
    command.append(" XDG_CONFIG_HOME="_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(command, configHome);
  }

  command.snprintf_add<" timeout --preserve-status -k 1s {itoa}s sh -lc "_ctv>(timeoutSeconds);
}

static inline void prodigyAppendMachineHardwareShellSingleQuoted(String& command, const String& text)
{
  command.append("'"_ctv);
  for (uint64_t i = 0; i < text.size(); ++i)
  {
    if (text[i] == '\'')
    {
      command.append("'\\''"_ctv);
    }
    else
    {
      command.append(text[i]);
    }
  }
  command.append("'"_ctv);
}

inline bool ProdigyHardwareInventoryShell::start()
{
  if (active) return true;
  entries.clear();
  String command;
  prodigyAppendCommandPrefix(command, 4);
  // A snapshot can reproduce exported variables. If a profile also changes
  // process limits, umask, cwd, or command resolution, keep running it.
  prodigyAppendMachineHardwareShellSingleQuoted(command,
      "[ . -ef /proc/$PPID/cwd ] && [ \"$(umask)\" = \"$1\" ] && "
      "[ \"$(command -v sh)\" -ef \"$2\" ] && [ \"$(command -v timeout)\" -ef \"$3\" ] && "
      "/usr/bin/cmp -s /proc/$$/limits /proc/$PPID/limits || exit 1; "
      "for t in lscpu dmidecode strings lsblk lspci ip ethtool nvidia-smi timeout sh; do "
      "command -v \"$t\" || :; done | while IFS= read -r path; do "
      "case $path in /*) ;; *) exit 1;; esac; done || exit 1; "
      "printf 'prodigy-env\\000'; exec /usr/bin/env -0"_ctv);
  command.append(" inventory \"$(umask)\" \"$(command -v sh)\" \"$(command -v timeout)\""_ctv);
  if (!prodigyRunBlockingLocalCommandCaptureStdout(command, exported, nullptr, nullptr)) return false;
  constexpr char marker[] = "prodigy-env";
  if (exported.size() <= sizeof(marker) || memcmp(exported.data(), marker, sizeof(marker)) != 0) return false;
  char *cursor = reinterpret_cast<char *>(exported.data()) + sizeof(marker);
  char *end = reinterpret_cast<char *>(exported.data()) + exported.size();
  while (cursor < end)
  {
    char *nul = static_cast<char *>(memchr(cursor, 0, end - cursor));
    if (!nul || *cursor == '=' || !memchr(cursor, '=', nul - cursor)) return false;
    entries.push_back(cursor);
    cursor = nul + 1;
  }
  entries.push_back(nullptr);
  active = entries.data();
  return true;
}

static inline bool prodigyReadCPUModelName(String& model)
{
  String cpuinfo = {};
  if (prodigyReadTextFile("/proc/cpuinfo"_ctv, cpuinfo) == false)
  {
    return false;
  }

  String ownedCpuinfo = {};
  ownedCpuinfo.assign(cpuinfo);
  const char *start = std::strstr(ownedCpuinfo.c_str(), "model name");
  if (start == nullptr)
  {
    start = std::strstr(ownedCpuinfo.c_str(), "Hardware");
  }

  if (start == nullptr)
  {
    return false;
  }

  const char *colon = std::strchr(start, ':');
  if (colon == nullptr)
  {
    return false;
  }

  const char *end = std::strchr(colon + 1, '\n');
  if (end == nullptr)
  {
    end = ownedCpuinfo.c_str() + ownedCpuinfo.size();
  }

  model.assign(colon + 1, uint64_t(end - (colon + 1)));
  prodigyTrimString(model);
  return model.size() > 0;
}

static inline bool prodigyReadFirstCpuinfoField(const String& cpuinfo, const char *fieldName, String& value)
{
  value.clear();

  String ownedCpuinfo = {};
  ownedCpuinfo.assign(cpuinfo);
  const char *cursor = ownedCpuinfo.c_str();
  if (cursor == nullptr)
  {
    return false;
  }

  size_t fieldLength = std::strlen(fieldName);
  while (*cursor != '\0')
  {
    const char *lineEnd = std::strchr(cursor, '\n');
    if (lineEnd == nullptr)
    {
      lineEnd = cursor + std::strlen(cursor);
    }

    const char *lineStart = cursor;
    while (lineStart < lineEnd && std::isspace(unsigned(*lineStart)))
    {
      lineStart += 1;
    }

    const char *colon = std::find(lineStart, lineEnd, ':');
    if (colon != lineEnd)
    {
      size_t keyLength = size_t(colon - lineStart);
      while (keyLength > 0 && std::isspace(unsigned(lineStart[keyLength - 1])))
      {
        keyLength -= 1;
      }

      if (keyLength == fieldLength && std::memcmp(lineStart, fieldName, fieldLength) == 0)
      {
        const char *fieldValue = colon + 1;
        while (fieldValue < lineEnd && std::isspace(unsigned(*fieldValue)))
        {
          fieldValue += 1;
        }

        value.assign(fieldValue, uint64_t(lineEnd - fieldValue));
        prodigyTrimString(value);
        return value.size() > 0;
      }
    }

    cursor = (*lineEnd == '\0') ? lineEnd : (lineEnd + 1);
  }

  return false;
}

static inline void prodigyParseCpuinfoFeatureList(const String& featureLine, Vector<String>& features)
{
  uint64_t start = 0;
  while (start < featureLine.size())
  {
    while (start < featureLine.size() && std::isspace(unsigned(featureLine[start])))
    {
      start += 1;
    }

    uint64_t end = start;
    while (end < featureLine.size() && std::isspace(unsigned(featureLine[end])) == 0)
    {
      end += 1;
    }

    if (end > start)
    {
      prodigyPushUniqueString(features, featureLine.substr(start, end - start, Copy::yes));
    }

    start = end + 1;
  }
}

static inline MachineCpuArchitecture prodigyParseCpuArchitecture(const String& machine)
{
  if (machine.equal("x86_64"_ctv) || machine.equal("amd64"_ctv))
  {
    return MachineCpuArchitecture::x86_64;
  }

  if (machine.equal("aarch64"_ctv) || machine.equal("arm64"_ctv))
  {
    return MachineCpuArchitecture::aarch64;
  }

  if (prodigyStringStartsWith(machine, "arm"))
  {
    return MachineCpuArchitecture::arm;
  }

  if (machine.equal("riscv64"_ctv))
  {
    return MachineCpuArchitecture::riscv64;
  }

  return MachineCpuArchitecture::unknown;
}

static inline void prodigyPopulateCpuIdentityFromCpuinfo(const String& machine, const String& cpuinfo, MachineCpuHardwareProfile& cpu)
{
  cpu.architecture = prodigyParseCpuArchitecture(machine);
  cpu.architectureVersion.assign(machine);

  String field = {};
  if (prodigyReadFirstCpuinfoField(cpuinfo, "vendor_id", field))
  {
    cpu.vendor.assign(field);
  }
  else if (prodigyReadFirstCpuinfoField(cpuinfo, "CPU implementer", field))
  {
    cpu.vendor.assign(field);
  }

  if (prodigyReadFirstCpuinfoField(cpuinfo, "CPU architecture", field))
  {
    if (cpu.architecture == MachineCpuArchitecture::aarch64 || cpu.architecture == MachineCpuArchitecture::arm)
    {
      cpu.architectureVersion.assign("armv"_ctv);
      cpu.architectureVersion.append(field);
    }
    else
    {
      cpu.architectureVersion.assign(field);
    }
  }

  if (prodigyReadFirstCpuinfoField(cpuinfo, "flags", field))
  {
    prodigyParseCpuinfoFeatureList(field, cpu.isaFeatures);
  }

  if (prodigyReadFirstCpuinfoField(cpuinfo, "Features", field))
  {
    prodigyParseCpuinfoFeatureList(field, cpu.isaFeatures);
  }
}

static inline void prodigyCollectCpuIdentity(MachineCpuHardwareProfile& cpu)
{
  String cpuinfo = {};
  (void)prodigyReadTextFile("/proc/cpuinfo"_ctv, cpuinfo);

  String machine = {};
  struct utsname uts = {};
  if (uname(&uts) == 0)
  {
    machine.assign(uts.machine);
  }

  prodigyPopulateCpuIdentityFromCpuinfo(machine, cpuinfo, cpu);
}

class ProdigyCpuInventorySnapshot {
public:

  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  String architectureVersion;
  String vendor;
  String model;
  Vector<String> isaFeatures;
  uint32_t logicalCores = 0;
  uint32_t physicalCores = 0;
  uint32_t sockets = 0;
  uint32_t numaNodes = 0;
  uint32_t threadsPerCore = 0;
  uint32_t l3CacheMB = 0;
  Vector<uint32_t> onlineCpuIds;
};

static inline bool prodigyParseUnsignedDecimalText(const String& text, uint32_t& value)
{
  value = 0;
  if (text.size() == 0)
  {
    return false;
  }

  String owned = {};
  owned.assign(text);
  char *tail = nullptr;
  errno = 0;
  unsigned long parsed = std::strtoul(owned.c_str(), &tail, 10);
  if (errno != 0 || tail == owned.c_str())
  {
    return false;
  }

  while (tail && *tail != '\0' && std::isspace(unsigned(*tail)))
  {
    tail += 1;
  }

  if (tail == nullptr || *tail != '\0')
  {
    return false;
  }

  value = uint32_t(parsed);
  return true;
}

static inline void prodigyNormalizeLscpuFieldName(String& field)
{
  prodigyTrimString(field);
  if (field.size() > 0 && field[field.size() - 1] == ':')
  {
    field.resize(field.size() - 1);
  }
}

static inline uint32_t prodigyParseLscpuCacheMB(const String& text)
{
  String owned = {};
  owned.assign(text);
  char *tail = nullptr;
  double value = std::strtod(owned.c_str(), &tail);
  if (tail == owned.c_str())
  {
    return 0;
  }

  while (tail && *tail != '\0' && std::isspace(unsigned(*tail)))
  {
    tail += 1;
  }

  if (tail == nullptr)
  {
    return 0;
  }

  if (std::strncmp(tail, "MiB", 3) == 0 || std::strncmp(tail, "MB", 2) == 0)
  {
    return uint32_t(std::lround(value));
  }

  if (std::strncmp(tail, "GiB", 3) == 0 || std::strncmp(tail, "GB", 2) == 0)
  {
    return uint32_t(std::lround(value * 1024.0));
  }

  if (std::strncmp(tail, "KiB", 3) == 0 || std::strncmp(tail, "KB", 2) == 0)
  {
    return uint32_t(std::lround(value / 1024.0));
  }

  return uint32_t(std::lround(value));
}

static inline bool prodigyParseLscpuJSON(const String& json, ProdigyCpuInventorySnapshot& snapshot)
{
  snapshot = {};

  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(json.data(), json.size()).get(doc))
  {
    return false;
  }

  simdjson::dom::array rows;
  if (doc["lscpu"].get_array().get(rows))
  {
    return false;
  }

  for (simdjson::dom::element row : rows)
  {
    simdjson::dom::element fieldNode;
    simdjson::dom::element dataNode;
    if (row["field"].get(fieldNode) != simdjson::SUCCESS || row["data"].get(dataNode) != simdjson::SUCCESS)
    {
      continue;
    }

    if (fieldNode.type() != simdjson::dom::element_type::STRING || dataNode.type() != simdjson::dom::element_type::STRING)
    {
      continue;
    }

    String field = {};
    String data = {};
    field.assign(fieldNode.get_c_str());
    data.assign(dataNode.get_c_str());
    prodigyNormalizeLscpuFieldName(field);
    prodigyTrimString(data);

    if (field.equal("Architecture"_ctv))
    {
      snapshot.architectureVersion.assign(data);
      snapshot.architecture = prodigyParseCpuArchitecture(data);
    }
    else if (field.equal("Vendor ID"_ctv) || field.equal("Vendor"_ctv))
    {
      snapshot.vendor.assign(data);
    }
    else if (field.equal("Model name"_ctv))
    {
      snapshot.model.assign(data);
    }
    else if (field.equal("Flags"_ctv) || field.equal("Features"_ctv))
    {
      prodigyParseCpuinfoFeatureList(data, snapshot.isaFeatures);
    }
    else if (field.equal("CPU(s)"_ctv))
    {
      (void)prodigyParseUnsignedDecimalText(data, snapshot.logicalCores);
    }
    else if (field.equal("Thread(s) per core"_ctv))
    {
      (void)prodigyParseUnsignedDecimalText(data, snapshot.threadsPerCore);
    }
    else if (field.equal("Socket(s)"_ctv))
    {
      (void)prodigyParseUnsignedDecimalText(data, snapshot.sockets);
    }
    else if (field.equal("NUMA node(s)"_ctv))
    {
      (void)prodigyParseUnsignedDecimalText(data, snapshot.numaNodes);
    }
    else if (field.equal("L3 cache"_ctv))
    {
      snapshot.l3CacheMB = prodigyParseLscpuCacheMB(data);
    }
  }

  return true;
}

static inline bool prodigyParseLscpuTopologyCSV(const String& csv, ProdigyCpuInventorySnapshot& snapshot)
{
  Vector<String> uniqueCores;
  Vector<String> uniqueSockets;
  Vector<String> uniqueNodes;

  uint64_t start = 0;
  while (start < csv.size())
  {
    uint64_t end = start;
    while (end < csv.size() && csv[end] != '\n')
    {
      end += 1;
    }

    if (end > start && csv[start] != '#')
    {
      String line = csv.substr(start, end - start, Copy::yes);
      Vector<String> columns = {};
      uint64_t columnStart = 0;
      while (columnStart <= line.size())
      {
        uint64_t columnEnd = columnStart;
        while (columnEnd < line.size() && line[columnEnd] != ',')
        {
          columnEnd += 1;
        }

        columns.push_back(line.substr(columnStart, columnEnd - columnStart, Copy::yes));
        if (columnEnd >= line.size())
        {
          break;
        }

        columnStart = columnEnd + 1;
      }

      if (columns.size() >= 5)
      {
        uint32_t cpuID = 0;
        bool online = (columns[1].equal("Y"_ctv) || columns[1].equal("y"_ctv) || columns[1].equal("1"_ctv) || columns[1].equal("yes"_ctv) || columns[1].equal("YES"_ctv) || columns[1].equal("true"_ctv) || columns[1].equal("TRUE"_ctv));
        if (prodigyParseUnsignedDecimalText(columns[0], cpuID) && online)
        {
          snapshot.onlineCpuIds.push_back(cpuID);

          String socketCore = {};
          socketCore.assign(columns[3]);
          socketCore.append(':');
          socketCore.append(columns[4]);
          prodigyPushUniqueString(uniqueCores, socketCore);
          prodigyPushUniqueString(uniqueSockets, columns[3]);
          prodigyPushUniqueString(uniqueNodes, columns[2]);
        }
      }
    }

    start = end + 1;
  }

  if (snapshot.onlineCpuIds.size() > 0)
  {
    snapshot.logicalCores = snapshot.onlineCpuIds.size();
  }
  snapshot.physicalCores = uniqueCores.size();
  if (snapshot.sockets == 0)
  {
    snapshot.sockets = uniqueSockets.size();
  }
  if (snapshot.numaNodes == 0)
  {
    snapshot.numaNodes = uniqueNodes.size();
  }

  return snapshot.logicalCores > 0;
}

static inline void prodigyBuildCpuListString(const Vector<uint32_t>& cpuIDs, String& cpuList)
{
  cpuList.clear();
  for (uint32_t index = 0; index < cpuIDs.size(); ++index)
  {
    if (index > 0)
    {
      cpuList.append(',');
    }

    String segment = {};
    segment.snprintf<"{itoa}"_ctv>(cpuIDs[index]);
    cpuList.append(segment);
  }
}

static inline bool prodigyParseSysbenchCpuOutput(const String& output, uint64_t& score, String *failure = nullptr)
{
  score = 0;
  if (failure)
  {
    failure->clear();
  }

  String owned = {};
  owned.assign(output);
  const char *text = owned.c_str();
  if (text == nullptr)
  {
    if (failure)
    {
      failure->assign("sysbench output empty"_ctv);
    }
    return false;
  }

  const char *eventsPerSecond = std::strstr(text, "events per second:");
  if (eventsPerSecond != nullptr)
  {
    score = uint64_t(std::llround(std::strtod(eventsPerSecond + std::strlen("events per second:"), nullptr)));
    return score > 0;
  }

  const char *totalTime = std::strstr(text, "total time:");
  const char *totalEvents = std::strstr(text, "total number of events:");
  if (totalTime != nullptr && totalEvents != nullptr)
  {
    double seconds = std::strtod(totalTime + std::strlen("total time:"), nullptr);
    double events = std::strtod(totalEvents + std::strlen("total number of events:"), nullptr);
    if (seconds > 0.0 && events > 0.0)
    {
      score = uint64_t(std::llround(events / seconds));
      return score > 0;
    }
  }

  if (failure)
  {
    failure->assign("sysbench output malformed"_ctv);
  }
  return false;
}

static inline bool prodigyRunSysbenchCpuBenchmark(
    const String& cpuList,
    uint32_t threads,
    const String& phase,
    MachineCpuHardwareProfile& cpu,
    const ProdigyMachineHardwareCollectorOptions& options,
    uint64_t& score,
    String *failure = nullptr)
{
  score = 0;
  if (failure)
  {
    failure->clear();
  }

  String sysbenchCommand = {};
  if (prodigyResolveMachineHardwareToolCommand("sysbench"_ctv, sysbenchCommand) == false)
  {
    if (failure)
    {
      failure->assign("sysbench unavailable"_ctv);
    }
    return false;
  }

  String tasksetCommand = {};
  bool haveTaskset = prodigyResolveSystemToolPath("taskset"_ctv, tasksetCommand);

  String command = {};
  prodigyAppendCommandPrefix(command, options.cpuBenchmarkWarmupSeconds + options.cpuBenchmarkSeconds + 2);

  String inner = {};
  if (haveTaskset && cpuList.size() > 0)
  {
    prodigyAppendMachineHardwareShellSingleQuoted(inner, tasksetCommand);
    inner.append(" -c "_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(inner, cpuList);
    inner.append(' ');
  }

  inner.append(sysbenchCommand);
  inner.snprintf_add<" cpu --threads={itoa} --warmup-time={itoa} --time={itoa} --cpu-max-prime=20000 run"_ctv>(
      threads > 0 ? threads : 1,
      options.cpuBenchmarkWarmupSeconds,
      options.cpuBenchmarkSeconds);
  prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

  String output = {};
  int rc = -1;
  String commandFailure = {};
  if (prodigyRunRecordedLocalCommand("sysbench"_ctv, phase, command, cpu.captures, output, &rc, &commandFailure) == false)
  {
    if (failure)
    {
      failure->assign(commandFailure);
    }
    return false;
  }

  if (prodigyParseSysbenchCpuOutput(output, score, failure) == false)
  {
    return false;
  }

  return true;
}

static inline void prodigyCollectCpuHardwareProfile(MachineCpuHardwareProfile& cpu, const ProdigyMachineHardwareCollectorOptions& options)
{
  cpu = {};

  if (options.allowLocalCommands == false)
  {
    prodigyCollectCpuIdentity(cpu);
    cpu.logicalCores = std::max<uint32_t>(1, std::thread::hardware_concurrency());
    cpu.physicalCores = cpu.logicalCores;
    cpu.sockets = 1;
    cpu.numaNodes = 1;
    cpu.threadsPerCore = 1;
    if (cpu.model.size() == 0)
    {
      prodigyReadCPUModelName(cpu.model);
    }
    return;
  }

  ProdigyCpuInventorySnapshot snapshot = {};

  String command = {};
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "lscpu -J"_ctv);
  String lscpuJSON = {};
  if (prodigyRunRecordedLocalCommand("lscpu"_ctv, "inventory-json"_ctv, command, cpu.captures, lscpuJSON))
  {
    (void)prodigyParseLscpuJSON(lscpuJSON, snapshot);
  }

  command.clear();
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "lscpu -p=cpu,online,node,socket,core"_ctv);
  String lscpuTopology = {};
  if (prodigyRunRecordedLocalCommand("lscpu"_ctv, "inventory-topology"_ctv, command, cpu.captures, lscpuTopology))
  {
    (void)prodigyParseLscpuTopologyCSV(lscpuTopology, snapshot);
  }

  cpu.architecture = snapshot.architecture;
  cpu.architectureVersion.assign(snapshot.architectureVersion);
  cpu.vendor.assign(snapshot.vendor);
  cpu.model.assign(snapshot.model);
  cpu.isaFeatures = snapshot.isaFeatures;
  cpu.logicalCores = snapshot.logicalCores;
  cpu.physicalCores = snapshot.physicalCores;
  cpu.sockets = snapshot.sockets;
  cpu.numaNodes = snapshot.numaNodes;
  cpu.threadsPerCore = snapshot.threadsPerCore;
  cpu.l3CacheMB = snapshot.l3CacheMB;

  if (cpu.model.size() == 0)
  {
    prodigyReadCPUModelName(cpu.model);
  }

  if (cpu.logicalCores == 0)
  {
    cpu.logicalCores = std::max<uint32_t>(1, std::thread::hardware_concurrency());
  }

  if (cpu.architecture == MachineCpuArchitecture::unknown || cpu.vendor.size() == 0 || cpu.isaFeatures.size() == 0)
  {
    prodigyCollectCpuIdentity(cpu);
  }

  if (options.collectOptionalBenchmarks == false)
  {
    return;
  }

  String singleCpuList = {};
  if (snapshot.onlineCpuIds.size() > 0)
  {
    singleCpuList.snprintf<"{itoa}"_ctv>(snapshot.onlineCpuIds[0]);
  }

  String multiCpuList = {};
  prodigyBuildCpuListString(snapshot.onlineCpuIds, multiCpuList);

  String failure = {};
  (void)prodigyRunSysbenchCpuBenchmark(singleCpuList, 1, "single-thread"_ctv, cpu, options, cpu.singleThreadScore, &failure);
  (void)prodigyRunSysbenchCpuBenchmark(multiCpuList, cpu.logicalCores, "all-logicals"_ctv, cpu, options, cpu.multiThreadScore, &failure);
}

static inline MachineMemoryTechnology prodigyParseMemoryTechnology(const String& text)
{
  String owned = {};
  owned.assign(text);
  const char *cstring = owned.c_str();
  if (cstring == nullptr)
  {
    return MachineMemoryTechnology::unknown;
  }

  if (std::strstr(cstring, "DDR5") != nullptr)
  {
    return MachineMemoryTechnology::ddr5;
  }

  if (std::strstr(cstring, "DDR4") != nullptr)
  {
    return MachineMemoryTechnology::ddr4;
  }

  return MachineMemoryTechnology::unknown;
}

static inline uint32_t prodigyParseMemorySizeMB(const String& text)
{
  if (text.size() == 0 || text.equal("No Module Installed"_ctv))
  {
    return 0;
  }

  String owned = {};
  owned.assign(text);
  char *end = nullptr;
  uint64_t value = std::strtoull(owned.c_str(), &end, 10);
  if (end == nullptr)
  {
    return 0;
  }

  while (*end != '\0' && std::isspace(unsigned(*end)))
  {
    end += 1;
  }

  if (std::strncmp(end, "GB", 2) == 0)
  {
    return uint32_t(value * 1024ULL);
  }

  if (std::strncmp(end, "MB", 2) == 0)
  {
    return uint32_t(value);
  }

  return uint32_t(value);
}

static inline uint32_t prodigyParseMemorySpeedMTps(const String& text)
{
  if (text.size() == 0)
  {
    return 0;
  }

  String owned = {};
  owned.assign(text);
  return uint32_t(std::strtoul(owned.c_str(), nullptr, 10));
}

static inline void prodigyParseDmidecodeMemoryDevices(const String& text, MachineMemoryHardwareProfile& memory)
{
  uint64_t start = 0;
  while (start < text.size())
  {
    uint64_t end = start;
    while (end < text.size())
    {
      if (text[end] == '\n' && end + 1 < text.size() && text[end + 1] == '\n')
      {
        break;
      }

      end += 1;
    }

    String section = text.substr(start, end - start, Copy::yes);
    prodigyTrimString(section);
    if (prodigyStringStartsWith(section, "Memory Device"))
    {
      MachineMemoryModuleHardwareProfile module = {};
      String field = {};

      if (prodigyReadFirstCpuinfoField(section, "Locator", field))
      {
        module.locator.assign(field);
      }
      else if (prodigyReadFirstCpuinfoField(section, "Bank Locator", field))
      {
        module.locator.assign(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Manufacturer", field))
      {
        module.manufacturer.assign(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Part Number", field))
      {
        module.partNumber.assign(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Serial Number", field))
      {
        module.serial.assign(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Size", field))
      {
        module.sizeMB = prodigyParseMemorySizeMB(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Speed", field))
      {
        module.speedMTps = prodigyParseMemorySpeedMTps(field);
      }

      if (prodigyReadFirstCpuinfoField(section, "Type", field))
      {
        module.technology = prodigyParseMemoryTechnology(field);
        if (memory.technology == MachineMemoryTechnology::unknown)
        {
          memory.technology = module.technology;
        }
      }

      if (module.sizeMB > 0)
      {
        memory.modules.push_back(std::move(module));
      }
    }

    start = (end < text.size()) ? (end + 2) : text.size();
  }

  if (memory.technology == MachineMemoryTechnology::unknown)
  {
    memory.technology = prodigyParseMemoryTechnology(text);
  }
}

static inline void prodigyCollectMemoryDmiProfile(MachineMemoryHardwareProfile& memory)
{
  String command = {};
  prodigyAppendCommandPrefix(command, 3);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "if command -v dmidecode >/dev/null 2>&1; then dmidecode -t memory; elif [ -r /sys/firmware/dmi/tables/DMI ]; then strings /sys/firmware/dmi/tables/DMI; else exit 127; fi"_ctv);

  String output = {};
  int rc = -1;
  if (prodigyRunRecordedLocalCommand("dmidecode"_ctv, "inventory"_ctv, command, memory.captures, output, &rc) == false)
  {
    return;
  }

  prodigyParseDmidecodeMemoryDevices(output, memory);
}

static inline bool prodigyParseLastFloatingValueFromLine(const String& line, double& value)
{
  value = 0.0;
  if (line.size() == 0)
  {
    return false;
  }

  String owned = {};
  owned.assign(line);
  const char *cursor = owned.c_str() + owned.size();
  while (cursor > owned.c_str() && std::isspace(unsigned(*(cursor - 1))))
  {
    cursor -= 1;
  }

  while (cursor > owned.c_str())
  {
    const char *tokenStart = cursor - 1;
    while (tokenStart > owned.c_str() && std::isspace(unsigned(*(tokenStart - 1))) == 0)
    {
      tokenStart -= 1;
    }

    String token = {};
    token.assign(tokenStart, uint64_t(cursor - tokenStart));
    char *tail = nullptr;
    double parsed = std::strtod(token.c_str(), &tail);
    if (tail && tail != token.c_str() && *tail == '\0')
    {
      value = parsed;
      return true;
    }
    cursor = tokenStart;
    while (cursor > owned.c_str() && std::isspace(unsigned(*(cursor - 1))))
    {
      cursor -= 1;
    }
  }

  return false;
}

static inline bool prodigyParseLatMemRdOutput(const String& output, uint32_t& latencyNs)
{
  latencyNs = 0;

  uint64_t start = 0;
  String lastDataLine = {};
  while (start < output.size())
  {
    uint64_t end = start;
    while (end < output.size() && output[end] != '\n')
    {
      end += 1;
    }

    if (end > start && output[start] != '"' && output[start] != '#')
    {
      lastDataLine.assign(output.substr(start, end - start, Copy::yes));
      prodigyTrimString(lastDataLine);
    }

    start = end + 1;
  }

  double parsed = 0.0;
  if (prodigyParseLastFloatingValueFromLine(lastDataLine, parsed) == false || parsed <= 0.0)
  {
    return false;
  }

  latencyNs = uint32_t(std::lround(parsed));
  return true;
}

static inline bool prodigyParseBwMemOutput(const String& output, uint32_t& bandwidthMBps)
{
  bandwidthMBps = 0;

  uint64_t start = 0;
  String lastDataLine = {};
  while (start < output.size())
  {
    uint64_t end = start;
    while (end < output.size() && output[end] != '\n')
    {
      end += 1;
    }

    if (end > start && output[start] != '#')
    {
      lastDataLine.assign(output.substr(start, end - start, Copy::yes));
      prodigyTrimString(lastDataLine);
    }

    start = end + 1;
  }

  double parsed = 0.0;
  if (prodigyParseLastFloatingValueFromLine(lastDataLine, parsed) == false || parsed <= 0.0)
  {
    return false;
  }

  bandwidthMBps = uint32_t(std::lround(parsed));
  return true;
}

static inline uint32_t prodigyDetermineMemoryProbeMB(const MachineCpuHardwareProfile& cpu, const MachineMemoryHardwareProfile& memory)
{
  uint32_t probeMB = cpu.l3CacheMB > 0 ? (cpu.l3CacheMB * 4) : 512;
  if (probeMB < 512)
  {
    probeMB = 512;
  }

  if (probeMB > 2048)
  {
    probeMB = 2048;
  }

  if (memory.totalMB > 0)
  {
    probeMB = std::min<uint32_t>(probeMB, std::max<uint32_t>(128, memory.totalMB / 2));
  }

  return probeMB;
}

static inline void prodigyCollectMemoryHardwareProfile(MachineMemoryHardwareProfile& memory, const MachineCpuHardwareProfile& cpu, const ProdigyMachineHardwareCollectorOptions& options)
{
  memory = {};
  memory.totalMB = uint32_t(sysconf(_SC_PHYS_PAGES) * sysconf(_SC_PAGESIZE) / (1024ULL * 1024ULL));
  if (options.allowLocalCommands == false)
  {
    return;
  }

  prodigyCollectMemoryDmiProfile(memory);

  if (options.collectOptionalBenchmarks == false)
  {
    return;
  }

  const uint32_t probeMB = prodigyDetermineMemoryProbeMB(cpu, memory);
  const uint32_t bwThreads = std::max<uint32_t>(1, cpu.physicalCores > 0 ? cpu.physicalCores : cpu.logicalCores);

  String latMemCommand = {};
  String bwMemCommand = {};
  if (prodigyResolveMachineHardwareToolCommand("lat_mem_rd"_ctv, latMemCommand) == false || prodigyResolveMachineHardwareToolCommand("bw_mem"_ctv, bwMemCommand) == false)
  {
    return;
  }

  String command = {};
  prodigyAppendCommandPrefix(command, options.memoryBenchmarkWarmupSeconds + options.memoryBenchmarkIterations + 2);
  String inner = {};
  inner.append(latMemCommand);
  inner.snprintf_add<" -P 1 -W {itoa} -N {itoa} {itoa} 128"_ctv>(
      options.memoryBenchmarkWarmupSeconds,
      options.memoryBenchmarkIterations,
      probeMB);
  prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

  String output = {};
  if (prodigyRunRecordedLocalCommand("lat_mem_rd"_ctv, "latency"_ctv, command, memory.captures, output))
  {
    (void)prodigyParseLatMemRdOutput(output, memory.latencyNs);
  }

  command.clear();
  prodigyAppendCommandPrefix(command, options.memoryBenchmarkWarmupSeconds + options.memoryBenchmarkIterations + 2);
  inner.clear();
  inner.append(bwMemCommand);
  inner.snprintf_add<" -P {itoa} -W {itoa} -N {itoa} {itoa} cp"_ctv>(
      bwThreads,
      options.memoryBenchmarkWarmupSeconds,
      options.memoryBenchmarkIterations,
      probeMB);
  prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

  output.clear();
  uint32_t bandwidth = 0;
  if (prodigyRunRecordedLocalCommand("bw_mem"_ctv, "bandwidth"_ctv, command, memory.captures, output) && prodigyParseBwMemOutput(output, bandwidth))
  {
    memory.readBandwidthMBps = bandwidth;
    memory.writeBandwidthMBps = bandwidth;
  }
}

class ProdigyLsblkRow {
public:

  String name;
  String kernelName;
  String path;
  String model;
  String serial;
  String wwn;
  String type;
  String transport;
  String mountPath;
  String parentName;
  uint32_t logicalSectorBytes = 0;
  uint32_t physicalSectorBytes = 0;
  bool rotational = false;
  uint64_t sizeBytes = 0;
};

static inline bool prodigyParseLsblkPairsLine(const String& line, ProdigyLsblkRow& row)
{
  row = {};

  uint64_t i = 0;
  while (i < line.size())
  {
    while (i < line.size() && std::isspace(unsigned(line[i])))
    {
      i += 1;
    }

    if (i >= line.size())
    {
      break;
    }

    uint64_t keyStart = i;
    while (i < line.size() && line[i] != '=')
    {
      i += 1;
    }

    if (i >= line.size())
    {
      break;
    }

    String key = line.substr(keyStart, i - keyStart, Copy::yes);
    i += 1;
    if (i >= line.size() || line[i] != '"')
    {
      return false;
    }
    i += 1;

    String value = {};
    while (i < line.size())
    {
      if (line[i] == '"')
      {
        i += 1;
        break;
      }

      if (line[i] == '\\' && i + 1 < line.size())
      {
        i += 1;
      }

      value.append(line[i]);
      i += 1;
    }

    if (key.equal("NAME"_ctv))
    {
      row.name = value;
    }
    else if (key.equal("MODEL"_ctv))
    {
      row.model = value;
    }
    else if (key.equal("SERIAL"_ctv))
    {
      row.serial = value;
    }
    else if (key.equal("TYPE"_ctv))
    {
      row.type = value;
    }
    else if (key.equal("TRAN"_ctv))
    {
      row.transport = value;
    }
    else if (key.equal("MOUNTPOINT"_ctv))
    {
      row.mountPath = value;
    }
    else if (key.equal("PKNAME"_ctv))
    {
      row.parentName = value;
    }
    else if (key.equal("ROTA"_ctv))
    {
      row.rotational = value.equal("1"_ctv);
    }
    else if (key.equal("SIZE"_ctv))
    {
      String ownedValue = {};
      ownedValue.assign(value);
      row.sizeBytes = std::strtoull(ownedValue.c_str(), nullptr, 10);
    }
  }

  return row.name.size() > 0;
}

static inline MachineDiskBus prodigyParseDiskBus(const String& transport, const String& name)
{
  if (transport.equal("nvme"_ctv) || prodigyStringStartsWith(name, "nvme"))
  {
    return MachineDiskBus::pcie;
  }

  if (transport.equal("sata"_ctv) || transport.equal("ata"_ctv))
  {
    return MachineDiskBus::sata;
  }

  if (transport.equal("virtio"_ctv))
  {
    return MachineDiskBus::virtio;
  }

  if (transport.equal("usb"_ctv))
  {
    return MachineDiskBus::usb;
  }

  if (transport.equal("sas"_ctv) || transport.equal("scsi"_ctv))
  {
    return MachineDiskBus::scsi;
  }

  return MachineDiskBus::unknown;
}

static inline MachineDiskKind prodigyParseDiskKind(const ProdigyLsblkRow& row)
{
  if (row.transport.equal("nvme"_ctv) || prodigyStringStartsWith(row.name, "nvme"))
  {
    return MachineDiskKind::nvme;
  }

  if (row.rotational)
  {
    return MachineDiskKind::hdd;
  }

  return MachineDiskKind::ssd;
}

static inline MachineDiskFormFactor prodigyParseDiskFormFactor(const ProdigyLsblkRow& row)
{
  if (prodigyStringContains(row.model, "M.2") || prodigyStringContains(row.model, "2280") || prodigyStringContains(row.model, "22110"))
  {
    return MachineDiskFormFactor::m2;
  }

  if (prodigyStringContains(row.model, "U.2") || prodigyStringContains(row.model, "U2"))
  {
    return MachineDiskFormFactor::u2;
  }

  if (prodigyStringContains(row.model, "AIC") || prodigyStringContains(row.model, "Add-In") || prodigyStringContains(row.model, "HHHL"))
  {
    return MachineDiskFormFactor::addin;
  }

  if (row.transport.equal("sata"_ctv) || row.transport.equal("ata"_ctv))
  {
    if (prodigyStringContains(row.model, "2.5") || prodigyStringContains(row.model, "2,5"))
    {
      return MachineDiskFormFactor::sata25;
    }

    if (prodigyStringContains(row.model, "3.5") || prodigyStringContains(row.model, "3,5"))
    {
      return MachineDiskFormFactor::sata35;
    }
  }

  return MachineDiskFormFactor::unknown;
}

static inline bool prodigyParseLsblkJSON(const String& json, Vector<ProdigyLsblkRow>& rows)
{
  rows.clear();

  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(json.data(), json.size()).get(doc))
  {
    return false;
  }

  simdjson::dom::array blockdevices;
  if (doc["blockdevices"].get_array().get(blockdevices))
  {
    return false;
  }

  std::function<void(simdjson::dom::element, const String&)> visitNode = [&](simdjson::dom::element node, const String& parentName) -> void {
    ProdigyLsblkRow row = {};
    row.parentName.assign(parentName);

    simdjson::dom::element value;
    if (node["name"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.name.assign(value.get_c_str());
    }
    if (node["kname"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.kernelName.assign(value.get_c_str());
    }
    if (node["path"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.path.assign(value.get_c_str());
    }
    if (node["model"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.model.assign(value.get_c_str());
    }
    if (node["serial"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.serial.assign(value.get_c_str());
    }
    if (node["wwn"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.wwn.assign(value.get_c_str());
    }
    if (node["type"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.type.assign(value.get_c_str());
    }
    if (node["tran"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      row.transport.assign(value.get_c_str());
    }
    uint64_t numericValue = 0;
    if (node["rota"].get_uint64().get(numericValue) == simdjson::SUCCESS)
    {
      row.rotational = (numericValue != 0);
    }
    (void)node["size"].get_uint64().get(row.sizeBytes);
    if (node["log-sec"].get_uint64().get(numericValue) == simdjson::SUCCESS)
    {
      row.logicalSectorBytes = uint32_t(numericValue);
    }
    if (node["phy-sec"].get_uint64().get(numericValue) == simdjson::SUCCESS)
    {
      row.physicalSectorBytes = uint32_t(numericValue);
    }

    if (node["mountpoints"].get(value) == simdjson::SUCCESS)
    {
      if (value.type() == simdjson::dom::element_type::ARRAY)
      {
        for (simdjson::dom::element mountpoint : value.get_array())
        {
          if (mountpoint.type() == simdjson::dom::element_type::STRING)
          {
            String text = {};
            text.assign(mountpoint.get_c_str());
            prodigyTrimString(text);
            if (text.size() > 0)
            {
              row.mountPath.assign(text);
              break;
            }
          }
        }
      }
    }

    if (row.name.size() > 0)
    {
      rows.push_back(row);
    }

    if (node["children"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::ARRAY)
    {
      for (simdjson::dom::element child : value.get_array())
      {
        visitNode(child, row.name);
      }
    }
  };

  for (simdjson::dom::element device : blockdevices)
  {
    visitNode(device, ""_ctv);
  }

  return rows.size() > 0;
}

static inline uint32_t prodigyParsePcieGeneration(const String& speedText)
{
  String owned = {};
  owned.assign(speedText);
  double gtps = std::strtod(owned.c_str(), nullptr);
  if (gtps >= 60.0)
  {
    return 6;
  }
  if (gtps >= 30.0)
  {
    return 5;
  }
  if (gtps >= 15.0)
  {
    return 4;
  }
  if (gtps >= 7.5)
  {
    return 3;
  }
  if (gtps >= 4.5)
  {
    return 2;
  }
  if (gtps >= 2.0)
  {
    return 1;
  }
  return 0;
}

static inline uint32_t prodigyParsePcieLanes(const String& widthText)
{
  if (widthText.size() == 0)
  {
    return 0;
  }

  String owned = {};
  owned.assign(widthText);
  const char *text = owned.c_str();
  if (text == nullptr)
  {
    return 0;
  }

  while (*text == 'x' || *text == 'X' || std::isspace(unsigned(*text)))
  {
    text += 1;
  }

  return uint32_t(std::strtoul(text, nullptr, 10));
}

static inline void prodigyPopulateDiskPcieLink(const String& diskName, MachineDiskHardwareProfile& disk)
{
  String path = {};
  String speed = {};
  String width = {};

  path.snprintf<"/sys/block/{}/device/current_link_speed"_ctv>(diskName);
  bool haveSpeed = prodigyReadTextFile(path, speed);

  path.snprintf<"/sys/block/{}/device/current_link_width"_ctv>(diskName);
  bool haveWidth = prodigyReadTextFile(path, width);

  if (haveSpeed == false)
  {
    path.snprintf<"/sys/block/{}/device/device/current_link_speed"_ctv>(diskName);
    haveSpeed = prodigyReadTextFile(path, speed);
  }

  if (haveWidth == false)
  {
    path.snprintf<"/sys/block/{}/device/device/current_link_width"_ctv>(diskName);
    haveWidth = prodigyReadTextFile(path, width);
  }

  if (haveSpeed)
  {
    disk.pcieLink.assign(speed);
    disk.pcieGeneration = prodigyParsePcieGeneration(speed);
    if (haveWidth)
    {
      disk.pcieLink.append(" "_ctv);
      disk.pcieLink.append(width);
      disk.pcieLanes = prodigyParsePcieLanes(width);
    }
  }
}

static inline bool prodigyCollectRootFilesystemDiskInventory(Vector<MachineDiskHardwareProfile>& disks)
{
  disks.clear();

  struct statvfs stats = {};
  if (statvfs("/", &stats) != 0 || stats.f_blocks == 0 || stats.f_frsize == 0)
  {
    return false;
  }

  MachineDiskHardwareProfile disk = {};
  disk.name.assign("rootfs"_ctv);
  disk.path.assign("/"_ctv);
  disk.model.assign("root filesystem"_ctv);
  disk.sizeMB = (uint64_t(stats.f_blocks) * uint64_t(stats.f_frsize)) / (1024ULL * 1024ULL);
  disk.mountPath.assign("/"_ctv);
  bool usable = disk.sizeMB > 0;
  disks.push_back(std::move(disk));
  return usable;
}

static inline void prodigyBuildDiskInventoryLsblkCommand(String& command)
{
  command.clear();
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "lsblk -J -e7 -b --output NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,WWN,ROTA,TRAN,LOG-SEC,PHY-SEC,MOUNTPOINTS"_ctv);
}

// A mounted filesystem can sit several holders above its disks: a partition,
// then an md array, LVM volume, or dm-crypt mapping. lsblk repeats a shared
// holder under each member, so follow every parent of every row with a
// mount and give each disk underneath the first mount found in lsblk order.
static inline void prodigyAssignDiskMountPathsFromLsblkRows(const Vector<ProdigyLsblkRow>& rows, Vector<MachineDiskHardwareProfile>& disks)
{
  for (const ProdigyLsblkRow& mounted : rows)
  {
    if (mounted.mountPath.size() == 0)
    {
      continue;
    }

    Vector<String> pending = {};
    Vector<String> visited = {};
    pending.push_back(mounted.name);
    while (pending.empty() == false)
    {
      String name = pending.back();
      pending.pop_back();
      bool seen = false;
      for (const String& done : visited)
      {
        seen = seen || done.equals(name);
      }
      if (seen)
      {
        continue;
      }
      visited.push_back(name);

      for (MachineDiskHardwareProfile& disk : disks)
      {
        if (disk.name.equals(name) && disk.mountPath.size() == 0)
        {
          disk.mountPath.assign(mounted.mountPath);
        }
      }

      for (const ProdigyLsblkRow& row : rows)
      {
        if (row.name.equals(name) && row.parentName.size() > 0)
        {
          pending.push_back(row.parentName);
        }
      }
    }
  }
}

// Block devices from lsblk rows. A zero-byte device (a BMC's virtual media
// with nothing inserted) has no storage and is left out.
static inline void prodigyBuildDisksFromLsblkRows(const Vector<ProdigyLsblkRow>& rows, Vector<MachineDiskHardwareProfile>& disks)
{
  disks.clear();
  for (const ProdigyLsblkRow& row : rows)
  {
    if (row.type.equal("disk"_ctv) == false || row.sizeBytes == 0)
    {
      continue;
    }

    MachineDiskHardwareProfile disk = {};
    disk.name.assign(row.name);
    disk.path.assign(row.path);
    disk.model.assign(row.model);
    disk.serial.assign(row.serial);
    disk.wwn.assign(row.wwn);
    disk.kind = prodigyParseDiskKind(row);
    disk.bus = prodigyParseDiskBus(row.transport, row.name);
    disk.formFactor = prodigyParseDiskFormFactor(row);
    disk.logicalSectorBytes = row.logicalSectorBytes;
    disk.physicalSectorBytes = row.physicalSectorBytes;
    disk.sizeMB = row.sizeBytes / (1024ULL * 1024ULL);
    disk.mountPath.assign(row.mountPath);
    disks.push_back(std::move(disk));
  }

  prodigyAssignDiskMountPathsFromLsblkRows(rows, disks);
}

// Container storage filesystems: the /containers store and each separate
// data mount the Neuron would place container storage on, one entry per
// filesystem. statFilesystem(path, sizeMB, deviceID) reads one.
template <typename StatFilesystem>
static inline void prodigyAppendContainerStorageFilesystems(
    Vector<MachineDiskHardwareProfile>& disks, StatFilesystem&& statFilesystem,
    ProdigyMachineHardwareCollectorOptions::QuotaRootVerifier verifyQuotaRoot = nullptr)
{
  Vector<String> dataMounts = {};
  prodigyCollectUniqueContainerStorageMountPaths(disks, dataMounts);

  Vector<uint64_t> devices = {};
  auto append = [&](const String& path) -> void {
    uint64_t sizeMB = 0;
    uint64_t device = 0;
    if (statFilesystem(path, sizeMB, device) == false || sizeMB == 0)
    {
      return;
    }
    for (uint64_t seen : devices)
    {
      if (seen == device)
      {
        return;
      }
    }
    devices.push_back(device);

    MachineDiskHardwareProfile filesystem = {};
    filesystem.name.assign(path);
    filesystem.path.assign(path);
    filesystem.model.assign(prodigyContainerStorageFilesystemModel);
    filesystem.mountPath.assign(path);
    filesystem.sizeMB = sizeMB;
    // Always the fresh physical sample: never debit free space, the data
    // devices or a previous report. Nothing is withheld by size or role.
    if (path == "/containers"_ctv && verifyQuotaRoot && verifyQuotaRoot(sizeMB, device))
      filesystem.model.assign(prodigyContainerQuotaRootModel);
    disks.push_back(std::move(filesystem));
  };

  append("/containers"_ctv);
  for (const String& mountPath : dataMounts)
  {
    append(mountPath);
  }
}

static inline bool prodigyStatContainerStorageFilesystem(const String& path, uint64_t& sizeMB, uint64_t& deviceID)
{
  sizeMB = 0;
  deviceID = 0;
  std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
  struct statvfs filesystem = {};
  struct stat node = {};
  if (::statvfs(nativePath.c_str(), &filesystem) != 0 || ::stat(nativePath.c_str(), &node) != 0)
  {
    return false;
  }

  if (!filesystem.f_frsize || filesystem.f_blocks > UINT64_MAX / filesystem.f_frsize) return false;
  sizeMB = (uint64_t(filesystem.f_blocks) * uint64_t(filesystem.f_frsize)) / (1024ULL * 1024ULL);
  deviceID = uint64_t(node.st_dev);
  return true;
}

static inline bool prodigyCollectDiskInventory(
    Vector<MachineDiskHardwareProfile>& disks,
    Vector<MachineToolCapture>& captures,
    const ProdigyMachineHardwareCollectorOptions& options = {})
{
  disks.clear();
  if (options.allowLocalCommands == false)
  {
    return prodigyCollectRootFilesystemDiskInventory(disks);
  }

  String command = {};
  prodigyBuildDiskInventoryLsblkCommand(command);

  String output = {};
  if (prodigyRunRecordedLocalCommand("lsblk"_ctv, "inventory"_ctv, command, captures, output) == false)
  {
    return false;
  }

  Vector<ProdigyLsblkRow> rows;
  if (prodigyParseLsblkJSON(output, rows) == false)
  {
    return false;
  }

  prodigyBuildDisksFromLsblkRows(rows, disks);
  for (MachineDiskHardwareProfile& disk : disks)
  {
    if (disk.bus == MachineDiskBus::pcie)
    {
      prodigyPopulateDiskPcieLink(disk.name, disk);
    }
  }

  return disks.size() > 0;
}

// Name each required part of the inventory the collection could not find.
static inline void prodigyDescribeIncompleteHardwareInventory(MachineHardwareProfile& hardware, bool haveDisks, bool haveNetworkAddressing)
{
  hardware.inventoryFailure.assign("hardware inventory incomplete:"_ctv);
  if (hardware.cpu.logicalCores == 0)
  {
    hardware.inventoryFailure.append(" no logical cores"_ctv);
  }
  if (hardware.memory.totalMB == 0)
  {
    hardware.inventoryFailure.append(" no memory"_ctv);
  }
  if (haveDisks == false && hardware.disks.size() == 0)
  {
    hardware.inventoryFailure.append(" no storage"_ctv);
  }
  if (haveNetworkAddressing == false)
  {
    hardware.inventoryFailure.append(" no addressed network interface"_ctv);
  }
}

static inline bool prodigyMachineHardwareDevModeEnabled()
{
  const char *devMode = getenv("PRODIGY_DEV_MODE");
  return devMode != nullptr && devMode[0] == '1' && devMode[1] == '\0';
}

static inline bool prodigyDiskMountPathAlreadyTracked(const Vector<MachineDiskHardwareProfile>& disks, const String& mountPath)
{
  for (const MachineDiskHardwareProfile& disk : disks)
  {
    if (disk.mountPath.equals(mountPath))
    {
      return true;
    }
  }

  return false;
}

static inline void prodigyAppendDevContainerStorageMountPaths(Vector<MachineDiskHardwareProfile>& disks)
{
  if (prodigyMachineHardwareDevModeEnabled() == false)
  {
    return;
  }

  const char *mounts = getenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
  if (mounts == nullptr || mounts[0] == '\0')
  {
    return;
  }

  uint32_t devIndex = 0;
  const char *start = mounts;
  while (*start != '\0')
  {
    const char *end = start;
    while (*end != '\0' && *end != ':')
    {
      ++end;
    }

    if (end > start && *start == '/')
    {
      String mountPath = {};
      mountPath.assign(start, size_t(end - start));
      if (prodigyDiskMountPathAlreadyTracked(disks, mountPath) == false)
      {
        MachineDiskHardwareProfile disk = {};
        disk.name.snprintf<"prodigy-dev-storage-{itoa}"_ctv>(devIndex++);
        disk.path.assign(disk.name);
        disk.model.assign("prodigy-dev-container-storage"_ctv);
        disk.mountPath.assign(mountPath);

        std::string nativePath(reinterpret_cast<const char *>(mountPath.data()), mountPath.size());
        struct statvfs statbuf = {};
        if (statvfs(nativePath.c_str(), &statbuf) == 0)
        {
          disk.sizeMB = (uint64_t(statbuf.f_blocks) * uint64_t(statbuf.f_frsize)) / (1024ULL * 1024ULL);
        }

        disk.benchmark.failure.assign("dev injected storage mount"_ctv);
        disks.push_back(std::move(disk));
      }
    }

    start = (*end == ':') ? end + 1 : end;
  }
}

static inline bool prodigyParseFioBenchmarkJSON(const String& json, MachineDiskBenchmarkProfile& benchmark, bool sequentialPhase)
{
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(json.data(), json.size()).get(doc))
  {
    benchmark.failure.assign("fio output malformed"_ctv);
    return false;
  }

  simdjson::dom::array jobs;
  if (doc["jobs"].get_array().get(jobs))
  {
    benchmark.failure.assign("fio jobs missing"_ctv);
    return false;
  }

  if (jobs.begin() == jobs.end())
  {
    benchmark.failure.assign("fio jobs empty"_ctv);
    return false;
  }

  simdjson::dom::element job = *jobs.begin();
  uint64_t readBwBytes = 0;
  uint64_t writeBwBytes = 0;
  double readIops = 0;
  double writeIops = 0;
  double readLatNs = 0;
  double writeLatNs = 0;

  auto parseLatencyPercentileUs = [](simdjson::dom::element node, const char *label, uint32_t& out) -> void {
    simdjson::dom::element latNode;
    if (node["clat_ns"].get(latNode) != simdjson::SUCCESS && node["lat_ns"].get(latNode) != simdjson::SUCCESS)
    {
      return;
    }

    simdjson::dom::element percentileNode;
    if (latNode["percentile"].get(percentileNode) != simdjson::SUCCESS)
    {
      return;
    }

    double value = 0.0;
    if (percentileNode[label].get_double().get(value) != simdjson::SUCCESS)
    {
      uint64_t integerValue = 0;
      if (percentileNode[label].get_uint64().get(integerValue) == simdjson::SUCCESS)
      {
        value = double(integerValue);
      }
    }

    if (value > 0.0)
    {
      out = uint32_t(std::lround(value / 1000.0));
    }
  };

  simdjson::dom::element readNode;
  if (job["read"].get(readNode) == simdjson::SUCCESS)
  {
    (void)readNode["bw_bytes"].get_uint64().get(readBwBytes);
    (void)readNode["iops"].get_double().get(readIops);
    if (sequentialPhase == false)
    {
      parseLatencyPercentileUs(readNode, "50.000000", benchmark.randomReadLatencyP50Us);
      parseLatencyPercentileUs(readNode, "95.000000", benchmark.randomReadLatencyP95Us);
      parseLatencyPercentileUs(readNode, "99.000000", benchmark.randomReadLatencyP99Us);
      parseLatencyPercentileUs(readNode, "99.900000", benchmark.randomReadLatencyP999Us);
    }
  }

  simdjson::dom::element writeNode;
  if (job["write"].get(writeNode) == simdjson::SUCCESS)
  {
    (void)writeNode["bw_bytes"].get_uint64().get(writeBwBytes);
    (void)writeNode["iops"].get_double().get(writeIops);
    if (sequentialPhase == false)
    {
      parseLatencyPercentileUs(writeNode, "50.000000", benchmark.randomWriteLatencyP50Us);
      parseLatencyPercentileUs(writeNode, "95.000000", benchmark.randomWriteLatencyP95Us);
      parseLatencyPercentileUs(writeNode, "99.000000", benchmark.randomWriteLatencyP99Us);
      parseLatencyPercentileUs(writeNode, "99.900000", benchmark.randomWriteLatencyP999Us);
    }
  }

  if (sequentialPhase)
  {
    benchmark.sequentialReadMBps = uint32_t(readBwBytes / (1024ULL * 1024ULL));
    benchmark.sequentialWriteMBps = uint32_t(writeBwBytes / (1024ULL * 1024ULL));
  }
  else
  {
    benchmark.randomReadIops = uint32_t(std::lround(readIops));
    benchmark.randomWriteIops = uint32_t(std::lround(writeIops));
  }

  return true;
}

static inline bool prodigyBenchmarkDiskAtMountPathWithFio(const String& mountPath, const ProdigyMachineHardwareCollectorOptions& options, MachineDiskBenchmarkProfile& benchmark)
{
  if (mountPath.size() == 0)
  {
    benchmark.failure.assign("no writable mount path"_ctv);
    return false;
  }

  String fioCommand = {};
  if (prodigyResolveMachineHardwareToolCommand("fio"_ctv, fioCommand) == false)
  {
    benchmark.failure.assign("fio unavailable"_ctv);
    return false;
  }

  String filePath = {};
  filePath.snprintf<"{}/.prodigy-fio-{itoa}"_ctv>(mountPath, uint32_t(getpid()));

  auto runFioPhase = [&](const char *rw, const char *bs, uint32_t ioDepth, bool sequentialPhase) -> bool {
    String command = {};
    prodigyAppendCommandPrefix(command, options.diskBenchmarkSeconds + 4);
    String inner = {};
    inner.append(fioCommand);
    inner.snprintf_add<" --name=prodigy --filename={}"_ctv>(filePath);
    inner.snprintf_add<" --rw={}"_ctv>(String(rw));
    inner.snprintf_add<" --bs={}"_ctv>(String(bs));
    inner.snprintf_add<" --size=64M --ioengine=libaio --direct=1 --runtime={itoa} --time_based=1 --iodepth={itoa} --numjobs=1 --group_reporting=1 --output-format=json+"_ctv>(
        options.diskBenchmarkSeconds,
        ioDepth);
    if (sequentialPhase == false)
    {
      inner.append(" --lat_percentiles=1 --percentile_list=50:95:99:99.9"_ctv);
    }
    prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

    String output = {};
    int rc = -1;
    String failure = {};
    String phase = sequentialPhase ? String(rw) : String(rw);
    if (prodigyRunRecordedLocalCommand("fio"_ctv, phase, command, benchmark.captures, output, &rc, &failure) == false)
    {
      benchmark.failure = failure.size() > 0 ? failure : "fio phase failed"_ctv;
      return false;
    }

    if (prodigyParseFioBenchmarkJSON(output, benchmark, sequentialPhase) == false)
    {
      return false;
    }

    return true;
  };

  if (runFioPhase("read", "1M", 32, true) == false)
  {
    prodigyEraseFileBestEffort(filePath);
    return false;
  }

  if (runFioPhase("write", "1M", 32, true) == false)
  {
    prodigyEraseFileBestEffort(filePath);
    return false;
  }

  if (runFioPhase("randread", "4k", 1, false) == false)
  {
    prodigyEraseFileBestEffort(filePath);
    return false;
  }

  if (runFioPhase("randwrite", "4k", 1, false) == false)
  {
    prodigyEraseFileBestEffort(filePath);
    return false;
  }

  prodigyEraseFileBestEffort(filePath);
  benchmark.failure.clear();
  return true;
}

static inline void prodigyCollectDiskBenchmarks(Vector<MachineDiskHardwareProfile>& disks, const ProdigyMachineHardwareCollectorOptions& options)
{
  uint32_t benchmarked = 0;
  for (MachineDiskHardwareProfile& disk : disks)
  {
    disk.benchmark = {};

    if (disk.mountPath.size() == 0)
    {
      disk.benchmark.failure.assign("no writable mount path"_ctv);
      continue;
    }

    const MachineDiskHardwareProfile *measured = nullptr;
    for (const MachineDiskHardwareProfile& earlier : disks)
    {
      if (&earlier == &disk)
      {
        break;
      }
      if (earlier.mountPath.equals(disk.mountPath) && earlier.benchmark.failure.size() == 0)
      {
        measured = &earlier;
      }
    }
    if (measured != nullptr)
    {
      // Every disk under one mount measures the same filesystem.
      disk.benchmark = measured->benchmark;
      continue;
    }

    if (benchmarked >= options.diskBenchmarkLimit)
    {
      disk.benchmark.failure.assign("benchmark skipped due to time budget"_ctv);
      continue;
    }

    (void)prodigyBenchmarkDiskAtMountPathWithFio(disk.mountPath, options, disk.benchmark);
    benchmarked += 1;
  }
}

class ProdigyNicGatewayMapping {
public:

  String ifname;
  bool is6 = false;
  IPAddress gateway;
  IPAddress preferredSource;
  uint64_t metric = 0;
};

class ProdigyPciDescription {
public:

  String busAddress;
  String vendor;
  String model;
};

static inline void prodigyParseLspciMachineReadableLine(const String& line, ProdigyPciDescription& descriptor)
{
  descriptor = {};
  uint64_t cursor = 0;

  while (cursor < line.size() && std::isspace(unsigned(line[cursor])) == 0)
  {
    descriptor.busAddress.append(line[cursor]);
    cursor += 1;
  }

  Vector<String> quotedFields;
  while (cursor < line.size())
  {
    while (cursor < line.size() && line[cursor] != '"')
    {
      cursor += 1;
    }

    if (cursor >= line.size())
    {
      break;
    }

    cursor += 1;
    String field = {};
    while (cursor < line.size())
    {
      if (line[cursor] == '"')
      {
        cursor += 1;
        break;
      }

      if (line[cursor] == '\\' && cursor + 1 < line.size())
      {
        cursor += 1;
      }

      field.append(line[cursor]);
      cursor += 1;
    }

    quotedFields.push_back(std::move(field));
  }

  if (quotedFields.size() >= 3)
  {
    descriptor.vendor.assign(quotedFields[1]);
    descriptor.model.assign(quotedFields[2]);
  }
}

static inline void prodigyCollectPciDescriptions(Vector<ProdigyPciDescription>& descriptors, Vector<MachineToolCapture> *captures = nullptr)
{
  descriptors.clear();

  String command = {};
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "if command -v lspci >/dev/null 2>&1; then lspci -D -mm; else exit 127; fi"_ctv);

  String output = {};
  if ((captures && prodigyRunRecordedLocalCommand("lspci"_ctv, "inventory"_ctv, command, *captures, output) == false) || (captures == nullptr && prodigyRunBlockingLocalCommandCaptureStdout(command, output, nullptr, nullptr) == false))
  {
    return;
  }

  uint64_t start = 0;
  while (start < output.size())
  {
    uint64_t end = start;
    while (end < output.size() && output[end] != '\n')
    {
      end += 1;
    }

    if (end > start)
    {
      ProdigyPciDescription descriptor = {};
      prodigyParseLspciMachineReadableLine(output.substr(start, end - start, Copy::yes), descriptor);
      if (descriptor.busAddress.size() > 0)
      {
        descriptors.push_back(std::move(descriptor));
      }
    }

    start = end + 1;
  }
}

static inline const ProdigyPciDescription *prodigyFindPciDescription(const Vector<ProdigyPciDescription>& descriptors, const String& busAddress)
{
  for (const ProdigyPciDescription& descriptor : descriptors)
  {
    if (descriptor.busAddress.equals(busAddress))
    {
      return &descriptor;
    }
  }

  return nullptr;
}

static inline void prodigyApplyPciDescriptionToNic(const ProdigyPciDescription& descriptor, MachineNicHardwareProfile& nic)
{
  nic.vendor.assign(descriptor.vendor);
  nic.model.assign(descriptor.model);
}

static inline void prodigyPopulateNicPciIdentity(const String& nicName, MachineNicHardwareProfile& nic, const Vector<ProdigyPciDescription>& pciDescriptions)
{
  String path = {};
  path.snprintf<"/sys/class/net/{}/device/vendor"_ctv>(nicName);
  (void)prodigyReadTextFile(path, nic.vendorID);

  path.snprintf<"/sys/class/net/{}/device/device"_ctv>(nicName);
  (void)prodigyReadTextFile(path, nic.deviceID);

  path.snprintf<"/sys/class/net/{}/device"_ctv>(nicName);
  char busPath[PATH_MAX] = {};
  String ownedPath = {};
  ownedPath.assign(path);
  ssize_t length = readlink(ownedPath.c_str(), busPath, sizeof(busPath) - 1);
  if (length > 0)
  {
    busPath[length] = '\0';
    const char *slash = std::strrchr(busPath, '/');
    nic.busAddress.assign(slash ? slash + 1 : busPath);
  }

  if (const ProdigyPciDescription *descriptor = prodigyFindPciDescription(pciDescriptions, nic.busAddress))
  {
    prodigyApplyPciDescriptionToNic(*descriptor, nic);
  }
}

// A link is up when it is administratively up (IFF_UP) and the kernel
// reports it running (carrier present, IFF_RUNNING). operstate alone reads
// UNKNOWN for tun devices and many USB NICs that carry traffic.
static inline bool prodigyNicLinkUpFromSysfs(const String& flagsText, const String& carrierText, const String& operstate)
{
  if (flagsText.size() > 0 && carrierText.size() > 0)
  {
    String owned = {};
    owned.assign(flagsText);
    const unsigned long flags = std::strtoul(owned.c_str(), nullptr, 16);
    return (flags & IFF_UP) != 0 && carrierText.equal("1"_ctv);
  }

  return operstate.equal("up"_ctv) || operstate.equal("UP"_ctv);
}

static inline MachineNicHardwareProfile *prodigyFindNicByName(Vector<MachineNicHardwareProfile>& nics, const String& ifname)
{
  for (MachineNicHardwareProfile& nic : nics)
  {
    if (nic.name.equals(ifname))
    {
      return &nic;
    }
  }

  return nullptr;
}

static inline MachineNicHardwareProfile& prodigyFindOrAppendNicByName(Vector<MachineNicHardwareProfile>& nics, const String& ifname)
{
  if (MachineNicHardwareProfile *existing = prodigyFindNicByName(nics, ifname))
  {
    return *existing;
  }

  MachineNicHardwareProfile& nic = nics.emplace_back();
  nic.name.assign(ifname);

  String path = {};
  path.snprintf<"/sys/class/net/{}/address"_ctv>(ifname);
  (void)prodigyReadTextFile(path, nic.mac);
  path.snprintf<"/sys/class/net/{}/operstate"_ctv>(ifname);
  String operstate = {};
  (void)prodigyReadTextFile(path, operstate);
  path.snprintf<"/sys/class/net/{}/flags"_ctv>(ifname);
  String flags = {};
  (void)prodigyReadTextFile(path, flags);
  path.snprintf<"/sys/class/net/{}/carrier"_ctv>(ifname);
  String carrier = {};
  (void)prodigyReadTextFile(path, carrier);
  nic.up = prodigyNicLinkUpFromSysfs(flags, carrier, operstate);

  return nic;
}

static inline bool prodigyAssignNicMacFromSockaddr(const struct sockaddr *address, MachineNicHardwareProfile& nic)
{
  if (address == nullptr || address->sa_family != AF_PACKET)
  {
    return false;
  }

  const struct sockaddr_ll *packetAddress = reinterpret_cast<const struct sockaddr_ll *>(address);
  if (packetAddress->sll_halen != 6)
  {
    return false;
  }

  char text[18] = {};
  std::snprintf(text,
                sizeof(text),
                "%02x:%02x:%02x:%02x:%02x:%02x",
                unsigned(packetAddress->sll_addr[0]),
                unsigned(packetAddress->sll_addr[1]),
                unsigned(packetAddress->sll_addr[2]),
                unsigned(packetAddress->sll_addr[3]),
                unsigned(packetAddress->sll_addr[4]),
                unsigned(packetAddress->sll_addr[5]));
  nic.mac.assign(text);
  return true;
}

static inline const ProdigyNicGatewayMapping *prodigyFindNicGateway(const Vector<ProdigyNicGatewayMapping>& gateways, const String& ifname, bool is6)
{
  for (const ProdigyNicGatewayMapping& gateway : gateways)
  {
    if (gateway.ifname.equals(ifname) && gateway.is6 == is6)
    {
      return &gateway;
    }
  }

  return nullptr;
}

static inline uint8_t prodigyPrefixLengthFromNetmask(const struct sockaddr *netmask, bool is6)
{
  if (netmask == nullptr)
  {
    return is6 ? 128 : 32;
  }

  if (is6 == false && netmask->sa_family == AF_INET)
  {
    uint32_t mask = ntohl(reinterpret_cast<const struct sockaddr_in *>(netmask)->sin_addr.s_addr);
    return uint8_t(__builtin_popcount(mask));
  }

  if (is6 && netmask->sa_family == AF_INET6)
  {
    const uint8_t *bytes = reinterpret_cast<const struct sockaddr_in6 *>(netmask)->sin6_addr.s6_addr;
    uint8_t bits = 0;
    for (uint32_t i = 0; i < 16; ++i)
    {
      bits = uint8_t(bits + __builtin_popcount(unsigned(bytes[i])));
    }
    return bits;
  }

  return is6 ? 128 : 32;
}

static inline bool prodigyCollectNicInventoryFromProcess(Vector<MachineNicHardwareProfile>& nics)
{
  nics.clear();

  struct ifaddrs *addresses = nullptr;
  if (getifaddrs(&addresses) != 0)
  {
    return false;
  }

  for (struct ifaddrs *ifa = addresses; ifa != nullptr; ifa = ifa->ifa_next)
  {
    if (ifa->ifa_name == nullptr || ifa->ifa_name[0] == '\0' || std::strcmp(ifa->ifa_name, "lo") == 0)
    {
      continue;
    }

    String ifname = {};
    ifname.assign(ifa->ifa_name);
    MachineNicHardwareProfile& nic = prodigyFindOrAppendNicByName(nics, ifname);
    // getifaddrs reports dev_get_flags(): IFF_RUNNING carries the carrier.
    nic.up = nic.up || ((ifa->ifa_flags & IFF_UP) != 0 && (ifa->ifa_flags & IFF_RUNNING) != 0);

    if (ifa->ifa_addr == nullptr)
    {
      continue;
    }

    MachineNicSubnetHardwareProfile subnet = {};
    if (ifa->ifa_addr->sa_family == AF_PACKET)
    {
      (void)prodigyAssignNicMacFromSockaddr(ifa->ifa_addr, nic);
      continue;
    }
    else if (ifa->ifa_addr->sa_family == AF_INET)
    {
      subnet.address = {};
      subnet.address.is6 = false;
      subnet.address.v4 = reinterpret_cast<const struct sockaddr_in *>(ifa->ifa_addr)->sin_addr.s_addr;
      prodigyComputePrefixNetwork(subnet.address, prodigyPrefixLengthFromNetmask(ifa->ifa_netmask, false), subnet.subnet);
    }
    else if (ifa->ifa_addr->sa_family == AF_INET6)
    {
      const struct in6_addr& raw = reinterpret_cast<const struct sockaddr_in6 *>(ifa->ifa_addr)->sin6_addr;
      if (IN6_IS_ADDR_UNSPECIFIED(&raw) || IN6_IS_ADDR_LOOPBACK(&raw) || IN6_IS_ADDR_MULTICAST(&raw))
      {
        continue;
      }

      subnet.address = {};
      subnet.address.is6 = true;
      std::memcpy(subnet.address.v6, raw.s6_addr, 16);
      prodigyComputePrefixNetwork(subnet.address, prodigyPrefixLengthFromNetmask(ifa->ifa_netmask, true), subnet.subnet);
    }
    else
    {
      continue;
    }

    nic.subnets.push_back(std::move(subnet));
  }

  freeifaddrs(addresses);
  return nics.empty() == false;
}

static inline void prodigyCollectNicDefaultRouteGateways(const String& routeOutput, bool is6, Vector<ProdigyNicGatewayMapping>& gateways)
{
  if (routeOutput.size() > 0)
  {
    simdjson::dom::parser routeParser;
    simdjson::dom::element routeDoc;
    if (routeParser.parse(routeOutput.data(), routeOutput.size()).get(routeDoc) == simdjson::SUCCESS && routeDoc.type() == simdjson::dom::element_type::ARRAY)
    {
      for (simdjson::dom::element route : routeDoc.get_array())
      {
        String ifname = {};
        String dst = {};
        String gatewayText = {};
        String preferredSourceText = {};

        simdjson::dom::element value;
        if (route["dev"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
        {
          ifname.assign(value.get_c_str());
        }
        if (route["dst"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
        {
          dst.assign(value.get_c_str());
        }
        if (route["gateway"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
        {
          gatewayText.assign(value.get_c_str());
        }
        if (route["prefsrc"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
        {
          preferredSourceText.assign(value.get_c_str());
        }

        if (ifname.size() == 0 || (dst.equal("default"_ctv) == false && dst.equal("::/0"_ctv) == false))
        {
          continue;
        }

        ProdigyNicGatewayMapping mapping = {};
        mapping.ifname.assign(ifname);
        mapping.is6 = is6;
        if (gatewayText.size() > 0 && (prodigyParseIPAddressLiteral(gatewayText, mapping.gateway) == false || mapping.gateway.is6 != mapping.is6))
        {
          continue;
        }
        if (preferredSourceText.size() > 0 &&
            (prodigyParseIPAddressLiteral(preferredSourceText, mapping.preferredSource) == false || mapping.preferredSource.is6 != mapping.is6))
        {
          mapping.preferredSource = {};
        }
        (void)route["metric"].get_uint64().get(mapping.metric);
        gateways.push_back(std::move(mapping));
      }
    }
  }
}

static inline bool prodigyPopulateNicSubnetsFromJSON(Vector<MachineNicHardwareProfile>& nics, const String& addressOutput)
{
  simdjson::dom::parser addressParser;
  simdjson::dom::element addressDoc;
  if (addressParser.parse(addressOutput.data(), addressOutput.size()).get(addressDoc))
  {
    return false;
  }

  if (addressDoc.type() != simdjson::dom::element_type::ARRAY)
  {
    return false;
  }

  for (simdjson::dom::element iface : addressDoc.get_array())
  {
    String ifname = {};
    simdjson::dom::element ifnameValue;
    if (iface["ifname"].get(ifnameValue) != simdjson::SUCCESS || ifnameValue.type() != simdjson::dom::element_type::STRING)
    {
      continue;
    }

    ifname.assign(ifnameValue.get_c_str());
    MachineNicHardwareProfile *nic = prodigyFindNicByName(nics, ifname);
    if (nic == nullptr)
    {
      continue;
    }

    simdjson::dom::array addrInfo;
    if (iface["addr_info"].get_array().get(addrInfo))
    {
      continue;
    }

    for (simdjson::dom::element addr : addrInfo)
    {
      String family = {};
      String local = {};
      uint64_t prefixLength = 0;
      simdjson::dom::element value;

      if (addr["family"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        family.assign(value.get_c_str());
      }
      if (addr["local"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        local.assign(value.get_c_str());
      }
      if (addr["prefixlen"].get_uint64().get(prefixLength))
      {
        continue;
      }

      if (local.size() == 0 || (family.equal("inet"_ctv) == false && family.equal("inet6"_ctv) == false))
      {
        continue;
      }

      MachineNicSubnetHardwareProfile subnet = {};
      if (prodigyParseIPAddressLiteral(local, subnet.address) == false)
      {
        continue;
      }

      prodigyComputePrefixNetwork(subnet.address, uint8_t(prefixLength), subnet.subnet);
      nic->subnets.push_back(std::move(subnet));
    }
  }

  return true;
}

static inline MachineNicSubnetKernelOnLinkRoute prodigyKernelOnLinkIPv6RouteForSubnet(
    const MachineNetworkHardwareProfile& network,
    const MachineNicHardwareProfile& nic,
    const MachineNicSubnetHardwareProfile& subnet)
{
  if (subnet.address.is6 == false)
  {
    return MachineNicSubnetKernelOnLinkRoute::absent;
  }

  bool capturedRouteTable = false;
  for (const MachineToolCapture& capture : network.captures)
  {
    if (capture.tool.equal("ip"_ctv) == false || capture.phase.equal("route-show-ipv6"_ctv) == false || capture.succeeded == false)
    {
      continue;
    }

    simdjson::dom::parser routeParser;
    simdjson::dom::element routeDoc;
    if (routeParser.parse(capture.output.data(), capture.output.size()).get(routeDoc) ||
        routeDoc.type() != simdjson::dom::element_type::ARRAY)
    {
      continue;
    }
    capturedRouteTable = true;

    for (simdjson::dom::element route : routeDoc.get_array())
    {
      String ifname = {};
      String destination = {};
      String routeType = {};
      simdjson::dom::element value;
      if (route["dev"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        ifname.assign(value.get_c_str());
      }
      if (route["dst"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        destination.assign(value.get_c_str());
      }
      if (route["type"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        routeType.assign(value.get_c_str());
      }

      // `ip -j route` omits type for ordinary unicast routes. A connected
      // prefix can be installed by kernel, RA, or static configuration, so
      // protocol is provenance rather than reachability.
      simdjson::dom::element gateway;
      if (ifname.size() == 0 || destination.size() == 0 ||
          (routeType.size() > 0 && routeType.equal("unicast"_ctv) == false) ||
          route["gateway"].get(gateway) == simdjson::SUCCESS)
      {
        continue;
      }

      const char *slash = std::strrchr(destination.c_str(), '/');
      if (slash == nullptr)
      {
        continue;
      }

      String networkText = {};
      networkText.assign(destination.c_str(), uint64_t(slash - destination.c_str()));
      IPPrefix routePrefix = {};
      if (prodigyParseIPAddressLiteral(networkText, routePrefix.network) == false || routePrefix.network.is6 == false)
      {
        continue;
      }
      char *prefixEnd = nullptr;
      errno = 0;
      const unsigned long prefixLength = std::strtoul(slash + 1, &prefixEnd, 10);
      if (prefixEnd == slash + 1 || *prefixEnd != '\0' || errno != 0 || prefixLength > 128)
      {
        continue;
      }
      routePrefix.cidr = uint8_t(prefixLength);
      if (routePrefix.equals(routePrefix.canonicalized()) == false)
      {
        continue;
      }

      if (nic.name.equals(ifname) && subnet.subnet.equals(routePrefix))
      {
        return MachineNicSubnetKernelOnLinkRoute::present;
      }
    }
  }

  return capturedRouteTable ? MachineNicSubnetKernelOnLinkRoute::absent : MachineNicSubnetKernelOnLinkRoute::unknown;
}

static inline bool prodigyApplyNicDefaultRouteSource(
    Vector<MachineNicHardwareProfile>& nics,
    const Vector<ProdigyNicGatewayMapping>& defaultGateways,
    const String& routeGetOutput,
    bool is6)
{
  simdjson::dom::parser parser;
  simdjson::dom::element document;
  if (parser.parse(routeGetOutput.data(), routeGetOutput.size()).get(document) || document.type() != simdjson::dom::element_type::ARRAY)
  {
    return false;
  }

  for (simdjson::dom::element route : document.get_array())
  {
    String ifname = {};
    String sourceText = {};
    String gatewayText = {};
    simdjson::dom::element value;
    if (route["dev"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      ifname.assign(value.get_c_str());
    }
    if (route["src"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      sourceText.assign(value.get_c_str());
    }
    else if (route["prefsrc"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      sourceText.assign(value.get_c_str());
    }
    if (route["gateway"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      gatewayText.assign(value.get_c_str());
    }

    if (ifname.size() == 0 || sourceText.size() == 0 || prodigyFindNicGateway(defaultGateways, ifname, is6) == nullptr)
    {
      continue;
    }

    IPAddress source = {};
    if (prodigyParseIPAddressLiteral(sourceText, source) == false || source.is6 != is6)
    {
      continue;
    }

    IPAddress gateway = {};
    if (gatewayText.size() > 0 && (prodigyParseIPAddressLiteral(gatewayText, gateway) == false || gateway.is6 != is6))
    {
      continue;
    }

    MachineNicHardwareProfile *nic = prodigyFindNicByName(nics, ifname);
    if (nic == nullptr)
    {
      continue;
    }

    for (MachineNicSubnetHardwareProfile& subnet : nic->subnets)
    {
      if (subnet.address.equals(source))
      {
        subnet.gateway = gateway;
        subnet.internetReachable = true;
        return true;
      }
    }
  }

  return false;
}

// Policy routing can send the probe destination to an interface that has no
// default route, as a VPN does with its own table of half-default routes. The
// lowest-metric default route still names the uplink, and its preferred source
// (or the subnet that holds its gateway) is the address egress leaves from.
// A link-local IPv6 gateway does not identify a source; leave that unknown.
static inline bool prodigyApplyNicDefaultRoutePreferredSource(
    Vector<MachineNicHardwareProfile>& nics,
    const Vector<ProdigyNicGatewayMapping>& defaultGateways,
    bool is6)
{
  const ProdigyNicGatewayMapping *selected = nullptr;
  MachineNicSubnetHardwareProfile *selectedSubnet = nullptr;
  for (const ProdigyNicGatewayMapping& mapping : defaultGateways)
  {
    if (mapping.is6 != is6 || (selected != nullptr && mapping.metric >= selected->metric))
    {
      continue;
    }

    MachineNicHardwareProfile *nic = prodigyFindNicByName(nics, mapping.ifname);
    if (nic == nullptr)
    {
      continue;
    }

    for (MachineNicSubnetHardwareProfile& subnet : nic->subnets)
    {
      if (subnet.address.is6 != is6)
      {
        continue;
      }

      bool matches = false;
      if (mapping.preferredSource.isNull() == false)
      {
        matches = subnet.address.equals(mapping.preferredSource);
      }
      else if (mapping.gateway.isNull() == false &&
               (is6 == false || subnet.address.v6[0] != 0xfe || (subnet.address.v6[1] & 0xc0) != 0x80))
      {
        IPPrefix gatewayPrefix = {};
        prodigyComputePrefixNetwork(mapping.gateway, subnet.subnet.cidr, gatewayPrefix);
        matches = gatewayPrefix.equals(subnet.subnet);
      }

      if (matches)
      {
        selected = &mapping;
        selectedSubnet = &subnet;
        break;
      }
    }
  }

  if (selectedSubnet == nullptr)
  {
    return false;
  }

  selectedSubnet->gateway = selected->gateway;
  selectedSubnet->internetReachable = true;
  return true;
}

static inline bool prodigyPopulateNicsFromIpLinkJSON(Vector<MachineNicHardwareProfile>& nics, const String& output)
{
  nics.clear();

  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(output.data(), output.size()).get(doc))
  {
    return false;
  }

  if (doc.type() != simdjson::dom::element_type::ARRAY)
  {
    return false;
  }

  for (simdjson::dom::element iface : doc.get_array())
  {
    String ifname = {};
    String mac = {};
    String operstate = {};
    bool haveFlags = false;
    bool adminUp = false;
    bool noCarrier = false;

    simdjson::dom::element value;
    if (iface["flags"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::ARRAY)
    {
      haveFlags = true;
      for (simdjson::dom::element flag : value.get_array())
      {
        if (flag.type() != simdjson::dom::element_type::STRING)
        {
          continue;
        }
        std::string_view name = flag.get_string().value_unsafe();
        adminUp = adminUp || name == "UP";
        // iproute2 prints NO-CARRIER exactly when IFF_UP is set without IFF_RUNNING.
        noCarrier = noCarrier || name == "NO-CARRIER";
      }
    }
    if (iface["ifname"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      ifname.assign(value.get_c_str());
    }
    if (iface["address"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      mac.assign(value.get_c_str());
    }
    if (iface["operstate"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      operstate.assign(value.get_c_str());
    }

    if (ifname.size() == 0 || ifname.equal("lo"_ctv))
    {
      continue;
    }

    MachineNicHardwareProfile& nic = nics.emplace_back();
    nic.name.assign(ifname);
    nic.mac.assign(mac);
    nic.up = haveFlags ? (adminUp && noCarrier == false) : (operstate.equal("UP"_ctv) || operstate.equal("up"_ctv));
  }

  return nics.empty() == false;
}

static inline void prodigyParseEthtoolOutput(const String& output, MachineNicHardwareProfile& nic)
{
  String field = {};
  if (prodigyReadFirstCpuinfoField(output, "Speed", field))
  {
    String owned = {};
    owned.assign(field);
    uint64_t speed = std::strtoull(owned.c_str(), nullptr, 10);
    if (speed > 0 && speed <= UINT32_MAX)
    {
      nic.linkSpeedMbps = uint32_t(speed);
    }
  }
}

// "dddd:bb:dd.f", the spelling of the sysfs device link of a PCI function.
static inline bool prodigyNicBusInfoIsPciAddress(const String& text)
{
  if (text.size() != 12 || text[4] != ':' || text[7] != ':' || text[10] != '.')
  {
    return false;
  }

  for (uint64_t index = 0; index < text.size(); ++index)
  {
    if (index == 4 || index == 7 || index == 10)
    {
      continue;
    }
    if (std::isxdigit(unsigned(text[index])) == 0)
    {
      return false;
    }
  }

  return true;
}

static inline void prodigyParseEthtoolDriverInfoOutput(const String& output, MachineNicHardwareProfile& nic)
{
  String field = {};
  if (prodigyReadFirstCpuinfoField(output, "driver", field))
  {
    nic.driver.assign(field);
  }
  // The bus address marks a physical link. Software devices report a driver
  // label here ("tun", "N/A" for a bridge), and a USB adapter reports its
  // host-controller path, so only a PCI function can fill an unset address.
  if (nic.busAddress.size() == 0 && prodigyReadFirstCpuinfoField(output, "bus-info", field) &&
      prodigyNicBusInfoIsPciAddress(field))
  {
    nic.busAddress.assign(field);
  }
}

static inline bool prodigyCollectNicSubnets(Vector<MachineNicHardwareProfile>& nics, Vector<MachineToolCapture>& captures)
{
  String command = {};
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "ip -j address show"_ctv);

  String addressOutput = {};
  if (prodigyRunRecordedLocalCommand("ip"_ctv, "addr-show"_ctv, command, captures, addressOutput) == false)
  {
    return false;
  }

  Vector<ProdigyNicGatewayMapping> defaultGateways = {};
  for (bool is6 : {false, true})
  {
    String inner = {};
    inner.append("ip -j "_ctv);
    if (is6)
    {
      inner.append("-6 "_ctv);
    }
    else
    {
      inner.append("-4 "_ctv);
    }
    inner.append("route show table all"_ctv);
    command.clear();
    prodigyAppendCommandPrefix(command, 4);
    prodigyAppendMachineHardwareShellSingleQuoted(command, inner);

    String routeOutput = {};
    if (is6)
    {
      if (prodigyRunRecordedLocalCommand("ip"_ctv, "route-show-ipv6"_ctv, command, captures, routeOutput))
      {
        prodigyCollectNicDefaultRouteGateways(routeOutput, true, defaultGateways);
      }
    }
    else if (prodigyRunRecordedLocalCommand("ip"_ctv, "route-show-ipv4"_ctv, command, captures, routeOutput))
    {
      prodigyCollectNicDefaultRouteGateways(routeOutput, false, defaultGateways);
    }
  }
  if (prodigyPopulateNicSubnetsFromJSON(nics, addressOutput) == false)
  {
    return false;
  }
  auto collectDefaultRouteSource = [&](bool is6, const String& destination, const String& phase) -> void {
    String inner = {};
    inner.append("ip -j "_ctv);
    if (is6)
    {
      inner.append("-6 "_ctv);
    }
    else
    {
      inner.append("-4 "_ctv);
    }
    inner.append("route get "_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(inner, destination);
    String routeGetCommand = {};
    prodigyAppendCommandPrefix(routeGetCommand, 4);
    prodigyAppendMachineHardwareShellSingleQuoted(routeGetCommand, inner);
    String routeGetOutput = {};
    if (prodigyRunRecordedLocalCommand("ip"_ctv, phase, routeGetCommand, captures, routeGetOutput) &&
        prodigyApplyNicDefaultRouteSource(nics, defaultGateways, routeGetOutput, is6))
    {
      return;
    }
    (void)prodigyApplyNicDefaultRoutePreferredSource(nics, defaultGateways, is6);
  };
  collectDefaultRouteSource(false, "1.1.1.1"_ctv, "route-get-ipv4"_ctv);
  collectDefaultRouteSource(true, "2606:4700:4700::1111"_ctv, "route-get-ipv6"_ctv);
  return true;
}

static inline void prodigyCollectNicInventory(MachineNetworkHardwareProfile& network, const ProdigyMachineHardwareCollectorOptions& options = {})
{
  network.nics.clear();
  if (options.allowLocalCommands == false)
  {
    (void)prodigyCollectNicInventoryFromProcess(network.nics);
    return;
  }

  Vector<ProdigyPciDescription> pciDescriptions;
  prodigyCollectPciDescriptions(pciDescriptions, &network.captures);

  String command = {};
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "ip -j link show"_ctv);
  String output = {};
  if (prodigyRunRecordedLocalCommand("ip"_ctv, "link-show"_ctv, command, network.captures, output))
  {
    (void)prodigyPopulateNicsFromIpLinkJSON(network.nics, output);
  }

  String ethtoolCommand = {};
  bool haveEthtool = prodigyResolveSystemToolPath("ethtool"_ctv, ethtoolCommand);
  for (MachineNicHardwareProfile& nic : network.nics)
  {
    prodigyPopulateNicPciIdentity(nic.name, nic, pciDescriptions);

    if (haveEthtool == false)
    {
      continue;
    }

    String inner = {};
    prodigyAppendMachineHardwareShellSingleQuoted(inner, ethtoolCommand);
    inner.append(' ');
    prodigyAppendMachineHardwareShellSingleQuoted(inner, nic.name);

    command.clear();
    prodigyAppendCommandPrefix(command, 4);
    prodigyAppendMachineHardwareShellSingleQuoted(command, inner);
    output.clear();
    if (prodigyRunRecordedLocalCommand("ethtool"_ctv, "link"_ctv, command, nic.captures, output))
    {
      prodigyParseEthtoolOutput(output, nic);
    }

    inner.clear();
    prodigyAppendMachineHardwareShellSingleQuoted(inner, ethtoolCommand);
    inner.append(" -i "_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(inner, nic.name);

    command.clear();
    prodigyAppendCommandPrefix(command, 4);
    prodigyAppendMachineHardwareShellSingleQuoted(command, inner);
    output.clear();
    if (prodigyRunRecordedLocalCommand("ethtool"_ctv, "driver"_ctv, command, nic.captures, output))
    {
      prodigyParseEthtoolDriverInfoOutput(output, nic);
    }
  }

  (void)prodigyCollectNicSubnets(network.nics, network.captures);
}

static inline bool prodigyParseIperf3JSON(const String& output, uint32_t& sentMbps, uint32_t& receivedMbps)
{
  sentMbps = 0;
  receivedMbps = 0;

  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(output.data(), output.size()).get(doc))
  {
    return false;
  }

  simdjson::dom::element endNode;
  if (doc["end"].get(endNode) != simdjson::SUCCESS)
  {
    return false;
  }

  auto parseMbps = [](simdjson::dom::element node) -> uint32_t {
    double bitsPerSecond = 0.0;
    if (node["bits_per_second"].get_double().get(bitsPerSecond) != simdjson::SUCCESS)
    {
      uint64_t integerValue = 0;
      if (node["bits_per_second"].get_uint64().get(integerValue) == simdjson::SUCCESS)
      {
        bitsPerSecond = double(integerValue);
      }
    }

    if (bitsPerSecond <= 0.0)
    {
      return 0;
    }

    return uint32_t(std::lround(bitsPerSecond / 1000000.0));
  };

  simdjson::dom::element sentNode;
  if (endNode["sum_sent"].get(sentNode) == simdjson::SUCCESS)
  {
    sentMbps = parseMbps(sentNode);
  }

  simdjson::dom::element receivedNode;
  if (endNode["sum_received"].get(receivedNode) == simdjson::SUCCESS)
  {
    receivedMbps = parseMbps(receivedNode);
  }

  return sentMbps > 0 || receivedMbps > 0;
}

static inline bool prodigyParseSpeedtestJSON(
    const String& output,
    uint32_t& latencyMs,
    uint32_t& downloadMbps,
    uint32_t& uploadMbps,
    String *serverName = nullptr,
    String *interfaceName = nullptr,
    IPAddress *sourceAddress = nullptr)
{
  latencyMs = 0;
  downloadMbps = 0;
  uploadMbps = 0;
  if (serverName)
  {
    serverName->clear();
  }
  if (interfaceName)
  {
    interfaceName->clear();
  }
  if (sourceAddress)
  {
    *sourceAddress = {};
  }

  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(output.data(), output.size()).get(doc))
  {
    return false;
  }

  auto parseDoubleValue = [](simdjson::dom::element object, const char *field, double& value) -> bool {
    value = 0.0;
    simdjson::dom::element node;
    if (object[field].get(node) != simdjson::SUCCESS)
    {
      return false;
    }

    if (node.get_double().get(value) == simdjson::SUCCESS)
    {
      return true;
    }

    uint64_t unsignedValue = 0;
    if (node.get_uint64().get(unsignedValue) == simdjson::SUCCESS)
    {
      value = double(unsignedValue);
      return true;
    }

    int64_t signedValue = 0;
    if (node.get_int64().get(signedValue) == simdjson::SUCCESS)
    {
      value = double(signedValue);
      return true;
    }

    return false;
  };

  simdjson::dom::element pingNode;
  simdjson::dom::element downloadNode;
  simdjson::dom::element uploadNode;
  if (doc["ping"].get(pingNode) != simdjson::SUCCESS || doc["download"].get(downloadNode) != simdjson::SUCCESS || doc["upload"].get(uploadNode) != simdjson::SUCCESS)
  {
    return false;
  }

  double pingLatency = 0.0;
  double downloadBytesPerSecond = 0.0;
  double uploadBytesPerSecond = 0.0;
  if (parseDoubleValue(pingNode, "latency", pingLatency) == false || parseDoubleValue(downloadNode, "bandwidth", downloadBytesPerSecond) == false || parseDoubleValue(uploadNode, "bandwidth", uploadBytesPerSecond) == false)
  {
    return false;
  }

  if (pingLatency <= 0.0 || downloadBytesPerSecond <= 0.0 || uploadBytesPerSecond <= 0.0)
  {
    return false;
  }

  latencyMs = std::max<uint32_t>(1, uint32_t(std::lround(pingLatency)));
  downloadMbps = std::max<uint32_t>(1, uint32_t(std::lround((downloadBytesPerSecond * 8.0) / 1000000.0)));
  uploadMbps = std::max<uint32_t>(1, uint32_t(std::lround((uploadBytesPerSecond * 8.0) / 1000000.0)));

  if (serverName)
  {
    simdjson::dom::element serverNode;
    if (doc["server"].get(serverNode) == simdjson::SUCCESS)
    {
      simdjson::dom::element value;
      String name = {};
      String location = {};
      String host = {};
      if (serverNode["name"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        name.assign(value.get_c_str());
      }
      if (serverNode["location"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        location.assign(value.get_c_str());
      }
      if (serverNode["host"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
      {
        host.assign(value.get_c_str());
      }

      if (name.size() > 0 && location.size() > 0)
      {
        serverName->assign(name);
        serverName->append(" / "_ctv);
        serverName->append(location);
      }
      else if (name.size() > 0)
      {
        serverName->assign(name);
      }
      else if (location.size() > 0)
      {
        serverName->assign(location);
      }
      else if (host.size() > 0)
      {
        serverName->assign(host);
      }
    }
  }

  simdjson::dom::element interfaceNode;
  if (doc["interface"].get(interfaceNode) == simdjson::SUCCESS)
  {
    simdjson::dom::element value;

    if (interfaceName && interfaceNode["name"].get(value) == simdjson::SUCCESS && value.type() == simdjson::dom::element_type::STRING)
    {
      interfaceName->assign(value.get_c_str());
    }

    auto parseIPAddressField = [&](const char *field, IPAddress *target) -> void {
      if (target == nullptr)
      {
        return;
      }

      simdjson::dom::element node;
      if (interfaceNode[field].get(node) != simdjson::SUCCESS || node.type() != simdjson::dom::element_type::STRING)
      {
        return;
      }

      String text = {};
      text.assign(node.get_c_str());
      IPAddress parsed = {};
      struct in_addr address4 = {};
      struct in6_addr address6 = {};
      if (inet_pton(AF_INET, text.c_str(), &address4) == 1)
      {
        parsed = {};
        parsed.v4 = address4.s_addr;
        parsed.is6 = false;
        *target = parsed;
      }
      else if (inet_pton(AF_INET6, text.c_str(), &address6) == 1)
      {
        parsed = {};
        memcpy(parsed.v6, &address6, sizeof(address6));
        parsed.is6 = true;
        *target = parsed;
      }
    };

    parseIPAddressField("internalIp", sourceAddress);
  }

  return true;
}

static inline void prodigyTagInternetReachableNicSubnets(MachineNetworkHardwareProfile& network)
{
  // Route collection has already marked only the kernel-selected source for
  // each family default route. Preserve those scheduling facts and add a
  // speedtest-selected source when one is available.
  if (network.internet.sourceAddress.isNull())
  {
    return;
  }

  auto markMatchingSubnet = [&](bool requireInterfaceName) -> bool {
    for (MachineNicHardwareProfile& nic : network.nics)
    {
      if (requireInterfaceName && network.internet.interfaceName.size() > 0 && nic.name.equals(network.internet.interfaceName) == false)
      {
        continue;
      }

      for (MachineNicSubnetHardwareProfile& subnet : nic.subnets)
      {
        if (subnet.address.equals(network.internet.sourceAddress))
        {
          subnet.internetReachable = true;
          return true;
        }
      }
    }

    return false;
  };

  if (network.internet.interfaceName.size() > 0 && markMatchingSubnet(true))
  {
    return;
  }

  (void)markMatchingSubnet(false);
}

// Internet benchmark: the one speedtest measurement that the placement
// thresholds (minInternetDownloadMbps, minInternetUploadMbps,
// maxInternetLatencyMs) compare against. The Neuron measures once shortly
// after it joins, then refreshes hours apart with jitter, at most one run at a
// time, never while the link is busy, and under hard byte and duration caps.
class ProdigyInternetBenchmarkPolicy {
public:

  bool enabled = true;
  // Let join-time traffic (artifact downloads, state sync) settle first.
  int64_t joinDelayMs = 60'000;
  int64_t refreshIntervalMs = 6LL * 60LL * 60LL * 1000LL;
  // Uniform [0, refreshJitterMs) is added to every refresh so a fleet that
  // joined together does not measure together.
  int64_t refreshJitterMs = 2LL * 60LL * 60LL * 1000LL;
  // Rate limit: two runs never start closer together than this, whatever
  // asks for them (rejoin, failure retry, busy postponement).
  int64_t minimumSpacingMs = 60LL * 60LL * 1000LL;
  int64_t failureRetryMs = 2LL * 60LL * 60LL * 1000LL;
  int64_t busyPostponeMs = 10LL * 60LL * 1000LL;
  uint32_t maxBusyPostponements = 6;
  uint32_t busyThresholdMbps = 100;
  uint32_t busySampleMs = 2'000;
  uint32_t timeoutSeconds = 45;
  uint64_t maxBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
  // Ookla endpoint selection. Empty means the CLI's own nearest-server pick.
  String serverID;
  String host;
  // Test seam only; never loaded from the environment.
  String toolPathOverride;
};

static inline bool prodigyInternetBenchmarkServerIDValid(const String& text)
{
  if (text.size() == 0 || text.size() > 10)
  {
    return false;
  }

  for (uint64_t i = 0; i < text.size(); ++i)
  {
    if (text[i] < '0' || text[i] > '9')
    {
      return false;
    }
  }

  return true;
}

static inline bool prodigyInternetBenchmarkHostValid(const String& text)
{
  if (text.size() == 0 || text.size() > 261)
  {
    return false;
  }

  for (uint64_t i = 0; i < text.size(); ++i)
  {
    const char c = char(text[i]);
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '[' || c == ']';
    if (ok == false)
    {
      return false;
    }
  }

  return true;
}

// PRODIGY_INTERNET_BENCHMARK=0 disables and =1 forces collection; a dev or
// virtual-datacenter test machine (PRODIGY_DEV_MODE=1) is off by default.
// PRODIGY_INTERNET_BENCHMARK_SERVER_ID or _HOST pins the Ookla endpoint.
// _INTERVAL_SECONDS (>= 1h), _MAX_BYTES (>= 1 MiB) and _TIMEOUT_SECONDS
// (10..300) tune the cadence and caps. Invalid values keep the defaults.
template <typename Lookup>
static inline void prodigyLoadInternetBenchmarkPolicy(ProdigyInternetBenchmarkPolicy& policy, Lookup&& lookup)
{
  auto read = [&](const char *name, String& value) -> bool {
    value.clear();
    const char *text = lookup(name);
    if (text == nullptr || text[0] == '\0')
    {
      return false;
    }
    value.assign(text);
    return true;
  };
  auto readUnsigned = [&](const char *name, uint64_t& value) -> bool {
    value = 0;
    String text = {};
    if (read(name, text) == false || text.size() > 19)
    {
      return false;
    }
    for (uint64_t i = 0; i < text.size(); ++i)
    {
      if (text[i] < '0' || text[i] > '9')
      {
        return false;
      }
      value = value * 10 + uint64_t(text[i] - '0');
    }
    return true;
  };

  String text = {};
  if (read("PRODIGY_INTERNET_BENCHMARK", text))
  {
    if (text.equal("0"_ctv))
    {
      policy.enabled = false;
    }
    else if (text.equal("1"_ctv))
    {
      policy.enabled = true;
    }
  }
  else if (read("PRODIGY_DEV_MODE", text) && text.equal("1"_ctv))
  {
    policy.enabled = false;
  }

  if (read("PRODIGY_INTERNET_BENCHMARK_SERVER_ID", text) && prodigyInternetBenchmarkServerIDValid(text))
  {
    policy.serverID = text;
  }
  if (read("PRODIGY_INTERNET_BENCHMARK_HOST", text) && prodigyInternetBenchmarkHostValid(text))
  {
    policy.host = text;
  }

  uint64_t value = 0;
  if (readUnsigned("PRODIGY_INTERNET_BENCHMARK_INTERVAL_SECONDS", value) && value >= 3600 && value <= 30ULL * 24ULL * 3600ULL)
  {
    policy.refreshIntervalMs = int64_t(value) * 1000;
    policy.refreshJitterMs = policy.refreshIntervalMs / 3;
  }
  if (readUnsigned("PRODIGY_INTERNET_BENCHMARK_MAX_BYTES", value) && value >= 1024ULL * 1024ULL)
  {
    policy.maxBytes = value;
  }
  if (readUnsigned("PRODIGY_INTERNET_BENCHMARK_TIMEOUT_SECONDS", value) && value >= 10 && value <= 300)
  {
    policy.timeoutSeconds = uint32_t(value);
  }
}

static inline void prodigyLoadInternetBenchmarkPolicyFromEnvironment(ProdigyInternetBenchmarkPolicy& policy)
{
  prodigyLoadInternetBenchmarkPolicy(policy, [](const char *name) -> const char * {
    return std::getenv(name);
  });
}

enum class ProdigyInternetBenchmarkOutcome : uint8_t {
  measured = 0,
  failed = 1,
  busy = 2
};

enum class ProdigyInternetBenchmarkDecision : uint8_t {
  idle = 0,
  wait = 1,
  start = 2,
  postponeBusy = 3,
  skipBusy = 4
};

// Pure cadence state for one machine. All times are milliseconds on one clock.
class ProdigyInternetBenchmarkSchedule {
public:

  ProdigyInternetBenchmarkPolicy policy;
  bool armed = false;
  bool inFlight = false;
  bool haveLastRun = false;
  int64_t nextDueMs = 0;
  int64_t inFlightStartedMs = 0;
  int64_t lastRunStartedMs = 0;
  uint32_t busyPostponements = 0;
  uint64_t runs = 0;
  uint64_t jitterState = 0x9e3779b97f4a7c15ULL;

  void seedJitter(uint64_t seed)
  {
    jitterState = seed ^ 0x9e3779b97f4a7c15ULL;
  }

  int64_t nextJitterMs(void)
  {
    if (policy.refreshJitterMs <= 0)
    {
      return 0;
    }

    // splitmix64
    jitterState += 0x9e3779b97f4a7c15ULL;
    uint64_t z = jitterState;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z ^= (z >> 31);
    return int64_t(z % uint64_t(policy.refreshJitterMs));
  }

  void enforceSpacing(void)
  {
    if (haveLastRun && nextDueMs < lastRunStartedMs + policy.minimumSpacingMs)
    {
      nextDueMs = lastRunStartedMs + policy.minimumSpacingMs;
    }
  }

  // Join arms the first measurement. Once armed, a repeat is a no-op, so a
  // reconnecting or re-inventorying Neuron cannot trigger extra runs.
  void noteJoined(int64_t nowMs)
  {
    if (policy.enabled == false || armed)
    {
      return;
    }

    armed = true;
    nextDueMs = nowMs + policy.joinDelayMs;
    enforceSpacing();
  }

  ProdigyInternetBenchmarkDecision postpone(int64_t nowMs)
  {
    busyPostponements += 1;
    if (busyPostponements > policy.maxBusyPostponements)
    {
      busyPostponements = 0;
      nextDueMs = nowMs + policy.refreshIntervalMs + nextJitterMs();
      enforceSpacing();
      return ProdigyInternetBenchmarkDecision::skipBusy;
    }

    nextDueMs = nowMs + policy.busyPostponeMs;
    enforceSpacing();
    return ProdigyInternetBenchmarkDecision::postponeBusy;
  }

  ProdigyInternetBenchmarkDecision poll(int64_t nowMs, bool busy)
  {
    if (policy.enabled == false || armed == false)
    {
      return ProdigyInternetBenchmarkDecision::idle;
    }

    if (inFlight || nowMs < nextDueMs)
    {
      return ProdigyInternetBenchmarkDecision::wait;
    }

    if (busy)
    {
      return postpone(nowMs);
    }

    inFlight = true;
    inFlightStartedMs = nowMs;
    return ProdigyInternetBenchmarkDecision::start;
  }

  ProdigyInternetBenchmarkDecision noteFinished(int64_t nowMs, ProdigyInternetBenchmarkOutcome outcome)
  {
    if (inFlight == false)
    {
      return ProdigyInternetBenchmarkDecision::idle;
    }

    inFlight = false;
    if (outcome == ProdigyInternetBenchmarkOutcome::busy)
    {
      // The link probe found traffic before any speedtest bytes were sent,
      // so this does not count against the run rate limit.
      return postpone(nowMs);
    }

    busyPostponements = 0;
    haveLastRun = true;
    lastRunStartedMs = inFlightStartedMs;
    runs += 1;
    if (outcome == ProdigyInternetBenchmarkOutcome::measured)
    {
      nextDueMs = nowMs + policy.refreshIntervalMs + nextJitterMs();
    }
    else
    {
      nextDueMs = nowMs + policy.failureRetryMs;
    }
    enforceSpacing();
    return ProdigyInternetBenchmarkDecision::wait;
  }

  // Delay until the owner should poll again, or -1 when nothing is scheduled.
  int64_t wakeDelayMs(int64_t nowMs, int64_t inFlightPollMs = 5'000) const
  {
    if (policy.enabled == false || armed == false)
    {
      return -1;
    }

    if (inFlight)
    {
      return inFlightPollMs;
    }

    return nextDueMs > nowMs ? (nextDueMs - nowMs) : 0;
  }
};

// Sum receive and transmit bytes from /proc/net/dev text. An empty interface
// list counts every interface except loopback.
static inline bool prodigyParseProcNetDevBytes(const String& text, const Vector<String>& interfaces, uint64_t& totalBytes)
{
  totalBytes = 0;
  bool matched = false;
  uint64_t start = 0;
  while (start < text.size())
  {
    uint64_t end = start;
    while (end < text.size() && text[end] != '\n')
    {
      end += 1;
    }

    uint64_t colon = start;
    while (colon < end && text[colon] != ':')
    {
      colon += 1;
    }

    if (colon < end)
    {
      String name = text.substr(start, colon - start, Copy::yes);
      prodigyTrimString(name);
      bool wanted = false;
      if (interfaces.empty())
      {
        wanted = (name.size() > 0 && name.equal("lo"_ctv) == false);
      }
      else
      {
        for (const String& candidate : interfaces)
        {
          if (candidate.equals(name))
          {
            wanted = true;
            break;
          }
        }
      }

      if (wanted)
      {
        // rx: bytes packets errs drop fifo frame compressed multicast, then tx: bytes ...
        uint64_t field = 0;
        uint64_t rxBytes = 0;
        uint64_t txBytes = 0;
        uint64_t cursor = colon + 1;
        while (cursor < end)
        {
          while (cursor < end && (text[cursor] == ' ' || text[cursor] == '\t'))
          {
            cursor += 1;
          }
          if (cursor >= end)
          {
            break;
          }

          uint64_t value = 0;
          bool digits = false;
          while (cursor < end && text[cursor] >= '0' && text[cursor] <= '9')
          {
            value = value * 10 + uint64_t(text[cursor] - '0');
            cursor += 1;
            digits = true;
          }
          if (digits == false)
          {
            break;
          }

          if (field == 0)
          {
            rxBytes = value;
          }
          else if (field == 8)
          {
            txBytes = value;
          }
          field += 1;
        }

        if (field > 8)
        {
          totalBytes += rxBytes + txBytes;
          matched = true;
        }
      }
    }

    start = end + 1;
  }

  return matched;
}

static inline bool prodigySampleNetworkBytes(const Vector<String>& interfaces, uint64_t& totalBytes)
{
  totalBytes = 0;
  String text = {};
  int fd = ::open("/proc/net/dev", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
  {
    return false;
  }

  char buffer[4096];
  for (;;)
  {
    ssize_t got = ::read(fd, buffer, sizeof(buffer));
    if (got > 0)
    {
      text.append(buffer, uint64_t(got));
      continue;
    }
    if (got < 0 && errno == EINTR)
    {
      continue;
    }
    break;
  }
  (void)::close(fd);

  return prodigyParseProcNetDevBytes(text, interfaces, totalBytes);
}

static inline uint64_t prodigyNetworkRateMbps(uint64_t deltaBytes, uint64_t elapsedMs)
{
  if (elapsedMs == 0)
  {
    return deltaBytes > 0 ? UINT64_MAX : 0;
  }

  return (deltaBytes * 8ULL) / (elapsedMs * 1000ULL);
}

using ProdigyNetworkByteSampler = std::function<bool(uint64_t&)>;

// Run one command in its own process group under a wall-clock deadline, a
// byte budget measured on the given interface counters, and a stdout cap.
// Any breach kills the whole group and reports failure.
static inline bool prodigyRunBoundedLocalCommandCaptureStdout(
    const String& command,
    uint32_t timeoutMs,
    uint64_t maxBytes,
    const ProdigyNetworkByteSampler& sampleBytes,
    String& output,
    String& failure)
{
  output.clear();
  failure.clear();
  prodigyEnsureMachineHardwareCommandSigchldWaitable();

  const char *shellPath = "/bin/sh";
  if (access(shellPath, X_OK) != 0)
  {
    shellPath = "/usr/bin/sh";
  }
  if (access(shellPath, X_OK) != 0)
  {
    failure.assign("failed to launch local command: missing shell"_ctv);
    return false;
  }

  int pipeFDs[2] = {-1, -1};
  if (pipe2(pipeFDs, O_CLOEXEC) != 0)
  {
    failure.assign("failed to launch local command"_ctv);
    return false;
  }

  String ownedCommand = {};
  ownedCommand.assign("exec "_ctv);
  ownedCommand.append(command);

  posix_spawn_file_actions_t actions = {};
  posix_spawnattr_t attrs = {};
  int rc = posix_spawn_file_actions_init(&actions);
  bool actionsInitialized = (rc == 0);
  if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDOUT_FILENO);
  if (rc == 0) rc = posix_spawn_file_actions_addclose(&actions, pipeFDs[0]);
#ifdef __GLIBC__
  if (rc == 0) rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
  if (rc == 0) rc = posix_spawnattr_init(&attrs);
  bool attrsInitialized = (rc == 0);
  sigset_t emptyMask = {};
  sigemptyset(&emptyMask);
  sigset_t defaultSignals = {};
  sigemptyset(&defaultSignals);
  sigaddset(&defaultSignals, SIGCHLD);
  sigaddset(&defaultSignals, SIGTERM);
  sigaddset(&defaultSignals, SIGINT);
  sigaddset(&defaultSignals, SIGHUP);
  sigaddset(&defaultSignals, SIGPIPE);
  if (rc == 0) rc = posix_spawnattr_setsigmask(&attrs, &emptyMask);
  if (rc == 0) rc = posix_spawnattr_setsigdefault(&attrs, &defaultSignals);
  if (rc == 0) rc = posix_spawnattr_setpgroup(&attrs, 0);
  if (rc == 0) rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETPGROUP);

  pid_t pid = -1;
  char *argv[] = {
      const_cast<char *>("sh"),
      const_cast<char *>("-c"),
      const_cast<char *>(ownedCommand.c_str()),
      nullptr};
  extern char **environ;
  int spawnRC = (rc == 0) ? posix_spawn(&pid, shellPath, &actions, &attrs, argv, environ) : rc;
  if (actionsInitialized) posix_spawn_file_actions_destroy(&actions);
  if (attrsInitialized) posix_spawnattr_destroy(&attrs);
  (void)::close(pipeFDs[1]);
  if (spawnRC != 0)
  {
    (void)::close(pipeFDs[0]);
    failure.snprintf<"failed to launch local command: {}"_ctv>(String(strerror(spawnRC)));
    return false;
  }

  constexpr uint64_t maximumOutputBytes = 1024ULL * 1024ULL;
  uint64_t baselineBytes = 0;
  const bool sampling = sampleBytes && sampleBytes(baselineBytes);
  const int64_t deadlineNs = prodigyMonotonicNs() + int64_t(timeoutMs) * 1'000'000LL;
  bool killed = false;
  char buffer[4096];
  for (;;)
  {
    const int64_t remainingNs = deadlineNs - prodigyMonotonicNs();
    if (remainingNs <= 0)
    {
      failure.snprintf<"internet benchmark exceeded its {itoa} ms duration cap"_ctv>(timeoutMs);
      killed = true;
      break;
    }

    struct pollfd pfd = {};
    pfd.fd = pipeFDs[0];
    pfd.events = POLLIN;
    const int waitMs = int(std::min<int64_t>(remainingNs / 1'000'000LL + 1, 200));
    int ready = ::poll(&pfd, 1, waitMs);
    if (ready < 0 && errno != EINTR)
    {
      failure.assign("internet benchmark output poll failed"_ctv);
      killed = true;
      break;
    }

    bool eof = false;
    if (ready > 0)
    {
      ssize_t got = ::read(pipeFDs[0], buffer, sizeof(buffer));
      if (got > 0)
      {
        output.append(buffer, uint64_t(got));
        if (output.size() > maximumOutputBytes)
        {
          failure.assign("internet benchmark output exceeded its cap"_ctv);
          killed = true;
          break;
        }
      }
      else if (got == 0 || (got < 0 && errno != EINTR && errno != EAGAIN))
      {
        eof = true;
      }
    }

    uint64_t currentBytes = 0;
    if (sampling && sampleBytes(currentBytes) && currentBytes > baselineBytes && currentBytes - baselineBytes > maxBytes)
    {
      failure.snprintf<"internet benchmark exceeded its {itoa} byte cap"_ctv>(maxBytes);
      killed = true;
      break;
    }

    if (eof)
    {
      break;
    }
  }
  (void)::close(pipeFDs[0]);

  if (killed)
  {
    (void)prodigySignalProcessGroup(pid, SIGKILL);
  }

  int status = -1;
  int savedErrno = 0;
  for (;;)
  {
    if (waitpid(pid, &status, 0) == pid)
    {
      break;
    }
    if (errno == EINTR)
    {
      continue;
    }
    savedErrno = errno;
    status = -1;
    break;
  }

  if (killed)
  {
    // Reap nothing else, but make sure no grandchild outlives the cap.
    (void)prodigySignalProcessGroup(pid, SIGKILL);
    output.clear();
    return false;
  }

  String statusFailure = {};
  if (prodigyDecodeMachineHardwareCommandStatus(status, savedErrno, nullptr, &statusFailure) == false)
  {
    failure = statusFailure;
    return false;
  }

  return true;
}

static inline bool prodigyResolveInternetBenchmarkTool(const ProdigyInternetBenchmarkPolicy& policy, String& toolPath)
{
  toolPath.clear();
  if (policy.toolPathOverride.size() > 0)
  {
    toolPath.assign(policy.toolPathOverride);
  }
  else if (prodigyResolveMachineHardwareToolPath("speedtest"_ctv, toolPath) == false)
  {
    return false;
  }

  String versionCommand = {};
  prodigyAppendCommandPrefix(versionCommand, 2);
  String inner = {};
  prodigyAppendMachineHardwareShellSingleQuoted(inner, toolPath);
  inner.append(" --version"_ctv);
  prodigyAppendMachineHardwareShellSingleQuoted(versionCommand, inner);

  String versionOutput = {};
  if (prodigyRunBlockingLocalCommandCaptureStdout(versionCommand, versionOutput, nullptr, nullptr) == false || prodigyStringContains(versionOutput, "Speedtest by Ookla") == false)
  {
    toolPath.clear();
    return false;
  }

  return true;
}

static inline void prodigyAppendInternetBenchmarkCommand(String& command, const String& toolPath, const ProdigyInternetBenchmarkPolicy& policy)
{
  command.assign("env"_ctv);
  String homeDirectory = {};
  if (prodigyResolveMachineHardwareCommandHomeDirectory(homeDirectory))
  {
    command.append(" HOME="_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(command, homeDirectory);
  }
  String configHome = {};
  if (prodigyResolveMachineHardwareCommandConfigHome(configHome))
  {
    command.append(" XDG_CONFIG_HOME="_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(command, configHome);
  }
  command.append(" "_ctv);
  prodigyAppendMachineHardwareShellSingleQuoted(command, toolPath);
  command.append(" --accept-license --accept-gdpr --format=json --progress=no"_ctv);
  if (prodigyInternetBenchmarkServerIDValid(policy.serverID))
  {
    command.append(" --server-id="_ctv);
    command.append(policy.serverID);
  }
  else if (prodigyInternetBenchmarkHostValid(policy.host))
  {
    command.append(" --host="_ctv);
    prodigyAppendMachineHardwareShellSingleQuoted(command, policy.host);
  }
}

// One bounded speedtest. Success fills every figure. Any failure leaves the
// figures zero with a failure reason, which reads as unknown, never as zero.
static inline bool prodigyMeasureInternetBenchmark(
    MachineInternetBenchmarkProfile& benchmark,
    const ProdigyInternetBenchmarkPolicy& policy,
    const ProdigyNetworkByteSampler& sampleBytes)
{
  benchmark = {};
  benchmark.attempted = true;

  String toolPath = {};
  if (prodigyResolveInternetBenchmarkTool(policy, toolPath) == false)
  {
    benchmark.failure.assign("official speedtest unavailable"_ctv);
    return false;
  }

  String command = {};
  prodigyAppendInternetBenchmarkCommand(command, toolPath, policy);

  String output = {};
  String failure = {};
  const bool ran = prodigyRunBoundedLocalCommandCaptureStdout(command, policy.timeoutSeconds * 1000u, policy.maxBytes, sampleBytes, output, failure);
  prodigyRecordMachineToolCapture(benchmark.captures, "speedtest"_ctv, "internet"_ctv, command, output, true, ran, ran ? 0 : -1, failure);
  if (ran == false)
  {
    benchmark.failure = failure.size() > 0 ? failure : "speedtest failed"_ctv;
    return false;
  }

  if (prodigyParseSpeedtestJSON(
          output,
          benchmark.latencyMs,
          benchmark.downloadMbps,
          benchmark.uploadMbps,
          &benchmark.serverName,
          &benchmark.interfaceName,
          &benchmark.sourceAddress) == false)
  {
    benchmark.latencyMs = 0;
    benchmark.downloadMbps = 0;
    benchmark.uploadMbps = 0;
    benchmark.failure.assign("speedtest output malformed"_ctv);
    return false;
  }

  benchmark.failure.clear();
  return true;
}

// Neuron worker body: decline to measure a busy link, then run one bounded
// speedtest. A busy verdict sends no benchmark traffic at all.
template <typename Sleeper>
static inline ProdigyInternetBenchmarkOutcome prodigyRunInternetBenchmarkWorker(
    MachineInternetBenchmarkProfile& benchmark,
    const ProdigyInternetBenchmarkPolicy& policy,
    const ProdigyNetworkByteSampler& sampleBytes,
    Sleeper&& sleepMs)
{
  benchmark = {};
  uint64_t before = 0;
  if (sampleBytes && policy.busySampleMs > 0 && sampleBytes(before))
  {
    const int64_t startNs = prodigyMonotonicNs();
    sleepMs(policy.busySampleMs);
    uint64_t after = 0;
    if (sampleBytes(after))
    {
      const uint64_t elapsedMs = uint64_t(std::max<int64_t>(1, (prodigyMonotonicNs() - startNs) / 1'000'000LL));
      const uint64_t delta = after > before ? after - before : 0;
      if (prodigyNetworkRateMbps(delta, elapsedMs) >= policy.busyThresholdMbps)
      {
        return ProdigyInternetBenchmarkOutcome::busy;
      }
    }
  }

  return prodigyMeasureInternetBenchmark(benchmark, policy, sampleBytes)
             ? ProdigyInternetBenchmarkOutcome::measured
             : ProdigyInternetBenchmarkOutcome::failed;
}

// What the Neuron publishes to the Brain: no tool captures and no speedtest
// source address. Route discovery alone selects Internet-facing sources and
// whitehole addresses, and a benchmark refresh must not move them.
static inline void prodigySanitizeInternetBenchmarkForPublication(MachineInternetBenchmarkProfile& benchmark)
{
  benchmark.captures.clear();
  benchmark.sourceAddress = {};
}

static inline void prodigyCollectInternetNetworkBenchmark(MachineInternetBenchmarkProfile& benchmark, const ProdigyMachineHardwareCollectorOptions& options)
{
  ProdigyInternetBenchmarkPolicy policy = {};
  policy.timeoutSeconds = options.internetBenchmarkTimeoutSeconds;
  const Vector<String> everyInterface = {};
  (void)prodigyMeasureInternetBenchmark(benchmark, policy, [&](uint64_t& bytes) -> bool {
    return prodigySampleNetworkBytes(everyInterface, bytes);
  });
}

static inline void prodigyFinalizeMachineHardwareBenchmarks(MachineHardwareProfile& hardware)
{
  prodigyTagInternetReachableNicSubnets(hardware.network);
  hardware.benchmarksComplete = true;
  for (const MachineDiskHardwareProfile& disk : hardware.disks)
  {
    if (disk.benchmark.failure.size() > 0)
    {
      hardware.benchmarksComplete = false;
      break;
    }
  }

  if (hardware.network.internet.attempted && hardware.network.internet.failure.size() > 0)
  {
    hardware.benchmarksComplete = false;
  }

  if (hardware.benchmarksComplete == false)
  {
    hardware.benchmarkFailure.assign("one or more optional hardware benchmarks were unavailable or failed"_ctv);
    return;
  }

  hardware.benchmarkFailure.clear();
}

static inline void prodigyDeferOptionalMachineHardwareBenchmarks(MachineHardwareProfile& hardware)
{
  hardware.benchmarksComplete = false;
  hardware.benchmarkFailure.assign("optional hardware benchmarks deferred from boot path"_ctv);
}

static inline void prodigyCollectGpuInventory(Vector<MachineGpuHardwareProfile>& gpus, const ProdigyMachineHardwareCollectorOptions& options = {})
{
  gpus.clear();
  if (options.allowLocalCommands == false)
  {
    return;
  }

  auto parseNvidiaInventory = [&](const String& output) -> void {
    uint64_t start = 0;
    while (start < output.size())
    {
      uint64_t end = start;
      while (end < output.size() && output[end] != '\n')
      {
        end += 1;
      }

      if (end > start)
      {
        String line = output.substr(start, end - start, Copy::yes);
        prodigyTrimString(line);
        if (line.size() > 0)
        {
          Vector<String> fields;
          String current = {};
          bool inQuote = false;
          for (uint64_t i = 0; i < line.size(); ++i)
          {
            if (line[i] == '"')
            {
              inQuote = (inQuote == false);
              continue;
            }
            if (line[i] == ',' && inQuote == false)
            {
              prodigyTrimString(current);
              fields.push_back(current);
              current.clear();
              continue;
            }
            current.append(line[i]);
          }
          prodigyTrimString(current);
          if (current.size() > 0)
          {
            fields.push_back(current);
          }

          if (fields.size() >= 3)
          {
            MachineGpuHardwareProfile& gpu = gpus.emplace_back();
            gpu.vendor.assign("nvidia"_ctv);
            gpu.busAddress.assign(fields[0]);
            gpu.model.assign(fields[1]);
            gpu.memoryMB = fields[2].as<uint32_t>();
          }
        }
      }

      start = end + 1;
    }
  };

  String command = {};
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "if command -v nvidia-smi >/dev/null 2>&1; then nvidia-smi --query-gpu=pci.bus_id,name,memory.total --format=csv,noheader,nounits; else exit 127; fi"_ctv);
  String output = {};
  Vector<MachineToolCapture> captures = {};
  if (prodigyRunRecordedLocalCommand("nvidia-smi"_ctv, "inventory"_ctv, command, captures, output))
  {
    parseNvidiaInventory(output);
    for (MachineGpuHardwareProfile& gpu : gpus)
    {
      gpu.captures = captures;
    }
    return;
  }

  command.clear();
  prodigyAppendCommandPrefix(command, 4);
  prodigyAppendMachineHardwareShellSingleQuoted(command, "if command -v lspci >/dev/null 2>&1; then lspci; else exit 127; fi"_ctv);
  output.clear();
  captures.clear();
  if (prodigyRunRecordedLocalCommand("lspci"_ctv, "inventory"_ctv, command, captures, output))
  {
    uint64_t start = 0;
    while (start < output.size())
    {
      uint64_t end = start;
      while (end < output.size() && output[end] != '\n')
      {
        end += 1;
      }

      if (end > start)
      {
        String line = output.substr(start, end - start, Copy::yes);
        prodigyTrimString(line);
        if (prodigyStringContains(line, "VGA compatible controller") || prodigyStringContains(line, "3D controller"))
        {
          MachineGpuHardwareProfile& gpu = gpus.emplace_back();
          gpu.model.assign(line);
          gpu.captures = captures;
        }
      }

      start = end + 1;
    }
  }
}

// Transparent hugepages are a kernel-wide policy, not a namespaced one: a fake
// machine in a test cluster, or any namespace-confined run, shares its host's
// kernel. Only a process in the initial cgroup, user and PID namespaces runs
// directly on the machine whose kernel it would configure. These are the
// kernel's fixed initial-namespace inode numbers (include/linux/proc_ns.h).
static inline bool prodigyProcessInInitialKernelNamespaces(void)
{
  struct Expected {
    const char *path;
    ino_t inode;
  };
  constexpr Expected expected[] = {
      {"/proc/self/ns/cgroup", ino_t(0xEFFFFFFBu)},
      {"/proc/self/ns/user", ino_t(0xEFFFFFFDu)},
      {"/proc/self/ns/pid", ino_t(0xEFFFFFFCu)},
  };
  for (const Expected& namespaceIdentity : expected)
  {
    struct stat metadata = {};
    if (::stat(namespaceIdentity.path, &metadata) != 0 || metadata.st_ino != namespaceIdentity.inode) return false;
  }
  return true;
}

constexpr static char prodigyTransparentHugepageSysfsRoot[] = "/sys/kernel/mm/transparent_hugepage";

// A THP sysfs knob reads back as every choice with the active one bracketed,
// for example "always madvise [never]". A file holding one bare word reads as
// that word, which is how a plain-file copy of the directory reads.
static inline bool prodigyTransparentHugepageActiveChoice(const String& text, String& choice)
{
  choice.clear();
  String trimmed = {};
  trimmed.assign(text);
  prodigyTrimString(trimmed);
  bool bracketed = false;
  bool whitespace = false;
  for (uint64_t i = 0; i < trimmed.size(); ++i)
  {
    bracketed = bracketed || trimmed[i] == '[' || trimmed[i] == ']';
    whitespace = whitespace || std::isspace(unsigned(trimmed[i]));
  }
  if (bracketed == false)
  {
    if (whitespace || trimmed.size() == 0) return false;
    choice.assign(trimmed);
    return true;
  }
  for (uint64_t i = 0; i < text.size(); ++i)
  {
    if (text[i] != '[') continue;
    for (uint64_t end = i + 1; end < text.size(); ++end)
    {
      if (text[end] == ']')
      {
        if (end == i + 1 || choice.size() > 0) return false;
        choice.assign(text.substr(i + 1, end - i - 1, Copy::yes));
        i = end;
        break;
      }
    }
  }
  return choice.size() > 0;
}

static inline bool prodigyReadTransparentHugepageKnob(const String& path, String& choice, int& error)
{
  choice.clear();
  error = 0;
  String ownedPath = {};
  ownedPath.assign(path);
  const int fd = ::open(ownedPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
  {
    error = errno;
    return false;
  }
  char buffer[256] = {};
  const ssize_t got = ::read(fd, buffer, sizeof(buffer) - 1);
  error = got < 0 ? errno : 0;
  ::close(fd);
  if (got <= 0)
  {
    if (error == 0) error = EIO;
    return false;
  }
  String text = {};
  text.assign(buffer, uint64_t(got));
  if (prodigyTransparentHugepageActiveChoice(text, choice) == false)
  {
    error = EPROTO;
    return false;
  }
  return true;
}

// Writes "never" to one knob unless it already reads never, then verifies by
// reading it back. Appends "<name>=<active choice>" to the capture output.
static inline bool prodigyDisableTransparentHugepageKnob(const String& root, const String& name, bool required,
                                                         MachineToolCapture& capture)
{
  String path = {};
  path.snprintf<"{}/{}"_ctv>(root, name);
  String choice = {};
  int error = 0;
  if (prodigyReadTransparentHugepageKnob(path, choice, error) == false)
  {
    if (error == ENOENT && required == false) return true;
    capture.failure.snprintf_add<"{} unreadable: {}; "_ctv>(name, String(strerror(error)));
    return false;
  }
  if (choice.equal("never"_ctv) == false)
  {
    String ownedPath = {};
    ownedPath.assign(path);
    const int fd = ::open(ownedPath.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
    const ssize_t wrote = fd < 0 ? -1 : ::write(fd, "never", 5);
    error = wrote == 5 ? 0 : (wrote < 0 ? errno : EIO);
    if (fd >= 0) ::close(fd);
    if (error != 0)
    {
      capture.failure.snprintf_add<"{} write failed: {}; was {}; "_ctv>(name, String(strerror(error)), choice);
      capture.output.snprintf_add<"{}={}\n"_ctv>(name, choice);
      return false;
    }
    if (prodigyReadTransparentHugepageKnob(path, choice, error) == false)
    {
      capture.failure.snprintf_add<"{} unreadable after write: {}; "_ctv>(name, String(strerror(error)));
      return false;
    }
  }
  capture.output.snprintf_add<"{}={}\n"_ctv>(name, choice);
  if (choice.equal("never"_ctv)) return true;
  capture.failure.snprintf_add<"{} reads {} after writing never; "_ctv>(name, choice);
  return false;
}

// Disables transparent hugepages on the machine whose kernel this process
// owns: anonymous THP (enabled), synchronous compaction for it (defrag), THP
// for tmpfs and shared memory (shmem_enabled), and every per-size mTHP
// override, which otherwise keeps a size enabled under a top-level never.
// khugepaged is left running: with every policy at never no mapping is
// eligible, so it has nothing to collapse. Returns true only when every knob
// reads back never, or when this kernel has no THP support at all.
static inline bool prodigyConfigureTransparentHugepages(bool ownsMachineKernel, const String& root, MachineToolCapture& capture)
{
  capture = {};
  capture.tool.assign("transparent_hugepage"_ctv);
  capture.phase.assign("disable"_ctv);
  capture.command.assign("write never to enabled, defrag, shmem_enabled and hugepages-*/{enabled,shmem_enabled}"_ctv);
  if (ownsMachineKernel == false)
  {
    capture.output.assign("skipped: this process does not own its machine's kernel, which may be shared"_ctv);
    return true;
  }

  capture.attempted = true;
  String ownedRoot = {};
  ownedRoot.assign(root);
  DIR *directory = ::opendir(ownedRoot.c_str());
  if (directory == nullptr)
  {
    const int error = errno;
    if (error == ENOENT)
    {
      capture.output.assign("this kernel has no transparent hugepage support"_ctv);
      capture.succeeded = true;
      return true;
    }
    capture.failure.snprintf<"{} unreadable: {}"_ctv>(root, String(strerror(error)));
    capture.exitCode = 1;
    return false;
  }

  bool ok = prodigyDisableTransparentHugepageKnob(root, "enabled"_ctv, true, capture);
  ok = prodigyDisableTransparentHugepageKnob(root, "defrag"_ctv, true, capture) && ok;
  ok = prodigyDisableTransparentHugepageKnob(root, "shmem_enabled"_ctv, false, capture) && ok;

  Vector<String> sizes = {};
  while (const struct dirent *entry = ::readdir(directory))
  {
    if (std::strncmp(entry->d_name, "hugepages-", 10) != 0) continue;
    String size = {};
    size.assign(entry->d_name);
    sizes.push_back(std::move(size));
  }
  ::closedir(directory);
  std::sort(sizes.begin(), sizes.end(), [](const String& a, const String& b) {
    return std::lexicographical_compare(a.data(), a.data() + a.size(), b.data(), b.data() + b.size());
  });
  for (const String& size : sizes)
  {
    String knob = {};
    knob.snprintf<"{}/enabled"_ctv>(size);
    ok = prodigyDisableTransparentHugepageKnob(root, knob, true, capture) && ok;
    knob.snprintf<"{}/shmem_enabled"_ctv>(size);
    ok = prodigyDisableTransparentHugepageKnob(root, knob, false, capture) && ok;
  }

  capture.succeeded = ok;
  capture.exitCode = ok ? 0 : 1;
  return ok;
}

static inline void prodigyCollectMachineHardwareProfile(MachineHardwareProfile& hardware, const ProdigyMachineHardwareCollectorOptions& options = {})
{
  hardware = {};
  hardware.collectedAtMs = Time::now<TimeResolution::ms>();

  ProdigyHardwareInventoryShell shell;
  std::future<void> networkProbe;
  if (options.allowLocalCommands && !options.collectOptionalBenchmarks && shell.start())
  {
    // The network and device probes write disjoint sections. Allow deferred
    // execution if a second worker cannot be started on a constrained node.
    networkProbe = std::async(std::launch::async | std::launch::deferred,
        [env = shell.environment(), &hardware, &options] {
          ProdigyHardwareInventoryShell workerShell(env);
          prodigyCollectNicInventory(hardware.network, options);
        });
  }
  prodigyCollectCpuHardwareProfile(hardware.cpu, options);
  prodigyCollectMemoryHardwareProfile(hardware.memory, hardware.cpu, options);
  bool haveDisks = prodigyCollectDiskInventory(hardware.disks, hardware.captures, options);
  prodigyAppendDevContainerStorageMountPaths(hardware.disks);
  prodigyAppendContainerStorageFilesystems(hardware.disks, prodigyStatContainerStorageFilesystem, options.verifyQuotaRoot);
  if (!networkProbe.valid()) prodigyCollectNicInventory(hardware.network, options);
  prodigyCollectGpuInventory(hardware.gpus, options);
  if (networkProbe.valid()) networkProbe.get();

  bool haveNetworkAddressing = false;
  for (const MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    if (nic.subnets.empty() == false)
    {
      haveNetworkAddressing = true;
      break;
    }
  }

  hardware.inventoryComplete =
      (hardware.cpu.logicalCores > 0 && hardware.memory.totalMB > 0 && (haveDisks || hardware.disks.size() > 0) && haveNetworkAddressing);

  if (hardware.inventoryComplete == false)
  {
    prodigyDescribeIncompleteHardwareInventory(hardware, haveDisks, haveNetworkAddressing);
    return;
  }

  if (options.collectOptionalBenchmarks == false)
  {
    prodigyTagInternetReachableNicSubnets(hardware.network);
    prodigyDeferOptionalMachineHardwareBenchmarks(hardware);
    return;
  }

  prodigyCollectDiskBenchmarks(hardware.disks, options);
  prodigyCollectInternetNetworkBenchmark(hardware.network.internet, options);
  prodigyFinalizeMachineHardwareBenchmarks(hardware);
}
