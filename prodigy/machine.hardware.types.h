#pragma once

#include <includes.h>
#include <services/bitsery.h>
#include <networking/ip.h>
#include <types/types.containers.h>

enum class MachineMemoryTechnology : uint8_t {

  unknown = 0,
  ddr4 = 1,
  ddr5 = 2
};

enum class MachineCpuArchitecture : uint8_t {

  unknown = 0,
  x86_64 = 1,
  aarch64 = 2,
  arm = 3,
  riscv64 = 4
};

enum class MachineDiskKind : uint8_t {

  unknown = 0,
  nvme = 1,
  ssd = 2,
  hdd = 3
};

enum class MachineDiskBus : uint8_t {

  unknown = 0,
  sata = 1,
  pcie = 2,
  virtio = 3,
  scsi = 4,
  usb = 5
};

enum class MachineDiskFormFactor : uint8_t {

  unknown = 0,
  m2 = 1,
  u2 = 2,
  addin = 3,
  sata25 = 4,
  sata35 = 5
};

class MachineToolCapture {
public:

  String tool;
  String phase;
  String command;
  String output;
  String failure;
  int32_t exitCode = 0;
  bool attempted = false;
  bool succeeded = false;

  bool operator==(const MachineToolCapture& other) const
  {
    return tool.equals(other.tool) && phase.equals(other.phase) && command.equals(other.command) && output.equals(other.output) && failure.equals(other.failure) && exitCode == other.exitCode && attempted == other.attempted && succeeded == other.succeeded;
  }

  bool operator!=(const MachineToolCapture& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineToolCapture& capture)
{
  serializer.text1b(capture.tool, UINT32_MAX);
  serializer.text1b(capture.phase, UINT32_MAX);
  serializer.text1b(capture.command, UINT32_MAX);
  serializer.text1b(capture.output, UINT32_MAX);
  serializer.text1b(capture.failure, UINT32_MAX);
  serializer.value4b(capture.exitCode);
  serializer.value1b(capture.attempted);
  serializer.value1b(capture.succeeded);
}

class MachineCpuHardwareProfile {
public:

  String vendor;
  String model;
  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  String architectureVersion;
  Vector<String> isaFeatures;
  uint32_t logicalCores = 0;
  uint32_t physicalCores = 0;
  uint32_t sockets = 0;
  uint32_t numaNodes = 0;
  uint32_t threadsPerCore = 0;
  uint32_t l3CacheMB = 0;
  uint64_t singleThreadScore = 0;
  uint64_t multiThreadScore = 0;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineCpuHardwareProfile& other) const
  {
    if (isaFeatures.size() != other.isaFeatures.size() || captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < isaFeatures.size(); ++i)
    {
      if (isaFeatures[i].equals(other.isaFeatures[i]) == false)
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return vendor.equals(other.vendor) && model.equals(other.model) && architecture == other.architecture && architectureVersion.equals(other.architectureVersion) && logicalCores == other.logicalCores && physicalCores == other.physicalCores && sockets == other.sockets && numaNodes == other.numaNodes && threadsPerCore == other.threadsPerCore && l3CacheMB == other.l3CacheMB && singleThreadScore == other.singleThreadScore && multiThreadScore == other.multiThreadScore;
  }

  bool operator!=(const MachineCpuHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineCpuHardwareProfile& profile)
{
  serializer.text1b(profile.vendor, UINT32_MAX);
  serializer.text1b(profile.model, UINT32_MAX);
  serializer.value1b(profile.architecture);
  serializer.text1b(profile.architectureVersion, UINT32_MAX);
  serializer.container(profile.isaFeatures, UINT32_MAX);
  serializer.value4b(profile.logicalCores);
  serializer.value4b(profile.physicalCores);
  serializer.value4b(profile.sockets);
  serializer.value4b(profile.numaNodes);
  serializer.value4b(profile.threadsPerCore);
  serializer.value4b(profile.l3CacheMB);
  serializer.value8b(profile.singleThreadScore);
  serializer.value8b(profile.multiThreadScore);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineMemoryModuleHardwareProfile {
public:

  String locator;
  String manufacturer;
  String partNumber;
  String serial;
  uint32_t sizeMB = 0;
  uint32_t speedMTps = 0;
  MachineMemoryTechnology technology = MachineMemoryTechnology::unknown;

  bool operator==(const MachineMemoryModuleHardwareProfile& other) const
  {
    return locator.equals(other.locator) && manufacturer.equals(other.manufacturer) && partNumber.equals(other.partNumber) && serial.equals(other.serial) && sizeMB == other.sizeMB && speedMTps == other.speedMTps && technology == other.technology;
  }

  bool operator!=(const MachineMemoryModuleHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineMemoryModuleHardwareProfile& profile)
{
  serializer.text1b(profile.locator, UINT32_MAX);
  serializer.text1b(profile.manufacturer, UINT32_MAX);
  serializer.text1b(profile.partNumber, UINT32_MAX);
  serializer.text1b(profile.serial, UINT32_MAX);
  serializer.value4b(profile.sizeMB);
  serializer.value4b(profile.speedMTps);
  serializer.value1b(profile.technology);
}

class MachineMemoryHardwareProfile {
public:

  uint32_t totalMB = 0;
  MachineMemoryTechnology technology = MachineMemoryTechnology::unknown;
  Vector<MachineMemoryModuleHardwareProfile> modules;
  uint32_t latencyNs = 0;
  uint32_t readBandwidthMBps = 0;
  uint32_t writeBandwidthMBps = 0;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineMemoryHardwareProfile& other) const
  {
    if (modules.size() != other.modules.size() || captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < modules.size(); ++i)
    {
      if (modules[i] != other.modules[i])
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return totalMB == other.totalMB && technology == other.technology && latencyNs == other.latencyNs && readBandwidthMBps == other.readBandwidthMBps && writeBandwidthMBps == other.writeBandwidthMBps;
  }

  bool operator!=(const MachineMemoryHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineMemoryHardwareProfile& profile)
{
  serializer.value4b(profile.totalMB);
  serializer.value1b(profile.technology);
  serializer.container(profile.modules, UINT32_MAX);
  serializer.value4b(profile.latencyNs);
  serializer.value4b(profile.readBandwidthMBps);
  serializer.value4b(profile.writeBandwidthMBps);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineDiskBenchmarkProfile {
public:

  uint32_t sequentialReadMBps = 0;
  uint32_t sequentialWriteMBps = 0;
  uint32_t randomReadIops = 0;
  uint32_t randomWriteIops = 0;
  uint32_t randomReadLatencyP50Us = 0;
  uint32_t randomReadLatencyP95Us = 0;
  uint32_t randomReadLatencyP99Us = 0;
  uint32_t randomReadLatencyP999Us = 0;
  uint32_t randomWriteLatencyP50Us = 0;
  uint32_t randomWriteLatencyP95Us = 0;
  uint32_t randomWriteLatencyP99Us = 0;
  uint32_t randomWriteLatencyP999Us = 0;
  String failure;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineDiskBenchmarkProfile& other) const
  {
    if (captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return sequentialReadMBps == other.sequentialReadMBps && sequentialWriteMBps == other.sequentialWriteMBps && randomReadIops == other.randomReadIops && randomWriteIops == other.randomWriteIops && randomReadLatencyP50Us == other.randomReadLatencyP50Us && randomReadLatencyP95Us == other.randomReadLatencyP95Us && randomReadLatencyP99Us == other.randomReadLatencyP99Us && randomReadLatencyP999Us == other.randomReadLatencyP999Us && randomWriteLatencyP50Us == other.randomWriteLatencyP50Us && randomWriteLatencyP95Us == other.randomWriteLatencyP95Us && randomWriteLatencyP99Us == other.randomWriteLatencyP99Us && randomWriteLatencyP999Us == other.randomWriteLatencyP999Us && failure.equals(other.failure);
  }

  bool operator!=(const MachineDiskBenchmarkProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineDiskBenchmarkProfile& profile)
{
  serializer.value4b(profile.sequentialReadMBps);
  serializer.value4b(profile.sequentialWriteMBps);
  serializer.value4b(profile.randomReadIops);
  serializer.value4b(profile.randomWriteIops);
  serializer.value4b(profile.randomReadLatencyP50Us);
  serializer.value4b(profile.randomReadLatencyP95Us);
  serializer.value4b(profile.randomReadLatencyP99Us);
  serializer.value4b(profile.randomReadLatencyP999Us);
  serializer.value4b(profile.randomWriteLatencyP50Us);
  serializer.value4b(profile.randomWriteLatencyP95Us);
  serializer.value4b(profile.randomWriteLatencyP99Us);
  serializer.value4b(profile.randomWriteLatencyP999Us);
  serializer.text1b(profile.failure, UINT32_MAX);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineDiskHardwareProfile {
public:

  String name;
  String path;
  String model;
  String serial;
  String wwn;
  MachineDiskKind kind = MachineDiskKind::unknown;
  MachineDiskBus bus = MachineDiskBus::unknown;
  MachineDiskFormFactor formFactor = MachineDiskFormFactor::unknown;
  String pcieLink;
  uint32_t pcieGeneration = 0;
  uint32_t pcieLanes = 0;
  uint32_t logicalSectorBytes = 0;
  uint32_t physicalSectorBytes = 0;
  uint64_t sizeMB = 0;
  String mountPath;
  MachineDiskBenchmarkProfile benchmark;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineDiskHardwareProfile& other) const
  {
    if (captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return name.equals(other.name) && path.equals(other.path) && model.equals(other.model) && serial.equals(other.serial) && wwn.equals(other.wwn) && kind == other.kind && bus == other.bus && formFactor == other.formFactor && pcieLink.equals(other.pcieLink) && pcieGeneration == other.pcieGeneration && pcieLanes == other.pcieLanes && logicalSectorBytes == other.logicalSectorBytes && physicalSectorBytes == other.physicalSectorBytes && sizeMB == other.sizeMB && mountPath.equals(other.mountPath) && benchmark == other.benchmark;
  }

  bool operator!=(const MachineDiskHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineDiskHardwareProfile& profile)
{
  serializer.text1b(profile.name, UINT32_MAX);
  serializer.text1b(profile.path, UINT32_MAX);
  serializer.text1b(profile.model, UINT32_MAX);
  serializer.text1b(profile.serial, UINT32_MAX);
  serializer.text1b(profile.wwn, UINT32_MAX);
  serializer.value1b(profile.kind);
  serializer.value1b(profile.bus);
  serializer.value1b(profile.formFactor);
  serializer.text1b(profile.pcieLink, UINT32_MAX);
  serializer.value4b(profile.pcieGeneration);
  serializer.value4b(profile.pcieLanes);
  serializer.value4b(profile.logicalSectorBytes);
  serializer.value4b(profile.physicalSectorBytes);
  serializer.value8b(profile.sizeMB);
  serializer.text1b(profile.mountPath, UINT32_MAX);
  serializer.object(profile.benchmark);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineNicSubnetHardwareProfile {
public:

  IPAddress address;
  IPPrefix subnet;
  IPAddress gateway;
  bool internetReachable = false;

  bool operator==(const MachineNicSubnetHardwareProfile& other) const
  {
    return address.equals(other.address) && subnet.equals(other.subnet) && gateway.equals(other.gateway) && internetReachable == other.internetReachable;
  }

  bool operator!=(const MachineNicSubnetHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineNicSubnetHardwareProfile& profile)
{
  serializer.object(profile.address);
  serializer.object(profile.subnet);
  serializer.object(profile.gateway);
  serializer.value1b(profile.internetReachable);
}

class MachineNicHardwareProfile {
public:

  String name;
  String driver;
  String mac;
  String busAddress;
  String vendorID;
  String deviceID;
  String vendor;
  String model;
  uint32_t linkSpeedMbps = 0;
  bool up = false;
  Vector<MachineNicSubnetHardwareProfile> subnets;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineNicHardwareProfile& other) const
  {
    if (subnets.size() != other.subnets.size() || captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < subnets.size(); ++i)
    {
      if (subnets[i] != other.subnets[i])
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return name.equals(other.name) && driver.equals(other.driver) && mac.equals(other.mac) && busAddress.equals(other.busAddress) && vendorID.equals(other.vendorID) && deviceID.equals(other.deviceID) && vendor.equals(other.vendor) && model.equals(other.model) && linkSpeedMbps == other.linkSpeedMbps && up == other.up;
  }

  bool operator!=(const MachineNicHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineNicHardwareProfile& profile)
{
  serializer.text1b(profile.name, UINT32_MAX);
  serializer.text1b(profile.driver, UINT32_MAX);
  serializer.text1b(profile.mac, UINT32_MAX);
  serializer.text1b(profile.busAddress, UINT32_MAX);
  serializer.text1b(profile.vendorID, UINT32_MAX);
  serializer.text1b(profile.deviceID, UINT32_MAX);
  serializer.text1b(profile.vendor, UINT32_MAX);
  serializer.text1b(profile.model, UINT32_MAX);
  serializer.value4b(profile.linkSpeedMbps);
  serializer.value1b(profile.up);
  serializer.container(profile.subnets, UINT32_MAX);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineInternetBenchmarkProfile {
public:

  bool attempted = false;
  String serverName;
  String interfaceName;
  IPAddress sourceAddress;
  uint32_t latencyMs = 0;
  uint32_t downloadMbps = 0;
  uint32_t uploadMbps = 0;
  String failure;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineInternetBenchmarkProfile& other) const
  {
    if (captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return attempted == other.attempted && serverName.equals(other.serverName) && interfaceName.equals(other.interfaceName) && sourceAddress.equals(other.sourceAddress) && latencyMs == other.latencyMs && downloadMbps == other.downloadMbps && uploadMbps == other.uploadMbps && failure.equals(other.failure);
  }

  bool operator!=(const MachineInternetBenchmarkProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineInternetBenchmarkProfile& profile)
{
  serializer.value1b(profile.attempted);
  serializer.text1b(profile.serverName, UINT32_MAX);
  serializer.text1b(profile.interfaceName, UINT32_MAX);
  serializer.object(profile.sourceAddress);
  serializer.value4b(profile.latencyMs);
  serializer.value4b(profile.downloadMbps);
  serializer.value4b(profile.uploadMbps);
  serializer.text1b(profile.failure, UINT32_MAX);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineNetworkHardwareProfile {
public:

  Vector<MachineNicHardwareProfile> nics;
  MachineInternetBenchmarkProfile internet;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineNetworkHardwareProfile& other) const
  {
    if (nics.size() != other.nics.size() || captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < nics.size(); ++i)
    {
      if (nics[i] != other.nics[i])
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return internet == other.internet;
  }

  bool operator!=(const MachineNetworkHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineNetworkHardwareProfile& profile)
{
  serializer.container(profile.nics, UINT32_MAX);
  serializer.object(profile.internet);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineGpuHardwareProfile {
public:

  String vendor;
  String model;
  String busAddress;
  uint32_t memoryMB = 0;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineGpuHardwareProfile& other) const
  {
    if (captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return vendor.equals(other.vendor) && model.equals(other.model) && busAddress.equals(other.busAddress) && memoryMB == other.memoryMB;
  }

  bool operator!=(const MachineGpuHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineGpuHardwareProfile& profile)
{
  serializer.text1b(profile.vendor, UINT32_MAX);
  serializer.text1b(profile.model, UINT32_MAX);
  serializer.text1b(profile.busAddress, UINT32_MAX);
  serializer.value4b(profile.memoryMB);
  serializer.container(profile.captures, UINT32_MAX);
}

class MachineHardwareProfile {
public:

  MachineCpuHardwareProfile cpu;
  MachineMemoryHardwareProfile memory;
  Vector<MachineDiskHardwareProfile> disks;
  MachineNetworkHardwareProfile network;
  Vector<MachineGpuHardwareProfile> gpus;
  int64_t collectedAtMs = 0;
  bool inventoryComplete = false;
  bool benchmarksComplete = false;
  String inventoryFailure;
  String benchmarkFailure;
  Vector<MachineToolCapture> captures;

  bool operator==(const MachineHardwareProfile& other) const
  {
    if (disks.size() != other.disks.size() || gpus.size() != other.gpus.size() || captures.size() != other.captures.size())
    {
      return false;
    }

    for (uint32_t i = 0; i < disks.size(); ++i)
    {
      if (disks[i] != other.disks[i])
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < gpus.size(); ++i)
    {
      if (gpus[i] != other.gpus[i])
      {
        return false;
      }
    }

    for (uint32_t i = 0; i < captures.size(); ++i)
    {
      if (captures[i] != other.captures[i])
      {
        return false;
      }
    }

    return cpu == other.cpu && memory == other.memory && network == other.network && collectedAtMs == other.collectedAtMs && inventoryComplete == other.inventoryComplete && benchmarksComplete == other.benchmarksComplete && inventoryFailure.equals(other.inventoryFailure) && benchmarkFailure.equals(other.benchmarkFailure);
  }

  bool operator!=(const MachineHardwareProfile& other) const
  {
    return (*this == other) == false;
  }
};

// Resolve the physical Internet source shared by enrollment and gateway admission.
static inline const IPAddress *prodigyFleetPublicWorkerIPv6(const MachineHardwareProfile& hardware)
{
  if (!hardware.inventoryComplete) return nullptr;
  const IPAddress *address = nullptr;
  for (const auto& nic : hardware.network.nics)
  {
    if (!nic.up || nic.busAddress.empty()) continue;
    for (const auto& subnet : nic.subnets)
    {
      if (!subnet.internetReachable || !subnet.address.is6 || (subnet.address.v6[0] & 0xe0u) != 0x20u) continue;
      if (address) return nullptr;
      address = &subnet.address;
    }
  }
  return address;
}

// The site ingress host and the Brain projecting its neighbours must select
// the same physical link. Workload netkit devices have no hardware bus.
static inline const MachineNicHardwareProfile *prodigyFleetPrivateOverlayNIC(
    const MachineHardwareProfile& hardware, IPAddress& linkLocal)
{
  linkLocal = {};
  if (!hardware.inventoryComplete) return nullptr;
  const MachineNicSubnetHardwareProfile *selected = nullptr;
  const MachineNicHardwareProfile *selectedNic = nullptr;
  for (const MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    if (!nic.up || nic.busAddress.empty()) continue;
    bool internet = false;
    const MachineNicSubnetHardwareProfile *candidate = nullptr;
    for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
    {
      internet = internet || subnet.internetReachable;
      if (!subnet.address.is6 || subnet.address.v6[0] != 0xfe || (subnet.address.v6[1] & 0xc0) != 0x80) continue;
      if (candidate != nullptr) return nullptr;
      candidate = &subnet;
    }
    if (candidate == nullptr || internet) continue;
    if (selected != nullptr) return nullptr;
    selected = candidate; selectedNic = &nic;
  }
  if (selected == nullptr) return nullptr;
  linkLocal = selected->address;
  return selectedNic;
}

template <typename S>
static void serialize(S&& serializer, MachineHardwareProfile& profile)
{
  serializer.object(profile.cpu);
  serializer.object(profile.memory);
  serializer.container(profile.disks, UINT32_MAX);
  serializer.object(profile.network);
  serializer.container(profile.gpus, UINT32_MAX);
  serializer.value8b(profile.collectedAtMs);
  serializer.value1b(profile.inventoryComplete);
  serializer.value1b(profile.benchmarksComplete);
  serializer.text1b(profile.inventoryFailure, UINT32_MAX);
  serializer.text1b(profile.benchmarkFailure, UINT32_MAX);
  serializer.container(profile.captures, UINT32_MAX);
}

// A benchmark value is known only when the last attempt succeeded and every
// figure is positive. A failed or never-run attempt is unknown, never zero:
// a zero latency must not satisfy maxInternetLatencyMs.
static inline bool prodigyMachineInternetBenchmarkMeasured(const MachineInternetBenchmarkProfile& benchmark)
{
  return benchmark.attempted && benchmark.failure.size() == 0 && benchmark.latencyMs > 0 && benchmark.downloadMbps > 0 && benchmark.uploadMbps > 0;
}

// A disk entry with this model describes a filesystem the Neuron can give
// containers (the /containers store and each separate data mount), not a
// block device. Its sizeMB is that filesystem's capacity.
constexpr static char prodigyContainerStorageFilesystemModel[] = "prodigy container storage filesystem";

// The protected artifact pool reports net allocatable capacity. Neuron
// withholds its allowance once, including permanent space for one upgrade.
// The machine's ordinary OS reserve remains a separate aggregate limit.
constexpr static uint32_t prodigyNeuronStorageAllowanceMB = 8 * 1024;
constexpr static uint32_t prodigyArtifactUpgradeAllowanceMB = 2 * 1024;
static_assert(prodigyArtifactUpgradeAllowanceMB <= prodigyNeuronStorageAllowanceMB);

// Older size-only reports remain usable for inventory totals only.
constexpr static char prodigyContainerArtifactPoolModel[] = "prodigy reserved artifact pool";

// The stronger report additionally proves local serialized admission and
// cleanup for a same-member root exchange. Both reports carry net capacity.
constexpr static char prodigyContainerReservedUpgradeModel[] = "prodigy reserved upgrade pool";

static inline bool prodigyDiskIsContainerReservedUpgrade(const MachineDiskHardwareProfile& disk)
{
  return disk.mountPath == "/containers"_ctv && disk.model.size() == sizeof(prodigyContainerReservedUpgradeModel) - 1 &&
         memcmp(disk.model.data(), prodigyContainerReservedUpgradeModel, sizeof(prodigyContainerReservedUpgradeModel) - 1) == 0;
}

static inline bool prodigyDiskIsContainerArtifactPool(const MachineDiskHardwareProfile& disk)
{
  return prodigyDiskIsContainerReservedUpgrade(disk) ||
         (disk.mountPath == "/containers"_ctv && disk.model.size() == sizeof(prodigyContainerArtifactPoolModel) - 1 &&
          memcmp(disk.model.data(), prodigyContainerArtifactPoolModel, sizeof(prodigyContainerArtifactPoolModel) - 1) == 0);
}

// Keep one full root in the steady grant. The other root and the entire
// scratch filesystem must fit inside the withheld upgrade allowance.
static inline uint32_t prodigyContainerUpgradeScratchMB(uint32_t oldFilesystemMB, uint32_t newFilesystemMB,
                                                       uint32_t oldStorageMB, uint32_t newStorageMB)
{
  if (!oldFilesystemMB || oldFilesystemMB != newFilesystemMB || oldStorageMB != newStorageMB ||
      newFilesystemMB > prodigyArtifactUpgradeAllowanceMB / 2) return 0;
  return prodigyArtifactUpgradeAllowanceMB - newFilesystemMB;
}

static inline bool prodigyDiskIsContainerStorageFilesystem(const MachineDiskHardwareProfile& disk)
{
  return prodigyDiskIsContainerArtifactPool(disk) ||
         (disk.model.size() == sizeof(prodigyContainerStorageFilesystemModel) - 1 &&
          memcmp(disk.model.data(), prodigyContainerStorageFilesystemModel, sizeof(prodigyContainerStorageFilesystemModel) - 1) == 0);
}

// Storage a machine can give containers: the sum of its container storage
// filesystems. RAID, ZFS and LVM members, and empty virtual media, are not
// capacity. A Neuron that predates those entries reports block devices only;
// fall back to their raw sum for it.
static inline uint64_t prodigyMachineHardwareContainerStorageMB(const MachineHardwareProfile& hardware)
{
  uint64_t filesystemsMB = 0;
  bool haveFilesystems = false;
  uint64_t rawMB = 0;
  for (const MachineDiskHardwareProfile& disk : hardware.disks)
  {
    if (prodigyDiskIsContainerStorageFilesystem(disk))
    {
      filesystemsMB += disk.sizeMB;
      haveFilesystems = true;
    }
    else
    {
      rawMB += disk.sizeMB;
    }
  }

  return haveFilesystems ? filesystemsMB : rawMB;
}

static inline bool prodigyMachineHardwareHasInternetAccess(const MachineHardwareProfile& hardware)
{
  if (prodigyMachineInternetBenchmarkMeasured(hardware.network.internet))
  {
    return true;
  }

  // A default route is sufficient to schedule an egress-dependent container.
  // It is not a substitute for a measured Internet benchmark.
  for (const MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
    {
      if (subnet.internetReachable)
      {
        return true;
      }
    }
  }

  return false;
}
