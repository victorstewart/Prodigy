#pragma once

// Shared artifact approval owner. Mothership calls this before planning;
// Brain calls it on its ArtifactIO worker before publishing an admitted bundle.
#include <array>
#include <charconv>
#include <prodigy/bundle.artifact.h>
#include <prodigy/runtime.bpf.delta.h>

class ProdigyApprovedUpgradeBundle {
public:
  String bundleSHA256 = {};
  MothershipUpgradeEnvelope envelope = {};
  MothershipUpgradeContract contract = {};
  String retainedSnapshotPath = {};

  ProdigyApprovedUpgradeBundle(void) = default;
  ProdigyApprovedUpgradeBundle(const ProdigyApprovedUpgradeBundle&) = delete;
  ProdigyApprovedUpgradeBundle& operator=(const ProdigyApprovedUpgradeBundle&) = delete;
  ~ProdigyApprovedUpgradeBundle(void) { reset(); }

  void reset(void)
  {
    if (!retainedSnapshotPath.empty()) (void)::unlink(retainedSnapshotPath.c_str());
    retainedSnapshotPath.clear(); bundleSHA256.clear(); envelope = {}; contract = {};
  }

  bool verifyRetainedSnapshot(String *failure = nullptr) const
  {
    String digest = {};
    if (retainedSnapshotPath.empty() || !prodigyComputeFileSHA256Hex(retainedSnapshotPath, digest, failure) ||
        digest != bundleSHA256)
    {
      if (failure && failure->empty()) failure->assign("approved bundle snapshot changed or is unavailable"_ctv);
      return false;
    }
    return true;
  }
};

static inline bool prodigyUpgradeVersionAtLeast(const String& text, uint64_t minimumVersion)
{
  if (text.empty()) return false;
  uint64_t version = 0;
  const auto *first = reinterpret_cast<const char *>(text.data());
  const auto *last = first + text.size();
  const auto parsed = std::from_chars(first, last, version);
  return parsed.ec == std::errc{} && parsed.ptr == last && version >= minimumVersion;
}

// Bundle inspection writes large scratch files: an approved bundle's snapshot
// and its extracted executables.  An absolute TMPDIR places them on the
// filesystem the host chose instead of a possibly small RAM-backed /tmp.  The
// stem stays the basename prefix; libbpf derives map names from it.
static inline String prodigyBundleScratchTemplate(const char *stem)
{
  const char *directory = ::getenv("TMPDIR");
  if (directory == nullptr || directory[0] != '/') directory = "/tmp";
  size_t length = std::strlen(directory);
  while (length > 1 && directory[length - 1] == '/') --length;
  String path;
  path.append(reinterpret_cast<const uint8_t *>(directory), length);
  path.append("/"_ctv);
  path.append(reinterpret_cast<const uint8_t *>(stem), std::strlen(stem));
  path.append(".XXXXXX"_ctv);
  return path;
}

static inline bool prodigyExtractFlatBundleEntry(const String& bundlePath, const String& entry,
                                                 String& temporaryPath, uint64_t maximumBytes, String *failure = nullptr,
                                                 const char *stem = "prodigy-bundle-entry")
{
  temporaryPath.assign(prodigyBundleScratchTemplate(stem));
  temporaryPath.addNullTerminator();
  int fd = ::mkstemp(reinterpret_cast<char *>(temporaryPath.data()));
  if (fd < 0) { temporaryPath.clear(); if (failure) failure->assign("bundle entry extraction temporary file creation failed"_ctv); return false; }
  (void)::close(fd);
  temporaryPath = temporaryPath.substr(0, std::strlen(temporaryPath.c_str()), Copy::yes);
  String command;
  // bash's file-size limit uses KiB. Bound the writer itself; checking stat
  // only after extraction would let a compressed member exhaust local disk.
  command.snprintf<"ulimit -f {itoa}; exec tar --zstd -xOf "_ctv>((maximumBytes + 1023) / 1024);
  prodigyAppendShellSingleQuoted(command, bundlePath);
  command.append(" "_ctv); prodigyAppendShellSingleQuoted(command, entry);
  command.append(" > "_ctv); prodigyAppendShellSingleQuoted(command, temporaryPath);
  if (!prodigyRunLocalShellCommand(command, failure)) { (void)::unlink(temporaryPath.c_str()); temporaryPath.clear(); return false; }
  struct stat metadata = {};
  if (::stat(temporaryPath.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size <= 0 || uint64_t(metadata.st_size) > maximumBytes) { (void)::unlink(temporaryPath.c_str()); temporaryPath.clear(); if (failure) failure->assign("bundle entry extraction exceeded its size bound or was not a nonempty regular file"_ctv); return false; }
  return true;
}

static inline bool prodigyExtractFlatBundleEntryEitherPrefix(const String& bundlePath, const String& entry,
                                                             String& path, uint64_t maximumBytes, String *failure = nullptr,
                                                             const char *stem = "prodigy-bundle-entry")
{
  if (prodigyExtractFlatBundleEntry(bundlePath, entry, path, maximumBytes, failure, stem)) return true;
  String prefixed;
  prefixed.append("./"_ctv); prefixed.append(entry);
  return prodigyExtractFlatBundleEntry(bundlePath, prefixed, path, maximumBytes, failure, stem);
}

using ProdigyRuntimeBundleMembers = std::array<String, std::size(prodigyRetainedRuntimeObjects)>;

static inline bool prodigyListRuntimeBundleMembers(const String& bundle,
                                                    ProdigyRuntimeBundleMembers& entries,
                                                    String *failure)
{
  String command;
  command.assign("tar --zstd -tf "_ctv);
  prodigyAppendShellSingleQuoted(command, bundle);
  FILE *listing = ::popen(command.c_str(), "r");
  bool valid = listing != nullptr;
  if (listing)
  {
    char line[4096];
    while (valid && std::fgets(line, sizeof(line), listing))
    {
      char *end = std::strchr(line, '\n');
      if (!end) { valid = false; break; }
      *end = '\0';
      const char *name = std::strncmp(line, "./", 2) == 0 ? line + 2 : line;
      for (size_t i = 0; i < entries.size(); ++i)
      {
        if (std::strcmp(name, prodigyRetainedRuntimeObjects[i]) != 0) continue;
        valid = entries[i].empty();
        entries[i].assign(line);
        break;
      }
    }
    const bool readable = std::ferror(listing) == 0;
    const int status = ::pclose(listing);
    valid = valid && readable && status == 0;
  }
  if (!valid && failure) failure->assign("could not read unambiguous runtime BPF member list from approved bundle"_ctv);
  return valid;
}

class ProdigyPreparedPrimaryRuntimeBPFHandoff {
public:
  uint128_t clusterUUID = 0;
  uint128_t operationID = 0;
  String bindingSHA256, sourceBundleSHA256, targetBundleSHA256, sourceObjectSHA256, targetObjectSHA256;
  String sourceObjectPath, targetObjectPath;
  std::vector<ProdigyRuntimeBPFObjectDelta> objects;
  bool ownsObjectPaths = true;

  bool canRetainObjects() const
  {
    return ownsObjectPaths && objects.empty() && sourceObjectPath.empty() && targetObjectPath.empty();
  }

  ProdigyPreparedPrimaryRuntimeBPFHandoff() = default;
  ProdigyPreparedPrimaryRuntimeBPFHandoff(const ProdigyPreparedPrimaryRuntimeBPFHandoff&) = delete;
  ProdigyPreparedPrimaryRuntimeBPFHandoff& operator=(const ProdigyPreparedPrimaryRuntimeBPFHandoff&) = delete;
  ~ProdigyPreparedPrimaryRuntimeBPFHandoff()
  {
    if (ownsObjectPaths)
      for (auto& object : objects) object.removeExtractedFiles();
    if (ownsObjectPaths && !sourceObjectPath.empty()) (void)::unlink(sourceObjectPath.c_str());
    if (ownsObjectPaths && !targetObjectPath.empty()) (void)::unlink(targetObjectPath.c_str());
  }
};

static inline bool prodigyClassifySameClusterRuntimeBPFDelta(const ProdigyApprovedUpgradeBundle& source,
                                                              const ProdigyApprovedUpgradeBundle& target,
                                                              ProdigyRuntimeBPFDelta& delta,
                                                              String *failure = nullptr,
                                                              ProdigyPreparedPrimaryRuntimeBPFHandoff *retain = nullptr)
{
  delta = {};
  if (failure) failure->clear();
  if (retain && !retain->canRetainObjects())
  {
    if (failure) failure->assign("runtime BPF handoff already has object paths"_ctv);
    return false;
  }
  ProdigyRuntimeBundleMembers before = {}, after = {};
  if (!prodigyListRuntimeBundleMembers(source.retainedSnapshotPath, before, failure) ||
      !prodigyListRuntimeBundleMembers(target.retainedSnapshotPath, after, failure)) return false;

  ProdigyPreparedPrimaryRuntimeBPFHandoff scratch;
  auto extract = [&](size_t i, bool isTarget, String& path) {
    const String& entry = isTarget ? after[i] : before[i];
    if (entry.empty()) return true;
    // libbpf derives global-data map names from the stem before the first dot.
    std::string stem(prodigyRetainedRuntimeObjects[i]);
    stem.resize(stem.find('.'));
    return prodigyExtractFlatBundleEntry(isTarget ? target.retainedSnapshotPath : source.retainedSnapshotPath,
        entry, path, prodigyRuntimeBPFObjectSizeLimit, failure, stem.c_str()) && ::chmod(path.c_str(), 0400) == 0;
  };
  const bool generalized = source.contract.supportsRuntimeBPFHandoff(ProdigyRuntimeBPFDeltaClass::runtimeObjects) &&
      target.contract.supportsRuntimeBPFHandoff(ProdigyRuntimeBPFDeltaClass::runtimeObjects);
  const bool compatible = generalized && target.contract.compatibility.dataPlane == MothershipUpgradeCompatibilityState::compatible;
  if (!prodigyClassifyRuntimeBPFObjectDeltas(extract, true, compatible, !generalized, scratch.objects, delta, failure)) return false;
  if (retain && delta.kind == ProdigyRuntimeBPFDeltaClass::primaryBalancer)
  {
    retain->sourceObjectPath = std::move(scratch.objects.front().sourcePath);
    retain->targetObjectPath = std::move(scratch.objects.front().targetPath);
    scratch.objects.clear();
  }
  else if (retain) retain->objects.swap(scratch.objects);
  return true;
}

static inline bool prodigySameClusterRuntimeBPFIdentical(const ProdigyApprovedUpgradeBundle& source,
                                                         const ProdigyApprovedUpgradeBundle& target,
                                                         String *failure = nullptr)
{
  ProdigyRuntimeBPFDelta delta = {};
  ProdigyPreparedPrimaryRuntimeBPFHandoff prepared;
  if (!prodigyClassifySameClusterRuntimeBPFDelta(source, target, delta, failure, &prepared)) return false;
  if (delta.empty()) return true;
  if (failure)
  {
    failure->assign("same-cluster warm upgrade would retain a different runtime BPF object: "_ctv);
    failure->append(prepared.objects.empty() ? "balancer.ebpf.o" : prepared.objects.front().object.c_str());
  }
  return false;
}

// The operation binding is stable across authority-observation renewal and
// reconnect. It contains only the immutable identity of the admitted change.
static inline bool prodigyPrimaryRuntimeBPFOperationBinding(const ProdigyAdmittedUpdateRequest& request,
                                                           uint128_t clusterUUID, uint128_t operationID,
                                                           String& binding)
{
  const auto& delta = request.runtimeBPFDelta;
  String canonicalOperationID;
  canonicalOperationID.assignItoh(operationID);
  if ((request.version != 3 && request.version != 5) ||
      clusterUUID == 0 || operationID == 0 || canonicalOperationID != request.operationID ||
      !prodigyIsSHA256HexDigest(request.sourceBundleSHA256) || !prodigyIsSHA256HexDigest(request.targetBundleSHA256) ||
      !prodigyIsSHA256HexDigest(request.targetContractSHA256) || request.sourceBundleSHA256 == request.targetBundleSHA256 ||
      (delta.kind != ProdigyRuntimeBPFDeltaClass::primaryBalancer &&
       delta.kind != ProdigyRuntimeBPFDeltaClass::runtimeObjects) || !prodigyIsSHA256HexDigest(delta.sourceSHA256) ||
      !prodigyIsSHA256HexDigest(delta.targetSHA256) || delta.sourceSHA256 == delta.targetSHA256) return false;

  String canonical = {};
  if (delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects)
    canonical.assign("prodigy.runtime-objects-handoff.v1\n"_ctv);
  else canonical.assign("prodigy.primary-balancer-handoff.v1\n"_ctv);
  mothershipUpgradeAppendUUID(canonical, clusterUUID);
  mothershipUpgradeAppendUUID(canonical, operationID);
  mothershipUpgradeAppendField(canonical, request.sourceBundleSHA256);
  mothershipUpgradeAppendField(canonical, request.targetBundleSHA256);
  mothershipUpgradeAppendField(canonical, request.targetContractSHA256);
  mothershipUpgradeAppendField(canonical, delta.sourceSHA256);
  mothershipUpgradeAppendField(canonical, delta.targetSHA256);
  return prodigyComputeSHA256Hex(canonical, binding, nullptr);
}

static inline bool prodigyPreparePrimaryRuntimeBPFHandoff(
    const ProdigyAdmittedUpdateRequest& request, uint128_t clusterUUID, uint128_t operationID,
    const ProdigyApprovedUpgradeBundle& source, const ProdigyApprovedUpgradeBundle& target,
    ProdigyPreparedPrimaryRuntimeBPFHandoff& prepared, String& failure)
{
  ProdigyRuntimeBPFDelta actual = {};
  if (!prodigyPrimaryRuntimeBPFOperationBinding(request, clusterUUID, operationID, prepared.bindingSHA256) ||
      request.sourceBundleSHA256 != source.bundleSHA256 || request.targetBundleSHA256 != target.bundleSHA256 ||
      request.targetContractSHA256 != target.contract.contractSHA256 ||
      !source.verifyRetainedSnapshot(&failure) || !target.verifyRetainedSnapshot(&failure) ||
      !prodigyClassifySameClusterRuntimeBPFDelta(source, target, actual, &failure, &prepared) ||
      actual.kind != request.runtimeBPFDelta.kind || actual.sourceSHA256 != request.runtimeBPFDelta.sourceSHA256 ||
      actual.targetSHA256 != request.runtimeBPFDelta.targetSHA256)
  {
    if (failure.empty()) failure.assign("approved runtime BPF operation identity differs"_ctv);
    return false;
  }
  prepared.clusterUUID = clusterUUID;
  prepared.operationID = operationID;
  prepared.sourceBundleSHA256 = source.bundleSHA256;
  prepared.targetBundleSHA256 = target.bundleSHA256;
  prepared.sourceObjectSHA256 = actual.sourceSHA256;
  prepared.targetObjectSHA256 = actual.targetSHA256;
  return true;
}

// The staged proof already checked both contracts. Recompute its inventory
// against the installed and staged roots before using any borrowed path.
static inline bool prodigyPrepareInstalledRuntimeBPFObjects(
    const ProdigyRuntimeBPFDelta& expected, const String& sourceRoot, const String& stageRoot,
    ProdigyPreparedPrimaryRuntimeBPFHandoff& prepared, String& failure)
{
  failure.clear();
  auto installed = [&](size_t i, bool isTarget, String& path) {
    path = isTarget ? stageRoot : sourceRoot;
    path.append('/');
    path.append(prodigyRetainedRuntimeObjects[i]);
    struct stat metadata = {};
    if (::lstat(path.c_str(), &metadata) == 0) return S_ISREG(metadata.st_mode);
    if (errno != ENOENT) return false;
    path.clear();
    return true;
  };
  ProdigyRuntimeBPFDelta actual = {};
  std::vector<ProdigyRuntimeBPFObjectDelta> objects;
  if (expected.kind != ProdigyRuntimeBPFDeltaClass::runtimeObjects || sourceRoot.empty() || stageRoot.empty() ||
      !prepared.canRetainObjects() ||
      !prodigyClassifyRuntimeBPFObjectDeltas(installed, false, true, false, objects, actual, &failure) ||
      actual.kind != expected.kind || actual.sourceSHA256 != expected.sourceSHA256 ||
      actual.targetSHA256 != expected.targetSHA256)
  {
    if (failure.empty()) failure.assign("installed runtime BPF inventory differs from staged proof"_ctv);
    return false;
  }
  prepared.ownsObjectPaths = false;
  prepared.objects.swap(objects);
  prepared.sourceObjectSHA256 = actual.sourceSHA256;
  prepared.targetObjectSHA256 = actual.targetSHA256;
  return true;
}

static inline bool prodigyApproveBundleUpgradeContract(const String& bundlePath,
                                                       ProdigyApprovedUpgradeBundle& approved,
                                                       String *failure = nullptr)
{
  approved.reset(); if (failure) failure->clear();
  if (!prodigyApproveBundleArtifact(bundlePath, approved.bundleSHA256, failure)) return false;
  String snapshotPath, contractPath, prodigyPath, mothershipPath, contractBytes;
  auto cleanup = [&] { if (!snapshotPath.empty()) (void)::unlink(snapshotPath.c_str()); if (!contractPath.empty()) (void)::unlink(contractPath.c_str()); if (!prodigyPath.empty()) (void)::unlink(prodigyPath.c_str()); if (!mothershipPath.empty()) (void)::unlink(mothershipPath.c_str()); };
  // Every entry must come from the same approved bytes. Reopening the caller's
  // pathname for each tar invocation would permit a changed bundle to mix an
  // approved digest with a different contract or component.
  snapshotPath.assign(prodigyBundleScratchTemplate("prodigy-approved-bundle"));
  snapshotPath.addNullTerminator();
  int snapshotFD = ::mkstemp(reinterpret_cast<char *>(snapshotPath.data()));
  if (snapshotFD < 0)
  {
    snapshotPath.clear();
    if (failure) failure->assign("approved bundle snapshot creation failed"_ctv);
    return false;
  }
  (void)::close(snapshotFD);
  snapshotPath = snapshotPath.substr(0, std::strlen(snapshotPath.c_str()), Copy::yes);
  String copyCommand, snapshotDigest;
  copyCommand.assign("cp --reflink=auto -- "_ctv);
  prodigyAppendShellSingleQuoted(copyCommand, bundlePath);
  copyCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(copyCommand, snapshotPath);
  if (!prodigyRunLocalShellCommand(copyCommand, failure) ||
      ::chmod(snapshotPath.c_str(), 0400) != 0 ||
      !prodigyComputeFileSHA256Hex(snapshotPath, snapshotDigest, failure) ||
      snapshotDigest != approved.bundleSHA256)
  {
    if (failure && failure->empty()) failure->assign("bundle changed after local approval"_ctv);
    cleanup();
    approved.reset();
    return false;
  }
  constexpr uint64_t maximumContractBytes = 256 * 1024;
  constexpr uint64_t maximumExecutableBytes = 1024ULL * 1024 * 1024;
  if (!prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "containers/plans/upgrade-compatibility.json"_ctv, contractPath, maximumContractBytes, failure) ||
      !prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "prodigy"_ctv, prodigyPath, maximumExecutableBytes, failure) ||
      !prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "tools/mothership"_ctv, mothershipPath, maximumExecutableBytes, failure)) { cleanup(); approved.reset(); return false; }
  Filesystem::openReadAtClose(-1, contractPath, contractBytes, maximumContractBytes + 1);
  if (contractBytes.empty() || contractBytes.size() > maximumContractBytes || !prodigyComputeSHA256Hex(contractBytes, approved.envelope.contractSHA256, failure) || !prodigyComputeFileSHA256Hex(prodigyPath, approved.envelope.prodigySHA256, failure) || !prodigyComputeFileSHA256Hex(mothershipPath, approved.envelope.mothershipSHA256, failure)) { if (failure && failure->empty()) failure->assign("upgrade contract or bundle component extraction failed"_ctv); cleanup(); approved.reset(); return false; }
  approved.envelope.approvedByBundleOwner = true;
  approved.envelope.approvedBundleSHA256 = approved.bundleSHA256;
  const bool parsed = mothershipParseUpgradeContract(contractBytes, approved.envelope, approved.contract, failure);
  if (parsed)
  {
    approved.retainedSnapshotPath = snapshotPath;
    snapshotPath.clear();
  }
  cleanup(); if (!parsed) approved.reset(); return parsed;
}

// Artifact policy validation is shared by Mothership and Brain. It does not
// replace a fresh authority observation or the durable admission record.
static inline bool prodigyValidateSameClusterUpgradeTarget(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    String *failure = nullptr)
{
  if (failure) failure->clear();

  if (!mothershipUpgradeValidEnvelope(approved.envelope) ||
      approved.envelope.approvedBundleSHA256 != approved.bundleSHA256 ||
      approved.contract.contractSHA256 != approved.envelope.contractSHA256)
  {
    if (failure) failure->assign("approved bundle contract envelope is incomplete"_ctv);
    return false;
  }

  if (!mothershipUpgradeCanonicalArchitecture(observedTargetArchitecture) ||
      observedTargetArchitecture != approved.contract.architecture)
  {
    if (failure) failure->assign("observed target architecture does not match approved upgrade contract"_ctv);
    return false;
  }

  if (targetClusterUUID == 0)
  {
    if (failure) failure->assign("target cluster UUID is unavailable for update admission"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::unsupported)
  {
    if (failure) failure->assign("approved target release declares upgrades unsupported"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::newClusterRequired)
  {
    if (failure) failure->assign("approved target release requires independent-cluster migration"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::sameClusterCohortRecovery)
  {
    if (failure) failure->assign("approved target release requires same-cluster cohort recovery"_ctv);
    return false;
  }

  if (!approved.contract.compatibility.allCompatible())
  {
    if (failure) failure->assign("approved target release lacks full same-cluster compatibility"_ctv);
    return false;
  }

  if (approved.contract.transportIdentityMode != "preserveClusterIdentity"_ctv)
  {
    if (failure) failure->assign("approved target release does not preserve cluster transport identity"_ctv);
    return false;
  }

  return true;
}

// A cohort recovery stops the whole qualified same-identity cohort before the
// new runtime starts, so its wire axis may be incompatible.  It remains
// stricter than a generic target check on every retained-state axis and leaves
// exact source binding to the immutable recovery admission owner.
static inline bool prodigyValidateRuntimeRecoveryTarget(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    String *failure = nullptr)
{
  if (approved.contract.disposition == MothershipUpgradeDisposition::sameClusterRollout)
    return prodigyValidateSameClusterUpgradeTarget(approved, observedTargetArchitecture, targetClusterUUID, failure);

  if (failure) failure->clear();
  if (!mothershipUpgradeValidEnvelope(approved.envelope) ||
      approved.envelope.approvedBundleSHA256 != approved.bundleSHA256 ||
      approved.contract.contractSHA256 != approved.envelope.contractSHA256)
  {
    if (failure) failure->assign("approved bundle contract envelope is incomplete"_ctv);
    return false;
  }
  if (!mothershipUpgradeCanonicalArchitecture(observedTargetArchitecture) ||
      observedTargetArchitecture != approved.contract.architecture)
  {
    if (failure) failure->assign("observed target architecture does not match approved upgrade contract"_ctv);
    return false;
  }
  if (targetClusterUUID == 0)
  {
    if (failure) failure->assign("target cluster UUID is unavailable for update admission"_ctv);
    return false;
  }
  if (approved.contract.disposition != MothershipUpgradeDisposition::sameClusterCohortRecovery ||
      approved.contract.transportIdentityMode != "preserveClusterIdentity"_ctv ||
      approved.contract.minimumHealthyBrains < 3 || approved.contract.requiredFreeBytes == 0 ||
      !approved.contract.compatibility.cohortRecoveryCompatible())
  {
    if (failure) failure->assign("approved target release is not qualified for same-cluster cohort recovery"_ctv);
    return false;
  }
  return true;
}

static inline bool prodigyValidateSameClusterUpgradeRelease(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    const MothershipUpgradeIdentity *observedSource,
    bool observedCurrentUpdaterSupportsSerialFollowers,
    String *failure = nullptr)
{
  if (!prodigyValidateSameClusterUpgradeTarget(approved, observedTargetArchitecture,
                                              targetClusterUUID, failure)) return false;

  if (observedSource == nullptr)
  {
    if (failure) failure->assign("observed source release identity is unavailable; typed Brain report is required"_ctv);
    return false;
  }

  if (!mothershipUpgradeDeclaredSource(approved.contract, *observedSource))
  {
    if (failure) failure->assign("observed source release identity is not declared by approved target contract"_ctv);
    return false;
  }

  if (!observedCurrentUpdaterSupportsSerialFollowers)
  {
    if (failure) failure->assign("current updater serial-follower capability is unqualified; typed Brain report is required"_ctv);
    return false;
  }

  return true;
}

// A controller fix may resume an immutable recovery whose runtime target is
// older. Approve that controller independently, and require its release policy
// to name the exact admitted target as a compatible predecessor. This grants
// no new runtime target or admission and does not replace live phase gates.
static inline bool prodigyValidateRuntimeRecoveryDriver(
    const ProdigyApprovedUpgradeBundle& driver,
    const String& executingMothershipSHA256,
    const MothershipUpgradeIdentity& admittedTarget,
    const String& architecture,
    uint128_t clusterUUID,
    String *failure = nullptr)
{
  if (!prodigyIsSHA256HexDigest(executingMothershipSHA256) ||
      executingMothershipSHA256 != driver.contract.mothershipSHA256)
  {
    if (failure) failure->assign("recovery controller does not match the approved driver bundle"_ctv);
    return false;
  }
  if (!prodigyValidateRuntimeRecoveryTarget(driver, architecture, clusterUUID, failure)) return false;
  if (!mothershipUpgradeDeclaredSource(driver.contract, admittedTarget))
  {
    if (failure) failure->assign("observed source release identity is not declared by approved target contract"_ctv);
    return false;
  }
  return true;
}

static inline bool prodigyPreflightLegacySameClusterUpdate(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    const MothershipUpgradeIdentity *observedSource,
    bool observedCurrentUpdaterSupportsSerialFollowers,
    String *failure = nullptr)
{
  if (!prodigyValidateSameClusterUpgradeRelease(approved, observedTargetArchitecture,
      targetClusterUUID, observedSource, observedCurrentUpdaterSupportsSerialFollowers, failure)) return false;

  // This command has no durable operation ID or immutable admission receipt.
  // Never treat a locally computed preflight as rollout authorization.
  if (failure) failure->assign("legacy updateProdigy requires a persisted typed admission record before dispatch"_ctv);
  return false;
}
