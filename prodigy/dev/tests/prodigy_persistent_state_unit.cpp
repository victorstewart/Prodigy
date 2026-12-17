#include <string_view>
#include <prodigy/dev/tests/test_signal.h>
#include <prodigy/persistent.state.h>
#include <prodigy/persistent.writer.h>
#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/brain/brain.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/management_endpoint_fixture.h>
#include <services/debug.h>
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>
#include <prodigy/dev/tests/test_selector.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <algorithm>
#include <chrono>

#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>
#endif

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
      std::fflush(stderr);
      failed += 1;
    }
  }
};

class PersistentStateTestBrain final : public Brain {
public:

  uint32_t persistCalls = 0;
  ClusterTopology testTopology;
  bool holdPersistence = false;
  PersistenceCompletion pendingPersistence;
  UpdateSelfPersistenceAdmission persistenceAdmission = UpdateSelfPersistenceAdmission::admitted;

  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    if (testTopology.machines.empty()) return false;
    topology = testTopology;
    return true;
  }

  void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
  {
    if (holdPersistence) pendingPersistence = std::move(completion);
    else BrainBase::persistLocalRuntimeStateAsync(std::move(completion));
  }

  UpdateSelfPersistenceAdmission updateSelfPersistenceAdmission(void) override
  {
    return persistenceAdmission;
  }


  void pushSpinApplicationProgressToMothership(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  void spinApplicationFailed(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  bool persistLocalRuntimeState(void) override
  {
    persistCalls += 1;
    return true;
  }
};

static void expectTransportCertificateBackdated(TestSuite& suite, const String& certPem, const char *name)
{
  X509 *cert = VaultPem::x509FromPem(certPem);
  suite.expect(cert != nullptr, name);
  if (cert == nullptr)
  {
    return;
  }

  std::tm notBeforeTM = {};
  const bool parsedNotBefore = ASN1_TIME_to_tm(X509_get0_notBefore(cert), &notBeforeTM) == 1;
  time_t notBefore = parsedNotBefore ? timegm(&notBeforeTM) : time_t(-1);
  time_t latestAllowedNotBefore = std::time(nullptr) - (ProdigyTransportTLSNotBeforeBackdateSeconds - 30);
  suite.expect(parsedNotBefore && notBefore <= latestAllowedNotBefore, name);
  X509_free(cert);
}

template <typename... Args>
static Message *buildBrainMessage(String& buffer, BrainTopic topic, Args&&...args)
{
  buffer.clear();
  Message::construct(buffer, topic, std::forward<Args>(args)...);
  return reinterpret_cast<Message *>(buffer.data());
}

template <typename... Args>
static Message *buildMothershipMessage(String& buffer, MothershipTopic topic, Args&&...args)
{
  buffer.clear();
  Message::construct(buffer, topic, std::forward<Args>(args)...);
  return reinterpret_cast<Message *>(buffer.data());
}

static bool stringContains(const String& haystack, const char *needle)
{
  size_t needleLength = std::strlen(needle);
  if (needleLength == 0)
  {
    return true;
  }

  return std::search(haystack.data(),
                     haystack.data() + haystack.size(),
                     needle,
                     needle + needleLength) != (haystack.data() + haystack.size());
}

static bool stringContains(const String& haystack, const String& needle)
{
  if (needle.size() == 0)
  {
    return true;
  }

  return std::search(haystack.data(),
                     haystack.data() + haystack.size(),
                     needle.data(),
                     needle.data() + needle.size()) != (haystack.data() + haystack.size());
}

static bool readRawTidesDBRecord(const String& dbPath, const String& columnFamily, const String& key, String& value, String *failure = nullptr)
{
  TidesDB db(dbPath);
  return db.read(columnFamily, key, value, failure);
}

static bool writeRawTidesDBRecord(const String& dbPath, const String& columnFamily, const String& key, const String& value, String *failure = nullptr)
{
  TidesDB db(dbPath);
  return db.write(columnFamily, key, value, failure);
}

static bool cleanupPersistentStateRoots(const String& dbPath)
{
  String secretsPath = {};
  resolveProdigyPersistentSecretsDBPath(dbPath, secretsPath);

  std::error_code cleanupError = {};
  std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(dbPath.data()), dbPath.size()), cleanupError);
  if (cleanupError)
  {
    return false;
  }

  cleanupError = {};
  std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(secretsPath.data()), secretsPath.size()), cleanupError);
  return !cleanupError;
}

static bool equalRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& lhs, const ProdigyRuntimeEnvironmentConfig& rhs)
{
  return lhs == rhs;
}

static bool equalBootstrapConfigs(const ProdigyBootstrapConfig& lhs, const ProdigyBootstrapConfig& rhs)
{
  return lhs == rhs;
}

static bool equalMachineConfig(const MachineConfig& lhs, const MachineConfig& rhs)
{
  return lhs.kind == rhs.kind && lhs.slug.equals(rhs.slug) && lhs.nLogicalCores == rhs.nLogicalCores && lhs.nMemoryMB == rhs.nMemoryMB && lhs.nStorageMB == rhs.nStorageMB && lhs.vmImageURI.equals(rhs.vmImageURI) && lhs.gcpInstanceTemplate.equals(rhs.gcpInstanceTemplate) && lhs.gcpInstanceTemplateSpot.equals(rhs.gcpInstanceTemplateSpot) && lhs.providesHostPublic4 == rhs.providesHostPublic4 && lhs.providesHostPublic6 == rhs.providesHostPublic6;
}

static bool equalStringMap(const bytell_hash_map<String, String>& lhs, const bytell_hash_map<String, String>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }
  for (const auto& [key, value] : lhs)
  {
    auto it = rhs.find(key);
    if (it == rhs.end() || value.equals(it->second) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalApiCredential(const ApiCredential& lhs, const ApiCredential& rhs)
{
  return lhs.name.equals(rhs.name) && lhs.provider.equals(rhs.provider) && lhs.generation == rhs.generation && lhs.expiresAtMs == rhs.expiresAtMs && lhs.activeFromMs == rhs.activeFromMs && lhs.sunsetAtMs == rhs.sunsetAtMs && lhs.material.equals(rhs.material) && equalStringMap(lhs.metadata, rhs.metadata);
}

static bool equalBrainConfigs(const BrainConfig& lhs, const BrainConfig& rhs)
{
  auto equalOSUpdatePolicies = [](const Vector<OperatingSystemUpdatePolicy>& left, const Vector<OperatingSystemUpdatePolicy>& right) -> bool {
    if (left.size() != right.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < left.size(); ++index)
    {
      if (left[index].osID.equals(right[index].osID) == false || left[index].targetVersionID.equals(right[index].targetVersionID) == false || left[index].command.equals(right[index].command) == false || left[index].includeVMs != right[index].includeVMs)
      {
        return false;
      }
    }

    return true;
  };

  if (lhs.clusterUUID != rhs.clusterUUID || lhs.datacenterFragment != rhs.datacenterFragment || lhs.autoscaleIntervalSeconds != rhs.autoscaleIntervalSeconds || lhs.sharedCPUOvercommitPermille != rhs.sharedCPUOvercommitPermille || (lhs.machineReservedResources == rhs.machineReservedResources) == false || lhs.requiredBrainCount != rhs.requiredBrainCount || lhs.architecture != rhs.architecture || lhs.bootstrapSshUser.equals(rhs.bootstrapSshUser) == false || lhs.bootstrapSshKeyPackage != rhs.bootstrapSshKeyPackage || lhs.bootstrapSshHostKeyPackage != rhs.bootstrapSshHostKeyPackage || lhs.bootstrapSshPrivateKeyPath.equals(rhs.bootstrapSshPrivateKeyPath) == false || lhs.remoteProdigyPath.equals(rhs.remoteProdigyPath) == false || lhs.controlSocketPath.equals(rhs.controlSocketPath) == false || lhs.dnsProvider.equals(rhs.dnsProvider) == false || equalApiCredential(lhs.dnsCredential, rhs.dnsCredential) == false || (lhs.acme == rhs.acme) == false || lhs.vmImageURI.equals(rhs.vmImageURI) == false || lhs.osUpdatesEnabled != rhs.osUpdatesEnabled || equalOSUpdatePolicies(lhs.osUpdatePolicies, rhs.osUpdatePolicies) == false || lhs.maxOSDrains != rhs.maxOSDrains || lhs.machineUpdateCadenceMins != rhs.machineUpdateCadenceMins || equalRuntimeEnvironment(lhs.runtimeEnvironment, rhs.runtimeEnvironment) == false || lhs.configBySlug.size() != rhs.configBySlug.size())
  {
    return false;
  }

  for (const auto& [slug, machineConfig] : lhs.configBySlug)
  {
    auto it = rhs.configBySlug.find(slug);
    if (it == rhs.configBySlug.end() || equalMachineConfig(machineConfig, it->second) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalBootStates(const ProdigyPersistentBootState& lhs, const ProdigyPersistentBootState& rhs)
{
  return equalBootstrapConfigs(lhs.bootstrapConfig, rhs.bootstrapConfig) && lhs.bootstrapSshUser.equals(rhs.bootstrapSshUser) && lhs.bootstrapSshKeyPackage == rhs.bootstrapSshKeyPackage && lhs.bootstrapSshHostKeyPackage == rhs.bootstrapSshHostKeyPackage && lhs.bootstrapSshPrivateKeyPath.equals(rhs.bootstrapSshPrivateKeyPath) && equalRuntimeEnvironment(lhs.runtimeEnvironment, rhs.runtimeEnvironment) && lhs.initialTopology == rhs.initialTopology;
}

template <typename T>
static bool equalSerializedObjects(const T& lhs, const T& rhs)
{
  String serializedLhs = {};
  String serializedRhs = {};
  T mutableLhs = lhs;
  T mutableRhs = rhs;
  BitseryEngine::serialize(serializedLhs, mutableLhs);
  BitseryEngine::serialize(serializedRhs, mutableRhs);
  return serializedLhs.equals(serializedRhs);
}

template <typename K, typename V>
static bool equalMapBySerializedValue(const bytell_hash_map<K, V>& lhs, const bytell_hash_map<K, V>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (const auto& [key, value] : lhs)
  {
    auto it = rhs.find(key);
    if (it == rhs.end() || equalSerializedObjects(value, it->second) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalMetricSamples(const Vector<ProdigyMetricSample>& lhs, const Vector<ProdigyMetricSample>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index] != rhs[index])
    {
      return false;
    }
  }

  return true;
}

static bool equalMasterAuthorityPackages(const ProdigyPersistentMasterAuthorityPackage& lhs, const ProdigyPersistentMasterAuthorityPackage& rhs)
{
  if (equalMapBySerializedValue(lhs.tlsVaultFactoriesByApp, rhs.tlsVaultFactoriesByApp) == false || equalMapBySerializedValue(lhs.apiCredentialSetsByApp, rhs.apiCredentialSetsByApp) == false || lhs.reservedApplicationIDsByName.size() != rhs.reservedApplicationIDsByName.size() || lhs.reservedApplicationNamesByID.size() != rhs.reservedApplicationNamesByID.size() || lhs.reservedApplicationServices.size() != rhs.reservedApplicationServices.size() || lhs.nextReservableApplicationID != rhs.nextReservableApplicationID || equalMapBySerializedValue(lhs.deploymentPlans, rhs.deploymentPlans) == false || equalMapBySerializedValue(lhs.failedDeployments, rhs.failedDeployments) == false || lhs.containerRuntimeStates.size() != rhs.containerRuntimeStates.size() || lhs.runtimeState != rhs.runtimeState)
  {
    return false;
  }

  for (const auto& [name, applicationID] : lhs.reservedApplicationIDsByName)
  {
    auto it = rhs.reservedApplicationIDsByName.find(name);
    if (it == rhs.reservedApplicationIDsByName.end() || it->second != applicationID)
    {
      return false;
    }
  }

  for (const auto& [applicationID, name] : lhs.reservedApplicationNamesByID)
  {
    auto it = rhs.reservedApplicationNamesByID.find(applicationID);
    if (it == rhs.reservedApplicationNamesByID.end() || it->second.equals(name) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.reservedApplicationServices.size(); ++index)
  {
    if (equalSerializedObjects(lhs.reservedApplicationServices[index], rhs.reservedApplicationServices[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.containerRuntimeStates.size(); ++index)
  {
    if (prodigyPersistentContainerRuntimeStateEqual(
            lhs.containerRuntimeStates[index], rhs.containerRuntimeStates[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static FailedDeploymentRecord reasonOnlyFailedDeployment(const String& reason)
{
  FailedDeploymentRecord record = {};
  record.reason = reason;
  return record;
}

static FailedDeploymentRecord reasonOnlyFailedDeployment(const char *reason)
{
  FailedDeploymentRecord record = {};
  record.reason.assign(reason);
  return record;
}

static bool equalBrainSnapshots(const ProdigyPersistentBrainSnapshot& lhs, const ProdigyPersistentBrainSnapshot& rhs)
{
  if (lhs.brainPeers.size() != rhs.brainPeers.size() || lhs.topology != rhs.topology || equalBrainConfigs(lhs.brainConfig, rhs.brainConfig) == false || equalMasterAuthorityPackages(lhs.masterAuthority, rhs.masterAuthority) == false || equalMetricSamples(lhs.metricSamples, rhs.metricSamples) == false)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.brainPeers.size(); ++index)
  {
    if (lhs.brainPeers[index] != rhs.brainPeers[index])
    {
      return false;
    }
  }

  return true;
}

class PersistentMapTrackedValue {
public:

  uint32_t payload = 0;

  static inline uint32_t copies = 0;
  static inline uint32_t moves = 0;

  PersistentMapTrackedValue(void) = default;

  explicit PersistentMapTrackedValue(uint32_t payload)
      : payload(payload)
  {
  }

  PersistentMapTrackedValue(const PersistentMapTrackedValue& other)
      : payload(other.payload)
  {
    copies += 1;
  }

  PersistentMapTrackedValue& operator=(const PersistentMapTrackedValue& other)
  {
    payload = other.payload;
    copies += 1;
    return *this;
  }

  PersistentMapTrackedValue(PersistentMapTrackedValue&& other) noexcept
      : payload(other.payload)
  {
    moves += 1;
  }

  PersistentMapTrackedValue& operator=(PersistentMapTrackedValue&& other) noexcept
  {
    payload = other.payload;
    moves += 1;
    return *this;
  }

  static void resetCounters(void)
  {
    copies = 0;
    moves = 0;
  }
};

class PersistentMapSerializationProbe {
public:

  bytell_hash_map<String, PersistentMapTrackedValue> values;
};

template <typename S>
static void serialize(S&& serializer, PersistentMapTrackedValue& value)
{
  serializer.value4b(value.payload);
}

template <typename S>
static void serialize(S&& serializer, PersistentMapSerializationProbe& probe)
{
  prodigySerializePersistentMapAsEntries(
      serializer,
      probe.values,
      [](S& serializer, String& key) {
        serializer.text1b(key, UINT32_MAX);
      },
      [](S& serializer, PersistentMapTrackedValue& value) {
        serializer.object(value);
      },
      [](const String& lhs, const String& rhs) -> bool {
        return prodigyPersistentStringComesBefore(lhs, rhs);
      });
}

static void insertPersistentMapProbeValue(PersistentMapSerializationProbe& probe, const char *key, uint32_t payload)
{
  String ownedKey = {};
  ownedKey.assign(key);
  probe.values.insert_or_assign(std::move(ownedKey), PersistentMapTrackedValue(payload));
}

static bool persistentMapProbeContains(const PersistentMapSerializationProbe& probe, const char *key, uint32_t payload)
{
  String ownedKey = {};
  ownedKey.assign(key);
  auto it = probe.values.find(ownedKey);
  return it != probe.values.end() && it->second.payload == payload;
}

static void testClearPersistentSecretStringSkipsBorrowedViews(TestSuite& suite)
{
  // A literal-backed String borrows .rodata; scrubbing it would fault.
  String literal = {};
  literal = "literal-secret"_ctv;
  suite.expect(!literal.ownsMemory(), "clear_persistent_secret_literal_fixture_is_borrowed");
  prodigyClearPersistentSecretString(literal);
  suite.expect(literal.empty(), "clear_persistent_secret_skips_literal_view");

  String owned;
  owned.assign("owned-secret"_ctv);
  prodigyClearPersistentSecretString(owned);
  suite.expect(owned.empty(), "clear_persistent_secret_clears_owned_string");
}

static void testPersistentMapDirectionalSerialization(TestSuite& suite)
{
  PersistentMapSerializationProbe first = {};
  insertPersistentMapProbeValue(first, "gamma", 3);
  insertPersistentMapProbeValue(first, "alpha", 1);
  insertPersistentMapProbeValue(first, "beta", 2);

  PersistentMapSerializationProbe second = {};
  insertPersistentMapProbeValue(second, "beta", 2);
  insertPersistentMapProbeValue(second, "gamma", 3);
  insertPersistentMapProbeValue(second, "alpha", 1);

  PersistentMapTrackedValue::resetCounters();
  String firstBytes = {};
  suite.expect(BitseryEngine::serialize(firstBytes, first) > 0, "persistent_map_directional_writer_serializes");
  suite.expect(PersistentMapTrackedValue::copies == 0, "persistent_map_directional_writer_avoids_value_copies");
  suite.expect(PersistentMapTrackedValue::moves == 0, "persistent_map_directional_writer_avoids_value_moves");

  String secondBytes = {};
  suite.expect(BitseryEngine::serialize(secondBytes, second) > 0, "persistent_map_directional_second_writer_serializes");
  suite.expect(firstBytes.equals(secondBytes), "persistent_map_directional_writer_is_deterministic");

  PersistentMapSerializationProbe decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(firstBytes, decoded), "persistent_map_directional_reader_deserializes");
  suite.expect(decoded.values.size() == 3, "persistent_map_directional_reader_count");
  suite.expect(persistentMapProbeContains(decoded, "alpha", 1), "persistent_map_directional_reader_alpha");
  suite.expect(persistentMapProbeContains(decoded, "beta", 2), "persistent_map_directional_reader_beta");
  suite.expect(persistentMapProbeContains(decoded, "gamma", 3), "persistent_map_directional_reader_gamma");

  PersistentMapSerializationProbe existing = {};
  insertPersistentMapProbeValue(existing, "sentinel", 99);
  String truncated = firstBytes;
  truncated.trim(1);
  suite.expect(BitseryEngine::deserializeSafe(truncated, existing) == false, "persistent_map_directional_reader_rejects_truncation");
  suite.expect(existing.values.size() == 1, "persistent_map_directional_failed_reader_preserves_count");
  suite.expect(persistentMapProbeContains(existing, "sentinel", 99), "persistent_map_directional_failed_reader_preserves_value");
}

static void testFailedDeploymentRecordCompatibilityAndRoundtrip(TestSuite& suite)
{
  String legacyReason = {};
  legacyReason.assign("legacy healthcheck timeout"_ctv);
  String legacyBytes = {};
  String mutableLegacyReason = legacyReason;
  BitseryEngine::serialize(legacyBytes, mutableLegacyReason);

  FailedDeploymentRecord reasonOnly = reasonOnlyFailedDeployment(legacyReason);
  String reasonOnlyBytes = {};
  BitseryEngine::serialize(reasonOnlyBytes, reasonOnly);
  suite.expect(reasonOnlyBytes.equals(legacyBytes), "failed_deployment_reason_only_preserves_legacy_string_encoding");

  FailedDeploymentRecord decodedLegacy = {};
  suite.expect(BitseryEngine::deserializeSafe(legacyBytes, decodedLegacy), "failed_deployment_legacy_string_decodes");
  suite.expect(decodedLegacy.reason.equals(legacyReason) && decodedLegacy.hasTerminalReport == false, "failed_deployment_legacy_string_restores_reason_only");

  FailedDeploymentRecord structured = {};
  structured.reason.assign("canaries failed"_ctv);
  structured.applicationID = 77;
  structured.deploymentID = 0x4d000009;
  structured.failedAtMs = 1'700'000'000'123;
  structured.hasTerminalReport = true;
  structured.terminalReport.versionID = 9;
  structured.terminalReport.state = DeploymentState::failed;
  structured.terminalReport.stateSinceMs = structured.failedAtMs;
  structured.terminalReport.nCrashes = 1;
  FailureReport failure = {};
  failure.containerUUID = uint128_t(0x7711);
  failure.report.assign("exited with code 1"_ctv);
  failure.approxTimeMs = structured.failedAtMs;
  failure.nthCrash = 1;
  failure.signal = 0;
  failure.restarted = false;
  failure.wasCanary = true;
  structured.terminalReport.failureReports.push_back(failure);

  String structuredBytes = {};
  BitseryEngine::serialize(structuredBytes, structured);
  FailedDeploymentRecord decodedStructured = {};
  suite.expect(BitseryEngine::deserializeSafe(structuredBytes, decodedStructured), "failed_deployment_structured_record_decodes");
  suite.expect(
      decodedStructured.hasTerminalReport && decodedStructured.applicationID == structured.applicationID && decodedStructured.deploymentID == structured.deploymentID && decodedStructured.failedAtMs == structured.failedAtMs && decodedStructured.reason.equals(structured.reason),
      "failed_deployment_structured_record_restores_identity");
  suite.expect(
      decodedStructured.terminalReport.state == DeploymentState::failed && decodedStructured.terminalReport.nCrashes == 1 && decodedStructured.terminalReport.failureReports.size() == 1 && decodedStructured.terminalReport.failureReports[0].restarted == false && decodedStructured.terminalReport.failureReports[0].wasCanary,
      "failed_deployment_structured_record_restores_terminal_failure_fields");

  FailedDeploymentRecord cancellation = structured;
  cancellation.deploymentID = (uint64_t(cancellation.applicationID) << 48) | 17;
  cancellation.hasOperatorCancellation = true;
  cancellation.operationID.assign("123e4567-e89b-42d3-a456-426614174000"_ctv);
  cancellation.successorDeploymentID = (uint64_t(cancellation.applicationID) << 48) | 18;
  cancellation.cancellationPhase = CancelDeploymentPhase::successorStarted;
  cancellation.cancellationGeneration = 41;
  cancellation.cancellationCompletedAtMs = 0;
  String cancellationBytes = {};
  BitseryEngine::serialize(cancellationBytes, cancellation);
  FailedDeploymentRecord decodedCancellation = {};
  suite.expect(BitseryEngine::deserializeSafe(cancellationBytes, decodedCancellation),
               "failed_deployment_operator_cancellation_decodes");
  suite.expect(decodedCancellation.hasOperatorCancellation &&
                   decodedCancellation.operationID.equals(cancellation.operationID) &&
                   decodedCancellation.deploymentID == cancellation.deploymentID &&
                   decodedCancellation.successorDeploymentID == cancellation.successorDeploymentID &&
                   decodedCancellation.cancellationPhase == cancellation.cancellationPhase &&
                   decodedCancellation.cancellationGeneration == cancellation.cancellationGeneration,
               "failed_deployment_operator_cancellation_restores_durable_fields");

  String truncatedCancellation = cancellationBytes;
  truncatedCancellation.trim(1);
  FailedDeploymentRecord truncatedDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(truncatedCancellation, truncatedDecoded) == false,
               "failed_deployment_operator_cancellation_rejects_truncation");

  cancellation.operationID.assign("123E4567-e89b-42d3-a456-426614174000"_ctv);
  String nonCanonicalCancellationBytes = {};
  BitseryEngine::serialize(nonCanonicalCancellationBytes, cancellation);
  FailedDeploymentRecord nonCanonicalDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(nonCanonicalCancellationBytes, nonCanonicalDecoded),
               "failed_deployment_operator_cancellation_invalid_uuid_keeps_snapshot_decodable");
  suite.expect(nonCanonicalDecoded.hasOperatorCancellation == false,
               "failed_deployment_operator_cancellation_rejects_noncanonical_uuid");

  String malformedTaggedValue = {};
  constexpr static char structuredPrefix[] = "PRODIGY_FAILED_DEPLOYMENT_REPORT_V1\0";
  malformedTaggedValue.append(structuredPrefix, sizeof(structuredPrefix) - 1);
  malformedTaggedValue.append("malformed"_ctv);
  String malformedBytes = {};
  BitseryEngine::serialize(malformedBytes, malformedTaggedValue);
  FailedDeploymentRecord malformedDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(malformedBytes, malformedDecoded), "failed_deployment_malformed_tag_keeps_snapshot_decodable");
  suite.expect(malformedDecoded.hasTerminalReport == false && malformedDecoded.reason.equals(malformedTaggedValue), "failed_deployment_malformed_tag_falls_back_to_reason_only");
}

static void testPersistentBrainSnapshotLargeMetricSampleRoundtrip(TestSuite& suite)
{
  ProdigyPersistentBrainSnapshot snapshot = {};
  constexpr uint32_t sampleCount = 70'000;
  snapshot.metricSamples.reserve(sampleCount);

  for (uint32_t index = 0; index < sampleCount; ++index)
  {
    ProdigyMetricSample sample = {};
    sample.ms = 1'700'000'000'000 + int64_t(index);
    sample.deploymentID = 0x510000 + uint64_t(index % 11);
    sample.containerUUID = uint128_t(0x990000) + index;
    sample.metricKey = ProdigyMetrics::runtimeContainerCpuUtilPctKey() + uint64_t(index % 3);
    sample.value = float(index % 1000) / 10.0f;
    snapshot.metricSamples.push_back(sample);
  }

  String serialized = {};
  BitseryEngine::serialize(serialized, snapshot);

  ProdigyPersistentBrainSnapshot decoded = {};
  const bool deserialized = BitseryEngine::deserializeSafe(serialized, decoded);
  suite.expect(deserialized, "persistent_snapshot_large_metric_samples_deserializes");
  suite.expect(decoded.metricSamples.size() == sampleCount, "persistent_snapshot_large_metric_sample_count");
  suite.expect(
      decoded.metricSamples.size() == sampleCount && decoded.metricSamples.front() == snapshot.metricSamples.front() && decoded.metricSamples.back() == snapshot.metricSamples.back(),
      "persistent_snapshot_large_metric_sample_edges");
}

static std::string persistentStoreText(const String& value)
{
  return std::string(reinterpret_cast<const char *>(value.data()), value.size());
}

// Reads a closed store's layout through TidesDB directly: whether every family
// keeps its values inline and how many value-log segments hold data.
static bool persistentStoreLayout(const String& dbPath, bool& allInline, uint64_t& occupiedSegments, std::vector<std::string>& families, String *failure)
{
  const std::string path = persistentStoreText(dbPath);
  std::vector<ProdigyInlineTidesDBStore::Segment> segments;
  std::string why;
  if (!ProdigyInlineTidesDBStore::listSegments(path, segments, why))
  {
    if (failure) failure->assign(why.c_str());
    return false;
  }
  occupiedSegments = ProdigyInlineTidesDBStore::occupiedSegmentCount(segments);

  tidesdb_t *db = nullptr;
  int rc = ProdigyInlineTidesDBStore::openStore(path, true, &db);
  if (rc != TDB_SUCCESS)
  {
    if (failure) failure->assign(ProdigyInlineTidesDBStore::openFailure(rc).c_str());
    return false;
  }
  allInline = true;
  bool ok = ProdigyInlineTidesDBStore::listFamilies(db, families, why);
  for (const std::string& name : families)
  {
    bool keepsInline = false;
    rc = ProdigyInlineTidesDBStore::familyInline(tidesdb_get_column_family(db, name.c_str()), keepsInline);
    ok = ok && rc == TDB_SUCCESS;
    allInline = allInline && keepsInline;
  }
  ok = ProdigyInlineTidesDBStore::closeStore(db) && ok;
  if (!ok && failure) failure->assign("persistent store layout could not be read"_ctv);
  return ok;
}

static ProdigyPersistentBrainSnapshot persistentInlineTestSnapshot(uint64_t generation, uint64_t blobBytes)
{
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = uint128_t(0x7155);
  snapshot.brainConfig.datacenterFragment = 1;
  snapshot.masterAuthority.runtimeState.generation = generation;
  snapshot.masterAuthority.runtimeState.updateSelf.state =
      uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos);
  std::string bytes(blobBytes, '\0');
  uint64_t state = 0x9e3779b97f4a7c15ULL ^ generation;
  for (char& byte : bytes)
  {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    byte = char(state);
  }
  snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.assign(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
  return snapshot;
}

static bool persistentInlineSnapshotMatches(const ProdigyPersistentBrainSnapshot& expected, const ProdigyPersistentBrainSnapshot& loaded)
{
  const auto& want = expected.masterAuthority.runtimeState.updateSelf;
  const auto& got = loaded.masterAuthority.runtimeState.updateSelf;
  return loaded.masterAuthority.runtimeState.generation == expected.masterAuthority.runtimeState.generation &&
      got.bundleBlob.size() == want.bundleBlob.size() &&
      std::memcmp(got.bundleBlob.data(), want.bundleBlob.data(), want.bundleBlob.size()) == 0;
}

// TidesDB 10.2 value-log reclaim races a concurrent flush and unlinks segments
// an acknowledged write still names (prodigy/tidesdb.inline.store.h).  Every
// family of both persistent stores must therefore keep its values inline, so a
// snapshot read back after a restart never depends on the value log.
static void testPersistentStateKeepsValuesInline(TestSuite& suite)
{
  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-persistent-inline-XXXXXX");
  char *scratch = scratchTemplate.data();
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "persistent_inline_scratch_created");
  if (created == nullptr) return;
  String dbPath = {};
  dbPath.assign(created);
  dbPath.append("/state"_ctv);
  String secretsPath = {};
  resolveProdigyPersistentSecretsDBPath(dbPath, secretsPath);

  // Far above TidesDB's 1 KiB separation threshold, as an update bundle is.
  const ProdigyPersistentBrainSnapshot snapshot = persistentInlineTestSnapshot(7, 256 * 1024);
  String failure = {};
  {
    ProdigyPersistentStateStore store(dbPath);
    // A new file gets its permissions tightened on the next open. It must
    // stay untouched across successive commits on this same live handle.
    suite.expect(store.saveBrainSnapshot(persistentInlineTestSnapshot(6, 1024), &failure),
                 "persistent_inline_opens_first_snapshot");
    const std::string probe = persistentStoreText(dbPath) + "/open-probe";
    FILE *file = std::fopen(probe.c_str(), "w");
    suite.expect(file && std::fclose(file) == 0 && ::chmod(probe.c_str(), 0644) == 0, "persistent_inline_open_probe_created");
    struct stat mode = {};
    suite.expect(store.saveBrainSnapshot(snapshot, &failure), "persistent_inline_saves_large_snapshot");
    suite.expect(::stat(probe.c_str(), &mode) == 0 && (mode.st_mode & 0777) == 0644,
                 "persistent_inline_reuses_open_store_across_commits");
    store.close();
    ProdigyPersistentBrainSnapshot reopened = {};
    suite.expect(store.loadBrainSnapshot(reopened, &failure) && persistentInlineSnapshotMatches(snapshot, reopened) &&
                     ::stat(probe.c_str(), &mode) == 0 && (mode.st_mode & 0777) == 0600,
                 "persistent_inline_rechecks_permissions_after_explicit_close");
    store.close();
  }

  for (const String *path : {&dbPath, &secretsPath})
  {
    // The secrets store opens only for a snapshot that carries secrets.
    if (path == &secretsPath && !std::filesystem::exists(persistentStoreText(secretsPath))) continue;
    bool allInline = false;
    uint64_t occupiedSegments = 0;
    std::vector<std::string> families;
    failure.clear();
    const bool read = persistentStoreLayout(*path, allInline, occupiedSegments, families, &failure);
    suite.expect(read, "persistent_inline_layout_readable");
    suite.expect(read && families == std::vector<std::string>({"boot", "brain"}), "persistent_inline_declares_boot_and_brain");
    suite.expect(read && allInline, "persistent_inline_every_family_keeps_values_inline");
    suite.expect(read && occupiedSegments == 0, "persistent_inline_value_log_holds_nothing");
  }

  {
    ProdigyPersistentStateStore store(dbPath);
    ProdigyPersistentBrainSnapshot loaded = {};
    failure.clear();
    const bool loadedSnapshot = store.loadBrainSnapshot(loaded, &failure);
    suite.expect(loadedSnapshot && persistentInlineSnapshotMatches(snapshot, loaded), "persistent_inline_snapshot_reads_back_exactly");
    store.close();
  }

  // An undeclared family would be created by the Basics wrapper with value
  // separation on, so the private store refuses it.
  {
    ProdigyPrivateTidesDB store(dbPath, TidesDB::Durability::full, 0, {"boot", "brain"});
    failure.clear();
    suite.expect(store.write("separating"_ctv, "key"_ctv, "value"_ctv, &failure) == false &&
                     stringContains(failure, "is not declared"),
                 "persistent_inline_refuses_undeclared_family");
    store.close();
  }

  std::error_code ignored = {};
  std::filesystem::remove_all(created, ignored);
}

// A store written before families were kept inline still reads back: its
// separated values stay readable and its families are converted in place.
static void testPersistentStateConvertsSeparatingStore(TestSuite& suite)
{
  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-persistent-legacy-XXXXXX");
  char *scratch = scratchTemplate.data();
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "persistent_legacy_scratch_created");
  if (created == nullptr) return;
  String dbPath = {};
  dbPath.assign(created);
  dbPath.append("/state"_ctv);

  String value = {};
  const std::string legacyBytes(64 * 1024, 'l');
  value.append(reinterpret_cast<const uint8_t *>(legacyBytes.data()), legacyBytes.size());
  String failure = {};
  {
    // The Basics wrapper alone creates families with value separation on.
    TidesDB legacy(dbPath, TidesDB::Durability::full);
    suite.expect(legacy.write("brain"_ctv, "legacy"_ctv, value, &failure), "persistent_legacy_writes_separated_value");
    suite.expect(legacy.flushMemtable(&failure), "persistent_legacy_flushes_separated_value");
    suite.expect(legacy.write("boot"_ctv, "unflushed"_ctv, value, &failure), "persistent_legacy_leaves_separated_value_in_wal");
    legacy.close();
  }
  bool allInline = true;
  uint64_t occupiedSegments = 0;
  std::vector<std::string> families;
  suite.expect(persistentStoreLayout(dbPath, allInline, occupiedSegments, families, &failure) && !allInline && occupiedSegments > 0,
               "persistent_legacy_fixture_separates_values");

  {
    ProdigyPrivateTidesDB store(dbPath, TidesDB::Durability::full, 0, {"boot", "brain"});
    String flushed = {}, replayed = {};
    failure.clear();
    suite.expect(store.read("brain"_ctv, "legacy"_ctv, flushed, &failure) && flushed.equals(value),
                 "persistent_legacy_flushed_separated_value_reads_back");
    suite.expect(store.read("boot"_ctv, "unflushed"_ctv, replayed, &failure) && replayed.equals(value),
                 "persistent_legacy_replayed_separated_value_reads_back");
    store.close();
  }
  suite.expect(persistentStoreLayout(dbPath, allInline, occupiedSegments, families, &failure) && allInline,
               "persistent_legacy_families_converted_inline");

  std::error_code ignored = {};
  std::filesystem::remove_all(created, ignored);
}

// Opt-in proof against a TidesDB built with the race-forcing probe
// (.run/reports/P-T.md): enough dead value-log bytes for a reclaim pass to run
// on open, a last snapshot left in the write-ahead log, and a restart.  With
// separated values the last snapshot reads back as an I/O error; inline it is
// exact.
static int runPersistentReclaimRaceProof(TestSuite& suite)
{
  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-persistent-reclaim-race-XXXXXX");
  char *scratch = scratchTemplate.data();
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "persistent_reclaim_race_scratch_created");
  if (created == nullptr) return EXIT_FAILURE;
  String dbPath = {};
  dbPath.assign(created);
  dbPath.append("/state"_ctv);

  // Seven 48 MiB snapshots leave over 256 MiB, TidesDB's default segment size,
  // of dead value log behind the last one, and with the 64 MiB flush budget
  // the last one is still in the write-ahead log at close.
  constexpr uint32_t saves = 7;
  ProdigyPersistentBrainSnapshot last = {};
  String failure = {};
  {
    ProdigyPersistentStateStore store(dbPath);
    for (uint32_t index = 0; index < saves; ++index)
    {
      last = persistentInlineTestSnapshot(index + 1, 48ULL * 1024 * 1024);
      failure.clear();
      suite.expect(store.saveBrainSnapshot(last, &failure), "persistent_reclaim_race_saves_snapshot");
    }
    store.close();
  }

  ProdigyPersistentBrainSnapshot loaded = {};
  bool matches = false;
  {
    ProdigyPersistentStateStore store(dbPath);
    failure.clear();
    // The reclaim pass runs about a second after the open, alongside the
    // flush of the replayed log; read once both have had time to finish.
    (void)store.loadBrainSnapshot(loaded, &failure);
    ::sleep(6);
    loaded = {};
    failure.clear();
    matches = store.loadBrainSnapshot(loaded, &failure) && persistentInlineSnapshotMatches(last, loaded);
    store.close();
  }
  if (!matches) std::fprintf(stderr, "persistent_reclaim_race readback failed: %s\n", failure.c_str());
  suite.expect(matches, "persistent_reclaim_race_last_snapshot_reads_back_exactly");

  std::error_code ignored = {};
  std::filesystem::remove_all(created, ignored);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

static ProdigyBootstrapConfig::BootstrapPeer makeBootstrapPeer(const char *address, uint8_t cidr)
{
  ProdigyBootstrapConfig::BootstrapPeer peer = {};
  ClusterMachinePeerAddress candidate = {};
  candidate.address.assign(address);
  candidate.cidr = cidr;
  peer.addresses.push_back(candidate);
  return peer;
}

static NeuronBGPPeerConfig makeBGPConfigPeer(const char *peerAddress, const char *sourceAddress, uint16_t peerASN, const char *md5Password, uint8_t hopLimit)
{
  NeuronBGPPeerConfig peer = {};
  peer.peerASN = peerASN;
  peer.peerAddress = IPAddress(peerAddress, std::strchr(peerAddress, ':') != nullptr);
  peer.sourceAddress = IPAddress(sourceAddress, std::strchr(sourceAddress, ':') != nullptr);
  peer.md5Password.assign(md5Password);
  peer.hopLimit = hopLimit;
  return peer;
}

static bool equalLocalBrainStates(const ProdigyPersistentLocalBrainState& lhs, const ProdigyPersistentLocalBrainState& rhs)
{
  return lhs.uuid == rhs.uuid && lhs.ownerClusterUUID == rhs.ownerClusterUUID && lhs.transportTLS == rhs.transportTLS;
}

class LegacyPersistentLocalBrainStateWire {
public:

  uint128_t uuid = 0;
  uint128_t ownerClusterUUID = 0;
  ProdigyTransportTLSMaterial transportTLS;
};

template <typename S>
static void serialize(S&& serializer, LegacyPersistentLocalBrainStateWire& state)
{
  serializer.value16b(state.uuid);
  serializer.value16b(state.ownerClusterUUID);
  serializer.object(state.transportTLS);
}

static bool makePersistentLocalTransportCredentialState(
    ProdigyPersistentLocalBrainState& state,
    ProdigyTransportCredentialNodeRole localRole)
{
  state = {};
  state.uuid = localRole == ProdigyTransportCredentialNodeRole::brain ? uint128_t(0xB100) : uint128_t(0xD100);
  state.ownerClusterUUID = uint128_t(0xC100);

  ProdigyTransportCredentialAuthorityRoot authority = {};
  authority.authorityEpoch = 11;
  authority.keyEpoch = 13;
  authority.authorityGeneration = 17;
  for (uint32_t index = 0; index < sizeof(authority.root); ++index)
  {
    authority.root[index] = uint8_t(0x80 + index);
  }

  ProdigyTransportCredentialEnrollment local = {};
  local.operationUUID = localRole == ProdigyTransportCredentialNodeRole::brain ? uint128_t(0xB101) : uint128_t(0xD101);
  local.nodeUUID = state.uuid;
  local.clusterUUID = state.ownerClusterUUID;
  local.authorityEpoch = authority.authorityEpoch;
  local.keyEpoch = authority.keyEpoch;
  local.authorityGeneration = 19;
  local.role = localRole;
  local.state = ProdigyTransportCredentialEnrollmentState::active;

  ProdigyTransportCredentialEnrollment peer = local;
  peer.operationUUID = localRole == ProdigyTransportCredentialNodeRole::brain ? uint128_t(0xD101) : uint128_t(0xB101);
  peer.nodeUUID = localRole == ProdigyTransportCredentialNodeRole::brain ? uint128_t(0xD100) : uint128_t(0xB100);
  peer.role = localRole == ProdigyTransportCredentialNodeRole::brain ?
      ProdigyTransportCredentialNodeRole::neuron : ProdigyTransportCredentialNodeRole::brain;

  state.transportCredentials.enabled = true;
  if (!prodigyDeriveTransportNodeCredential(authority, local, state.transportCredentials.self))
  {
    return false;
  }
  state.transportCredentials.authorizedPeers.push_back(peer);
  state.transportCredentials.committedAuthorityGeneration = 19;
  if (localRole == ProdigyTransportCredentialNodeRole::brain)
  {
    state.transportCredentialAuthorityRoot = authority;
  }
  return prodigyLocalTransportCredentialStateValid(state);
}

static bool generateApplicationTlsFactory(ApplicationTlsVaultFactory& factory, String& failure)
{
  failure.clear();

  X509 *rootCert = nullptr;
  EVP_PKEY *rootKey = nullptr;
  X509 *intermediateCert = nullptr;
  EVP_PKEY *intermediateKey = nullptr;

  VaultCertificateRequest rootRequest = {};
  rootRequest.type = CertificateType::root;
  rootRequest.scheme = CryptoScheme::ed25519;
  generateCertificateAndKeys(rootRequest, nullptr, nullptr, rootCert, rootKey);

  VaultCertificateRequest intermediateRequest = {};
  intermediateRequest.type = CertificateType::intermediary;
  intermediateRequest.scheme = CryptoScheme::ed25519;
  generateCertificateAndKeys(intermediateRequest, rootCert, rootKey, intermediateCert, intermediateKey);

  bool ok = (rootCert != nullptr) && (rootKey != nullptr) && (intermediateCert != nullptr) && (intermediateKey != nullptr) && VaultPem::x509ToPem(rootCert, factory.rootCertPem) && VaultPem::privateKeyToPem(rootKey, factory.rootKeyPem) && VaultPem::x509ToPem(intermediateCert, factory.intermediateCertPem) && VaultPem::privateKeyToPem(intermediateKey, factory.intermediateKeyPem);

  if (rootCert)
  {
    X509_free(rootCert);
  }
  if (rootKey)
  {
    EVP_PKEY_free(rootKey);
  }
  if (intermediateCert)
  {
    X509_free(intermediateCert);
  }
  if (intermediateKey)
  {
    EVP_PKEY_free(intermediateKey);
  }

  if (ok == false)
  {
    failure.assign("failed to generate application tls factory"_ctv);
  }

  return ok;
}

class LegacyRuntimeStateWire {
public:
  ProdigyMasterAuthorityRuntimeState state;
};

class VersionOneRuntimeStateWire {
public:
  ProdigyMasterAuthorityRuntimeState state;
  // Count prefix of the retired materialized stateful recovery operations.
  uint8_t retiredRecoveryOperationCount = 0;
};

// Both parent histories wrote version six, but assigned it different tails.
// Keep byte-exact fixtures here so the merged reader cannot accidentally start
// accepting either dialect based on its payload contents.
class DivergentMainV6RuntimeStateWire {
public:
  ProdigyMasterAuthorityRuntimeState state;
};

class P6PlacementV6RuntimeStateWire {
public:
  ProdigyMasterAuthorityRuntimeState state;
};

class P6RuntimeStateWire {
public:
  uint64_t version = 7;
  ProdigyMasterAuthorityRuntimeState state;
  // v8 appended the retired stateless-admission container; only its count
  // prefix is modelled, since any non-zero count must be rejected unread.
  uint8_t retiredAdmissionCount = 0;
  // Count prefix of the retired materialized stateful recovery retries.
  uint8_t retiredRecoveryRetryCount = 0;
};

class LegacyPersistentMasterAuthorityPackageWire {
public:
  ProdigyPersistentMasterAuthorityPackage package;
};

// Versions 1 and 4 added the retired materialized stateful recovery
// operations and retries. Legacy fixtures model only their count prefix.
template <bool includesRetiredRecoveryOperationSlot, typename S>
static void serializeLegacyRuntimeStateFields(S&& serializer, ProdigyMasterAuthorityRuntimeState& state,
                                              uint8_t retiredRecoveryOperationCount = 0)
{
  serializer.value8b(state.generation);
  serializer.value1b(state.hasCompletedInitialMasterElection);
  serializer.object(state.transportTLSAuthority);
  serializer.value8b(state.nextMintedClientTlsGeneration);
  serializer.value8b(state.nextTlsResumptionGeneration);
  serializer.value8b(state.nextPendingAddMachinesOperationID);
  serializer.value8b(state.nextPendingElasticAddressOperationID);
  serializer.value8b(state.nextDNSIntentRevision);
  serializer.object(state.tlsResumptionSnapshotsByWormhole);
  serializer.object(state.pendingAddMachinesOperations);
  serializer.object(state.pendingAutonomousProvisioningOperations);
  serializer.object(state.pendingElasticAddressAssignments);
  serializer.object(state.pendingElasticAddressReleases);
  serializer.object(state.statefulWorkerTopologyUpgradeOperations);
  serializer.object(state.deferredStatefulScaleIntents);
  if constexpr (includesRetiredRecoveryOperationSlot)
  {
    serializer.value1b(retiredRecoveryOperationCount);
  }
  serializer.object(state.machineSchemas);
  serializer.object(state.routableResourceLeases);
  serializer.object(state.publicTlsCertificates);
  serializer.object(state.privateTlsVaultLifecycles);
  serializer.object(state.taskExecutions);
  (void)prodigySerializeRetiredMothershipTunnelProviderDesiredState(serializer);
  serializer.object(state.updateSelf);
}

// Drives the retired tunnel-provider desired-state slot on its own.
struct RetiredTunnelProviderDesiredStateProbe {};

template <typename S>
static void serialize(S&& serializer, RetiredTunnelProviderDesiredStateProbe&)
{
  (void)prodigySerializeRetiredMothershipTunnelProviderDesiredState(serializer);
}

template <typename S>
static void serializeVersionFourRuntimeStateFields(S&& serializer, ProdigyMasterAuthorityRuntimeState& state,
                                                   uint8_t retiredRecoveryRetryCount = 0)
{
  uint8_t retiredRecoveryOperationCount = 0;
  serializer.value8b(state.generation);
  serializer.value1b(state.hasCompletedInitialMasterElection);
  serializer.object(state.transportTLSAuthority);
  serializer.value8b(state.nextMintedClientTlsGeneration);
  serializer.value8b(state.nextTlsResumptionGeneration);
  serializer.value8b(state.nextPendingAddMachinesOperationID);
  serializer.value8b(state.nextPendingElasticAddressOperationID);
  serializer.value8b(state.nextDNSIntentRevision);
  serializer.object(state.tlsResumptionSnapshotsByWormhole);
  serializer.object(state.pendingAddMachinesOperations);
  serializer.object(state.pendingAutonomousProvisioningOperations);
  serializer.object(state.pendingElasticAddressAssignments);
  serializer.object(state.pendingElasticAddressReleases);
  serializer.object(state.statefulWorkerTopologyUpgradeOperations);
  serializer.object(state.deferredStatefulScaleIntents);
  serializer.value1b(retiredRecoveryOperationCount);
  serializer.object(state.apiCredentialExpiryNotices);
  serializer.value1b(retiredRecoveryRetryCount);
  serializer.object(state.machineSchemas);
  serializer.object(state.routableResourceLeases);
  serializer.object(state.publicTlsCertificates);
  serializer.object(state.privateTlsVaultLifecycles);
  serializer.object(state.taskExecutions);
  (void)prodigySerializeRetiredMothershipTunnelProviderDesiredState(serializer);
  serializer.object(state.updateSelf);
  serializer.object(state.updateSelf.machineRecoveryWitnesses);
}

template <typename S>
static void serialize(S&& serializer, LegacyRuntimeStateWire& wire)
{
  serializeLegacyRuntimeStateFields<false>(serializer, wire.state);
}

template <typename S>
static void serialize(S&& serializer, VersionOneRuntimeStateWire& wire)
{
  constexpr uint64_t versionMarker = UINT64_MAX;
  uint64_t marker = versionMarker;
  uint64_t version = 1;
  serializer.value8b(marker);
  serializer.value8b(version);
  serializeLegacyRuntimeStateFields<true>(serializer, wire.state, wire.retiredRecoveryOperationCount);
}

template <typename S>
static void serialize(S&& serializer, DivergentMainV6RuntimeStateWire& wire)
{
  constexpr uint64_t versionMarker = UINT64_MAX;
  uint64_t marker = versionMarker;
  uint64_t version = 6;
  bool hasContainerRuntimeStates = false;
  serializer.value8b(marker);
  serializer.value8b(version);
  serializer.value1b(hasContainerRuntimeStates);
  serializeVersionFourRuntimeStateFields(serializer, wire.state);
  serializer.value1b(wire.state.updateSelfFollowerConcurrency);
  serializer.object(wire.state.updateSelfFollowerTransitionIssuedPeerKeys);
  serializer.object(wire.state.updateSelfFollowerReadyPeerKeys);
}

template <typename S>
static void serialize(S&& serializer, P6PlacementV6RuntimeStateWire& wire)
{
  constexpr uint64_t versionMarker = UINT64_MAX;
  uint64_t marker = versionMarker;
  uint64_t version = 6;
  serializer.value8b(marker);
  serializer.value8b(version);
  serializeVersionFourRuntimeStateFields(serializer, wire.state);
  serializer.container(wire.state.deploymentPlacementPolicies, 4096);
}

// Frozen standalone P6 framing: no container-presence byte precedes generation.
// Package framing derives its container slots from the enclosing package type.
template <typename S>
static void serialize(S&& serializer, P6RuntimeStateWire& wire)
{
  uint64_t marker = UINT64_MAX;
  serializer.value8b(marker);
  serializer.value8b(wire.version);
  serializeVersionFourRuntimeStateFields(serializer, wire.state, wire.retiredRecoveryRetryCount);
  serializer.container(wire.state.deploymentPlacementPolicies, 4096);
  serializer.container(wire.state.statefulServingAuthorities, 4096);
  if (wire.version >= 8)
    serializer.value1b(wire.retiredAdmissionCount);
}

template <typename S>
static void serialize(S&& serializer, LegacyPersistentMasterAuthorityPackageWire& wire)
{
  auto& package = wire.package;
  serializer.object(package.tlsVaultFactoriesByApp);
  serializer.object(package.apiCredentialSetsByApp);
  prodigySerializePersistentMapAsEntries(
      serializer, package.reservedApplicationIDsByName,
      [](S& serializer, String& key) { serializer.text1b(key, UINT32_MAX); },
      [](S& serializer, uint16_t& value) { serializer.value2b(value); },
      [](const String& lhs, const String& rhs) { return prodigyPersistentStringComesBefore(lhs, rhs); });
  prodigySerializePersistentMapAsEntries(
      serializer, package.reservedApplicationNamesByID,
      [](S& serializer, uint16_t& key) { serializer.value2b(key); },
      [](S& serializer, String& value) { serializer.text1b(value, UINT32_MAX); },
      [](const uint16_t& lhs, const uint16_t& rhs) { return lhs < rhs; });
  serializer.object(package.reservedApplicationServices);
  serializer.value2b(package.nextReservableApplicationID);
  serializer.object(package.deploymentPlans);
  serializer.object(package.failedDeployments);
  serializer.object(package.runtimeState);
}

static void testMasterAuthorityRuntimeStateRecoveryCodec(TestSuite& suite)
{
  LegacyRuntimeStateWire legacy = {};
  legacy.state.generation = 19;
  legacy.state.hasCompletedInitialMasterElection = true;
  legacy.state.nextMintedClientTlsGeneration = 31;
  ProdigyDeferredStatefulScaleIntent nested = {};
  nested.deploymentID = 0x7101000000000001ULL;
  nested.applicationID = 0x7101;
  nested.targetShardGroups = 2;
  nested.targetLogicalCores = 4;
  nested.targetMemoryMB = 1024;
  nested.targetStorageMB = 128;
  nested.updatedAtMs = 123456;
  legacy.state.deferredStatefulScaleIntents.push_back(nested);

  String legacyBytes = {};
  BitseryEngine::serialize(legacyBytes, legacy);
  ProdigyMasterAuthorityRuntimeState legacyDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(legacyBytes, legacyDecoded) &&
                   legacyDecoded.generation == 19 &&
                   legacyDecoded.deferredStatefulScaleIntents.size() == 1 &&
                   legacyDecoded.deferredStatefulScaleIntents[0].deploymentID == nested.deploymentID &&
                   legacyDecoded.apiCredentialExpiryNotices.empty(),
               "master_authority_runtime_state_reads_unversioned_legacy_fixture");

  ProdigyMasterAuthorityRuntimeState neither = legacy.state;
  String neitherBytes = {};
  BitseryEngine::serialize(neitherBytes, neither);
  suite.expect(neitherBytes.equals(legacyBytes),
               "master_authority_runtime_state_neither_vector_keeps_legacy_layout");

  ApiCredentialExpiryNotice notice = {};
  notice.stableID = 0xdecafbadULL;
  notice.applicationID = 6;
  notice.name.assign("turnstile"_ctv);
  notice.provider.assign("cloudflare"_ctv);
  notice.generation = 4;
  notice.deadlineMs = 123999;
  notice.createdAtMs = 123456;
  notice.severity = ApiCredentialExpirySeverity::warning;

  ApiCredentialExpiryNoticePayload payload = {};
  payload.clusterUUID = 0x123456789abcdef0ULL;
  payload.notice = notice;
  payload.includeAcknowledged = true;
  payload.requestSnapshot = true;
  payload.acknowledge = true;
  payload.snapshotComplete = true;
  String payloadBytes = {};
  BitseryEngine::serialize(payloadBytes, payload);
  ApiCredentialExpiryNoticePayload payloadDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(payloadBytes, payloadDecoded) &&
                   payloadDecoded.clusterUUID == payload.clusterUUID &&
                   payloadDecoded.notice.stableID == payload.notice.stableID &&
                   payloadDecoded.notice.name.equals(payload.notice.name) &&
                   payloadDecoded.includeAcknowledged &&
                   payloadDecoded.requestSnapshot &&
                   payloadDecoded.acknowledge &&
                   payloadDecoded.snapshotComplete,
               "api_credential_expiry_notice_payload_roundtrips_catalog_flags");

  VersionOneRuntimeStateWire legacyVersionOne = {};
  legacyVersionOne.state = legacy.state;
  String legacyVersionOneBytes = {};
  BitseryEngine::serialize(legacyVersionOneBytes, legacyVersionOne);
  ProdigyMasterAuthorityRuntimeState versionOneDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(legacyVersionOneBytes, versionOneDecoded) &&
                   versionOneDecoded == legacy.state &&
                   versionOneDecoded.apiCredentialExpiryNotices.empty(),
               "master_authority_runtime_state_reads_legacy_v1_fixture");
  // The v1 slot carried the retired materialized stateful recovery
  // operations. A live one fails closed with an operator reason.
  legacyVersionOne.retiredRecoveryOperationCount = 1;
  legacyVersionOneBytes.clear();
  BitseryEngine::serialize(legacyVersionOneBytes, legacyVersionOne);
  prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
  versionOneDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(legacyVersionOneBytes, versionOneDecoded) == false &&
                   prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
                       prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure,
               "master_authority_runtime_state_rejects_live_retired_materialized_recovery_operation_slot");
  prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;

  {
    // The retired Mothership tunnel-provider desired state keeps its byte
    // layout in every runtime-state record. It is written as the empty ssh
    // form; a stored tunnel-provider configuration fails closed.
    String desiredBytes = {};
    RetiredTunnelProviderDesiredStateProbe desiredProbe = {};
    BitseryEngine::serialize(desiredBytes, desiredProbe);
    String stateBytes = {};
    BitseryEngine::serialize(stateBytes, legacy.state);
    const char *found = desiredBytes.size() ? static_cast<const char *>(memmem(stateBytes.data(), stateBytes.size(),
                                                                            desiredBytes.data(), desiredBytes.size()))
                                            : nullptr;
    suite.expect(found != nullptr && desiredBytes[0] == 0,
                 "master_authority_runtime_state_writes_empty_retired_tunnel_provider_state");
    if (found != nullptr)
    {
      const uint64_t offset = uint64_t(found - reinterpret_cast<const char *>(stateBytes.data()));
      String live = stateBytes;
      live[offset] = char(MothershipConnectivityKind::reserved1);
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      ProdigyMasterAuthorityRuntimeState rejected = {};
      suite.expect(BitseryEngine::deserializeSafe(live, rejected) == false &&
                       prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
                           prodigyMasterAuthorityRuntimeStateRetiredTunnelProviderFailure,
                   "master_authority_runtime_state_rejects_stored_tunnel_provider_desired_state");
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      // The dial endpoint text follows the kind byte, artifact digest and
      // artifact byte count.
      const uint64_t dialOffset = offset + 1 + 1 + 8;
      live.clear();
      live.append(stateBytes.data(), dialOffset);
      live.append(char(1));
      live.append('x');
      live.append(stateBytes.data() + dialOffset + 1, stateBytes.size() - dialOffset - 1);
      suite.expect(BitseryEngine::deserializeSafe(live, rejected) == false &&
                       prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
                           prodigyMasterAuthorityRuntimeStateRetiredTunnelProviderFailure,
                   "master_authority_runtime_state_rejects_live_retired_tunnel_provider_dial_endpoint");
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    }
  }

  ProdigyMasterAuthorityRuntimeState noticeOnly = legacy.state;
  noticeOnly.apiCredentialExpiryNotices.push_back(notice);
  String noticeOnlyBytes = {};
  BitseryEngine::serialize(noticeOnlyBytes, noticeOnly);
  ProdigyMasterAuthorityRuntimeState noticeOnlyDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(noticeOnlyBytes, noticeOnlyDecoded) &&
                   noticeOnlyDecoded == noticeOnly,
               "master_authority_runtime_state_roundtrips_v2_notice_only");

  // A machine fragment assignment needs the v8 tail, so this fixture is
  // written in the current single-cluster layout.
  ProdigyMasterAuthorityRuntimeState singleClusterState = legacy.state;
  singleClusterState.generation = 20;
  singleClusterState.machineFragmentAssignments.push_back({uint128_t(0x101), 0x6311});
  String singleClusterBytes = {};
  BitseryEngine::serialize(singleClusterBytes, singleClusterState);
  ProdigyMasterAuthorityRuntimeState singleClusterDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(singleClusterBytes, singleClusterDecoded) &&
                   singleClusterDecoded == singleClusterState,
               "master_authority_runtime_state_roundtrips_single_cluster_fixture");

  // Produce an exact pre-v30 cumulative layout. Every retired slot it carries
  // is the canonical empty container the old single-cluster writer emitted.
  auto legacyLayoutBytes = [](ProdigyMasterAuthorityRuntimeState state, uint64_t version) {
    prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting = version;
    String bytes = {};
    BitseryEngine::serialize(bytes, state);
    prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting = 0;
    return bytes;
  };
  auto encodedVersion = [](const String& bytes) {
    uint64_t marker = 0, version = 0;
    if (bytes.size() < 2 * sizeof(uint64_t)) return uint64_t(0);
    memcpy(&marker, bytes.data(), sizeof(marker));
    memcpy(&version, bytes.data() + sizeof(marker), sizeof(version));
    return marker == UINT64_MAX ? version : uint64_t(0);
  };
  suite.expect(encodedVersion(singleClusterBytes) == 30,
               "master_authority_runtime_state_writes_single_cluster_v30");
  {
    // v33 is cumulative through v32 and appends the stateful member
    // retirement tail, only when it holds a notice or a consumed sequence.
    // A state without retirements keeps the exact bytes of the lowest version
    // that holds it. The prior record here is a real v32: an in-flight
    // in-place update and a non-empty stateless autoscale tail.
    ProdigyMasterAuthorityRuntimeState prior = singleClusterState;
    ProdigyStatefulInPlaceUpdateOperation inPlace = {};
    inPlace.successorDeploymentID = 0x3302; inPlace.predecessorDeploymentID = 0x3301;
    inPlace.containerUUID = 0x33A0; inPlace.machineUUID = 0x33B0; inPlace.issuedAtMs = 33'000;
    prodigyUpsertStatefulInPlaceUpdateOperation(prior.statefulInPlaceUpdates, inPlace);
    ProdigyStatelessAutoscaleState autoscale = {};
    autoscale.deploymentID = 0x7a5c000000000001ULL; autoscale.applicationID = 0x7a5c;
    autoscale.targetBase = 4; autoscale.targetSurge = 2;
    autoscale.observationStartMs = 1'000'000; autoscale.downscaleSinceMs = 1'003'600;
    autoscale.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000'000, 3});
    autoscale.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'003'600, 2});
    prior.statelessAutoscaleStates.push_back(autoscale);
    String priorBytes = {};
    BitseryEngine::serialize(priorBytes, prior);
    ProdigyMasterAuthorityRuntimeState retirements = prior;
    ProdigyStatefulMemberRetirement record = {};
    record.sequence = 4; record.recordedGeneration = 3; record.applicationID = 0x2BCD;
    record.deploymentID = (uint64_t(0x2BCD) << 48) | 2; record.containerUUID = 0x31A1;
    record.address = uint128_t(0xFD00) << 112; record.shardGroup = 1;
    record.replacementContainerUUID = 0x31A2; record.replacementAddress = (uint128_t(0xFD00) << 112) | 2;
    record.acknowledgedBy = {uint128_t(0x31B1), uint128_t(0x31B2)};
    retirements.nextStatefulMemberRetirementSequence = 5;
    retirements.statefulMemberRetirements.push_back(record);
    String bytes = {};
    BitseryEngine::serialize(bytes, retirements);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(encodedVersion(bytes) == 33 && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == retirements,
                 "master_authority_runtime_state_v33_roundtrips_member_retirements");

    // v33 = the v32 record (version field aside) + nextSequence(8) +
    // count(1) + one 127-byte record.
    constexpr size_t versionEnd = 2 * sizeof(uint64_t);
    constexpr size_t recordBytes = 8 + 8 + 2 + 8 + 16 + 16 + 4 + 16 + 16 + 1 + 2 * 16;
    const size_t tailAt = priorBytes.size();
    auto u64At = [&](const String& text, size_t offset) {
      uint64_t value = 0;
      memcpy(&value, text.data() + offset, sizeof(value));
      return value;
    };
    const bool exactLayout = encodedVersion(priorBytes) == 32 &&
        bytes.size() == tailAt + 8 + 1 + recordBytes &&
        memcmp(bytes.data(), priorBytes.data(), sizeof(uint64_t)) == 0 &&
        memcmp(bytes.data() + versionEnd, priorBytes.data() + versionEnd, priorBytes.size() - versionEnd) == 0 &&
        u64At(bytes, tailAt) == 5 && uint8_t(bytes[tailAt + 8]) == 1 && u64At(bytes, tailAt + 9) == 4 &&
        memcmp(bytes.data() + bytes.size() - 32, &record.acknowledgedBy[0], 16) == 0;
    suite.expect(exactLayout && decoded.statelessAutoscaleStates.size() == 1 &&
                     decoded.statelessAutoscaleStates[0].surgeSamples.size() == 2 &&
                     decoded.statefulInPlaceUpdates.size() == 1,
                 "master_authority_runtime_state_v33_is_the_v32_record_plus_the_retirement_tail");

    // Absent retirements, the writer emits the earlier bytes exactly: v32
    // with autoscale state, else v31 with an in-place update, else v30.
    ProdigyMasterAuthorityRuntimeState withoutRetirements = decoded;
    withoutRetirements.statefulMemberRetirements.clear();
    withoutRetirements.nextStatefulMemberRetirementSequence = 1;
    String withoutBytes = {}, v31Bytes = {}, v30Bytes = {};
    BitseryEngine::serialize(withoutBytes, withoutRetirements);
    ProdigyMasterAuthorityRuntimeState v31State = withoutRetirements;
    v31State.statelessAutoscaleStates.clear();
    BitseryEngine::serialize(v31Bytes, v31State);
    ProdigyMasterAuthorityRuntimeState v30State = v31State;
    v30State.statefulInPlaceUpdates.clear();
    BitseryEngine::serialize(v30Bytes, v30State);
    suite.expect(withoutBytes.equals(priorBytes) && encodedVersion(v31Bytes) == 31 &&
                     v30Bytes.equals(singleClusterBytes),
                 "master_authority_runtime_state_without_member_retirements_keeps_earlier_bytes");
    // A consumed sequence alone still needs the tail so it is never reused.
    ProdigyMasterAuthorityRuntimeState consumed = v30State;
    consumed.nextStatefulMemberRetirementSequence = 5;
    String consumedBytes = {};
    BitseryEngine::serialize(consumedBytes, consumed);
    decoded = {};
    // Its autoscale and in-place slots are then the canonical empty ones.
    suite.expect(encodedVersion(consumedBytes) == 33 && BitseryEngine::deserializeSafe(consumedBytes, decoded) &&
                     decoded.nextStatefulMemberRetirementSequence == 5 && decoded == consumed,
                 "master_authority_runtime_state_v33_keeps_a_consumed_retirement_sequence");
    decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(singleClusterBytes, decoded) &&
                     decoded.nextStatefulMemberRetirementSequence == 1 && decoded.statefulMemberRetirements.empty(),
                 "master_authority_runtime_state_v30_decodes_without_member_retirements");

    // The retirement tail exists only at v33: a v33 record relabelled v32
    // leaves the tail unread and fails closed.
    String claimsV32 = bytes;
    const uint64_t v32 = 32;
    memcpy(reinterpret_cast<uint8_t *>(claimsV32.data()) + sizeof(uint64_t), &v32, sizeof(v32));
    ProdigyMasterAuthorityRuntimeState refused = {};
    suite.expect(!BitseryEngine::deserializeSafe(claimsV32, refused),
                 "master_authority_runtime_state_v33_tail_is_read_only_at_v33");

    auto rejects = [&](ProdigyMasterAuthorityRuntimeState invalid) {
      String invalidBytes = {};
      BitseryEngine::serialize(invalidBytes, invalid);
      ProdigyMasterAuthorityRuntimeState rejected = {};
      return encodedVersion(invalidBytes) == 33 && !BitseryEngine::deserializeSafe(invalidBytes, rejected);
    };
    auto invalid = retirements;
    invalid.statefulMemberRetirements[0].acknowledgedBy = {uint128_t(0x31B2), uint128_t(0x31B1)};
    bool rejected = rejects(invalid);
    invalid = retirements; invalid.nextStatefulMemberRetirementSequence = 4;
    rejected = rejected && rejects(invalid);
    invalid = retirements; invalid.statefulMemberRetirements.push_back(record);
    invalid.statefulMemberRetirements[1].sequence = 6; invalid.nextStatefulMemberRetirementSequence = 7;
    rejected = rejected && rejects(invalid);
    invalid = retirements; invalid.statefulMemberRetirements[0].deploymentID = (uint64_t(0x2BCE) << 48) | 2;
    rejected = rejected && rejects(invalid);
    invalid = retirements; invalid.statefulMemberRetirements[0].acknowledgedBy = {record.containerUUID};
    rejected = rejected && rejects(invalid);
    suite.expect(rejected, "master_authority_runtime_state_v33_rejects_noncanonical_member_retirements");

    {
      // v45: the resize adoption tail survives a takeover with its deltaID,
      // outcome and first-deferral time. Without it the earlier bytes stay.
      ProdigyMasterAuthorityRuntimeState resized = retirements;
      ProdigyResizeAdoptionRecord adoption = {};
      adoption.containerUUID = 0x41A1;
      adoption.deploymentID = (uint64_t(0x2BCD) << 48) | 2;
      adoption.deltaID = 7;
      adoption.cores = 5; adoption.memoryMB = 2048; adoption.storageMB = 4096;
      adoption.answered = true;
      adoption.outcome = uint8_t(ProdigyResizeOutcome::deferred);
      adoption.failures = 1;
      adoption.deferredSinceMs = 1'797'000'000'000;
      adoption.reason.assign("workers not quiescent"_ctv);
      resized.nextResizeDeltaID = 8;
      resized.resizeAdoptions.push_back(adoption);
      String resizedBytes = {}, earlierBytes = {};
      BitseryEngine::serialize(resizedBytes, resized);
      BitseryEngine::serialize(earlierBytes, retirements);
      ProdigyMasterAuthorityRuntimeState resizedDecoded = {};
      suite.expect(encodedVersion(resizedBytes) == 45 && BitseryEngine::deserializeSafe(resizedBytes, resizedDecoded) &&
                       resizedDecoded == resized && resizedDecoded.resizeAdoptions[0].deltaID == 7 &&
                       resizedDecoded.resizeAdoptions[0].outstanding() && encodedVersion(earlierBytes) == 33,
                   "master_authority_runtime_state_v45_roundtrips_resize_adoptions");
      String claimsV44 = resizedBytes;
      const uint64_t v44 = 44;
      memcpy(reinterpret_cast<uint8_t *>(claimsV44.data()) + sizeof(uint64_t), &v44, sizeof(v44));
      ProdigyMasterAuthorityRuntimeState refusedResize = {};
      suite.expect(!BitseryEngine::deserializeSafe(claimsV44, refusedResize),
                   "master_authority_runtime_state_v45_tail_is_read_only_at_v45");
      auto rejectsResize = [&](ProdigyMasterAuthorityRuntimeState invalidResize) {
        String invalidBytes = {};
        BitseryEngine::serialize(invalidBytes, invalidResize);
        ProdigyMasterAuthorityRuntimeState rejectedResize = {};
        return encodedVersion(invalidBytes) == 45 && !BitseryEngine::deserializeSafe(invalidBytes, rejectedResize);
      };
      auto badResize = resized; badResize.nextResizeDeltaID = 7;
      bool resizeRejected = rejectsResize(badResize);
      badResize = resized; badResize.resizeAdoptions.push_back(adoption);
      resizeRejected = resizeRejected && rejectsResize(badResize);
      badResize = resized; badResize.resizeAdoptions[0].outcome = 6;
      resizeRejected = resizeRejected && rejectsResize(badResize);
      suite.expect(resizeRejected, "master_authority_runtime_state_v45_rejects_noncanonical_resize_adoptions");
    }
    String truncated = bytes;
    truncated.resize(truncated.size() - 1);
    decoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(truncated, decoded),
                 "master_authority_runtime_state_v33_rejects_truncated_member_retirements");
  }
  {
    // v34 is cumulative through v33 and appends the serial rollout
    // coordinator record. The prior record is a real v33 carrying a
    // non-empty stateless autoscale tail and a member retirement.
    ProdigyMasterAuthorityRuntimeState prior = singleClusterState;
    ProdigyStatelessAutoscaleState autoscale = {};
    autoscale.deploymentID = 0x7a5c000000000001ULL; autoscale.applicationID = 0x7a5c;
    autoscale.targetBase = 4; autoscale.targetSurge = 2;
    autoscale.observationStartMs = 1'000'000; autoscale.downscaleSinceMs = 1'003'600;
    autoscale.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000'000, 3});
    prior.statelessAutoscaleStates.push_back(autoscale);
    ProdigyStatefulMemberRetirement retired = {};
    retired.sequence = 4; retired.recordedGeneration = 3; retired.applicationID = 0x2BCD;
    retired.deploymentID = (uint64_t(0x2BCD) << 48) | 2; retired.containerUUID = 0x31A1;
    retired.address = uint128_t(0xFD00) << 112; retired.shardGroup = 1;
    retired.acknowledgedBy = {uint128_t(0x31B1)};
    prior.nextStatefulMemberRetirementSequence = 5;
    prior.statefulMemberRetirements.push_back(retired);
    String priorBytes = {};
    BitseryEngine::serialize(priorBytes, prior);

    ProdigyMasterAuthorityRuntimeState rollout = prior;
    auto& coordinator = rollout.upgradeRolloutCoordinator;
    coordinator.operationID = (uint128_t(0x5e1a) << 64) | 0x10e0;
    coordinator.sourceBundleSHA256.assign("dd6421368fd9b3bb1e7adfb55214e84e0f84c34ff056bd065f47480a7340c028"_ctv);
    coordinator.targetBundleSHA256.assign("24e9546c28f187f70ea3f52440c7d0578ae431b8ba97dc4daea0546209416266"_ctv);
    coordinator.coordinatorUUID = 0x34C0;
    coordinator.coordinatorBootNs = 1'796'792'628'043'114'932LL;
    coordinator.phase = uint8_t(ProdigyUpgradeRolloutCoordinatorPhase::followers);
    coordinator.followerBrainUUIDs = {uint128_t(0x34A1), uint128_t(0x34A2)};
    coordinator.readyFollowerBrainUUIDs = {uint128_t(0x34A1)};
    coordinator.workerMachineUUIDs = {uint128_t(0x34B1), uint128_t(0x34B2)};
    coordinator.workerStateUploadedMachineUUIDs = {uint128_t(0x34B1), uint128_t(0x34B2)};
    String bytes = {};
    BitseryEngine::serialize(bytes, rollout);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(encodedVersion(priorBytes) == 33 && encodedVersion(bytes) == 34 &&
                     BitseryEngine::deserializeSafe(bytes, decoded) && decoded == rollout,
                 "master_authority_runtime_state_v34_roundtrips_the_rollout_coordinator");

    // v34 = the v33 record (version field aside) + operationID(16) +
    // two length-prefixed digests (1+64 each) + coordinator(16) + boot(8) +
    // phase(1) + four counted UUID sets.
    constexpr size_t versionEnd = 2 * sizeof(uint64_t);
    const size_t tailAt = priorBytes.size();
    const size_t tailBytes = 16 + 2 * (1 + 64) + 16 + 8 + 1 + (1 + 2 * 16) + (1 + 16) + (1 + 2 * 16) + (1 + 2 * 16);
    uint128_t tailOperation = 0;
    if (bytes.size() >= tailAt + 16) memcpy(&tailOperation, bytes.data() + tailAt, sizeof(tailOperation));
    const bool exactLayout = bytes.size() == tailAt + tailBytes &&
        memcmp(bytes.data(), priorBytes.data(), sizeof(uint64_t)) == 0 &&
        memcmp(bytes.data() + versionEnd, priorBytes.data() + versionEnd, priorBytes.size() - versionEnd) == 0 &&
        tailOperation == coordinator.operationID && uint8_t(bytes[tailAt + 16]) == 64 &&
        memcmp(bytes.data() + tailAt + 17, coordinator.sourceBundleSHA256.data(), 64) == 0 &&
        memcmp(bytes.data() + bytes.size() - 32, &coordinator.workerStateUploadedMachineUUIDs[0], 16) == 0;
    suite.expect(exactLayout && decoded.statelessAutoscaleStates.size() == 1 &&
                     decoded.statefulMemberRetirements.size() == 1 && decoded.nextStatefulMemberRetirementSequence == 5,
                 "master_authority_runtime_state_v34_is_the_v33_record_plus_the_rollout_tail");

    // Without a recorded rollout the writer keeps the lowest version that
    // holds the state: the same v33 bytes, and v32 without retirements.
    ProdigyMasterAuthorityRuntimeState withoutRollout = decoded;
    withoutRollout.upgradeRolloutCoordinator = {};
    String withoutBytes = {}, v32Bytes = {};
    BitseryEngine::serialize(withoutBytes, withoutRollout);
    ProdigyMasterAuthorityRuntimeState v32State = withoutRollout;
    v32State.statefulMemberRetirements.clear();
    v32State.nextStatefulMemberRetirementSequence = 1;
    BitseryEngine::serialize(v32Bytes, v32State);
    suite.expect(withoutBytes.equals(priorBytes) && encodedVersion(v32Bytes) == 32,
                 "master_authority_runtime_state_without_a_rollout_keeps_earlier_bytes");
    // A rollout alone still needs the v34 tail; the slots before it are the
    // canonical empty ones.
    ProdigyMasterAuthorityRuntimeState rolloutOnly = singleClusterState;
    rolloutOnly.upgradeRolloutCoordinator = coordinator;
    String rolloutOnlyBytes = {};
    BitseryEngine::serialize(rolloutOnlyBytes, rolloutOnly);
    decoded = {};
    suite.expect(encodedVersion(rolloutOnlyBytes) == 34 && BitseryEngine::deserializeSafe(rolloutOnlyBytes, decoded) &&
                     decoded == rolloutOnly,
                 "master_authority_runtime_state_v34_carries_a_rollout_without_other_tails");
    decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(priorBytes, decoded) && decoded.upgradeRolloutCoordinator.empty(),
                 "master_authority_runtime_state_v33_decodes_without_a_rollout");

    // The tail exists only at v34: relabelled v33 it is left unread and
    // fails closed; an empty v34 tail is refused.
    String claimsV33 = bytes;
    const uint64_t v33 = 33;
    memcpy(reinterpret_cast<uint8_t *>(claimsV33.data()) + sizeof(uint64_t), &v33, sizeof(v33));
    ProdigyMasterAuthorityRuntimeState refused = {};
    suite.expect(!BitseryEngine::deserializeSafe(claimsV33, refused),
                 "master_authority_runtime_state_v34_tail_is_read_only_at_v34");
    const uint64_t v34 = 34;
    refused = {};
    String emptyTail = priorBytes;
    memcpy(reinterpret_cast<uint8_t *>(emptyTail.data()) + sizeof(uint64_t), &v34, sizeof(v34));
    ProdigyUpgradeRolloutCoordinatorRecord none = {};
    String noneBytes = {};
    BitseryEngine::serialize(noneBytes, none);
    emptyTail.append(noneBytes);
    suite.expect(!BitseryEngine::deserializeSafe(emptyTail, refused),
                 "master_authority_runtime_state_v34_refuses_an_empty_rollout_tail");

    auto rejects = [&](ProdigyUpgradeRolloutCoordinatorRecord invalid) {
      ProdigyMasterAuthorityRuntimeState state = prior;
      state.upgradeRolloutCoordinator = std::move(invalid);
      String invalidBytes = {};
      BitseryEngine::serialize(invalidBytes, state);
      ProdigyMasterAuthorityRuntimeState rejected = {};
      return encodedVersion(invalidBytes) == 34 && !BitseryEngine::deserializeSafe(invalidBytes, rejected);
    };
    auto invalid = coordinator;
    invalid.followerBrainUUIDs = {uint128_t(0x34A2), uint128_t(0x34A1)};
    bool rejected = rejects(invalid);
    invalid = coordinator; invalid.readyFollowerBrainUUIDs = {uint128_t(0x34A9)};
    rejected = rejected && rejects(invalid);
    invalid = coordinator; invalid.followerBrainUUIDs = {uint128_t(0x34A1), uint128_t(0x34C0)};
    invalid.readyFollowerBrainUUIDs = {uint128_t(0x34A1)};
    rejected = rejected && rejects(invalid);
    invalid = coordinator; invalid.targetBundleSHA256 = invalid.sourceBundleSHA256;
    rejected = rejected && rejects(invalid);
    invalid = coordinator; invalid.phase = 5;
    rejected = rejected && rejects(invalid);
    invalid = coordinator; invalid.operationID = 0;
    rejected = rejected && rejects(invalid);
    invalid = coordinator; invalid.workerStateUploadedMachineUUIDs = {uint128_t(0x34B3)};
    rejected = rejected && rejects(invalid);
    suite.expect(rejected, "master_authority_runtime_state_v34_rejects_noncanonical_rollout_records");
    String truncated = bytes;
    truncated.resize(truncated.size() - 1);
    decoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(truncated, decoded),
                 "master_authority_runtime_state_v34_rejects_a_truncated_rollout_tail");
  }

  // Versions 23 and 24 were retired database-repair tails.  Their old
  // framing remains readable only when each bounded tail is canonically empty.
  auto retiredTail = [&](uint64_t version, uint8_t firstCount, uint8_t secondCount = 0) {
    String bytes = legacyLayoutBytes(singleClusterState, version);
    if (encodedVersion(bytes) != version) return false;
    if (version == 23) bytes[bytes.size() - 1] = char(firstCount);
    else { bytes[bytes.size() - 2] = char(firstCount); bytes[bytes.size() - 1] = char(secondCount); }
    ProdigyMasterAuthorityRuntimeState decoded = {};
    return BitseryEngine::deserializeSafe(bytes, decoded) && decoded == singleClusterState;
  };
  suite.expect(retiredTail(23, 0) && retiredTail(24, 0, 0),
      "master_authority_runtime_state_accepts_empty_retired_v23_v24_tails");
  suite.expect(!retiredTail(23, 1) && !retiredTail(24, 1, 0) && !retiredTail(24, 0, 1),
      "master_authority_runtime_state_rejects_nonempty_retired_v23_v24_tails");
  {
    String truncated = legacyLayoutBytes(singleClusterState, 23);
    truncated.resize(truncated.size() - 1);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(truncated, decoded),
        "master_authority_runtime_state_rejects_truncated_retired_v23_tail");
  }
  {
    // v30 drops the eight retired multi-cluster slots v27 carried: stateless
    // admissions, pair enrollments, pair operations, COUSIN permissions,
    // COUSIN routes, MASQUE gateway authorities, stateless retirements and
    // global single-writer membership projections.
    // It always appends the v28 worker bundle transition (an empty binding is
    // 66 bytes) and the v29 commit proof (two empty containers).
    constexpr size_t emptyWorkerBundleTailBytes = 66 + 2;
    const String v27 = legacyLayoutBytes(singleClusterState, 27);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(encodedVersion(v27) == 27 &&
                     v27.size() - 8 + emptyWorkerBundleTailBytes == singleClusterBytes.size() &&
                     BitseryEngine::deserializeSafe(v27, decoded) && decoded == singleClusterState,
                 "master_authority_runtime_state_v27_with_empty_retired_slots_decodes_to_v30_state");
    decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(singleClusterBytes, decoded) && decoded == singleClusterState,
                 "master_authority_runtime_state_v30_roundtrips");
    String reencoded = {};
    BitseryEngine::serialize(reencoded, decoded);
    suite.expect(reencoded.equals(singleClusterBytes),
                 "master_authority_runtime_state_v27_record_rewrites_as_v30");

    // Every explicit legacy layout from v8 through v27 still decodes when its
    // retired slots are canonically empty. v28/v29 are checked below because
    // they always carry an admitted worker bundle transition.
    ProdigyMasterAuthorityRuntimeState plain = {};
    plain.generation = 0x2801;
    plain.hasCompletedInitialMasterElection = true;
    plain.nextMintedClientTlsGeneration = 17;
    bool everyVersionDecodes = true;
    for (uint64_t version = 8; version < 28; ++version)
    {
      // v9 made follower concurrency explicit; only v10+ admits zero.
      ProdigyMasterAuthorityRuntimeState expected = plain;
      if (version == 9) expected.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
      const String bytes = legacyLayoutBytes(expected, version);
      ProdigyMasterAuthorityRuntimeState legacyDecoded = {};
      const bool decoded = encodedVersion(bytes) == version &&
          BitseryEngine::deserializeSafe(bytes, legacyDecoded) && legacyDecoded == expected;
      if (!decoded) std::fprintf(stderr, "legacy runtime-state v%llu did not decode\n", (unsigned long long)version);
      everyVersionDecodes = everyVersionDecodes && decoded;
    }
    suite.expect(everyVersionDecodes,
                 "master_authority_runtime_state_decodes_v8_through_v27_with_empty_retired_slots");

    // A live (non-empty) retired slot fails closed with an operator reason.
    // Each version below ends with the retired slot it introduced: v8
    // stateless admissions, v10 pair enrollments, v12 pair operations, v15
    // COUSIN permissions, v18 COUSIN routes, v20 MASQUE gateway authorities,
    // v21 stateless retirements, v25 global single-writer projections, v26
    // local topology handoffs and v27 native sibling replay markers. v22
    // retained stateful re-arm proofs end their own layout too.
    auto rejectsLiveSlot = [&](uint64_t version, const char *reason) {
      String bytes = legacyLayoutBytes(plain, version);
      if (encodedVersion(bytes) != version || bytes.size() == 0 || bytes[bytes.size() - 1] != 0) return false;
      bytes[bytes.size() - 1] = char(1);
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      ProdigyMasterAuthorityRuntimeState rejected = {};
      const bool refused = BitseryEngine::deserializeSafe(bytes, rejected) == false &&
          prodigyMasterAuthorityRuntimeStateRetiredStateFailure == reason;
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      return refused;
    };
    suite.expect(rejectsLiveSlot(8, prodigyMasterAuthorityRuntimeStateRetiredStatelessAdmissionFailure),
                 "master_authority_runtime_state_rejects_live_retired_stateless_admission_slot");
    suite.expect(rejectsLiveSlot(21, prodigyMasterAuthorityRuntimeStateRetiredStatelessRetirementFailure),
                 "master_authority_runtime_state_rejects_live_retired_stateless_retirement_slot");
    suite.expect(rejectsLiveSlot(10, prodigyMasterAuthorityRuntimeStateRetiredClusterPairEnrollmentFailure),
                 "master_authority_runtime_state_rejects_live_retired_cluster_pair_enrollment_slot");
    suite.expect(rejectsLiveSlot(12, prodigyMasterAuthorityRuntimeStateRetiredClusterPairOperationFailure),
                 "master_authority_runtime_state_rejects_live_retired_cluster_pair_operation_slot");
    suite.expect(rejectsLiveSlot(15, prodigyMasterAuthorityRuntimeStateRetiredCousinPermissionFailure),
                 "master_authority_runtime_state_rejects_live_retired_cousin_permission_slot");
    suite.expect(rejectsLiveSlot(18, prodigyMasterAuthorityRuntimeStateRetiredCousinRouteFailure),
                 "master_authority_runtime_state_rejects_live_retired_cousin_route_slot");
    suite.expect(rejectsLiveSlot(20, prodigyMasterAuthorityRuntimeStateRetiredGatewayAuthorityFailure),
                 "master_authority_runtime_state_rejects_live_retired_gateway_authority_slot");
    suite.expect(rejectsLiveSlot(22, prodigyMasterAuthorityRuntimeStateRetiredRetainedRearmFailure),
                 "master_authority_runtime_state_rejects_live_retired_retained_rearm_slot");
    suite.expect(rejectsLiveSlot(25, prodigyMasterAuthorityRuntimeStateRetiredGlobalSingleWriterFailure),
                 "master_authority_runtime_state_rejects_live_retired_global_single_writer_slot");
    suite.expect(rejectsLiveSlot(26, prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure),
                 "master_authority_runtime_state_rejects_live_retired_local_topology_handoff_slot");
    suite.expect(rejectsLiveSlot(27, prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure),
                 "master_authority_runtime_state_rejects_live_retired_sibling_replay_marker_slot");

    // Main's v28 (worker bundle transition) and v29 (commit proof) layouts
    // still carry every retired slot. They decode when those slots are empty,
    // reject a live one, and are rewritten as v30 with both tails in place.
    auto hexDigest = [](char value) { String digest = {}; for (int i = 0; i < 64; ++i) digest.append(value); return digest; };
    ProdigyMasterAuthorityRuntimeState transition = plain;
    transition.updateSelf.workerExpectedBundleSHA256 = hexDigest('b');
    transition.updateSelf.workerMachineUUIDs.push_back(uint128_t(0x2901));
    auto& binding = transition.updateSelf.workerBundleTransition;
    binding.operationID = uint128_t(0x2902);
    binding.sourceBundleSHA256 = hexDigest('a');
    binding.targetBundleSHA256 = hexDigest('b');
    binding.clusterUUID = uint128_t(0x2903);
    binding.masterUUID = uint128_t(0x2904);
    binding.masterBootNs = 5;
    binding.authorityGeneration = 1;
    ProdigyMasterAuthorityRuntimeState committed = transition;
    committed.updateSelf.localMachineUUID = binding.masterUUID;
    committed.updateSelf.bootstrapCheckpointSHA256 = hexDigest('c');
    committed.updateSelf.workerTransitionIssuedMachineUUIDs.push_back(uint128_t(0x2901));
    committed.updateSelf.workerRebootedMachineUUIDs.push_back(uint128_t(0x2901));
    committed.updateSelf.workerRetirementAuthorizedMachineUUIDs.push_back(uint128_t(0x2901));
    suite.expect(prodigyPersistentWorkerBundleTransitionValid(transition.updateSelf, transition.generation) &&
                      prodigyPersistentWorkerBundleTransitionValid(committed.updateSelf, committed.generation),
                  "master_authority_runtime_state_worker_bundle_fixture_valid");
    String bindingBytes = {};
    BitseryEngine::serialize(bindingBytes, binding);
    // Bytes after the v21 retired retirement slot: the empty v22 container,
    // the retired v25 slot, the empty v26/v27 containers, the v28 binding
    // and, for v29, the commit proof.
    const size_t v28Suffix = 4 + bindingBytes.size();
    const size_t v29Suffix = v28Suffix + (1 + 64) + (1 + 16);
    auto legacyWorkerBundleDecodes = [&](const ProdigyMasterAuthorityRuntimeState& expected, uint64_t version) {
      const String bytes = legacyLayoutBytes(expected, version);
      ProdigyMasterAuthorityRuntimeState legacyDecoded = {};
      return encodedVersion(bytes) == version && BitseryEngine::deserializeSafe(bytes, legacyDecoded) &&
          legacyDecoded == expected;
    };
    suite.expect(legacyWorkerBundleDecodes(transition, 28) && legacyWorkerBundleDecodes(committed, 29),
                 "master_authority_runtime_state_decodes_v28_v29_with_empty_retired_slots");
    auto rejectsLiveWorkerBundleSlot = [&](const ProdigyMasterAuthorityRuntimeState& state, uint64_t version, size_t suffix) {
      String bytes = legacyLayoutBytes(state, version);
      if (encodedVersion(bytes) != version || bytes.size() <= suffix || bytes[bytes.size() - suffix - 1] != 0) return false;
      bytes[bytes.size() - suffix - 1] = char(1);
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      ProdigyMasterAuthorityRuntimeState rejected = {};
      const bool refused = BitseryEngine::deserializeSafe(bytes, rejected) == false &&
          prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
              prodigyMasterAuthorityRuntimeStateRetiredStatelessRetirementFailure;
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      return refused;
    };
    suite.expect(rejectsLiveWorkerBundleSlot(transition, 28, v28Suffix) &&
                     rejectsLiveWorkerBundleSlot(committed, 29, v29Suffix),
                 "master_authority_runtime_state_rejects_live_retired_slot_in_v28_v29");
    {
      // v28/v29 carried the transition tail only for an admitted transition.
      const String emptyV28 = legacyLayoutBytes(plain, 28);
      ProdigyMasterAuthorityRuntimeState rejected = {};
      suite.expect(encodedVersion(emptyV28) == 28 && !BitseryEngine::deserializeSafe(emptyV28, rejected),
                   "master_authority_runtime_state_rejects_v28_without_worker_bundle_transition");
    }
    bool v30WorkerBundleRoundtrips = true;
    for (const auto *state : {&transition, &committed})
    {
      String bytes = {};
      BitseryEngine::serialize(bytes, *state);
      ProdigyMasterAuthorityRuntimeState v30Decoded = {};
      v30WorkerBundleRoundtrips = v30WorkerBundleRoundtrips && encodedVersion(bytes) == 30 &&
          BitseryEngine::deserializeSafe(bytes, v30Decoded) && v30Decoded == *state;
      const uint64_t legacyVersion = state == &transition ? 28 : 29;
      const String legacy = legacyLayoutBytes(*state, legacyVersion);
      // v30 omits the eight retired slots and, unlike v28, always carries the
      // two-byte empty commit proof.
      v30WorkerBundleRoundtrips = v30WorkerBundleRoundtrips &&
          legacy.size() - 8 + (legacyVersion == 28 ? 2 : 0) == bytes.size();
    }
    suite.expect(v30WorkerBundleRoundtrips,
                 "master_authority_runtime_state_v30_roundtrips_worker_bundle_transition_and_commit_proof");
  }
  {
    // v31 is v30 plus the in-flight same-container updates, written only
    // while one is in flight; without one the record stays v30.
    ProdigyMasterAuthorityRuntimeState inFlight = singleClusterState;
    ProdigyStatefulInPlaceUpdateOperation first = {};
    first.successorDeploymentID = 0x3102;
    first.predecessorDeploymentID = 0x3101;
    first.containerUUID = 0x31A1;
    first.machineUUID = 0x31B1;
    first.issuedAtMs = 31'000;
    ProdigyStatefulInPlaceUpdateOperation second = first;
    second.containerUUID = 0x31A0;
    second.machineUUID = 0x31B0;
    prodigyUpsertStatefulInPlaceUpdateOperation(inFlight.statefulInPlaceUpdates, first);
    prodigyUpsertStatefulInPlaceUpdateOperation(inFlight.statefulInPlaceUpdates, second);
    first.issuedAtMs = 31'001;
    prodigyUpsertStatefulInPlaceUpdateOperation(inFlight.statefulInPlaceUpdates, first);
    suite.expect(inFlight.statefulInPlaceUpdates.size() == 2 &&
                     inFlight.statefulInPlaceUpdates[0].containerUUID == 0x31A0 &&
                     inFlight.statefulInPlaceUpdates[1].issuedAtMs == 31'001 &&
                     prodigyStatefulInPlaceUpdateOperationsValid(inFlight.statefulInPlaceUpdates),
                 "stateful_in_place_update_operations_stay_canonical_by_member");
    String bytes = {};
    BitseryEngine::serialize(bytes, inFlight);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(encodedVersion(bytes) == 31 && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == inFlight &&
                     decoded != singleClusterState,
                 "master_authority_runtime_state_v31_roundtrips_in_flight_in_place_updates");
    suite.expect(bytes.size() == singleClusterBytes.size() + 1 + 2 * 56,
                 "master_authority_runtime_state_v31_is_v30_plus_one_tail");
    ProdigyMasterAuthorityRuntimeState cleared = decoded;
    suite.expect(prodigyEraseStatefulInPlaceUpdateOperation(cleared.statefulInPlaceUpdates, 0x31A0) &&
                     prodigyEraseStatefulInPlaceUpdateOperation(cleared.statefulInPlaceUpdates, 0x31A1) &&
                     !prodigyEraseStatefulInPlaceUpdateOperation(cleared.statefulInPlaceUpdates, 0x31A1),
                 "stateful_in_place_update_operations_erase_by_member");
    String clearedBytes = {};
    BitseryEngine::serialize(clearedBytes, cleared);
    suite.expect(encodedVersion(clearedBytes) == 30 && clearedBytes.equals(singleClusterBytes),
                 "master_authority_runtime_state_returns_to_v30_when_no_update_is_in_flight");
    // A duplicate member or an incomplete record fails closed.
    ProdigyMasterAuthorityRuntimeState duplicate = inFlight;
    duplicate.statefulInPlaceUpdates[1].containerUUID = duplicate.statefulInPlaceUpdates[0].containerUUID;
    String duplicateBytes = {};
    BitseryEngine::serialize(duplicateBytes, duplicate);
    ProdigyMasterAuthorityRuntimeState rejected = {};
    ProdigyMasterAuthorityRuntimeState incomplete = inFlight;
    incomplete.statefulInPlaceUpdates[0].machineUUID = 0;
    String incompleteBytes = {};
    BitseryEngine::serialize(incompleteBytes, incomplete);
    suite.expect(!BitseryEngine::deserializeSafe(duplicateBytes, rejected) &&
                     !BitseryEngine::deserializeSafe(incompleteBytes, rejected),
                 "master_authority_runtime_state_v31_rejects_duplicate_or_incomplete_in_place_updates");
  }
  {
    // v35 is cumulative through v34 and appends the single-holder records.
    // It is written only while a record exists; otherwise the writer keeps
    // the lowest version that holds the state.
    auto withVersion = [](const String& bytes, uint64_t version) {
      String patched = {};
      patched.assign(bytes);
      memcpy(patched.data() + sizeof(uint64_t), &version, sizeof(version));
      return patched;
    };
    auto singleHolderTail = [](const Vector<ProdigySingleHolderRecord>& records) {
      String tail = {};
      const uint8_t count = uint8_t(records.size());
      tail.append(&count, 1);
      for (const ProdigySingleHolderRecord& record : records)
      {
        tail.append(reinterpret_cast<const uint8_t *>(&record.service), sizeof(record.service));
        tail.append(reinterpret_cast<const uint8_t *>(&record.generation), sizeof(record.generation));
        tail.append(reinterpret_cast<const uint8_t *>(&record.holderUUID), sizeof(record.holderUUID));
      }
      return tail;
    };
    ProdigyMasterAuthorityRuntimeState held = singleClusterState;
    ProdigySingleHolderRecord shardHolder = {};
    shardHolder.service = MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(0x3501, 1), 0);
    shardHolder.generation = 7;
    shardHolder.holderUUID = uint128_t(0x35A1);
    ProdigySingleHolderRecord unheldGroup = {};
    unheldGroup.service = MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(0x3502, 1), 1);
    unheldGroup.generation = 3;
    unheldGroup.holderUUID = 0; // revoked with no eligible member
    prodigyUpsertSingleHolderRecord(held.singleHolders, shardHolder);
    prodigyUpsertSingleHolderRecord(held.singleHolders, unheldGroup);
    shardHolder.generation = 8;
    prodigyUpsertSingleHolderRecord(held.singleHolders, shardHolder);
    suite.expect(held.singleHolders.size() == 2 && held.singleHolders[0].service < held.singleHolders[1].service &&
                     prodigyFindSingleHolderRecord(held.singleHolders, shardHolder.service)->generation == 8 &&
                     prodigySingleHolderRecordsValid(held.singleHolders),
                 "single_holder_records_stay_canonical_by_service");
    String bytes = {};
    BitseryEngine::serialize(bytes, held);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(encodedVersion(bytes) == 35 && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == held &&
                     decoded != singleClusterState,
                 "master_authority_runtime_state_v35_roundtrips_single_holder_records");

    // With every lower tail in use, v35 is the exact v34 record (version
    // field aside) followed by the records.
    ProdigyMasterAuthorityRuntimeState lower = singleClusterState;
    ProdigyStatelessAutoscaleState autoscale = {};
    autoscale.deploymentID = 0x7a5c000000000001ULL; autoscale.applicationID = 0x7a5c;
    autoscale.targetBase = 4; autoscale.targetSurge = 2;
    autoscale.observationStartMs = 1'000'000; autoscale.downscaleSinceMs = 1'003'600;
    autoscale.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000'000, 3});
    lower.statelessAutoscaleStates.push_back(autoscale);
    ProdigyStatefulMemberRetirement retired = {};
    retired.sequence = 4; retired.recordedGeneration = 3; retired.applicationID = 0x2BCD;
    retired.deploymentID = (uint64_t(0x2BCD) << 48) | 2; retired.containerUUID = 0x31A1;
    retired.address = uint128_t(0xFD00) << 112; retired.shardGroup = 1;
    retired.acknowledgedBy = {uint128_t(0x31B1)};
    lower.nextStatefulMemberRetirementSequence = 5;
    lower.statefulMemberRetirements.push_back(retired);
    auto& coordinator = lower.upgradeRolloutCoordinator;
    coordinator.operationID = (uint128_t(0x5e1a) << 64) | 0x10e0;
    coordinator.sourceBundleSHA256.assign("dd6421368fd9b3bb1e7adfb55214e84e0f84c34ff056bd065f47480a7340c028"_ctv);
    coordinator.targetBundleSHA256.assign("24e9546c28f187f70ea3f52440c7d0578ae431b8ba97dc4daea0546209416266"_ctv);
    coordinator.coordinatorUUID = 0x34C0;
    coordinator.coordinatorBootNs = 1'796'792'628'043'114'932LL;
    coordinator.phase = uint8_t(ProdigyUpgradeRolloutCoordinatorPhase::followers);
    coordinator.followerBrainUUIDs = {uint128_t(0x34A1), uint128_t(0x34A2)};
    coordinator.readyFollowerBrainUUIDs = {uint128_t(0x34A1)};
    coordinator.workerMachineUUIDs = {uint128_t(0x34B1), uint128_t(0x34B2)};
    coordinator.workerStateUploadedMachineUUIDs = {uint128_t(0x34B1), uint128_t(0x34B2)};
    String lowerBytes = {};
    BitseryEngine::serialize(lowerBytes, lower);
    ProdigyMasterAuthorityRuntimeState all = lower;
    all.singleHolders = held.singleHolders;
    String allBytes = {};
    BitseryEngine::serialize(allBytes, all);
    String expectedAll = withVersion(lowerBytes, 35);
    expectedAll.append(singleHolderTail(all.singleHolders));
    ProdigyMasterAuthorityRuntimeState allDecoded = {};
    suite.expect(encodedVersion(lowerBytes) == 34 && encodedVersion(allBytes) == 35 && allBytes.equals(expectedAll) &&
                     BitseryEngine::deserializeSafe(allBytes, allDecoded) && allDecoded == all,
                 "master_authority_runtime_state_v35_is_the_v34_record_plus_the_single_holder_records");

    // No record: the writer keeps the lowest version that holds the state.
    ProdigyMasterAuthorityRuntimeState released = decoded;
    released.singleHolders.clear();
    String releasedBytes = {};
    BitseryEngine::serialize(releasedBytes, released);
    suite.expect(encodedVersion(releasedBytes) == 30 && releasedBytes.equals(singleClusterBytes),
                 "master_authority_runtime_state_without_single_holder_records_stays_v30");

    // The tail exists only at v35: relabelled v34 it is left unread and fails
    // closed; an empty v35 tail and malformed records are refused.
    ProdigyMasterAuthorityRuntimeState rejected = {};
    suite.expect(!BitseryEngine::deserializeSafe(withVersion(allBytes, 34), rejected),
                 "master_authority_runtime_state_v35_tail_is_read_only_at_v35");
    String emptyTail = withVersion(lowerBytes, 35);
    const uint8_t noRecords = 0;
    emptyTail.append(&noRecords, 1);
    rejected = {};
    suite.expect(!BitseryEngine::deserializeSafe(emptyTail, rejected),
                 "master_authority_runtime_state_v35_refuses_an_empty_single_holder_tail");
    ProdigyMasterAuthorityRuntimeState zeroGeneration = held;
    zeroGeneration.singleHolders[0].generation = 0;
    String zeroGenerationBytes = {};
    BitseryEngine::serialize(zeroGenerationBytes, zeroGeneration);
    ProdigyMasterAuthorityRuntimeState unsorted = held;
    std::swap(unsorted.singleHolders[0], unsorted.singleHolders[1]);
    String unsortedBytes = {};
    BitseryEngine::serialize(unsortedBytes, unsorted);
    String truncated = bytes;
    truncated.resize(truncated.size() - 1);
    rejected = {};
    suite.expect(!BitseryEngine::deserializeSafe(zeroGenerationBytes, rejected) &&
                     !BitseryEngine::deserializeSafe(unsortedBytes, rejected) &&
                     !BitseryEngine::deserializeSafe(truncated, rejected),
                 "master_authority_runtime_state_v35_rejects_malformed_records");
  }

  ProdigyPersistentMasterAuthorityPackage v5Package = {};
  v5Package.runtimeState.generation = 23;
  BrainReplicatedContainerRuntimeState v5Runtime = {};
  v5Runtime.machineUUID = 0x111;
  v5Runtime.plan.uuid = 0x222;
  v5Package.containerRuntimeStates.push_back(v5Runtime);
  String v5PackageBytes = {};
  BitseryEngine::serialize(v5PackageBytes, v5Package);
  ProdigyPersistentMasterAuthorityPackage v5Decoded = {};
  suite.expect(
      BitseryEngine::deserializeSafe(v5PackageBytes, v5Decoded) &&
          v5Decoded.runtimeState.generation == v5Package.runtimeState.generation &&
          v5Decoded.runtimeState.deploymentPlacementPolicies.empty() &&
          v5Decoded.containerRuntimeStates.size() == 1 &&
          equalSerializedObjects(v5Decoded.containerRuntimeStates[0], v5Runtime),
      "persistent_master_authority_package_roundtrips_v5_container_state_with_empty_retry_tail");

  ProdigyDeploymentPlacementPolicy placement = {};
  placement.applicationID = 0x7101;
  placement.versionID = 9;
  placement.operationID.assign("00000000-0000-4000-8000-000000000009"_ctv);
  placement.eligibleMachineUUIDs.push_back(uint128_t(0x101));
  placement.eligibleMachineUUIDs.push_back(uint128_t(0x202));
  suite.expect(prodigyDeploymentPlacementPolicyValid(placement),
               "deployment_placement_policy_accepts_canonical_sorted_record");
  v5Package.runtimeState.deploymentPlacementPolicies.push_back(placement);
  String v7PackageBytes = {};
  BitseryEngine::serialize(v7PackageBytes, v5Package);
  ProdigyPersistentMasterAuthorityPackage v7Decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(v7PackageBytes, v7Decoded) &&
                   v7Decoded.runtimeState.deploymentPlacementPolicies.size() == 1 &&
                   prodigyDeploymentPlacementPolicyValid(v7Decoded.runtimeState.deploymentPlacementPolicies[0]) &&
                   v7Decoded.runtimeState.deploymentPlacementPolicies[0].operationID.equals(placement.operationID) &&
                   v7Decoded.runtimeState.statefulServingAuthorities.empty() &&
                   v7Decoded.containerRuntimeStates.size() == 1,
               "persistent_master_authority_package_promotes_placement_only_to_v7");
  ProdigyMasterAuthorityRuntimeState placementOnly = {};
  placementOnly.deploymentPlacementPolicies.push_back(placement);
  String placementOnlyBytes = {};
  BitseryEngine::serialize(placementOnlyBytes, placementOnly);
  uint64_t placementOnlyMarker = 0, placementOnlyVersion = 0;
  if (placementOnlyBytes.size() >= sizeof(placementOnlyMarker) + sizeof(placementOnlyVersion))
  {
    memcpy(&placementOnlyMarker, placementOnlyBytes.data(), sizeof(placementOnlyMarker));
    memcpy(&placementOnlyVersion, placementOnlyBytes.data() + sizeof(placementOnlyMarker), sizeof(placementOnlyVersion));
  }
  suite.expect(placementOnlyMarker == UINT64_MAX && placementOnlyVersion == 7,
               "placement_only_runtime_state_never_emits_rejected_v6_layout");

  for (uint64_t p6Version : {uint64_t(7), uint64_t(8)})
  {
    P6RuntimeStateWire p6 = {};
    p6.version = p6Version;
    p6.state = placementOnly;
    p6.state.generation = 0x12345678;
    String p6Bytes = {};
    BitseryEngine::serialize(p6Bytes, p6);
    ProdigyMasterAuthorityRuntimeState p6Decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(p6Bytes, p6Decoded) && p6Decoded == p6.state,
                 "merged_runtime_reader_preserves_frozen_p6_v7_v8_framing");
    if (p6Version == 7)
    {
      String mergedBytes = {};
      BitseryEngine::serialize(mergedBytes, p6.state);
      suite.expect(mergedBytes.equals(p6Bytes), "merged_v7_writer_preserves_frozen_p6_bytes");
    }
    else
    {
      p6.retiredAdmissionCount = 1;
      p6Bytes.clear();
      BitseryEngine::serialize(p6Bytes, p6);
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      p6Decoded = {};
      suite.expect(BitseryEngine::deserializeSafe(p6Bytes, p6Decoded) == false &&
                       prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
                           prodigyMasterAuthorityRuntimeStateRetiredStatelessAdmissionFailure,
                   "merged_runtime_reader_rejects_live_p6_v8_stateless_admission_with_reason");
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    }
    // The v4 slot carried the retired materialized stateful recovery
    // retries. A live one fails closed with an operator reason.
    p6.retiredAdmissionCount = 0;
    p6.retiredRecoveryRetryCount = 1;
    p6Bytes.clear();
    BitseryEngine::serialize(p6Bytes, p6);
    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    p6Decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(p6Bytes, p6Decoded) == false &&
                     prodigyMasterAuthorityRuntimeStateRetiredStateFailure ==
                         prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure,
                 "master_authority_runtime_state_rejects_live_retired_materialized_recovery_retry_slot");
    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
  }

  DivergentMainV6RuntimeStateWire mainV6 = {};
  mainV6.state.generation = 24;
  mainV6.state.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  mainV6.state.updateSelfFollowerTransitionIssuedPeerKeys.push_back(uint128_t(0x101));
  mainV6.state.updateSelfFollowerReadyPeerKeys.push_back(uint128_t(0x202));
  String mainV6Bytes = {};
  BitseryEngine::serialize(mainV6Bytes, mainV6);
  ProdigyMasterAuthorityRuntimeState rejectedV6 = {};
  suite.expect(BitseryEngine::deserializeSafe(mainV6Bytes, rejectedV6) == false,
               "master_authority_runtime_state_rejects_divergent_main_v6_concurrency_fixture");

  P6PlacementV6RuntimeStateWire p6V6 = {};
  p6V6.state.generation = 24;
  p6V6.state.deploymentPlacementPolicies.push_back(placement);
  String p6V6Bytes = {};
  BitseryEngine::serialize(p6V6Bytes, p6V6);
  rejectedV6 = {};
  suite.expect(BitseryEngine::deserializeSafe(p6V6Bytes, rejectedV6) == false,
               "master_authority_runtime_state_rejects_p6_placement_v6_fixture");

  String truncated = singleClusterBytes;
  truncated.resize(8);
  ProdigyMasterAuthorityRuntimeState malformed = {};
  suite.expect(BitseryEngine::deserializeSafe(truncated, malformed) == false,
               "master_authority_runtime_state_rejects_truncated_version_marker");

  String unknownVersion = singleClusterBytes;
  uint64_t unsupportedVersion = 11;
  memcpy(unknownVersion.data() + sizeof(uint64_t), &unsupportedVersion, sizeof(unsupportedVersion));
  malformed = {};
  suite.expect(BitseryEngine::deserializeSafe(unknownVersion, malformed) == false,
               "master_authority_runtime_state_rejects_unknown_version_marker");

  LegacyPersistentMasterAuthorityPackageWire legacyPackage = {};
  legacyPackage.package.nextReservableApplicationID = 37;
  legacyPackage.package.runtimeState.generation = 21;
  legacyPackage.package.runtimeState.hasCompletedInitialMasterElection = true;
  String legacyPackageBytes = {};
  BitseryEngine::serialize(legacyPackageBytes, legacyPackage);
  ProdigyPersistentMasterAuthorityPackage decodedLegacyPackage = {};
  suite.expect(
      BitseryEngine::deserializeSafe(legacyPackageBytes, decodedLegacyPackage) &&
          decodedLegacyPackage.nextReservableApplicationID == 37 &&
          decodedLegacyPackage.runtimeState.generation == 21 &&
          decodedLegacyPackage.containerRuntimeStates.empty(),
      "persistent_master_authority_package_reads_pre_container_runtime_state_format");
}

static void testMasterAuthorityRuntimeLegacyTailCodec(TestSuite& suite)
{
  constexpr uint64_t generation = 17;
  ProdigyMasterAuthorityRuntimeState legacy = {};
  legacy.generation = generation;
  String legacyBytes = {};
  BitseryEngine::serialize(legacyBytes, legacy);
  ProdigyMasterAuthorityRuntimeState restoredLegacy = {};
  suite.expect(
      BitseryEngine::deserializeSafe(legacyBytes, restoredLegacy) && restoredLegacy == legacy,
      "master_authority_runtime_preserves_minimal_legacy_decode");

  ProdigyMasterAuthorityRuntimeState versionSeventeen = {};
  versionSeventeen.generation = generation;
  versionSeventeen.machineFragmentAssignments.push_back({0x701, 1});
  String versionSeventeenBytes = {};
  BitseryEngine::serialize(versionSeventeenBytes, versionSeventeen);
  ProdigyMasterAuthorityRuntimeState restoredVersionSeventeen = {};
  suite.expect(
      BitseryEngine::deserializeSafe(versionSeventeenBytes, restoredVersionSeventeen) &&
          restoredVersionSeventeen == versionSeventeen,
      "master_authority_runtime_decodes_machine_fragment_tail");
}

static ProdigyPendingAddMachinesProvisioningIntent persistentPendingAddMachinesProvisioningIntent(uint64_t operationID)
{
  ProdigyPendingAddMachinesProvisioningIntent intent = {};
  intent.operationID = operationID;
  CreateMachinesInstruction instruction = {};
  instruction.kind = MachineConfig::MachineKind::vm;
  instruction.lifetime = MachineLifetime::ondemand;
  instruction.backing = ClusterMachineBacking::cloud;
  instruction.cloud.schema.assign("persistent-codec-worker"_ctv);
  instruction.cloud.providerMachineType.assign("n2-standard-4"_ctv);
  instruction.count = 1;
  intent.instructions.push_back(std::move(instruction));
  return intent;
}

static void testMasterAuthorityRuntimePendingAddMachinesProvisioningIntentCodec(TestSuite& suite)
{
  ProdigyMasterAuthorityRuntimeState v18Runtime = {};
  v18Runtime.generation = 18;
  v18Runtime.machineFragmentAssignments.push_back({0x181, 1});
  // An exact v18 record, with its retired COUSIN route slot empty.
  prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting = 18;
  String v18Bytes = {};
  BitseryEngine::serialize(v18Bytes, v18Runtime);
  prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting = 0;
  uint64_t v18Marker = 0, v18Version = 0;
  if (v18Bytes.size() >= sizeof(v18Marker) + sizeof(v18Version))
  {
    memcpy(&v18Marker, v18Bytes.data(), sizeof(v18Marker));
    memcpy(&v18Version, v18Bytes.data() + sizeof(v18Marker), sizeof(v18Version));
  }
  ProdigyMasterAuthorityRuntimeState restoredV18 = {};
  suite.expect(
      v18Marker == UINT64_MAX && v18Version == 18 &&
          BitseryEngine::deserializeSafe(v18Bytes, restoredV18) &&
          restoredV18 == v18Runtime &&
          restoredV18.pendingAddMachinesProvisioningIntents.empty(),
      "master_authority_runtime19_decodes_actual_v18_without_provisioning_intents");

  ProdigyMasterAuthorityRuntimeState v19Runtime = {};
  v19Runtime.generation = 19;
  ProdigyPendingAddMachinesOperation operation = {};
  operation.operationID = 0x1901;
  v19Runtime.pendingAddMachinesOperations.push_back(operation);
  const ProdigyPendingAddMachinesProvisioningIntent intent =
      persistentPendingAddMachinesProvisioningIntent(operation.operationID);
  v19Runtime.pendingAddMachinesProvisioningIntents.push_back(intent);
  String v19Bytes = {};
  BitseryEngine::serialize(v19Bytes, v19Runtime);
  ProdigyMasterAuthorityRuntimeState restoredV19 = {};
  suite.expect(
      BitseryEngine::deserializeSafe(v19Bytes, restoredV19) && restoredV19 == v19Runtime &&
          prodigyPendingAddMachinesProvisioningIntentsValid(
              restoredV19.pendingAddMachinesOperations,
              restoredV19.pendingAddMachinesProvisioningIntents),
      "master_authority_runtime19_roundtrips_valid_provisioning_intent");

  auto expectMalformedIntent = [&suite](ProdigyMasterAuthorityRuntimeState malformed, const char *name) {
    String bytes = {};
    BitseryEngine::serialize(bytes, malformed);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(bytes, decoded), name);
  };

  ProdigyMasterAuthorityRuntimeState duplicate = v19Runtime;
  duplicate.pendingAddMachinesProvisioningIntents.push_back(intent);
  expectMalformedIntent(
      std::move(duplicate),
      "master_authority_runtime19_decode_rejects_duplicate_provisioning_intent");

  ProdigyMasterAuthorityRuntimeState orphan = v19Runtime;
  orphan.pendingAddMachinesProvisioningIntents[0].operationID = operation.operationID + 1;
  expectMalformedIntent(
      std::move(orphan),
      "master_authority_runtime19_decode_rejects_orphan_provisioning_intent");

  ProdigyMasterAuthorityRuntimeState zeroID = v19Runtime;
  zeroID.pendingAddMachinesProvisioningIntents[0].operationID = 0;
  expectMalformedIntent(
      std::move(zeroID),
      "master_authority_runtime19_decode_rejects_zero_id_provisioning_intent");

  auto purchase = v19Runtime;
  purchase.pendingAddMachinesOperations.front().request.clusterUUID = 73;
  auto& active = purchase.pendingAddMachinesProvisioningIntents.front();
  active.nextInstructionIndex = 2;
  active.instructions.front().region.assign("fixture-region"_ctv);
  active.instructions.front().count = 2;
  ProdigyPurchaseAttempt row = {};
  row.operationID = active.operationID;
  row.clusterUUID = 73;
  row.instructionIndex = active.nextInstructionIndex;
  row.instruction = active.instructions.front();
  row.provider.assign("vultr"_ctv);
  row.scope.assign("fixture-scope"_ctv);
  row.count = 1;
  row.requestIdentity.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
  active.purchaseAttempts.push_back(row);
  expectMalformedIntent(purchase, "purchase_v43_refuses_partial_instruction");
  row.ordinal = 1;
  active.purchaseAttempts.push_back(row);
  expectMalformedIntent(purchase, "purchase_v43_refuses_reused_request_identity");
  active.purchaseAttempts.back().requestIdentity.assign(
      "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
  String bytes = {};
  BitseryEngine::serialize(bytes, purchase);
  uint64_t version = 0;
  if (bytes.size() >= 16) memcpy(&version, bytes.data() + 8, 8);
  ProdigyMasterAuthorityRuntimeState recovered = {};
  suite.expect(version == 43 && BitseryEngine::deserializeSafe(bytes, recovered) && recovered == purchase,
               "purchase_v43_preserves_all_ordinals_without_inventing_account");
  suite.expect(BitseryEngine::deserializeSafe(v19Bytes, recovered) && recovered == v19Runtime,
               "purchase_v43_older_record_clears_attempts");
  if (!bytes.empty()) bytes.resize(bytes.size() - 1);
  suite.expect(!BitseryEngine::deserializeSafe(bytes, recovered), "purchase_v43_refuses_truncated_tail");
  auto reject = [&](auto mutate, const char *name) {
    auto invalid = purchase;
    mutate(invalid.pendingAddMachinesProvisioningIntents.front().purchaseAttempts.back());
    expectMalformedIntent(std::move(invalid), name);
  };
  reject([](auto& a) { a.operationID++; }, "purchase_v43_refuses_foreign_operation");
  reject([](auto& a) { a.clusterUUID++; }, "purchase_v43_refuses_foreign_cluster");
  reject([](auto& a) { a.instructionIndex--; }, "purchase_v43_refuses_prior_instruction");
  reject([](auto& a) { a.instruction.region.clear(); }, "purchase_v43_refuses_changed_launch");
  reject([](auto& a) { a.ordinal = 0; }, "purchase_v43_refuses_overlap");
  reject([](auto& a) { a.count = UINT32_MAX; }, "purchase_v43_refuses_overflow");
  reject([](auto& a) { a.scope.clear(); }, "purchase_v43_refuses_missing_scope");
  reject([](auto& a) { a.account.assign("another"_ctv); }, "purchase_v43_refuses_mixed_account");
  reject([](auto& a) { a.requestIdentity.clear(); }, "purchase_v43_refuses_missing_identity");
  reject([](auto& a) { a.provider.assign("other"_ctv); }, "purchase_v43_refuses_changed_provider");

  active.purchaseAttempts.resize(1);
  auto& batch = active.purchaseAttempts.front();
  batch.provider.assign("aws"_ctv);
  batch.account.assign("fixture-account"_ctv);
  batch.count = 2;
  bytes.clear();
  BitseryEngine::serialize(bytes, purchase);
  suite.expect(BitseryEngine::deserializeSafe(bytes, recovered) && recovered == purchase,
               "purchase_v43_preserves_single_batch_and_verified_account");

  auto second = active;
  ++second.operationID;
  second.purchaseAttempts.front().operationID = second.operationID;
  auto another = purchase.pendingAddMachinesOperations.front();
  another.operationID = second.operationID;
  purchase.pendingAddMachinesOperations.push_back(another);
  purchase.pendingAddMachinesProvisioningIntents.push_back(second);
  expectMalformedIntent(purchase, "purchase_v43_refuses_cross_operation_identity_reuse");
  purchase.pendingAddMachinesProvisioningIntents.back().purchaseAttempts.clear();
  bytes.clear();
  BitseryEngine::serialize(bytes, purchase);
  suite.expect(BitseryEngine::deserializeSafe(bytes, recovered) && recovered == purchase,
               "purchase_v43_preserves_unbound_neighbor");

  // The early acceptance has no boot UUID. Its provider ID and exact current
  // instruction must survive a restore independently of every other intent.
  auto confirmed = purchase;
  auto& current = confirmed.pendingAddMachinesProvisioningIntents.front();
  auto& plan = confirmed.pendingAddMachinesOperations.front().plannedTopology.machines;
  const auto& item = current.instructions.front();
  auto& accepted = plan.emplace_back();
  accepted.source = ClusterMachineSource::created;
  accepted.backing = item.backing;
  accepted.kind = item.kind;
  accepted.lifetime = item.lifetime;
  accepted.isBrain = item.isBrain;
  accepted.hasCloud = true;
  accepted.cloud = item.cloud;
  accepted.cloud.cloudID.assign("boot-one"_ctv);
  current.confirmedCloudIDs.push_back(accepted.cloud.cloudID);
  String v44;
  BitseryEngine::serialize(v44, confirmed);
  if (v44.size() >= 16) memcpy(&version, v44.data() + 8, 8);
  suite.expect(version == 44 && BitseryEngine::deserializeSafe(v44, recovered) && recovered == confirmed,
               "purchase_v44_provisional_id_and_empty_neighbor");
  auto unconfirmed = confirmed;
  unconfirmed.pendingAddMachinesProvisioningIntents.front().confirmedCloudIDs.clear();
  String sameV43;
  BitseryEngine::serialize(sameV43, unconfirmed);
  suite.expect(BitseryEngine::deserializeSafe(sameV43, recovered) && recovered == unconfirmed &&
               recovered != confirmed, "purchase_v43_clears_v44_no_inference");
  suite.expect(BitseryEngine::deserializeSafe(v44, recovered) &&
               BitseryEngine::deserializeSafe(v19Bytes, recovered) && recovered == v19Runtime,
               "purchase_v19_clears_v44_no_inference");
  if (!v44.empty()) v44.resize(v44.size() - 1);
  suite.expect(!BitseryEngine::deserializeSafe(v44, recovered), "purchase_v44_refuses_truncated_neighbor");
  auto badConfirmation = [&](auto change, const char *name) {
    auto trial = confirmed;
    change(trial.pendingAddMachinesOperations.front().plannedTopology.machines,
           trial.pendingAddMachinesProvisioningIntents.front());
    expectMalformedIntent(trial, name);
  };
  badConfirmation([](auto& p, auto&) { p.clear(); }, "purchase_v44_no_plan");
  badConfirmation([](auto&, auto& i) { i.purchaseAttempts.clear(); }, "purchase_v44_no_attempt");
  badConfirmation([](auto&, auto& i) { i.confirmedCloudIDs.front().clear(); }, "purchase_v44_empty_id");
  badConfirmation([](auto& p, auto&) { p.front().source = ClusterMachineSource::adopted; }, "purchase_v44_adopted");
  badConfirmation([](auto& p, auto&) { p.front().kind = MachineConfig::MachineKind::bareMetal; }, "purchase_v44_kind");
  badConfirmation([](auto& p, auto&) { p.front().isBrain = true; }, "purchase_v44_role");
  badConfirmation([](auto& p, auto&) { p.front().lifetime = MachineLifetime::spot; }, "purchase_v44_lifetime");
  badConfirmation([](auto& p, auto&) { p.front().cloud.schema.clear(); }, "purchase_v44_schema");
  badConfirmation([](auto& p, auto&) { p.front().cloud.providerMachineType.clear(); }, "purchase_v44_provider_type");
  badConfirmation([](auto& p, auto&) { p.front().cloud.cloudID.clear(); }, "purchase_v44_missing_id");
  badConfirmation([](auto&, auto& i) { i.instructions.front().zone.assign("other"_ctv); }, "purchase_v44_zone");
  badConfirmation([](auto&, auto& i) { i.instructions.front().region.assign("other"_ctv); }, "purchase_v44_region");
  badConfirmation([](auto& p, auto&) { auto m = p.front(); p.push_back(m); }, "purchase_v44_duplicate_plan_id");
  accepted.uuid = 77;
  auto anotherBoot = accepted;
  anotherBoot.cloud.cloudID.assign("boot-two"_ctv);
  anotherBoot.uuid = 78;
  plan.push_back(anotherBoot);
  current.confirmedCloudIDs.push_back(anotherBoot.cloud.cloudID);
  String full;
  BitseryEngine::serialize(full, confirmed);
  suite.expect(BitseryEngine::deserializeSafe(full, recovered) && recovered == confirmed,
               "purchase_v44_two_distinct_boots");
  badConfirmation([](auto& p, auto&) { p.back().uuid = p.front().uuid; }, "purchase_v44_duplicate_uuid");
  badConfirmation([](auto&, auto& i) { i.confirmedCloudIDs.back() = i.confirmedCloudIDs.front(); },
                  "purchase_v44_duplicate_receipt_id");
  auto reused = confirmed;
  auto& other = reused.pendingAddMachinesProvisioningIntents.back();
  other.purchaseAttempts = current.purchaseAttempts;
  other.purchaseAttempts.front().operationID = other.operationID;
  other.purchaseAttempts.front().requestIdentity.assign(
      "2123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
  other.confirmedCloudIDs = current.confirmedCloudIDs;
  reused.pendingAddMachinesOperations.back().plannedTopology.machines = plan;
  expectMalformedIntent(reused, "purchase_v44_duplicate_across_intents");
  auto extra = confirmed;
  extra.pendingAddMachinesProvisioningIntents.front().confirmedCloudIDs.push_back(anotherBoot.cloud.cloudID);
  suite.expect(!prodigyPendingAddMachinesProvisioningIntentsValid(extra.pendingAddMachinesOperations,
      extra.pendingAddMachinesProvisioningIntents), "purchase_v44_more_than_count");
}

static int runPersistentUpdateBundleSnapshotMeasurement(TestSuite& suite, const char *bundlePath)
{
  if (bundlePath == nullptr || bundlePath[0] == '\0')
  {
    suite.expect(false, "persistent_update_bundle_measurement_requires_runtime_bundle");
    return EXIT_FAILURE;
  }

  String bundle = {};
  Filesystem::openReadAtClose(-1, String(bundlePath), bundle);
  suite.expect(bundle.empty() == false, "persistent_update_bundle_measurement_reads_runtime_bundle");
  if (bundle.empty()) return EXIT_FAILURE;

  String expectedDigest = {};
  String failure = {};
  suite.expect(prodigyComputeSHA256Hex(bundle, expectedDigest, &failure),
               "persistent_update_bundle_measurement_hashes_runtime_bundle");
  if (expectedDigest.empty()) return EXIT_FAILURE;

  std::filesystem::create_directories(".run");
  char scratch[] = ".run/prodigy-persistent-update-bundle-XXXXXX";
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "persistent_update_bundle_measurement_private_store_created");
  if (created == nullptr) return EXIT_FAILURE;
  String dbPath = {};
  dbPath.assign(created);
  (void)cleanupPersistentStateRoots(dbPath);

  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = uint128_t(0x5017);
  snapshot.brainConfig.datacenterFragment = 1;
  snapshot.masterAuthority.runtimeState.generation = 1;
  snapshot.masterAuthority.runtimeState.updateSelf.state =
      uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos);
  snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob = bundle;
  snapshot.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 = expectedDigest;

  String serializedSnapshot = {};
  BitseryEngine::serialize(serializedSnapshot, snapshot);
  const uint64_t serializedBytes = serializedSnapshot.size();
  Vector<uint64_t> samplesUs = {};
  samplesUs.reserve(10);
  ProdigyPersistentStateStore store(dbPath);
  for (uint32_t index = 0; index < 10; ++index)
  {
    snapshot.masterAuthority.runtimeState.generation = uint64_t(index + 1);
    failure.clear();
    const auto started = std::chrono::steady_clock::now();
    const bool saved = store.saveBrainSnapshot(snapshot, &failure);
    const auto finished = std::chrono::steady_clock::now();
    suite.expect(saved, "persistent_update_bundle_measurement_saves_snapshot");
    if (saved == false) break;
    samplesUs.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(finished - started).count()));
  }

  uint64_t maximumUs = 0;
  for (uint64_t sample : samplesUs) maximumUs = std::max(maximumUs, sample);
  std::fprintf(stderr, "persistent_update_bundle_snapshot serialized_bytes=%llu bundle_bytes=%llu save_samples_us=",
               (unsigned long long)serializedBytes, (unsigned long long)bundle.size());
  for (uint64_t sample : samplesUs) std::fprintf(stderr, "%llu,", (unsigned long long)sample);
  std::fprintf(stderr, " max_us=%llu samples=%llu\n", (unsigned long long)maximumUs,
               (unsigned long long)samplesUs.size());
  std::fflush(stderr);
  suite.expect(samplesUs.size() == 10, "persistent_update_bundle_measurement_records_ten_saves");

  ProdigyPersistentBrainSnapshot loaded = {};
  failure.clear();
  const bool loadedSnapshot = store.loadBrainSnapshot(loaded, &failure);
  String loadedDigest = {};
  const bool matches = loadedSnapshot &&
                       prodigyComputeSHA256Hex(loaded.masterAuthority.runtimeState.updateSelf.bundleBlob, loadedDigest, &failure) &&
                       loadedDigest.equals(expectedDigest);
  suite.expect(matches, "persistent_update_bundle_measurement_readback_matches_digest");
  store.close();

  // On-disk footprint after ten saves and a clean close, and the cost of the
  // next open: the first load replays and reads the last snapshot.
  uint64_t apparentBytes = 0, allocatedBytes = 0, valueLogBytes = 0;
  std::error_code walkError = {};
  for (const auto& entry : std::filesystem::recursive_directory_iterator(created, walkError))
  {
    struct stat st = {};
    if (!entry.is_regular_file() || ::stat(entry.path().c_str(), &st) != 0) continue;
    apparentBytes += uint64_t(st.st_size);
    allocatedBytes += uint64_t(st.st_blocks) * 512;
    if (entry.path().extension() == ".vlog") valueLogBytes += uint64_t(st.st_size);
  }
  const auto reopenStarted = std::chrono::steady_clock::now();
  ProdigyPersistentStateStore reopened(dbPath);
  ProdigyPersistentBrainSnapshot reloaded = {};
  failure.clear();
  const bool reloadedSnapshot = reopened.loadBrainSnapshot(reloaded, &failure);
  const auto reopenFinished = std::chrono::steady_clock::now();
  suite.expect(reloadedSnapshot, "persistent_update_bundle_measurement_reopen_loads_snapshot");
  reopened.close();
  std::fprintf(stderr, "persistent_update_bundle_store apparent_bytes=%llu allocated_bytes=%llu value_log_bytes=%llu reopen_load_us=%llu\n",
               (unsigned long long)apparentBytes, (unsigned long long)allocatedBytes, (unsigned long long)valueLogBytes,
               (unsigned long long)std::chrono::duration_cast<std::chrono::microseconds>(reopenFinished - reopenStarted).count());
  std::fflush(stderr);
  suite.expect(cleanupPersistentStateRoots(dbPath), "persistent_update_bundle_measurement_private_store_cleaned");
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

#if defined(__linux__)
static std::string persistentStatePathText(const String& path)
{
  return std::string(reinterpret_cast<const char *>(path.data()), path.size());
}

static bool persistentStateChildHasODSYNCWAL(const pid_t child, const String& root)
{
  const std::string rootPath = std::filesystem::canonical(persistentStatePathText(root)).string();
  const std::string fdDirectory = "/proc/" + std::to_string(child) + "/fd";
  DIR *directory = ::opendir(fdDirectory.c_str());
  if (directory == nullptr)
  {
    return false;
  }

  bool found = false;
  for (dirent *entry = ::readdir(directory); entry != nullptr; entry = ::readdir(directory))
  {
    if (entry->d_name[0] == '.')
    {
      continue;
    }

    const std::string fdPath = fdDirectory + "/" + entry->d_name;
    char target[4096] = {};
    const ssize_t targetLength = ::readlink(fdPath.c_str(), target, sizeof(target) - 1);
    if (targetLength <= 0)
    {
      continue;
    }
    target[targetLength] = '\0';
    const std::string filePath(target, size_t(targetLength));
    if (filePath.rfind(rootPath + "/", 0) != 0 ||
        filePath.size() < 4 || filePath.compare(filePath.size() - 4, 4, ".log") != 0)
    {
      continue;
    }

    const std::string infoPath = "/proc/" + std::to_string(child) + "/fdinfo/" + entry->d_name;
    FILE *info = std::fopen(infoPath.c_str(), "r");
    if (info == nullptr)
    {
      continue;
    }
    char line[128] = {};
    unsigned long flags = 0;
    while (std::fgets(line, sizeof(line), info) != nullptr)
    {
      if (std::sscanf(line, "flags:\t%lo", &flags) == 1)
      {
        break;
      }
    }
    std::fclose(info);
    if ((flags & static_cast<unsigned long>(O_DSYNC)) != 0)
    {
      found = true;
      break;
    }
  }
  ::closedir(directory);
  return found;
}

static void testPersistentStateCrashDurability(TestSuite& suite,
                                               const ProdigyPersistentBootState& boot,
                                               const ProdigyPersistentBrainSnapshot& snapshot)
{
  std::filesystem::create_directories(".run");
  char scratch[] = ".run/prodigy-persistent-state-durability-XXXXXX";
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "persistent_state_durability_mkdtemp_created");
  if (created == nullptr)
  {
    return;
  }

  String dbPath = {};
  dbPath.assign(created);
  String secretsPath = {};
  resolveProdigyPersistentSecretsDBPath(dbPath, secretsPath);

  int ready[2] = {-1, -1};
  int release[2] = {-1, -1};
  const bool pipesReady = ::pipe(ready) == 0 && ::pipe(release) == 0;
  suite.expect(pipesReady, "persistent_state_durability_pipes_created");
  if (pipesReady == false)
  {
    if (ready[0] >= 0) ::close(ready[0]);
    if (ready[1] >= 0) ::close(ready[1]);
    (void)cleanupPersistentStateRoots(dbPath);
    return;
  }

  const pid_t child = ::fork();
  suite.expect(child >= 0, "persistent_state_durability_child_forked");
  if (child == 0)
  {
    ::close(ready[0]);
    ::close(release[1]);
    String failure = {};
    ProdigyPersistentStateStore store(dbPath);
    const char outcome = store.saveBootState(boot, &failure) &&
                                 store.saveBrainSnapshot(snapshot, &failure)
                             ? 'R'
                             : 'F';
    if (outcome == 'F') std::fprintf(stderr, "durability child save failed: %s\n", failure.c_str());
    (void)::write(ready[1], &outcome, 1);
    char hold = 0;
    (void)::read(release[0], &hold, 1);
    _exit(outcome == 'R' ? EXIT_SUCCESS : EXIT_FAILURE);
  }
  if (child < 0)
  {
    ::close(ready[0]);
    ::close(ready[1]);
    ::close(release[0]);
    ::close(release[1]);
    (void)cleanupPersistentStateRoots(dbPath);
    return;
  }

  ::close(ready[1]);
  ::close(release[0]);
  // The child answers 'R' or 'F', or exits and closes the pipe. Keep one
  // hang guard across interruptions while a loaded host finishes the saves.
  const int64_t deadlineMs = prodigyManagementSteadyMs() + 300'000;
  char outcome = 0;
  ssize_t received = 0;
  do
  {
    if (!prodigyManagementWait(ready[0], POLLIN, deadlineMs))
    {
      std::fprintf(stderr, "durability child outcome wait failed: %s\n", std::strerror(errno));
      break;
    }
    received = ::read(ready[0], &outcome, 1);
  } while (received < 0 && errno == EINTR);
  const bool saved = received == 1 && outcome == 'R';
  suite.expect(saved, "persistent_state_durability_child_saved_public_and_secret_records");
  suite.expect(saved && persistentStateChildHasODSYNCWAL(child, dbPath),
               "persistent_state_durability_public_wal_uses_odsync");
  suite.expect(saved && persistentStateChildHasODSYNCWAL(child, secretsPath),
               "persistent_state_durability_secrets_wal_uses_odsync");

  // child > 1 here: the fork failed or returned in the child above, and
  // prodigyTestKill refuses pids at or below 1 regardless.
  const bool killed = prodigyTestKill(child, SIGKILL) == 0;
  suite.expect(killed, "persistent_state_durability_child_killed_without_close");
  int status = 0;
  const bool reaped = ::waitpid(child, &status, 0) == child && WIFSIGNALED(status) &&
                      WTERMSIG(status) == SIGKILL;
  if (!reaped) std::fprintf(stderr, "durability child wait status: %d\n", status);
  suite.expect(reaped, "persistent_state_durability_child_reaped_after_sigkill");
  ::close(ready[0]);
  ::close(release[1]);

  String failure = {};
  ProdigyPersistentStateStore reopened(dbPath);
  ProdigyPersistentBootState loadedBoot = {};
  ProdigyPersistentBrainSnapshot loadedSnapshot = {};
  const bool recovered = saved && reaped && reopened.loadBootState(loadedBoot, &failure) &&
                         reopened.loadBrainSnapshot(loadedSnapshot, &failure);
  suite.expect(recovered, "persistent_state_durability_reopens_after_killed_writer");
  suite.expect(recovered && equalBootStates(boot, loadedBoot),
               "persistent_state_durability_boot_roundtrips_after_killed_writer");
  suite.expect(recovered && equalBrainSnapshots(snapshot, loadedSnapshot),
               "persistent_state_durability_snapshot_roundtrips_after_killed_writer");
  reopened.close();
  suite.expect(cleanupPersistentStateRoots(dbPath), "persistent_state_durability_cleanup");
}

static void testPersistentStateCrashDurabilityFixture(TestSuite& suite)
{
  ProdigyPersistentBootState boot = {};
  boot.bootstrapSshUser = "durability-test"_ctv;
  boot.runtimeEnvironment.providerCredentialMaterial.assign("durability-boot-secret");
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = uint128_t(0xD0A);
  snapshot.brainConfig.dnsCredential.material.assign("durability-snapshot-secret");
  snapshot.masterAuthority.runtimeState.generation = 1;
  testPersistentStateCrashDurability(suite, boot, snapshot);
}
#endif

static void testWorkerBundleTransitionPersistentBinding(TestSuite& suite)
{
  const uint64_t capable = ProdigyWorkerBundleTransitionBindingMinimumVersion;
  if (ProdigyBinaryVersion < capable) return;
  const uint128_t cluster = 0x7041, master = 0x7042, worker = 0x7043;
  const String source = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  const String target = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  PersistentStateTestBrain brain;
  brain.brainConfig.clusterUUID = cluster;
  brain.boottimens = 101;
  brain.masterAuthorityRuntimeState.generation = 41;
  brain.updateSelfWorkerExpectedBundleSHA256 = target;
  brain.updateSelfWorkerMachineUUIDs.insert(worker);
  ProdigyWorkerBundleTransitionBinding binding = {};
  binding.operationID = 0x7044;
  binding.sourceBundleSHA256 = source;
  binding.targetBundleSHA256 = target;
  binding.clusterUUID = cluster;
  binding.masterUUID = master;
  binding.masterBootNs = brain.boottimens;
  binding.authorityGeneration = brain.masterAuthorityRuntimeState.generation;
  brain.updateSelfWorkerBundleTransition = binding;

  Machine incumbent = {};
  incumbent.uuid = worker;
  incumbent.isThisMachine = false;
  incumbent.neuron.machine = &incumbent;
  incumbent.inBinaryUpdate = true;
  brain.updateSelfWorkerStagedMachineUUIDs.insert(worker);
  brain.updateSelfWorkerTransitionIssuedMachineUUIDs.insert(worker);
  brain.noteWorkerRegistration(&incumbent.neuron, source);
  suite.expect(brain.updateSelfWorkerTransitionIssuedMachineUUIDs.contains(worker) &&
                   brain.updateSelfWorkerStagedMachineUUIDs.contains(worker) &&
                   !brain.updateSelfWorkerRebootedMachineUUIDs.contains(worker) &&
                   !brain.updateSelfWorkerStateUploadedMachineUUIDs.contains(worker) &&
                   brain.workerBundleUpgradeTransitionPending(&incumbent) && incumbent.inBinaryUpdate,
               "worker_source_registration_holds_issued_binding_without_target_credit");

  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = cluster;
  brain.capturePersistentMasterAuthorityPackage(snapshot.masterAuthority);
  String encoded = {};
  ProdigyMasterAuthorityRuntimeState decoded = {};
  BitseryEngine::serialize(encoded, snapshot.masterAuthority.runtimeState);
  suite.expect(prodigyWorkerBundleTransitionBindingValid(binding) &&
                   BitseryEngine::deserializeSafe(encoded, decoded) &&
                   decoded.updateSelf.workerBundleTransition == binding,
               "worker_transition_persistent_binding_roundtrips_v26");

  auto invalid = snapshot.masterAuthority.runtimeState;
  invalid.updateSelf.workerBundleTransition.authorityGeneration = invalid.generation + 1;
  BitseryEngine::serialize(encoded, invalid);
  suite.expect(!BitseryEngine::deserializeSafe(encoded, decoded),
               "worker_transition_persistent_binding_rejects_future_authority");

  auto committed = snapshot.masterAuthority.runtimeState;
  committed.updateSelf.localMachineUUID = master;
  committed.updateSelf.bootstrapCheckpointSHA256 = source;
  committed.updateSelf.workerRebootedMachineUUIDs.push_back(worker);
  committed.updateSelf.workerRetirementAuthorizedMachineUUIDs.push_back(worker);
  BitseryEngine::serialize(encoded, committed);
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                   decoded.updateSelf.bootstrapCheckpointSHA256 == source &&
                   decoded.updateSelf.workerRetirementAuthorizedMachineUUIDs == Vector<uint128_t>{worker},
               "worker_transition_persists_checkpoint_and_retirement_authority");
  committed.updateSelf.workerRetirementAuthorizedMachineUUIDs.front() = worker + 1;
  BitseryEngine::serialize(encoded, committed);
  suite.expect(!BitseryEngine::deserializeSafe(encoded, decoded),
               "worker_transition_rejects_retirement_authority_outside_issued_cohort");
  BitseryEngine::serialize(encoded, snapshot.masterAuthority.runtimeState);
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                   decoded.updateSelf.bootstrapCheckpointSHA256.empty() &&
                   decoded.updateSelf.workerRetirementAuthorizedMachineUUIDs.empty(),
               "worker_transition_older_codec_has_no_checkpoint_or_retirement_authority");

  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-worker-bundle-transition-XXXXXX");
  char *scratch = scratchTemplate.data();
  char *temp = mkdtemp(scratch);
  suite.expect(temp != nullptr, "worker_transition_persistent_binding_private_store");
  if (temp != nullptr)
  {
    String path = {};
    path.assign(temp);
    String failure = {};
    ProdigyPersistentStateStore store(path);
    const bool saved = store.saveBrainSnapshot(snapshot, &failure);
    store.close();
    ProdigyPersistentStateStore reopened(path);
    ProdigyPersistentBrainSnapshot restored = {};
    const bool loaded = reopened.loadBrainSnapshot(restored, &failure);
    suite.expect(saved && loaded &&
                     restored.masterAuthority.runtimeState.updateSelf.workerBundleTransition == binding,
                 "worker_transition_persistent_binding_survives_store_reopen");
    reopened.close();
    suite.expect(cleanupPersistentStateRoots(path), "worker_transition_persistent_binding_store_cleanup");
  }
}

static uint64_t masterAuthorityRecordVersion(const String& bytes)
{
  // [versionMarker:8][version:8][generation:8]...; unversioned records
  // start directly with the generation.
  if (bytes.size() < 16) return 0;
  uint64_t version = 0;
  std::memcpy(&version, bytes.data() + 8, sizeof(version));
  return version;
}

// Item 3 persistence: the stateless autoscale state is the v32 tail of the
// master-authority record, after the v31 in-place update tail. Absent state
// emits the v31 bytes (or v30 when no in-place update is in flight); a v32
// record whose autoscale tail is empty or not canonical fails closed.
static void testStatelessAutoscaleRuntimeStateCodec(TestSuite& suite)
{
  ProdigyStatelessAutoscaleState first = {};
  first.deploymentID = 0x7a5c000000000001ULL;
  first.applicationID = 0x7a5c;
  first.targetBase = 4;
  first.targetSurge = 2;
  first.observationStartMs = 1'000'000;
  first.downscaleSinceMs = 1'003'600;
  first.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000'000, 3});
  first.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'003'600, 2});
  ProdigyStatelessAutoscaleState second = {};
  second.deploymentID = 0x7a5d000000000001ULL;
  second.applicationID = 0x7a5d;
  second.targetBase = 1;

  ProdigyMasterAuthorityRuntimeState withTail = {};
  withTail.generation = 41;
  withTail.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  withTail.statelessAutoscaleStates.push_back(first);
  withTail.statelessAutoscaleStates.push_back(second);
  String tailBytes = {};
  BitseryEngine::serialize(tailBytes, withTail);
  ProdigyMasterAuthorityRuntimeState tailDecoded = {};
  suite.expect(masterAuthorityRecordVersion(tailBytes) == 32 &&
                   BitseryEngine::deserializeSafe(tailBytes, tailDecoded) && tailDecoded == withTail &&
                   tailDecoded.statelessAutoscaleStates.size() == 2 &&
                   tailDecoded.statelessAutoscaleStates[0].surgeSamples.size() == 2 &&
                   tailDecoded.statelessAutoscaleStates[0].downscaleSinceMs == 1'003'600,
               "stateless_autoscale_state_roundtrips_as_v32_tail");

  ProdigyMasterAuthorityRuntimeState onlyTail = {};
  onlyTail.generation = 42;
  onlyTail.statelessAutoscaleStates.push_back(second);
  String onlyTailBytes = {};
  BitseryEngine::serialize(onlyTailBytes, onlyTail);
  ProdigyMasterAuthorityRuntimeState onlyTailDecoded = {};
  suite.expect(masterAuthorityRecordVersion(onlyTailBytes) == 32 &&
                   BitseryEngine::deserializeSafe(onlyTailBytes, onlyTailDecoded) && onlyTailDecoded == onlyTail,
               "stateless_autoscale_state_alone_selects_v32");

  ProdigyMasterAuthorityRuntimeState withoutTail = withTail;
  withoutTail.statelessAutoscaleStates.clear();
  String v30Bytes = {};
  BitseryEngine::serialize(v30Bytes, withoutTail);
  ProdigyMasterAuthorityRuntimeState v30Decoded = {};
  // v32 is cumulative: the v30 bytes, the (empty) v31 in-place tail's zero
  // count, then the autoscale tail.
  suite.expect(masterAuthorityRecordVersion(v30Bytes) == 30 &&
                   tailBytes.size() > v30Bytes.size() + 1 &&
                   std::memcmp(tailBytes.data() + 16, v30Bytes.data() + 16, v30Bytes.size() - 16) == 0 &&
                   uint8_t(tailBytes[v30Bytes.size()]) == 0 &&
                   BitseryEngine::deserializeSafe(v30Bytes, v30Decoded) && v30Decoded == withoutTail &&
                   v30Decoded.statelessAutoscaleStates.empty(),
               "stateless_autoscale_absent_without_in_place_update_emits_the_v30_bytes");

  // With an in-place update in flight, absent autoscale state emits exactly
  // the v31 bytes, and adding it appends the v32 tail after them.
  ProdigyStatefulInPlaceUpdateOperation inPlace = {};
  inPlace.successorDeploymentID = 0x3202;
  inPlace.predecessorDeploymentID = 0x3201;
  inPlace.containerUUID = 0x32A1;
  inPlace.machineUUID = 0x32B1;
  inPlace.issuedAtMs = 32'000;
  ProdigyMasterAuthorityRuntimeState inPlaceOnly = withoutTail;
  prodigyUpsertStatefulInPlaceUpdateOperation(inPlaceOnly.statefulInPlaceUpdates, inPlace);
  ProdigyMasterAuthorityRuntimeState inPlaceAndAutoscale = withTail;
  prodigyUpsertStatefulInPlaceUpdateOperation(inPlaceAndAutoscale.statefulInPlaceUpdates, inPlace);
  String v31Bytes = {};
  String v32Bytes = {};
  BitseryEngine::serialize(v31Bytes, inPlaceOnly);
  BitseryEngine::serialize(v32Bytes, inPlaceAndAutoscale);
  ProdigyMasterAuthorityRuntimeState v31Decoded = {};
  ProdigyMasterAuthorityRuntimeState v32Decoded = {};
  suite.expect(masterAuthorityRecordVersion(v31Bytes) == 31 && masterAuthorityRecordVersion(v32Bytes) == 32 &&
                   v32Bytes.size() > v31Bytes.size() &&
                   std::memcmp(v32Bytes.data() + 16, v31Bytes.data() + 16, v31Bytes.size() - 16) == 0 &&
                   BitseryEngine::deserializeSafe(v31Bytes, v31Decoded) && v31Decoded == inPlaceOnly &&
                   v31Decoded.statelessAutoscaleStates.empty() &&
                   BitseryEngine::deserializeSafe(v32Bytes, v32Decoded) && v32Decoded == inPlaceAndAutoscale &&
                   v32Decoded.statefulInPlaceUpdates.size() == 1,
               "stateless_autoscale_absent_emits_the_v31_bytes");

  // A v32 record carrying an empty autoscale tail: replace the single entry
  // with a zero count.
  String emptyTail = {};
  {
    constexpr uint32_t encodedEntryBytes = 8 + 2 + 4 + 4 + 8 + 8 + 1; // second has no samples
    emptyTail.assign(onlyTailBytes.data(), onlyTailBytes.size() - encodedEntryBytes - 1);
    uint8_t zero = 0;
    emptyTail.append(&zero, 1);
  }
  ProdigyMasterAuthorityRuntimeState emptyDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(emptyTail, emptyDecoded) == false,
               "stateless_autoscale_v32_rejects_an_empty_tail");

  ProdigyMasterAuthorityRuntimeState unsorted = onlyTail;
  unsorted.statelessAutoscaleStates.clear();
  unsorted.statelessAutoscaleStates.push_back(second);
  unsorted.statelessAutoscaleStates.push_back(first);
  String unsortedBytes = {};
  BitseryEngine::serialize(unsortedBytes, unsorted);
  ProdigyMasterAuthorityRuntimeState unsortedDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(unsortedBytes, unsortedDecoded) == false,
               "stateless_autoscale_v32_rejects_unsorted_states");

  ProdigyMasterAuthorityRuntimeState unorderedSamples = onlyTail;
  unorderedSamples.statelessAutoscaleStates[0].surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {2'000, 1});
  unorderedSamples.statelessAutoscaleStates[0].surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000, 1});
  String unorderedBytes = {};
  BitseryEngine::serialize(unorderedBytes, unorderedSamples);
  ProdigyMasterAuthorityRuntimeState unorderedDecoded = {};
  suite.expect(BitseryEngine::deserializeSafe(unorderedBytes, unorderedDecoded) == false,
               "stateless_autoscale_v32_rejects_unordered_samples");
}

// A later release retains the first conditional assignment after its
// temporary triple has retired. Each budget operation still names its own
// result, even when UUID order is the reverse of commit order.
static void testCombinedAuthorityTails(TestSuite& suite)
{
  ProdigyMasterAuthorityRuntimeState state = {};
  state.generation = 50;
  state.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  auto& reservation = state.deploymentVersionReservations.emplace_back();
  reservation.applicationID = 0x36a2;
  reservation.highWaterVersionID = 2;
  for (unsigned i = 0; i < 64; ++i)
  {
    reservation.artifactSHA256.append('a');
    reservation.planSHA256.append('b');
  }
  reservation.conditionalGenesisEligible = true;
  reservation.initialConditionalDeploymentID = (uint64_t(reservation.applicationID) << 48) | 1;
  reservation.initialConditionalOperationID = 91;

  auto& resize = state.resizeAdoptions.emplace_back();
  resize.containerUUID = 0x41a1;
  resize.deploymentID = (uint64_t(reservation.applicationID) << 48) | reservation.highWaterVersionID;
  resize.deltaID = 7;
  resize.cores = 5;
  resize.memoryMB = 2048;
  resize.storageMB = 4096;
  state.nextResizeDeltaID = 8;

  auto& schema = state.machineSchemas.emplace_back();
  schema.schema.assign("small"_ctv);
  schema.budget = 10;
  DeltaMachineBudget first = {}, second = {};
  first.schema.assign(schema.schema);
  first.operationID.assign("123e4567-e89b-42d3-a456-426614174002"_ctv);
  first.delta = 3;
  second.schema.assign(schema.schema);
  second.operationID.assign("123e4567-e89b-42d3-a456-426614174001"_ctv);
  second.delta = -2;
  auto apply = [&](const DeltaMachineBudget& change) {
    uint32_t budget = 0;
    return prodigyDeltaManagedMachineBudget(state.machineSchemas, change.schema, change.delta, &budget) &&
        prodigyInsertMachineBudgetReceipt(state.machineBudgetReceipts, change, budget, ++state.generation);
  };
  String bytes = {};
  ProdigyMasterAuthorityRuntimeState decoded = {};
  const bool roundTrip = apply(first) && apply(second) && BitseryEngine::serialize(bytes, state) &&
      masterAuthorityRecordVersion(bytes) == 47 && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == state;
  suite.expect(roundTrip && decoded.nextResizeDeltaID == 8 && decoded.resizeAdoptions.size() == 1 &&
                   decoded.resizeAdoptions.front() == resize && decoded.statefulServingAuthorities.empty() &&
                   decoded.deploymentVersionReservations.size() == 1 &&
                   decoded.deploymentVersionReservations.front().initialConditionalOperationID == 91 &&
                   decoded.deploymentVersionReservations.front().initialConditionalDeploymentID == ((uint64_t(0x36a2) << 48) | 1) &&
                   prodigyInitialConditionalCohortsValid(decoded, {}),
               "authority_v47_keeps_v45_resize_and_retired_initial_assignment");
  const auto *prior = prodigyFindMachineBudgetReceipt(decoded.machineBudgetReceipts, first.operationID);
  const auto *latest = prodigyFindMachineBudgetReceipt(decoded.machineBudgetReceipts, second.operationID);
  suite.expect(roundTrip && decoded.generation == 52 && decoded.machineSchemas.size() == 1 &&
                   decoded.machineSchemas.front().budget == 11 &&
                   decoded.machineBudgetReceipts.size() == 2 && latest == &decoded.machineBudgetReceipts.front() &&
                   prior && prodigyMachineBudgetReceiptMatches(*prior, first) && prior->budget == 13 && prior->generation == 51 &&
                   prodigyMachineBudgetReceiptMatches(*latest, second) && latest->budget == 11 && latest->generation == 52,
               "authority_v47_keeps_both_v46_budget_results_in_uuid_order");
}

// The deployment version high-water marks are the v36 tail. v36 is cumulative
// through v35: the v34 bytes, the v35 single-holder records (one zero count
// byte when there are none), then the reservations. A writer emits v36 only
// when a reservation exists, otherwise the earlier selection. A v36 record
// whose tail is empty or not canonical fails closed.
static void testDeploymentVersionReservationRuntimeStateCodec(TestSuite& suite)
{
  auto digest = [](char fill) {
    String value = {};
    for (uint32_t index = 0; index < 64; ++index) value.append(fill);
    return value;
  };
  ProdigyDeploymentVersionReservation first = {};
  first.applicationID = 0x36a1;
  first.highWaterVersionID = 7;
  first.artifactSHA256 = digest('a');
  first.planSHA256 = digest('b');
  ProdigyDeploymentVersionReservation second = {};
  second.applicationID = 0x36a2;
  second.highWaterVersionID = 1;
  second.artifactSHA256 = digest('c');
  second.planSHA256 = digest('d');
  constexpr uint32_t encodedReservationBytes = 2 + 8 + (1 + 64) + (1 + 64);
  constexpr uint32_t emptySingleHolderSlotBytes = 1;

  // A real v34 record: non-empty autoscale (v32), retirement (v33) and
  // rollout coordinator (v34) state.
  ProdigyStatelessAutoscaleState autoscale = {};
  autoscale.deploymentID = 0x7a5d000000000001ULL;
  autoscale.applicationID = 0x7a5d;
  autoscale.targetBase = 4;
  autoscale.targetSurge = 2;
  autoscale.observationStartMs = 1'000'000;
  autoscale.surgeSamples.push_back(ProdigyStatelessAutoscaleSurgeSample {1'000'000, 3});
  ProdigyStatefulMemberRetirement retirement = {};
  retirement.sequence = 4;
  retirement.recordedGeneration = 3;
  retirement.applicationID = 0x2BCD;
  retirement.deploymentID = (uint64_t(0x2BCD) << 48) | 2;
  retirement.containerUUID = 0x31A1;
  retirement.address = uint128_t(0xFD00) << 112;
  retirement.shardGroup = 1;
  retirement.replacementContainerUUID = 0x31A2;
  retirement.replacementAddress = (uint128_t(0xFD00) << 112) | 2;
  retirement.acknowledgedBy = {uint128_t(0x31B1), uint128_t(0x31B2)};

  ProdigyUpgradeRolloutCoordinatorRecord coordinator = {};
  coordinator.operationID = (uint128_t(0x5e1a) << 64) | 0x10e0;
  coordinator.sourceBundleSHA256 = digest('1');
  coordinator.targetBundleSHA256 = digest('2');
  coordinator.coordinatorUUID = 0x34C0;
  coordinator.coordinatorBootNs = 1'796'792'628'043'114'932LL;
  coordinator.phase = uint8_t(ProdigyUpgradeRolloutCoordinatorPhase::followers);
  coordinator.followerBrainUUIDs = {uint128_t(0x34A1), uint128_t(0x34A2)};
  coordinator.readyFollowerBrainUUIDs = {uint128_t(0x34A1)};
  coordinator.workerMachineUUIDs = {uint128_t(0x34B1), uint128_t(0x34B2)};
  coordinator.workerStateUploadedMachineUUIDs = {uint128_t(0x34B1)};

  auto encode = [](ProdigyMasterAuthorityRuntimeState state) {
    String bytes = {};
    BitseryEngine::serialize(bytes, state);
    return bytes;
  };
  auto decodes = [](const String& bytes, const ProdigyMasterAuthorityRuntimeState *expected = nullptr) {
    ProdigyMasterAuthorityRuntimeState decoded = {};
    return BitseryEngine::deserializeSafe(bytes, decoded) && (expected == nullptr || decoded == *expected);
  };
  auto withVersion = [](const String& bytes, uint64_t version) {
    String patched = {};
    patched.assign(bytes.data(), bytes.size());
    std::memcpy(patched.data() + 8, &version, sizeof(version));
    return patched;
  };

  // Over v34: the v34 bytes, one zero single-holder count byte, then the tail.
  ProdigyMasterAuthorityRuntimeState v33State = {};
  v33State.generation = 360;
  v33State.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  v33State.statelessAutoscaleStates.push_back(autoscale);
  v33State.nextStatefulMemberRetirementSequence = 5;
  v33State.statefulMemberRetirements.push_back(retirement);
  ProdigyMasterAuthorityRuntimeState v34State = v33State;
  v34State.upgradeRolloutCoordinator = coordinator;
  ProdigyMasterAuthorityRuntimeState v36State = v34State;
  v36State.deploymentVersionReservations.push_back(first);
  v36State.deploymentVersionReservations.push_back(second);
  const String v33Bytes = encode(v33State);
  const String v34Bytes = encode(v34State);
  const String v36Bytes = encode(v36State);
  String expectedTail = {};
  {
    uint8_t count = 2;
    expectedTail.append(&count, 1);
    for (ProdigyDeploymentVersionReservation reservation : v36State.deploymentVersionReservations)
    {
      String entry = {};
      BitseryEngine::serialize(entry, reservation);
      expectedTail.append(entry);
    }
  }
  suite.expect(masterAuthorityRecordVersion(v33Bytes) == 33 && masterAuthorityRecordVersion(v34Bytes) == 34 &&
                   masterAuthorityRecordVersion(v36Bytes) == 36 &&
                   v36Bytes.size() == v34Bytes.size() + emptySingleHolderSlotBytes + 1 + 2 * encodedReservationBytes &&
                   std::memcmp(v36Bytes.data(), v34Bytes.data(), 8) == 0 &&
                   std::memcmp(v36Bytes.data() + 16, v34Bytes.data() + 16, v34Bytes.size() - 16) == 0 &&
                   uint8_t(v36Bytes[v34Bytes.size()]) == 0 &&
                   expectedTail.size() == 1 + 2 * encodedReservationBytes &&
                   std::memcmp(v36Bytes.data() + v34Bytes.size() + emptySingleHolderSlotBytes, expectedTail.data(), expectedTail.size()) == 0 &&
                   decodes(v36Bytes, &v36State) && decodes(v34Bytes, &v34State),
               "deployment_version_v36_is_the_v34_bytes_an_empty_single_holder_slot_and_the_tail");

  // The original v36 entries keep their bytes. v47 appends a positional
  // tag per application after the cumulative v46 budget receipts.
  auto unbound = v36State;
  unbound.deploymentVersionReservations[1].conditionalGenesisEligible = true;
  const auto unboundBytes = encode(unbound);
  auto materialized = unbound;
  auto& bound = materialized.deploymentVersionReservations[1];
  bound.initialConditionalDeploymentID = (uint64_t(second.applicationID) << 48) | 1;
  bound.initialConditionalOperationID = 91;
  const auto boundBytes = encode(materialized);
  suite.expect(masterAuthorityRecordVersion(unboundBytes) == 47 && masterAuthorityRecordVersion(boundBytes) == 47 &&
                   decodes(unboundBytes, &unbound) && decodes(boundBytes, &materialized) &&
                   boundBytes.size() == unboundBytes.size() + 16 &&
                   uint8_t(unboundBytes[unboundBytes.size() - 2]) == 0 && uint8_t(unboundBytes[unboundBytes.size() - 1]) == 1 &&
                   uint8_t(boundBytes[boundBytes.size() - 17]) == 2,
               "conditional_v47_mixed_legacy_eligible_and_bound_without_budget");
  auto advanced = materialized;
  auto& latest = advanced.deploymentVersionReservations[1];
  latest.highWaterVersionID = 2;
  latest.planSHA256 = digest('e');
  auto preserved = [](const auto& prior, const auto& next) {
    return prodigyDeploymentVersionReservationsPreserved(prior.deploymentVersionReservations, next.deploymentVersionReservations);
  };
  suite.expect(preserved(unbound, materialized) && preserved(materialized, advanced) && preserved(unbound, advanced) &&
                   !preserved(advanced, materialized) && !preserved(materialized, unbound) &&
                   !preserved(v36State, unbound) && !preserved(unbound, v36State) && !preserved(advanced, v34State),
               "conditional_preserves_first_binding_across_version_changes_only");
  auto altered = advanced;
  ++altered.deploymentVersionReservations[1].initialConditionalOperationID;
  auto stale = unbound;
  stale.deploymentVersionReservations[1].highWaterVersionID = 2;
  suite.expect(!preserved(materialized, altered) && !preserved(stale, advanced),
               "conditional_no_rebinding_or_late_first_assignment");
  auto invalidWitness = [&](uint64_t deploymentID, uint64_t operationID) {
    auto row = bound;
    row.initialConditionalDeploymentID = deploymentID;
    row.initialConditionalOperationID = operationID;
    return !prodigyDeploymentVersionReservationValid(row);
  };
  suite.expect(invalidWitness(0, 91) && invalidWitness(bound.initialConditionalDeploymentID, 0) &&
                   invalidWitness(bound.initialConditionalDeploymentID + 1, 91) &&
                   invalidWitness((uint64_t(first.applicationID) << 48) | 1, 91),
               "conditional_first_assignment_requires_matching_app_version_one_and_operation");
  if (unboundBytes.size() < 18 || boundBytes.size() < 33) return;
  String noWitness = {};
  noWitness.assign(unboundBytes.data(), unboundBytes.size() - 2);
  suite.expect(!decodes(withVersion(noWitness, 46)), "conditional_v46_without_budget_still_rejected");
  auto tagRejected = [&](uint8_t tag) {
    String bytes = {};
    bytes.assign(unboundBytes.data(), unboundBytes.size() - 1);
    bytes.append(&tag, 1);
    return !decodes(bytes);
  };
  suite.expect(tagRejected(0) && tagRejected(2) && tagRejected(3) && !decodes(withVersion(boundBytes, 46)),
               "conditional_rejects_empty_truncated_unknown_or_downgraded_tail");
  auto budget = v36State;
  auto& receipt = budget.machineBudgetReceipts.emplace_back();
  receipt.operationID.assign("123e4567-e89b-42d3-a456-426614174002"_ctv);
  receipt.schema.assign("small"_ctv);
  receipt.generation = 1;
  receipt.budget = 3;
  receipt.delta = 1;
  const auto budgetBytes = encode(budget);
  budget.deploymentVersionReservations = advanced.deploymentVersionReservations;
  auto legacyBudget = budget;
  legacyBudget.deploymentVersionReservations[1].conditionalGenesisEligible = false;
  legacyBudget.deploymentVersionReservations[1].initialConditionalDeploymentID = 0;
  legacyBudget.deploymentVersionReservations[1].initialConditionalOperationID = 0;
  const auto priorBytes = encode(legacyBudget);
  const auto combinedBytes = encode(budget);
  suite.expect(masterAuthorityRecordVersion(budgetBytes) == 46 && masterAuthorityRecordVersion(combinedBytes) == 47 &&
                   combinedBytes.size() == priorBytes.size() + 18 &&
                   std::memcmp(combinedBytes.data() + 16, priorBytes.data() + 16, priorBytes.size() - 16) == 0 &&
                   decodes(combinedBytes, &budget) && !decodes(withVersion(budgetBytes, 47)),
               "conditional_v47_extends_v46_budget_tail_exactly");
  ProdigyMasterAuthorityRuntimeState reused = materialized;
  suite.expect(BitseryEngine::deserializeSafe(v36Bytes, reused) && reused == v36State && encode(reused).equals(v36Bytes),
               "conditional_legacy_decode_clears_reused_witness");

  // Validate only the join between reservations and serving payloads here.
  // The serving validator separately owns topology and member digests.
  auto paired = advanced;
  auto& initial = paired.statefulServingAuthorities.emplace_back();
  initial.initialCohortV1 = true;
  initial.applicationID = second.applicationID;
  initial.deploymentID = bound.initialConditionalDeploymentID;
  initial.operationID = bound.initialConditionalOperationID;
  Vector<BrainReplicatedContainerRuntimeState> members;
  for (uint8_t slot = 1; slot <= 3; ++slot)
  {
    auto& plan = members.emplace_back().plan;
    plan.config.applicationID = second.applicationID;
    plan.config.versionID = 1;
    plan.statefulTopology.conditionalSlot = slot;
    plan.statefulTopology.conditionalSlotRevision = 11;
  }
  suite.expect(prodigyInitialConditionalCohortsValid(paired, members), "conditional_exact_initial_cohort_witness");
  ++initial.operationID;
  suite.expect(!prodigyInitialConditionalCohortsValid(paired, members), "conditional_rejects_different_operation");
  --initial.operationID;
  paired.deploymentVersionReservations = unbound.deploymentVersionReservations;
  suite.expect(!prodigyInitialConditionalCohortsValid(paired, members), "conditional_rejects_unbound_initial_cohort");
  paired.deploymentVersionReservations = v36State.deploymentVersionReservations;
  suite.expect(!prodigyInitialConditionalCohortsValid(paired, members), "conditional_rejects_legacy_slot_retrofit");
  for (auto& member : members) member.plan.statefulTopology = {};
  suite.expect(prodigyInitialConditionalCohortsValid(paired, members), "conditional_ordinary_cohort_unchanged");
  paired.deploymentVersionReservations = advanced.deploymentVersionReservations;
  suite.expect(!prodigyInitialConditionalCohortsValid(paired, members) &&
                   prodigyInitialConditionalCohortsValid(advanced, {}),
               "conditional_no_slot_downgrade_and_witness_outlives_temporary_authority");

  // Clearing the marks gives the exact v34 bytes back.
  ProdigyMasterAuthorityRuntimeState cleared = {};
  suite.expect(BitseryEngine::deserializeSafe(v36Bytes, cleared) && cleared.statefulMemberRetirements.size() == 1 &&
                   cleared.statelessAutoscaleStates.size() == 1 && cleared.upgradeRolloutCoordinator == coordinator &&
                   [&] { cleared.deploymentVersionReservations.clear(); return encode(cleared).equals(v34Bytes); }(),
               "deployment_version_cleared_marks_give_the_exact_v34_bytes");

  // v34 and v36 keep the bytes of the five retired database slots: the
  // materialized recovery operations and retries (one empty notice container
  // apart), then the retained re-arm proofs, local topology handoffs and
  // native sibling replay markers side by side. The writer emits each one as
  // an empty count, and a reader refuses a live one with its operator reason.
  // Both records carry them at the same offsets, since v36 only appends to
  // the v34 bytes. Setting a zero byte to one elsewhere can shift the parse
  // onto a slot, so the scan matches the slots by their layout, and any other
  // refusal must name one of the same three retired reasons or the retired
  // Mothership tunnel-provider desired state, whose live bytes also refuse.
  auto retiredRefusals = [](const String& bytes) {
    Vector<std::pair<uint32_t, const char *>> found = {};
    for (uint32_t offset = 16; offset < bytes.size(); ++offset)
    {
      if (bytes[offset] != 0) continue;
      String patched = {};
      patched.assign(bytes.data(), bytes.size());
      patched.data()[offset] = 1;
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      ProdigyMasterAuthorityRuntimeState rejected = {};
      if (!BitseryEngine::deserializeSafe(patched, rejected) && prodigyMasterAuthorityRuntimeStateRetiredStateFailure)
        found.push_back({offset, prodigyMasterAuthorityRuntimeStateRetiredStateFailure});
    }
    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    return found;
  };
  const auto v34Refusals = retiredRefusals(v34Bytes);
  const auto v36Refusals = retiredRefusals(v36Bytes);
  const char *const recovery = prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure;
  const char *const rearm = prodigyMasterAuthorityRuntimeStateRetiredRetainedRearmFailure;
  const char *const topology = prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure;
  const char *const tunnelProvider = prodigyMasterAuthorityRuntimeStateRetiredTunnelProviderFailure;
  auto refusedAs = [&](uint32_t offset, const char *reason) {
    for (const auto& refusal : v36Refusals)
      if (refusal.first == offset) return refusal.second == reason;
    return false;
  };
  bool onlyRetiredReasons = v34Refusals.size() == v36Refusals.size();
  for (uint32_t index = 0; onlyRetiredReasons && index < v36Refusals.size(); ++index)
  {
    const auto& refusal = v36Refusals[index];
    onlyRetiredReasons = refusal == v34Refusals[index] &&
        (refusal.second == recovery || refusal.second == rearm || refusal.second == topology ||
         refusal.second == tunnelProvider);
  }
  bool recoveryPair = false, rearmTriple = false;
  for (const auto& refusal : v36Refusals)
  {
    recoveryPair = recoveryPair || (refusal.second == recovery && refusedAs(refusal.first + 2, recovery));
    rearmTriple = rearmTriple ||
        (refusal.second == rearm && refusedAs(refusal.first + 1, topology) && refusedAs(refusal.first + 2, topology));
  }
  const bool retiredSlotsEmptyAndAligned = onlyRetiredReasons && recoveryPair && rearmTriple;
  ProdigyMasterAuthorityRuntimeState v36Decoded = {};
  suite.expect(retiredSlotsEmptyAndAligned && BitseryEngine::deserializeSafe(v36Bytes, v36Decoded) &&
                   v36Decoded == v36State && encode(v36Decoded).equals(v36Bytes),
               "deployment_version_v36_roundtrips_with_every_retired_slot_empty");

  // Over v30: the v30 bytes, the empty v31 and v32 slots, the empty v33
  // retirement tail (next sequence 1, no records), the empty v34 coordinator
  // record, the empty v35 single-holder records, then the tail.
  ProdigyMasterAuthorityRuntimeState v30State = {};
  v30State.generation = 361;
  v30State.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  ProdigyMasterAuthorityRuntimeState reservationOnly = v30State;
  reservationOnly.deploymentVersionReservations.push_back(first);
  const String v30Bytes = encode(v30State);
  const String reservationOnlyBytes = encode(reservationOnly);
  String expectedEarlierSlots = {};
  {
    const uint8_t beforeCoordinator[11] = {0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
    expectedEarlierSlots.append(beforeCoordinator, sizeof(beforeCoordinator));
    ProdigyUpgradeRolloutCoordinatorRecord none = {};
    String noneBytes = {};
    BitseryEngine::serialize(noneBytes, none);
    expectedEarlierSlots.append(noneBytes);
    uint8_t noSingleHolders = 0;
    expectedEarlierSlots.append(&noSingleHolders, 1);
  }
  const uint32_t earlierEmptySlotBytes = expectedEarlierSlots.size();
  suite.expect(masterAuthorityRecordVersion(v30Bytes) == 30 && masterAuthorityRecordVersion(reservationOnlyBytes) == 36 &&
                   reservationOnlyBytes.size() == v30Bytes.size() + earlierEmptySlotBytes + 1 + encodedReservationBytes &&
                   std::memcmp(reservationOnlyBytes.data() + v30Bytes.size(), expectedEarlierSlots.data(), earlierEmptySlotBytes) == 0 &&
                   std::memcmp(reservationOnlyBytes.data() + 16, v30Bytes.data() + 16, v30Bytes.size() - 16) == 0 &&
                   decodes(reservationOnlyBytes, &reservationOnly),
               "deployment_version_v36_over_v30_carries_every_earlier_slot_empty");

  // A reservation-free record keeps main's selection.
  ProdigyMasterAuthorityRuntimeState plain = {};
  plain.generation = 362;
  ProdigyMasterAuthorityRuntimeState v32State = v30State;
  v32State.statelessAutoscaleStates.push_back(autoscale);
  suite.expect(masterAuthorityRecordVersion(encode(plain)) < 30 && masterAuthorityRecordVersion(v30Bytes) == 30 &&
                   masterAuthorityRecordVersion(encode(v32State)) == 32 && masterAuthorityRecordVersion(v33Bytes) == 33 &&
                   masterAuthorityRecordVersion(v34Bytes) == 34,
               "deployment_version_absent_keeps_the_lowest_sufficient_version");

  // A v36 record relabelled v35 carries an empty single-holder tail and
  // trailing bytes, and v34 bytes relabelled v35 lack the tail: both fail
  // closed, as do a future version and a v36 record relabelled v34.
  const bool relabelledV35Refused = !decodes(withVersion(v36Bytes, 35)) && !decodes(withVersion(v34Bytes, 35));
  suite.expect(relabelledV35Refused && !decodes(withVersion(v36Bytes, 40)) && !decodes(withVersion(v36Bytes, 39)) &&
                   !decodes(withVersion(v36Bytes, 34)),
               "deployment_version_relabelled_and_future_versions_fail_closed");

  // v36 carries the v35 single-holder records at the v35 slot: the v34 bytes,
  // the records, then the reservations.
  ProdigyMasterAuthorityRuntimeState heldV36 = v36State;
  ProdigySingleHolderRecord holder = {};
  holder.service = MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(0x36a3, 1), 0);
  holder.generation = 4;
  holder.holderUUID = uint128_t(0x36A3);
  prodigyUpsertSingleHolderRecord(heldV36.singleHolders, holder);
  const String heldV36Bytes = encode(heldV36);
  constexpr uint32_t encodedHolderBytes = 8 + 8 + 16;
  String expectedHolderSlot = {};
  {
    uint8_t count = 1;
    expectedHolderSlot.append(&count, 1);
    expectedHolderSlot.append(reinterpret_cast<const uint8_t *>(&holder.service), sizeof(holder.service));
    expectedHolderSlot.append(reinterpret_cast<const uint8_t *>(&holder.generation), sizeof(holder.generation));
    expectedHolderSlot.append(reinterpret_cast<const uint8_t *>(&holder.holderUUID), sizeof(holder.holderUUID));
  }
  suite.expect(masterAuthorityRecordVersion(heldV36Bytes) == 36 &&
                   heldV36Bytes.size() == v36Bytes.size() + encodedHolderBytes &&
                   std::memcmp(heldV36Bytes.data() + v34Bytes.size(), expectedHolderSlot.data(), expectedHolderSlot.size()) == 0 &&
                   decodes(heldV36Bytes, &heldV36),
               "deployment_version_v36_carries_the_v35_single_holder_records");

  // Reconstruct the actual two branch-specific v37 records over the same
  // v36 prefix. Each writer appended just its own field.
  ProdigyMasterAuthorityRuntimeState combined = heldV36;
  combined.mothershipManagementEndpoint = managementEndpointFixture();
  combined.lateLaunchHealthGraces.push_back({uint128_t(0x38A1), 0x38A2000000000001, 1'800'000'000'001});
  String endpointSlot = {}, graceRecord = {};
  BitseryEngine::serialize(endpointSlot, combined.mothershipManagementEndpoint);
  BitseryEngine::serialize(graceRecord, combined.lateLaunchHealthGraces[0]);
  String graceSlot = {};
  const uint8_t count = 1;
  graceSlot.append(&count, 1);
  graceSlot.append(graceRecord);
  auto rejectsV37 = [&](const String& slot) {
    String legacy = withVersion(heldV36Bytes, 37);
    legacy.append(slot);
    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    const bool rejected = !decodes(legacy) &&
        prodigyMasterAuthorityRuntimeStateRetiredStateFailure == prodigyMasterAuthorityRuntimeStateAmbiguousV37Failure;
    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    return rejected;
  };
  suite.expect(rejectsV37(endpointSlot), "authority_rejects_endpoint_only_v37_by_version");
  suite.expect(rejectsV37(graceSlot), "authority_rejects_grace_only_v37_by_version");

  String expected = withVersion(heldV36Bytes, 38);
  expected.append(endpointSlot);
  expected.append(graceSlot);
  // Then the completed-rollout history: not known, no deployments.
  const uint8_t historyUnknownAndEmpty[2] = {0, 0};
  expected.append(historyUnknownAndEmpty, 2);
  suite.expect(encode(combined).equals(expected) && decodes(expected, &combined),
               "authority_v38_extends_holder_reservation_and_scaler_state_with_endpoint_and_grace");
  // 39 and 40 carried the retired Brain-driven shard handoff records.
  suite.expect(!decodes(withVersion(expected, 39)) && !decodes(withVersion(expected, 40)),
               "authority_rejects_retired_shard_handoff_versions");
  suite.expect(encode(combined).equals(expected), "authority_without_growth_preserves_exact_v38_bytes");
  combined.mothershipManagementEndpoint = {};
  const String graceOnly = encode(combined);
  suite.expect(masterAuthorityRecordVersion(graceOnly) == 38 && decodes(graceOnly, &combined),
               "authority_v38_grace_only_keeps_an_empty_endpoint");
  combined.lateLaunchHealthGraces.clear();
  suite.expect(encode(combined).equals(heldV36Bytes),
               "authority_clearing_both_features_restores_exact_v36_bytes");
  String emptySlots = withVersion(heldV36Bytes, 38);
  String emptyEndpoint = {};
  BitseryEngine::serialize(emptyEndpoint, combined.mothershipManagementEndpoint);
  emptySlots.append(emptyEndpoint);
  const uint8_t zeroCount = 0;
  emptySlots.append(&zeroCount, 1);
  emptySlots.append(&zeroCount, 1);
  emptySlots.append(&zeroCount, 1);
  suite.expect(!decodes(emptySlots), "authority_v38_rejects_two_empty_slots");

  // The completed-rollout history alone keeps v38: known with no
  // deployment yet, or a lower bound.  Out-of-order IDs are rejected.
  ProdigyMasterAuthorityRuntimeState history = combined;
  history.servedDeploymentHistoryKnown = true;
  const String knownEmpty = encode(history);
  history.servedDeploymentHistoryKnown = false;
  history.servedDeployments = {0x38B1000000000001, 0x38B1000000000002};
  const String lowerBound = encode(history);
  ProdigyMasterAuthorityRuntimeState decodedHistory = {};
  const bool historyDecodes = masterAuthorityRecordVersion(knownEmpty) == 38 && masterAuthorityRecordVersion(lowerBound) == 38 &&
      decodes(lowerBound, &history) && BitseryEngine::deserializeSafe(knownEmpty, decodedHistory) &&
      decodedHistory.servedDeploymentHistoryKnown && decodedHistory.servedDeployments.empty();
  history.servedDeployments = {0x38B1000000000002, 0x38B1000000000001};
  suite.expect(historyDecodes && !decodes(encode(history)), "authority_v38_carries_the_completed_rollout_history_in_order");

  String emptyTail = {};
  emptyTail.assign(reservationOnlyBytes.data(), reservationOnlyBytes.size() - encodedReservationBytes - 1);
  {
    uint8_t zero = 0;
    emptyTail.append(&zero, 1);
  }
  suite.expect(!decodes(emptyTail), "deployment_version_v36_rejects_an_empty_tail");

  auto rejects = [&](auto mutate) {
    ProdigyMasterAuthorityRuntimeState invalid = v36State;
    mutate(invalid.deploymentVersionReservations);
    return !decodes(encode(invalid));
  };
  suite.expect(rejects([&](auto& reservations) { std::swap(reservations[0], reservations[1]); }) &&
                   rejects([&](auto& reservations) { reservations[1].applicationID = reservations[0].applicationID; }) &&
                   rejects([&](auto& reservations) { reservations[0].applicationID = 0; }) &&
                   rejects([&](auto& reservations) { reservations[0].highWaterVersionID = 0; }) &&
                   rejects([&](auto& reservations) { reservations[0].highWaterVersionID = prodigyDeploymentVersionMaximumID + 1; }) &&
                   rejects([&](auto& reservations) { reservations[0].artifactSHA256 = digest('A'); }) &&
                   rejects([&](auto& reservations) { reservations[0].planSHA256.clear(); }),
               "deployment_version_v36_rejects_non_canonical_reservations");
}

static void testManagementEndpointRuntimeStateCodec(TestSuite& suite)
{
  auto encode = [](ProdigyMasterAuthorityRuntimeState state) {
    String bytes = {};
    BitseryEngine::serialize(bytes, state);
    return bytes;
  };
  auto decodes = [](const String& bytes, const ProdigyMasterAuthorityRuntimeState *expected = nullptr) {
    ProdigyMasterAuthorityRuntimeState decoded = {};
    return BitseryEngine::deserializeSafe(bytes, decoded) && (expected == nullptr || decoded == *expected);
  };

  ProdigyMasterAuthorityRuntimeState base = {};
  base.generation = 370;
  base.updateSelfFollowerConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  ProdigyMasterAuthorityRuntimeState withEndpoint = base;
  withEndpoint.mothershipManagementEndpoint = managementEndpointFixture();
  const String baseBytes = encode(base);
  const String endpointBytes = encode(withEndpoint);
  suite.expect(masterAuthorityRecordVersion(baseBytes) < 37 && masterAuthorityRecordVersion(endpointBytes) == 38 &&
                   decodes(endpointBytes, &withEndpoint) && decodes(baseBytes, &base),
               "management_endpoint_v38_roundtrips_and_preserves_older_layouts");

  ProdigyMasterAuthorityRuntimeState olderDecoded = {};
  olderDecoded.mothershipManagementEndpoint = managementEndpointFixture();
  suite.expect(BitseryEngine::deserializeSafe(baseBytes, olderDecoded) && olderDecoded.mothershipManagementEndpoint.empty(),
               "management_endpoint_older_records_decode_with_no_endpoint");

  ProdigyMasterAuthorityRuntimeState cleared = {};
  suite.expect(BitseryEngine::deserializeSafe(endpointBytes, cleared) &&
                   [&] { cleared.mothershipManagementEndpoint = {}; return encode(cleared).equals(baseBytes); }(),
               "management_endpoint_cleared_gives_the_exact_older_bytes");

  auto rejects = [&](auto mutate) {
    ProdigyMasterAuthorityRuntimeState invalid = withEndpoint;
    mutate(invalid.mothershipManagementEndpoint);
    return !decodes(encode(invalid));
  };
  suite.expect(rejects([](auto& config) { config.port = 0; }) &&
                   rejects([](auto& config) { config.address = {}; }) &&
                   rejects([](auto& config) { config.mothershipStaticPublicKey = {}; }) &&
                   rejects([](auto& config) { config.psk = {}; }) &&
                   rejects([](auto& config) { config.clusterStaticPrivateKey = {}; }),
               "management_endpoint_partial_config_is_rejected");

  String truncated = {};
  truncated.assign(endpointBytes.data(), endpointBytes.size() - 1);
  suite.expect(!decodes(truncated), "management_endpoint_truncated_tail_is_rejected");

  // Snapshot split: the public bytes never carry the private key or the PSK.
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.masterAuthority.runtimeState = withEndpoint;
  ProdigyPersistentBrainSnapshot publicSnapshot = {};
  ProdigyPersistentBrainSnapshotSecrets secrets = {};
  String failure = {};
  const bool extracted = prodigyExtractPersistentBrainSnapshotSecrets(snapshot, publicSnapshot, secrets, &failure);
  String publicBytes = {};
  String secretBytes = {};
  BitseryEngine::serialize(publicBytes, publicSnapshot);
  BitseryEngine::serialize(secretBytes, secrets);
  String privateNeedle = {};
  privateNeedle.assign(reinterpret_cast<const char *>(withEndpoint.mothershipManagementEndpoint.clusterStaticPrivateKey.data()), 32);
  String pskNeedle = {};
  pskNeedle.assign(reinterpret_cast<const char *>(withEndpoint.mothershipManagementEndpoint.psk.data()), 32);
  String publicKeyNeedle = {};
  publicKeyNeedle.assign(reinterpret_cast<const char *>(withEndpoint.mothershipManagementEndpoint.mothershipStaticPublicKey.data()), 32);
  suite.expect(extracted && secrets.managementEndpointSecrets.size() == 1 &&
                   !stringContains(publicBytes, privateNeedle) && !stringContains(publicBytes, pskNeedle) &&
                   stringContains(publicBytes, publicKeyNeedle) &&
                   stringContains(secretBytes, privateNeedle) && stringContains(secretBytes, pskNeedle),
               "management_endpoint_secrets_are_absent_from_the_public_snapshot");

  ProdigyPersistentBrainSnapshot restoredPublic = {};
  ProdigyPersistentBrainSnapshotSecrets restoredSecrets = {};
  const bool decodedSplit = BitseryEngine::deserializeSafe(publicBytes, restoredPublic) &&
                            BitseryEngine::deserializeSafe(secretBytes, restoredSecrets);
  ProdigyPersistentBrainSnapshot merged = restoredPublic;
  suite.expect(decodedSplit && prodigyApplyPersistentBrainSnapshotSecrets(merged, restoredSecrets, &failure) &&
                   merged.masterAuthority.runtimeState.mothershipManagementEndpoint == withEndpoint.mothershipManagementEndpoint,
               "management_endpoint_secrets_merge_back_into_the_runtime_state");

  ProdigyPersistentBrainSnapshot missingSecret = restoredPublic;
  ProdigyPersistentBrainSnapshotSecrets noSecrets = restoredSecrets;
  noSecrets.managementEndpointSecrets.clear();
  ProdigyPersistentBrainSnapshot orphanSecret = {};
  suite.expect(decodedSplit && !prodigyApplyPersistentBrainSnapshotSecrets(missingSecret, noSecrets, &failure) &&
                   !prodigyApplyPersistentBrainSnapshotSecrets(orphanSecret, restoredSecrets, &failure),
               "management_endpoint_secret_must_match_its_public_record");

  // A snapshot without an endpoint writes no sidecar trailer: its secrets
  // bytes equal the ones written before this field existed.
  ProdigyPersistentBrainSnapshot plain = {};
  ProdigyPersistentBrainSnapshot plainPublic = {};
  ProdigyPersistentBrainSnapshotSecrets plainSecrets = {};
  String plainSecretBytes = {};
  const bool plainExtracted = prodigyExtractPersistentBrainSnapshotSecrets(plain, plainPublic, plainSecrets, &failure);
  BitseryEngine::serialize(plainSecretBytes, plainSecrets);
  ProdigyPersistentBrainSnapshotSecrets plainDecoded = {};
  suite.expect(plainExtracted && plainSecrets.managementEndpointSecrets.empty() &&
                   BitseryEngine::deserializeSafe(plainSecretBytes, plainDecoded) &&
                   plainDecoded.managementEndpointSecrets.empty() && plainSecretBytes.size() < secretBytes.size(),
               "management_endpoint_absent_writes_no_secret_trailer");

  // The parked notification directories appended trailers after the
  // endpoint slot. This build must refuse such a sidecar, not drop them.
  for (uint8_t trailer : {uint8_t(0), uint8_t(1)})
  {
    String parked = {};
    parked.assign(secretBytes.data(), secretBytes.size());
    parked.append(trailer);
    ProdigyPersistentBrainSnapshotSecrets parkedDecoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(parked, parkedDecoded),
                 "parked_notification_sidecar_trailer_is_rejected");
  }
}

static void testSnapshotReceipts(TestSuite& suite)
{
  using Outcome = ProdigyBrainSnapshotCommitResult;
  ProdigyPersistentStateWriter::Result receipt;
  suite.expect(receipt.snapshotCommitResult() == Outcome::snapshotFailed,
               "snapshot_receipt_requires_snapshot");
  receipt.durable = true;
  receipt.bootStateDurable = true;
  suite.expect(receipt.snapshotCommitResult() == Outcome::snapshotFailed,
               "snapshot_receipt_boot_alone_cannot_confirm_snapshot");
  receipt.snapshotDurable = true;
  receipt.bootStateDurable = false;
  suite.expect(receipt.snapshotCommitResult() == Outcome::snapshotCommittedBootStateFailed,
               "snapshot_receipt_durable_snapshot_with_unconfirmed_boot_is_partial");
  receipt.bootStateDurable = true;
  suite.expect(receipt.snapshotCommitResult() == Outcome::snapshotAndBootStateCommitted,
               "snapshot_receipt_both_records_confirmed");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "authority-tails",
        "deployment-version",
        "durability",
        "inline-values",
        "management-endpoint",
        "purchase-attempts",
        "snapshot-receipts",
        "stateless-autoscale",
        "worker-transition-binding"}) == false) return 2;
  TestSuite suite;
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "authority-tails") == 0)
  {
    testCombinedAuthorityTails(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "snapshot-receipts") == 0)
  {
    testSnapshotReceipts(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "purchase-attempts") == 0)
  {
    testMasterAuthorityRuntimePendingAddMachinesProvisioningIntentCodec(suite);
    std::printf("PURCHASE_ATTEMPT_CODEC failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "deployment-version") == 0)
  {
    testDeploymentVersionReservationRuntimeStateCodec(suite);
    std::printf("DEPLOYMENT_VERSION_CODEC failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "management-endpoint") == 0)
  {
    testManagementEndpointRuntimeStateCodec(suite);
    std::printf("MANAGEMENT_ENDPOINT_CODEC failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "stateless-autoscale") == 0)
  {
    testStatelessAutoscaleRuntimeStateCodec(suite);
    std::printf("STATELESS_AUTOSCALE_CODEC failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "worker-transition-binding") == 0)
  {
    suite.expect(ProdigyBinaryVersion >= ProdigyWorkerBundleTransitionBindingMinimumVersion,
                 "worker_transition_binding_requires_capable_test_binary");
    testWorkerBundleTransitionPersistentBinding(suite);
    std::printf("WORKER_TRANSITION_BINDING binary=%llu failed_assertions=%d\n",
                (unsigned long long)ProdigyBinaryVersion, suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (std::getenv("PRODIGY_TEST_PERSISTENT_RECLAIM_RACE_PROOF") != nullptr)
  {
    return runPersistentReclaimRaceProof(suite);
  }
  if (const char* only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "inline-values") == 0)
  {
    testPersistentStateKeepsValuesInline(suite);
    testPersistentStateConvertsSeparatingStore(suite);
    std::printf("PERSISTENT_INLINE_VALUES failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (std::getenv("PRODIGY_TEST_PERSISTENT_UPDATE_BUNDLE_MEASUREMENT") != nullptr)
  {
    return runPersistentUpdateBundleSnapshotMeasurement(suite, std::getenv("PRODIGY_TEST_RUNTIME_BUNDLE"));
  }
#if defined(__linux__)
  if (std::getenv("PRODIGY_TEST_ONLY") != nullptr &&
      std::strcmp(std::getenv("PRODIGY_TEST_ONLY"), "durability") == 0)
  {
    testPersistentStateCrashDurabilityFixture(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  testPersistentStateCrashDurabilityFixture(suite);
#endif
  testSnapshotReceipts(suite);
  testWorkerBundleTransitionPersistentBinding(suite);
  testMasterAuthorityRuntimeStateRecoveryCodec(suite);
  testStatelessAutoscaleRuntimeStateCodec(suite);
  testCombinedAuthorityTails(suite);
  testDeploymentVersionReservationRuntimeStateCodec(suite);
  testManagementEndpointRuntimeStateCodec(suite);
  testMasterAuthorityRuntimeLegacyTailCodec(suite);
  testMasterAuthorityRuntimePendingAddMachinesProvisioningIntentCodec(suite);
  testClearPersistentSecretStringSkipsBorrowedViews(suite);
  testPersistentMapDirectionalSerialization(suite);
  testFailedDeploymentRecordCompatibilityAndRoundtrip(suite);
  testPersistentBrainSnapshotLargeMetricSampleRoundtrip(suite);
  testPersistentStateKeepsValuesInline(suite);
  testPersistentStateConvertsSeparatingStore(suite);

  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-state-XXXXXX");
  char *scratch = scratchTemplate.data();
  char *created = mkdtemp(scratch);
  suite.expect(created != nullptr, "mkdtemp_created");
  if (created == nullptr)
  {
    return EXIT_FAILURE;
  }

  String dbPath;
  dbPath.assign(created);

  ProdigyPersistentBootState storedBootState = {};
  storedBootState.bootstrapConfig.bootstrapPeers.push_back(makeBootstrapPeer("10.0.0.10", 24));
  storedBootState.bootstrapConfig.bootstrapPeers.push_back(makeBootstrapPeer("10.0.0.11", 24));
  storedBootState.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  storedBootState.bootstrapConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  storedBootState.bootstrapSshUser = "root"_ctv;
  storedBootState.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  String parseFailure;
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          storedBootState.bootstrapSshPrivateKeyPath,
          storedBootState.bootstrapSshKeyPackage,
          &parseFailure),
      "persistent_boot_state_reads_bootstrap_ssh_key_package");
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestSSHDHostPrivateKeyPath(),
          storedBootState.bootstrapSshHostKeyPackage,
          &parseFailure),
      "persistent_boot_state_reads_bootstrap_ssh_host_key_package");
  storedBootState.runtimeEnvironment.kind = ProdigyEnvironmentKind::aws;
  storedBootState.runtimeEnvironment.providerScope = "acct-test/us-east-1"_ctv;
  storedBootState.runtimeEnvironment.providerCredentialMaterial = "secret-1"_ctv;
  storedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshCommand = "aws configure export-credentials --format process"_ctv;
  storedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint = "run `aws sso login`"_ctv;
  storedBootState.runtimeEnvironment.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  storedBootState.runtimeEnvironment.bgp.specified = true;
  storedBootState.runtimeEnvironment.bgp.config.enabled = true;
  storedBootState.runtimeEnvironment.bgp.config.ourBGPID = inet_addr("10.0.0.10");
  storedBootState.runtimeEnvironment.bgp.config.community = (uint32_t(20'473) << 16) | 6000u;
  storedBootState.runtimeEnvironment.bgp.config.nextHop4 = IPAddress("10.0.0.1", false);
  storedBootState.runtimeEnvironment.bgp.config.nextHop6 = IPAddress("2001:db8::10", true);
  storedBootState.runtimeEnvironment.bgp.config.peers.push_back(makeBGPConfigPeer("169.254.1.1", "10.0.0.10", 64'512, "peer-md5-v4", 2));
  storedBootState.runtimeEnvironment.bgp.config.peers.push_back(makeBGPConfigPeer("2001:19f0:ffff::1", "2001:db8::10", 64'512, "peer-md5-v6", 3));
  prodigyApplyInternalRuntimeEnvironmentDefaults(storedBootState.runtimeEnvironment);
  storedBootState.initialTopology.version = 7;

  ClusterMachine bootTopologyMachine = {};
  bootTopologyMachine.source = ClusterMachineSource::created;
  bootTopologyMachine.backing = ClusterMachineBacking::cloud;
  bootTopologyMachine.kind = MachineConfig::MachineKind::vm;
  bootTopologyMachine.lifetime = MachineLifetime::ondemand;
  bootTopologyMachine.isBrain = true;
  bootTopologyMachine.cloud.schema = "vm-small"_ctv;
  bootTopologyMachine.cloud.providerMachineType = "c7i-flex.large"_ctv;
  bootTopologyMachine.cloud.cloudID = "i-0123456789abcdef0"_ctv;
  bootTopologyMachine.ssh.address = "44.223.80.52"_ctv;
  bootTopologyMachine.ssh.port = 22;
  bootTopologyMachine.ssh.user = "root"_ctv;
  bootTopologyMachine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  prodigyAppendUniqueClusterMachineAddress(bootTopologyMachine.addresses.publicAddresses, "44.223.80.52"_ctv, 24, "44.223.80.1"_ctv);
  prodigyAppendUniqueClusterMachineAddress(bootTopologyMachine.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
  bootTopologyMachine.totalLogicalCores = 2;
  bootTopologyMachine.totalMemoryMB = 4096;
  bootTopologyMachine.totalStorageMB = 20'480;
  bootTopologyMachine.hardware.cpu.model = "Intel(R) Xeon(R) Platinum 8488C"_ctv;
  bootTopologyMachine.hardware.cpu.logicalCores = 2;
  bootTopologyMachine.hardware.memory.totalMB = 4096;
  bootTopologyMachine.hardware.inventoryComplete = true;
  MachineDiskHardwareProfile bootDisk = {};
  bootDisk.name = "nvme0n1"_ctv;
  bootDisk.sizeMB = 20'480;
  bootTopologyMachine.hardware.disks.push_back(bootDisk);
  bootTopologyMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  bootTopologyMachine.ownedLogicalCores = 2;
  bootTopologyMachine.ownedMemoryMB = 4096;
  bootTopologyMachine.ownedStorageMB = 20'480;
  storedBootState.initialTopology.machines.push_back(bootTopologyMachine);

  ClusterMachine bootTopologyWorker = {};
  bootTopologyWorker.source = ClusterMachineSource::created;
  bootTopologyWorker.backing = ClusterMachineBacking::cloud;
  bootTopologyWorker.kind = MachineConfig::MachineKind::vm;
  bootTopologyWorker.lifetime = MachineLifetime::ondemand;
  bootTopologyWorker.isBrain = false;
  bootTopologyWorker.cloud.schema = "vm-small"_ctv;
  bootTopologyWorker.cloud.providerMachineType = "c7i-flex.large"_ctv;
  bootTopologyWorker.cloud.cloudID = "i-0123456789abcdef1"_ctv;
  bootTopologyWorker.ssh.address = "10.0.0.11"_ctv;
  bootTopologyWorker.ssh.port = 22;
  bootTopologyWorker.ssh.user = "root"_ctv;
  bootTopologyWorker.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  prodigyAppendUniqueClusterMachineAddress(bootTopologyWorker.addresses.privateAddresses, "10.0.0.11"_ctv, 24, "10.0.0.1"_ctv);
  bootTopologyWorker.totalLogicalCores = 2;
  bootTopologyWorker.totalMemoryMB = 4096;
  bootTopologyWorker.totalStorageMB = 20'480;
  bootTopologyWorker.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  bootTopologyWorker.ownedLogicalCores = 2;
  bootTopologyWorker.ownedMemoryMB = 4096;
  bootTopologyWorker.ownedStorageMB = 20'480;
  storedBootState.initialTopology.machines.push_back(bootTopologyWorker);

  ProdigyPersistentBootState expectedManagedBootState = storedBootState;
  prodigyStripManagedCloudBootstrapCredentials(expectedManagedBootState.runtimeEnvironment);

  String bootJSON;
  renderProdigyPersistentBootStateJSON(storedBootState, bootJSON);
  suite.expect(bootJSON.size() > 0, "render_boot_state_json_nonempty");
  suite.expect(stringContains(bootJSON, "\"bootstrapSshUser\":\"root\""), "render_boot_state_json_bootstrap_ssh_user");
  suite.expect(stringContains(bootJSON, "\"bootstrapSshPrivateKeyPath\":\""), "render_boot_state_json_bootstrap_ssh_private_key_path");
  suite.expect(stringContains(bootJSON, "\"bootstrapSshKeyPackage\":{"), "render_boot_state_json_bootstrap_ssh_key_package");
  suite.expect(stringContains(bootJSON, "\"bootstrapSshHostKeyPackage\":{"), "render_boot_state_json_bootstrap_ssh_host_key_package");
  suite.expect(stringContains(bootJSON, "\"bootstrapLaunchTemplateName\":\"prodigy-bootstrap-us-east-1\""), "render_boot_state_json_launch_template_name");
  suite.expect(stringContains(bootJSON, "\"bootstrapLaunchTemplateVersion\":\"$Default\""), "render_boot_state_json_launch_template_version");
  suite.expect(stringContains(bootJSON, "\"instanceProfileName\":\"prodigy-controller-profile\""), "render_boot_state_json_instance_profile_name");
  suite.expect(stringContains(bootJSON, "\"providerCredentialMaterial\"") == false, "render_boot_state_json_scrubs_provider_credential");
  suite.expect(stringContains(bootJSON, "\"bootstrapCredentialRefreshCommand\":\"aws configure export-credentials --format process\"") == false, "render_boot_state_json_scrubs_refresh_command");
  suite.expect(stringContains(bootJSON, "\"bootstrapCredentialRefreshFailureHint\":\"run `aws sso login`\"") == false, "render_boot_state_json_scrubs_refresh_hint");
  suite.expect(stringContains(bootJSON, "\"bgp\":{\"enabled\":true"), "render_boot_state_json_bgp_present");
  suite.expect(stringContains(bootJSON, "\"bgpID\":\"10.0.0.10\""), "render_boot_state_json_bgp_id");
  suite.expect(stringContains(bootJSON, "\"peerAddress\":\"169.254.1.1\""), "render_boot_state_json_bgp_peer_v4");
  suite.expect(stringContains(bootJSON, "\"peerAddress\":\"2001:19f0:ffff::1\""), "render_boot_state_json_bgp_peer_v6");

  String printedBootJSON = {};
  renderProdigyPersistentBootStateJSON(storedBootState, printedBootJSON, true);
  String printedBootstrapPublicKey = storedBootState.bootstrapSshKeyPackage.publicKeyOpenSSH;
  while (printedBootstrapPublicKey.size() > 0 && (printedBootstrapPublicKey[printedBootstrapPublicKey.size() - 1] == '\n' || printedBootstrapPublicKey[printedBootstrapPublicKey.size() - 1] == '\r'))
  {
    printedBootstrapPublicKey.trim(1);
  }
  String printedHostPublicKey = storedBootState.bootstrapSshHostKeyPackage.publicKeyOpenSSH;
  while (printedHostPublicKey.size() > 0 && (printedHostPublicKey[printedHostPublicKey.size() - 1] == '\n' || printedHostPublicKey[printedHostPublicKey.size() - 1] == '\r'))
  {
    printedHostPublicKey.trim(1);
  }
  suite.expect(printedBootJSON.size() > 0, "render_print_boot_state_json_nonempty");
  suite.expect(stringContains(printedBootJSON, "\"privateKeyOpenSSH\":\"[redacted]\""), "render_print_boot_state_json_redacts_private_key_material");
  suite.expect(stringContains(printedBootJSON, "-----BEGIN OPENSSH PRIVATE KEY-----") == false, "render_print_boot_state_json_omits_private_key_material");
  suite.expect(stringContains(printedBootJSON, printedBootstrapPublicKey.c_str()), "render_print_boot_state_json_preserves_bootstrap_public_key");
  suite.expect(stringContains(printedBootJSON, printedHostPublicKey.c_str()), "render_print_boot_state_json_preserves_host_public_key");
  suite.expect(stringContains(printedBootJSON, "\"providerCredentialMaterial\"") == false, "render_print_boot_state_json_scrubs_provider_credential");

  ProdigyPersistentBootState parsedBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(bootJSON, parsedBootState, &parseFailure), "parse_rendered_boot_state_json");
  suite.expect(equalBootStates(expectedManagedBootState, parsedBootState), "parse_rendered_boot_state_roundtrip");
  suite.expect(parsedBootState.runtimeEnvironment.providerCredentialMaterial.size() == 0, "parse_rendered_boot_state_scrubs_provider_credential");
  suite.expect(parsedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.size() == 0, "parse_rendered_boot_state_scrubs_refresh_command");
  ClusterTopology resolvedInitialTopology = {};
  suite.expect(prodigyResolveInitialTopologyFromBootState(parsedBootState, resolvedInitialTopology), "resolve_initial_topology_from_boot_state");
  suite.expect(resolvedInitialTopology == storedBootState.initialTopology, "resolve_initial_topology_matches");
  uint32_t resolvedWorkerPrivate4 = 0;
  uint32_t resolvedWorkerGatewayPrivate4 = 0;
  suite.expect(parsedBootState.initialTopology.machines.size() == 2, "parse_rendered_boot_state_initial_topology_machine_count");
  if (parsedBootState.initialTopology.machines.size() == 2)
  {
    suite.expect(parsedBootState.initialTopology.machines[1].resolvePrivate4(resolvedWorkerPrivate4), "parse_rendered_boot_state_initial_topology_worker_private4_resolves");
    suite.expect(resolvedWorkerPrivate4 == IPAddress("10.0.0.11", false).v4, "parse_rendered_boot_state_initial_topology_worker_private4_preserves_network_order");
    suite.expect(parsedBootState.initialTopology.machines[1].resolvePrivate4Gateway(resolvedWorkerGatewayPrivate4), "parse_rendered_boot_state_initial_topology_worker_gateway_resolves");
    suite.expect(resolvedWorkerGatewayPrivate4 == IPAddress("10.0.0.1", false).v4, "parse_rendered_boot_state_initial_topology_worker_gateway_preserves_network_order");
  }
  suite.expect(prodigyResolveStartupClusterNodeCount(parsedBootState, parsedBootState.bootstrapConfig) == 2, "startup_cluster_node_count_uses_initial_topology_machine_count");
  suite.expect(prodigyStartupRequiresTransportTLS(parsedBootState, parsedBootState.bootstrapConfig), "startup_cluster_transport_tls_required_for_two_node_topology");

  ProdigyPersistentBootState singleNodeBootState = parsedBootState;
  singleNodeBootState.initialTopology.machines.resize(1);
  singleNodeBootState.bootstrapConfig.bootstrapPeers.clear();
  suite.expect(prodigyResolveStartupClusterNodeCount(singleNodeBootState, singleNodeBootState.bootstrapConfig) == 1, "startup_cluster_node_count_single_seed_defaults_to_one");
  suite.expect(prodigyStartupRequiresTransportTLS(singleNodeBootState, singleNodeBootState.bootstrapConfig) == false, "startup_cluster_transport_tls_not_required_for_single_seed");

  ProdigyPersistentBootState workerBootState = {};
  workerBootState.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::neuron;
  workerBootState.bootstrapConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  workerBootState.bootstrapConfig.bootstrapPeers.push_back(makeBootstrapPeer("10.0.0.10", 24));
  workerBootState.initialTopology = storedBootState.initialTopology;
  suite.expect(prodigyResolveStartupClusterNodeCount(workerBootState, workerBootState.bootstrapConfig) == 2, "startup_cluster_node_count_worker_uses_topology_over_single_peer");
  suite.expect(prodigyStartupRequiresTransportTLS(workerBootState, workerBootState.bootstrapConfig), "startup_cluster_transport_tls_required_for_worker_with_single_brain_peer");

  BrainConfig backfilledBrainConfig = {};
  prodigyBackfillBrainConfigSSHFromBootState(parsedBootState, backfilledBrainConfig);
  suite.expect(backfilledBrainConfig.bootstrapSshUser.equals(parsedBootState.bootstrapSshUser), "boot_state_backfills_brain_config_ssh_user");
  suite.expect(backfilledBrainConfig.bootstrapSshKeyPackage == parsedBootState.bootstrapSshKeyPackage, "boot_state_backfills_brain_config_ssh_key_package");
  suite.expect(backfilledBrainConfig.bootstrapSshHostKeyPackage == parsedBootState.bootstrapSshHostKeyPackage, "boot_state_backfills_brain_config_ssh_host_key_package");
  suite.expect(backfilledBrainConfig.bootstrapSshPrivateKeyPath.equals(parsedBootState.bootstrapSshPrivateKeyPath), "boot_state_backfills_brain_config_ssh_private_key_path");

  {
    PersistentStateTestBrain followerBrain = {};
    followerBrain.noMasterYet = false;

    String reserveFailure = {};
    suite.expect(followerBrain.reserveApplicationIDMapping("ReplicaPersistentApp"_ctv, 53'000, &reserveFailure), "persistent_replica_service_seed_application");

    ApplicationServiceIdentity incomingService = {};
    incomingService.applicationID = 53'000;
    incomingService.serviceName.assign("siblings"_ctv);
    incomingService.serviceSlot = 2;
    incomingService.kind = ApplicationServiceIdentity::Kind::stateful;

    BrainView peer = {};
    String messageBuffer = {};
    String serialized = {};
    BitseryEngine::serialize(serialized, incomingService);
    Message *message = buildBrainMessage(messageBuffer, BrainTopic::replicateApplicationServiceReservation, serialized);
    followerBrain.brainHandler(&peer, message);

    ApplicationServiceIdentity restoredReplicaService = {};
    suite.expect(
        followerBrain.resolveReservedApplicationService(53'000, "siblings"_ctv, restoredReplicaService),
        "persistent_replica_service_apply_restores_mapping");
    suite.expect(restoredReplicaService.serviceSlot == 2, "persistent_replica_service_apply_restores_slot");
    suite.expect(followerBrain.persistCalls == 1, "persistent_replica_service_apply_persists_runtime_state");
  }

  ProdigyPersistentBrainSnapshot storedSnapshot = {};
  storedSnapshot.brainPeers.push_back(makeBootstrapPeer("10.0.0.10", 24));
  storedSnapshot.brainPeers.push_back(makeBootstrapPeer("10.0.0.11", 24));
  storedSnapshot.topology.version = 4;
  storedSnapshot.brainConfig.datacenterFragment = 9;
  storedSnapshot.brainConfig.clusterUUID = 0x3301;
  storedSnapshot.brainConfig.autoscaleIntervalSeconds = 91;
  storedSnapshot.brainConfig.sharedCPUOvercommitPermille = 1500;
  storedSnapshot.brainConfig.machineReservedResources = prodigySmokeMachineReservedResources;
  storedSnapshot.brainConfig.requiredBrainCount = 3;
  storedSnapshot.brainConfig.architecture = MachineCpuArchitecture::x86_64;
  storedSnapshot.brainConfig.bootstrapSshUser = "root"_ctv;
  storedSnapshot.brainConfig.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  storedSnapshot.brainConfig.remoteProdigyPath = "/opt/prodigy"_ctv;
  storedSnapshot.brainConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  storedSnapshot.brainConfig.vmImageURI = "image://abc"_ctv;
  storedSnapshot.brainConfig.osUpdatesEnabled = true;
  storedSnapshot.brainConfig.osUpdatePolicies.push_back(OperatingSystemUpdatePolicy {
      .osID = "ubuntu"_ctv,
      .targetVersionID = "24.04"_ctv,
      .command = "apt-get update && apt-get -y dist-upgrade && systemctl reboot"_ctv,
      .includeVMs = true});
  storedSnapshot.brainConfig.maxOSDrains = 2;
  storedSnapshot.brainConfig.machineUpdateCadenceMins = 3;
  storedSnapshot.brainConfig.runtimeEnvironment = storedBootState.runtimeEnvironment;
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestBootstrapSeedSSHPrivateKeyPath(),
          storedSnapshot.brainConfig.bootstrapSshKeyPackage,
          &parseFailure),
      "persistent_snapshot_reads_bootstrap_ssh_key_package");
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestSSHDHostPrivateKeyPath(),
          storedSnapshot.brainConfig.bootstrapSshHostKeyPackage,
          &parseFailure),
      "persistent_snapshot_reads_bootstrap_ssh_host_key_package");

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.slug = "vm-small"_ctv;
  config.nLogicalCores = 4;
  config.nMemoryMB = 8192;
  config.nStorageMB = 102'400;
  config.vmImageURI = "image://abc"_ctv;
  config.gcpInstanceTemplate = "tmpl-a"_ctv;
  config.gcpInstanceTemplateSpot = "tmpl-a-spot"_ctv;
  config.providesHostPublic4 = true;
  storedSnapshot.brainConfig.configBySlug.insert_or_assign(config.slug, config);

  ClusterMachine topologyMachine = {};
  topologyMachine.source = ClusterMachineSource::created;
  topologyMachine.backing = ClusterMachineBacking::cloud;
  topologyMachine.kind = config.kind;
  topologyMachine.lifetime = MachineLifetime::owned;
  topologyMachine.isBrain = true;
  topologyMachine.cloud.schema = config.slug;
  topologyMachine.cloud.providerMachineType = "n2-standard-4"_ctv;
  topologyMachine.cloud.cloudID = "789654123000111"_ctv;
  topologyMachine.ssh.address = "10.0.0.10"_ctv;
  topologyMachine.ssh.port = 22;
  topologyMachine.ssh.user = "root"_ctv;
  topologyMachine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  suite.expect(prodigyReadBootstrapSSHPublicKey(prodigyTestSSHDHostPrivateKeyPath(), topologyMachine.ssh.hostPublicKeyOpenSSH, &parseFailure), "persistent_snapshot_reads_machine_host_public_key");
  prodigyAppendUniqueClusterMachineAddress(topologyMachine.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
  topologyMachine.creationTimeMs = 123'456'789;
  topologyMachine.totalLogicalCores = 4;
  topologyMachine.totalMemoryMB = 8192;
  topologyMachine.totalStorageMB = 102'400;
  topologyMachine.vmImageURI = config.vmImageURI;
  topologyMachine.hardware.cpu.model = "Intel(R) Xeon(R) Platinum 8488C"_ctv;
  topologyMachine.hardware.cpu.logicalCores = 4;
  topologyMachine.hardware.memory.totalMB = 8192;
  topologyMachine.hardware.inventoryComplete = true;
  MachineDiskHardwareProfile topologyDisk = {};
  topologyDisk.name = "nvme1n1"_ctv;
  topologyDisk.sizeMB = 102'400;
  topologyMachine.hardware.disks.push_back(topologyDisk);
  topologyMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  topologyMachine.ownedLogicalCores = 2;
  topologyMachine.ownedMemoryMB = 4096;
  topologyMachine.ownedStorageMB = 98'304;
  storedSnapshot.topology.machines.push_back(topologyMachine);
  ProdigyPersistentLocalBrainState storedLocalBrainState = {};
  storedLocalBrainState.uuid = (uint128_t(0x1122334455667788ULL) << 64) | uint128_t(0x99AABBCCDDEEFF00ULL);
  storedLocalBrainState.ownerClusterUUID = (uint128_t(0x0102030405060708ULL) << 64) | uint128_t(0x1112131415161718ULL);
  suite.expect(prodigyGenerateTransportRootCertificateEd25519(
                   storedLocalBrainState.transportTLS.clusterRootCertPem,
                   storedLocalBrainState.transportTLS.clusterRootKeyPem,
                   &parseFailure),
               "generate_transport_root_certificate");
  suite.expect(prodigyGenerateTransportNodeCertificateEd25519(
                   storedLocalBrainState.transportTLS.clusterRootCertPem,
                   storedLocalBrainState.transportTLS.clusterRootKeyPem,
                   storedLocalBrainState.uuid,
                   {},
                   storedLocalBrainState.transportTLS.localCertPem,
                   storedLocalBrainState.transportTLS.localKeyPem,
                   &parseFailure),
               "generate_transport_local_certificate");
  expectTransportCertificateBackdated(
      suite,
      storedLocalBrainState.transportTLS.clusterRootCertPem,
      "transport_root_certificate_backdated");
  expectTransportCertificateBackdated(
      suite,
      storedLocalBrainState.transportTLS.localCertPem,
      "transport_local_certificate_backdated");
  storedLocalBrainState.transportTLS.generation = 7;
  suite.expect(storedLocalBrainState.transportTLSConfigured(), "stored_local_brain_state_transport_tls_configured");
  suite.expect(storedLocalBrainState.canMintTransportTLS(), "stored_local_brain_state_transport_tls_can_mint");

  const uint16_t applicationID = 51'000;

  ApplicationTlsVaultFactory storedFactory = {};
  storedFactory.applicationID = applicationID;
  storedFactory.factoryGeneration = 3;
  storedFactory.keySourceMode = 1;
  storedFactory.scheme = uint8_t(CryptoScheme::ed25519);
  storedFactory.defaultLeafValidityDays = 30;
  storedFactory.createdAtMs = 123'456'700;
  storedFactory.updatedAtMs = 123'456'799;
  suite.expect(generateApplicationTlsFactory(storedFactory, parseFailure), "generate_application_tls_factory");

  ApplicationApiCredentialSet storedCredentialSet = {};
  storedCredentialSet.applicationID = applicationID;
  storedCredentialSet.setGeneration = 9;
  storedCredentialSet.createdAtMs = 123'456'701;
  storedCredentialSet.updatedAtMs = 123'456'800;

  ApiCredential storedCredential = {};
  storedCredential.name.assign("telnyx_bearer"_ctv);
  storedCredential.provider.assign("telnyx"_ctv);
  storedCredential.generation = 2;
  storedCredential.material.assign("secret-token"_ctv);
  storedCredentialSet.credentials.push_back(storedCredential);

  DeploymentPlan storedPlan = {};
  storedPlan.config.applicationID = applicationID;
  storedPlan.config.versionID = 77;
  storedPlan.config.filesystemMB = 128;
  storedPlan.config.storageMB = 256;
  storedPlan.config.memoryMB = 512;
  storedPlan.config.nLogicalCores = 2;
  storedPlan.config.msTilHealthy = 1000;
  storedPlan.config.sTilHealthcheck = 5;
  storedPlan.config.sTilKillable = 30;
  storedPlan.minimumSubscriberCapacity = 1;
  storedPlan.isStateful = false;
  storedPlan.stateless.nBase = 2;
  storedPlan.stateless.maxPerRackRatio = 0.6f;
  storedPlan.stateless.maxPerMachineRatio = 0.5f;
  storedPlan.canaryCount = 1;
  storedPlan.canariesMustLiveForMinutes = 5;
  storedPlan.moveConstructively = true;
  storedPlan.requiresDatacenterUniqueTag = true;
  storedPlan.hasTlsIssuancePolicy = true;
  storedPlan.tlsIssuancePolicy.applicationID = applicationID;
  storedPlan.tlsIssuancePolicy.enablePerContainerLeafs = true;
  storedPlan.tlsIssuancePolicy.identityNames.push_back("ingress"_ctv);
  storedPlan.tlsIssuancePolicy.dnsSans.push_back("example.com"_ctv);
  storedPlan.tlsIssuancePolicy.ipSans.push_back(IPAddress("10.0.0.18", false));
  storedPlan.hasApiCredentialPolicy = true;
  storedPlan.apiCredentialPolicy.applicationID = applicationID;
  storedPlan.apiCredentialPolicy.requiredCredentialNames.push_back("telnyx_bearer"_ctv);

  storedSnapshot.masterAuthority.tlsVaultFactoriesByApp.insert_or_assign(applicationID, storedFactory);
  storedSnapshot.masterAuthority.apiCredentialSetsByApp.insert_or_assign(applicationID, storedCredentialSet);
  storedSnapshot.masterAuthority.reservedApplicationIDsByName.insert_or_assign("PersistentApp"_ctv, applicationID);
  storedSnapshot.masterAuthority.reservedApplicationNamesByID.insert_or_assign(applicationID, "PersistentApp"_ctv);
  ApplicationServiceIdentity storedService = {};
  storedService.applicationID = applicationID;
  storedService.serviceName.assign("clients"_ctv);
  storedService.serviceSlot = 1;
  storedService.kind = ApplicationServiceIdentity::Kind::stateful;
  storedSnapshot.masterAuthority.reservedApplicationServices.push_back(storedService);
  ApplicationServiceIdentity storedSiblingService = {};
  storedSiblingService.applicationID = applicationID;
  storedSiblingService.serviceName.assign("siblings"_ctv);
  storedSiblingService.serviceSlot = 2;
  storedSiblingService.kind = ApplicationServiceIdentity::Kind::stateful;
  storedSnapshot.masterAuthority.reservedApplicationServices.push_back(storedSiblingService);
  storedSnapshot.masterAuthority.nextReservableApplicationID = uint16_t(applicationID + 1);
  storedSnapshot.masterAuthority.deploymentPlans.insert_or_assign(storedPlan.config.deploymentID(), storedPlan);
  FailedDeploymentRecord storedFailure = {};
  storedFailure.reason.assign("healthcheck timeout"_ctv);
  storedFailure.applicationID = applicationID;
  storedFailure.deploymentID = storedPlan.config.deploymentID();
  storedFailure.failedAtMs = 1'700'000'000'321;
  storedFailure.hasTerminalReport = true;
  storedFailure.terminalReport.versionID = storedPlan.config.versionID;
  storedFailure.terminalReport.state = DeploymentState::failed;
  storedFailure.terminalReport.stateSinceMs = storedFailure.failedAtMs;
  storedFailure.terminalReport.nCrashes = 1;
  FailureReport storedContainerFailure = {};
  storedContainerFailure.containerUUID = uint128_t(0x991122);
  storedContainerFailure.report.assign("canary exited with code 1"_ctv);
  storedContainerFailure.approxTimeMs = storedFailure.failedAtMs;
  storedContainerFailure.nthCrash = 1;
  storedContainerFailure.signal = 0;
  storedContainerFailure.restarted = false;
  storedContainerFailure.wasCanary = true;
  storedFailure.terminalReport.failureReports.push_back(storedContainerFailure);
  storedSnapshot.masterAuthority.failedDeployments.insert_or_assign(storedPlan.config.deploymentID(), storedFailure);
  storedSnapshot.masterAuthority.runtimeState.generation = 19;
  storedSnapshot.masterAuthority.runtimeState.hasCompletedInitialMasterElection = true;
  storedSnapshot.masterAuthority.runtimeState.nextMintedClientTlsGeneration = 123;
  storedSnapshot.masterAuthority.runtimeState.nextTlsResumptionGeneration = 78;
  String resumptionRegistryKey = {};
  resumptionRegistryKey.snprintf<"{itoa}:"_ctv>(storedPlan.config.deploymentID());
  resumptionRegistryKey.append("public-api-quic"_ctv);
  String resumptionMasterSecretNeedle = {};
  resumptionMasterSecretNeedle.assign("resumption-secret-material-1"_ctv);
  TlsResumptionSnapshot storedResumptionSnapshot = {};
  storedResumptionSnapshot.generation = 77;
  storedResumptionSnapshot.wormholeName.assign("public-api-quic"_ctv);
  TlsResumptionKeyEpoch storedResumptionEpoch = {};
  storedResumptionEpoch.generation = storedResumptionSnapshot.generation;
  storedResumptionEpoch.role = TlsResumptionKeyRole::acceptOnly;
  for (uint32_t index = 0; index < sizeof(storedResumptionEpoch.keyID); index += 1)
  {
    storedResumptionEpoch.keyID[index] = uint8_t(0xA0u + index);
  }
  std::memcpy(
      storedResumptionEpoch.masterSecret,
      resumptionMasterSecretNeedle.data(),
      std::min<size_t>(sizeof(storedResumptionEpoch.masterSecret), size_t(resumptionMasterSecretNeedle.size())));
  storedResumptionEpoch.acceptUntilMs = 1'700'086'410'000;
  storedResumptionSnapshot.keyRing.push_back(storedResumptionEpoch);
  storedSnapshot.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole.insert_or_assign(resumptionRegistryKey, storedResumptionSnapshot);
  prodigyBuildTransportTLSAuthority(storedLocalBrainState, storedSnapshot.masterAuthority.runtimeState.transportTLSAuthority);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.state = 2;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.expectedEchos = 3;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.bundleEchos = 2;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.relinquishEchos = 1;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.plannedMasterPeerKey = storedLocalBrainState.uuid + 1;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.pendingDesignatedMasterPeerKey = storedLocalBrainState.uuid + 2;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.useStagedBundleOnly = true;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.assign("bundle-bytes"_ctv);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.bundleEchoPeerKeys.push_back(storedLocalBrainState.uuid + 3);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.relinquishEchoPeerKeys.push_back(storedLocalBrainState.uuid + 4);
  ProdigyPersistentUpdateSelfFollowerBoot followerBoot = {};
  followerBoot.peerKey = storedLocalBrainState.uuid + 5;
  followerBoot.bootNs = 444;
  storedSnapshot.masterAuthority.runtimeState.updateSelf.followerBootNsByPeerKey.push_back(followerBoot);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.followerRebootedPeerKeys.push_back(storedLocalBrainState.uuid + 6);
  storedSnapshot.masterAuthority.runtimeState.updateSelfFollowerConcurrency =
      ProdigyUpdateSelfMinimumConcurrency;
  storedSnapshot.masterAuthority.runtimeState.updateSelfFollowerTransitionIssuedPeerKeys.push_back(
      storedLocalBrainState.uuid + 5);
  storedSnapshot.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys.push_back(
      storedLocalBrainState.uuid + 6);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.localMachineUUID = storedLocalBrainState.uuid;
  NeuronContainerBootstrap retainedBootstrap = {};
  retainedBootstrap.plan.uuid = 0x901234;
  retainedBootstrap.plan.config = storedPlan.config;
  retainedBootstrap.plan.fragment = 17;
  retainedBootstrap.plan.hasCredentialBundle = true;
  ApiCredential retainedCredential = storedCredential;
  retainedCredential.material.assign("retained-container-api-secret"_ctv);
  retainedBootstrap.plan.credentialBundle.apiCredentials.push_back(retainedCredential);
  String retainedBootstrapBytes = {};
  BitseryEngine::serialize(retainedBootstrapBytes, retainedBootstrap);
  storedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps.push_back(retainedBootstrapBytes);

  NeuronContainerBootstrap retirementBootstrap = retainedBootstrap;
  retirementBootstrap.plan.uuid = uint128_t(0x901236);
  retirementBootstrap.plan.config.type = ApplicationType::stateful;
  retirementBootstrap.plan.isStateful = true;
  retirementBootstrap.plan.restartOnFailure = false;
  retirementBootstrap.plan.credentialBundle.apiCredentials[0].material.assign(
      "retirement-bootstrap-private-secret"_ctv);
  String retirementBootstrapBytes = {};
  BitseryEngine::serialize(retirementBootstrapBytes, retirementBootstrap);
  ProdigyContainerRetirementIntent retirementIntent = {};
  retirementIntent.containerUUID = retirementBootstrap.plan.uuid;
  retirementIntent.deploymentID = retirementBootstrap.plan.config.deploymentID();
  retirementIntent.applicationID = retirementBootstrap.plan.config.applicationID;
  retirementIntent.machineUUID = uint128_t(0x9010BB);
  retirementIntent.topologyOperationID = 0x9010CC;
  retirementIntent.sourceEpoch = 4;
  retirementIntent.targetEpoch = 5;
  retirementIntent.intentGeneration = 6;
  retirementIntent.bootstrap = retirementBootstrapBytes;
  ProdigyContainerRetirementJournal retirementJournal = {};
  retirementJournal.intents.push_back(retirementIntent);
  TaskExecutionRecord retirementCarrier = {};
  suite.expect(
      prodigyWriteContainerRetirementJournalCarrier(retirementCarrier, retirementJournal, 1'700'000'000'001),
      "persistent_snapshot_writes_credential_bearing_retirement_carrier");
  storedSnapshot.masterAuthority.runtimeState.taskExecutions.insert_or_assign(
      retirementCarrier.executionID, retirementCarrier);

  String runtimeContainerCredentialNeedle = {};
  runtimeContainerCredentialNeedle.assign("runtime-container-api-secret"_ctv);
  BrainReplicatedContainerRuntimeState runtimeContainerState = {};
  runtimeContainerState.machineUUID = 0x9010AA;
  runtimeContainerState.machinePrivate4 = 0x0A000011;
  runtimeContainerState.plan = retainedBootstrap.plan;
  runtimeContainerState.plan.uuid = 0x901235;
  runtimeContainerState.plan.credentialBundle.apiCredentials[0].material = runtimeContainerCredentialNeedle;
  SubscriptionPairing runtimeSubscriptionPairing = {};
  runtimeSubscriptionPairing.secret = (uint128_t(0x70616972696e672d) << 64) | uint128_t(0x7365637265742d31);
  runtimeSubscriptionPairing.address = uint128_t(0x111);
  runtimeSubscriptionPairing.service = 0x222;
  runtimeSubscriptionPairing.port = 443;
  runtimeContainerState.plan.subscriptionPairings.insert(0x333, runtimeSubscriptionPairing);
  for (uint64_t service = 1; service <= 16; ++service)
  {
    SubscriptionPairing pairing = {};
    pairing.secret = service + 0x1000;
    pairing.address = service + 0x2000;
    pairing.service = service + 0x3000;
    pairing.port = uint16_t(4000 + service);
    runtimeContainerState.plan.subscriptionPairings.insert(service, pairing);
  }
  String runtimePairingSecretNeedle = {};
  runtimePairingSecretNeedle.assign(reinterpret_cast<const char *>(&runtimeSubscriptionPairing.secret), sizeof(runtimeSubscriptionPairing.secret));
  runtimeContainerState.runtimeLogicalCores = 3;
  runtimeContainerState.runtimeMemoryMB = 1536;
  runtimeContainerState.runtimeStorageMB = 384;
  runtimeContainerState.wormholeRuntimeRevision.assign("runtime-plan-r7"_ctv);
  runtimeContainerState.wormholeRuntimeDesired.assign("serve"_ctv);
  runtimeContainerState.wormholeRuntimePendingMachines.push_back(0x0A000012);
  runtimeContainerState.wormholeRuntimeFailedMachines.push_back(0x0A000013);
  runtimeContainerState.wormholeRuntimeFailure.assign("previous retry completed"_ctv);
  runtimeContainerState.wormholeRuntimeFailureSuppressedReady = true;
  storedSnapshot.masterAuthority.containerRuntimeStates.push_back(runtimeContainerState);

  BrainReplicatedContainerRuntimeState servingRuntimeState = runtimeContainerState;
  servingRuntimeState.machineUUID = 0x9010AC;
  servingRuntimeState.plan.uuid = 0x901238;
  servingRuntimeState.plan.config.type = ApplicationType::stateful;
  servingRuntimeState.plan.isStateful = true;
  servingRuntimeState.plan.shardGroup = 7;
  servingRuntimeState.plan.statefulMeshRoles.client = 0x700001;
  servingRuntimeState.plan.statefulTopology.shardGroup = servingRuntimeState.plan.shardGroup;
  servingRuntimeState.plan.statefulTopology.topologyEpoch = 23;
  servingRuntimeState.plan.statefulTopology.sourceEpoch = 23;
  servingRuntimeState.plan.statefulTopology.targetEpoch = 23;
  servingRuntimeState.plan.statefulTopology.servingMode = StatefulTopologyServingMode::serve;
  servingRuntimeState.plan.advertisements.emplace(
      servingRuntimeState.plan.statefulMeshRoles.client,
      Advertisement(servingRuntimeState.plan.statefulMeshRoles.client,
                    ContainerState::healthy,
                    ContainerState::destroying,
                    1));
  servingRuntimeState.plan.credentialBundle.apiCredentials[0].material.assign(
      "serving-runtime-private-secret"_ctv);
  storedSnapshot.masterAuthority.servingRuntimeStates.push_back(servingRuntimeState);
  for (uint32_t index = 1; index < 3; ++index)
  {
    BrainReplicatedContainerRuntimeState peer = servingRuntimeState;
    peer.machineUUID += index;
    peer.plan.uuid += index;
    peer.plan.advertisements.clear();
    storedSnapshot.masterAuthority.servingRuntimeStates.push_back(std::move(peer));
  }
  ProdigyStatefulServingAuthority servingAuthority = {};
  servingAuthority.deploymentID = servingRuntimeState.plan.config.deploymentID();
  servingAuthority.applicationID = servingRuntimeState.plan.config.applicationID;
  servingAuthority.operationID = 0x901239;
  servingAuthority.revision = storedSnapshot.masterAuthority.runtimeState.generation;
  servingAuthority.phase = StatefulWorkerTopologyUpgradePhase::none;
  servingAuthority.sourceEpoch = 23;
  servingAuthority.targetEpoch = 23;
  servingAuthority.targetConfig = servingRuntimeState.plan.config;
  for (const auto& state : storedSnapshot.masterAuthority.servingRuntimeStates)
  {
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = state.plan.uuid;
    member.machineUUID = state.machineUUID;
    member.shardGroup = state.plan.shardGroup;
    member.advertiseClient = state.plan.advertisements.contains(
        state.plan.statefulMeshRoles.client);
    suite.expect(prodigyStatefulServingRuntimeDigest(state, member.planSHA256),
                 "persistent_snapshot_hashes_serving_runtime_descriptor");
    servingAuthority.members.push_back(std::move(member));
  }
  storedSnapshot.masterAuthority.runtimeState.statefulServingAuthorities.push_back(
      std::move(servingAuthority));
  {
    // The retired cross-cluster data-authority phase keeps its slot; a
    // persisted authority naming it must not decode.
    ProdigyMasterAuthorityRuntimeState retired = storedSnapshot.masterAuthority.runtimeState;
    retired.statefulServingAuthorities.back().phase = StatefulWorkerTopologyUpgradePhase::reserved3;
    String retiredBytes = {};
    ProdigyMasterAuthorityRuntimeState retiredDecoded = {};
    suite.expect(BitseryEngine::serialize(retiredBytes, retired) &&
                     !BitseryEngine::deserializeSafe(retiredBytes, retiredDecoded),
                 "persistent_snapshot_rejects_retired_stateful_data_authority_phase");
  }
  ProdigyDeploymentPlacementPolicy persistedPlacement = {};
  persistedPlacement.applicationID = storedPlan.config.applicationID;
  persistedPlacement.versionID = storedPlan.config.versionID;
  persistedPlacement.operationID.assign("00000000-0000-4000-8000-000000000901"_ctv);
  persistedPlacement.eligibleMachineUUIDs.push_back(runtimeContainerState.machineUUID);
  persistedPlacement.eligibleMachineUUIDs.push_back(servingRuntimeState.machineUUID);
  suite.expect(prodigyDeploymentPlacementPolicyValid(persistedPlacement),
               "persistent_snapshot_builds_valid_p6_placement_tail");
  storedSnapshot.masterAuthority.runtimeState.deploymentPlacementPolicies.push_back(persistedPlacement);
  DeploymentPlan persistedAdmissionPlan = {};
  persistedAdmissionPlan.config.type = ApplicationType::stateless;
  persistedAdmissionPlan.config.applicationID = uint16_t(applicationID + 1);
  persistedAdmissionPlan.config.versionID = 78;
  persistedAdmissionPlan.config.containerBlobSHA256.assign(
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  persistedAdmissionPlan.config.containerBlobBytes = 4096;
  persistedAdmissionPlan.isStateful = false;
  persistedAdmissionPlan.stateless.nBase = 1;
  persistedAdmissionPlan.hasApiCredentialPolicy = true;
  persistedAdmissionPlan.apiCredentialPolicy.applicationID = persistedAdmissionPlan.config.applicationID;
  Wormhole persistedAdmissionEndpoint = {};
  persistedAdmissionEndpoint.source = ExternalAddressSource::registeredRoutablePrefix;
  persistedAdmissionEndpoint.routablePrefixUUID = uint128_t(0x901241);
  persistedAdmissionEndpoint.layer4 = IPPROTO_TCP;
  persistedAdmissionEndpoint.externalPort = 443;
  persistedAdmissionEndpoint.containerPort = 8443;
  persistedAdmissionPlan.wormholes.push_back(persistedAdmissionEndpoint);
  String persistedAdmissionPlanBytes = {}, persistedAdmissionPlanSHA256 = {}, persistedAdmissionHashFailure = {};
  BitseryEngine::serialize(persistedAdmissionPlanBytes, persistedAdmissionPlan);
  suite.expect(prodigyComputeSHA256Hex(
                   persistedAdmissionPlanBytes, persistedAdmissionPlanSHA256, &persistedAdmissionHashFailure),
               "persistent_snapshot_hashes_p6_admission_plan");
  storedSnapshot.masterAuthority.deploymentPlans.insert_or_assign(
      persistedAdmissionPlan.config.deploymentID(), persistedAdmissionPlan);
  for (uint128_t machineUUID : {uint128_t(0x901001), uint128_t(0x901002), uint128_t(0x901003)})
  {
    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID = machineUUID;
    witness.bundleRegistered = machineUUID != uint128_t(0x901002);
    witness.containerBootstraps.push_back(retainedBootstrapBytes);
    storedSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.push_back(std::move(witness));
  }
  storedSnapshot.masterAuthority.runtimeState.nextPendingAddMachinesOperationID = 9;
  ProdigyPendingAddMachinesOperation pendingAddMachinesOperation = {};
  pendingAddMachinesOperation.operationID = 7;
  pendingAddMachinesOperation.request.bootstrapSshUser.assign("root"_ctv);
  pendingAddMachinesOperation.request.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestClientSSHPrivateKeyPath(),
          pendingAddMachinesOperation.request.bootstrapSshKeyPackage,
          &parseFailure),
      "persistent_snapshot_reads_pending_bootstrap_ssh_key_package");
  pendingAddMachinesOperation.request.bootstrapSshHostKeyPackage = storedSnapshot.brainConfig.bootstrapSshHostKeyPackage;
  pendingAddMachinesOperation.request.remoteProdigyPath.assign("/usr/local/bin/prodigy"_ctv);
  pendingAddMachinesOperation.request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  pendingAddMachinesOperation.request.clusterUUID = 0x22002200;
  pendingAddMachinesOperation.plannedTopology = storedSnapshot.topology;
  pendingAddMachinesOperation.plannedTopology.machines.push_back(ClusterMachine {});
  ClusterMachine& plannedMachine = pendingAddMachinesOperation.plannedTopology.machines.back();
  plannedMachine.source = ClusterMachineSource::created;
  plannedMachine.backing = ClusterMachineBacking::cloud;
  plannedMachine.kind = config.kind;
  plannedMachine.lifetime = MachineLifetime::owned;
  plannedMachine.isBrain = true;
  plannedMachine.hasCloud = true;
  plannedMachine.cloud.schema.assign(config.slug);
  plannedMachine.cloud.providerMachineType.assign("n2-standard-4"_ctv);
  plannedMachine.uuid = storedLocalBrainState.uuid + 12;
  prodigyAppendUniqueClusterMachineAddress(plannedMachine.addresses.privateAddresses, "10.0.0.12"_ctv, 24, "10.0.0.1"_ctv);
  plannedMachine.ssh.address.assign("10.0.0.12"_ctv);
  plannedMachine.ssh.port = 22;
  plannedMachine.ssh.user.assign("root"_ctv);
  plannedMachine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  plannedMachine.ssh.hostPublicKeyOpenSSH = storedSnapshot.brainConfig.bootstrapSshHostKeyPackage.publicKeyOpenSSH;
  plannedMachine.cloud.cloudID.assign("789654123000112"_ctv);
  pendingAddMachinesOperation.machinesToBootstrap.push_back(plannedMachine);
  pendingAddMachinesOperation.resumeAttempts = 2;
  pendingAddMachinesOperation.updatedAtMs = 123'456'812;
  pendingAddMachinesOperation.lastFailure.assign("waiting for promotion"_ctv);
  storedSnapshot.masterAuthority.runtimeState.pendingAddMachinesOperations.push_back(pendingAddMachinesOperation);
  ProdigyStatefulWorkerTopologyUpgradeOperation topologyUpgradeOperation = {};
  topologyUpgradeOperation.deploymentID = storedPlan.config.deploymentID();
  topologyUpgradeOperation.applicationID = applicationID;
  topologyUpgradeOperation.operationID = 17;
  topologyUpgradeOperation.phase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
  topologyUpgradeOperation.sourceWorkerCount = 1;
  topologyUpgradeOperation.targetWorkerCount = 1;
  topologyUpgradeOperation.sourceEpoch = 1;
  topologyUpgradeOperation.targetEpoch = 2222;
  topologyUpgradeOperation.targetLogicalCores = 2;
  topologyUpgradeOperation.targetMemoryMB = 512;
  topologyUpgradeOperation.targetStorageMB = 64;
  topologyUpgradeOperation.lockedShardGroups.push_back(0);
  topologyUpgradeOperation.updatedAtMs = 123'456'813;
  storedSnapshot.masterAuthority.runtimeState.statefulWorkerTopologyUpgradeOperations.push_back(topologyUpgradeOperation);
  ProdigyDeferredStatefulScaleIntent deferredScaleIntent = {};
  deferredScaleIntent.deploymentID = storedPlan.config.deploymentID();
  deferredScaleIntent.applicationID = applicationID;
  deferredScaleIntent.targetShardGroups = 2;
  deferredScaleIntent.targetLogicalCores = 4;
  deferredScaleIntent.targetMemoryMB = 768;
  deferredScaleIntent.targetStorageMB = 96;
  deferredScaleIntent.updatedAtMs = 123'456'814;
  storedSnapshot.masterAuthority.runtimeState.deferredStatefulScaleIntents.push_back(deferredScaleIntent);
  {
    // The serving decision and the deferred scaler intent precede both v38 slots.
    ProdigyMasterAuthorityRuntimeState authority = storedSnapshot.masterAuthority.runtimeState;
    authority.mothershipManagementEndpoint = managementEndpointFixture();
    authority.lateLaunchHealthGraces.push_back(
        {uint128_t(0x38B1), deferredScaleIntent.deploymentID, 1'800'000'000'002});
    String bytes = {};
    ProdigyMasterAuthorityRuntimeState decoded = {};
    suite.expect(BitseryEngine::serialize(bytes, authority) && masterAuthorityRecordVersion(bytes) == 38 &&
                     BitseryEngine::deserializeSafe(bytes, decoded) && decoded == authority,
                 "authority_v38_preserves_serving_members_topology_and_deferred_scaler_intent");
  }
  RoutableResourceLease storedLease = {};
  storedLease.kind = RoutableResourceLeaseKind::dnsRecord;
  storedLease.owner.applicationID = applicationID;
  storedLease.owner.deploymentID = storedPlan.config.deploymentID();
  storedLease.owner.lineageID = storedPlan.config.deploymentID();
  storedLease.owner.name.assign("public-api"_ctv);
  storedLease.registeredPrefixUUID = 0xFACE44;
  storedLease.address = IPAddress("198.51.100.44", false);
  storedLease.dnsProvider.assign("cloudflare"_ctv);
  storedLease.dnsZone.assign("example.com"_ctv);
  storedLease.dnsName.assign("api.example.com"_ctv);
  storedLease.dnsType.assign("A"_ctv);
  storedSnapshot.masterAuthority.runtimeState.routableResourceLeases.push_back(storedLease);

  String publicTlsPrivateKeyNeedle = {};
  publicTlsPrivateKeyNeedle.assign("public-tls-private-key-material"_ctv);
  PublicTlsCertificateState storedPublicTls = {};
  storedPublicTls.spec.applicationID = applicationID;
  storedPublicTls.spec.deploymentID = storedPlan.config.deploymentID();
  storedPublicTls.spec.wormholeName.assign("public-api-quic"_ctv);
  storedPublicTls.spec.identityName.assign("public-api-quic-public"_ctv);
  storedPublicTls.spec.domains.push_back("api.example.com"_ctv);
  storedPublicTls.spec.issuer.assign("letsencrypt"_ctv);
  storedPublicTls.spec.keyType.assign("ecdsa"_ctv);
  storedPublicTls.spec.dnsProvider.assign("cloudflare"_ctv);
  storedPublicTls.spec.dnsCredentialName.assign("prod-dns"_ctv);
  storedPublicTls.spec.dnsZone.assign("example.com"_ctv);
  storedPublicTls.spec.dnsTTL = 60;
  storedPublicTls.identity.name.assign("public-api-quic-public"_ctv);
  storedPublicTls.identity.generation = 5;
  storedPublicTls.identity.notBeforeMs = 1'700'000'000'000;
  storedPublicTls.identity.notAfterMs = 1'700'086'400'000;
  storedPublicTls.identity.certPem.assign("public-cert-pem"_ctv);
  storedPublicTls.identity.keyPem = publicTlsPrivateKeyNeedle;
  storedPublicTls.identity.chainPem.assign("public-chain-pem"_ctv);
  storedPublicTls.identity.dnsSans.push_back("api.example.com"_ctv);
  storedPublicTls.certbotCertName.assign("app-public-api-quic"_ctv);
  storedPublicTls.lineagePath.assign("/var/lib/prodigy/certbot/cluster/config/live/app-public-api-quic"_ctv);
  storedPublicTls.generation = 5;
  storedPublicTls.nextRenewAtMs = prodigyCertificateRenewAtMs(storedPublicTls.identity.notBeforeMs, storedPublicTls.identity.notAfterMs, storedPublicTls.spec.renewAfterLifetimePermille);
  storedPublicTls.lastAttemptMs = 1'700'010'000'000;
  storedPublicTls.lastSuccessMs = 1'700'010'001'000;
  storedSnapshot.masterAuthority.runtimeState.publicTlsCertificates.push_back(storedPublicTls);

  PrivateTlsVaultLifecycleState storedPrivateLifecycle = {};
  storedPrivateLifecycle.applicationID = applicationID;
  storedPrivateLifecycle.factoryGeneration = storedFactory.factoryGeneration;
  storedPrivateLifecycle.rootNotBeforeMs = 1'700'000'000'000;
  storedPrivateLifecycle.rootNotAfterMs = 1'725'920'000'000;
  storedPrivateLifecycle.intermediateNotBeforeMs = 1'700'000'000'000;
  storedPrivateLifecycle.intermediateNotAfterMs = 1'708'640'000'000;
  storedPrivateLifecycle.leafNotBeforeMs = 1'700'000'000'000;
  storedPrivateLifecycle.leafNotAfterMs = 1'701'296'000'000;
  storedPrivateLifecycle.leafNextRenewAtMs = prodigyCertificateRenewAtMs(storedPrivateLifecycle.leafNotBeforeMs, storedPrivateLifecycle.leafNotAfterMs, prodigyDefaultCertificateRenewAfterLifetimePermille);
  storedPrivateLifecycle.nextRenewAtMs = prodigyEarliestPositiveMs(
      prodigyCertificateRenewAtMs(storedPrivateLifecycle.intermediateNotBeforeMs, storedPrivateLifecycle.intermediateNotAfterMs, prodigyDefaultCertificateRenewAfterLifetimePermille),
      storedPrivateLifecycle.leafNextRenewAtMs);
  storedSnapshot.masterAuthority.runtimeState.privateTlsVaultLifecycles.push_back(storedPrivateLifecycle);

  ProdigyMetricSample metricA = {};
  metricA.ms = 1'700'000'001'000;
  metricA.deploymentID = storedPlan.config.deploymentID();
  metricA.containerUUID = storedLocalBrainState.uuid + 10;
  metricA.metricKey = ProdigyMetrics::runtimeContainerCpuUtilPctKey();
  metricA.value = 42.5f;
  storedSnapshot.metricSamples.push_back(metricA);

  ProdigyMetricSample metricB = {};
  metricB.ms = 1'700'000'002'000;
  metricB.deploymentID = storedPlan.config.deploymentID();
  metricB.containerUUID = storedLocalBrainState.uuid + 11;
  metricB.metricKey = ProdigyMetrics::runtimeContainerMemoryUtilPctKey();
  metricB.value = 64.0f;
  storedSnapshot.metricSamples.push_back(metricB);

  ProdigyPersistentBrainSnapshot expectedManagedSnapshot = storedSnapshot;
  prodigyStripManagedCloudBootstrapCredentials(expectedManagedSnapshot.brainConfig.runtimeEnvironment);

  // Hash-table iteration order is not a persistence identity.  The full
  // runtime plan carries the same unordered pairing owner as retained
  // bootstraps, so equality must remain stable after a decoded reordering.
  ProdigyPersistentBrainSnapshot reorderedRuntimeSnapshot = expectedManagedSnapshot;
  auto& reorderedPairings = reorderedRuntimeSnapshot.masterAuthority.containerRuntimeStates[0].plan.subscriptionPairings;
  Vector<std::pair<uint64_t, Vector<SubscriptionPairing>>> pairingEntries = {};
  for (const auto& [service, pairings] : reorderedPairings)
  {
    pairingEntries.emplace_back(service, pairings);
  }
  reorderedPairings.clear();
  for (auto iterator = pairingEntries.rbegin(); iterator != pairingEntries.rend(); ++iterator)
  {
    for (const SubscriptionPairing& pairing : iterator->second)
    {
      reorderedPairings.insert(iterator->first, pairing);
    }
  }
  suite.expect(prodigyPersistentBrainSnapshotsEqual(expectedManagedSnapshot, reorderedRuntimeSnapshot),
               "persistent_snapshot_runtime_pairings_roundtrip_equality_is_order_independent");

  ProdigyPersistentBrainSnapshot captureRichSnapshot = storedSnapshot;
  MachineToolCapture hardwareCapture = {};
  hardwareCapture.tool = "lscpu"_ctv;
  hardwareCapture.phase = "inventory"_ctv;
  hardwareCapture.command = "lscpu --json"_ctv;
  hardwareCapture.output = "cpu capture output that should not persist"_ctv;
  hardwareCapture.exitCode = 0;
  hardwareCapture.attempted = true;
  hardwareCapture.succeeded = true;
  captureRichSnapshot.topology.machines[0].hardware.captures.push_back(hardwareCapture);
  captureRichSnapshot.topology.machines[0].hardware.cpu.captures.push_back(hardwareCapture);

  ProdigyPersistentBrainSnapshot expectedCaptureStrippedSnapshot = captureRichSnapshot;
  prodigyStripManagedCloudBootstrapCredentials(expectedCaptureStrippedSnapshot.brainConfig.runtimeEnvironment);
  prodigyStripMachineHardwareCapturesFromClusterTopology(expectedCaptureStrippedSnapshot.topology);

  {
    String commitDbPath = dbPath;
    commitDbPath.append(".brain-commit-success"_ctv);
    suite.expect(cleanupPersistentStateRoots(commitDbPath), "brain_commit_success_cleanup_before");

    ProdigyPersistentStateStore store(commitDbPath);
    ProdigyPersistentBrainSnapshot cachedSnapshot = {};
    ProdigyPersistentBootState cachedBootState = {};
    bool haveCachedSnapshot = false;
    String failure = {};
    const ProdigyBrainSnapshotCommitResult result = prodigyCommitBrainSnapshot(
        store,
        storedSnapshot,
        storedBootState,
        cachedSnapshot,
        cachedBootState,
        haveCachedSnapshot,
        failure);

    suite.expect(result == ProdigyBrainSnapshotCommitResult::snapshotAndBootStateCommitted, "brain_commit_success_result");
    suite.expect(haveCachedSnapshot, "brain_commit_success_marks_cache_current");
    suite.expect(equalBrainSnapshots(storedSnapshot, cachedSnapshot), "brain_commit_success_updates_snapshot_cache");
    suite.expect(equalBootStates(storedBootState, cachedBootState), "brain_commit_success_updates_boot_cache");
    suite.expect(failure.size() == 0, "brain_commit_success_clears_failure");

    uint128_t storedClusterUUID = 0;
    suite.expect(store.readStoredClusterUUID(storedClusterUUID, &failure) &&
                     storedClusterUUID == storedSnapshot.brainConfig.clusterUUID,
                 "brain_commit_success_reads_public_snapshot_cluster_uuid");

    ProdigyPersistentBrainSnapshot loadedSnapshot = {};
    ProdigyPersistentBootState loadedBootState = {};
    suite.expect(store.loadBrainSnapshot(loadedSnapshot, &failure), "brain_commit_success_loads_snapshot");
    suite.expect(equalBrainSnapshots(expectedManagedSnapshot, loadedSnapshot), "brain_commit_success_snapshot_roundtrip");
    suite.expect(store.loadBootState(loadedBootState, &failure), "brain_commit_success_loads_boot_state");
    suite.expect(equalBootStates(expectedManagedBootState, loadedBootState), "brain_commit_success_boot_state_roundtrip");
    store.close();
    suite.expect(cleanupPersistentStateRoots(commitDbPath), "brain_commit_success_cleanup_after");
  }

  {
    String blockedParentPath = dbPath;
    blockedParentPath.append(".brain-commit-snapshot-failure"_ctv);
    suite.expect(cleanupPersistentStateRoots(blockedParentPath), "brain_commit_snapshot_failure_cleanup_before");
    FILE *blocker = std::fopen(blockedParentPath.c_str(), "wb");
    suite.expect(blocker != nullptr, "brain_commit_snapshot_failure_blocker_created");
    if (blocker)
    {
      std::fclose(blocker);
    }

    String blockedDbPath = blockedParentPath;
    blockedDbPath.append("/db"_ctv);
    ProdigyPersistentStateStore store(blockedDbPath);
    ProdigyPersistentBrainSnapshot cachedSnapshot = storedSnapshot;
    cachedSnapshot.topology.version += 100;
    const ProdigyPersistentBrainSnapshot expectedCachedSnapshot = cachedSnapshot;
    ProdigyPersistentBootState cachedBootState = storedBootState;
    cachedBootState.initialTopology.version += 100;
    const ProdigyPersistentBootState expectedCachedBootState = cachedBootState;
    bool haveCachedSnapshot = true;
    String failure = {};
    const ProdigyBrainSnapshotCommitResult result = prodigyCommitBrainSnapshot(
        store,
        storedSnapshot,
        storedBootState,
        cachedSnapshot,
        cachedBootState,
        haveCachedSnapshot,
        failure);

    suite.expect(result == ProdigyBrainSnapshotCommitResult::snapshotFailed, "brain_commit_snapshot_failure_result");
    suite.expect(haveCachedSnapshot, "brain_commit_snapshot_failure_preserves_cache_presence");
    suite.expect(equalBrainSnapshots(expectedCachedSnapshot, cachedSnapshot), "brain_commit_snapshot_failure_preserves_snapshot_cache");
    suite.expect(equalBootStates(expectedCachedBootState, cachedBootState), "brain_commit_snapshot_failure_preserves_boot_cache");
    suite.expect(failure.size() > 0, "brain_commit_snapshot_failure_reports_reason");
    store.close();
    suite.expect(cleanupPersistentStateRoots(blockedParentPath), "brain_commit_snapshot_failure_cleanup_after");
  }

  {
    String commitDbPath = dbPath;
    commitDbPath.append(".brain-commit-boot-failure"_ctv);
    suite.expect(cleanupPersistentStateRoots(commitDbPath), "brain_commit_boot_failure_cleanup_before");
    String failure = {};
    suite.expect(
        writeRawTidesDBRecord(commitDbPath, "boot"_ctv, "local"_ctv, "x"_ctv, &failure),
        "brain_commit_boot_failure_corrupts_derivative_record");

    ProdigyPersistentStateStore store(commitDbPath);
    ProdigyPersistentBrainSnapshot committedSnapshot = storedSnapshot;
    committedSnapshot.topology.version += 200;
    ProdigyPersistentBrainSnapshot expectedStoredSnapshot = committedSnapshot;
    prodigyStripManagedCloudBootstrapCredentials(expectedStoredSnapshot.brainConfig.runtimeEnvironment);
    ProdigyPersistentBrainSnapshot cachedSnapshot = storedSnapshot;
    ProdigyPersistentBootState cachedBootState = storedBootState;
    cachedBootState.initialTopology.version += 200;
    const ProdigyPersistentBootState expectedCachedBootState = cachedBootState;
    bool haveCachedSnapshot = false;
    const ProdigyBrainSnapshotCommitResult result = prodigyCommitBrainSnapshot(
        store,
        committedSnapshot,
        storedBootState,
        cachedSnapshot,
        cachedBootState,
        haveCachedSnapshot,
        failure);

    suite.expect(result == ProdigyBrainSnapshotCommitResult::snapshotCommittedBootStateFailed, "brain_commit_boot_failure_result");
    suite.expect(haveCachedSnapshot, "brain_commit_boot_failure_marks_snapshot_cache_current");
    suite.expect(equalBrainSnapshots(committedSnapshot, cachedSnapshot), "brain_commit_boot_failure_updates_snapshot_cache");
    suite.expect(equalBootStates(expectedCachedBootState, cachedBootState), "brain_commit_boot_failure_preserves_boot_cache");
    suite.expect(failure.equals("invalid persistent boot state"_ctv), "brain_commit_boot_failure_reports_derivative_failure");

    ProdigyPersistentBrainSnapshot loadedSnapshot = {};
    suite.expect(store.loadBrainSnapshot(loadedSnapshot, &failure), "brain_commit_boot_failure_loads_committed_snapshot");
    suite.expect(equalBrainSnapshots(expectedStoredSnapshot, loadedSnapshot), "brain_commit_boot_failure_snapshot_is_authoritative");
    store.close();
    suite.expect(cleanupPersistentStateRoots(commitDbPath), "brain_commit_boot_failure_cleanup_after");
  }

  {
    ProdigyPersistentBrainSnapshot cachedSnapshot = {};
    ProdigyPersistentBrainSnapshot initialSnapshot = expectedManagedSnapshot;
    prodigyReplaceCachedBrainSnapshot(cachedSnapshot, std::move(initialSnapshot));
    suite.expect(equalBrainSnapshots(expectedManagedSnapshot, cachedSnapshot), "cached_snapshot_replace_initial");

    ProdigyPersistentBrainSnapshot expectedReplacementSnapshot = expectedManagedSnapshot;
    expectedReplacementSnapshot.brainPeers.pop_back();
    expectedReplacementSnapshot.topology.version += 1;
    expectedReplacementSnapshot.masterAuthority.deploymentPlans.clear();
    expectedReplacementSnapshot.masterAuthority.failedDeployments.clear();
    DeploymentPlan replacementPlan = storedPlan;
    replacementPlan.config.applicationID = uint16_t(applicationID + 1);
    replacementPlan.config.versionID += 1;
    expectedReplacementSnapshot.masterAuthority.deploymentPlans.insert_or_assign(replacementPlan.config.deploymentID(), replacementPlan);
    expectedReplacementSnapshot.masterAuthority.failedDeployments.insert_or_assign(replacementPlan.config.deploymentID(), reasonOnlyFailedDeployment("replacement failure"));
    expectedReplacementSnapshot.masterAuthority.runtimeState.generation += 1;
    expectedReplacementSnapshot.metricSamples.clear();
    expectedReplacementSnapshot.metricSamples.push_back(metricB);

    ProdigyPersistentBrainSnapshot replacementSnapshot = expectedReplacementSnapshot;
    prodigyReplaceCachedBrainSnapshot(cachedSnapshot, std::move(replacementSnapshot));
    suite.expect(equalBrainSnapshots(expectedReplacementSnapshot, cachedSnapshot), "cached_snapshot_replace_overwrites_previous");
    suite.expect(
        cachedSnapshot.masterAuthority.deploymentPlans.contains(storedPlan.config.deploymentID()) == false,
        "cached_snapshot_replace_drops_previous_deployment_plan");
  }

  {
    // The retired tunnel-gateway server key slot follows the transport root
    // key in the secret sidecar. It is written empty and rejected when set.
    ProdigyPersistentBrainSnapshotSecrets secrets = {};
    secrets.transportTLSAuthorityClusterRootKeyPem.assign("retired-slot-root-key-needle"_ctv);
    String secretBytes = {};
    BitseryEngine::serialize(secretBytes, secrets);
    const char *needle = static_cast<const char *>(memmem(secretBytes.data(), secretBytes.size(),
                                                          "retired-slot-root-key-needle", 28));
    ProdigyPersistentBrainSnapshotSecrets decodedSecrets = {};
    suite.expect(needle != nullptr && BitseryEngine::deserializeSafe(secretBytes, decodedSecrets),
                 "snapshot_secrets_write_empty_retired_tunnel_gateway_key");
    if (needle != nullptr)
    {
      const uint64_t offset = uint64_t(needle - reinterpret_cast<const char *>(secretBytes.data())) + 28;
      suite.expect(secretBytes[offset] == 0, "snapshot_secrets_retired_tunnel_gateway_key_slot_is_empty");
      String live = {};
      live.append(secretBytes.data(), offset);
      live.append(char(1));
      live.append('k');
      live.append(secretBytes.data() + offset + 1, secretBytes.size() - offset - 1);
      suite.expect(BitseryEngine::deserializeSafe(live, decodedSecrets) == false,
                   "snapshot_secrets_reject_live_retired_tunnel_gateway_key");
    }
  }

  {
    ProdigyPersistentBrainSnapshot publicSnapshot = {};
    ProdigyPersistentBrainSnapshotSecrets extractedSecrets = {};
    ProdigyPersistentBrainSnapshot extractionSource = expectedManagedSnapshot;
    String extractionFailure = {};
    suite.expect(
        prodigyExtractPersistentBrainSnapshotSecrets(
            std::move(extractionSource), publicSnapshot, extractedSecrets, &extractionFailure),
        "extract_snapshot_secrets_moves_retirement_bootstrap_to_private_sidecar");

    auto publicRetirementCarrier = publicSnapshot.masterAuthority.runtimeState.taskExecutions.find(
        prodigyContainerRetirementJournalExecutionID);
    ProdigyContainerRetirementJournal publicRetirementJournal = {};
    suite.expect(
        publicRetirementCarrier != publicSnapshot.masterAuthority.runtimeState.taskExecutions.end() &&
            prodigyParsePersistentContainerRetirementDescriptor(
                publicRetirementCarrier->second, publicRetirementJournal) &&
            publicRetirementJournal.intents.size() == 1 &&
            publicRetirementJournal.intents[0].bootstrap.empty(),
        "extract_snapshot_secrets_keeps_retirement_public_identity_descriptor_only");
    suite.expect(
        extractedSecrets.containerRetirementBootstrapSecrets.size() == 1 &&
            extractedSecrets.containerRetirementBootstrapSecrets[0].bootstrap.equals(retirementBootstrapBytes),
        "extract_snapshot_secrets_captures_retirement_bootstrap_private_payload");
    suite.expect(
        publicSnapshot.masterAuthority.servingRuntimeStates.size() == 3 &&
            publicSnapshot.masterAuthority.servingRuntimeStates[0].machineUUID == servingRuntimeState.machineUUID &&
            publicSnapshot.masterAuthority.servingRuntimeStates[0].plan.uuid == servingRuntimeState.plan.uuid &&
            publicSnapshot.masterAuthority.servingRuntimeStates[0].plan.config.deploymentID() == servingRuntimeState.plan.config.deploymentID() &&
            publicSnapshot.masterAuthority.servingRuntimeStates[0].plan.shardGroup == servingRuntimeState.plan.shardGroup &&
            publicSnapshot.masterAuthority.servingRuntimeStates[0].plan.credentialBundle.apiCredentials.empty(),
        "extract_snapshot_secrets_keeps_serving_runtime_public_identity_descriptor_only");
    suite.expect(
        extractedSecrets.servingRuntimeStateSecrets.size() == 3 &&
            prodigyPersistentContainerRuntimeStateEqual(
                extractedSecrets.servingRuntimeStateSecrets[0].runtimeState, servingRuntimeState),
        "extract_snapshot_secrets_captures_serving_runtime_private_payload");

    suite.expect(publicSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps.empty(),
                 "extract_snapshot_secrets_scrubs_retained_container_bootstraps");
    suite.expect(extractedSecrets.localContainerBootstraps ==
                     expectedManagedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps,
                 "extract_snapshot_secrets_preserves_exact_retained_container_bootstraps");
    suite.expect(publicSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.empty() &&
                     extractedSecrets.machineRecoveryWitnesses ==
                         expectedManagedSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses,
                 "extract_snapshot_secrets_moves_all_machine_recovery_inventory_to_private_sidecar");
    suite.expect(
        publicSnapshot.masterAuthority.containerRuntimeStates.size() == 1 &&
            publicSnapshot.masterAuthority.containerRuntimeStates[0].machineUUID ==
                expectedManagedSnapshot.masterAuthority.containerRuntimeStates[0].machineUUID &&
            publicSnapshot.masterAuthority.containerRuntimeStates[0].plan.uuid ==
                expectedManagedSnapshot.masterAuthority.containerRuntimeStates[0].plan.uuid &&
            publicSnapshot.masterAuthority.containerRuntimeStates[0].plan.hasCredentialBundle == false &&
            publicSnapshot.masterAuthority.containerRuntimeStates[0].plan.subscriptionPairings.size() == 0,
        "extract_snapshot_secrets_leaves_runtime_container_identity_placeholder");
    suite.expect(
        extractedSecrets.containerRuntimeStateSecrets.size() == 1 &&
            extractedSecrets.containerRuntimeStateSecrets[0].machineUUID ==
                expectedManagedSnapshot.masterAuthority.containerRuntimeStates[0].machineUUID &&
            extractedSecrets.containerRuntimeStateSecrets[0].containerUUID ==
                expectedManagedSnapshot.masterAuthority.containerRuntimeStates[0].plan.uuid &&
            prodigyPersistentContainerRuntimeStateEqual(
                extractedSecrets.containerRuntimeStateSecrets[0].runtimeState,
                expectedManagedSnapshot.masterAuthority.containerRuntimeStates[0]),
        "extract_snapshot_secrets_moves_full_runtime_container_record_to_private_sidecar");
    {
      ProdigyPersistentBrainSnapshot twoRuntimeRecords = expectedManagedSnapshot;
      BrainReplicatedContainerRuntimeState firstRuntimeRecord =
          twoRuntimeRecords.masterAuthority.containerRuntimeStates[0];
      firstRuntimeRecord.machineUUID = uint128_t(0x72900001);
      firstRuntimeRecord.plan.uuid = uint128_t(0x72910001);
      firstRuntimeRecord.plan.credentialBundle.apiCredentials[0].material.assign(
          "runtime-sidecar-credential-a"_ctv);
      firstRuntimeRecord.plan.subscriptionPairings.clear();
      SubscriptionPairing firstRuntimePairing = {};
      firstRuntimePairing.secret = uint128_t(0x72920001);
      firstRuntimePairing.address = uint128_t(0x72930001);
      firstRuntimePairing.service = uint64_t(0x72940001);
      firstRuntimePairing.port = 17001;
      firstRuntimeRecord.plan.subscriptionPairings.insert(0x72950001, firstRuntimePairing);
      firstRuntimeRecord.plan.wormholes.clear();
      Wormhole firstRuntimeWormhole = {};
      firstRuntimeWormhole.name.assign("sidecar-a"_ctv);
      firstRuntimeWormhole.externalPort = 17001;
      firstRuntimeWormhole.containerPort = 17001;
      firstRuntimeWormhole.layer4 = 17;
      firstRuntimeWormhole.isQuic = true;
      firstRuntimeWormhole.hasQuicCidKeyState = true;
      firstRuntimeWormhole.quicCidKeyState.rotationHours = 48;
      firstRuntimeWormhole.quicCidKeyState.activeKeyIndex = 1;
      firstRuntimeWormhole.quicCidKeyState.rotatedAtMs = 1'700'729'001'000;
      firstRuntimeWormhole.quicCidKeyState.keyMaterialByIndex[0] = uint128_t(0x72960001);
      firstRuntimeWormhole.quicCidKeyState.keyMaterialByIndex[1] = uint128_t(0x72960002);
      firstRuntimeRecord.plan.wormholes.push_back(firstRuntimeWormhole);

      BrainReplicatedContainerRuntimeState secondRuntimeRecord = firstRuntimeRecord;
      secondRuntimeRecord.machineUUID = uint128_t(0x72900002);
      secondRuntimeRecord.plan.uuid = uint128_t(0x72910002);
      secondRuntimeRecord.plan.credentialBundle.apiCredentials[0].material.assign(
          "runtime-sidecar-credential-b"_ctv);
      secondRuntimeRecord.plan.subscriptionPairings.clear();
      SubscriptionPairing secondRuntimePairing = {};
      secondRuntimePairing.secret = uint128_t(0x72920002);
      secondRuntimePairing.address = uint128_t(0x72930002);
      secondRuntimePairing.service = uint64_t(0x72940002);
      secondRuntimePairing.port = 17002;
      secondRuntimeRecord.plan.subscriptionPairings.insert(0x72950002, secondRuntimePairing);
      secondRuntimeRecord.plan.wormholes[0].name.assign("sidecar-b"_ctv);
      secondRuntimeRecord.plan.wormholes[0].externalPort = 17002;
      secondRuntimeRecord.plan.wormholes[0].containerPort = 17002;
      secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.rotationHours = 72;
      secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.activeKeyIndex = 0;
      secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.rotatedAtMs = 1'700'729'002'000;
      secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.keyMaterialByIndex[0] = uint128_t(0x72960003);
      secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.keyMaterialByIndex[1] = uint128_t(0x72960004);
      twoRuntimeRecords.masterAuthority.containerRuntimeStates.clear();
      twoRuntimeRecords.masterAuthority.containerRuntimeStates.push_back(firstRuntimeRecord);
      twoRuntimeRecords.masterAuthority.containerRuntimeStates.push_back(secondRuntimeRecord);

      ProdigyPersistentBrainSnapshot publicTwoRuntimeRecords = {};
      ProdigyPersistentBrainSnapshotSecrets twoRuntimeRecordSecrets = {};
      prodigyExtractPersistentBrainSnapshotSecrets(
          std::move(twoRuntimeRecords), publicTwoRuntimeRecords, twoRuntimeRecordSecrets);
      String rawPublicTwoRuntimeRecords = {};
      String rawTwoRuntimeRecordSecrets = {};
      BitseryEngine::serialize(rawPublicTwoRuntimeRecords, publicTwoRuntimeRecords);
      BitseryEngine::serialize(rawTwoRuntimeRecordSecrets, twoRuntimeRecordSecrets);
      String firstRuntimePairingNeedle = {};
      firstRuntimePairingNeedle.assign(
          reinterpret_cast<const char *>(&firstRuntimePairing.secret), sizeof(firstRuntimePairing.secret));
      String secondRuntimePairingNeedle = {};
      secondRuntimePairingNeedle.assign(
          reinterpret_cast<const char *>(&secondRuntimePairing.secret), sizeof(secondRuntimePairing.secret));
      String firstRuntimeCidNeedle = {};
      firstRuntimeCidNeedle.assign(
          reinterpret_cast<const char *>(&firstRuntimeWormhole.quicCidKeyState.keyMaterialByIndex[0]),
          sizeof(firstRuntimeWormhole.quicCidKeyState.keyMaterialByIndex[0]));
      String secondRuntimeCidNeedle = {};
      secondRuntimeCidNeedle.assign(
          reinterpret_cast<const char *>(&secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.keyMaterialByIndex[1]),
          sizeof(secondRuntimeRecord.plan.wormholes[0].quicCidKeyState.keyMaterialByIndex[1]));
      suite.expect(
          stringContains(rawPublicTwoRuntimeRecords, "runtime-sidecar-credential-a"_ctv) == false &&
              stringContains(rawPublicTwoRuntimeRecords, "runtime-sidecar-credential-b"_ctv) == false &&
              stringContains(rawPublicTwoRuntimeRecords, firstRuntimePairingNeedle) == false &&
              stringContains(rawPublicTwoRuntimeRecords, secondRuntimePairingNeedle) == false &&
              stringContains(rawPublicTwoRuntimeRecords, firstRuntimeCidNeedle) == false &&
              stringContains(rawPublicTwoRuntimeRecords, secondRuntimeCidNeedle) == false,
          "extract_snapshot_secrets_scrubs_two_runtime_sidecar_credentials_pairings_and_quic_cids");

      ProdigyPersistentBrainSnapshot restoredTwoRuntimeRecords = {};
      ProdigyPersistentBrainSnapshotSecrets restoredTwoRuntimeRecordSecrets = {};
      const bool decodedTwoRuntimeRecords =
          BitseryEngine::deserializeSafe(rawPublicTwoRuntimeRecords, restoredTwoRuntimeRecords) &&
          BitseryEngine::deserializeSafe(rawTwoRuntimeRecordSecrets, restoredTwoRuntimeRecordSecrets);
      suite.expect(
          decodedTwoRuntimeRecords,
          "two_runtime_sidecars_roundtrip_through_existing_snapshot_schema");
      const bool haveTwoRuntimeSidecars =
          decodedTwoRuntimeRecords && restoredTwoRuntimeRecordSecrets.containerRuntimeStateSecrets.size() == 2;
      suite.expect(
          haveTwoRuntimeSidecars,
          "two_runtime_sidecars_roundtrip_keeps_exact_sidecar_count");
      if (haveTwoRuntimeSidecars)
      {
        std::swap(
            restoredTwoRuntimeRecordSecrets.containerRuntimeStateSecrets[0],
            restoredTwoRuntimeRecordSecrets.containerRuntimeStateSecrets[1]);
        String twoRuntimeRecordRestoreFailure = {};
        suite.expect(
            prodigyApplyPersistentBrainSnapshotSecrets(
                restoredTwoRuntimeRecords, restoredTwoRuntimeRecordSecrets, &twoRuntimeRecordRestoreFailure),
            "apply_snapshot_secrets_accepts_reordered_two_runtime_sidecars");
        const auto& restoredRuntimeRecords = restoredTwoRuntimeRecords.masterAuthority.containerRuntimeStates;
        suite.expect(
            restoredRuntimeRecords.size() == 2 &&
                restoredRuntimeRecords[0].machineUUID == firstRuntimeRecord.machineUUID &&
                restoredRuntimeRecords[0].plan.uuid == firstRuntimeRecord.plan.uuid &&
                prodigyPersistentContainerRuntimeStateEqual(restoredRuntimeRecords[0], firstRuntimeRecord) &&
                restoredRuntimeRecords[1].machineUUID == secondRuntimeRecord.machineUUID &&
                restoredRuntimeRecords[1].plan.uuid == secondRuntimeRecord.plan.uuid &&
                prodigyPersistentContainerRuntimeStateEqual(restoredRuntimeRecords[1], secondRuntimeRecord),
            "apply_snapshot_secrets_reordered_sidecars_restore_matching_runtime_identity_records");
      }
      else
      {
        suite.expect(false, "apply_snapshot_secrets_accepts_reordered_two_runtime_sidecars");
        suite.expect(false, "apply_snapshot_secrets_reordered_sidecars_restore_matching_runtime_identity_records");
      }
    }
    {
      ProdigyPersistentBrainSnapshot restoredPublic = publicSnapshot;
      String restoreFailure = {};
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, extractedSecrets, &restoreFailure) &&
              equalBrainSnapshots(restoredPublic, expectedManagedSnapshot),
          "apply_snapshot_secrets_restores_full_runtime_container_record_once");

      ProdigyPersistentBrainSnapshotSecrets missingRetirementBootstrap = extractedSecrets;
      missingRetirementBootstrap.containerRetirementBootstrapSecrets.clear();
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, missingRetirementBootstrap, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot retirement bootstrap sidecar is missing or ambiguous"_ctv),
          "apply_snapshot_secrets_rejects_missing_retirement_bootstrap_sidecar");

      ProdigyPersistentBrainSnapshotSecrets staleRetirementBootstrap = extractedSecrets;
      ++staleRetirementBootstrap.containerRetirementBootstrapSecrets[0].intentGeneration;
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, staleRetirementBootstrap, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot retirement bootstrap sidecar is missing or ambiguous"_ctv),
          "apply_snapshot_secrets_rejects_stale_retirement_bootstrap_sidecar_identity");

      ProdigyPersistentBrainSnapshotSecrets missingRuntimeSecret = extractedSecrets;
      missingRuntimeSecret.containerRuntimeStateSecrets.clear();
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, missingRuntimeSecret, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot runtime record has no unique private sidecar"_ctv),
          "apply_snapshot_secrets_rejects_runtime_container_record_without_sidecar");

      ProdigyPersistentBrainSnapshotSecrets missingServingRuntimeSecret = extractedSecrets;
      missingServingRuntimeSecret.servingRuntimeStateSecrets.clear();
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, missingServingRuntimeSecret, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot serving runtime sidecar identity differs"_ctv),
          "apply_snapshot_secrets_rejects_serving_runtime_without_private_sidecar");

      ProdigyPersistentBrainSnapshotSecrets duplicateRuntimeSecret = extractedSecrets;
      duplicateRuntimeSecret.containerRuntimeStateSecrets.push_back(
          duplicateRuntimeSecret.containerRuntimeStateSecrets[0]);
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, duplicateRuntimeSecret, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot duplicate container runtime secret"_ctv),
          "apply_snapshot_secrets_rejects_duplicate_runtime_container_sidecar");

      ProdigyPersistentBrainSnapshotSecrets mismatchedRuntimeIdentity = extractedSecrets;
      ++mismatchedRuntimeIdentity.containerRuntimeStateSecrets[0].runtimeState.plan.uuid;
      restoredPublic = publicSnapshot;
      restoreFailure.clear();
      suite.expect(
          prodigyApplyPersistentBrainSnapshotSecrets(restoredPublic, mismatchedRuntimeIdentity, &restoreFailure) == false &&
              restoreFailure.equals("persistent brain snapshot runtime record sidecar identity differs"_ctv),
          "apply_snapshot_secrets_rejects_runtime_container_sidecar_identity_mismatch");
    }
    {
      ProdigyPersistentBrainSnapshot twoRetirements = expectedManagedSnapshot;
      auto carrierIt = twoRetirements.masterAuthority.runtimeState.taskExecutions.find(
          prodigyContainerRetirementJournalExecutionID);
      ProdigyContainerRetirementJournal twoRetirementJournal = {};
      const bool parsedCarrier = carrierIt != twoRetirements.masterAuthority.runtimeState.taskExecutions.end() &&
          prodigyParseContainerRetirementJournalCarrier(carrierIt->second, twoRetirementJournal);
      suite.expect(parsedCarrier, "retirement_sidecar_fixture_parses_source_carrier");
      if (parsedCarrier)
      {
        ProdigyContainerRetirementIntent secondIntent = twoRetirementJournal.intents[0];
        secondIntent.containerUUID += 1;
        secondIntent.machineUUID += 1;
        secondIntent.intentGeneration += 1;
        NeuronContainerBootstrap secondBootstrap = retirementBootstrap;
        secondBootstrap.plan.uuid = secondIntent.containerUUID;
        secondBootstrap.plan.credentialBundle.apiCredentials[0].material.assign(
            "retirement-bootstrap-private-secret-b"_ctv);
        BitseryEngine::serialize(secondIntent.bootstrap, secondBootstrap);
        twoRetirementJournal.intents.push_back(secondIntent);
        std::sort(twoRetirementJournal.intents.begin(), twoRetirementJournal.intents.end(),
                  [](const auto& lhs, const auto& rhs) { return lhs.containerUUID < rhs.containerUUID; });
        suite.expect(
            prodigyWriteContainerRetirementJournalCarrier(carrierIt->second, twoRetirementJournal, 1'700'000'000'002),
            "retirement_sidecar_fixture_writes_two_pending_intents");

        ProdigyPersistentBrainSnapshot publicTwoRetirements = {};
        ProdigyPersistentBrainSnapshotSecrets twoRetirementSecrets = {};
        String twoRetirementFailure = {};
        suite.expect(
            prodigyExtractPersistentBrainSnapshotSecrets(
                std::move(twoRetirements), publicTwoRetirements, twoRetirementSecrets, &twoRetirementFailure),
            "extract_snapshot_secrets_moves_two_retirement_bootstraps");
        suite.expect(twoRetirementSecrets.containerRetirementBootstrapSecrets.size() == 2,
                     "extract_snapshot_secrets_keeps_two_retirement_sidecars");
        if (twoRetirementSecrets.containerRetirementBootstrapSecrets.size() == 2)
        {
          std::swap(twoRetirementSecrets.containerRetirementBootstrapSecrets[0],
                    twoRetirementSecrets.containerRetirementBootstrapSecrets[1]);
          suite.expect(
              prodigyApplyPersistentBrainSnapshotSecrets(
                  publicTwoRetirements, twoRetirementSecrets, &twoRetirementFailure),
              "apply_snapshot_secrets_accepts_reordered_retirement_sidecars");
          auto restoredCarrier = publicTwoRetirements.masterAuthority.runtimeState.taskExecutions.find(
              prodigyContainerRetirementJournalExecutionID);
          ProdigyContainerRetirementJournal restoredJournal = {};
          suite.expect(
              restoredCarrier != publicTwoRetirements.masterAuthority.runtimeState.taskExecutions.end() &&
                  prodigyParseContainerRetirementJournalCarrier(restoredCarrier->second, restoredJournal) &&
                  restoredJournal.intents.size() == 2 &&
                  restoredJournal.intents[0].bootstrap.empty() == false &&
                  restoredJournal.intents[1].bootstrap.empty() == false &&
                  stringContains(restoredJournal.intents[0].bootstrap, "retirement-bootstrap-private-secret"_ctv) &&
                  stringContains(restoredJournal.intents[1].bootstrap, "retirement-bootstrap-private-secret-b"_ctv),
              "apply_snapshot_secrets_reordered_retirement_sidecars_restore_bootstraps");
        }
      }
    }
    {
      ProdigyPersistentBrainSnapshot terminalRetirementSnapshot = expectedManagedSnapshot;
      auto carrierIt = terminalRetirementSnapshot.masterAuthority.runtimeState.taskExecutions.find(
          prodigyContainerRetirementJournalExecutionID);
      ProdigyContainerRetirementJournal terminalJournal = {};
      const bool parsedCarrier = carrierIt != terminalRetirementSnapshot.masterAuthority.runtimeState.taskExecutions.end() &&
          prodigyParseContainerRetirementJournalCarrier(carrierIt->second, terminalJournal);
      suite.expect(parsedCarrier, "terminal_retirement_sidecar_fixture_parses_source_carrier");
      if (parsedCarrier)
      {
        terminalJournal.intents[0].killAcked = true;
        terminalJournal.intents[0].bootstrap.clear();
        suite.expect(
            prodigyWriteContainerRetirementJournalCarrier(carrierIt->second, terminalJournal, 1'700'000'000'003),
            "terminal_retirement_sidecar_fixture_writes_terminal_intent");
        ProdigyPersistentBrainSnapshot publicTerminalRetirement = {};
        ProdigyPersistentBrainSnapshotSecrets terminalRetirementSecrets = {};
        String terminalFailure = {};
        suite.expect(
            prodigyExtractPersistentBrainSnapshotSecrets(
                std::move(terminalRetirementSnapshot), publicTerminalRetirement, terminalRetirementSecrets, &terminalFailure) &&
                terminalRetirementSecrets.containerRetirementBootstrapSecrets.empty(),
            "extract_snapshot_secrets_keeps_terminal_retirement_bootstrap_absent");
        suite.expect(
            prodigyApplyPersistentBrainSnapshotSecrets(
                publicTerminalRetirement, terminalRetirementSecrets, &terminalFailure),
            "apply_snapshot_secrets_restores_terminal_retirement_without_private_bootstrap");
        ProdigyPersistentContainerRetirementBootstrapSecrets staleTerminalSidecar = {};
        staleTerminalSidecar.containerUUID = retirementIntent.containerUUID;
        staleTerminalSidecar.deploymentID = retirementIntent.deploymentID;
        staleTerminalSidecar.applicationID = retirementIntent.applicationID;
        staleTerminalSidecar.machineUUID = retirementIntent.machineUUID;
        staleTerminalSidecar.topologyOperationID = retirementIntent.topologyOperationID;
        staleTerminalSidecar.sourceEpoch = retirementIntent.sourceEpoch;
        staleTerminalSidecar.targetEpoch = retirementIntent.targetEpoch;
        staleTerminalSidecar.intentGeneration = retirementIntent.intentGeneration;
        staleTerminalSidecar.bootstrap = retirementBootstrapBytes;
        terminalRetirementSecrets.containerRetirementBootstrapSecrets.push_back(std::move(staleTerminalSidecar));
        terminalFailure.clear();
        suite.expect(
            prodigyApplyPersistentBrainSnapshotSecrets(
                publicTerminalRetirement, terminalRetirementSecrets, &terminalFailure) == false &&
                terminalFailure.equals("persistent brain snapshot terminal retirement has private bootstrap"_ctv),
            "apply_snapshot_secrets_rejects_terminal_retirement_private_bootstrap");
      }
    }
    {
      ProdigyPersistentBrainSnapshotSecrets legacySecrets = extractedSecrets;
      legacySecrets.localContainerBootstraps.clear();
      legacySecrets.machineRecoveryWitnesses.clear();
      legacySecrets.containerRuntimeStateSecrets.clear();
      legacySecrets.servingRuntimeStateSecrets.clear();
      legacySecrets.containerRetirementBootstrapSecrets.clear();
      String legacyRecord = {}, emptyLocalExtension = {}, emptyWitnessExtension = {}, emptyRuntimeContainerExtension = {};
      BitseryEngine::serialize(legacyRecord, legacySecrets);
      BitseryEngine::serialize(emptyLocalExtension, legacySecrets.localContainerBootstraps);
      BitseryEngine::serialize(emptyWitnessExtension, legacySecrets.machineRecoveryWitnesses);
      BitseryEngine::serialize(emptyRuntimeContainerExtension, legacySecrets.containerRuntimeStateSecrets);
      legacyRecord.resize(legacyRecord.size() - emptyLocalExtension.size() - emptyWitnessExtension.size() - emptyRuntimeContainerExtension.size());
      ProdigyPersistentBrainSnapshotSecrets decodedLegacy = {};
      suite.expect(BitseryEngine::deserializeSafe(legacyRecord, decodedLegacy) &&
                       decodedLegacy.localContainerBootstraps.empty() &&
                       decodedLegacy.machineRecoveryWitnesses.empty() &&
                       decodedLegacy.containerRuntimeStateSecrets.empty() &&
                       decodedLegacy.servingRuntimeStateSecrets.empty() &&
                       decodedLegacy.containerRetirementBootstrapSecrets.empty(),
                   "legacy_snapshot_secret_record_decodes_without_inventory_extensions");
      ProdigyPersistentBrainSnapshot legacyPublic = publicSnapshot;
      legacyPublic.masterAuthority.containerRuntimeStates.clear();
      legacyPublic.masterAuthority.servingRuntimeStates.clear();
      legacyPublic.masterAuthority.runtimeState.statefulServingAuthorities.clear();
      legacyPublic.masterAuthority.runtimeState.taskExecutions.erase(
          prodigyContainerRetirementJournalExecutionID);
      legacyPublic.masterAuthority.runtimeState.updateSelf.localContainerBootstraps =
          expectedManagedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps;
      String legacyFailure = {};
      suite.expect(prodigyApplyPersistentBrainSnapshotSecrets(legacyPublic, decodedLegacy, &legacyFailure) &&
                       legacyPublic.masterAuthority.runtimeState.updateSelf.localContainerBootstraps ==
                           expectedManagedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps,
                   "legacy_snapshot_restore_preserves_existing_public_inventory_for_migration");
      ProdigyPersistentBrainSnapshot migratedPublic = {};
      ProdigyPersistentBrainSnapshotSecrets migratedSecrets = {};
      prodigyExtractPersistentBrainSnapshotSecrets(std::move(legacyPublic), migratedPublic, migratedSecrets);
      suite.expect(migratedPublic.masterAuthority.runtimeState.updateSelf.localContainerBootstraps.empty() &&
                       migratedSecrets.localContainerBootstraps ==
                           expectedManagedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps,
                   "legacy_snapshot_save_migrates_inventory_to_private_sidecar");
      migratedSecrets.clear();
      suite.expect(migratedSecrets.localContainerBootstraps.empty(),
                   "snapshot_secret_clear_releases_retained_inventory");
    }

    suite.expect(publicSnapshot.topology == expectedManagedSnapshot.topology, "extract_snapshot_secrets_preserves_topology");
    suite.expect(
        equalMapBySerializedValue(publicSnapshot.masterAuthority.deploymentPlans, expectedManagedSnapshot.masterAuthority.deploymentPlans),
        "extract_snapshot_secrets_preserves_deployment_plans");
    suite.expect(
        extractedSecrets.bootstrapSshPrivateKeyOpenSSH.equals(expectedManagedSnapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH),
        "extract_snapshot_secrets_captures_bootstrap_private_key");
    suite.expect(
        extractedSecrets.bootstrapSshHostPrivateKeyOpenSSH.equals(expectedManagedSnapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH),
        "extract_snapshot_secrets_captures_bootstrap_host_private_key");
    suite.expect(publicSnapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH.size() == 0, "extract_snapshot_secrets_scrubs_bootstrap_private_key");
    suite.expect(publicSnapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH.size() == 0, "extract_snapshot_secrets_scrubs_bootstrap_host_private_key");

    auto publicFactoryIt = publicSnapshot.masterAuthority.tlsVaultFactoriesByApp.find(applicationID);
    suite.expect(publicFactoryIt != publicSnapshot.masterAuthority.tlsVaultFactoriesByApp.end(), "extract_snapshot_secrets_keeps_tls_factory");
    if (publicFactoryIt != publicSnapshot.masterAuthority.tlsVaultFactoriesByApp.end())
    {
      suite.expect(publicFactoryIt->second.rootKeyPem.size() == 0, "extract_snapshot_secrets_scrubs_tls_root_key");
      suite.expect(publicFactoryIt->second.intermediateKeyPem.size() == 0, "extract_snapshot_secrets_scrubs_tls_intermediate_key");
    }

    auto secretFactoryIt = extractedSecrets.tlsVaultFactorySecretsByApp.find(applicationID);
    suite.expect(secretFactoryIt != extractedSecrets.tlsVaultFactorySecretsByApp.end(), "extract_snapshot_secrets_captures_tls_factory_keys");
    if (secretFactoryIt != extractedSecrets.tlsVaultFactorySecretsByApp.end())
    {
      suite.expect(secretFactoryIt->second.rootKeyPem.equals(storedFactory.rootKeyPem), "extract_snapshot_secrets_captures_tls_root_key");
      suite.expect(secretFactoryIt->second.intermediateKeyPem.equals(storedFactory.intermediateKeyPem), "extract_snapshot_secrets_captures_tls_intermediate_key");
    }

    auto publicCredentialIt = publicSnapshot.masterAuthority.apiCredentialSetsByApp.find(applicationID);
    suite.expect(publicCredentialIt != publicSnapshot.masterAuthority.apiCredentialSetsByApp.end(), "extract_snapshot_secrets_keeps_api_credential_set");
    if (publicCredentialIt != publicSnapshot.masterAuthority.apiCredentialSetsByApp.end())
    {
      suite.expect(publicCredentialIt->second.credentials.size() == 1, "extract_snapshot_secrets_keeps_api_credential_entries");
      if (publicCredentialIt->second.credentials.size() == 1)
      {
        suite.expect(publicCredentialIt->second.credentials[0].material.size() == 0, "extract_snapshot_secrets_scrubs_api_credential_material");
      }
    }

    auto secretCredentialIt = extractedSecrets.apiCredentialSecretsByApp.find(applicationID);
    suite.expect(secretCredentialIt != extractedSecrets.apiCredentialSecretsByApp.end(), "extract_snapshot_secrets_captures_api_credential_material");
    if (secretCredentialIt != extractedSecrets.apiCredentialSecretsByApp.end())
    {
      suite.expect(secretCredentialIt->second.credentials.size() == 1, "extract_snapshot_secrets_captures_api_credential_entries");
      if (secretCredentialIt->second.credentials.size() == 1)
      {
        suite.expect(secretCredentialIt->second.credentials[0].material.equals(storedCredential.material), "extract_snapshot_secrets_captures_api_credential_value");
      }
    }

    suite.expect(
        publicSnapshot.masterAuthority.runtimeState.publicTlsCertificates.size() == 1 &&
            publicSnapshot.masterAuthority.runtimeState.publicTlsCertificates[0].identity.keyPem.size() == 0,
        "extract_snapshot_secrets_scrubs_public_tls_key");
    suite.expect(
        extractedSecrets.publicTlsCertificateSecrets.size() == 1 &&
            extractedSecrets.publicTlsCertificateSecrets[0].identityName.equals(storedPublicTls.identity.name) &&
            extractedSecrets.publicTlsCertificateSecrets[0].keyPem.equals(publicTlsPrivateKeyNeedle),
        "extract_snapshot_secrets_captures_public_tls_key");

    {
      // This carries the ordinary snapshot's existing TLS and private state
      // and adds only a transport authority root. The sidecar still writes the
      // retired cluster-pair root slot before it, as the canonical empty count.
      ProdigyPersistentBrainSnapshot transportRootSnapshot = expectedManagedSnapshot;
      auto& runtime = transportRootSnapshot.masterAuthority.runtimeState;
      ProdigyTransportCredentialAuthorityRoot authority = {};
      authority.authorityEpoch = 0xA101;
      authority.keyEpoch = 0xA102;
      authority.authorityGeneration = runtime.generation;
      for (uint32_t index = 0; index < sizeof(authority.root); ++index)
        authority.root[index] = uint8_t(0x40 + index);
      runtime.transportCredentialAuthorityRoot = authority;
      ProdigyTransportCredentialEnrollment enrollment = {};
      enrollment.operationUUID = uint128_t(0xA103);
      enrollment.nodeUUID = storedLocalBrainState.uuid;
      enrollment.clusterUUID = transportRootSnapshot.brainConfig.clusterUUID;
      enrollment.authorityEpoch = authority.authorityEpoch;
      enrollment.keyEpoch = authority.keyEpoch;
      enrollment.authorityGeneration = authority.authorityGeneration;
      enrollment.role = ProdigyTransportCredentialNodeRole::brain;
      enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
      runtime.transportCredentialEnrollments.clear();
      runtime.transportCredentialEnrollments.push_back(enrollment);

      ProdigyPersistentBrainSnapshot transportRootPublic = {};
      ProdigyPersistentBrainSnapshotSecrets transportRootSecrets = {};
      String transportRootFailure = {};
      suite.expect(
          prodigyExtractPersistentBrainSnapshotSecrets(
              transportRootSnapshot, transportRootPublic, transportRootSecrets, &transportRootFailure) &&
              transportRootSecrets.transportCredentialAuthorityRootSecrets.size() == 1,
          "transport_root_sidecar_extracts_after_retired_cluster_pair_slot");
      String transportRootSidecarBytes = {};
      BitseryEngine::serialize(transportRootSidecarBytes, transportRootSecrets);
      ProdigyPersistentBrainSnapshotSecrets decodedTransportRootSecrets = {};
      ProdigyPersistentBrainSnapshot restoredTransportRootSnapshot = transportRootPublic;
      suite.expect(
          BitseryEngine::deserializeSafe(transportRootSidecarBytes, decodedTransportRootSecrets) &&
              decodedTransportRootSecrets.transportCredentialAuthorityRootSecrets.size() == 1 &&
              prodigyApplyPersistentBrainSnapshotSecrets(
                  restoredTransportRootSnapshot, decodedTransportRootSecrets, &transportRootFailure) &&
              restoredTransportRootSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot.valid() &&
              restoredTransportRootSnapshot.masterAuthority.runtimeState.transportCredentialEnrollments.size() == 1,
          "transport_root_sidecar_roundtrips_after_retired_cluster_pair_slot");
      {
        // The retired cluster-pair root slot sits immediately before the
        // transport authority root container. A non-zero count fails closed.
        auto rootCopy = transportRootSecrets.transportCredentialAuthorityRootSecrets[0];
        String rootOnly = {};
        BitseryEngine::serialize(rootOnly, rootCopy);
        const uint64_t retiredOffset = transportRootSidecarBytes.size() - rootOnly.size() - 2;
        String liveRetiredSlot = transportRootSidecarBytes;
        const bool canonicalEmpty = liveRetiredSlot[retiredOffset] == 0 && liveRetiredSlot[retiredOffset + 1] == 1;
        liveRetiredSlot[retiredOffset] = 1;
        ProdigyPersistentBrainSnapshotSecrets rejectedSecrets = {};
        suite.expect(canonicalEmpty && !BitseryEngine::deserializeSafe(liveRetiredSlot, rejectedSecrets),
                     "brain_snapshot_secrets_reject_live_retired_cluster_pair_root_slot");
        Vault::secureClearString(rootOnly);
        Vault::secureClearString(liveRetiredSlot);
        rootCopy.clear();
        rejectedSecrets.clear();
      }
      Vault::secureClearString(transportRootSidecarBytes);
      decodedTransportRootSecrets.clear();
      transportRootSecrets.clear();

      String transportRootStorePath = dbPath;
      transportRootStorePath.append(".transport-root-tail"_ctv);
      suite.expect(cleanupPersistentStateRoots(transportRootStorePath),
                   "transport_root_sidecar_store_cleanup_before");
      {
        ProdigyPersistentStateStore transportRootStore(transportRootStorePath);
        suite.expect(transportRootStore.saveBrainSnapshot(transportRootSnapshot, &transportRootFailure),
                     "transport_root_sidecar_store_save_full_snapshot");
      }
      ProdigyPersistentBrainSnapshot coldTransportRootSnapshot = {};
      {
        ProdigyPersistentStateStore transportRootStore(transportRootStorePath);
        suite.expect(
            transportRootStore.loadBrainSnapshot(coldTransportRootSnapshot, &transportRootFailure) &&
                coldTransportRootSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot.valid() &&
                coldTransportRootSnapshot.masterAuthority.runtimeState.transportCredentialEnrollments.size() == 1,
            "transport_root_sidecar_store_cold_reopen_after_retired_cluster_pair_slot");
      }
      suite.expect(cleanupPersistentStateRoots(transportRootStorePath),
                   "transport_root_sidecar_store_cleanup_after");
    }

  }

  String localBrainStateJSON = {};
  renderProdigyPersistentLocalBrainStateJSON(storedLocalBrainState, localBrainStateJSON);
  suite.expect(localBrainStateJSON.size() > 0, "render_local_brain_state_json_nonempty");
  suite.expect(stringContains(localBrainStateJSON, "\"ownerClusterUUID\":"), "render_local_brain_state_json_owner_cluster_uuid");
  suite.expect(stringContains(localBrainStateJSON, "\"generation\":7"), "render_local_brain_state_json_generation");

  ProdigyPersistentLocalBrainState parsedLocalBrainState = {};
  suite.expect(parseProdigyPersistentLocalBrainStateJSON(localBrainStateJSON, parsedLocalBrainState, &parseFailure), "parse_local_brain_state_json");
  suite.expect(equalLocalBrainStates(storedLocalBrainState, parsedLocalBrainState), "parse_local_brain_state_json_roundtrip");

  {
    // A negative generation must be rejected, not read back as generation 0.
    String negativeGenerationJSON = {};
    negativeGenerationJSON.assign(localBrainStateJSON);
    std::string_view view(reinterpret_cast<const char *>(negativeGenerationJSON.data()), negativeGenerationJSON.size());
    size_t at = view.find("\"generation\":7");
    suite.expect(at != std::string_view::npos, "local_brain_state_negative_generation_fixture_found");
    if (at != std::string_view::npos)
    {
      String rewritten = {};
      rewritten.append(negativeGenerationJSON.substr(0, at, Copy::yes));
      rewritten.append("\"generation\":-7"_ctv);
      rewritten.append(negativeGenerationJSON.substr(at + std::strlen("\"generation\":7"),
                                                     negativeGenerationJSON.size() - (at + std::strlen("\"generation\":7")),
                                                     Copy::yes));
      ProdigyPersistentLocalBrainState negativeState = {};
      String negativeFailure = {};
      suite.expect(parseProdigyPersistentLocalBrainStateJSON(rewritten, negativeState, &negativeFailure) == false &&
                       stringContains(negativeFailure, "non-negative"),
                   "parse_local_brain_state_json_rejects_negative_generation");
    }
  }

  {
    ProdigyPersistentLocalBrainState backfilledLocalBrainState = {};
    backfilledLocalBrainState.uuid = storedLocalBrainState.uuid;
    bool ownerBackfilled = false;
    prodigyBackfillLocalBrainOwnerClusterUUID(backfilledLocalBrainState, storedSnapshot, &ownerBackfilled);
    suite.expect(ownerBackfilled, "backfill_local_brain_owner_cluster_uuid");
    suite.expect(backfilledLocalBrainState.ownerClusterUUID == storedSnapshot.brainConfig.clusterUUID, "backfill_local_brain_owner_cluster_uuid_value");

    bool ownerChanged = false;
    String ownershipFailure = {};
    suite.expect(prodigyEnsureLocalBrainOwnedByCluster(backfilledLocalBrainState, storedSnapshot.brainConfig.clusterUUID, &ownerChanged, &ownershipFailure), "ensure_local_brain_owned_by_existing_cluster");
    suite.expect(ownerChanged == false, "ensure_local_brain_owned_by_existing_cluster_no_change");
    suite.expect(ownershipFailure.size() == 0, "ensure_local_brain_owned_by_existing_cluster_clears_failure");

    suite.expect(prodigyEnsureLocalBrainOwnedByCluster(backfilledLocalBrainState, storedSnapshot.brainConfig.clusterUUID + 1, &ownerChanged, &ownershipFailure) == false, "ensure_local_brain_owned_by_cluster_rejects_takeover");
    suite.expect(stringContains(ownershipFailure, "refuses takeover"), "ensure_local_brain_owned_by_cluster_rejects_takeover_reason");
  }

  ProdigyTransportTLSBootstrap transportTLSBootstrap = {};
  prodigyBuildTransportTLSBootstrap(parsedLocalBrainState, transportTLSBootstrap);
  suite.expect(transportTLSBootstrap.configured(), "build_transport_tls_bootstrap_configured");
  suite.expect(transportTLSBootstrap.canMintForCluster(), "build_transport_tls_bootstrap_mint_authority");

  X509 *parsedLocalCert = VaultPem::x509FromPem(parsedLocalBrainState.transportTLS.localCertPem);
  uint128_t parsedLocalCertUUID = 0;
  suite.expect(Vault::extractTransportCertificateUUID(parsedLocalCert, parsedLocalCertUUID), "parse_local_brain_state_json_extract_leaf_uuid");
  suite.expect(parsedLocalCertUUID == parsedLocalBrainState.uuid, "parse_local_brain_state_json_leaf_uuid_matches");
  if (parsedLocalCert)
  {
    X509_free(parsedLocalCert);
  }
  const String replacementConsumedReceiptSuccessorDigest = "4444444444444444444444444444444444444444444444444444444444444444"_ctv;

  {
    ProdigyPersistentStateStore store(dbPath);
    String failure;
    ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt consumedReceipt = {};
    suite.expect(store.loadConsumedBootstrapBundleSupersessionReceipt(consumedReceipt, &failure) == false &&
                     failure.equals("record not found"_ctv),
                 "load_consumed_bootstrap_supersession_receipt_missing");
    ProdigyPersistentLegacyControllerBootstrapConsumptionWitness legacyWitness = {};
    failure.clear();
    suite.expect(!store.loadLegacyControllerBootstrapConsumptionWitness(legacyWitness, &failure) &&
                     failure.equals("record not found"_ctv),
                 "load_legacy_bootstrap_consumption_witness_missing");

    consumedReceipt.operationID = 0x9011;
    consumedReceipt.clusterUUID = storedSnapshot.brainConfig.clusterUUID;
    consumedReceipt.localMachineUUID = storedLocalBrainState.uuid;
    consumedReceipt.targetControlSocketPath.assign("/run/prodigy/control.sock"_ctv);
    consumedReceipt.expectedIncompleteWorkerBundleSHA256.assign("1111111111111111111111111111111111111111111111111111111111"_ctv);
    consumedReceipt.successorBundleSHA256.assign("2222222222222222222222222222222222222222222222222222222222"_ctv);
    consumedReceipt.localContainerCheckpointSHA256.assign("3333333333333333333333333333333333333333333333333333333333"_ctv);
    suite.expect(store.saveConsumedBootstrapBundleSupersessionReceipt(consumedReceipt, &failure),
                 "save_consumed_bootstrap_supersession_receipt");

    ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt loadedConsumedReceipt = {};
    suite.expect(store.loadConsumedBootstrapBundleSupersessionReceipt(loadedConsumedReceipt, &failure),
                 "load_consumed_bootstrap_supersession_receipt");
    suite.expect(loadedConsumedReceipt.operationID == consumedReceipt.operationID &&
                     loadedConsumedReceipt.clusterUUID == consumedReceipt.clusterUUID &&
                     loadedConsumedReceipt.localMachineUUID == consumedReceipt.localMachineUUID &&
                     loadedConsumedReceipt.targetControlSocketPath.equals(consumedReceipt.targetControlSocketPath) &&
                     loadedConsumedReceipt.expectedIncompleteWorkerBundleSHA256.equals(consumedReceipt.expectedIncompleteWorkerBundleSHA256) &&
                     loadedConsumedReceipt.successorBundleSHA256.equals(consumedReceipt.successorBundleSHA256) &&
                     loadedConsumedReceipt.localContainerCheckpointSHA256.equals(consumedReceipt.localContainerCheckpointSHA256),
                 "load_consumed_bootstrap_supersession_receipt_roundtrip");
    failure.clear();
    suite.expect(!store.loadLegacyControllerBootstrapConsumptionWitness(legacyWitness, &failure) &&
                     failure.equals("record not found"_ctv),
                 "legacy_bootstrap_cannot_reinterpret_unversioned_consumed_receipt");
    legacyWitness = prodigyLegacyControllerBootstrapConsumptionWitness(consumedReceipt);
    suite.expect(store.saveLegacyControllerBootstrapConsumptionWitness(legacyWitness, &failure),
                 "save_legacy_bootstrap_consumption_witness");
    ProdigyPersistentLegacyControllerBootstrapConsumptionWitness loadedLegacyWitness = {};
    suite.expect(store.loadLegacyControllerBootstrapConsumptionWitness(loadedLegacyWitness, &failure) &&
                     prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
                         loadedLegacyWitness, consumedReceipt),
                 "load_legacy_bootstrap_consumption_witness_roundtrip");
    consumedReceipt.operationID = 0x9012;
    consumedReceipt.successorBundleSHA256.assign(replacementConsumedReceiptSuccessorDigest);
    suite.expect(store.saveConsumedBootstrapBundleSupersessionReceipt(consumedReceipt, &failure),
                 "replace_consumed_bootstrap_supersession_receipt");
    loadedConsumedReceipt = {};
    suite.expect(store.loadConsumedBootstrapBundleSupersessionReceipt(loadedConsumedReceipt, &failure) &&
                     loadedConsumedReceipt.operationID == consumedReceipt.operationID &&
                     loadedConsumedReceipt.successorBundleSHA256.equals(consumedReceipt.successorBundleSHA256),
                 "load_latest_consumed_bootstrap_supersession_receipt");
    suite.expect(!prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
                     loadedLegacyWitness, loadedConsumedReceipt),
                 "legacy_bootstrap_consumption_witness_rejects_changed_receipt_identity");
    legacyWitness = prodigyLegacyControllerBootstrapConsumptionWitness(consumedReceipt);
    suite.expect(store.saveLegacyControllerBootstrapConsumptionWitness(legacyWitness, &failure) &&
                     store.loadLegacyControllerBootstrapConsumptionWitness(
                         loadedLegacyWitness, &failure) &&
                     prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
                         loadedLegacyWitness, loadedConsumedReceipt),
                 "replace_legacy_bootstrap_consumption_witness_with_exact_identity");


    bool saveBoot = store.saveBootState(storedBootState, &failure);
    if (!saveBoot)
    {
      basics_log("detail save_boot: %s\n", failure.c_str());
    }
    suite.expect(saveBoot, "save_boot");

    bool saveSnapshot = store.saveBrainSnapshot(storedSnapshot, &failure);
    if (!saveSnapshot)
    {
      basics_log("detail save_snapshot: %s\n", failure.c_str());
    }
    suite.expect(saveSnapshot, "save_snapshot");

    String authorityRecordsDigest = {};
    failure.clear();
    suite.expect(store.brainSnapshotAuthorityRecordsSHA256(authorityRecordsDigest, &failure) &&
                     prodigySHA256HexIsCanonical(authorityRecordsDigest),
                 "brain_snapshot_authority_records_digest_is_canonical");
    String repeatedAuthorityRecordsDigest = {};
    failure.clear();
    suite.expect(store.brainSnapshotAuthorityRecordsSHA256(repeatedAuthorityRecordsDigest, &failure) &&
                     repeatedAuthorityRecordsDigest.equals(authorityRecordsDigest),
                 "brain_snapshot_authority_records_digest_is_stable");

    ProdigyLegacyControllerBootstrapCheckpoint legacyAuthorityV1 = {};
    legacyAuthorityV1.protocolVersion = 1;
    legacyAuthorityV1.sourceSnapshotSHA256.assign(authorityRecordsDigest);
    ProdigyLegacyControllerBootstrapCheckpoint legacyAuthorityV2 = legacyAuthorityV1;
    legacyAuthorityV2.protocolVersion = 2;
    ProdigyLegacyControllerBootstrapCheckpoint legacyAuthorityV3 = legacyAuthorityV2;
    legacyAuthorityV3.protocolVersion = ProdigyLegacyControllerBootstrapCheckpoint::version;
    legacyAuthorityV3.sourceAuthorityRecordsSHA256.assign(repeatedAuthorityRecordsDigest);
    suite.expect(prodigyLegacyControllerBootstrapSourceAuthoritySHA256(legacyAuthorityV1) ==
                     legacyAuthorityV1.sourceSnapshotSHA256 &&
                     prodigyLegacyControllerBootstrapSourceAuthoritySHA256(legacyAuthorityV2) ==
                     legacyAuthorityV2.sourceSnapshotSHA256 &&
                     prodigyLegacyControllerBootstrapSourceAuthoritySHA256(legacyAuthorityV3) ==
                     legacyAuthorityV3.sourceAuthorityRecordsSHA256,
                 "legacy_bootstrap_authority_digest_selects_snapshot_for_v1_v2_and_raw_records_for_v3");

    std::string authorityScratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-authority-records-XXXXXX");
    char *authorityScratch = authorityScratchTemplate.data();
    char *authorityDirectory = mkdtemp(authorityScratch);
    suite.expect(authorityDirectory != nullptr, "create_authority_records_digest_fixture");
    if (authorityDirectory != nullptr)
    {
      String authorityPath = {};
      authorityPath.assign(authorityDirectory);
      ProdigyPersistentStateStore authorityStore(authorityPath);
      String authorityFailure = {};
      String firstDigest = {};
      suite.expect(authorityStore.saveBrainSnapshot(storedSnapshot, &authorityFailure) &&
                       authorityStore.brainSnapshotAuthorityRecordsSHA256(firstDigest, &authorityFailure),
                   "save_authority_records_digest_fixture");
      ProdigyPersistentBrainSnapshot changedAuthoritySnapshot = storedSnapshot;
      changedAuthoritySnapshot.metricSamples[0].value += 1.0f;
      String changedDigest = {};
      suite.expect(authorityStore.saveBrainSnapshot(changedAuthoritySnapshot, &authorityFailure) &&
                       authorityStore.brainSnapshotAuthorityRecordsSHA256(changedDigest, &authorityFailure) &&
                       changedDigest != firstDigest,
                   "brain_snapshot_authority_records_digest_changes_with_exact_public_record");

      ProdigyPersistentStoredBrainSnapshot authorityStored = {};
      String authorityRawPublic = {};
      String authorityRawSecret = {};
      String authoritySecretsPath = {};
      authorityStore.close();
      resolveProdigyPersistentSecretsDBPath(authorityPath, authoritySecretsPath);
      suite.expect(readRawTidesDBRecord(authorityPath, "brain"_ctv, "snapshot"_ctv,
                                        authorityRawPublic, &authorityFailure) &&
                       BitseryEngine::deserializeSafe(authorityRawPublic, authorityStored),
                   "read_authority_records_digest_fixture");
      String authoritySecretKey = {};
      prodigyBuildPersistentSecretRecordKey("snapshot", authorityStored.secretVersion, authoritySecretKey);
      suite.expect(authorityStored.secretVersion != 0 &&
                       readRawTidesDBRecord(authoritySecretsPath, "brain"_ctv, authoritySecretKey,
                                            authorityRawSecret, &authorityFailure),
                   "read_authority_records_digest_secret_sidecar");
      bool malformedRejected = writeRawTidesDBRecord(
          authoritySecretsPath, "brain"_ctv, authoritySecretKey, "malformed"_ctv, &authorityFailure);
      {
        ProdigyPersistentStateStore malformedStore(authorityPath);
        malformedRejected = malformedRejected &&
            !malformedStore.brainSnapshotAuthorityRecordsSHA256(changedDigest, &authorityFailure);
      }
      malformedRejected = malformedRejected &&
          writeRawTidesDBRecord(authoritySecretsPath, "brain"_ctv, authoritySecretKey,
                                authorityRawSecret, &authorityFailure);
      suite.expect(malformedRejected,
                   "brain_snapshot_authority_records_digest_rejects_malformed_referenced_sidecar");
      suite.expect(cleanupPersistentStateRoots(authorityPath), "cleanup_authority_records_digest_fixture");
    }

    bool saveLocalBrainState = store.saveLocalBrainState(storedLocalBrainState, &failure);
    if (!saveLocalBrainState)
    {
      basics_log("detail save_local_brain_state: %s\n", failure.c_str());
    }
    suite.expect(saveLocalBrainState, "save_local_brain_state");

    ProdigyPersistentBootState loadedBootState = {};
    bool loadBoot = store.loadBootState(loadedBootState, &failure);
    if (!loadBoot)
    {
      basics_log("detail load_boot: %s\n", failure.c_str());
    }
    suite.expect(loadBoot, "load_boot");
    suite.expect(equalBootStates(expectedManagedBootState, loadedBootState), "load_boot_roundtrip");
    suite.expect(loadedBootState.runtimeEnvironment.providerCredentialMaterial.size() == 0, "load_boot_scrubs_provider_credential");
    suite.expect(loadedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.size() == 0, "load_boot_scrubs_refresh_command");

    ProdigyPersistentBrainSnapshot loadedSnapshot = {};
    bool loadSnapshot = store.loadBrainSnapshot(loadedSnapshot, &failure);
    if (!loadSnapshot)
    {
      basics_log("detail load_snapshot: %s\n", failure.c_str());
    }
    suite.expect(loadSnapshot, "load_snapshot");
    suite.expect(equalBrainSnapshots(expectedManagedSnapshot, loadedSnapshot), "load_snapshot_roundtrip");
    suite.expect(loadedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps ==
                     storedSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps,
                 "load_snapshot_restores_exact_private_inventory");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.updateSelfFollowerConcurrency ==
                ProdigyUpdateSelfMinimumConcurrency &&
            loadedSnapshot.masterAuthority.runtimeState.updateSelfFollowerTransitionIssuedPeerKeys ==
                storedSnapshot.masterAuthority.runtimeState.updateSelfFollowerTransitionIssuedPeerKeys &&
            loadedSnapshot.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys ==
                storedSnapshot.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys,
        "load_snapshot_restores_serial_update_follower_progress");
    suite.expect(loadedSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses ==
                     storedSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses,
                 "load_snapshot_restores_all_machine_private_inventory");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.deploymentPlacementPolicies.size() == 1 &&
            loadedSnapshot.masterAuthority.runtimeState.deploymentPlacementPolicies[0].operationID.equals(
                persistedPlacement.operationID) &&
            loadedSnapshot.masterAuthority.runtimeState.statefulServingAuthorities.size() == 1 &&
            loadedSnapshot.masterAuthority.runtimeState.taskExecutions.contains(retirementCarrier.executionID) &&
            loadedSnapshot.masterAuthority.runtimeState.updateSelfFollowerConcurrency ==
                ProdigyUpdateSelfMinimumConcurrency,
        "load_snapshot_roundtrips_p6_retirement_placement_serving_and_concurrency_tails");
    suite.expect(
        loadedSnapshot.masterAuthority.containerRuntimeStates.size() == 1 &&
            prodigyPersistentContainerRuntimeStateEqual(
                loadedSnapshot.masterAuthority.containerRuntimeStates[0],
                storedSnapshot.masterAuthority.containerRuntimeStates[0]) &&
            loadedSnapshot.masterAuthority.containerRuntimeStates[0].plan.credentialBundle.apiCredentials.size() == 1 &&
            loadedSnapshot.masterAuthority.containerRuntimeStates[0].plan.credentialBundle.apiCredentials[0].material.equals(
                runtimeContainerCredentialNeedle),
        "load_snapshot_restores_full_runtime_container_plan_and_private_credentials");
    ProdigyPersistentBrainSnapshot legacyFullSnapshot = storedSnapshot;
    legacyFullSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.clear();
    String legacyFullSnapshotBytes = {};
    BitseryEngine::serialize(legacyFullSnapshotBytes, legacyFullSnapshot);
    ProdigyPersistentBrainSnapshot decodedLegacyFullSnapshot = {};
    suite.expect(BitseryEngine::deserializeSafe(legacyFullSnapshotBytes, decodedLegacyFullSnapshot) &&
                     decodedLegacyFullSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.empty() &&
                     decodedLegacyFullSnapshot.masterAuthority.runtimeState.publicTlsCertificates.size() ==
                         legacyFullSnapshot.masterAuthority.runtimeState.publicTlsCertificates.size() &&
                     decodedLegacyFullSnapshot.masterAuthority.deploymentPlans.size() ==
                         legacyFullSnapshot.masterAuthority.deploymentPlans.size(),
                 "legacy_full_brain_snapshot_with_trailing_fields_decodes_without_all_machine_extension");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.statefulWorkerTopologyUpgradeOperations.size() == 1 && loadedSnapshot.masterAuthority.runtimeState.statefulWorkerTopologyUpgradeOperations[0].targetLogicalCores == 2 && loadedSnapshot.masterAuthority.runtimeState.statefulWorkerTopologyUpgradeOperations[0].targetWorkerCount == 1,
        "load_snapshot_restores_stateful_worker_topology_upgrade_operation");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.deferredStatefulScaleIntents.size() == 1 && loadedSnapshot.masterAuthority.runtimeState.deferredStatefulScaleIntents[0].targetShardGroups == 2 && loadedSnapshot.masterAuthority.runtimeState.deferredStatefulScaleIntents[0].targetLogicalCores == 4,
        "load_snapshot_restores_deferred_stateful_scale_intent");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.routableResourceLeases.size() == 1 && loadedSnapshot.masterAuthority.runtimeState.routableResourceLeases[0] == storedLease,
        "load_snapshot_restores_routable_resource_lease");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.publicTlsCertificates.size() == 1 &&
            prodigyPublicTlsCertificateStatesEqual(loadedSnapshot.masterAuthority.runtimeState.publicTlsCertificates[0], storedPublicTls),
        "load_snapshot_restores_public_tls_certificate_state");
    suite.expect(
        loadedSnapshot.masterAuthority.runtimeState.privateTlsVaultLifecycles.size() == 1 &&
            prodigyPrivateTlsVaultLifecycleStatesEqual(loadedSnapshot.masterAuthority.runtimeState.privateTlsVaultLifecycles[0], storedPrivateLifecycle),
        "load_snapshot_restores_private_tls_lifecycle_state");
    suite.expect(loadedSnapshot.brainConfig.runtimeEnvironment.providerCredentialMaterial.size() == 0, "load_snapshot_scrubs_provider_credential");
    suite.expect(loadedSnapshot.brainConfig.runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.size() == 0, "load_snapshot_scrubs_refresh_command");

    {
      PersistentStateTestBrain restoredBrain = {};
      restoredBrain.applyPersistentMasterAuthorityPackage(loadedSnapshot.masterAuthority);
      suite.expect(restoredBrain.hasCompletedInitialMasterElection, "load_snapshot_restores_initial_master_election_completion");

      ApplicationServiceIdentity restoredClientsService = {};
      suite.expect(
          restoredBrain.resolveReservedApplicationService(applicationID, "clients"_ctv, restoredClientsService),
          "load_snapshot_restores_clients_service_reservation");
      suite.expect(restoredClientsService.serviceSlot == 1, "load_snapshot_restores_clients_service_slot");
      suite.expect(restoredClientsService.kind == ApplicationServiceIdentity::Kind::stateful, "load_snapshot_restores_clients_service_kind");

      ApplicationServiceIdentity restoredSiblingService = {};
      suite.expect(
          restoredBrain.resolveReservedApplicationService(applicationID, "siblings"_ctv, restoredSiblingService),
          "load_snapshot_restores_siblings_service_reservation");
      suite.expect(restoredSiblingService.serviceSlot == 2, "load_snapshot_restores_siblings_service_slot");
      suite.expect(restoredBrain.takeNextReservableServiceSlot(applicationID) == 3, "load_snapshot_restores_next_reservable_service_slot");
    }

    ProdigyPersistentLocalBrainState loadedLocalBrainState = {};
    bool loadLocalBrainState = store.loadLocalBrainState(loadedLocalBrainState, &failure);
    if (!loadLocalBrainState)
    {
      basics_log("detail load_local_brain_state: %s\n", failure.c_str());
    }
    suite.expect(loadLocalBrainState, "load_local_brain_state");
    suite.expect(equalLocalBrainStates(storedLocalBrainState, loadedLocalBrainState), "load_local_brain_state_roundtrip");
  }

  {
    String replaceLoopDbPath = dbPath;
    replaceLoopDbPath.append(".replace-loop"_ctv);
    suite.expect(cleanupPersistentStateRoots(replaceLoopDbPath), "cleanup_replace_loop_state_directory_before");

    ProdigyPersistentStateStore store(replaceLoopDbPath);
    String failure = {};
    ProdigyPersistentBrainSnapshot cachedSnapshot = {};
    ProdigyPersistentBrainSnapshot seedSnapshot = expectedManagedSnapshot;
    prodigyReplaceCachedBrainSnapshot(cachedSnapshot, std::move(seedSnapshot));

    bool repeatedSaveReplaceOk = true;
    ProdigyPersistentBrainSnapshot expectedFinalSnapshot = expectedManagedSnapshot;

    for (uint32_t round = 0; round < 24; round += 1)
    {
      ProdigyPersistentBrainSnapshot replacementSnapshot = expectedManagedSnapshot;
      replacementSnapshot.topology.version += uint32_t(round + 1);
      replacementSnapshot.masterAuthority.runtimeState.generation += uint64_t(round + 1);
      replacementSnapshot.masterAuthority.deploymentPlans.clear();
      replacementSnapshot.masterAuthority.failedDeployments.clear();
      replacementSnapshot.metricSamples.clear();

      for (uint32_t planIndex = 0; planIndex < 12; planIndex += 1)
      {
        DeploymentPlan replacementPlan = storedPlan;
        replacementPlan.config.applicationID = uint16_t(applicationID + 1 + ((round + planIndex) % 32));
        replacementPlan.config.versionID += uint64_t((round + 1) * 100 + planIndex + 1);
        String replacementFailure = {};
        replacementFailure.snprintf<"replacement failure round={itoa} plan={itoa}"_ctv>(
            uint64_t(round),
            uint64_t(planIndex));
        replacementSnapshot.masterAuthority.deploymentPlans.insert_or_assign(
            replacementPlan.config.deploymentID(),
            replacementPlan);
        replacementSnapshot.masterAuthority.failedDeployments.insert_or_assign(
            replacementPlan.config.deploymentID(),
            reasonOnlyFailedDeployment(replacementFailure));
      }

      replacementSnapshot.metricSamples.push_back((round % 2) == 0 ? metricA : metricB);
      expectedFinalSnapshot = replacementSnapshot;

      failure.clear();
      if (store.saveBrainSnapshot(replacementSnapshot, &failure) == false)
      {
        basics_log("detail cached_snapshot_replace_after_save_loop round=%u failure=%s\n", round, failure.c_str());
        repeatedSaveReplaceOk = false;
        break;
      }

      prodigyReplaceCachedBrainSnapshot(cachedSnapshot, std::move(replacementSnapshot));
    }

    suite.expect(repeatedSaveReplaceOk, "cached_snapshot_replace_after_save_loop");
    suite.expect(equalBrainSnapshots(expectedFinalSnapshot, cachedSnapshot), "cached_snapshot_replace_after_save_loop_matches_last");

    ProdigyPersistentBrainSnapshot loadedLoopSnapshot = {};
    failure.clear();
    suite.expect(store.loadBrainSnapshot(loadedLoopSnapshot, &failure), "cached_snapshot_replace_after_save_loop_loads_last");
    suite.expect(equalBrainSnapshots(expectedFinalSnapshot, loadedLoopSnapshot), "cached_snapshot_replace_after_save_loop_persists_last");
    suite.expect(cleanupPersistentStateRoots(replaceLoopDbPath), "cleanup_replace_loop_state_directory_after");
  }

  {
    String captureDbPath = dbPath;
    captureDbPath.append(".captures"_ctv);
    suite.expect(cleanupPersistentStateRoots(captureDbPath), "cleanup_capture_state_directory_before");

    String failure = {};
    {
      ProdigyPersistentStateStore store(captureDbPath);
      suite.expect(store.saveBrainSnapshot(captureRichSnapshot, &failure), "save_snapshot_strips_hardware_captures");

      ProdigyPersistentBrainSnapshot loadedCaptureSnapshot = {};
      suite.expect(store.loadBrainSnapshot(loadedCaptureSnapshot, &failure), "load_snapshot_strips_hardware_captures");
      suite.expect(equalBrainSnapshots(expectedCaptureStrippedSnapshot, loadedCaptureSnapshot), "load_snapshot_strips_hardware_captures_roundtrip");
      suite.expect(loadedCaptureSnapshot.topology.machines[0].hardware.captures.empty(), "load_snapshot_strips_machine_hardware_captures");
      suite.expect(loadedCaptureSnapshot.topology.machines[0].hardware.cpu.captures.empty(), "load_snapshot_strips_cpu_hardware_captures");
    }

    String rawCaptureSnapshotRecord = {};
    suite.expect(readRawTidesDBRecord(captureDbPath, "brain"_ctv, "snapshot"_ctv, rawCaptureSnapshotRecord, &failure), "read_raw_capture_snapshot_record");
    suite.expect(stringContains(rawCaptureSnapshotRecord, hardwareCapture.output) == false, "raw_capture_snapshot_record_scrubs_hardware_capture_output");
    suite.expect(cleanupPersistentStateRoots(captureDbPath), "cleanup_capture_state_directory_after");
  }

  {
    String hardwareRichDbPath = dbPath;
    hardwareRichDbPath.append(".hardware-rich"_ctv);
    suite.expect(cleanupPersistentStateRoots(hardwareRichDbPath), "cleanup_hardware_rich_state_directory_before");

    ProdigyPersistentBrainSnapshot hardwareRichSnapshot = storedSnapshot;
    hardwareRichSnapshot.topology.version += 7;
    hardwareRichSnapshot.masterAuthority.runtimeState.generation += 7;

    ClusterMachine& richMachineA = hardwareRichSnapshot.topology.machines[0];
    richMachineA.hardware.cpu.vendor = "AuthenticAMD"_ctv;
    richMachineA.hardware.cpu.model = "AMD Ryzen Threadripper PRO 9965WX 24-Core Processor"_ctv;
    richMachineA.hardware.cpu.architecture = MachineCpuArchitecture::x86_64;
    richMachineA.hardware.cpu.architectureVersion = "x86_64-v4"_ctv;
    richMachineA.hardware.cpu.logicalCores = 48;
    richMachineA.hardware.cpu.physicalCores = 24;
    richMachineA.hardware.cpu.sockets = 1;
    richMachineA.hardware.cpu.numaNodes = 2;
    richMachineA.hardware.cpu.threadsPerCore = 2;
    richMachineA.hardware.cpu.l3CacheMB = 128;
    richMachineA.hardware.cpu.singleThreadScore = 4012;
    richMachineA.hardware.cpu.multiThreadScore = 78'210;
    richMachineA.hardware.cpu.isaFeatures.push_back("sse4_2"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("aes"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("sha"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx2"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx_vnni"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx512f"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx512bw"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx512vl"_ctv);
    richMachineA.hardware.cpu.isaFeatures.push_back("avx512vnni"_ctv);
    richMachineA.hardware.collectedAtMs = 1'700'000'003'000;
    richMachineA.hardware.inventoryComplete = true;
    richMachineA.hardware.benchmarksComplete = false;
    richMachineA.hardware.benchmarkFailure = "nvidia-smi timed out while collecting retained runtime benchmark telemetry"_ctv;
    MachineGpuHardwareProfile gpuA = {};
    gpuA.vendor = "NVIDIA"_ctv;
    gpuA.model = "GB202GL [RTX PRO 6000 Blackwell Workstation Edition]"_ctv;
    gpuA.busAddress = "0000:f1:00.0"_ctv;
    gpuA.memoryMB = 98'304;
    richMachineA.hardware.gpus.push_back(gpuA);

    ProdigyPersistentBrainSnapshot changedHardwareRichSnapshot = hardwareRichSnapshot;
    changedHardwareRichSnapshot.topology.version += 1;
    changedHardwareRichSnapshot.masterAuthority.runtimeState.generation += 1;
    ProdigyMetricSample metricC = metricB;
    metricC.ms = 1'700'000'003'000;
    metricC.value = 71.0f;
    changedHardwareRichSnapshot.metricSamples.push_back(metricC);
    changedHardwareRichSnapshot.topology.machines[0].hardware.benchmarkFailure = "follower replay resumed after deferred metadata echo stabilization"_ctv;

    ProdigyPersistentBrainSnapshot expectedChangedHardwareRichSnapshot = changedHardwareRichSnapshot;
    prodigyStripManagedCloudBootstrapCredentials(expectedChangedHardwareRichSnapshot.brainConfig.runtimeEnvironment);
    prodigyStripMachineHardwareCapturesFromClusterTopology(expectedChangedHardwareRichSnapshot.topology);

    String failure = {};
    {
      ProdigyPersistentStateStore store(hardwareRichDbPath);
      suite.expect(store.saveBrainSnapshot(hardwareRichSnapshot, &failure), "save_snapshot_hardware_rich_seed");
      suite.expect(store.saveBrainSnapshot(changedHardwareRichSnapshot, &failure), "save_snapshot_hardware_rich_changed");
    }

    String rawHardwareRichSnapshotRecord = {};
    suite.expect(readRawTidesDBRecord(hardwareRichDbPath, "brain"_ctv, "snapshot"_ctv, rawHardwareRichSnapshotRecord, &failure), "read_raw_hardware_rich_snapshot_record");
    ProdigyPersistentStoredBrainSnapshot storedHardwareRichSnapshotRecord = {};
    suite.expect(BitseryEngine::deserializeSafe(rawHardwareRichSnapshotRecord, storedHardwareRichSnapshotRecord), "deserialize_raw_hardware_rich_snapshot_record");
    suite.expect(storedHardwareRichSnapshotRecord.secretVersion != 0, "hardware_rich_snapshot_record_has_secret_version");

    {
      ProdigyPersistentStateStore store(hardwareRichDbPath);
      suite.expect(store.saveBrainSnapshot(changedHardwareRichSnapshot, &failure), "duplicate_save_snapshot_hardware_rich");
    }

    String rawHardwareRichSnapshotRecordAfterDuplicateSave = {};
    suite.expect(readRawTidesDBRecord(hardwareRichDbPath, "brain"_ctv, "snapshot"_ctv, rawHardwareRichSnapshotRecordAfterDuplicateSave, &failure), "read_raw_hardware_rich_snapshot_record_after_duplicate_save");
    ProdigyPersistentStoredBrainSnapshot storedHardwareRichSnapshotRecordAfterDuplicateSave = {};
    suite.expect(BitseryEngine::deserializeSafe(rawHardwareRichSnapshotRecordAfterDuplicateSave, storedHardwareRichSnapshotRecordAfterDuplicateSave), "deserialize_raw_hardware_rich_snapshot_record_after_duplicate_save");
    suite.expect(
        storedHardwareRichSnapshotRecordAfterDuplicateSave.secretVersion == storedHardwareRichSnapshotRecord.secretVersion,
        "duplicate_save_snapshot_hardware_rich_preserves_secret_version");

    {
      ProdigyPersistentStateStore store(hardwareRichDbPath);
      ProdigyPersistentBrainSnapshot loadedHardwareRichSnapshot = {};
      suite.expect(store.loadBrainSnapshot(loadedHardwareRichSnapshot, &failure), "load_snapshot_hardware_rich_after_changed_save");
      suite.expect(
          equalBrainSnapshots(expectedChangedHardwareRichSnapshot, loadedHardwareRichSnapshot),
          "load_snapshot_hardware_rich_after_changed_save_roundtrip");
    }

    suite.expect(cleanupPersistentStateRoots(hardwareRichDbPath), "cleanup_hardware_rich_state_directory_after");
  }

  {
    String failure = {};
    String secretsDBPath = {};
    resolveProdigyPersistentSecretsDBPath(dbPath, secretsDBPath);

    String rawPublicBootRecord = {};
    suite.expect(readRawTidesDBRecord(dbPath, "boot"_ctv, "local"_ctv, rawPublicBootRecord, &failure), "read_raw_public_boot_record");
    ProdigyPersistentStoredBootState storedBootRecord = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicBootRecord, storedBootRecord), "deserialize_raw_public_boot_record");
    suite.expect(storedBootRecord.secretVersion != 0, "raw_public_boot_record_has_secret_version");
    suite.expect(stringContains(rawPublicBootRecord, storedBootState.bootstrapSshKeyPackage.privateKeyOpenSSH) == false, "raw_public_boot_record_scrubs_bootstrap_private_key");
    suite.expect(stringContains(rawPublicBootRecord, storedBootState.bootstrapSshHostKeyPackage.privateKeyOpenSSH) == false, "raw_public_boot_record_scrubs_bootstrap_host_private_key");

    String bootSecretKey = {};
    prodigyBuildPersistentSecretRecordKey("local", storedBootRecord.secretVersion, bootSecretKey);
    String rawBootSecretRecord = {};
    suite.expect(readRawTidesDBRecord(secretsDBPath, "boot"_ctv, bootSecretKey, rawBootSecretRecord, &failure), "read_raw_boot_secret_record");
    suite.expect(stringContains(rawBootSecretRecord, storedBootState.bootstrapSshKeyPackage.privateKeyOpenSSH), "raw_boot_secret_record_keeps_bootstrap_private_key");
    suite.expect(stringContains(rawBootSecretRecord, storedBootState.bootstrapSshHostKeyPackage.privateKeyOpenSSH), "raw_boot_secret_record_keeps_bootstrap_host_private_key");

    String rawPublicSnapshotRecord = {};
    suite.expect(readRawTidesDBRecord(dbPath, "brain"_ctv, "snapshot"_ctv, rawPublicSnapshotRecord, &failure), "read_raw_public_snapshot_record");
    ProdigyPersistentStoredBrainSnapshot storedSnapshotRecord = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicSnapshotRecord, storedSnapshotRecord), "deserialize_raw_public_snapshot_record");
    suite.expect(storedSnapshotRecord.secretVersion != 0, "raw_public_snapshot_record_has_secret_version");
    suite.expect(storedSnapshotRecord.state.masterAuthority.runtimeState.updateSelf.localContainerBootstraps.empty() &&
                     stringContains(rawPublicSnapshotRecord, retainedCredential.material) == false &&
                     stringContains(rawPublicSnapshotRecord, "retirement-bootstrap-private-secret"_ctv) == false,
                 "raw_public_snapshot_record_scrubs_retained_container_credentials");
    suite.expect(
        storedSnapshotRecord.state.masterAuthority.containerRuntimeStates.size() == 1 &&
            storedSnapshotRecord.state.masterAuthority.containerRuntimeStates[0].machineUUID == runtimeContainerState.machineUUID &&
            storedSnapshotRecord.state.masterAuthority.containerRuntimeStates[0].plan.uuid == runtimeContainerState.plan.uuid &&
            storedSnapshotRecord.state.masterAuthority.containerRuntimeStates[0].plan.subscriptionPairings.size() == 0 &&
            stringContains(rawPublicSnapshotRecord, runtimeContainerCredentialNeedle) == false &&
            stringContains(rawPublicSnapshotRecord, runtimePairingSecretNeedle) == false,
        "raw_public_snapshot_record_keeps_only_runtime_container_identity");
    suite.expect(
        storedSnapshotRecord.state.masterAuthority.servingRuntimeStates.size() == 3 &&
            storedSnapshotRecord.state.masterAuthority.servingRuntimeStates[0].machineUUID == servingRuntimeState.machineUUID &&
            storedSnapshotRecord.state.masterAuthority.servingRuntimeStates[0].plan.uuid == servingRuntimeState.plan.uuid &&
            storedSnapshotRecord.state.masterAuthority.servingRuntimeStates[0].plan.config.deploymentID() == servingRuntimeState.plan.config.deploymentID() &&
            storedSnapshotRecord.state.masterAuthority.servingRuntimeStates[0].plan.shardGroup == servingRuntimeState.plan.shardGroup &&
            stringContains(rawPublicSnapshotRecord, "serving-runtime-private-secret"_ctv) == false,
        "raw_public_snapshot_record_keeps_only_serving_runtime_identity");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedSnapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH) == false, "raw_public_snapshot_record_scrubs_bootstrap_private_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedSnapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH) == false, "raw_public_snapshot_record_scrubs_bootstrap_host_private_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedCredential.material) == false, "raw_public_snapshot_record_scrubs_api_credential_material");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedFactory.rootKeyPem) == false, "raw_public_snapshot_record_scrubs_tls_root_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedFactory.intermediateKeyPem) == false, "raw_public_snapshot_record_scrubs_tls_intermediate_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, storedLocalBrainState.transportTLS.clusterRootKeyPem) == false, "raw_public_snapshot_record_scrubs_transport_root_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, pendingAddMachinesOperation.request.bootstrapSshKeyPackage.privateKeyOpenSSH) == false, "raw_public_snapshot_record_scrubs_pending_bootstrap_private_key");
    suite.expect(stringContains(rawPublicSnapshotRecord, resumptionMasterSecretNeedle) == false, "raw_public_snapshot_record_scrubs_tls_resumption_master_secret");
    suite.expect(stringContains(rawPublicSnapshotRecord, publicTlsPrivateKeyNeedle) == false, "raw_public_snapshot_record_scrubs_public_tls_private_key");
    auto publicResumptionSnapshotIt = storedSnapshotRecord.state.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole.find(resumptionRegistryKey);
    suite.expect(
        publicResumptionSnapshotIt != storedSnapshotRecord.state.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole.end() &&
            publicResumptionSnapshotIt->second.keyRing.size() == 1 &&
            prodigyPersistentSecretBytesAreZero(publicResumptionSnapshotIt->second.keyRing[0].masterSecret, sizeof(publicResumptionSnapshotIt->second.keyRing[0].masterSecret)),
        "raw_public_snapshot_record_zeroes_tls_resumption_master_secret");
    suite.expect(
        storedSnapshotRecord.state.masterAuthority.runtimeState.publicTlsCertificates.size() == 1 &&
            storedSnapshotRecord.state.masterAuthority.runtimeState.publicTlsCertificates[0].identity.keyPem.size() == 0,
        "raw_public_snapshot_record_zeroes_public_tls_private_key");

    String snapshotSecretKey = {};
    prodigyBuildPersistentSecretRecordKey("snapshot", storedSnapshotRecord.secretVersion, snapshotSecretKey);
    String rawSnapshotSecretRecord = {};
    suite.expect(readRawTidesDBRecord(secretsDBPath, "brain"_ctv, snapshotSecretKey, rawSnapshotSecretRecord, &failure), "read_raw_snapshot_secret_record");
    suite.expect(stringContains(rawSnapshotSecretRecord, retainedCredential.material),
                 "raw_snapshot_secret_record_keeps_retained_container_credentials");
    suite.expect(stringContains(rawSnapshotSecretRecord, "retirement-bootstrap-private-secret"_ctv),
                 "raw_snapshot_secret_record_keeps_retirement_bootstrap_credentials");
    suite.expect(stringContains(rawSnapshotSecretRecord, runtimeContainerCredentialNeedle),
                 "raw_snapshot_secret_record_keeps_runtime_container_plan_credentials");
    suite.expect(stringContains(rawSnapshotSecretRecord, runtimePairingSecretNeedle),
                 "raw_snapshot_secret_record_keeps_runtime_container_pairing_secret");
    suite.expect(stringContains(rawSnapshotSecretRecord, "serving-runtime-private-secret"_ctv),
                 "raw_snapshot_secret_record_keeps_serving_runtime_credentials");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedSnapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH), "raw_snapshot_secret_record_keeps_bootstrap_private_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedSnapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH), "raw_snapshot_secret_record_keeps_bootstrap_host_private_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedCredential.material), "raw_snapshot_secret_record_keeps_api_credential_material");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedFactory.rootKeyPem), "raw_snapshot_secret_record_keeps_tls_root_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedFactory.intermediateKeyPem), "raw_snapshot_secret_record_keeps_tls_intermediate_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, storedLocalBrainState.transportTLS.clusterRootKeyPem), "raw_snapshot_secret_record_keeps_transport_root_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, pendingAddMachinesOperation.request.bootstrapSshKeyPackage.privateKeyOpenSSH), "raw_snapshot_secret_record_keeps_pending_bootstrap_private_key");
    suite.expect(stringContains(rawSnapshotSecretRecord, resumptionMasterSecretNeedle), "raw_snapshot_secret_record_keeps_tls_resumption_master_secret");
    suite.expect(stringContains(rawSnapshotSecretRecord, publicTlsPrivateKeyNeedle), "raw_snapshot_secret_record_keeps_public_tls_private_key");

    auto expectZeroSecretVersionSnapshotLoad =
        [&](const ProdigyPersistentStoredBrainSnapshot& stored,
            bool expectedLoad,
            const String& expectedFailure,
            const char *name) {
          std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-retirement-zero-sidecar-XXXXXX");
          char *scratch = scratchTemplate.data();
          char *created = mkdtemp(scratch);
          suite.expect(created != nullptr, name);
          if (created == nullptr)
          {
            return;
          }

          String path = {};
          path.assign(created);
          String encoded = {};
          ProdigyPersistentStoredBrainSnapshot serializedStored = stored;
          BitseryEngine::serialize(encoded, serializedStored);
          String localFailure = {};
          const bool wrote = writeRawTidesDBRecord(
              path, "brain"_ctv, "snapshot"_ctv, encoded, &localFailure);
          suite.expect(wrote, name);
          if (wrote)
          {
            ProdigyPersistentStateStore zeroSidecarStore(path);
            ProdigyPersistentBrainSnapshot loaded = {};
            const bool loadedSnapshot = zeroSidecarStore.loadBrainSnapshot(loaded, &localFailure);
            suite.expect(
                loadedSnapshot == expectedLoad &&
                    (expectedLoad || localFailure.equals(expectedFailure)),
                name);
          }
          suite.expect(cleanupPersistentStateRoots(path), name);
        };

    ProdigyPersistentStoredBrainSnapshot missingRetirementSecretVersion = storedSnapshotRecord;
    missingRetirementSecretVersion.secretVersion = 0;
    expectZeroSecretVersionSnapshotLoad(
        missingRetirementSecretVersion,
        false,
        "persistent brain snapshot retirement bootstrap sidecar is missing or ambiguous"_ctv,
        "load_snapshot_rejects_pending_retirement_descriptor_without_secret_version");

    ProdigyPersistentStoredBrainSnapshot terminalRetirementWithoutSecrets = storedSnapshotRecord;
    terminalRetirementWithoutSecrets.secretVersion = 0;
    auto terminalCarrier = terminalRetirementWithoutSecrets.state.masterAuthority.runtimeState.taskExecutions.find(
        retirementCarrier.executionID);
    ProdigyContainerRetirementJournal terminalDescriptorJournal = {};
    const bool parsedTerminalDescriptor =
        terminalCarrier != terminalRetirementWithoutSecrets.state.masterAuthority.runtimeState.taskExecutions.end() &&
        prodigyParsePersistentContainerRetirementDescriptor(terminalCarrier->second, terminalDescriptorJournal);
    suite.expect(parsedTerminalDescriptor, "parse_terminal_retirement_descriptor_without_secret_version");
    if (parsedTerminalDescriptor)
    {
      terminalDescriptorJournal.intents[0].killAcked = true;
      suite.expect(
          prodigyPersistentWriteContainerRetirementDescriptor(
              terminalCarrier->second, terminalDescriptorJournal),
          "write_terminal_retirement_descriptor_without_secret_version");
      ProdigyPersistentStoredBrainSnapshot missingServingSecretVersion =
          terminalRetirementWithoutSecrets;
      expectZeroSecretVersionSnapshotLoad(
          missingServingSecretVersion,
          false,
          "persistent brain snapshot serving runtime private sidecar is missing"_ctv,
          "load_snapshot_rejects_serving_runtime_descriptor_without_secret_version");
      terminalRetirementWithoutSecrets.state.masterAuthority.servingRuntimeStates.clear();
      terminalRetirementWithoutSecrets.state.masterAuthority.runtimeState.statefulServingAuthorities.clear();
      expectZeroSecretVersionSnapshotLoad(
          terminalRetirementWithoutSecrets,
          true,
          String {},
          "load_snapshot_accepts_terminal_retirement_descriptor_without_secret_version");
    }

    ProdigyPersistentStoredBrainSnapshot noRetirementWithoutSecrets = storedSnapshotRecord;
    noRetirementWithoutSecrets.secretVersion = 0;
    noRetirementWithoutSecrets.state.masterAuthority.runtimeState.taskExecutions.erase(
        retirementCarrier.executionID);
    noRetirementWithoutSecrets.state.masterAuthority.servingRuntimeStates.clear();
    noRetirementWithoutSecrets.state.masterAuthority.runtimeState.statefulServingAuthorities.clear();
    expectZeroSecretVersionSnapshotLoad(
        noRetirementWithoutSecrets,
        true,
        String {},
        "load_snapshot_accepts_no_retirement_descriptor_without_secret_version");

    String rawPublicLocalBrainStateRecord = {};
    suite.expect(readRawTidesDBRecord(dbPath, "brain"_ctv, "local_brain_state"_ctv, rawPublicLocalBrainStateRecord, &failure), "read_raw_public_local_brain_state_record");
    ProdigyPersistentStoredLocalBrainState storedLocalRecord = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicLocalBrainStateRecord, storedLocalRecord), "deserialize_raw_public_local_brain_state_record");
    suite.expect(storedLocalRecord.secretVersion != 0, "raw_public_local_brain_state_record_has_secret_version");
    suite.expect(stringContains(rawPublicLocalBrainStateRecord, storedLocalBrainState.transportTLS.clusterRootKeyPem) == false, "raw_public_local_brain_state_record_scrubs_cluster_root_key");
    suite.expect(stringContains(rawPublicLocalBrainStateRecord, storedLocalBrainState.transportTLS.localKeyPem) == false, "raw_public_local_brain_state_record_scrubs_local_key");

    String localBrainStateSecretKey = {};
    prodigyBuildPersistentSecretRecordKey("local_brain_state", storedLocalRecord.secretVersion, localBrainStateSecretKey);
    String rawLocalBrainStateSecretRecord = {};
    suite.expect(readRawTidesDBRecord(secretsDBPath, "brain"_ctv, localBrainStateSecretKey, rawLocalBrainStateSecretRecord, &failure), "read_raw_local_brain_state_secret_record");
    suite.expect(stringContains(rawLocalBrainStateSecretRecord, storedLocalBrainState.transportTLS.clusterRootKeyPem), "raw_local_brain_state_secret_record_keeps_cluster_root_key");
    suite.expect(stringContains(rawLocalBrainStateSecretRecord, storedLocalBrainState.transportTLS.localKeyPem), "raw_local_brain_state_secret_record_keeps_local_key");

    {
      ProdigyPersistentStateStore store(dbPath);
      suite.expect(store.saveBootState(storedBootState, &failure), "duplicate_save_boot");
      suite.expect(store.saveBrainSnapshot(storedSnapshot, &failure), "duplicate_save_snapshot");
      suite.expect(store.saveLocalBrainState(storedLocalBrainState, &failure), "duplicate_save_local_brain_state");
    }

    String rawPublicBootRecordAfterDuplicateSave = {};
    suite.expect(readRawTidesDBRecord(dbPath, "boot"_ctv, "local"_ctv, rawPublicBootRecordAfterDuplicateSave, &failure), "read_raw_public_boot_record_after_duplicate_save");
    ProdigyPersistentStoredBootState storedBootRecordAfterDuplicateSave = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicBootRecordAfterDuplicateSave, storedBootRecordAfterDuplicateSave), "deserialize_raw_public_boot_record_after_duplicate_save");
    suite.expect(storedBootRecordAfterDuplicateSave.secretVersion == storedBootRecord.secretVersion, "duplicate_save_boot_preserves_secret_version");

    String rawPublicSnapshotRecordAfterDuplicateSave = {};
    suite.expect(readRawTidesDBRecord(dbPath, "brain"_ctv, "snapshot"_ctv, rawPublicSnapshotRecordAfterDuplicateSave, &failure), "read_raw_public_snapshot_record_after_duplicate_save");
    ProdigyPersistentStoredBrainSnapshot storedSnapshotRecordAfterDuplicateSave = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicSnapshotRecordAfterDuplicateSave, storedSnapshotRecordAfterDuplicateSave), "deserialize_raw_public_snapshot_record_after_duplicate_save");
    suite.expect(storedSnapshotRecordAfterDuplicateSave.secretVersion == storedSnapshotRecord.secretVersion, "duplicate_save_snapshot_preserves_secret_version");

    String rawPublicLocalBrainStateRecordAfterDuplicateSave = {};
    suite.expect(readRawTidesDBRecord(dbPath, "brain"_ctv, "local_brain_state"_ctv, rawPublicLocalBrainStateRecordAfterDuplicateSave, &failure), "read_raw_public_local_brain_state_record_after_duplicate_save");
    ProdigyPersistentStoredLocalBrainState storedLocalRecordAfterDuplicateSave = {};
    suite.expect(BitseryEngine::deserializeSafe(rawPublicLocalBrainStateRecordAfterDuplicateSave, storedLocalRecordAfterDuplicateSave), "deserialize_raw_public_local_brain_state_record_after_duplicate_save");
    suite.expect(storedLocalRecordAfterDuplicateSave.secretVersion == storedLocalRecord.secretVersion, "duplicate_save_local_brain_state_preserves_secret_version");

    ProdigyPersistentStateStore store(dbPath);

    ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt loadedConsumedReceipt = {};
    ProdigyPersistentLegacyControllerBootstrapConsumptionWitness loadedLegacyWitness = {};

    bool reopenConsumedReceipt = store.loadConsumedBootstrapBundleSupersessionReceipt(loadedConsumedReceipt, &failure);
    suite.expect(reopenConsumedReceipt, "reopen_consumed_bootstrap_supersession_receipt");
    suite.expect(loadedConsumedReceipt.operationID == 0x9012 &&
                     loadedConsumedReceipt.clusterUUID == storedSnapshot.brainConfig.clusterUUID &&
                     loadedConsumedReceipt.localMachineUUID == storedLocalBrainState.uuid &&
                     loadedConsumedReceipt.targetControlSocketPath.equals("/run/prodigy/control.sock"_ctv) &&
                     loadedConsumedReceipt.expectedIncompleteWorkerBundleSHA256.equals("1111111111111111111111111111111111111111111111111111111111"_ctv) &&
                     loadedConsumedReceipt.successorBundleSHA256.equals(replacementConsumedReceiptSuccessorDigest) &&
                     loadedConsumedReceipt.localContainerCheckpointSHA256.equals("3333333333333333333333333333333333333333333333333333333333"_ctv),
                 "reopen_consumed_bootstrap_supersession_receipt_roundtrip");
    suite.expect(store.loadLegacyControllerBootstrapConsumptionWitness(
                     loadedLegacyWitness, &failure) &&
                     prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
                         loadedLegacyWitness, loadedConsumedReceipt),
                 "reopen_legacy_bootstrap_consumption_witness_roundtrip");

    ProdigyPersistentBootState loadedBootState = {};
    ProdigyPersistentBrainSnapshot loadedSnapshot = {};
    ProdigyPersistentLocalBrainState loadedLocalBrainState = {};

    bool reopenBoot = store.loadBootState(loadedBootState, &failure);
    if (!reopenBoot)
    {
      basics_log("detail reopen_boot: %s\n", failure.c_str());
    }
    suite.expect(reopenBoot, "reopen_boot");
    suite.expect(equalBootStates(expectedManagedBootState, loadedBootState), "reopen_boot_roundtrip");

    bool reopenSnapshot = store.loadBrainSnapshot(loadedSnapshot, &failure);
    if (!reopenSnapshot)
    {
      basics_log("detail reopen_snapshot: %s\n", failure.c_str());
    }
    suite.expect(reopenSnapshot, "reopen_snapshot");
    suite.expect(equalBrainSnapshots(expectedManagedSnapshot, loadedSnapshot), "reopen_snapshot_roundtrip");

    bool reopenLocalBrainState = store.loadLocalBrainState(loadedLocalBrainState, &failure);
    if (!reopenLocalBrainState)
    {
      basics_log("detail reopen_local_brain_state: %s\n", failure.c_str());
    }
    suite.expect(reopenLocalBrainState, "reopen_local_brain_state");
    suite.expect(equalLocalBrainStates(storedLocalBrainState, loadedLocalBrainState), "reopen_local_brain_state_roundtrip");

    bool removeSnapshot = store.removeBrainSnapshot(&failure);
    if (!removeSnapshot)
    {
      basics_log("detail remove_snapshot: %s\n", failure.c_str());
    }
    suite.expect(removeSnapshot, "remove_snapshot");

    bool missingSnapshot = store.loadBrainSnapshot(loadedSnapshot, &failure);
    suite.expect(missingSnapshot == false, "load_snapshot_missing");
    suite.expect(failure.equals("record not found"_ctv), "load_snapshot_missing_reason");

    uint128_t missingClusterUUID = 0;
    suite.expect(store.readStoredClusterUUID(missingClusterUUID, &failure) == false &&
                     missingClusterUUID == 0 && failure.equals("record not found"_ctv),
                 "read_stored_cluster_uuid_rejects_missing_snapshot");

    uint128_t generatedLocalBrainUUID = 0;
    suite.expect(store.loadOrCreateLocalBrainUUID(generatedLocalBrainUUID, &failure), "load_or_create_local_brain_uuid");
    suite.expect(generatedLocalBrainUUID == storedLocalBrainState.uuid, "load_or_create_local_brain_uuid_reuses_existing");
    suite.expect(failure.size() == 0, "load_or_create_local_brain_uuid_clears_failure");

    ProdigyPersistentLocalBrainState preservedOwnerState = {};
    suite.expect(store.loadLocalBrainState(preservedOwnerState, &failure), "load_local_brain_state_after_load_or_create_uuid");
    suite.expect(preservedOwnerState.ownerClusterUUID == storedLocalBrainState.ownerClusterUUID, "load_or_create_local_brain_uuid_preserves_owner_cluster_uuid");
  }

  {
    std::string freshScratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-state-fresh-XXXXXX");
    char *freshScratch = freshScratchTemplate.data();
    char *freshCreated = mkdtemp(freshScratch);
    suite.expect(freshCreated != nullptr, "fresh_mkdtemp_created");
    if (freshCreated != nullptr)
    {
      String freshPath;
      freshPath.assign(freshCreated);

      ProdigyPersistentStateStore freshStore(freshPath);
      String failure;
      uint128_t firstUUID = 0;
      uint128_t secondUUID = 0;

      suite.expect(freshStore.loadOrCreateLocalBrainUUID(firstUUID, &failure), "fresh_load_or_create_local_brain_uuid");
      suite.expect(firstUUID != 0, "fresh_load_or_create_local_brain_uuid_nonzero");
      suite.expect(failure.size() == 0, "fresh_load_or_create_local_brain_uuid_clears_failure");
      suite.expect(freshStore.loadOrCreateLocalBrainUUID(secondUUID, &failure), "fresh_reopen_local_brain_uuid");
      suite.expect(secondUUID == firstUUID, "fresh_reopen_local_brain_uuid_persists");

      ProdigyPersistentLocalBrainState freshLocalState = {};
      suite.expect(freshStore.loadLocalBrainState(freshLocalState, &failure), "fresh_load_local_brain_state_after_uuid_create");
      suite.expect(freshLocalState.ownerClusterUUID == 0, "fresh_load_local_brain_state_owner_cluster_uuid_zero");

      suite.expect(cleanupPersistentStateRoots(freshPath), "fresh_cleanup_state_directory");
    }
  }

  {
    ProdigyPersistentLocalBrainState seed;
    const bool haveSeed = makePersistentLocalTransportCredentialState(seed, ProdigyTransportCredentialNodeRole::brain);
    suite.expect(haveSeed, "transport_electorate_fixture");
    if (!haveSeed) return 1;
    Vector<ProdigyTransportCredentialEnrollment> ledger;
    prodigyTransportCredentialBootstrapLedger(seed.transportCredentials, ledger);
    auto voter = ledger.back();
    for (const auto& entry : ledger)
      if (entry.role == ProdigyTransportCredentialNodeRole::brain) voter = entry;
    Vector<uint128_t> voters = {voter.nodeUUID};
    for (unsigned index = 1; index <= 2; ++index)
    {
      auto extra = voter;
      extra.nodeUUID += index * 16;
      extra.operationUUID += index * 16;
      ledger.push_back(extra);
      voters.push_back(extra.nodeUUID);
    }
    auto target = voter;
    target.operationUUID += 128;
    target.nodeUUID += 128;
    target.authorityGeneration = 20;
    target.state = ProdigyTransportCredentialEnrollmentState::pending;
    ledger.push_back(target);
    ProdigyTransportCredentialEnrollmentOperation operation;
    operation.enrollment = target;
    operation.electorate = voters;
    operation.pinnedMasterAuthorityEpoch = 3;
    operation.transitionGeneration = 20;
    Vector<ProdigyTransportCredentialEnrollmentOperation> operations = {operation};
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 20),
                 "transport_electorate_restores_full_original_voters");
    operations[0].electorate.resize(1);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 20),
                 "transport_electorate_restore_rejects_shrunken_majority");
    operations[0] = operation;
    ledger.back().state = ProdigyTransportCredentialEnrollmentState::active;
    operations[0].enrollment = ledger.back();
    operations[0].phase = ProdigyTransportCredentialEnrollmentOperationPhase::active;
    operations[0].transitionGeneration = 21;
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 21),
                 "transport_electorate_activation_excludes_new_brain_from_original_voters");
    auto concurrent = operation;
    concurrent.enrollment.operationUUID += 128;
    concurrent.enrollment.nodeUUID += 128;
    concurrent.enrollment.authorityGeneration = 22;
    concurrent.transitionGeneration = 22;
    concurrent.electorate.push_back(target.nodeUUID);
    ledger.push_back(concurrent.enrollment);
    operations.push_back(concurrent);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 22),
                 "transport_electorate_restore_rejects_concurrent_unfinished_enrollments");
    ProdigyTransportCredentialAuthorityRoot malformed;
    malformed.authorityEpoch = 1;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollments({}, &malformed, 1, 1),
                 "transport_empty_ledger_rejects_partial_authority_metadata");
    malformed.authorityEpoch = 0;
    malformed.root[0] = 1;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollments({}, &malformed, 1, 1),
                 "transport_empty_ledger_rejects_orphan_secret");
  }

  {
    ProdigyPersistentLocalBrainState seed = {};
    suite.expect(makePersistentLocalTransportCredentialState(seed, ProdigyTransportCredentialNodeRole::brain),
                 "transport_cohort_persistence_fixture");
    Vector<ProdigyTransportCredentialEnrollment> ledger;
    prodigyTransportCredentialBootstrapLedger(seed.transportCredentials, ledger);
    ProdigyTransportCredentialEnrollment voter = {};
    for (const auto& entry : ledger)
      if (entry.role == ProdigyTransportCredentialNodeRole::brain) voter = entry;
    auto duplicateLedger = ledger;
    auto duplicateIdentity = voter;
    duplicateIdentity.operationUUID += 0x10000;
    duplicateIdentity.state = ProdigyTransportCredentialEnrollmentState::pending;
    duplicateLedger.push_back(duplicateIdentity);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollments(
                     duplicateLedger, &seed.transportCredentialAuthorityRoot, voter.clusterUUID, 20),
                 "transport_cohort_rejects_active_plus_pending_same_node_role");
    duplicateLedger.back().state = ProdigyTransportCredentialEnrollmentState::revoked;
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollments(
                     duplicateLedger, &seed.transportCredentialAuthorityRoot, voter.clusterUUID, 20),
                 "transport_cohort_preserves_revoked_identity_history");
    Vector<uint128_t> voters = {voter.nodeUUID};
    for (uint32_t index = 1; index <= 2; ++index)
    {
      auto extra = voter;
      extra.nodeUUID += index * 16;
      extra.operationUUID += index * 16;
      ledger.push_back(extra);
      voters.push_back(extra.nodeUUID);
    }
    Vector<ProdigyTransportCredentialEnrollmentOperation> operations;
    for (uint32_t machine = 1; machine <= 3; ++machine)
      for (uint32_t role = 1; role <= (machine == 3 ? 1u : 2u); ++role)
      {
        ProdigyTransportCredentialEnrollmentOperation operation = {};
        operation.enrollment = voter;
        operation.enrollment.nodeUUID += 1024 + machine;
        operation.enrollment.operationUUID += 1024 + machine * 2 + role;
        operation.enrollment.role = role == 1 ? ProdigyTransportCredentialNodeRole::neuron : ProdigyTransportCredentialNodeRole::brain;
        operation.enrollment.authorityGeneration = 20;
        operation.enrollment.state = ProdigyTransportCredentialEnrollmentState::pending;
        operation.electorate = voters;
        operation.pinnedMasterAuthorityEpoch = 3;
        operation.transitionGeneration = 20;
        ledger.push_back(operation.enrollment);
        operations.push_back(operation);
      }
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 20),
                 "transport_cohort_persists_all_five_roles_with_old_electorate");
    auto partial = operations;
    partial.resize(partial.size() - 1);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(partial, ledger, 20),
                 "transport_cohort_rejects_ledger_member_without_operation");
    const uint32_t cohortStart = ledger.size() - operations.size();
    operations[0].phase = ProdigyTransportCredentialEnrollmentOperationPhase::active;
    operations[0].enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
    operations[0].transitionGeneration = 21;
    ledger[cohortStart] = operations[0].enrollment;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 21),
                 "transport_cohort_rejects_partial_activation");
    for (uint32_t index = 0; index < operations.size(); ++index)
    {
      operations[index].phase = ProdigyTransportCredentialEnrollmentOperationPhase::active;
      operations[index].enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
      operations[index].transitionGeneration = 21;
      ledger[cohortStart + index] = operations[index].enrollment;
    }
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 21),
                 "transport_cohort_active_new_brains_do_not_join_sibling_electorate");
    auto staleLeader = operations;
    ++staleLeader[1].pinnedMasterAuthorityEpoch;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(staleLeader, ledger, 21),
                 "transport_cohort_rejects_mixed_local_callback_epochs");
    auto differentVoters = operations;
    differentVoters[1].electorate[0] = operations[1].enrollment.nodeUUID;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(differentVoters, ledger, 21),
                 "transport_cohort_rejects_target_substituted_as_voter");
    operations[0].phase = ProdigyTransportCredentialEnrollmentOperationPhase::delivered;
    operations[0].transitionGeneration = 22;
    operations[1].phase = ProdigyTransportCredentialEnrollmentOperationPhase::delivered;
    operations[1].transitionGeneration = 22;
    std::reverse(operations[1].electorate.begin(), operations[1].electorate.end());
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 22),
                 "transport_cohort_preserves_undelivered_targets_after_one_machine_receipt");
    ProdigyMasterAuthorityRuntimeState runtime = {};
    runtime.generation = 22;
    runtime.transportCredentialEnrollments = ledger;
    runtime.transportCredentialEnrollmentOperations = operations;
    String bytes = {};
    BitseryEngine::serialize(bytes, runtime);
    ProdigyMasterAuthorityRuntimeState restored = {};
    suite.expect(BitseryEngine::deserializeSafe(bytes, restored) &&
                     restored.transportCredentialEnrollmentOperations.size() == operations.size() &&
                     prodigyValidatePersistentTransportCredentialEnrollmentOperations(
                         restored.transportCredentialEnrollmentOperations, restored.transportCredentialEnrollments, restored.generation),
                 "transport_cohort_roundtrips_existing_runtime_codec_during_delivery");
    for (auto& operation : operations)
      operation.phase = ProdigyTransportCredentialEnrollmentOperationPhase::delivered;
    auto inventedVoter = operations;
    for (auto& operation : inventedVoter)
      operation.electorate = {uint128_t(0xfefefefe)};
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(inventedVoter, ledger, 22),
                 "transport_cohort_terminal_history_rejects_consistently_invented_voters");
    for (auto& enrollment : ledger)
      if (enrollment.nodeUUID == voter.nodeUUID && enrollment.role == ProdigyTransportCredentialNodeRole::brain)
        enrollment.state = ProdigyTransportCredentialEnrollmentState::revoked;
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 22),
                 "transport_cohort_terminal_history_survives_later_old_voter_revocation");
    operations.back().phase = ProdigyTransportCredentialEnrollmentOperationPhase::active;
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, 22),
                 "transport_cohort_cannot_resume_delivery_after_old_electorate_changed");
  }

  {
    ProdigyPersistentLocalBrainState seed = {};
    suite.expect(makePersistentLocalTransportCredentialState(seed, ProdigyTransportCredentialNodeRole::brain),
                 "transport_lifecycle_fixture");
    Vector<ProdigyTransportCredentialEnrollment> ledger;
    prodigyTransportCredentialBootstrapLedger(seed.transportCredentials, ledger);
    ProdigyTransportCredentialEnrollment predecessor = {};
    for (const auto& entry : ledger)
      if (entry.role == ProdigyTransportCredentialNodeRole::brain) predecessor = entry;
    Vector<uint128_t> lifecycleVoters = {predecessor.nodeUUID};
    for (uint32_t index = 1; index <= 2; ++index)
    {
      auto voter = predecessor;
      voter.nodeUUID += 0x100 * index;
      voter.operationUUID += 0x100 * index;
      ledger.push_back(voter);
      lifecycleVoters.push_back(voter.nodeUUID);
    }
    ProdigyTransportCredentialEnrollmentOperation lifecycle = {};
    lifecycle.protocolVersion = 2;
    lifecycle.lifecycleOperationUUID = predecessor.operationUUID + 0x9000;
    lifecycle.lifecycleKind = ProdigyTransportCredentialLifecycleKind::rotate;
    lifecycle.predecessor = predecessor;
    lifecycle.successor = predecessor;
    lifecycle.successor.operationUUID += 0x8000;
    lifecycle.successor.authorityGeneration = 20;
    lifecycle.successor.state = ProdigyTransportCredentialEnrollmentState::pending;
    lifecycle.electorate = lifecycleVoters;
    std::sort(lifecycle.electorate.begin(), lifecycle.electorate.end());
    lifecycle.frozenAuthorityGeneration = 19;
    lifecycle.pinnedMasterAuthorityEpoch = 3;
    lifecycle.transitionGeneration = 20;
    lifecycle.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::prepared;
    Vector<ProdigyTransportCredentialEnrollmentOperation> lifecycleOperations = {lifecycle};
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(lifecycleOperations, ledger, 20),
                 "transport_lifecycle_prepared_successor_is_not_in_ledger");

    ProdigyMasterAuthorityRuntimeState runtime = {};
    runtime.generation = 20;
    runtime.transportCredentialEnrollments = ledger;
    runtime.transportCredentialEnrollmentOperations = lifecycleOperations;
    String lifecycleBytes = {};
    BitseryEngine::serialize(lifecycleBytes, runtime);
    ProdigyMasterAuthorityRuntimeState restored = {};
    suite.expect(BitseryEngine::deserializeSafe(lifecycleBytes, restored) &&
                     restored.transportCredentialEnrollmentOperations.size() == 1 &&
                     restored.transportCredentialEnrollmentOperations[0] == lifecycle &&
                     prodigyValidatePersistentTransportCredentialEnrollmentOperations(
                         restored.transportCredentialEnrollmentOperations, restored.transportCredentialEnrollments, 20),
                 "transport_lifecycle_runtime16_roundtrip");

    auto oldLayout = predecessor;
    oldLayout.state = ProdigyTransportCredentialEnrollmentState::pending;
    ProdigyTransportCredentialEnrollmentOperation legacy = {};
    legacy.enrollment = oldLayout;
    legacy.electorate = lifecycle.electorate;
    legacy.pinnedMasterAuthorityEpoch = 3;
    legacy.transitionGeneration = 20;
    String legacyBytes = {};
    BitseryEngine::serialize(legacyBytes, legacy);
    ProdigyTransportCredentialEnrollmentOperation restoredLegacy = {};
    suite.expect(BitseryEngine::deserializeSafe(legacyBytes, restoredLegacy) && restoredLegacy == legacy,
                 "transport_lifecycle_preserves_v1_operation_layout");

    auto shrunken = lifecycleOperations;
    shrunken[0].electorate.resize(2);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(shrunken, ledger, 20),
                 "transport_lifecycle_rejects_shrunken_frozen_electorate");
    auto orphan = lifecycleOperations;
    ledger.push_back(orphan[0].successor);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(orphan, ledger, 20),
                 "transport_lifecycle_rejects_successor_before_cutover");
    ledger.pop_back();
    auto duplicate = lifecycleOperations;
    duplicate.push_back(lifecycle);
    suite.expect(!prodigyValidatePersistentTransportCredentialEnrollmentOperations(duplicate, ledger, 20),
                 "transport_lifecycle_rejects_duplicate_lifecycle_uuid");

    lifecycle.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
    lifecycle.successor.state = ProdigyTransportCredentialEnrollmentState::active;
    lifecycle.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
    lifecycle.activationGeneration = 21;
    lifecycle.transitionGeneration = 21;
    lifecycleOperations = {lifecycle};
    for (auto& entry : ledger)
      if (entry.operationUUID == predecessor.operationUUID) entry.state = ProdigyTransportCredentialEnrollmentState::revoked;
    ledger.push_back(lifecycle.successor);
    suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(lifecycleOperations, ledger, 21),
                 "transport_lifecycle_active_substitutes_successor_without_shrinking_voters");
    lifecycleOperations[0].protocolVersion = 3;
    runtime.generation = 21;
    runtime.transportCredentialEnrollments = ledger;
    runtime.transportCredentialEnrollmentOperations = lifecycleOperations;
    String malformedBytes = {};
    BitseryEngine::serialize(malformedBytes, runtime);
    ProdigyMasterAuthorityRuntimeState malformed = {};
    suite.expect(!BitseryEngine::deserializeSafe(malformedBytes, malformed),
                 "transport_lifecycle_rejects_unknown_row_version");
  }

  {
    ProdigyPersistentLocalBrainState legacyState = {};
    legacyState.uuid = uint128_t(0xAA01);
    legacyState.ownerClusterUUID = uint128_t(0xCC01);
    LegacyPersistentLocalBrainStateWire legacyWire = {};
    legacyWire.uuid = legacyState.uuid;
    legacyWire.ownerClusterUUID = legacyState.ownerClusterUUID;
    String legacyBytes = {};
    String currentBytes = {};
    BitseryEngine::serialize(legacyBytes, legacyWire);
    BitseryEngine::serialize(currentBytes, legacyState);
    ProdigyPersistentLocalBrainState decodedLegacyState = {};
    suite.expect(
        legacyBytes.equals(currentBytes) && BitseryEngine::deserializeSafe(legacyBytes, decodedLegacyState) &&
            decodedLegacyState.uuid == legacyState.uuid &&
            decodedLegacyState.ownerClusterUUID == legacyState.ownerClusterUUID &&
            !decodedLegacyState.transportCredentials.enabled &&
            !decodedLegacyState.transportCredentialAuthorityRoot.valid(),
        "local_transport_credentials_preserve_legacy_disabled_bytes");

    ProdigyPersistentLocalBrainState brainState = {};
    ProdigyPersistentLocalBrainState neuronState = {};
    suite.expect(
        makePersistentLocalTransportCredentialState(brainState, ProdigyTransportCredentialNodeRole::brain) &&
            makePersistentLocalTransportCredentialState(neuronState, ProdigyTransportCredentialNodeRole::neuron),
        "local_transport_credentials_build_valid_brain_and_neuron_fixtures");

    auto expectLocalCredentialCodecRoundtrip =
        [&](const ProdigyPersistentLocalBrainState& expected, const char *name) {
          String binary = {};
          BitseryEngine::serialize(binary, expected);
          ProdigyPersistentLocalBrainState decodedBinary = {};
          String json = {};
          renderProdigyPersistentLocalBrainStateJSON(expected, json);
          ProdigyPersistentLocalBrainState decodedJSON = {};
          String localFailure = {};
          const bool ok = BitseryEngine::deserializeSafe(binary, decodedBinary) &&
              prodigyPersistentSerializedEqual(expected, decodedBinary) &&
              parseProdigyPersistentLocalBrainStateJSON(json, decodedJSON, &localFailure) &&
              prodigyPersistentSerializedEqual(expected, decodedJSON);
          suite.expect(ok, name);
          Vault::secureClearString(binary);
          Vault::secureClearString(json);
        };
    expectLocalCredentialCodecRoundtrip(
        brainState, "local_transport_credentials_brain_json_and_binary_roundtrip");
    expectLocalCredentialCodecRoundtrip(
        neuronState, "local_transport_credentials_neuron_json_and_binary_roundtrip");

    {
      auto cleared = neuronState.transportCredentials;
      cleared.clear();
      suite.expect(!cleared.enabled && cleared.committedAuthorityGeneration == 0 &&
                       prodigyTransportCredentialBootstrapValid(cleared),
                   "transport_credential_bootstrap_clear_resets_committed_generation");

      Vector<ProdigyTransportCredentialEnrollment> ledger = {};
      prodigyTransportCredentialBootstrapLedger(neuronState.transportCredentials, ledger);
      const ProdigyTransportCredentialEnrollment *local = nullptr;
      for (const auto& enrollment : ledger)
        if (enrollment.nodeUUID == neuronState.uuid && enrollment.role == ProdigyTransportCredentialNodeRole::neuron)
          local = &enrollment;
      ProdigyTransportCredentialBootstrap defaultRevision = {};
      suite.expect(
          local != nullptr && prodigyBuildTransportCredentialBootstrap(brainState.transportCredentialAuthorityRoot, *local, ledger,
              true, defaultRevision) && defaultRevision.committedAuthorityGeneration == 19,
          "transport_credential_bootstrap_default_revision_is_max_active_generation");
      ProdigyPersistentLocalBrainState rebuiltNeuron = {};
      suite.expect(
          local != nullptr && prodigyBuildLocalTransportCredentialState(brainState.transportCredentialAuthorityRoot, ledger,
              neuronState.uuid, ProdigyTransportCredentialNodeRole::neuron, rebuiltNeuron, 23) &&
              rebuiltNeuron.transportCredentials.committedAuthorityGeneration == 23,
          "local_transport_credential_builder_accepts_explicit_committed_revision");
      defaultRevision.committedAuthorityGeneration = 18;
      suite.expect(!prodigyTransportCredentialBootstrapValid(defaultRevision),
                   "transport_credential_bootstrap_rejects_revision_before_creation_generation");
    }

    {
      const auto current = neuronState.transportCredentials;
      auto projection = current;
      OPENSSL_cleanse(projection.self.secret, sizeof(projection.self.secret));
      projection.committedAuthorityGeneration = current.committedAuthorityGeneration + 2;
      auto newPeer = projection.authorizedPeers.front();
      newPeer.operationUUID += 0x100;
      newPeer.nodeUUID += 0x100;
      newPeer.authorityGeneration = projection.committedAuthorityGeneration;
      projection.authorizedPeers.push_back(newPeer);
      ProdigyTransportCredentialBootstrap applied = {};
      const bool appliedNew = prodigyApplyTransportCredentialPeerProjection(current, projection, applied);
      suite.expect(appliedNew && applied.committedAuthorityGeneration == projection.committedAuthorityGeneration &&
                       CRYPTO_memcmp(applied.self.secret, current.self.secret, sizeof(applied.self.secret)) == 0 &&
                       applied.authorizedPeers == projection.authorizedPeers,
                   "transport_credential_projection_advances_without_replacing_self_secret");

      auto inPlace = current;
      suite.expect(prodigyApplyTransportCredentialPeerProjection(inPlace, projection, inPlace) &&
                       prodigyTransportCredentialBootstrapSameProjection(inPlace, applied) &&
                       CRYPTO_memcmp(inPlace.self.secret, current.self.secret, sizeof(inPlace.self.secret)) == 0,
                   "transport_credential_projection_in_place_update_preserves_self_secret");

      auto duplicate = projection;
      ProdigyTransportCredentialBootstrap duplicateResult = {};
      const bool appliedDuplicate = prodigyApplyTransportCredentialPeerProjection(applied, duplicate, duplicateResult);
      auto divergent = duplicate;
      divergent.authorizedPeers.pop_back();
      ProdigyTransportCredentialBootstrap ignored = {};
      auto rollback = duplicate;
      rollback.committedAuthorityGeneration--;
      suite.expect(appliedDuplicate && duplicateResult.committedAuthorityGeneration == applied.committedAuthorityGeneration &&
                       !prodigyApplyTransportCredentialPeerProjection(applied, divergent, ignored) &&
                       !prodigyApplyTransportCredentialPeerProjection(applied, rollback, ignored),
                   "transport_credential_projection_rejects_same_revision_divergence_and_rollback");

      auto wrongSelf = projection;
      ++wrongSelf.self.nodeUUID;
      suite.expect(!prodigyApplyTransportCredentialPeerProjection(applied, wrongSelf, ignored),
                   "transport_credential_projection_rejects_self_identity_change");
    }

    {
      // A worker stores its Neuron credential directly. A colocated Neuron is
      // rebuilt from the Brain's retained root and Brain-role credential; both
      // paths accept only a public Neuron projection and preserve local secret
      // material.
      ProdigyPersistentLocalBrainState colocated = brainState;
      // The generic fixture has a separate worker. A Brain host also retains
      // its own distinct Neuron enrollment, as initial provisioning supplies.
      auto localNeuronEnrollment = colocated.transportCredentials.authorizedPeers.front();
      localNeuronEnrollment.nodeUUID = colocated.uuid;
      localNeuronEnrollment.operationUUID = 0xB102;
      colocated.transportCredentials.authorizedPeers.push_back(localNeuronEnrollment);
      Vector<ProdigyTransportCredentialEnrollment> brainLedger = {};
      prodigyTransportCredentialBootstrapLedger(colocated.transportCredentials, brainLedger);
      ProdigyPersistentLocalBrainState derivedNeuron = {};
      const bool derived = prodigyBuildLocalTransportCredentialState(
          colocated.transportCredentialAuthorityRoot, brainLedger, colocated.uuid,
          ProdigyTransportCredentialNodeRole::neuron, derivedNeuron,
          colocated.transportCredentials.committedAuthorityGeneration);
      suite.expect(derived, "local_transport_peer_projection_derives_colocated_neuron_fixture");
      auto projection = derivedNeuron.transportCredentials;
      OPENSSL_cleanse(projection.self.secret, sizeof(projection.self.secret));
      projection.committedAuthorityGeneration += 2;
      ProdigyTransportCredentialEnrollment addedBrain = {};
      if (!projection.authorizedPeers.empty()) addedBrain = projection.authorizedPeers.front();
      addedBrain.operationUUID += 0x440;
      addedBrain.nodeUUID += 0x440;
      addedBrain.authorityGeneration = projection.committedAuthorityGeneration;
      addedBrain.role = ProdigyTransportCredentialNodeRole::brain;
      projection.authorizedPeers.push_back(addedBrain);

      const auto originalRoot = colocated.transportCredentialAuthorityRoot;
      const auto originalBrainSecret = colocated.transportCredentials.self;
      ProdigyTransportCredentialBootstrap rebuiltNeuron = {};
      const bool appliedColocated = derived && prodigyApplyLocalTransportCredentialPeerProjection(
          colocated, projection, rebuiltNeuron);
      const bool retainedAddedBrain = std::any_of(colocated.transportCredentials.authorizedPeers.begin(),
          colocated.transportCredentials.authorizedPeers.end(), [&](const auto& peer) { return peer == addedBrain; });
      suite.expect(appliedColocated && colocated.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::brain &&
                       colocated.transportCredentialAuthorityRoot.authorityEpoch == originalRoot.authorityEpoch &&
                       colocated.transportCredentialAuthorityRoot.keyEpoch == originalRoot.keyEpoch &&
                       colocated.transportCredentialAuthorityRoot.authorityGeneration == originalRoot.authorityGeneration &&
                       CRYPTO_memcmp(colocated.transportCredentialAuthorityRoot.root, originalRoot.root,
                                     sizeof(originalRoot.root)) == 0 &&
                       CRYPTO_memcmp(colocated.transportCredentials.self.secret, originalBrainSecret.secret,
                                     sizeof(originalBrainSecret.secret)) == 0 &&
                       rebuiltNeuron.self.role == ProdigyTransportCredentialNodeRole::neuron &&
                       CRYPTO_memcmp(rebuiltNeuron.self.secret, derivedNeuron.transportCredentials.self.secret,
                                     sizeof(rebuiltNeuron.self.secret)) == 0 && retainedAddedBrain,
                   "local_transport_peer_projection_preserves_colocated_brain_root_and_both_role_secrets");

      ProdigyPersistentLocalBrainState worker = neuronState;
      const auto workerSecret = worker.transportCredentials.self;
      ProdigyTransportCredentialBootstrap workerProjection = worker.transportCredentials;
      OPENSSL_cleanse(workerProjection.self.secret, sizeof(workerProjection.self.secret));
      workerProjection.committedAuthorityGeneration += 2;
      auto workerAddedBrain = workerProjection.authorizedPeers.front();
      workerAddedBrain.operationUUID += 0x550;
      workerAddedBrain.nodeUUID += 0x550;
      workerAddedBrain.authorityGeneration = workerProjection.committedAuthorityGeneration;
      workerAddedBrain.role = ProdigyTransportCredentialNodeRole::brain;
      workerProjection.authorizedPeers.push_back(workerAddedBrain);
      ProdigyTransportCredentialBootstrap workerResult = {};
      suite.expect(prodigyApplyLocalTransportCredentialPeerProjection(worker, workerProjection, workerResult) &&
                       !worker.transportCredentialAuthorityRoot.valid() &&
                       worker.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::neuron &&
                       CRYPTO_memcmp(worker.transportCredentials.self.secret, workerSecret.secret,
                                     sizeof(workerSecret.secret)) == 0 &&
                       CRYPTO_memcmp(workerResult.self.secret, workerSecret.secret, sizeof(workerSecret.secret)) == 0,
                   "local_transport_peer_projection_preserves_worker_neuron_secret_without_root");

      const auto acceptedColocated = colocated;
      ProdigyTransportCredentialBootstrap ignored = {};
      auto divergent = projection;
      divergent.authorizedPeers.pop_back();
      auto stale = projection;
      --stale.committedAuthorityGeneration;
      auto missingOwnBrain = projection;
      missingOwnBrain.committedAuthorityGeneration += 1;
      missingOwnBrain.authorizedPeers.erase(std::remove_if(missingOwnBrain.authorizedPeers.begin(),
          missingOwnBrain.authorizedPeers.end(), [&](const auto& peer) {
            return peer.nodeUUID == colocated.uuid && peer.role == ProdigyTransportCredentialNodeRole::brain;
          }), missingOwnBrain.authorizedPeers.end());
      suite.expect(!prodigyApplyLocalTransportCredentialPeerProjection(colocated, divergent, ignored) &&
                       prodigyPersistentSerializedEqual(colocated, acceptedColocated) &&
                       !prodigyApplyLocalTransportCredentialPeerProjection(colocated, stale, ignored) &&
                       prodigyPersistentSerializedEqual(colocated, acceptedColocated) &&
                       !prodigyApplyLocalTransportCredentialPeerProjection(colocated, missingOwnBrain, ignored) &&
                       prodigyPersistentSerializedEqual(colocated, acceptedColocated),
                   "local_transport_peer_projection_rejects_divergent_stale_or_missing_own_brain_without_mutation");
    }

    {
      Vector<ProdigyTransportCredentialEnrollment> cohort = {};
      prodigyTransportCredentialBootstrapLedger(brainState.transportCredentials, cohort);
      ProdigyTransportCredentialEnrollment secondBrain = {};
      for (const auto& enrollment : cohort)
        if (enrollment.role == ProdigyTransportCredentialNodeRole::brain)
          secondBrain = enrollment;
      ++secondBrain.operationUUID;
      secondBrain.nodeUUID += 0x200;
      cohort.push_back(secondBrain);
      const ProdigyTransportCredentialEnrollment *firstBrain = nullptr;
      for (const auto& enrollment : cohort)
        if (enrollment.role == ProdigyTransportCredentialNodeRole::brain && enrollment.nodeUUID == brainState.uuid)
          firstBrain = &enrollment;
      ProdigyTransportCredentialBootstrap firstProjection = {}, secondProjection = {};
      const bool built = firstBrain != nullptr && prodigyBuildTransportCredentialBootstrap(brainState.transportCredentialAuthorityRoot,
          *firstBrain, cohort, true, firstProjection) &&
          prodigyBuildTransportCredentialBootstrap(brainState.transportCredentialAuthorityRoot,
              secondBrain, cohort, true, secondProjection);
      Vector<ProdigyTransportCredentialEnrollment> firstLedger = {}, secondLedger = {};
      if (built)
      {
        prodigyTransportCredentialBootstrapLedger(firstProjection, firstLedger);
        prodigyTransportCredentialBootstrapLedger(secondProjection, secondLedger);
      }
      suite.expect(built && firstLedger == secondLedger,
                   "transport_credential_bootstrap_ledger_is_canonical_across_brain_projections");
    }

    for (bool colocated : {false, true})
    {
      auto owner = colocated ? brainState : neuronState;
      const auto authority = brainState.transportCredentialAuthorityRoot;
      if (colocated)
      {
        auto localNeuron = owner.transportCredentials.authorizedPeers.front();
        localNeuron.nodeUUID = owner.uuid;
        localNeuron.operationUUID += 0xA000;
        owner.transportCredentials.authorizedPeers.push_back(localNeuron);
      }
      ProdigyTransportCredentialBootstrap current;
      suite.expect(prodigyBuildLocalNeuronTransportCredentialBootstrap(owner, current),
                   "transport_lifecycle_local_fixture_has_role_scoped_neuron");
      auto makeRotation = [&](const ProdigyTransportCredentialBootstrap& source, uint64_t frozen, uint128_t id) {
        ProdigyTransportCredentialLifecycleProjection projection;
        projection.protocolVersion = 1;
        auto& operation = projection.operation;
        operation.protocolVersion = 2;
        operation.lifecycleOperationUUID = id;
        operation.predecessor.operationUUID = source.self.operationUUID;
        operation.predecessor.nodeUUID = source.self.nodeUUID;
        operation.predecessor.clusterUUID = source.self.clusterUUID;
        operation.predecessor.authorityEpoch = source.self.authorityEpoch;
        operation.predecessor.keyEpoch = source.self.keyEpoch;
        operation.predecessor.authorityGeneration = source.self.authorityGeneration;
        operation.predecessor.role = source.self.role;
        operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::active;
        operation.successor = operation.predecessor;
        operation.successor.operationUUID = id + 1;
        operation.successor.authorityGeneration = frozen + 1;
        operation.successor.state = ProdigyTransportCredentialEnrollmentState::pending;
        for (const auto& peer : source.authorizedPeers) operation.electorate.push_back(peer.nodeUUID);
        operation.frozenAuthorityGeneration = frozen;
        operation.transitionGeneration = frozen + 1;
        operation.pinnedMasterAuthorityEpoch = 7;
        projection.committedAuthorityGeneration = frozen + 1;
        projection.target = source;
        projection.target.committedAuthorityGeneration = projection.committedAuthorityGeneration;
        auto activeSuccessor = operation.successor;
        activeSuccessor.state = ProdigyTransportCredentialEnrollmentState::active;
        (void)prodigyDeriveTransportNodeCredential(authority, activeSuccessor, projection.target.self);
        return projection;
      };
      auto prepared = makeRotation(current, 19, 0xEE000);
      auto active = prepared;
      active.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
      active.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
      active.operation.successor.state = ProdigyTransportCredentialEnrollmentState::active;
      active.operation.activationGeneration = active.operation.transitionGeneration = 21;
      active.committedAuthorityGeneration = active.target.committedAuthorityGeneration = 21;
      ProdigyTransportCredentialBootstrap result;
      bool revoked = false;
      const auto original = owner;
      suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(owner, active, result, revoked) &&
          prodigyPersistentSerializedEqual(owner, original),
          "transport_lifecycle_activation_requires_exact_durable_stage");
      suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(owner, prepared, result, revoked) &&
          !revoked && result.self.operationUUID == current.self.operationUUID &&
          prodigyApplyLocalTransportCredentialLifecycleProjection(owner, prepared, result, revoked),
          "transport_lifecycle_stage_is_idempotent_and_preserves_current_credential");
      auto staged = owner;
      auto altered = prepared;
      ++altered.operation.successor.operationUUID;
      ++altered.target.self.operationUUID;
      suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(owner, altered, result, revoked) &&
          prodigyPersistentSerializedEqual(owner, staged),
          "transport_lifecycle_stage_rejects_same_id_descriptor_rewrite");
      altered = prepared;
      ++altered.target.self.rootAuthorityGeneration;
      suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(owner, altered, result, revoked),
          "transport_lifecycle_stage_rejects_root_context_substitution");
      altered = prepared;
      altered.target.self.secret[0] ^= 1;
      suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(owner, altered, result, revoked),
          "transport_lifecycle_stage_rejects_secret_substitution");

      auto roundtrip = [&](const ProdigyPersistentLocalBrainState& expected, ProdigyPersistentLocalBrainState& restored) {
        ProdigyPersistentLocalBrainState publicState;
        ProdigyPersistentLocalBrainStateSecrets secrets;
        prodigyExtractPersistentLocalBrainStateSecrets(expected, publicState, secrets);
        String publicBytes, secretBytes;
        BitseryEngine::serialize(publicBytes, publicState);
        BitseryEngine::serialize(secretBytes, secrets);
        ProdigyPersistentLocalBrainStateSecrets decodedSecrets;
        return BitseryEngine::deserializeSafe(publicBytes, restored) &&
            BitseryEngine::deserializeSafe(secretBytes, decodedSecrets) &&
            prodigyApplyPersistentLocalBrainStateSecrets(restored, decodedSecrets) &&
            prodigyPersistentSerializedEqual(expected, restored) &&
            CRYPTO_memcmp(expected.transportCredentialLifecycleProjection.target.self.secret,
                restored.transportCredentialLifecycleProjection.target.self.secret,
                sizeof(expected.transportCredentialLifecycleProjection.target.self.secret)) == 0;
      };
      ProdigyPersistentLocalBrainState restored;
      suite.expect(roundtrip(staged, restored) && prodigyBuildLocalNeuronTransportCredentialBootstrap(restored, result) &&
          result.self.operationUUID == current.self.operationUUID,
          "transport_lifecycle_restart_restores_staged_secret_without_activating_it");
      {
        // The local Brain records once carried a cluster-pair control
        // projection (public markers PRJ1-PRJ3) and its PSKs (secret marker
        // PRSK1) as optional marker-tagged tails. They are never written
        // again, and a record carrying any of them fails closed.
        ProdigyPersistentLocalBrainState publicState;
        ProdigyPersistentLocalBrainStateSecrets secrets;
        prodigyExtractPersistentLocalBrainStateSecrets(staged, publicState, secrets);
        String publicBytes, secretBytes;
        BitseryEngine::serialize(publicBytes, publicState);
        BitseryEngine::serialize(secretBytes, secrets);
        auto withMarker = [](const String& bytes, uint64_t marker) {
          String tagged = bytes;
          char encodedMarker[sizeof(marker)];
          std::memcpy(encodedMarker, &marker, sizeof(marker));
          tagged.append(encodedMarker, sizeof(encodedMarker));
          tagged.append(char(1));
          return tagged;
        };
        ProdigyPersistentLocalBrainState decodedPublic;
        ProdigyPersistentLocalBrainStateSecrets decodedSecrets;
        bool publicRejected = BitseryEngine::deserializeSafe(publicBytes, decodedPublic);
        for (uint64_t marker : {uint64_t(0x5041495250524a31ULL), uint64_t(0x5041495250524a32ULL), uint64_t(0x5041495250524a33ULL)})
        {
          decodedPublic = {};
          publicRejected = publicRejected && !BitseryEngine::deserializeSafe(withMarker(publicBytes, marker), decodedPublic);
        }
        suite.expect(publicRejected, "local_brain_state_rejects_retired_cluster_pair_projection_markers");
        String taggedSecrets = withMarker(secretBytes, 0x5041495250534b31ULL);
        suite.expect(BitseryEngine::deserializeSafe(secretBytes, decodedSecrets) &&
                         !BitseryEngine::deserializeSafe(taggedSecrets, decodedSecrets),
                     "local_brain_state_secrets_reject_retired_cluster_pair_credential_marker");
        Vault::secureClearString(secretBytes);
        Vault::secureClearString(taggedSecrets);
        secrets.clear();
        decodedSecrets.clear();
      }
      ProdigyMasterAuthorityRuntimeState cutoverAuthority;
      cutoverAuthority.generation = active.committedAuthorityGeneration;
      cutoverAuthority.transportCredentialAuthorityRoot = authority;
      prodigyTransportCredentialBootstrapLedger(original.transportCredentials, cutoverAuthority.transportCredentialEnrollments);
      for (auto& entry : cutoverAuthority.transportCredentialEnrollments)
        if (entry.operationUUID == active.operation.predecessor.operationUUID)
          entry.state = ProdigyTransportCredentialEnrollmentState::revoked;
      cutoverAuthority.transportCredentialEnrollments.push_back(active.operation.successor);
      cutoverAuthority.transportCredentialEnrollmentOperations = {active.operation};
      auto restartedAtCutover = staged;
      suite.expect(prodigyRestoreLocalTransportCredentialsFromAuthority(cutoverAuthority,
          original.transportCredentials.self.role, restartedAtCutover) &&
          prodigyBuildLocalNeuronTransportCredentialBootstrap(restartedAtCutover, result) &&
          result.self.operationUUID == active.operation.successor.operationUUID,
          "transport_lifecycle_restart_reconciles_staged_local_record_with_active_authority");
      auto unstagedAtCutover = original;
      suite.expect(!prodigyRestoreLocalTransportCredentialsFromAuthority(cutoverAuthority,
          original.transportCredentials.self.role, unstagedAtCutover) &&
          prodigyPersistentSerializedEqual(unstagedAtCutover, original),
          "transport_lifecycle_restart_cannot_activate_without_exact_local_stage");
      auto olderAuthority = cutoverAuthority;
      olderAuthority.generation = 19;
      olderAuthority.transportCredentialEnrollmentOperations.clear();
      prodigyTransportCredentialBootstrapLedger(original.transportCredentials, olderAuthority.transportCredentialEnrollments);
      suite.expect(prodigyRestoreLocalTransportCredentialsFromAuthority(olderAuthority,
          original.transportCredentials.self.role, restartedAtCutover) &&
          prodigyBuildLocalNeuronTransportCredentialBootstrap(restartedAtCutover, result) &&
          result.self.operationUUID == active.operation.successor.operationUUID,
          "transport_lifecycle_restart_preserves_newer_local_fence_while_brain_catches_up");
      auto receivedPreparedAuthority = original;
      receivedPreparedAuthority.transportCredentials.committedAuthorityGeneration = prepared.committedAuthorityGeneration;
      suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(receivedPreparedAuthority, prepared, result, revoked),
          "transport_lifecycle_stage_accepts_same_revision_after_colocated_authority_restore");
      ProdigyPersistentLocalBrainState publicStaged;
      ProdigyPersistentLocalBrainStateSecrets stagedSecrets;
      prodigyExtractPersistentLocalBrainStateSecrets(staged, publicStaged, stagedSecrets);
      ++stagedSecrets.transportLifecycleTargetCredential.rootAuthorityGeneration;
      auto beforeMismatch = publicStaged;
      suite.expect(!prodigyApplyPersistentLocalBrainStateSecrets(publicStaged, stagedSecrets) &&
          prodigyPersistentSerializedEqual(publicStaged, beforeMismatch),
          "transport_lifecycle_sidecar_rejects_root_generation_without_partial_hydration");
      suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(restored, active, result, revoked) &&
          !revoked && result.self.operationUUID == active.operation.successor.operationUUID &&
          CRYPTO_memcmp(result.self.secret, current.self.secret, sizeof(current.self.secret)) != 0 &&
          prodigyBuildLocalNeuronTransportCredentialBootstrap(restored, result) &&
          result.self.operationUUID == active.operation.successor.operationUUID,
          "transport_lifecycle_activation_replaces_durable_scoped_credential");
      owner = restored;
      suite.expect(roundtrip(owner, restored) &&
          !prodigyApplyLocalTransportCredentialLifecycleProjection(restored, prepared, result, revoked),
          "transport_lifecycle_restart_retains_activation_and_rejects_stage_rollback");
      suite.expect(!colocated || (restored.transportCredentials.self.operationUUID == original.transportCredentials.self.operationUUID &&
          CRYPTO_memcmp(restored.transportCredentialAuthorityRoot.root, authority.root, sizeof(authority.root)) == 0),
          "transport_lifecycle_neuron_rotation_preserves_colocated_brain_authority");
      suite.expect(prodigyBuildLocalNeuronTransportCredentialBootstrap(restored, result),
          "transport_lifecycle_rotated_bootstrap_available_for_next_operation");
      auto next = makeRotation(result, 21, 0xEF000);
      owner = restored;
      suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(owner, next, result, revoked),
          "transport_lifecycle_allows_distinct_later_rotation");
      auto revocation = makeRotation(active.target, 21, 0xF0000);
      revocation.operation.lifecycleKind = ProdigyTransportCredentialLifecycleKind::revoke;
      revocation.operation.successor = {};
      revocation.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
      revocation.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
      revocation.operation.activationGeneration = revocation.operation.transitionGeneration;
      revocation.target = {};
      suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(restored, revocation, result, revoked) &&
          revoked && !result.enabled && prodigyLocalNeuronTransportCredentialRevoked(restored) &&
          !prodigyBuildLocalNeuronTransportCredentialBootstrap(restored, result),
          "transport_lifecycle_revocation_is_a_terminal_local_fence");
      owner = restored;
      suite.expect(roundtrip(owner, restored) && prodigyLocalNeuronTransportCredentialRevoked(restored) &&
          !prodigyBuildLocalNeuronTransportCredentialBootstrap(restored, result) &&
          !prodigyApplyLocalTransportCredentialLifecycleProjection(restored, active, result, revoked),
          "transport_lifecycle_revocation_survives_restart_and_rejects_old_activation");
      suite.expect(colocated ? restored.transportCredentialAuthorityRoot.valid() : restored.transportCredentials.self.secretIsZero(),
          "transport_lifecycle_revocation_erases_only_the_retired_neuron_secret");
      String terminalJSON;
      renderProdigyPersistentLocalBrainStateJSON(restored, terminalJSON);
      ProdigyPersistentLocalBrainState terminalJSONRestored;
      suite.expect(parseProdigyPersistentLocalBrainStateJSON(terminalJSON, terminalJSONRestored) &&
          prodigyLocalNeuronTransportCredentialRevoked(terminalJSONRestored),
          "transport_lifecycle_terminal_json_cannot_erase_revocation_fence");
      Vault::secureClearString(terminalJSON);
      auto malformedTerminal = restored;
      ++malformedTerminal.transportCredentialLifecycleProjection.operation.predecessor.nodeUUID;
      suite.expect(!prodigyLocalTransportCredentialStateValid(malformedTerminal),
          "transport_lifecycle_terminal_marker_is_bound_to_local_owner");
    }

    {
      // A Brain lifecycle is projected to every Neuron credential: the local
      // Brain record retains its authority root, while the recipient Neuron
      // credential carries the future public Brain roster.
      const auto authority = brainState.transportCredentialAuthorityRoot;
      auto enrollmentFor = [](const ProdigyTransportNodeCredential& credential) {
        ProdigyTransportCredentialEnrollment enrollment = {};
        enrollment.operationUUID = credential.operationUUID;
        enrollment.nodeUUID = credential.nodeUUID;
        enrollment.clusterUUID = credential.clusterUUID;
        enrollment.authorityEpoch = credential.authorityEpoch;
        enrollment.keyEpoch = credential.keyEpoch;
        enrollment.authorityGeneration = credential.authorityGeneration;
        enrollment.role = credential.role;
        enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
        return enrollment;
      };
      const auto targetBrain = enrollmentFor(brainState.transportCredentials.self);
      auto targetNeuron = enrollmentFor(neuronState.transportCredentials.self);
      targetNeuron.nodeUUID = targetBrain.nodeUUID;
      targetNeuron.operationUUID = uint128_t(0xB102);
      auto otherBrain = targetBrain;
      otherBrain.nodeUUID = uint128_t(0xB200);
      otherBrain.operationUUID = uint128_t(0xB201);
      auto otherNeuron = targetNeuron;
      otherNeuron.nodeUUID = otherBrain.nodeUUID;
      otherNeuron.operationUUID = uint128_t(0xB202);
      const auto workerNeuron = enrollmentFor(neuronState.transportCredentials.self);
      Vector<ProdigyTransportCredentialEnrollment> ledger = {
          targetBrain, targetNeuron, otherBrain, otherNeuron, workerNeuron};
      ProdigyPersistentLocalBrainState targetState = {}, otherState = {}, workerState = {};
      const bool built = prodigyBuildLocalTransportCredentialState(authority, ledger, targetBrain.nodeUUID,
          ProdigyTransportCredentialNodeRole::brain, targetState, 19) &&
          prodigyBuildLocalTransportCredentialState(authority, ledger, otherBrain.nodeUUID,
              ProdigyTransportCredentialNodeRole::brain, otherState, 19) &&
          prodigyBuildLocalTransportCredentialState(authority, ledger, workerNeuron.nodeUUID,
              ProdigyTransportCredentialNodeRole::neuron, workerState, 19);
      suite.expect(built, "brain_transport_lifecycle_builds_target_other_and_worker_role_fixtures");
      if (!built) return 1;

      auto sameBootstrap = [](const ProdigyTransportCredentialBootstrap& lhs,
                              const ProdigyTransportCredentialBootstrap& rhs) {
        return prodigyTransportCredentialBootstrapSameProjection(lhs, rhs) &&
            CRYPTO_memcmp(lhs.self.secret, rhs.self.secret, sizeof(lhs.self.secret)) == 0;
      };
      auto secretSplitRoundtrip = [](const ProdigyPersistentLocalBrainState& expected) {
        ProdigyPersistentLocalBrainState publicState = {};
        ProdigyPersistentLocalBrainStateSecrets secrets = {};
        prodigyExtractPersistentLocalBrainStateSecrets(expected, publicState, secrets);
        return prodigyLocalTransportCredentialStateValid(publicState, false) &&
            prodigyApplyPersistentLocalBrainStateSecrets(publicState, secrets) &&
            prodigyPersistentSerializedEqual(expected, publicState);
      };

      auto makeProjection = [&](const ProdigyPersistentLocalBrainState& recipient,
                                ProdigyTransportCredentialLifecycleKind kind) {
        ProdigyTransportCredentialBootstrap localNeuron = {};
        (void)prodigyBuildLocalNeuronTransportCredentialBootstrap(recipient, localNeuron);
        ProdigyTransportCredentialLifecycleProjection projection = {};
        projection.protocolVersion = 1;
        auto& operation = projection.operation;
        operation.protocolVersion = 2;
        operation.lifecycleOperationUUID = kind == ProdigyTransportCredentialLifecycleKind::rotate ?
            uint128_t(0xBC00) : uint128_t(0xBC10);
        operation.lifecycleKind = kind;
        operation.predecessor = targetBrain;
        operation.successor = targetBrain;
        operation.successor.operationUUID = uint128_t(0xBC01);
        operation.successor.authorityGeneration = 20;
        operation.successor.state = ProdigyTransportCredentialEnrollmentState::pending;
        if (kind == ProdigyTransportCredentialLifecycleKind::revoke)
        {
          operation.successor = {};
        }
        operation.electorate = {targetBrain.nodeUUID, otherBrain.nodeUUID};
        operation.frozenAuthorityGeneration = 19;
        operation.transitionGeneration = 20;
        operation.pinnedMasterAuthorityEpoch = authority.authorityEpoch;
        projection.committedAuthorityGeneration = 20;
        projection.target = localNeuron;
        projection.target.authorizedPeers.erase(std::remove_if(projection.target.authorizedPeers.begin(),
            projection.target.authorizedPeers.end(), [](const auto& peer) {
              return peer.role == ProdigyTransportCredentialNodeRole::brain;
            }), projection.target.authorizedPeers.end());
        if (kind == ProdigyTransportCredentialLifecycleKind::rotate)
        {
          auto successor = operation.successor;
          successor.state = ProdigyTransportCredentialEnrollmentState::active;
          projection.target.authorizedPeers.push_back(successor);
        }
        projection.target.authorizedPeers.push_back(otherBrain);
        std::sort(projection.target.authorizedPeers.begin(), projection.target.authorizedPeers.end(), [](const auto& lhs, const auto& rhs) {
          if (lhs.nodeUUID != rhs.nodeUUID) return lhs.nodeUUID < rhs.nodeUUID;
          if (lhs.role != rhs.role) return uint8_t(lhs.role) < uint8_t(rhs.role);
          return lhs.operationUUID < rhs.operationUUID;
        });
        projection.target.committedAuthorityGeneration = projection.committedAuthorityGeneration;
        return projection;
      };
      auto activate = [](ProdigyTransportCredentialLifecycleProjection projection) {
        projection.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
        projection.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
        if (projection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate)
          projection.operation.successor.state = ProdigyTransportCredentialEnrollmentState::active;
        projection.operation.activationGeneration = projection.operation.transitionGeneration = 21;
        projection.committedAuthorityGeneration = projection.target.committedAuthorityGeneration = 21;
        return projection;
      };
      auto applyAll = [&](ProdigyPersistentLocalBrainState& target, ProdigyPersistentLocalBrainState& other,
                          ProdigyPersistentLocalBrainState& worker,
                          const ProdigyTransportCredentialLifecycleProjection& targetProjection,
                          const ProdigyTransportCredentialLifecycleProjection& otherProjection,
                          const ProdigyTransportCredentialLifecycleProjection& workerProjection,
                          ProdigyTransportCredentialBootstrap& targetResult,
                          ProdigyTransportCredentialBootstrap& otherResult,
                          ProdigyTransportCredentialBootstrap& workerResult, bool& revoked) {
        bool targetRevoked = true, otherRevoked = true, workerRevoked = true;
        const bool ok = prodigyApplyLocalTransportCredentialLifecycleProjection(target, targetProjection, targetResult, targetRevoked) &&
            prodigyApplyLocalTransportCredentialLifecycleProjection(other, otherProjection, otherResult, otherRevoked) &&
            prodigyApplyLocalTransportCredentialLifecycleProjection(worker, workerProjection, workerResult, workerRevoked);
        revoked = targetRevoked || otherRevoked || workerRevoked;
        return ok;
      };

      for (const auto kind : {ProdigyTransportCredentialLifecycleKind::rotate,
                              ProdigyTransportCredentialLifecycleKind::revoke})
      {
        auto targetPrepared = makeProjection(targetState, kind);
        auto otherPrepared = makeProjection(otherState, kind);
        auto workerPrepared = makeProjection(workerState, kind);
        auto targetActive = activate(targetPrepared);
        auto otherActive = activate(otherPrepared);
        auto workerActive = activate(workerPrepared);
        const auto originalTarget = targetState, originalOther = otherState, originalWorker = workerState;
        ProdigyTransportCredentialBootstrap ignored = {};
        bool revoked = false;
        suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(targetState, targetActive, ignored, revoked) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(otherState, otherActive, ignored, revoked) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(workerState, workerActive, ignored, revoked) &&
            prodigyPersistentSerializedEqual(targetState, originalTarget) &&
            prodigyPersistentSerializedEqual(otherState, originalOther) &&
            prodigyPersistentSerializedEqual(workerState, originalWorker),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_activation_requires_durable_stage" :
                "brain_transport_revoke_activation_requires_durable_stage");

        auto identityRewrite = workerPrepared;
        ++identityRewrite.target.self.nodeUUID;
        auto unrelatedRewrite = workerPrepared;
        ++unrelatedRewrite.target.authorizedPeers.back().operationUUID;
        auto secretRewrite = workerPrepared;
        secretRewrite.target.self.secret[0] ^= 1;
        auto untouched = workerState;
        suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(untouched, identityRewrite, ignored, revoked) &&
            prodigyPersistentSerializedEqual(untouched, workerState) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(untouched, unrelatedRewrite, ignored, revoked) &&
            prodigyPersistentSerializedEqual(untouched, workerState) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(untouched, secretRewrite, ignored, revoked) &&
            prodigyPersistentSerializedEqual(untouched, workerState),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_rejects_identity_unrelated_roster_and_secret_rewrites" :
                "brain_transport_revoke_rejects_identity_unrelated_roster_and_secret_rewrites");

        const auto targetCurrent = targetState.transportCredentials;
        const auto otherCurrent = otherState.transportCredentials;
        const auto workerCurrent = workerState.transportCredentials;
        ProdigyTransportCredentialBootstrap targetResult = {}, otherResult = {}, workerResult = {};
        bool anyRevoked = true;
        const bool staged = applyAll(targetState, otherState, workerState, targetPrepared, otherPrepared, workerPrepared,
            targetResult, otherResult, workerResult, anyRevoked) &&
            applyAll(targetState, otherState, workerState, targetPrepared, otherPrepared, workerPrepared,
                targetResult, otherResult, workerResult, anyRevoked);
        suite.expect(staged && !anyRevoked && sameBootstrap(targetState.transportCredentials, targetCurrent) &&
            sameBootstrap(otherState.transportCredentials, otherCurrent) &&
            sameBootstrap(workerState.transportCredentials, workerCurrent),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_stage_is_idempotent_and_preserves_current_records" :
                "brain_transport_revoke_stage_is_idempotent_and_preserves_current_records");

        ProdigyTransportCredentialBootstrap targetCurrentNeuron = {};
        const bool targetCurrentObserved = prodigyBuildLocalNeuronTransportCredentialBootstrap(targetState, targetCurrentNeuron);
        const bool activated = applyAll(targetState, otherState, workerState, targetActive, otherActive, workerActive,
            targetResult, otherResult, workerResult, anyRevoked);
        ProdigyTransportCredentialBootstrap targetNeuron = {}, otherNeuron = {}, workerNeuronCredential = {};
        const bool observed = targetCurrentObserved && prodigyBuildLocalNeuronTransportCredentialBootstrap(targetState, targetNeuron) &&
            prodigyBuildLocalNeuronTransportCredentialBootstrap(otherState, otherNeuron) &&
            prodigyBuildLocalNeuronTransportCredentialBootstrap(workerState, workerNeuronCredential);
        const bool targetOwnBrain = kind == ProdigyTransportCredentialLifecycleKind::rotate ?
            targetState.transportCredentials.self.operationUUID == targetActive.operation.successor.operationUUID :
            targetState.transportCredentials.self.secretIsZero();
        suite.expect(activated && !anyRevoked && observed &&
            prodigyTransportCredentialBootstrapSameProjection(targetNeuron, targetActive.target) &&
            prodigyTransportCredentialBootstrapSameProjection(otherNeuron, otherActive.target) &&
            prodigyTransportCredentialBootstrapSameProjection(workerNeuronCredential, workerActive.target) &&
            CRYPTO_memcmp(targetNeuron.self.secret, targetCurrentNeuron.self.secret, sizeof(targetNeuron.self.secret)) == 0 &&
            otherState.transportCredentials.self.operationUUID == otherCurrent.self.operationUUID &&
            CRYPTO_memcmp(otherState.transportCredentials.self.secret, otherCurrent.self.secret,
                sizeof(otherCurrent.self.secret)) == 0 &&
            CRYPTO_memcmp(workerState.transportCredentials.self.secret, workerCurrent.self.secret,
                sizeof(workerCurrent.self.secret)) == 0 && targetOwnBrain &&
            targetState.transportCredentialAuthorityRoot.valid() && otherState.transportCredentialAuthorityRoot.valid(),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_updates_only_target_brain_and_preserves_neuron_credentials" :
                "brain_transport_revoke_zeros_only_target_brain_and_preserves_neuron_credentials");

        ProdigyMasterAuthorityRuntimeState activeAuthority = {};
        activeAuthority.generation = 21;
        activeAuthority.transportCredentialAuthorityRoot = authority;
        activeAuthority.transportCredentialEnrollments = ledger;
        for (auto& entry : activeAuthority.transportCredentialEnrollments)
          if (entry.operationUUID == targetBrain.operationUUID)
            entry.state = ProdigyTransportCredentialEnrollmentState::revoked;
        if (kind == ProdigyTransportCredentialLifecycleKind::rotate)
            activeAuthority.transportCredentialEnrollments.push_back(targetActive.operation.successor);
        activeAuthority.transportCredentialEnrollmentOperations = {targetActive.operation};
        auto olderAuthority = activeAuthority;
        olderAuthority.generation = targetPrepared.committedAuthorityGeneration;
        olderAuthority.transportCredentialEnrollments = ledger;
        olderAuthority.transportCredentialEnrollmentOperations = {targetPrepared.operation};
        auto newerLocalTarget = targetState;
        ProdigyTransportCredentialBootstrap newerLocalNeuron;
        const bool newerRestored = prodigyRestoreLocalTransportCredentialsFromAuthority(olderAuthority,
            ProdigyTransportCredentialNodeRole::brain, newerLocalTarget);
        suite.expect(newerRestored == (kind == ProdigyTransportCredentialLifecycleKind::revoke) &&
            prodigyPersistentSerializedEqual(newerLocalTarget, targetState) &&
            prodigyBuildLocalNeuronTransportCredentialBootstrap(newerLocalTarget, newerLocalNeuron) &&
            prodigyTransportCredentialBootstrapSameProjection(newerLocalNeuron, targetActive.target),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_newer_local_rotation_stays_fenced_against_old_snapshot" :
                "brain_transport_newer_local_revocation_survives_old_snapshot_for_neuron_recovery");
        auto stagedTarget = originalTarget, stagedOther = originalOther, stagedWorker = originalWorker;
        bool stagedRevoked = true;
        const bool stagedForRestore = applyAll(stagedTarget, stagedOther, stagedWorker,
            targetPrepared, otherPrepared, workerPrepared, targetResult, otherResult, workerResult, stagedRevoked);
        auto unstagedWorker = originalWorker;
        const bool restored = stagedForRestore && !stagedRevoked &&
            prodigyRestoreLocalTransportCredentialsFromAuthority(activeAuthority,
                ProdigyTransportCredentialNodeRole::brain, stagedTarget) &&
            prodigyRestoreLocalTransportCredentialsFromAuthority(activeAuthority,
                ProdigyTransportCredentialNodeRole::brain, stagedOther) &&
            prodigyRestoreLocalTransportCredentialsFromAuthority(activeAuthority,
                ProdigyTransportCredentialNodeRole::neuron, stagedWorker);
        ProdigyTransportCredentialBootstrap restoredTargetNeuron = {}, restoredOtherNeuron = {}, restoredWorkerNeuron = {};
        const bool restoredObserved = prodigyBuildLocalNeuronTransportCredentialBootstrap(stagedTarget, restoredTargetNeuron) &&
            prodigyBuildLocalNeuronTransportCredentialBootstrap(stagedOther, restoredOtherNeuron) &&
            prodigyBuildLocalNeuronTransportCredentialBootstrap(stagedWorker, restoredWorkerNeuron);
        suite.expect(restored && restoredObserved &&
            prodigyTransportCredentialBootstrapSameProjection(restoredTargetNeuron, targetActive.target) &&
            prodigyTransportCredentialBootstrapSameProjection(restoredOtherNeuron, otherActive.target) &&
            prodigyTransportCredentialBootstrapSameProjection(restoredWorkerNeuron, workerActive.target) &&
            !prodigyRestoreLocalTransportCredentialsFromAuthority(activeAuthority,
                ProdigyTransportCredentialNodeRole::neuron, unstagedWorker) &&
            prodigyPersistentSerializedEqual(unstagedWorker, originalWorker),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_restores_only_durably_staged_recipients" :
                "brain_transport_revoke_restores_only_durably_staged_recipients");
        if (kind == ProdigyTransportCredentialLifecycleKind::revoke)
        {
          suite.expect(stagedTarget.transportCredentials.self.secretIsZero() &&
              stagedTarget.transportCredentialAuthorityRoot.valid() &&
              prodigyTransportCredentialBootstrapSameProjection(restoredTargetNeuron, targetActive.target) &&
              !prodigyApplyLocalTransportCredentialLifecycleProjection(stagedTarget, targetPrepared, ignored, revoked),
              "brain_transport_terminal_rehydrate_preserves_neuron_and_rejects_old_stage");
        }
        // A normal public roster update can reach the completion generation
        // before the local lifecycle marker learns the terminal phase.
        auto completedAuthority = activeAuthority;
        completedAuthority.generation = 22;
        completedAuthority.transportCredentialEnrollmentOperations.front().lifecyclePhase =
            ProdigyTransportCredentialLifecyclePhase::complete;
        completedAuthority.transportCredentialEnrollmentOperations.front().transitionGeneration = 22;
        bool completionRestored = true, fabricatedProgressRejected = true;
        for (auto *recipient : {&stagedTarget, &stagedOther, &stagedWorker})
        {
          ProdigyTransportCredentialBootstrap publicProjection, result;
          completionRestored &= prodigyBuildLocalNeuronTransportCredentialBootstrap(*recipient, publicProjection);
          publicProjection.committedAuthorityGeneration = 22;
          OPENSSL_cleanse(publicProjection.self.secret, sizeof(publicProjection.self.secret));
          completionRestored &= prodigyApplyLocalTransportCredentialPeerProjection(*recipient, publicProjection, result);
          auto fabricated = recipient->transportCredentialLifecycleProjection;
          fabricated.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::complete;
          const auto before = *recipient;
          bool terminal = false;
          fabricatedProgressRejected &= !prodigyApplyLocalTransportCredentialLifecycleProjection(*recipient,
              fabricated, result, terminal) && prodigyPersistentSerializedEqual(*recipient, before);
          const auto role = recipient == &stagedWorker ? ProdigyTransportCredentialNodeRole::neuron :
              ProdigyTransportCredentialNodeRole::brain;
          completionRestored &= prodigyRestoreLocalTransportCredentialsFromAuthority(completedAuthority, role, *recipient) &&
              recipient->transportCredentialLifecycleProjection.operation.lifecyclePhase ==
                  ProdigyTransportCredentialLifecyclePhase::complete &&
              recipient->transportCredentials.committedAuthorityGeneration == 22 &&
              prodigyBuildLocalNeuronTransportCredentialBootstrap(*recipient, result) &&
              std::none_of(result.authorizedPeers.begin(), result.authorizedPeers.end(), [&](const auto& peer) {
                return peer.operationUUID == targetBrain.operationUUID;
              });
        }
        suite.expect(completionRestored && fabricatedProgressRejected,
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_completion_restores_after_same_generation_public_projection" :
                "brain_transport_revoke_completion_restores_after_same_generation_public_projection");
        expectLocalCredentialCodecRoundtrip(targetState, kind == ProdigyTransportCredentialLifecycleKind::rotate ?
            "brain_transport_rotate_target_binary_json_roundtrip" : "brain_transport_revoke_target_binary_json_roundtrip");
        expectLocalCredentialCodecRoundtrip(otherState, kind == ProdigyTransportCredentialLifecycleKind::rotate ?
            "brain_transport_rotate_other_binary_json_roundtrip" : "brain_transport_revoke_other_binary_json_roundtrip");
        expectLocalCredentialCodecRoundtrip(workerState, kind == ProdigyTransportCredentialLifecycleKind::rotate ?
            "brain_transport_rotate_worker_binary_json_roundtrip" : "brain_transport_revoke_worker_binary_json_roundtrip");
        suite.expect(secretSplitRoundtrip(targetState) && secretSplitRoundtrip(otherState) && secretSplitRoundtrip(workerState),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_public_private_split_roundtrip" :
                "brain_transport_revoke_public_private_split_roundtrip");
        suite.expect(!prodigyApplyLocalTransportCredentialLifecycleProjection(targetState, targetPrepared, ignored, revoked) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(otherState, otherPrepared, ignored, revoked) &&
            !prodigyApplyLocalTransportCredentialLifecycleProjection(workerState, workerPrepared, ignored, revoked),
            kind == ProdigyTransportCredentialLifecycleKind::rotate ?
                "brain_transport_rotate_rejects_old_stage_after_cutover" :
                "brain_transport_revoke_rejects_old_stage_after_cutover");

        targetState = originalTarget;
        otherState = originalOther;
        workerState = originalWorker;
      }
    }

    ProdigyPersistentLocalBrainState invalidNeuronRoot = neuronState;
    invalidNeuronRoot.transportCredentialAuthorityRoot = brainState.transportCredentialAuthorityRoot;
    suite.expect(
        !prodigyLocalTransportCredentialStateValid(invalidNeuronRoot),
        "local_transport_credentials_reject_authority_root_on_neuron");

    ProdigyPersistentLocalBrainState publicBrainState = {};
    ProdigyPersistentLocalBrainStateSecrets brainSecrets = {};
    prodigyExtractPersistentLocalBrainStateSecrets(brainState, publicBrainState, brainSecrets);
    String publicBytes = {};
    String privateBytes = {};
    BitseryEngine::serialize(publicBytes, publicBrainState);
    BitseryEngine::serialize(privateBytes, brainSecrets);
    String rootNeedle = {};
    rootNeedle.assign(
        reinterpret_cast<const char *>(brainState.transportCredentialAuthorityRoot.root),
        sizeof(brainState.transportCredentialAuthorityRoot.root));
    String credentialNeedle = {};
    credentialNeedle.assign(
        reinterpret_cast<const char *>(brainState.transportCredentials.self.secret),
        sizeof(brainState.transportCredentials.self.secret));
    suite.expect(
        prodigyLocalTransportCredentialStateValid(publicBrainState, false) &&
            stringContains(publicBytes, rootNeedle) == false &&
            stringContains(publicBytes, credentialNeedle) == false &&
            stringContains(privateBytes, rootNeedle) && stringContains(privateBytes, credentialNeedle),
        "local_transport_credentials_public_record_scrubs_private_root_and_credential");
    ProdigyPersistentLocalBrainState hydratedBrainState = publicBrainState;
    suite.expect(
        prodigyApplyPersistentLocalBrainStateSecrets(hydratedBrainState, brainSecrets) &&
            prodigyPersistentSerializedEqual(brainState, hydratedBrainState),
        "local_transport_credentials_private_sidecar_hydrates_brain_state");

    ProdigyPersistentLocalBrainState swappedIdentity = publicBrainState;
    ++swappedIdentity.uuid;
    ProdigyPersistentLocalBrainState swappedCluster = publicBrainState;
    ++swappedCluster.ownerClusterUUID;
    ProdigyPersistentLocalBrainStateSecrets swappedRootSecrets = brainSecrets;
    ++swappedRootSecrets.transportAuthorityRoot.authorityGeneration;
    suite.expect(
        !prodigyApplyPersistentLocalBrainStateSecrets(swappedIdentity, brainSecrets) &&
            !prodigyApplyPersistentLocalBrainStateSecrets(swappedCluster, brainSecrets) &&
            !prodigyApplyPersistentLocalBrainStateSecrets(publicBrainState, swappedRootSecrets),
        "local_transport_credentials_reject_identity_cluster_and_root_sidecar_mismatch");

    std::string credentialScratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-transport-credentials-XXXXXX");
    char *credentialScratch = credentialScratchTemplate.data();
    char *credentialCreated = mkdtemp(credentialScratch);
    suite.expect(credentialCreated != nullptr, "local_transport_credentials_mkdtemp_created");
    if (credentialCreated != nullptr)
    {
      String credentialPath = {};
      credentialPath.assign(credentialCreated);
      String localFailure = {};
      {
        ProdigyPersistentStateStore credentialStore(credentialPath);
        suite.expect(
            credentialStore.saveLocalBrainState(brainState, &localFailure),
            "local_transport_credentials_store_save_brain_state");
      }
      ProdigyPersistentLocalBrainState coldLoadedBrainState = {};
      {
        ProdigyPersistentStateStore credentialStore(credentialPath);
        suite.expect(
            credentialStore.loadLocalBrainState(coldLoadedBrainState, &localFailure) &&
                prodigyPersistentSerializedEqual(brainState, coldLoadedBrainState),
            "local_transport_credentials_store_cold_roundtrip");
      }

      String rawPublic = {};
      ProdigyPersistentStoredLocalBrainState storedPublic = {};
      String secretsPath = {};
      resolveProdigyPersistentSecretsDBPath(credentialPath, secretsPath);
      suite.expect(
          readRawTidesDBRecord(credentialPath, "brain"_ctv, "local_brain_state"_ctv, rawPublic, &localFailure) &&
              BitseryEngine::deserializeSafe(rawPublic, storedPublic) && storedPublic.secretVersion != 0 &&
              stringContains(rawPublic, rootNeedle) == false && stringContains(rawPublic, credentialNeedle) == false,
          "local_transport_credentials_store_public_record_scrubs_private_material");
      String sidecarKey = {};
      prodigyBuildPersistentSecretRecordKey("local_brain_state", storedPublic.secretVersion, sidecarKey);
      String rawSidecar = {};
      suite.expect(
          readRawTidesDBRecord(secretsPath, "brain"_ctv, sidecarKey, rawSidecar, &localFailure) &&
              stringContains(rawSidecar, rootNeedle) && stringContains(rawSidecar, credentialNeedle),
          "local_transport_credentials_store_private_sidecar_keeps_private_material");

      ProdigyPersistentLocalBrainState otherBrainState = {};
      ProdigyPersistentLocalBrainState otherPublicState = {};
      ProdigyPersistentLocalBrainStateSecrets otherSecrets = {};
      String serializedOtherSecrets = {};
      const bool builtOtherState = makePersistentLocalTransportCredentialState(
          otherBrainState, ProdigyTransportCredentialNodeRole::brain);
      if (builtOtherState)
      {
        ++otherBrainState.uuid;
        ProdigyTransportCredentialEnrollment local = {};
        local.operationUUID = otherBrainState.transportCredentials.self.operationUUID;
        local.nodeUUID = otherBrainState.uuid;
        local.clusterUUID = otherBrainState.ownerClusterUUID;
        local.authorityEpoch = otherBrainState.transportCredentials.self.authorityEpoch;
        local.keyEpoch = otherBrainState.transportCredentials.self.keyEpoch;
        local.authorityGeneration = otherBrainState.transportCredentials.self.authorityGeneration;
        local.role = otherBrainState.transportCredentials.self.role;
        local.state = ProdigyTransportCredentialEnrollmentState::active;
        (void)prodigyDeriveTransportNodeCredential(
            otherBrainState.transportCredentialAuthorityRoot, local, otherBrainState.transportCredentials.self);
        prodigyExtractPersistentLocalBrainStateSecrets(otherBrainState, otherPublicState, otherSecrets);
        BitseryEngine::serialize(serializedOtherSecrets, otherSecrets);
      }
      suite.expect(
          builtOtherState && writeRawTidesDBRecord(
              secretsPath, "brain"_ctv, sidecarKey, serializedOtherSecrets, &localFailure),
          "local_transport_credentials_write_swapped_sidecar");
      ProdigyPersistentLocalBrainState swappedLoaded = {};
      {
        ProdigyPersistentStateStore credentialStore(credentialPath);
        suite.expect(
            !credentialStore.loadLocalBrainState(swappedLoaded, &localFailure) && swappedLoaded.uuid == 0,
            "local_transport_credentials_reject_swapped_sidecar");
      }

      String malformedSidecar = {};
      malformedSidecar.assign("not-a-local-credential-sidecar"_ctv);
      suite.expect(
          writeRawTidesDBRecord(secretsPath, "brain"_ctv, sidecarKey, malformedSidecar, &localFailure),
          "local_transport_credentials_write_malformed_sidecar");
      ProdigyPersistentLocalBrainState malformedLoaded = {};
      {
        ProdigyPersistentStateStore credentialStore(credentialPath);
        suite.expect(
            !credentialStore.loadLocalBrainState(malformedLoaded, &localFailure) &&
                malformedLoaded.uuid == publicBrainState.uuid,
            "local_transport_credentials_reject_malformed_sidecar");
      }
      suite.expect(cleanupPersistentStateRoots(credentialPath), "local_transport_credentials_cleanup_state_directory");
    }

    std::string missingScratchTemplate = prodigyTestScratchTemplate("prodigy-prodigy-persistent-transport-missing-sidecar-XXXXXX");
    char *missingScratch = missingScratchTemplate.data();
    char *missingCreated = mkdtemp(missingScratch);
    suite.expect(missingCreated != nullptr, "local_transport_credentials_missing_sidecar_mkdtemp_created");
    if (missingCreated != nullptr)
    {
      String missingPath = {};
      missingPath.assign(missingCreated);
      ProdigyPersistentStoredLocalBrainState missingStored = {};
      missingStored.secretVersion = 1;
      missingStored.state = publicBrainState;
      String encodedMissingStored = {};
      BitseryEngine::serialize(encodedMissingStored, missingStored);
      String localFailure = {};
      suite.expect(
          writeRawTidesDBRecord(missingPath, "brain"_ctv, "local_brain_state"_ctv, encodedMissingStored, &localFailure),
          "local_transport_credentials_write_missing_sidecar_public_record");
      ProdigyPersistentLocalBrainState missingLoaded = {};
      ProdigyPersistentStateStore missingStore(missingPath);
      suite.expect(
          !missingStore.loadLocalBrainState(missingLoaded, &localFailure) && missingLoaded.uuid == publicBrainState.uuid,
          "local_transport_credentials_reject_missing_sidecar");
      suite.expect(cleanupPersistentStateRoots(missingPath), "local_transport_credentials_missing_sidecar_cleanup");
    }
  }

  suite.expect(cleanupPersistentStateRoots(dbPath), "cleanup_state_directory");

  return (suite.failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
