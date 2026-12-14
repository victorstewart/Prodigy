#pragma once

#include <arpa/inet.h>
#include <linux/capability.h>

#include <cmath>
#include <limits>
#include <utility>
#include <simdjson.h>

#include <prodigy/types.h>
#include <switchboard/common/constants.h>

static constexpr uint32_t mothershipMaximumWhiteholes = MAX_WHITEHOLE_BINDINGS;

static inline bool mothershipParseWhiteholeCount(
    const simdjson::dom::element& value,
    uint32_t& count,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }
  const simdjson::dom::element_type type = value.type();
  if (type != simdjson::dom::element_type::UINT64 &&
      type != simdjson::dom::element_type::INT64)
  {
    if (failure)
    {
      failure->assign("whiteholes.count requires a positive integer"_ctv);
    }
    return false;
  }

  uint64_t parsed = 0;
  if (type == simdjson::dom::element_type::UINT64)
  {
    (void)value.get(parsed);
  }
  else
  {
    int64_t signedValue = 0;
    if (value.get(signedValue) == simdjson::SUCCESS && signedValue > 0)
    {
      parsed = uint64_t(signedValue);
    }
  }
  if (parsed == 0 || parsed > mothershipMaximumWhiteholes)
  {
    if (failure)
    {
      failure->snprintf<"whiteholes.count must be between 1 and {itoa}"_ctv>(mothershipMaximumWhiteholes);
    }
    return false;
  }

  count = uint32_t(parsed);
  return true;
}

static inline bool mothershipAppendWhiteholeDeclaration(
    Vector<Whitehole>& whiteholes,
    const Whitehole& declaration,
    uint32_t count,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  uint64_t existing = whiteholes.size();
  if (count == 0 || count > mothershipMaximumWhiteholes ||
      existing > mothershipMaximumWhiteholes || count > mothershipMaximumWhiteholes - existing)
  {
    if (failure)
    {
      failure->snprintf<"whiteholes expands beyond the {itoa} binding map capacity"_ctv>(mothershipMaximumWhiteholes);
    }
    return false;
  }

  whiteholes.reserve(existing + count);
  for (uint32_t index = 0; index < count; ++index)
  {
    whiteholes.push_back(declaration);
  }
  return true;
}

static inline bool mothershipParseDeploymentPlanUseHostNetworkNamespace(
    const simdjson::dom::element& value,
    DeploymentPlan& plan,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::BOOL)
  {
    if (failure)
    {
      failure->assign("useHostNetworkNamespace requires a bool"_ctv);
    }

    return false;
  }

  bool useHostNetworkNamespace = false;
  (void)value.get(useHostNetworkNamespace);
  plan.useHostNetworkNamespace = useHostNetworkNamespace;
  return true;
}

static inline bool mothershipParseDeploymentPlanNetworkAccess(
    const simdjson::dom::element& value,
    DeploymentPlan& plan,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::STRING)
  {
    if (failure)
    {
      failure->assign("networkAccess requires unrestricted or declaredOnly"_ctv);
    }
    return false;
  }

  auto raw = value.get_string();
  if (raw.error())
  {
    return false;
  }
  String access;
  access.assign(raw.value().data(), raw.value().size());
  if (access.equal("unrestricted"_ctv))
  {
    plan.networkAccess = ContainerNetworkAccess::unrestricted;
    return true;
  }
  if (access.equal("declaredOnly"_ctv))
  {
    plan.networkAccess = ContainerNetworkAccess::declaredOnly;
    return true;
  }
  if (failure)
  {
    failure->assign("networkAccess requires unrestricted or declaredOnly"_ctv);
  }
  return false;
}

static inline bool mothershipValidateDeploymentPlanNetworkAccess(
    const DeploymentPlan& plan,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }
  if (plan.networkAccess == ContainerNetworkAccess::unrestricted)
  {
    return true;
  }
  if (plan.networkAccess != ContainerNetworkAccess::declaredOnly)
  {
    if (failure)
    {
      failure->assign("networkAccess is invalid"_ctv);
    }
    return false;
  }

  const char *reason = nullptr;
  if (plan.whiteholes.size() > mothershipMaximumWhiteholes)
  {
    reason = "declaredOnly networkAccess exceeds the whitehole binding map capacity";
  }
  else
  {
    for (const Whitehole& whitehole : plan.whiteholes)
    {
      if (whiteholeDeclarationValid(whitehole) == false)
      {
        reason = "declaredOnly networkAccess requires valid whitehole declarations";
        break;
      }
    }
  }
  if (reason == nullptr && plan.useHostNetworkNamespace)
  {
    reason = "declaredOnly networkAccess forbids useHostNetworkNamespace";
  }
  else if (reason == nullptr && plan.wormholes.empty() == false)
  {
    reason = "declaredOnly networkAccess forbids wormholes";
  }
  else if (reason == nullptr && (plan.config.capabilities.contains(CAP_NET_RAW) ||
           plan.config.capabilities.contains(CAP_NET_ADMIN) ||
           plan.config.capabilities.contains(CAP_SYS_ADMIN) ||
           plan.config.capabilities.contains(CAP_BPF)))
  {
    reason = "declaredOnly networkAccess forbids CAP_NET_RAW, CAP_NET_ADMIN, CAP_SYS_ADMIN, and CAP_BPF";
  }

  if (reason == nullptr)
  {
    return true;
  }
  if (failure)
  {
    failure->assign(reason);
  }
  return false;
}

static inline bool mothershipParseIPAddressLiteral(const char *text, IPAddress& address)
{
  if (text == nullptr || text[0] == '\0')
  {
    return false;
  }

  IPAddress parsed = {};
  if (inet_pton(AF_INET, text, parsed.v6) == 1)
  {
    parsed.is6 = false;
    address = parsed;
    return true;
  }

  if (inet_pton(AF_INET6, text, parsed.v6) == 1)
  {
    parsed.is6 = true;
    address = parsed;
    return true;
  }

  return false;
}

static inline bool mothershipParseStringArray(
    const simdjson::dom::element& value,
    Vector<String>& values,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::ARRAY)
  {
    if (failure)
    {
      failure->snprintf<"{} requires an array"_ctv>(contextPrefix);
    }

    return false;
  }

  values.clear();
  for (auto item : value.get_array())
  {
    if (item.type() != simdjson::dom::element_type::STRING)
    {
      if (failure)
      {
        failure->snprintf<"{} requires string members"_ctv>(contextPrefix);
      }

      values.clear();
      return false;
    }

    String text = {};
    text.assign(item.get_c_str());
    if (text.size() == 0)
    {
      if (failure)
      {
        failure->snprintf<"{} contains empty string"_ctv>(contextPrefix);
      }

      values.clear();
      return false;
    }

    values.push_back(text);
  }

  return true;
}

// apiCredentials names no application: its applicationID is always the ID
// the plan's top-level "name" resolves to, which Mothership copies in after the
// whole plan is parsed (mothershipDeriveDeploymentPlanApiCredentialsApplication).
static inline bool mothershipParseDeploymentPlanApiCredentials(
    const simdjson::dom::element& value,
    DeploymentPlan& plan,
    String *failure = nullptr)
{
  if (failure) failure->clear();
  auto reject = [&](const char *message) {
    if (failure) failure->assign(message);
    return false;
  };
  if (value.type() != simdjson::dom::element_type::OBJECT)
    return reject("apiCredentials requires a document");

  DeploymentApiCredentialPolicy policy = {};
  bool sawNames = false;
  bytell_hash_set<String> fields;
  for (auto field : value.get_object())
  {
    String key;
    key.assign(field.key.data(), field.key.size());
    if (fields.insert(key).second == false)
      return reject("apiCredentials contains a duplicate field");
    if (key.equal("applicationID"_ctv))
      return reject("apiCredentials.applicationID is derived from the plan name and must not appear in a deployment plan");
    else if (key.equal("requiredCredentialNames"_ctv))
    {
      sawNames = true;
      if (field.value.type() != simdjson::dom::element_type::ARRAY)
        return reject("apiCredentials.requiredCredentialNames requires an array");
      for (auto item : field.value.get_array())
      {
        if (item.type() != simdjson::dom::element_type::STRING)
          return reject("apiCredentials.requiredCredentialNames requires string members");
        String name;
        name.assign(item.get_c_str());
        if (name.size() == 0)
          return reject("apiCredentials.requiredCredentialNames contains empty name");
        for (const String& existing : policy.requiredCredentialNames)
          if (existing.equals(name))
            return reject("apiCredentials.requiredCredentialNames contains duplicate name");
        policy.requiredCredentialNames.push_back(std::move(name));
      }
    }
    else if (key.equal("refreshPushEnabled"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::BOOL)
        return reject("apiCredentials.refreshPushEnabled requires a bool");
      (void)field.value.get(policy.refreshPushEnabled);
    }
    else
      return reject("apiCredentials invalid field");
  }
  if (sawNames == false)
    return reject("apiCredentials.requiredCredentialNames required; use [] only for an application without API credentials");

  plan.apiCredentialPolicy = std::move(policy);
  plan.hasApiCredentialPolicy = true;
  return true;
}

// Deploy resolves config.applicationID's name by reserve-if-missing: an
// unreserved name takes Brain's next free ID, while a reserved name (a
// MeshRegistry pre-seeded one, or one reserved with a requested ID) keeps its
// ID and is not reserved again.
static inline ApplicationIDReserveRequest mothershipDeploymentApplicationIDReserveRequest(const String& applicationName)
{
  ApplicationIDReserveRequest request = {};
  request.applicationName.assign(applicationName);
  request.requestedApplicationID = 0;
  request.createIfMissing = true;
  return request;
}

// The role a ${service:App/<role>} reference names, or 0 for any other name.
static inline uint8_t mothershipServiceRoleFromName(const String& serviceName)
{
  if (serviceName.equal("clients"_ctv)) return uint8_t(ProdigySDK::ServiceRole::clients);
  if (serviceName.equal("siblings"_ctv)) return uint8_t(ProdigySDK::ServiceRole::siblings);
  if (serviceName.equal("cousins"_ctv)) return uint8_t(ProdigySDK::ServiceRole::cousins);
  if (serviceName.equal("seeding"_ctv)) return uint8_t(ProdigySDK::ServiceRole::seeding);
  if (serviceName.equal("sharding"_ctv)) return uint8_t(ProdigySDK::ServiceRole::sharding);
  return 0;
}

// Resolves ${service:App/<role>[.groupN]} once App's reserved ID is known.
// A role is MeshServices::generateStatefulService(App, role), narrowed to
// the group when one is given, for any reserved application, stateful or
// stateless. Nothing else is a service name: any other name is rejected with
// its reason.
static inline bool mothershipResolveRoleService(const String& serviceName, bool hasGroup, uint32_t group,
                                                uint16_t applicationID, uint64_t& service, String& failure)
{
  failure.clear();
  const uint8_t role = mothershipServiceRoleFromName(serviceName);
  if (role == 0)
  {
    failure.snprintf<"{} is not a role; use clients, siblings, cousins, seeding or sharding"_ctv>(serviceName);
    return false;
  }
  if (applicationID == 0)
  {
    failure.assign("the application is not reserved"_ctv);
    return false;
  }
  uint64_t resolved = MeshServices::generateStatefulService(applicationID, role);
  if (hasGroup)
  {
    resolved = MeshServices::constrainPrefixToGroup(resolved, group);
    if (MeshServices::isShard(resolved) == false)
    {
      failure.assign("the shard group is out of range"_ctv);
      return false;
    }
  }
  service = resolved;
  return true;
}

// Whether an application report shows a deployment that can advertise: the
// Brain lists live deployments, or only the newest failed one.
static inline bool mothershipApplicationReportHasDeployment(const ApplicationStatusReport& report)
{
  for (const DeploymentStatusReport& deployment : report.deploymentReports)
  {
    if (deployment.state != DeploymentState::failed) return true;
  }
  return false;
}

static inline void mothershipDeriveDeploymentPlanApiCredentialsApplication(DeploymentPlan& plan)
{
  if (plan.hasApiCredentialPolicy) plan.apiCredentialPolicy.applicationID = plan.config.applicationID;
}

// A plan never carries config.versionID. The master Brain assigns it per
// release (MothershipTopic::reserveDeploymentVersionID): Mothership names the
// release by its artifact digest and the digest of its plan serialized with
// no version or artifact identity, so an exact resubmission of the
// application's latest release names the same release and keeps its ID.
static inline bool mothershipDeploymentPlanReleaseSHA256(const DeploymentPlan& plan, String& planSHA256,
                                                         String *failure = nullptr)
{
  DeploymentPlan release = plan;
  release.config.versionID = 0;
  release.config.containerBlobSHA256.clear();
  release.config.containerBlobBytes = 0;
  String serialized = {};
  BitseryEngine::serialize(serialized, release);
  if (serialized.empty())
  {
    if (failure) failure->assign("deployment plan could not be serialized for its release digest"_ctv);
    return false;
  }
  return prodigyComputeSHA256Hex(serialized, planSHA256, failure);
}

static inline bool mothershipAcceptDeploymentVersionReservation(
    const DeploymentVersionReserveRequest& request,
    const DeploymentVersionReserveResponse& response,
    uint64_t& versionID,
    String& failure)
{
  versionID = 0;
  failure.clear();
  if (response.success == false || response.applicationID != request.applicationID ||
      response.versionID == 0 || response.versionID > prodigyDeploymentVersionMaximumID)
  {
    failure.assign("config.versionID could not be reserved"_ctv);
    if (response.failure.size() > 0)
    {
      failure.append(": "_ctv);
      failure.append(response.failure);
    }
    return false;
  }
  versionID = response.versionID;
  return true;
}

// tls issues for the plan's own application (its top-level "name");
// resolveDeploymentPlanIdentity fills applicationID from it.
static inline bool mothershipParseDeploymentPlanTlsPolicy(
    const simdjson::dom::element& value,
    DeploymentPlan& plan,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("tls requires a document"_ctv);
    }

    return false;
  }

  DeploymentTlsIssuancePolicy policy = {};
  for (auto subfield : value.get_object())
  {
    String key = {};
    key.setInvariant(subfield.key.data(), subfield.key.size());

    if (key.equal("applicationID"_ctv))
    {
      if (failure)
      {
        failure->assign("tls.applicationID is removed: tls issues for the plan's own application (its top-level \"name\")"_ctv);
      }

      return false;
    }
    else if (key.equal("enablePerContainerLeafs"_ctv))
    {
      if (subfield.value.type() != simdjson::dom::element_type::BOOL)
      {
        if (failure)
        {
          failure->assign("tls.enablePerContainerLeafs requires a bool"_ctv);
        }

        return false;
      }

      bool parsed = false;
      (void)subfield.value.get(parsed);
      policy.enablePerContainerLeafs = parsed;
    }
    else if (key.equal("leafValidityDays"_ctv))
    {
      int64_t parsed = 0;
      if (subfield.value.type() != simdjson::dom::element_type::INT64 || subfield.value.get(parsed) != simdjson::SUCCESS || parsed <= 0 || parsed > 825)
      {
        if (failure)
        {
          failure->assign("tls.leafValidityDays must be in 1..825"_ctv);
        }

        return false;
      }

      policy.leafValidityDays = static_cast<uint32_t>(parsed);
    }
    else if (key.equal("identityNames"_ctv))
    {
      String context = {};
      context.assign("tls.identityNames"_ctv);
      if (mothershipParseStringArray(subfield.value, policy.identityNames, context, failure) == false)
      {
        return false;
      }
    }
    else if (key.equal("dnsSans"_ctv))
    {
      String context = {};
      context.assign("tls.dnsSans"_ctv);
      if (mothershipParseStringArray(subfield.value, policy.dnsSans, context, failure) == false)
      {
        return false;
      }
    }
    else if (key.equal("ipSans"_ctv))
    {
      if (subfield.value.type() != simdjson::dom::element_type::ARRAY)
      {
        if (failure)
        {
          failure->assign("tls.ipSans requires an array"_ctv);
        }

        return false;
      }

      policy.ipSans.clear();
      for (auto item : subfield.value.get_array())
      {
        if (item.type() != simdjson::dom::element_type::STRING)
        {
          if (failure)
          {
            failure->assign("tls.ipSans requires string members"_ctv);
          }

          policy.ipSans.clear();
          return false;
        }

        IPAddress address = {};
        if (mothershipParseIPAddressLiteral(item.get_c_str(), address) == false)
        {
          if (failure)
          {
            failure->assign("tls.ipSans contains invalid IP literal"_ctv);
          }

          policy.ipSans.clear();
          return false;
        }

        policy.ipSans.push_back(address);
      }
    }
    else
    {
      if (failure)
      {
        failure->assign("tls invalid field"_ctv);
      }

      return false;
    }
  }

  plan.hasTlsIssuancePolicy = true;
  plan.tlsIssuancePolicy = std::move(policy);
  return true;
}

static inline bool mothershipParseApplicationCPUIsolationMode(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::BOOL)
  {
    if (failure)
    {
      failure->assign("config.isolateCPUs requires a bool"_ctv);
    }

    return false;
  }

  bool isolateCPUs = true;
  (void)value.get(isolateCPUs);
  config.cpuMode = isolateCPUs ? ApplicationCPUMode::isolated : ApplicationCPUMode::shared;
  return true;
}

static inline bool mothershipParseApplicationArchitectureField(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::STRING)
  {
    if (failure)
    {
      failure->snprintf<"{}.architecture requires a string"_ctv>(contextPrefix);
    }

    return false;
  }

  String text = {};
  text.setInvariant(value.get_c_str());
  if (parseMachineCpuArchitecture(text, config.architecture) == false || prodigyMachineCpuArchitectureSupportedTarget(config.architecture) == false)
  {
    if (failure)
    {
      failure->snprintf<"{}.architecture must be x86_64 or aarch64"_ctv>(contextPrefix);
    }

    config.architecture = MachineCpuArchitecture::unknown;
    return false;
  }

  return true;
}

static inline bool mothershipParseApplicationRequiredIsaFeaturesField(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::ARRAY)
  {
    if (failure)
    {
      failure->snprintf<"{}.requiredIsaFeatures requires an array"_ctv>(contextPrefix);
    }

    return false;
  }

  config.requiredIsaFeatures.clear();
  for (auto item : value.get_array())
  {
    if (item.type() != simdjson::dom::element_type::STRING)
    {
      if (failure)
      {
        failure->snprintf<"{}.requiredIsaFeatures requires string members"_ctv>(contextPrefix);
      }

      config.requiredIsaFeatures.clear();
      return false;
    }

    String text = {};
    text.setInvariant(item.get_c_str());
    prodigyAppendNormalizedIsaFeature(config.requiredIsaFeatures, text);
  }

  return true;
}

static inline bool mothershipValidateApplicationRuntimeRequirements(
    const ApplicationConfig& config,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (prodigyMachineCpuArchitectureSupportedTarget(config.architecture) == false)
  {
    if (failure)
    {
      failure->snprintf<"{}.architecture is required and must be x86_64 or aarch64"_ctv>(contextPrefix);
    }

    return false;
  }

  if (config.runAsID == UINT16_MAX)
  {
    if (failure)
    {
      failure->snprintf<"{}.runAsID must be between 0 and 65534"_ctv>(contextPrefix);
    }
    return false;
  }

  if (config.runAsID != 0 && config.capabilities.empty() == false)
  {
    if (failure)
    {
      failure->snprintf<"{}.runAsID requires an empty capability set"_ctv>(contextPrefix);
    }
    return false;
  }

  if (prodigyApplicationIsolatedChildCgroupsValid(config) == false)
  {
    if (failure)
    {
      failure->snprintf<"{}.isolatedChildCgroups must be between 1 and {itoa} with isolatedChildMemoryMB, else 0"_ctv>(
          contextPrefix,
          prodigyContainerRuntimeLimits.maxIsolatedChildCgroups);
    }
    return false;
  }

  if (prodigyApplicationBackgroundChildValid(config) == false)
  {
    if (failure)
    {
      failure->snprintf<"{}.backgroundChildMemoryPercent must be 0, or between 1 and {itoa} giving at least {itoa} MB of memoryMB"_ctv>(
          contextPrefix,
          prodigyContainerRuntimeLimits.maxBackgroundChildMemoryPercent,
          prodigyContainerRuntimeLimits.minBackgroundChildMemoryMB);
    }
    return false;
  }

  return true;
}

static inline bool mothershipParseJSONUInt64(
    const simdjson::dom::element& value,
    uint64_t& parsed,
    bool allowZero = true)
{
  parsed = 0;

  if (value.type() == simdjson::dom::element_type::INT64)
  {
    int64_t signedValue = 0;
    if (value.get(signedValue) != simdjson::SUCCESS)
    {
      return false;
    }

    if (signedValue < 0 || (allowZero == false && signedValue == 0))
    {
      return false;
    }

    parsed = uint64_t(signedValue);
    return true;
  }

  if (value.type() == simdjson::dom::element_type::UINT64)
  {
    if (value.get(parsed) != simdjson::SUCCESS)
    {
      return false;
    }

    if (allowZero == false && parsed == 0)
    {
      return false;
    }

    return true;
  }

  return false;
}

static inline bool mothershipParseJSONUInt32(
    const simdjson::dom::element& value,
    uint32_t& parsed,
    bool allowZero = true)
{
  uint64_t valueU64 = 0;
  if (mothershipParseJSONUInt64(value, valueU64, allowZero) == false || valueU64 > UINT32_MAX)
  {
    parsed = 0;
    return false;
  }

  parsed = uint32_t(valueU64);
  return true;
}

static inline bool mothershipParseApplicationIsolationField(
    const String& key,
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (key.equal("rootFilesystemReadOnly"_ctv))
  {
    if (value.type() != simdjson::dom::element_type::BOOL || value.get(config.rootFilesystemReadOnly) != simdjson::SUCCESS)
    {
      if (failure)
      {
        failure->snprintf<"{}.rootFilesystemReadOnly requires a bool"_ctv>(contextPrefix);
      }
      return false;
    }
  }
  else if (key.equal("runAsID"_ctv))
  {
    uint32_t runAsID = 0;
    if (mothershipParseJSONUInt32(value, runAsID, true) == false || runAsID > 65'534)
    {
      if (failure)
      {
        failure->snprintf<"{}.runAsID must be between 0 and 65534"_ctv>(contextPrefix);
      }
      return false;
    }
    config.runAsID = uint16_t(runAsID);
  }
  else
  {
    return false;
  }

  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool mothershipParseServiceUserCapacity(
    const simdjson::dom::element& value,
    ServiceUserCapacity& capacity,
    const String& contextPrefix,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->snprintf<"{} requires an object"_ctv>(contextPrefix);
    }

    return false;
  }

  ServiceUserCapacity parsed = {};
  for (auto field : value.get_object())
  {
    String key;
    key.setInvariant(field.key.data(), field.key.size());

    if (key.equal("min"_ctv) || key.equal("minimum"_ctv))
    {
      if (mothershipParseJSONUInt32(field.value, parsed.minimum, true) == false)
      {
        if (failure)
        {
          failure->snprintf<"{}.min requires a non-negative uint32"_ctv>(contextPrefix);
        }

        return false;
      }
    }
    else if (key.equal("max"_ctv) || key.equal("maximum"_ctv))
    {
      if (mothershipParseJSONUInt32(field.value, parsed.maximum, true) == false)
      {
        if (failure)
        {
          failure->snprintf<"{}.max requires a non-negative uint32"_ctv>(contextPrefix);
        }

        return false;
      }
    }
    else
    {
      if (failure)
      {
        failure->snprintf<"{} invalid field"_ctv>(contextPrefix);
      }

      return false;
    }
  }

  if (parsed.maximum > 0 && parsed.minimum > parsed.maximum)
  {
    if (failure)
    {
      failure->snprintf<"{}.min cannot exceed max when max is nonzero"_ctv>(contextPrefix);
    }

    return false;
  }

  capacity = parsed;
  return true;
}

static inline bool mothershipConvertGBToMB(uint32_t gb, uint32_t& mb)
{
  if (gb > (UINT32_MAX / 1024u))
  {
    mb = 0;
    return false;
  }

  mb = gb * 1024u;
  return true;
}

static inline bool mothershipParseJSONSizeGBToMB(
    const simdjson::dom::element& value,
    uint32_t& mb,
    bool allowZero = true)
{
  uint32_t gb = 0;
  if (mothershipParseJSONUInt32(value, gb, allowZero) == false)
  {
    mb = 0;
    return false;
  }

  return mothershipConvertGBToMB(gb, mb);
}

enum class MothershipApplicationConfigSizeField : uint8_t {
  filesystem = 0,
  storage = 1,
  memory = 2
};

static inline uint32_t mothershipApplicationConfigSizeSeenBit(MothershipApplicationConfigSizeField field, bool gb)
{
  const uint32_t fieldIndex = uint32_t(field);
  return 1u << ((fieldIndex * 2u) + (gb ? 1u : 0u));
}

static inline bool mothershipParseApplicationConfigSizeField(
    const String& key,
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    uint32_t& seenMask,
    const String& contextPrefix,
    String *failure = nullptr)
{
  MothershipApplicationConfigSizeField field = MothershipApplicationConfigSizeField::filesystem;
  uint32_t *target = nullptr;
  uint32_t maxMB = 0;
  bool gb = false;

  if (key.equal("filesystemMB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::filesystem;
    target = &config.filesystemMB;
    maxMB = 1024u;
    gb = false;
  }
  else if (key.equal("filesystemGB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::filesystem;
    target = &config.filesystemMB;
    maxMB = 1024u;
    gb = true;
  }
  else if (key.equal("storageMB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::storage;
    target = &config.storageMB;
    maxMB = 1024u * 1024u;
    gb = false;
  }
  else if (key.equal("storageGB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::storage;
    target = &config.storageMB;
    maxMB = 1024u * 1024u;
    gb = true;
  }
  else if (key.equal("memoryMB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::memory;
    target = &config.memoryMB;
    maxMB = 64u * 1024u;
    gb = false;
  }
  else if (key.equal("memoryGB"_ctv))
  {
    field = MothershipApplicationConfigSizeField::memory;
    target = &config.memoryMB;
    maxMB = 64u * 1024u;
    gb = true;
  }
  else
  {
    return false;
  }

  const uint32_t sameUnitBit = mothershipApplicationConfigSizeSeenBit(field, gb);
  const uint32_t otherUnitBit = mothershipApplicationConfigSizeSeenBit(field, gb == false);
  if ((seenMask & otherUnitBit) != 0)
  {
    if (failure)
    {
      String otherKey = key;
      otherKey[key.size() - 2] = gb ? 'M' : 'G';
      otherKey[key.size() - 1] = 'B';
      failure->snprintf<"{}.{} may specify {} or {}, not both"_ctv>(contextPrefix, gb ? otherKey : key, gb ? otherKey : key, gb ? key : otherKey);
    }

    return false;
  }

  if ((seenMask & sameUnitBit) != 0)
  {
    if (failure)
    {
      failure->snprintf<"{}.{} specified more than once"_ctv>(contextPrefix, key);
    }

    return false;
  }

  uint32_t parsedMB = 0;
  const bool allowZero = field == MothershipApplicationConfigSizeField::storage;
  if ((gb ? mothershipParseJSONSizeGBToMB(value, parsedMB, allowZero) : mothershipParseJSONUInt32(value, parsedMB, allowZero)) == false || parsedMB > maxMB)
  {
    if (failure)
    {
      failure->snprintf<"{}.{} invalid"_ctv>(contextPrefix, key);
    }

    return false;
  }

  *target = parsedMB;
  seenMask |= sameUnitBit;
  if (failure)
  {
    failure->clear();
  }

  return true;
}

static inline bool mothershipParseApplicationCPURequest(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  const bool sharedCPUs = applicationUsesSharedCPUs(config);
  if (sharedCPUs == false)
  {
    if (value.type() != simdjson::dom::element_type::INT64 && value.type() != simdjson::dom::element_type::UINT64)
    {
      if (failure)
      {
        failure->assign("config.nLogicalCores requires an integer when isolateCPUs=true"_ctv);
      }

      return false;
    }

    uint64_t requested = 0;
    if (value.type() == simdjson::dom::element_type::INT64)
    {
      int64_t signedRequested = 0;
      (void)value.get(signedRequested);
      if (signedRequested <= 0)
      {
        if (failure)
        {
          failure->assign("config.nLogicalCores must be > 0"_ctv);
        }

        return false;
      }

      requested = uint64_t(signedRequested);
    }
    else
    {
      (void)value.get(requested);
      if (requested == 0)
      {
        if (failure)
        {
          failure->assign("config.nLogicalCores must be > 0"_ctv);
        }

        return false;
      }
    }

    if (requested > uint64_t(UINT32_MAX))
    {
      if (failure)
      {
        failure->assign("config.nLogicalCores value invalid"_ctv);
      }

      return false;
    }

    config.nLogicalCores = uint32_t(requested);
    config.sharedCPUMillis = 0;
    return true;
  }

  if (value.type() != simdjson::dom::element_type::DOUBLE && value.type() != simdjson::dom::element_type::INT64 && value.type() != simdjson::dom::element_type::UINT64)
  {
    if (failure)
    {
      failure->assign("config.nLogicalCores requires a number when isolateCPUs=false"_ctv);
    }

    return false;
  }

  double requestedCores = 0.0;
  if (value.type() == simdjson::dom::element_type::DOUBLE)
  {
    (void)value.get(requestedCores);
  }
  else if (value.type() == simdjson::dom::element_type::INT64)
  {
    int64_t signedRequested = 0;
    (void)value.get(signedRequested);
    requestedCores = double(signedRequested);
  }
  else
  {
    uint64_t unsignedRequested = 0;
    (void)value.get(unsignedRequested);
    requestedCores = double(unsignedRequested);
  }

  if (std::isfinite(requestedCores) == false || requestedCores <= 0.0)
  {
    if (failure)
    {
      failure->assign("config.nLogicalCores value invalid"_ctv);
    }

    return false;
  }

  uint64_t requestedMillis = uint64_t(std::llround(requestedCores * double(prodigyCPUUnitsPerCore)));
  if (requestedMillis == 0 || requestedMillis > uint64_t(UINT32_MAX))
  {
    if (failure)
    {
      failure->assign("config.nLogicalCores value invalid"_ctv);
    }

    return false;
  }

  config.sharedCPUMillis = uint32_t(requestedMillis);
  config.nLogicalCores = prodigyRoundUpDivideU64(requestedMillis, prodigyCPUUnitsPerCore);
  return true;
}

static inline bool mothershipParseApplicationIsolatedChildMemoryMB(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& context,
    String *failure = nullptr)
{
  uint32_t parsed = 0;
  if (mothershipParseJSONUInt32(value, parsed, true) == false ||
      parsed > prodigyContainerRuntimeLimits.maxIsolatedChildMemoryMB)
  {
    if (failure)
    {
      failure->snprintf<"{}.isolatedChildMemoryMB must be 0 or between 1 and {itoa}"_ctv>(
          context,
          prodigyContainerRuntimeLimits.maxIsolatedChildMemoryMB);
    }
    return false;
  }
  config.isolatedChildMemoryMB = parsed;
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool mothershipParseApplicationIsolatedChildCgroups(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& context,
    String *failure = nullptr)
{
  uint32_t parsed = 0;
  if (mothershipParseJSONUInt32(value, parsed, true) == false ||
      parsed > prodigyContainerRuntimeLimits.maxIsolatedChildCgroups)
  {
    if (failure)
    {
      failure->snprintf<"{}.isolatedChildCgroups must be 0 or between 1 and {itoa}"_ctv>(
          context,
          prodigyContainerRuntimeLimits.maxIsolatedChildCgroups);
    }
    return false;
  }
  config.isolatedChildCgroups = parsed;
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool mothershipParseApplicationBackgroundChildMemoryPercent(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& context,
    String *failure = nullptr)
{
  uint32_t parsed = 0;
  if (mothershipParseJSONUInt32(value, parsed, true) == false ||
      parsed > prodigyContainerRuntimeLimits.maxBackgroundChildMemoryPercent)
  {
    if (failure)
    {
      failure->snprintf<"{}.backgroundChildMemoryPercent must be 0 or between 1 and {itoa}"_ctv>(
          context,
          prodigyContainerRuntimeLimits.maxBackgroundChildMemoryPercent);
    }
    return false;
  }
  config.backgroundChildMemoryPercent = parsed;
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool mothershipParseSharedCPUOvercommitValue(
    const simdjson::dom::element& value,
    uint16_t& outPermille,
    String *failure = nullptr,
    const String& fieldName = "sharedCpuOvercommit"_ctv)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::DOUBLE && value.type() != simdjson::dom::element_type::INT64 && value.type() != simdjson::dom::element_type::UINT64)
  {
    if (failure)
    {
      failure->snprintf<"{} requires a number"_ctv>(fieldName);
    }

    return false;
  }

  double ratio = 0.0;
  if (value.type() == simdjson::dom::element_type::DOUBLE)
  {
    (void)value.get(ratio);
  }
  else if (value.type() == simdjson::dom::element_type::INT64)
  {
    int64_t signedRatio = 0;
    (void)value.get(signedRatio);
    ratio = double(signedRatio);
  }
  else
  {
    uint64_t unsignedRatio = 0;
    (void)value.get(unsignedRatio);
    ratio = double(unsignedRatio);
  }

  if (std::isfinite(ratio) == false || ratio < 1.0 || ratio > 2.0)
  {
    if (failure)
    {
      failure->snprintf<"{} must be in 1.0..2.0"_ctv>(fieldName);
    }

    return false;
  }

  uint64_t permille = uint64_t(std::llround(ratio * 1000.0));
  if (permille < prodigySharedCPUOvercommitMinPermille || permille > prodigySharedCPUOvercommitMaxPermille)
  {
    if (failure)
    {
      failure->snprintf<"{} must be in 1.0..2.0"_ctv>(fieldName);
    }

    return false;
  }

  outPermille = uint16_t(permille);
  return true;
}

static inline bool mothershipParseResourceReservationValue(
    const simdjson::dom::element& value,
    ProdigyMachineReservedResources& outResources,
    String *failure = nullptr,
    const String& fieldName = "resourceReservation"_ctv)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::STRING)
  {
    if (failure)
    {
      failure->snprintf<"{} requires production or smoke"_ctv>(fieldName);
    }
    return false;
  }

  String profile = {};
  profile.setInvariant(value.get_c_str());
  if (profile.equal("production"_ctv))
  {
    outResources = prodigyMachineReservedResources;
    return true;
  }
  if (profile.equal("smoke"_ctv) || profile.equal("demo"_ctv) || profile.equal("dev"_ctv))
  {
    outResources = prodigySmokeMachineReservedResources;
    return true;
  }

  if (failure)
  {
    failure->snprintf<"{} must be production or smoke"_ctv>(fieldName);
  }
  return false;
}

static inline bool mothershipParseWormholeQuicCidKeyRotationHours(
    const simdjson::dom::element& value,
    Wormhole& wormhole,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::INT64 && value.type() != simdjson::dom::element_type::UINT64)
  {
    if (failure)
    {
      failure->assign("wormhole.quicCidKeyRotationHours requires an integer"_ctv);
    }

    return false;
  }

  uint64_t rotationHours = 0;
  if (value.type() == simdjson::dom::element_type::INT64)
  {
    int64_t signedHours = 0;
    (void)value.get(signedHours);
    if (signedHours <= 0)
    {
      if (failure)
      {
        failure->assign("wormhole.quicCidKeyRotationHours must be > 0"_ctv);
      }

      return false;
    }

    rotationHours = uint64_t(signedHours);
  }
  else
  {
    (void)value.get(rotationHours);
    if (rotationHours == 0)
    {
      if (failure)
      {
        failure->assign("wormhole.quicCidKeyRotationHours must be > 0"_ctv);
      }

      return false;
    }
  }

  if (rotationHours > UINT32_MAX)
  {
    if (failure)
    {
      failure->assign("wormhole.quicCidKeyRotationHours exceeds uint32 range"_ctv);
    }

    return false;
  }

  wormhole.quicCidKeyState.rotationHours = uint32_t(rotationHours);
  return true;
}

static inline bool mothershipParseWormholeTlsResumptionConfig(
    const simdjson::dom::element& value,
    TlsResumptionWormholeConfig& config,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("wormhole.tlsResumption requires a document"_ctv);
    }

    return false;
  }

  config = TlsResumptionWormholeConfig();
  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key.data(), field.key.size());

    if (key.equal("sniNames"_ctv))
    {
      String context = {};
      context.assign("wormhole.tlsResumption.sniNames"_ctv);
      if (mothershipParseStringArray(field.value, config.sniNames, context, failure) == false)
      {
        return false;
      }
    }
    else if (key.equal("alpns"_ctv))
    {
      String context = {};
      context.assign("wormhole.tlsResumption.alpns"_ctv);
      if (mothershipParseStringArray(field.value, config.alpns, context, failure) == false)
      {
        return false;
      }
    }
    else
    {
      if (failure)
      {
        failure->assign("wormhole.tlsResumption invalid field"_ctv);
      }

      return false;
    }
  }

  return true;
}

static inline bool mothershipParseWormholeDNSConfig(
    const simdjson::dom::element& value,
    WormholeDNSConfig& config,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("wormhole.dns requires a document"_ctv);
    }
    return false;
  }

  bool ttlSet = false;
  config = WormholeDNSConfig();
  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key.data(), field.key.size());

    auto parseString = [&](String& out, StringType auto&& message) -> bool {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign(message);
        }
        return false;
      }
      out.assign(field.value.get_c_str());
      return true;
    };

    if (key.equal("provider"_ctv))
    {
      if (parseString(config.provider, "wormhole.dns.provider requires a string"_ctv) == false)
      {
        return false;
      }
    }
    else if (key.equal("credentialName"_ctv))
    {
      if (parseString(config.credentialName, "wormhole.dns.credentialName requires a string"_ctv) == false)
      {
        return false;
      }
    }
    else if (key.equal("zone"_ctv))
    {
      if (parseString(config.zone, "wormhole.dns.zone requires a string"_ctv) == false)
      {
        return false;
      }
    }
    else if (key.equal("name"_ctv))
    {
      if (parseString(config.name, "wormhole.dns.name requires a string"_ctv) == false)
      {
        return false;
      }
    }
    else if (key.equal("bindingName"_ctv))
    {
      if (parseString(config.bindingName, "wormhole.dns.bindingName requires a string"_ctv) == false)
      {
        return false;
      }
    }
    else if (key.equal("type"_ctv))
    {
      if (parseString(config.type, "wormhole.dns.type requires a string"_ctv) == false)
      {
        return false;
      }
      if (normalizeDNSRecordType(config.type) == false)
      {
        if (failure)
        {
          failure->assign("wormhole.dns.type must be A, AAAA, CNAME, or TXT"_ctv);
        }
        return false;
      }
    }
    else if (key.equal("ttl"_ctv))
    {
      uint64_t ttl = 0;
      if (field.value.type() == simdjson::dom::element_type::INT64)
      {
        int64_t signedTTL = 0;
        (void)field.value.get(signedTTL);
        if (signedTTL > 0)
        {
          ttl = uint64_t(signedTTL);
        }
      }
      else if (field.value.type() == simdjson::dom::element_type::UINT64)
      {
        (void)field.value.get(ttl);
      }

      if (ttl == 0 || ttl > UINT32_MAX)
      {
        if (failure)
        {
          failure->assign("wormhole.dns.ttl must be in 1..4294967295"_ctv);
        }
        return false;
      }
      config.ttl = uint32_t(ttl);
      ttlSet = true;
    }
    else if (key.equal("allowSingleMachine"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::BOOL)
      {
        if (failure)
        {
          failure->assign("wormhole.dns.allowSingleMachine requires a bool"_ctv);
        }
        return false;
      }
      (void)field.value.get(config.allowSingleMachine);
    }
    else if (key.equal("values"_ctv) || key.equal("value"_ctv))
    {
      if (failure)
      {
        failure->assign("wormhole.dns values are derived from the claimed address"_ctv);
      }
      return false;
    }
    else
    {
      if (failure)
      {
        failure->assign("wormhole.dns invalid field"_ctv);
      }
      return false;
    }
  }

  if (config.bindingName.size() == 0 && (config.provider.size() == 0 || config.credentialName.size() == 0 || config.zone.size() == 0 || config.name.size() == 0 || ttlSet == false))
  {
    if (failure)
    {
      failure->assign("wormhole.dns requires bindingName or provider, credentialName, zone, name, and ttl"_ctv);
    }
    return false;
  }

  return true;
}

static inline bool mothershipParseWormholePublicTLSConfig(
    const simdjson::dom::element& value,
    WormholePublicTLSConfig& config,
    bool& enabled,
    String *failure = nullptr)
{
  config = WormholePublicTLSConfig();
  enabled = false;
  if (failure)
  {
    failure->clear();
  }

  if (value.type() == simdjson::dom::element_type::BOOL)
  {
    (void)value.get(enabled);
    return true;
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("wormhole.publicTLS requires bool or document"_ctv);
    }
    return false;
  }

  enabled = true;
  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key.data(), field.key.size());

    auto parseString = [&](String& out, StringType auto&& message) -> bool {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign(message);
        }
        return false;
      }
      out.assign(field.value.get_c_str());
      if (out.size() == 0)
      {
        if (failure)
        {
          failure->assign(message);
        }
        return false;
      }
      return true;
    };

    if (key.equal("enabled"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::BOOL)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.enabled requires a bool"_ctv);
        }
        return false;
      }
      (void)field.value.get(enabled);
    }
    else if (key.equal("identityName"_ctv))
    {
      if (parseString(config.identityName, "wormhole.publicTLS.identityName requires a non-empty string"_ctv) == false)
      {
        return false;
      }
      if (prodigySafePathSegment(config.identityName) == false)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.identityName must be a safe path segment"_ctv);
        }
        return false;
      }
    }
    else if (key.equal("issuer"_ctv))
    {
      if (parseString(config.issuer, "wormhole.publicTLS.issuer requires a non-empty string"_ctv) == false)
      {
        return false;
      }
      if (config.issuer.equal("letsencrypt"_ctv) == false)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.issuer must be letsencrypt"_ctv);
        }
        return false;
      }
    }
    else if (key.equal("domains"_ctv))
    {
      String context = {};
      context.assign("wormhole.publicTLS.domains"_ctv);
      if (mothershipParseStringArray(field.value, config.domains, context, failure) == false)
      {
        return false;
      }
    }
    else if (key.equal("keyType"_ctv))
    {
      if (parseString(config.keyType, "wormhole.publicTLS.keyType requires a non-empty string"_ctv) == false)
      {
        return false;
      }
      if (config.keyType.equal("ecdsa"_ctv) == false && config.keyType.equal("rsa"_ctv) == false)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.keyType must be ecdsa or rsa"_ctv);
        }
        return false;
      }
    }
    else if (key.equal("staging"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::BOOL)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.staging requires a bool"_ctv);
        }
        return false;
      }
      (void)field.value.get(config.staging);
    }
    else if (key.equal("renewAfterLifetimePermille"_ctv))
    {
      uint32_t parsed = 0;
      if (mothershipParseJSONUInt32(field.value, parsed, false) == false || parsed >= 1000)
      {
        if (failure)
        {
          failure->assign("wormhole.publicTLS.renewAfterLifetimePermille must be in 1..999"_ctv);
        }
        return false;
      }
      config.renewAfterLifetimePermille = uint16_t(parsed);
    }
    else
    {
      if (failure)
      {
        failure->assign("wormhole.publicTLS invalid field"_ctv);
      }
      return false;
    }
  }

  return true;
}

static inline bool mothershipParseApplicationMachineSelectionField(
    const String& key,
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  auto parseUInt32Field = [&](const simdjson::dom::element& fieldValue, const String& fieldName, uint32_t& out) -> bool {
    if (fieldValue.type() != simdjson::dom::element_type::INT64 && fieldValue.type() != simdjson::dom::element_type::UINT64)
    {
      if (failure)
      {
        failure->snprintf<"{}.{} requires an integer"_ctv>("config"_ctv, fieldName);
      }

      return false;
    }

    uint64_t parsed = 0;
    if (fieldValue.type() == simdjson::dom::element_type::INT64)
    {
      int64_t signedValue = 0;
      (void)fieldValue.get(signedValue);
      if (signedValue < 0)
      {
        if (failure)
        {
          failure->snprintf<"{}.{} must be >= 0"_ctv>("config"_ctv, fieldName);
        }

        return false;
      }

      parsed = uint64_t(signedValue);
    }
    else
    {
      (void)fieldValue.get(parsed);
    }

    if (parsed > UINT32_MAX)
    {
      if (failure)
      {
        failure->snprintf<"{}.{} exceeds uint32 range"_ctv>("config"_ctv, fieldName);
      }

      return false;
    }

    out = uint32_t(parsed);
    return true;
  };

  if (key.equal("minGPUs"_ctv))
  {
    return parseUInt32Field(value, key, config.minGPUs);
  }
  if (key.equal("gpuMemoryGB"_ctv))
  {
    return parseUInt32Field(value, key, config.gpuMemoryGB);
  }
  if (key.equal("nicSpeedGbps"_ctv))
  {
    return parseUInt32Field(value, key, config.nicSpeedGbps);
  }
  if (key.equal("minInternetDownloadMbps"_ctv))
  {
    return parseUInt32Field(value, key, config.minInternetDownloadMbps);
  }
  if (key.equal("minInternetUploadMbps"_ctv))
  {
    return parseUInt32Field(value, key, config.minInternetUploadMbps);
  }
  if (key.equal("maxInternetLatencyMs"_ctv))
  {
    return parseUInt32Field(value, key, config.maxInternetLatencyMs);
  }

  if (failure)
  {
    failure->clear();
  }

  return false;
}

static inline bool mothershipValidateApplicationMachineSelectionFields(
    const ApplicationConfig& config,
    const String& context,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (config.gpuMemoryGB > 0 && config.minGPUs == 0)
  {
    if (failure)
    {
      failure->snprintf<"{}.gpuMemoryGB requires minGPUs > 0"_ctv>(context);
    }

    return false;
  }

  if (config.gpuMemoryGB > (UINT32_MAX / 1024u))
  {
    if (failure)
    {
      failure->snprintf<"{}.gpuMemoryGB exceeds supported range"_ctv>(context);
    }

    return false;
  }

  return true;
}

static inline bool mothershipParseApplicationMachineSelectionObject(
    const simdjson::dom::element& value,
    ApplicationConfig& config,
    const String& context,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->snprintf<"{} requires an object"_ctv>(context);
    }

    return false;
  }

  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key);

    String parseFailure = {};
    if (mothershipParseApplicationMachineSelectionField(key, field.value, config, &parseFailure))
    {
      continue;
    }

    if (parseFailure.size() > 0)
    {
      if (failure)
      {
        *failure = parseFailure;
      }

      return false;
    }

    if (failure)
    {
      failure->snprintf<"{}.{} is not recognized"_ctv>(context, key);
    }

    return false;
  }

  return mothershipValidateApplicationMachineSelectionFields(config, context, failure);
}
