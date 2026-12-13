#pragma once

#include <prodigy/iaas/iaas.h>
#include <prodigy/iaas/vultr/vultr.http.h>
#include <services/debug.h>
#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/brain/base.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/json.h>
#include <prodigy/sha256.digest.h>
#include <prodigy/netdev.detect.h>
#include <networking/bgp.h>
#include <services/base64.h>
#include <services/filesystem.h>
#include <services/random.h>
#include <simdjson.h>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <vector>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

// Vultr instance creation is asynchronous on the provider side. Keep the local
// poll cadence tight so we discover accepted creates and SSH readiness quickly
// Reissue detail polls immediately after an observed state change, and only
// back off when the remote state stays unchanged, so the hot path does not burn
// half-second idle gaps after every provisioning transition.
constexpr static inline uint32_t vultrCreateRecoveryPollSleepMs = 500u;
constexpr static inline uint32_t vultrCreateRecoveryMaxAttempts = 48u;
constexpr static inline uint32_t vultrMachineProvisioningUnchangedPollSleepMs = 250u;
constexpr static inline uint32_t vultrMachineProvisioningTimeoutMs = 600'000u;
constexpr static inline uint32_t vultrManagedVPCDeleteMaxAttempts = 30u;
constexpr static inline uint32_t vultrManagedVPCDeleteRetryMs = 2'000u;
constexpr static inline uint32_t vultrMachineDeleteMaxAttempts = 30u;
constexpr static inline uint32_t vultrMachineDeleteRetryMs = 2'000u;

// Vultr tags are a flat shared namespace.  This is the exact membership shape
// written by this provider: the `0x` plus 2..32 lowercase hexadecimal digits
// emitted by `assignItoh` for the cluster UUID.
// Do not remove broader `prodigy-*` values: they may be user-managed tags.
static inline bool vultrIsProdigyClusterMembershipTag(std::string_view value)
{
  constexpr std::string_view prefix = "prodigy-cluster-";
  if (value.size() < prefix.size() + 4 || value.size() > prefix.size() + 34 ||
      value.substr(0, prefix.size()) != prefix || value[prefix.size()] != '0' ||
      value[prefix.size() + 1] != 'x' || ((value.size() - prefix.size() - 2) & 1u) != 0 ||
      (value[prefix.size() + 2] == '0' && value[prefix.size() + 3] == '0'))
  {
    return false;
  }

  for (char ch : value.substr(prefix.size() + 2))
  {
    if ((ch < '0' || ch > '9') && (ch < 'a' || ch > 'f'))
    {
      return false;
    }
  }
  return true;
}

struct VultrMachineTagReconciliation {
  Vector<String> retainedTags = {};
  uint32_t totalTagCount = 0;
  uint32_t historicalProdigyClusterTagCount = 0;
  uint32_t prodigyTagCount = 0;
  uint32_t currentClusterTagCount = 0;

  bool alreadyCanonical(void) const
  {
    return prodigyTagCount == 1 && currentClusterTagCount == 1 && historicalProdigyClusterTagCount == 0;
  }
};

static inline bool vultrExtractStringMachineTags(simdjson::dom::element machine, Vector<String>& tags)
{
  tags.clear();
  auto values = machine["tags"];
  if (values.is_array() == false)
  {
    return false;
  }
  for (auto value : values.get_array())
  {
    std::string_view text;
    if (value.get(text))
    {
      tags.clear();
      return false;
    }
    String tag = {};
    tag.assign(text.data(), text.size());
    tags.push_back(std::move(tag));
  }
  return true;
}

static inline VultrMachineTagReconciliation vultrReconcileMachineTags(
    const Vector<String>& existingTags, const String& currentClusterTag)
{
  VultrMachineTagReconciliation result = {};
  for (const String& tag : existingTags)
  {
    ++result.totalTagCount;
    std::string_view value(reinterpret_cast<const char *>(tag.data()), size_t(tag.size()));
    if (value == "prodigy")
    {
      ++result.prodigyTagCount;
      continue;
    }
    if (value == std::string_view(reinterpret_cast<const char *>(currentClusterTag.data()), size_t(currentClusterTag.size())))
    {
      ++result.currentClusterTagCount;
      continue;
    }
    if (vultrIsProdigyClusterMembershipTag(value))
    {
      ++result.historicalProdigyClusterTagCount;
      continue;
    }
    result.retainedTags.push_back(tag);
  }
  return result;
}

// Retirement may remove only one exact, canonical membership tag.  In
// particular, another canonical tag can have been installed by a later
// cluster adoption and must survive; all non-membership customer tags retain
// their original multiplicities as well.  An absent retiring tag is the
// idempotent outcome of a completed prior retirement.
static inline bool vultrRetireMachineMembershipTag(const Vector<String>& existingTags,
                                                    const String& retiringClusterTag,
                                                    Vector<String>& retainedTags)
{
  retainedTags.clear();
  std::string_view retiring(reinterpret_cast<const char *>(retiringClusterTag.data()), size_t(retiringClusterTag.size()));
  if (vultrIsProdigyClusterMembershipTag(retiring) == false)
  {
    return false;
  }
  bool retiringPresent = false;
  bool anotherMembership = false;
  for (const String& tag : existingTags)
  {
    if (tag == retiringClusterTag) retiringPresent = true;
    else if (vultrIsProdigyClusterMembershipTag(std::string_view(
                 reinterpret_cast<const char *>(tag.data()), size_t(tag.size())))) anotherMembership = true;
  }
  for (const String& tag : existingTags)
  {
    if (tag == retiringClusterTag || (retiringPresent && !anotherMembership && tag == "prodigy"_ctv)) continue;
    retainedTags.push_back(tag);
  }
  return true;
}

static inline bool vultrExactMachineTagsMatch(const Vector<String>& observedTags,
                                               const Vector<String>& expectedTags)
{
  if (observedTags.size() != expectedTags.size()) return false;
  for (const String& expected : expectedTags)
  {
    uint32_t expectedCount = 0;
    uint32_t observedCount = 0;
    for (const String& tag : expectedTags) expectedCount += (tag == expected);
    for (const String& tag : observedTags) observedCount += (tag == expected);
    if (expectedCount != observedCount) return false;
  }
  return true;
}

static inline bool vultrVerifiedResourceNotFound(MultiCurlClient::Status status, long statusCode)
{
  return status == MultiCurlClient::Status::success && statusCode == 404;
}

static inline bool vultrManagedVPCDeleteBlockedByLingeringAttachment(
    const MultiCurlClient::Result& result)
{
  if (result.status != MultiCurlClient::Status::success || result.statusCode != 400)
  {
    return false;
  }
  std::string_view body(
      reinterpret_cast<const char *>(result.body.data()), size_t(result.body.size()));
  return body.find("attached to this VPC network") != std::string_view::npos;
}

static inline uint32_t vultrHashRackIdentity(std::string_view s)
{
  uint32_t h = 2'166'136'261u;
  for (unsigned char c : s)
  {
    h ^= c;
    h *= 16'777'619u;
  }

  return h;
}

static inline uint32_t vultrExtractRackUUID(simdjson::dom::element dev)
{
  std::string_view candidates[] = {"rack", "rack_id", "switch_uuid", "host_id", "physical_host", "node", "chassis_id", "physicalHost"};
  for (auto key : candidates)
  {
    std::string_view value = {};
    if (!dev[key].get(value) && value.size() > 0)
    {
      return vultrHashRackIdentity(value);
    }
  }

  std::string_view id = {};
  (void)dev["id"].get(id);
  if (id.size() > 0)
  {
    // Vultr's public instance shape commonly omits physical placement.  Keep
    // distinct VMs as distinct logical failure domains instead of collapsing
    // every same-plan VM in a region into one fictitious rack.
    return vultrHashRackIdentity(id);
  }

  std::string_view region = {};
  std::string_view plan = {};
  (void)dev["region"].get(region);
  (void)dev["plan"].get(plan);
  if (region.size() > 0 || plan.size() > 0)
  {
    String combo = {};
    combo.snprintf<"{}/{}"_ctv>(String(region), String(plan));
    return vultrHashRackIdentity(std::string_view(combo.c_str(), combo.size()));
  }

  return Random::generateNumberWithNBits<32, uint32_t>();
}

static inline bool vultrInferArchitectureFromText(std::string_view text, MachineCpuArchitecture& architecture)
{
  architecture = MachineCpuArchitecture::unknown;
  if (text.size() == 0)
  {
    return false;
  }

  String lower = {};
  for (char ch : text)
  {
    lower.append(char(std::tolower(static_cast<unsigned char>(ch))));
  }

  if (lower.equal("amd"_ctv) || lower.equal("intel"_ctv) || lower.equal("x86"_ctv) || lower.equal("x64"_ctv) || lower.equal("amd64"_ctv) || lower.equal("x86_64"_ctv))
  {
    architecture = MachineCpuArchitecture::x86_64;
    return true;
  }

  if (lower.equal("arm"_ctv) || lower.equal("arm64"_ctv) || lower.equal("aarch64"_ctv) || lower.equal("ampere"_ctv))
  {
    architecture = MachineCpuArchitecture::aarch64;
    return true;
  }

  return false;
}

static inline simdjson::dom::array vultrGetMachineArray(simdjson::dom::element doc, MachineConfig::MachineKind kind)
{
  if (kind == MachineConfig::MachineKind::vm && doc["instances"].is_array())
  {
    return doc["instances"].get_array();
  }

  if (kind == MachineConfig::MachineKind::bareMetal && doc["bare_metals"].is_array())
  {
    return doc["bare_metals"].get_array();
  }

  if (doc["items"].is_array())
  {
    return doc["items"].get_array();
  }

  return simdjson::dom::array();
}

static inline bool vultrFindMachineIDByLabel(simdjson::dom::element doc,
                                             MachineConfig::MachineKind kind,
                                             std::string_view label,
                                             String& idOut,
                                             uint32_t *matchCountOut = nullptr)
{
  idOut.clear();
  uint32_t matchCount = 0;

  auto items = vultrGetMachineArray(doc, kind);
  for (auto item : items)
  {
    std::string_view itemLabel = {};
    if (item["label"].get(itemLabel) != simdjson::SUCCESS || itemLabel != label)
    {
      continue;
    }

    std::string_view itemID = {};
    if (item["id"].get(itemID) == simdjson::SUCCESS && itemID.size() > 0)
    {
      ++matchCount;
      if (matchCount == 1)
      {
        idOut.assign(itemID);
      }
    }
  }

  if (matchCountOut)
  {
    *matchCountOut = matchCount;
  }
  if (matchCount != 1)
  {
    idOut.clear();
    return false;
  }

  return true;
}

static inline void vultrAccumulateMachineIDsByLabel(simdjson::dom::element doc,
                                                     MachineConfig::MachineKind kind,
                                                     std::string_view label,
                                                     String& firstID,
                                                     uint32_t& matchCount)
{
  auto items = vultrGetMachineArray(doc, kind);
  for (auto item : items)
  {
    std::string_view itemLabel = {};
    if (item["label"].get(itemLabel) != simdjson::SUCCESS || itemLabel != label)
    {
      continue;
    }
    std::string_view itemID = {};
    if (item["id"].get(itemID) != simdjson::SUCCESS || itemID.empty())
    {
      continue;
    }
    if (matchCount == 0)
    {
      firstID.assign(itemID);
    }
    ++matchCount;
  }
}

static inline bool vultrRecoverySeedIdentityMatches(const String& expectedID, uint32_t matches, const String& recoveredID)
{
  return expectedID.empty() || (matches == 1 && recoveredID == expectedID);
}

// Bind the resolved create body before adding its own correlation tag.
// The label already includes cluster, operation, instruction, role and ordinal.
// The scope is a namespace only. No verified Vultr account ID is available.
static inline bool vultrBindCreateRequest(const String& scope, const String& schema,
                                          MachineLifetime lifetime, const String& endpoint,
                                          uint32_t ordinal, uint64_t tagsEnd, String& body,
                                          ProdigyPurchaseAttempt& attempt)
{
  if (scope.empty() || schema.empty() || endpoint.empty() || tagsEnd >= body.size() ||
      body[tagsEnd] != ']') return false;
  String identity = {};
  identity.snprintf<"vultr-create-v1:{itoa}:{itoa}:"_ctv>(uint8_t(lifetime), ordinal);
  prodigyAppendEscapedJSONStringLiteral(identity, scope);
  prodigyAppendEscapedJSONStringLiteral(identity, schema);
  prodigyAppendEscapedJSONStringLiteral(identity, endpoint);
  identity.append(body);
  attempt.ordinal = ordinal;
  attempt.count = 1;
  attempt.provider.assign("vultr"_ctv);
  attempt.scope = scope;
  if (!prodigyComputeSHA256Hex(identity, attempt.requestIdentity)) return false;

  String tagged = {};
  tagged.append(body.data(), tagsEnd);
  tagged.append(",\"prodigy-request-"_ctv);
  tagged.append(attempt.requestIdentity);
  tagged.append('"');
  tagged.append(body.data() + tagsEnd, body.size() - tagsEnd);
  body = std::move(tagged);
  return true;
}

static inline bool vultrBuildProvisioningMachineIdentity(const String& clusterUUID,
                                                         uint64_t operationID,
                                                         uint32_t instructionIndex,
                                                         const String& schema,
                                                         MachineConfig::MachineKind kind,
                                                         bool isBrain,
                                                         uint32_t index,
                                                         String& label,
                                                         String& hostname)
{
  label.clear();
  hostname.clear();
  if (clusterUUID.empty() || operationID == 0 || schema.empty())
  {
    return false;
  }

  String operationText = {};
  operationText.assignItoh(operationID);
  String role = {};
  role.append(isBrain ? 'b' : 'n');
  String schemaHash = {};
  schemaHash.assignItoh(vultrHashRackIdentity(
      std::string_view(reinterpret_cast<const char *>(schema.data()), schema.size())));
  label.snprintf<"ntg-vultr-{}-{}-{}-{itoa}-{}-{itoa}-{itoa}"_ctv>(
      clusterUUID,
      operationText,
      schemaHash,
      uint8_t(kind),
      role,
      instructionIndex,
      index);

  String clusterHash = {};
  clusterHash.assignItoh(vultrHashRackIdentity(
      std::string_view(reinterpret_cast<const char *>(clusterUUID.data()), clusterUUID.size())));
  hostname.snprintf<"ntg-v-{}-{}-{}-{}-{itoa}-{itoa}"_ctv>(
      clusterHash,
      schemaHash,
      operationText,
      role,
      instructionIndex,
      index);
  return hostname.size() <= 63;
}

static inline bool vultrInferPlanCpuCapability(simdjson::dom::element plan, MachineSchemaCpuCapability& capability, String *error = nullptr)
{
  capability = {};
  if (error)
  {
    error->clear();
  }

  std::string_view cpuVendor = {};
  if (plan["cpu_vendor"].get(cpuVendor) == simdjson::SUCCESS && cpuVendor.size() > 0)
  {
    if (vultrInferArchitectureFromText(cpuVendor, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }

    if (error)
    {
      error->snprintf<"vultr cpu_vendor '{}' unsupported"_ctv>(String(cpuVendor));
    }
    return false;
  }

  std::string_view type = {};
  if (plan["type"].get(type) == simdjson::SUCCESS && type.size() > 0)
  {
    if (vultrInferArchitectureFromText(type, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }
  }

  std::string_view id = {};
  if (plan["id"].get(id) == simdjson::SUCCESS && id.size() > 0)
  {
    if (vultrInferArchitectureFromText(id, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }
  }

  if (error)
  {
    error->assign("vultr plan architecture missing or unsupported"_ctv);
  }
  return false;
}

static inline bool vultrInferPlanCpuCapability(const String& planID, const String& planType, const String& cpuVendor, MachineSchemaCpuCapability& capability, String *error = nullptr)
{
  capability = {};
  if (error)
  {
    error->clear();
  }

  if (cpuVendor.size() > 0)
  {
    std::string_view cpuVendorView(reinterpret_cast<const char *>(cpuVendor.data()), size_t(cpuVendor.size()));
    if (vultrInferArchitectureFromText(cpuVendorView, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }

    if (error)
    {
      error->snprintf<"vultr cpu_vendor '{}' unsupported"_ctv>(cpuVendor);
    }
    return false;
  }

  if (planType.size() > 0)
  {
    std::string_view typeView(reinterpret_cast<const char *>(planType.data()), size_t(planType.size()));
    if (vultrInferArchitectureFromText(typeView, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }
  }

  if (planID.size() > 0)
  {
    std::string_view idView(reinterpret_cast<const char *>(planID.data()), size_t(planID.size()));
    if (vultrInferArchitectureFromText(idView, capability.architecture))
    {
      capability.provenance = MachineSchemaCpuCapabilityProvenance::unavailable;
      return true;
    }
  }

  if (error)
  {
    error->assign("vultr plan architecture missing or unsupported"_ctv);
  }
  return false;
}

static inline bool vultrParseAssignedIPv4(std::string_view value, uint32_t& out)
{
  out = 0;
  if (inet_pton(AF_INET, String(value).c_str(), &out) != 1)
  {
    return false;
  }

  return out != 0;
}

static inline bool vultrParseAssignedIPv4(const String& value, uint32_t& out)
{
  out = 0;
  String text = value;
  return inet_pton(AF_INET, text.c_str(), &out) == 1 && out != 0;
}

static inline bool vultrExtractPublicIPv6(simdjson::dom::element dev, String& publicAddress)
{
  publicAddress.clear();

  std::string_view mainIP = {};
  if (!dev["v6_main_ip"].get(mainIP) && mainIP.size() > 0)
  {
    struct in6_addr parsed = {};
    String address = {};
    address.assign(mainIP);
    if (inet_pton(AF_INET6, address.c_str(), &parsed) == 1)
    {
      publicAddress = address;
      return true;
    }
  }

  return false;
}

static inline bool vultrExtractInternalIPv4(simdjson::dom::element dev, String& privateAddress)
{
  privateAddress.clear();

  std::string_view internalIP = {};
  if (!dev["internal_ip"].get(internalIP) && internalIP.size() > 0)
  {
    uint32_t parsed = 0;
    if (vultrParseAssignedIPv4(internalIP, parsed))
    {
      privateAddress.assign(internalIP);
      return true;
    }
  }

  return false;
}

static inline void vultrAppendPublicMachinePeerAddresses(
    const String& public6Address, const String& public4Address,
    bool hasPrivateAddress, Vector<ClusterMachinePeerAddress>& peerAddresses)
{
  if (public6Address.size() > 0)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(
        peerAddresses, ClusterMachinePeerAddress {public6Address, 0, {}});
  }
  if (hasPrivateAddress == false && public4Address.size() > 0)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(
        peerAddresses, ClusterMachinePeerAddress {public4Address, 0, {}});
  }
}

static inline void vultrPreferPrivateMachinePeerAddress(
    const String& privateAddress, Vector<ClusterMachinePeerAddress>& peerAddresses)
{
  if (privateAddress.size() == 0)
  {
    return;
  }

  Vector<ClusterMachinePeerAddress> preferred = {};
  prodigyAppendUniqueClusterMachinePeerAddress(
      preferred, ClusterMachinePeerAddress {privateAddress, 0, {}});
  for (const ClusterMachinePeerAddress& peerAddress : peerAddresses)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(preferred, peerAddress);
  }
  peerAddresses = std::move(preferred);
}

static inline bool vultrExtractAttachedVPCIPv4(simdjson::dom::element doc, String& privateAddress)
{
  privateAddress.clear();

  simdjson::dom::array vpcs = {};
  if (doc["vpcs"].get(vpcs) != simdjson::SUCCESS)
  {
    return false;
  }

  for (auto vpc : vpcs)
  {
    std::string_view ipAddress = {};
    if (!vpc["ip_address"].get(ipAddress) && ipAddress.size() > 0)
    {
      uint32_t parsed = 0;
      if (vultrParseAssignedIPv4(ipAddress, parsed))
      {
        privateAddress.assign(ipAddress);
        return true;
      }
    }
  }

  return false;
}

static inline void vultrAppendManagedVPCCreateFields(MachineConfig::MachineKind kind, const String& vpcID, String& body)
{
  if (vpcID.size() == 0)
  {
    return;
  }

  if (kind == MachineConfig::MachineKind::vm)
  {
    // Vultr instances require enable_vpc plus attach_vpc at create time; an
    // unknown field is ignored, which silently leaves the VM without a
    // private address and strands bootstrap.
    body.append(",\"enable_vpc\":true,\"attach_vpc\":["_ctv);
    prodigyAppendEscapedJSONStringLiteral(body, vpcID);
    body.append("]"_ctv);
  }
}

static inline void vultrManagedVPCDescription(const String& region, String& description)
{
  description.snprintf<"prodigy-managed-vpc-{}"_ctv>(region);
}

// Older clusters shared one managed VPC per region.  A provisioner with an
// assigned cluster UUID must never join that legacy VPC: its VPC is an owned
// cluster resource and can consequently be removed without affecting another
// cluster in the same region.
static inline void vultrManagedVPCDescription(const String& region,
                                              const String& clusterUUID,
                                              String& description)
{
  if (clusterUUID.empty())
  {
    vultrManagedVPCDescription(region, description);
    return;
  }
  description.snprintf<"prodigy-managed-vpc-{}-{}"_ctv>(region, clusterUUID);
}

static inline uint32_t vultrManagedVPCPrefixLength(void)
{
  // /20 yields 4096 private IPv4 addresses, which is ample headroom for
  // mixed brain/worker replacement and future VM expansion in one region.
  return 20;
}

static inline void vultrManagedVPCSubnet(const String& region, String& subnet, uint32_t& prefixLength)
{
  uint32_t regionHash = vultrHashRackIdentity(std::string_view(reinterpret_cast<const char *>(region.data()), size_t(region.size())));
  uint32_t secondOctet = (regionHash % 254u) + 1u;
  uint32_t thirdOctet = ((regionHash >> 8) & 0x0fu) * 16u;
  prefixLength = vultrManagedVPCPrefixLength();
  subnet.snprintf<"10.{itoa}.{itoa}.0"_ctv>(secondOctet, thirdOctet);
}

static inline bool vultrMachineKindUsesManagedVPC(MachineConfig::MachineKind kind)
{
  return kind == MachineConfig::MachineKind::vm || kind == MachineConfig::MachineKind::bareMetal;
}

static inline bool vultrExtractVPCSubnetPlan(simdjson::dom::element vpc, String& subnet, uint32_t& prefixLength)
{
  subnet.clear();
  prefixLength = 0;

  std::string_view v4Subnet = {};
  uint64_t mask = 0;
  if (vpc["v4_subnet"].get(v4Subnet) == simdjson::SUCCESS && v4Subnet.size() > 0)
  {
    subnet.assign(v4Subnet);
  }
  if (vpc["v4_subnet_mask"].get(mask) == simdjson::SUCCESS && mask > 0 && mask <= 32)
  {
    prefixLength = uint32_t(mask);
  }

  if (subnet.size() > 0 && prefixLength > 0)
  {
    return true;
  }

  std::string_view ipBlock = {};
  mask = 0;
  if (vpc["ip_block"].get(ipBlock) == simdjson::SUCCESS && ipBlock.size() > 0)
  {
    subnet.assign(ipBlock);
  }
  if (vpc["prefix_length"].get(mask) == simdjson::SUCCESS && mask > 0 && mask <= 32)
  {
    prefixLength = uint32_t(mask);
  }

  return subnet.size() > 0 && prefixLength > 0;
}

static inline bool vultrExtractResourceLabel(simdjson::dom::element dev, String& label)
{
  label.clear();

  std::string_view value = {};
  if (!dev["label"].get(value) && value.size() > 0)
  {
    label.assign(value);
    return true;
  }

  return false;
}

static inline bool vultrBlockMatchesMachineLabel(simdjson::dom::element block, std::string_view machineLabel)
{
  if (machineLabel.size() == 0)
  {
    return false;
  }

  std::string_view attachedLabel = {};
  if (!block["attached_to_instance_label"].get(attachedLabel) && attachedLabel == machineLabel)
  {
    return true;
  }

  std::string_view blockLabel = {};
  if (!block["label"].get(blockLabel) && blockLabel.size() > 0)
  {
    String prefix = {};
    prefix.assign(machineLabel.data(), machineLabel.size());
    prefix.append("-boot"_ctv);
    std::string_view prefixView(reinterpret_cast<const char *>(prefix.data()), size_t(prefix.size()));
    if (blockLabel.size() >= prefixView.size() && blockLabel.substr(0, prefixView.size()) == prefixView)
    {
      return true;
    }
  }

  return false;
}

static inline uint32_t vultrDefaultBlockStorageMB(void)
{
  return 50u * 1024u;
}

static inline uint32_t vultrRequestedBlockStorageMB(const MachineConfig& config)
{
  return config.nStorageMB > 0 ? config.nStorageMB : vultrDefaultBlockStorageMB();
}

static inline bool vultrExtractPaginationNextCursor(simdjson::dom::element doc, String& nextCursor)
{
  nextCursor.clear();

  simdjson::dom::element meta = {};
  if (doc["meta"].get(meta) != simdjson::SUCCESS || meta.is_null())
  {
    return false;
  }

  simdjson::dom::element links = {};
  if (meta["links"].get(links) != simdjson::SUCCESS || links.is_null())
  {
    return false;
  }

  std::string_view next = {};
  if (links["next"].get(next) == simdjson::SUCCESS && next.size() > 0)
  {
    nextCursor.assign(next);
    return true;
  }

  return false;
}

static inline bool vultrAppendURLEncodedQueryValue(String& output, const String& value, String *error = nullptr)
{
  if (error)
  {
    error->clear();
  }

  constexpr char hex[] = "0123456789ABCDEF";
  for (uint8_t byte : value)
  {
    if ((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
        (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' ||
        byte == '_' || byte == '~')
    {
      output.append(byte);
      continue;
    }
    output.append('%');
    output.append(hex[byte >> 4]);
    output.append(hex[byte & 0x0f]);
  }
  return true;
}

static inline bool vultrBuildPlansLookupURL(const String& cursor, String& url, String *error = nullptr)
{
  if (error)
  {
    error->clear();
  }

  url.assign("https://api.vultr.com/v2/plans?per_page=100"_ctv);
  if (cursor.size() == 0)
  {
    return true;
  }

  url.append("&cursor="_ctv);
  return vultrAppendURLEncodedQueryValue(url, cursor, error);
}

static inline bool vultrExtractPlanMetadata(
    simdjson::dom::element doc,
    const String& planID,
    String& storageType,
    String& planType,
    String& cpuVendor,
    bool& found,
    String& nextCursor,
    String *error = nullptr)
{
  storageType.clear();
  planType.clear();
  cpuVendor.clear();
  found = false;
  nextCursor.clear();
  if (error)
  {
    error->clear();
  }

  simdjson::dom::array plans = {};
  if (doc["plans"].get(plans) != simdjson::SUCCESS)
  {
    if (error)
    {
      error->assign("vultr plans response missing plans array"_ctv);
    }
    return false;
  }

  std::string_view wantedPlan(reinterpret_cast<const char *>(planID.data()), size_t(planID.size()));
  for (auto plan : plans)
  {
    std::string_view id = {};
    if (plan["id"].get(id) != simdjson::SUCCESS || id != wantedPlan)
    {
      continue;
    }

    found = true;

    std::string_view extractedStorageType = {};
    if (plan["storage_type"].get(extractedStorageType) == simdjson::SUCCESS && extractedStorageType.size() > 0)
    {
      storageType.assign(extractedStorageType);
    }

    std::string_view extractedType = {};
    if (plan["type"].get(extractedType) == simdjson::SUCCESS && extractedType.size() > 0)
    {
      planType.assign(extractedType);
    }

    std::string_view extractedCpuVendor = {};
    if (plan["cpu_vendor"].get(extractedCpuVendor) == simdjson::SUCCESS && extractedCpuVendor.size() > 0)
    {
      cpuVendor.assign(extractedCpuVendor);
    }

    break;
  }

  (void)vultrExtractPaginationNextCursor(doc, nextCursor);
  return true;
}

static inline NeuronBGPConfigurationRetry vultrBuildCloudComputeBGPConfig(
    uint32_t customerASN,
    const String& md5Password,
    uint32_t bgpID,
    const IPAddress& public6,
    NeuronBGPConfig& config)
{
  config = {};
  if (customerASN != 35'870 || md5Password.empty() ||
      prodigyIPv4IsGlobalUnicast(bgpID) == false)
  {
    return NeuronBGPConfigurationRetry::none;
  }

  if (public6.is6 == false || public6.isNull() ||
      (public6.v6[0] & 0xe0u) != 0x20u)
  {
    return NeuronBGPConfigurationRetry::waitForPublicIPv6;
  }

  config.enabled = true;
  config.ourBGPID = bgpID;
  config.community = 0;
  config.nextHop4.is6 = false;
  config.nextHop4.v4 = bgpID;
  config.nextHop6 = public6;

  // Vultr Cloud Compute requires separate IPv4 and IPv6 sessions to AS64515.
  // The selected primary device's globally routable IPv4 address is the BGP
  // source and NEXT_HOP. A VPC, link-local, or other special-use address is
  // rejected above.
  NeuronBGPPeerConfig peer4 = {};
  peer4.peerASN = 64'515;
  peer4.peerAddress = IPAddress("169.254.169.254", false);
  peer4.sourceAddress = config.nextHop4;
  peer4.md5Password = md5Password;
  peer4.hopLimit = 2;
  config.peers.push_back(std::move(peer4));

  NeuronBGPPeerConfig peer6 = {};
  peer6.peerASN = 64'515;
  peer6.peerAddress = IPAddress("2001:19f0:ffff::1", true);
  peer6.sourceAddress = public6;
  peer6.md5Password = md5Password;
  peer6.hopLimit = 2;
  config.peers.push_back(std::move(peer6));
  return NeuronBGPConfigurationRetry::none;
}

class VultrNeuronIaaS : public NeuronIaaS {
private:

  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
  IPAddress gatewayPrivate4;
  String bgpMD5;
  uint32_t customerASN {0};

  void reportBGPUnhealthy(const char *reason)
  {
    std::fprintf(stderr, "%s\n", reason);
  }

  VultrHttpTransport transport(void) const
  {
    return {providerServices.http,
            providerServices.delay,
            providerServices.operationDeadline,
            runtimeEnvironment.providerCredentialMaterial};
  }

  ProdigyHostTask<bool> fetchBGPAccount(CoroutineStack *coro)
  {
    bgpMD5.clear();
    customerASN = 0;
    VultrHttpTransport client = transport();
    const String url = "https://api.vultr.com/v2/account/bgp"_ctv;
    MultiCurlClient::Result response = co_await client.send(
        coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                             VultrHttpTransport::getTimeout));
    if (VultrHttpTransport::succeeded(response) == false)
    {
      reportBGPUnhealthy("vultr: BGP account transport request failed");
      std::fprintf(stderr, "vultr: BGP account transport status=%u httpStatus=%u\n",
                   unsigned(response.status), unsigned(response.statusCode));
      co_return false;
    }

    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    if (parser.parse(response.body.c_str(), response.body.size()).get(doc))
    {
      reportBGPUnhealthy("vultr: BGP account response parse failed");
      co_return false;
    }
    // The docs example shows {"enabled":true, "asn":20473, "pasword":"..."}
    // Be permissive: accept both "password" and the misspelled "pasword".
    bool enabled = false;
    (void)doc["enabled"].get(enabled);
    uint64_t asnVal = 0;
    (void)doc["asn"].get(asnVal);
    std::string_view pw;
    if (doc["password"].get(pw))
    {
      (void)doc["pasword"].get(pw);
    }
    if (!enabled || pw.size() == 0 || asnVal == 0 || asnVal > UINT32_MAX)
    {
      std::fprintf(stderr, "vultr: BGP account response unusable enabled=%d passwordPresent=%d asnPresent=%d\n",
                   int(enabled), int(pw.size() > 0), int(asnVal > 0 && asnVal <= UINT32_MAX));
      co_return false;
    }
    bgpMD5.assign(pw);
    customerASN = (uint32_t)asnVal;
    std::fprintf(stderr, "vultr: BGP account refresh ready customerASN=%u\n", unsigned(customerASN));
    co_return true;
  }

public:

  void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config) override
  {
    prodigyOwnRuntimeEnvironmentConfig(config, runtimeEnvironment);
  }

  ProdigyHostTask<bool> refreshBGPConfiguration(CoroutineStack *coro) override
  {
    co_return co_await fetchBGPAccount(coro);
  }

  void gatherSelfData(CoroutineStack *coro, uint128_t& uuid, String& metro, bool& isBrain, EthDevice& eth, IPAddress& private4) override
  {
    String deviceName;
    if (prodigyResolvePrimaryNetworkDevice(deviceName))
    {
      eth.setDevice(deviceName);
    }

    // Private IPv4 and default gateway
    private4.is6 = false;
    private4.v4 = eth.getPrivate4();
    gatewayPrivate4.is6 = false;
    gatewayPrivate4.v4 = eth.getPrivate4Gateway(private4.v4);

    // Runtime persistence owns the canonical brain UUID.
    uuid = 0;
    if (runtimeEnvironment.providerScope.size() > 0)
    {
      metro = runtimeEnvironment.providerScope;
    }
    isBrain = false; // Neuron IaaS side does not assert brain role
    if (co_await fetchBGPAccount(coro) == false)
    {
      reportBGPUnhealthy("vultr: /v2/account/bgp disabled or fetch failed");
    }
  }

  NeuronBGPConfigurationRetry gatherBGPConfig(
      NeuronBGPConfig& config, EthDevice& eth, const IPAddress& private4) override
  {
    config = {};

    // Basics' EthDevice currently only consumes IFA_LOCAL from IPv6 netlink
    // records. Linux publishes ordinary IPv6 addresses through IFA_ADDRESS,
    // so resolve this interface from getifaddrs until that dependency is fixed.
    IPAddress public6 = prodigyGetGlobalIPv6Address(eth.name);
    const bool publicIPv6Ready = public6.is6 && public6.isNull() == false &&
                                 (public6.v6[0] & 0xe0u) == 0x20u;
    // The current packet encoder is deliberately two-octet-AS only and its
    // local AS is AS35870. Fail closed rather than silently presenting the
    // account ASN as the provider peer or originating another customer's AS.
    // Resolve the public IPv4 independently from private4. Vultr machines may
    // also carry a VPC address, which is not a valid BGP source or NEXT_HOP.
    const IPAddress public4 = prodigyGetGlobalIPv4Address(eth.name);
    const NeuronBGPConfigurationRetry retry =
        vultrBuildCloudComputeBGPConfig(
            customerASN, bgpMD5, public4.v4, public6, config);
    if (config.enabled == false)
    {
      std::fprintf(stderr, "vultr: Cloud Compute BGP config unavailable customerASNValid=%d passwordPresent=%d bgpIDPresent=%d globalIPv6Present=%d\n",
                   int(customerASN == 35'870), int(bgpMD5.empty() == false), int(public4.v4 != 0),
                   int(publicIPv6Ready));
      return retry;
    }
    std::fprintf(stderr, "vultr: Cloud Compute BGP config ready peers=%u\n", unsigned(config.peers.size()));
    return NeuronBGPConfigurationRetry::none;
  }

};

class VultrBrainIaaS : public BrainIaaS {
private:

  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
  String bootstrapSSHUser;
  String bootstrapSSHPrivateKeyPath;
  String bootstrapSSHPublicKey;
  Vault::SSHKeyPackage bootstrapSSHHostKeyPackage;
  String recoveryExpectedSeedID;
  // Helpers
  static uint128_t hash_uuid(std::string_view s)
  {
    uint128_t u = 0;
    for (char c : s)
    {
      u = (u * 131) + (uint8_t)c;
    }
    return u;
  }

  static int64_t parse_rfc3339_ms(std::string_view v)
  {
    if (v.size() < 20)
    {
      return Time::now<TimeResolution::ms>();
    }
    struct tm tmv {};
    tmv.tm_year = (v[0] - '0') * 1000 + (v[1] - '0') * 100 + (v[2] - '0') * 10 + (v[3] - '0') - 1900;
    tmv.tm_mon = (v[5] - '0') * 10 + (v[6] - '0') - 1;
    tmv.tm_mday = (v[8] - '0') * 10 + (v[9] - '0');
    tmv.tm_hour = (v[11] - '0') * 10 + (v[12] - '0');
    tmv.tm_min = (v[14] - '0') * 10 + (v[15] - '0');
    tmv.tm_sec = (v[17] - '0') * 10 + (v[18] - '0');
    tmv.tm_isdst = 0;
#ifdef _GNU_SOURCE
    time_t secs = timegm(&tmv);
#else
    char *oldtz = getenv("TZ");
    setenv("TZ", "UTC", 1);
    tzset();
    time_t secs = mktime(&tmv);
    if (oldtz)
    {
      setenv("TZ", oldtz, 1);
    }
    else
    {
      unsetenv("TZ");
    }
    tzset();
#endif
    return (int64_t)secs * 1000LL;
  }

  static bool parse_ipv4(std::string_view v, uint32_t& out)
  {
    return inet_pton(AF_INET, String(v).c_str(), &out) == 1;
  }

  static bool parse_ipv4(String v, uint32_t& out)
  {
    return inet_pton(AF_INET, v.c_str(), &out) == 1;
  }

  VultrHttpTransport transport(void) const
  {
    return {providerServices.http,
            providerServices.delay,
            providerServices.operationDeadline,
            runtimeEnvironment.providerCredentialMaterial};
  }

  class PendingMachineProvisioning {
  public:

    String hostname;
    String createdID;
    uint32_t requestedStorageMB = 0;
    bool managedVPCRequestedAtCreate = false;
  };


public:

  void configureRecoveryExpectedSeedID(const String& id) { recoveryExpectedSeedID = id; }

  enum class MachineProvisioningPollPhase : uint8_t {
    waitingForActiveBeforeVPCAttach = 0,
    waitingForVPCPrivateIP = 1,
    waitingForPublicSSHAddress = 2,
    waitingForInstanceAddresses = 3,
    waitingForSSHAccept = 4,
    transportRetry = 5
  };

  class MachineProvisioningPollObservation {
  public:

    MachineProvisioningPollPhase phase = MachineProvisioningPollPhase::waitingForInstanceAddresses;
    bool vpcAttachSubmitted = false;
    String providerStatus = {};

    bool operator==(const MachineProvisioningPollObservation& other) const
    {
      return phase == other.phase && vpcAttachSubmitted == other.vpcAttachSubmitted && providerStatus.equals(other.providerStatus);
    }

    bool operator!=(const MachineProvisioningPollObservation& other) const
    {
      return (*this == other) == false;
    }
  };

  static uint32_t nextMachineProvisioningPollDelayMs(
      const MachineProvisioningPollObservation *previous,
      const MachineProvisioningPollObservation& current)
  {
    if (previous == nullptr || *previous != current)
    {
      return 0;
    }

    return vultrMachineProvisioningUnchangedPollSleepMs;
  }

private:

  ProdigyHostTask<bool> lookupPlanMetadata(CoroutineStack *coro,
                                           const String& planID,
                                           String& storageType,
                                           String& planType,
                                           String& cpuVendor,
                                           String& error)
  {
    storageType.clear();
    planType.clear();
    cpuVendor.clear();
    error.clear();

    if (planID.size() == 0)
    {
      error.assign("vultr plan id missing"_ctv);
      co_return false;
    }

    VultrHttpTransport client = transport();
    String cursor = {};
    for (uint32_t page = 0; page < 16; ++page)
    {
      String url = {};
      if (vultrBuildPlansLookupURL(cursor, url, &error) == false)
      {
        co_return false;
      }

      MultiCurlClient::Result response = co_await client.send(
          coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                               VultrHttpTransport::getTimeout));
      if (VultrHttpTransport::succeeded(response) == false)
      {
        error.snprintf<"vultr plans lookup failed status={itoa} curl={itoa} http={itoa}"_ctv>(
            uint32_t(response.status), uint32_t(response.curlCode), uint32_t(response.statusCode));
        co_return false;
      }

      simdjson::dom::parser parser;
      simdjson::dom::element doc = {};
      String padded = {};
      padded.assign(response.body);
      padded.need(simdjson::SIMDJSON_PADDING);
      if (parser.parse(padded.c_str(), padded.size()).get(doc))
      {
        error.assign("vultr plans response parse failed"_ctv);
        co_return false;
      }

      bool found = false;
      String nextCursor = {};
      if (vultrExtractPlanMetadata(doc, planID, storageType, planType, cpuVendor, found, nextCursor, &error) == false)
      {
        co_return false;
      }

      if (found)
      {
        co_return true;
      }

      if (nextCursor.size() == 0)
      {
        break;
      }

      cursor = std::move(nextCursor);
    }

    error.snprintf<"vultr plan '{}' not found"_ctv>(planID);
    co_return false;
  }

  static const char *resourcePath(MachineConfig::MachineKind kind)
  {
    return (kind == MachineConfig::MachineKind::vm) ? "instances" : "bare-metals";
  }

  static const char *taggableMachineKindName(MachineConfig::MachineKind kind)
  {
    return (kind == MachineConfig::MachineKind::vm) ? "vm" : "bare-metal";
  }

  static const char *resourceObjectKey(MachineConfig::MachineKind kind)
  {
    return (kind == MachineConfig::MachineKind::vm) ? "instance" : "bare_metal";
  }

  static bool extractResourceObject(simdjson::dom::element doc, MachineConfig::MachineKind kind, simdjson::dom::element& resource)
  {
    resource = {};
    if (doc[resourceObjectKey(kind)].get(resource) == simdjson::SUCCESS && resource.is_null() == false)
    {
      return true;
    }

    if (doc.is_null() == false)
    {
      resource = doc;
      return true;
    }

    return false;
  }

  static bool hasTag(simdjson::dom::element dev, const String& wantedTag)
  {
    if (auto tags = dev["tags"]; tags.is_array())
    {
      for (auto tag : tags.get_array())
      {
        String value;
        if (prodigyJSONString(tag, value) == simdjson::SUCCESS && value == wantedTag)
        {
          return true;
        }
      }
    }

    return false;
  }

  // Try to extract private4 + gateway from machine JSON
  bool extract_ipv4_and_gateway(simdjson::dom::element dev, uint32_t& private4, uint32_t& gateway4)
  {
    // Common fields
    String ip;
    String gw;
    if (prodigyJSONString(dev["internal_ip"], ip) == simdjson::SUCCESS &&
        vultrParseAssignedIPv4(ip, private4))
    {
      if (prodigyJSONString(dev["default_gateway"], gw) == simdjson::SUCCESS &&
          vultrParseAssignedIPv4(gw, gateway4))
      {
        return true;
      }
    }

    // Nested interfaces/ip_addresses style seen on some provider payloads
    if (auto ips = dev["ip_addresses"]; ips.is_array())
    {
      for (auto v : ips.get_array())
      {
        uint64_t fam = 0;
        bool isPriv = false;
        String a;
        String g;
        (void)v["address_family"].get(fam);
        (void)v["public"].get(isPriv);
        isPriv = !isPriv;
        if (fam == 4 && isPriv)
        {
          if (prodigyJSONString(v["address"], a) == simdjson::SUCCESS &&
              vultrParseAssignedIPv4(a, private4))
          {
            if (prodigyJSONString(v["gateway"], g) == simdjson::SUCCESS &&
                vultrParseAssignedIPv4(g, gateway4))
            {
              return true;
            }
          }
        }
      }
    }

    // VPC2/Private-Network style attachments with per-interface gateway
    if (auto nics = dev["interfaces"]; nics.is_array())
    {
      for (auto nic : nics.get_array())
      {
        String a;
        String g;
        uint64_t fam = 4;
        (void)nic["address_family"].get(fam);
        if (fam == 4)
        {
          if (prodigyJSONString(nic["ip"], a) == simdjson::SUCCESS &&
              vultrParseAssignedIPv4(a, private4))
          {
            if (prodigyJSONString(nic["gateway"], g) == simdjson::SUCCESS &&
                vultrParseAssignedIPv4(g, gateway4))
            {
              return true;
            }
          }
        }
      }
    }
    return false;
  }

  bool extract_public_ipv4(simdjson::dom::element dev, String& publicAddress, uint32_t& public4)
  {
    publicAddress.clear();
    public4 = 0;

    std::string_view mainIP;
    if (!dev["main_ip"].get(mainIP) && vultrParseAssignedIPv4(mainIP, public4))
    {
      publicAddress.assign(mainIP);
      return true;
    }

    if (!dev["v4_main_ip"].get(mainIP) && vultrParseAssignedIPv4(mainIP, public4))
    {
      publicAddress.assign(mainIP);
      return true;
    }

    if (!dev["public_ip"].get(mainIP) && vultrParseAssignedIPv4(mainIP, public4))
    {
      publicAddress.assign(mainIP);
      return true;
    }

    return false;
  }

  static simdjson::dom::array getMachineArray(simdjson::dom::element doc, MachineConfig::MachineKind kind)
  {
    return vultrGetMachineArray(doc, kind);
  }

  Machine *buildMachineFromVultr(simdjson::dom::element dev, MachineConfig::MachineKind kind)
  {
    Machine *m = new Machine();
    // Vultr currently has no spot/preemptible instance class.  Provider
    // inventory snapshots are merged into the topology-owned Machine and must
    // carry a deterministic lifetime instead of the enum's zero value (spot).
    m->lifetime = MachineLifetime::ondemand;
    std::string_view id;
    (void)dev["id"].get(id);
    m->cloudID.assign(id);
    m->uuid = hash_uuid(id);
    std::string_view created;
    if (!dev["date_created"].get(created))
    {
      m->creationTimeMs = parse_rfc3339_ms(created);
    }

    std::string_view plan;
    if (!dev["plan"].get(plan))
    {
      m->type.assign(plan);
      m->slug.assign(plan);
    }

    uint64_t vcpuCount = 0;
    if (dev["vcpu_count"].get(vcpuCount) == simdjson::SUCCESS && vcpuCount > 0 && vcpuCount <= UINT32_MAX)
    {
      m->totalLogicalCores = uint32_t(vcpuCount);
    }

    uint64_t ramMB = 0;
    if (dev["ram"].get(ramMB) == simdjson::SUCCESS && ramMB > 0 && ramMB <= UINT32_MAX)
    {
      m->totalMemoryMB = uint32_t(ramMB);
    }

    std::string_view region;
    if (!dev["region"].get(region))
    {
      m->region.assign(region);
    }

    // private4 + gatewayPrivate4 (mandatory by contract in this environment)
    uint32_t p4 = 0, g4 = 0;
    extract_ipv4_and_gateway(dev, p4, g4);
    uint32_t public4 = 0;
    extract_public_ipv4(dev, m->publicAddress, public4);
    String public6Address = {};
    (void)vultrExtractPublicIPv6(dev, public6Address);
    if (m->publicAddress.size() > 0)
    {
      m->sshAddress = m->publicAddress;
    }

    String privateAddress = {};
    if (vultrExtractInternalIPv4(dev, privateAddress))
    {
      m->privateAddress = privateAddress;
      vultrPreferPrivateMachinePeerAddress(m->privateAddress, m->peerAddresses);
    }
    else if (public6Address.size() == 0 && p4 == 0 && m->publicAddress.size() > 0)
    {
      m->privateAddress = m->publicAddress;
    }

    vultrAppendPublicMachinePeerAddresses(
        public6Address, m->publicAddress, m->privateAddress.size() > 0,
        m->peerAddresses);

    if (p4 == 0 && public4 != 0)
    {
      p4 = public4;
    }
    m->private4 = p4;
    m->gatewayPrivate4 = g4;

    // isBrain tag
    m->isBrain = hasTag(dev, "brain");

    std::string_view imageID;
    if (!dev["image_id"].get(imageID))
    {
      m->currentImageURI.assign(imageID);
    }
    else if (!dev["os_id"].get(imageID))
    {
      m->currentImageURI.assign(imageID);
    }

    if (bootstrapSSHPrivateKeyPath.size() > 0)
    {
      m->sshUser = bootstrapSSHUser;
      m->sshPrivateKeyPath = bootstrapSSHPrivateKeyPath;
      m->sshHostPublicKeyOpenSSH = bootstrapSSHHostKeyPackage.publicKeyOpenSSH;
    }

    // rack UUID
    m->rackUUID = vultrExtractRackUUID(dev);

    // Configure the Neuron path from the resolved machine peer address.
    prodigyConfigureMachineNeuronEndpoint(*m, thisNeuron);
    return m;
  }

  ProdigyHostTask<bool> fetchMachineDetail(CoroutineStack *coro,
                                           const String& id,
                                           MachineConfig::MachineKind kind,
                                           String& response,
                                           MultiCurlClient::Status *statusOut = nullptr,
                                           long *statusCodeOut = nullptr)
  {
    String url;
    url.snprintf<"https://api.vultr.com/v2/{}/{}"_ctv>(String(resourcePath(kind)), id);
    VultrHttpTransport client = transport();
    MultiCurlClient::Result result = co_await client.send(
        coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                             VultrHttpTransport::getTimeout));
    if (statusOut)
    {
      *statusOut = result.status;
    }
    if (statusCodeOut)
    {
      *statusCodeOut = result.statusCode;
    }
    response = std::move(result.body);
    co_return VultrHttpTransport::succeeded(result);
  }

  ProdigyHostTask<bool> findMachineIDByLabelAcrossInventory(
      CoroutineStack *coro,
      MachineConfig::MachineKind kind,
      const String& label,
      String& createdID,
      uint32_t& matchCount,
      String& error)
  {
    createdID.clear();
    matchCount = 0;
    error.clear();
    String cursor = {};
    std::string_view wantedLabel(
        reinterpret_cast<const char *>(label.data()), size_t(label.size()));
    String candidateID = {};
    for (uint32_t page = 0; page < 10'000; ++page)
    {
      String url = {};
      url.snprintf<"https://api.vultr.com/v2/{}?per_page=200"_ctv>(
          String(resourcePath(kind)));
      if (!cursor.empty())
      {
        url.append("&cursor="_ctv);
        if (!vultrAppendURLEncodedQueryValue(url, cursor, &error)) co_return false;
      }
      VultrHttpTransport client = transport();
      MultiCurlClient::Result response = co_await client.send(
          coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                               VultrHttpTransport::getTimeout));
      if (!VultrHttpTransport::succeeded(response))
      {
        error.snprintf<"vultr provisioning inventory failed http={itoa}"_ctv>(
            uint32_t(response.statusCode));
        co_return false;
      }
      simdjson::dom::parser parser;
      simdjson::dom::element doc = {};
      if (parser.parse(response.body.c_str(), response.body.size()).get(doc))
      {
        error.assign("vultr provisioning inventory parse failed"_ctv);
        co_return false;
      }
      vultrAccumulateMachineIDsByLabel(doc, kind, wantedLabel, candidateID, matchCount);
      if (matchCount > 1)
      {
        error.snprintf<"vultr provisioning identity '{}' matched {itoa} machines"_ctv>(
            label, matchCount);
        co_return false;
      }
      String nextCursor = {};
      (void)vultrExtractPaginationNextCursor(doc, nextCursor);
      if (nextCursor.empty())
      {
        createdID = std::move(candidateID);
        co_return true;
      }
      if (nextCursor.equals(cursor))
      {
        error.assign("vultr provisioning inventory pagination did not advance"_ctv);
        co_return false;
      }
      cursor = std::move(nextCursor);
    }
    error.assign("vultr provisioning inventory pagination limit exceeded"_ctv);
    co_return false;
  }

  ProdigyHostTask<bool> recoverCreatedMachineIDByLabel(CoroutineStack *coro,
                                                       MachineConfig::MachineKind kind,
                                                       const String& label,
                                                       String& createdID,
                                                       String& error)
  {
    createdID.clear();
    error.clear();
    String lastFailure = {};

    for (uint32_t attempt = 0; attempt < vultrCreateRecoveryMaxAttempts; ++attempt)
    {
      uint32_t matchCount = 0;
      String inventoryFailure = {};
      String recoveredID = {};
      if (co_await findMachineIDByLabelAcrossInventory(
              coro, kind, label, recoveredID, matchCount, inventoryFailure))
      {
        if (matchCount == 1)
        {
          createdID = std::move(recoveredID);
          co_return true;
        }
      }
      else
      {
        if (matchCount > 1)
        {
          error = std::move(inventoryFailure);
          co_return false;
        }
        lastFailure = std::move(inventoryFailure);
      }

      if (attempt + 1 == vultrCreateRecoveryMaxAttempts) break;
      VultrHttpTransport client = transport();
      if (co_await client.wait(coro, std::chrono::milliseconds(vultrCreateRecoveryPollSleepMs)) == false)
      {
        error.assign("vultr create recovery interrupted"_ctv);
        co_return false;
      }
    }

    if (lastFailure.empty())
    {
      error.assign("timed out recovering vultr created machine identity"_ctv);
    }
    else
    {
      error = std::move(lastFailure);
    }
    co_return false;
  }

  ProdigyHostTask<bool> ensureManagedMachineVPC(CoroutineStack *coro, const String& provisioningClusterUUIDTagValue,
                                                const String& region,
                                                String& vpcID,
                                                String& error)
  {
    vpcID.clear();
    error.clear();

    if (region.size() == 0)
    {
      error.assign("vultr managed vpc region missing"_ctv);
      co_return false;
    }

    String description = {};
    vultrManagedVPCDescription(region, provisioningClusterUUIDTagValue, description);
    String wantedSubnet = {};
    uint32_t wantedPrefixLength = 0;
    vultrManagedVPCSubnet(region, wantedSubnet, wantedPrefixLength);
    std::string_view wantedRegion(reinterpret_cast<const char *>(region.data()), size_t(region.size()));
    std::string_view wantedDescription(reinterpret_cast<const char *>(description.data()), size_t(description.size()));

    auto extractExistingVPC = [&](const String& response) -> bool {
      simdjson::dom::parser parser;
      simdjson::dom::element doc = {};
      String padded = {};
      padded.assign(response);
      padded.need(simdjson::SIMDJSON_PADDING);
      if (parser.parse(padded.c_str(), padded.size()).get(doc))
      {
        error.assign("vultr vpc list parse failed"_ctv);
        return false;
      }

      simdjson::dom::array vpcs = {};
      if (doc["vpcs"].get(vpcs) != simdjson::SUCCESS)
      {
        error.assign("vultr vpc list missing vpcs array"_ctv);
        return false;
      }

      uint32_t matches = 0;
      for (auto vpc : vpcs)
      {
        std::string_view vpcRegion = {};
        std::string_view vpcDescription = {};
        if (vpc["region"].get(vpcRegion) != simdjson::SUCCESS || vpc["description"].get(vpcDescription) != simdjson::SUCCESS || vpcRegion != wantedRegion || vpcDescription != wantedDescription)
        {
          continue;
        }

        std::string_view id = {};
        if (!vpc["id"].get(id) && id.size() > 0)
        {
          String existingSubnet = {};
          uint32_t existingPrefixLength = 0;
          const bool hasSubnetPlan = vultrExtractVPCSubnetPlan(vpc, existingSubnet, existingPrefixLength);
          if (provisioningClusterUUIDTagValue.empty() == false &&
              (hasSubnetPlan == false || existingSubnet != wantedSubnet || existingPrefixLength != wantedPrefixLength))
          {
            error.snprintf<"vultr managed cluster vpc '{}' in region '{}' does not match its subnet identity"_ctv>(
                description, region);
            return false;
          }
          if (provisioningClusterUUIDTagValue.empty() && hasSubnetPlan && existingPrefixLength > wantedPrefixLength)
          {
            error.snprintf<"vultr managed vpc '{}' in region '{}' is too small: {}/{itoa} requires at least /{itoa}"_ctv>(
                description,
                region,
                existingSubnet,
                existingPrefixLength,
                wantedPrefixLength);
            return false;
          }

          matches += 1;
          vpcID.assign(id);
        }
      }

      if (matches > 1)
      {
        error.snprintf<"vultr managed vpc '{}' in region '{}' is ambiguous"_ctv>(description, region);
        return false;
      }

      return true;
    };

    VultrHttpTransport client = transport();
    const String listURL = "https://api.vultr.com/v2/vpcs?per_page=200"_ctv;
    MultiCurlClient::Result listResult = co_await client.send(
        coro, client.request(MultiCurlClient::Method::get, listURL, nullptr,
                             VultrHttpTransport::getTimeout));
    if (VultrHttpTransport::succeeded(listResult) == false)
    {
      error.assign("vultr vpc list failed"_ctv);
      co_return false;
    }

    if (extractExistingVPC(listResult.body) == false)
    {
      co_return false;
    }

    if (vpcID.size() > 0)
    {
      co_return true;
    }

    String body = {};
    body.append("{\"region\":"_ctv);
    prodigyAppendEscapedJSONStringLiteral(body, region);
    body.append(",\"description\":"_ctv);
    prodigyAppendEscapedJSONStringLiteral(body, description);
    body.append(",\"v4_subnet\":"_ctv);
    prodigyAppendEscapedJSONStringLiteral(body, wantedSubnet);
    body.append(",\"v4_subnet_mask\":"_ctv);
    body.snprintf_add<"{itoa}"_ctv>(wantedPrefixLength);
    body.append("}"_ctv);

    const String createURL = "https://api.vultr.com/v2/vpcs"_ctv;
    MultiCurlClient::Result createResult = co_await client.send(
        coro, client.request(MultiCurlClient::Method::post, createURL, &body));
    if (VultrHttpTransport::succeeded(createResult) == false)
    {
      error.snprintf<"vultr vpc create failed http={itoa} body={}"_ctv>(uint32_t(createResult.statusCode), createResult.body);
      co_return false;
    }

    simdjson::dom::parser parser;
    simdjson::dom::element doc = {};
    if (parser.parse(createResult.body.c_str(), createResult.body.size()).get(doc))
    {
      error.assign("vultr vpc create parse failed"_ctv);
      co_return false;
    }

    simdjson::dom::element vpc = {};
    if (doc["vpc"].get(vpc) != simdjson::SUCCESS || vpc.is_null())
    {
      error.assign("vultr vpc create missing vpc object"_ctv);
      co_return false;
    }

    std::string_view id = {};
    if (!vpc["id"].get(id) && id.size() > 0)
    {
      vpcID.assign(id);
      co_return true;
    }

    error.assign("vultr vpc create missing id"_ctv);
    co_return false;
  }

  ProdigyHostTask<bool> attachMachineToVPC(CoroutineStack *coro,
                                           const String& id,
                                           MachineConfig::MachineKind kind,
                                           const String& vpcID,
                                           String& error)
  {
    error.clear();

    if (id.size() == 0 || vpcID.size() == 0)
    {
      error.assign("vultr machine vpc attach requires machine id and vpc id"_ctv);
      co_return false;
    }

    String body = {};
    body.append("{\"vpc_id\":"_ctv);
    prodigyAppendEscapedJSONStringLiteral(body, vpcID);
    body.append("}"_ctv);

    Vector<String> urls = {};
    String primaryURL = {};
    primaryURL.snprintf<"https://api.vultr.com/v2/{}/{}/vpcs/attach"_ctv>(String(resourcePath(kind)), id);
    urls.push_back(primaryURL);
    if (kind == MachineConfig::MachineKind::bareMetal)
    {
      String fallbackURL = {};
      fallbackURL.snprintf<"https://api.vultr.com/v2/instances/{}/vpcs/attach"_ctv>(id);
      urls.push_back(fallbackURL);
    }

    VultrHttpTransport client = transport();
    MultiCurlClient::Result result = {};
    bool attached = false;
    for (String& url : urls)
    {
      result = co_await client.send(
          coro, client.request(MultiCurlClient::Method::post, url, &body));
      if (VultrHttpTransport::succeeded(result))
      {
        attached = true;
        break;
      }
    }

    if (attached == false)
    {
      error.snprintf<"vultr machine vpc attach failed http={itoa} body={}"_ctv>(uint32_t(result.statusCode), result.body);
      co_return false;
    }

    co_return true;
  }

  ProdigyHostTask<bool> fetchAttachedVPCIPv4(CoroutineStack *coro,
                                             const String& id,
                                             MachineConfig::MachineKind kind,
                                             String& privateAddress,
                                             String& error)
  {
    privateAddress.clear();
    error.clear();

    if (id.size() == 0)
    {
      error.assign("vultr machine vpc lookup requires machine id"_ctv);
      co_return false;
    }

    Vector<String> urls = {};
    String primaryURL = {};
    primaryURL.snprintf<"https://api.vultr.com/v2/{}/{}/vpcs"_ctv>(String(resourcePath(kind)), id);
    urls.push_back(primaryURL);
    if (kind == MachineConfig::MachineKind::bareMetal)
    {
      String fallbackURL = {};
      fallbackURL.snprintf<"https://api.vultr.com/v2/instances/{}/vpcs"_ctv>(id);
      urls.push_back(fallbackURL);
    }

    VultrHttpTransport client = transport();
    MultiCurlClient::Result result = {};
    bool fetched = false;
    for (String& url : urls)
    {
      result = co_await client.send(
          coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                               VultrHttpTransport::getTimeout));
      if (VultrHttpTransport::succeeded(result))
      {
        fetched = true;
        break;
      }
    }

    if (fetched == false)
    {
      error.assign("vultr machine vpc lookup failed"_ctv);
      co_return false;
    }

    simdjson::dom::parser parser;
    simdjson::dom::element doc = {};
    if (parser.parse(result.body.c_str(), result.body.size()).get(doc))
    {
      error.assign("vultr machine vpc lookup parse failed"_ctv);
      co_return false;
    }

    co_return vultrExtractAttachedVPCIPv4(doc, privateAddress);
  }

  ProdigyHostTask<bool> populateMachineAttachedVPCIPv4(CoroutineStack *coro,
                                                       MachineConfig::MachineKind kind,
                                                       Machine& machine)
  {
    if (vultrMachineKindUsesManagedVPC(kind) == false || machine.cloudID.size() == 0)
    {
      co_return false;
    }

    String privateAddress = {};
    String failure = {};
    if (co_await fetchAttachedVPCIPv4(coro, machine.cloudID, kind,
                                      privateAddress, failure) == false ||
        privateAddress.size() == 0)
    {
      co_return false;
    }

    machine.privateAddress = privateAddress;
    vultrPreferPrivateMachinePeerAddress(privateAddress, machine.peerAddresses);
    uint32_t parsedPrivate4 = 0;
    if (parse_ipv4(privateAddress, parsedPrivate4))
    {
      machine.private4 = parsedPrivate4;
    }
    prodigyConfigureMachineNeuronEndpoint(machine, thisNeuron);
    co_return true;
  }

  ProdigyHostTask<bool> waitForMachine(CoroutineStack *coro, BrainIaaSMachineProvisioningProgressReporter& provisioningProgress,
                                      const String& id,
                                      const String& schema,
                                      const String& providerMachineType,
                                      MachineConfig::MachineKind kind,
                                      Machine *& machine,
                                      String& error,
                                      const String *requiredVMVPCID = nullptr,
                                      bool vpcRequestedAtCreate = false)
  {
    VultrHttpTransport client = transport();
    machine = nullptr;
    bool waitingForVPCPrivateAddress = requiredVMVPCID != nullptr && requiredVMVPCID->size() > 0;
    bool vpcAttachSubmitted = vpcRequestedAtCreate;
    int64_t deadlineMs = Time::now<TimeResolution::ms>() + int64_t(vultrMachineProvisioningTimeoutMs);
    String lastStatus = {};
    lastStatus.assign("launch-submitted"_ctv);
    MachineProvisioningPollObservation previousObservation = {};
    bool havePreviousObservation = false;

    auto nextDelayMs = [&](MachineProvisioningPollPhase phase, std::string_view providerStatus) -> uint32_t {
      MachineProvisioningPollObservation current = {};
      current.phase = phase;
      current.vpcAttachSubmitted = vpcAttachSubmitted;
      current.providerStatus.assign(providerStatus);
      uint32_t delayMs = nextMachineProvisioningPollDelayMs(havePreviousObservation ? &previousObservation : nullptr, current);
      previousObservation = std::move(current);
      havePreviousObservation = true;
      return delayMs;
    };

    while (Time::now<TimeResolution::ms>() < deadlineMs)
    {
      String detailResponse;
      if (co_await fetchMachineDetail(coro, id, kind, detailResponse) == false)
      {
        uint32_t delayMs = nextDelayMs(MachineProvisioningPollPhase::transportRetry, {});
        if (delayMs > 0)
        {
          if (co_await client.wait(coro, std::chrono::milliseconds(delayMs)) == false)
          {
            co_return false;
          }
        }
        continue;
      }

      simdjson::dom::parser parser;
      simdjson::dom::element doc;
      if (parser.parse(detailResponse.c_str(), detailResponse.size()).get(doc))
      {
        error.assign("vultr detail parse failed"_ctv);
        co_return false;
      }

      simdjson::dom::element dev = {};
      if (extractResourceObject(doc, kind, dev) == false)
      {
        error.assign("vultr detail response missing resource object"_ctv);
        co_return false;
      }

      bool hasInternalVPCAddress = true;
      std::string_view providerStatus = {};
      (void)dev["status"].get(providerStatus);
      if (waitingForVPCPrivateAddress)
      {
        String internalVPCAddress = {};
        hasInternalVPCAddress = vultrExtractInternalIPv4(dev, internalVPCAddress);
        if (hasInternalVPCAddress == false)
        {
          if (providerStatus == "active" && vpcAttachSubmitted == false)
          {
            if (co_await attachMachineToVPC(coro, id, kind, *requiredVMVPCID, error) == false)
            {
              co_return false;
            }

            vpcAttachSubmitted = true;
          }
        }
      }

      machine = buildMachineFromVultr(dev, kind);
      MachineProvisioningProgress& progress = provisioningProgress.upsert(schema, providerMachineType, id, id);
      if (machine != nullptr)
      {
        prodigyPopulateMachineProvisioningProgressFromMachine(progress, *machine);
      }
      if (waitingForVPCPrivateAddress && hasInternalVPCAddress == false && machine != nullptr)
      {
        hasInternalVPCAddress = co_await populateMachineAttachedVPCIPv4(coro, kind, *machine);
        if (hasInternalVPCAddress)
        {
          prodigyPopulateMachineProvisioningProgressFromMachine(progress, *machine);
        }
      }
      if (waitingForVPCPrivateAddress && hasInternalVPCAddress == false)
      {
        if (vpcAttachSubmitted)
        {
          lastStatus.assign("waiting-for-vpc-private-ip"_ctv);
          progress.status.assign("waiting-for-vpc-private-ip"_ctv);
        }
        else
        {
          lastStatus.assign("waiting-for-active-before-vpc-attach"_ctv);
          progress.status.assign("waiting-for-active-before-vpc-attach"_ctv);
        }
        progress.ready = false;
        delete machine;
        machine = nullptr;
        provisioningProgress.emitMaybe(Time::now<TimeResolution::ms>());
        uint32_t delayMs = nextDelayMs(
            vpcAttachSubmitted ? MachineProvisioningPollPhase::waitingForVPCPrivateIP
                               : MachineProvisioningPollPhase::waitingForActiveBeforeVPCAttach,
            providerStatus);
        if (delayMs > 0)
        {
          if (co_await client.wait(coro, std::chrono::milliseconds(delayMs)) == false)
          {
            co_return false;
          }
        }
        continue;
      }

      if (machine != nullptr && machine->sshAddress.size() == 0)
      {
        lastStatus.assign("waiting-for-public-ssh-address"_ctv);
        progress.status.assign("waiting-for-public-ssh-address"_ctv);
        progress.ready = false;
        delete machine;
        machine = nullptr;
        provisioningProgress.emitMaybe(Time::now<TimeResolution::ms>());
        uint32_t delayMs = nextDelayMs(MachineProvisioningPollPhase::waitingForPublicSSHAddress, providerStatus);
        if (delayMs > 0)
        {
          if (co_await client.wait(coro, std::chrono::milliseconds(delayMs)) == false)
          {
            co_return false;
          }
        }
        continue;
      }

      bool machineAddressesReady = prodigyMachineProvisioningReady(*machine);
      bool machineSSHReady = machineAddressesReady && prodigyMachineProvisioningSSHReady(*machine);
      if (machineSSHReady)
      {
        lastStatus.assign("active"_ctv);
        progress.status.assign("active"_ctv);
        progress.ready = true;
        provisioningProgress.notifyMachineProvisioned(*machine);
        provisioningProgress.emitNow();
        co_return true;
      }

      if (machineAddressesReady == false)
      {
        lastStatus.assign("waiting-for-instance-addresses"_ctv);
        progress.status.assign("waiting-for-instance-addresses"_ctv);
      }
      else
      {
        lastStatus.assign("waiting-for-ssh-accept"_ctv);
        progress.status.assign("waiting-for-ssh-accept"_ctv);
      }
      progress.ready = false;
      delete machine;
      machine = nullptr;
      provisioningProgress.emitMaybe(Time::now<TimeResolution::ms>());
      uint32_t delayMs = nextDelayMs(
          machineAddressesReady ? MachineProvisioningPollPhase::waitingForSSHAccept
                                : MachineProvisioningPollPhase::waitingForInstanceAddresses,
          providerStatus);
      if (delayMs > 0)
      {
        if (co_await client.wait(coro, std::chrono::milliseconds(delayMs)) == false)
        {
          co_return false;
        }
      }
    }

    error.snprintf<"vultr machine provisioning timed out status={}"_ctv>(lastStatus);
    co_return false;
  }

  enum class MachineTagMutation : uint8_t { reconcileCurrent, retireExact };

  ProdigyHostTask<bool> mutateMachineTagsForKind(CoroutineStack *coro,
                                                  const String& cloudID,
                                                  MachineConfig::MachineKind kind,
                                                  const String& clusterUUID,
                                                  MachineTagMutation mutation,
                                                  String& error)
  {
    error.clear();
    String targetTag = {};
    targetTag.snprintf<"prodigy-cluster-{}"_ctv>(clusterUUID);
    if (vultrIsProdigyClusterMembershipTag(std::string_view(reinterpret_cast<const char *>(targetTag.data()), size_t(targetTag.size()))) == false)
    {
      error.assign("vultr cluster membership tag is invalid"_ctv); co_return false;
    }
    String detail = {}; MultiCurlClient::Status detailStatus = {}; long detailHTTP = 0;
    if (co_await fetchMachineDetail(coro, cloudID, kind, detail, &detailStatus, &detailHTTP) == false)
    {
      error.snprintf<"vultr tag detail-get failed kind={} transport={itoa} http={itoa}"_ctv>(String(taggableMachineKindName(kind)), uint32_t(detailStatus), uint32_t(detailHTTP)); co_return false;
    }
    simdjson::dom::parser parser; simdjson::dom::element document = {}, machine = {};
    Vector<String> existing = {}, wanted = {};
    if (parser.parse(detail.c_str(), detail.size()).get(document) || extractResourceObject(document, kind, machine) == false ||
        vultrExtractStringMachineTags(machine, existing) == false)
    {
      error.snprintf<"vultr tag detail-get invalid-response kind={}"_ctv>(String(taggableMachineKindName(kind))); co_return false;
    }
    if (mutation == MachineTagMutation::reconcileCurrent)
    {
      VultrMachineTagReconciliation reconciliation = vultrReconcileMachineTags(existing, targetTag);
      for (const String& tag : reconciliation.retainedTags) wanted.push_back(tag);
      wanted.push_back("prodigy"_ctv); wanted.push_back(targetTag);
    }
    else if (vultrRetireMachineMembershipTag(existing, targetTag, wanted) == false)
    {
      error.assign("vultr retiring cluster membership tag is invalid"_ctv); co_return false;
    }
    if (vultrExactMachineTagsMatch(existing, wanted)) co_return true;
    String body = {}; body.append("{\"tags\":["_ctv);
    for (uint32_t i = 0; i < wanted.size(); ++i) { if (i) body.append(","_ctv); prodigyAppendEscapedJSONStringLiteral(body, wanted[i]); }
    body.append("]}"_ctv);
    String url = {}; url.snprintf<"https://api.vultr.com/v2/{}/{}"_ctv>(String(resourcePath(kind)), cloudID);
    VultrHttpTransport client = transport(); MultiCurlClient::Result patch = co_await client.send(coro, client.request(MultiCurlClient::Method::patch, url, &body));
    if (VultrHttpTransport::succeeded(patch) == false)
    {
      const auto counts = vultrReconcileMachineTags(existing, targetTag);
      error.snprintf<"vultr tag patch failed kind={} transport={itoa} http={itoa} tags={itoa} historicalProdigyClusterTags={itoa}"_ctv>(
          String(taggableMachineKindName(kind)), uint32_t(patch.status), uint32_t(patch.statusCode),
          counts.totalTagCount, counts.historicalProdigyClusterTagCount);
      co_return false;
    }
    String readback = {}; MultiCurlClient::Status readbackStatus = {}; long readbackHTTP = 0;
    if (co_await fetchMachineDetail(coro, cloudID, kind, readback, &readbackStatus, &readbackHTTP) == false)
    {
      error.snprintf<"vultr tag patch readback failed kind={} transport={itoa} http={itoa}"_ctv>(String(taggableMachineKindName(kind)), uint32_t(readbackStatus), uint32_t(readbackHTTP)); co_return false;
    }
    simdjson::dom::parser readbackParser; simdjson::dom::element readbackDocument = {}, readbackMachine = {}; Vector<String> observed = {};
    if (readbackParser.parse(readback.c_str(), readback.size()).get(readbackDocument) || extractResourceObject(readbackDocument, kind, readbackMachine) == false ||
        vultrExtractStringMachineTags(readbackMachine, observed) == false || !vultrExactMachineTagsMatch(observed, wanted))
    {
      error.snprintf<"vultr tag patch readback mismatch kind={} retained={itoa}"_ctv>(String(taggableMachineKindName(kind)), uint32_t(wanted.size())); co_return false;
    }
    co_return true;
  }

  ProdigyHostTask<bool> ensureMachineTagsForKind(CoroutineStack *coro,
                                                 const String& cloudID,
                                                 MachineConfig::MachineKind kind,
                                                 const String& clusterUUID,
                                                 String& error)
  {
    co_return co_await mutateMachineTagsForKind(coro, cloudID, kind, clusterUUID, MachineTagMutation::reconcileCurrent, error);
  }

  ProdigyHostTask<bool> clearMachineMembershipTagForKind(CoroutineStack *coro,
                                                          const String& cloudID,
                                                          MachineConfig::MachineKind kind,
                                                          const String& clusterUUID,
                                                          String& error)
  {
    co_return co_await mutateMachineTagsForKind(coro, cloudID, kind, clusterUUID, MachineTagMutation::retireExact, error);
  }

  bool appendCreateImageFields(const MachineConfig& config, String& body, String& error)
  {
    if (config.vmImageURI.size() == 0)
    {
      error.assign("vultr vmImageURI missing"_ctv);
      return false;
    }

    String key = {};
    key.assign("image_id"_ctv);
    // Own the bytes: a copy of a read-only view stays a view, and the
    // assigns below would silently leave it empty.
    String value = {};
    value.assign(config.vmImageURI);
    if (config.vmImageURI.size() >= 3 && memcmp(config.vmImageURI.data(), "os:", 3) == 0)
    {
      key = "os_id"_ctv;
      value.assign(config.vmImageURI.substr(3, config.vmImageURI.size() - 3, Copy::yes));
    }
    else if (config.vmImageURI.size() >= 6 && memcmp(config.vmImageURI.data(), "image:", 6) == 0)
    {
      value.assign(config.vmImageURI.substr(6, config.vmImageURI.size() - 6, Copy::yes));
    }
    else if (config.vmImageURI.size() >= 9 && memcmp(config.vmImageURI.data(), "snapshot:", 9) == 0)
    {
      key = "snapshot_id"_ctv;
      value.assign(config.vmImageURI.substr(9, config.vmImageURI.size() - 9, Copy::yes));
    }
    else
    {
      bool numeric = true;
      for (uint64_t index = 0; index < config.vmImageURI.size(); ++index)
      {
        if (config.vmImageURI[index] < '0' || config.vmImageURI[index] > '9')
        {
          numeric = false;
          break;
        }
      }

      if (numeric)
      {
        key = "os_id"_ctv;
      }
    }

    body.append(",\""_ctv);
    body.append(key);
    body.append("\":"_ctv);
    if (key.equal("os_id"_ctv))
    {
      body.append(value);
    }
    else
    {
      prodigyAppendEscapedJSONStringLiteral(body, value);
    }

    return true;
  }

  ProdigyHostTask<bool> appendCreateStorageFields(CoroutineStack *coro,
                                                  const String& hostname,
                                                  const MachineConfig& config,
                                                  String& body,
                                                  String& error,
                                                  uint32_t *requestedStorageMB = nullptr)
  {
    error.clear();
    if (requestedStorageMB)
    {
      *requestedStorageMB = 0;
    }

    if (config.kind != MachineConfig::MachineKind::vm || config.providerMachineType.size() == 0)
    {
      co_return true;
    }

    String storageType = {};
    String planType = {};
    String cpuVendor = {};
    if (co_await lookupPlanMetadata(coro, config.providerMachineType,
                                    storageType, planType, cpuVendor, error) == false)
    {
      co_return false;
    }

    if (storageType.equal("block_storage"_ctv))
    {
      uint32_t storageMB = vultrRequestedBlockStorageMB(config);
      uint32_t diskGB = (storageMB + 1023u) / 1024u;
      if (diskGB == 0)
      {
        diskGB = 1;
      }

      if (requestedStorageMB)
      {
        *requestedStorageMB = diskGB * 1024u;
      }

      String blockLabel = {};
      blockLabel.snprintf<"{}-boot"_ctv>(hostname);
      body.append(",\"block_devices\":[{"_ctv);
      body.snprintf_add<"\"disk_size\":{itoa},\"label\":"_ctv>(uint64_t(diskGB));
      prodigyAppendEscapedJSONStringLiteral(body, blockLabel);
      body.append(",\"bootable\":true}]"_ctv);
    }

    co_return true;
  }

  ProdigyHostTask<bool> destroyBootBlocksForMachineLabels(CoroutineStack *coro,
                                                          const Vector<String>& machineLabels,
                                                          String& error)
  {
    error.clear();

    if (machineLabels.empty())
    {
      co_return true;
    }

    auto collectMatchingBlocks = [&](const String& response,
                                     Vector<String>& deletableBlockIDs,
                                     bool& hasAttachedBlocks) -> bool {
      deletableBlockIDs.clear();
      hasAttachedBlocks = false;

      simdjson::dom::parser parser;
      simdjson::dom::element doc = {};
      if (parser.parse(reinterpret_cast<const char *>(response.data()), response.size()).get(doc))
      {
        error.assign("vultr block list parse failed"_ctv);
        return false;
      }

      simdjson::dom::array blocks = {};
      if (doc["blocks"].get(blocks) != simdjson::SUCCESS)
      {
        error.assign("vultr block list missing blocks array"_ctv);
        return false;
      }

      for (auto block : blocks)
      {
        bool matched = false;
        for (const String& machineLabel : machineLabels)
        {
          std::string_view machineLabelView(reinterpret_cast<const char *>(machineLabel.data()), size_t(machineLabel.size()));
          if (vultrBlockMatchesMachineLabel(block, machineLabelView))
          {
            matched = true;
            break;
          }
        }

        if (matched == false)
        {
          continue;
        }

        std::string_view attachedInstance = {};
        if (!block["attached_to_instance"].get(attachedInstance) && attachedInstance.size() > 0)
        {
          hasAttachedBlocks = true;
          continue;
        }

        std::string_view blockID = {};
        if (!block["id"].get(blockID) && blockID.size() > 0)
        {
          deletableBlockIDs.push_back(String(blockID));
        }
      }

      return true;
    };

    VultrHttpTransport client = transport();
    const String blocksURL = "https://api.vultr.com/v2/blocks?per_page=200"_ctv;
    for (uint32_t attempt = 0; attempt < 30; ++attempt)
    {
      MultiCurlClient::Result listResult = co_await client.send(
          coro, client.request(MultiCurlClient::Method::get, blocksURL, nullptr,
                               VultrHttpTransport::getTimeout));
      if (VultrHttpTransport::succeeded(listResult) == false)
      {
        error.assign("vultr block list failed"_ctv);
        co_return false;
      }
      Vector<String> blockIDs = {};
      bool hasAttachedBlocks = false;
      if (collectMatchingBlocks(listResult.body, blockIDs, hasAttachedBlocks) == false)
      {
        co_return false;
      }

      if (hasAttachedBlocks == false && blockIDs.empty())
      {
        co_return true;
      }

      bool deletedAny = false;
      for (const String& blockID : blockIDs)
      {
        String url = {};
        url.snprintf<"https://api.vultr.com/v2/blocks/{}"_ctv>(blockID);
        MultiCurlClient::Result response = co_await client.send(
            coro, client.request(MultiCurlClient::Method::delete_, url));
        if (VultrHttpTransport::succeeded(response) == false)
        {
          error.assign("vultr delete boot block failed"_ctv);
          co_return false;
        }

        deletedAny = true;
      }

      if (deletedAny == false || hasAttachedBlocks)
      {
        if (co_await client.wait(coro, std::chrono::seconds(2)) == false)
        {
          co_return false;
        }
      }
    }

    error.assign("timed out waiting for vultr boot blocks to delete"_ctv);
    co_return false;
  }

public:

  void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config) override
  {
    prodigyOwnRuntimeEnvironmentConfig(config, runtimeEnvironment);
  }

  void configureBootstrapSSHAccess(const String& user, const Vault::SSHKeyPackage& keyPackage, const Vault::SSHKeyPackage& hostKeyPackage, const String& privateKeyPath) override
  {
    prodigyResolveBootstrapSSHUser(user, bootstrapSSHUser);
    bootstrapSSHPrivateKeyPath = privateKeyPath;
    bootstrapSSHPublicKey.clear();
    bootstrapSSHHostKeyPackage.clear();
    if (prodigyBootstrapSSHKeyPackageConfigured(keyPackage))
    {
      bootstrapSSHPublicKey.assign(keyPackage.publicKeyOpenSSH);
    }
    if (prodigyBootstrapSSHKeyPackageConfigured(hostKeyPackage))
    {
      bootstrapSSHHostKeyPackage = hostKeyPackage;
    }
  }

  bool supportsDurableProvisioningRetryIdentity(void) const override
  {
    return true;
  }

  void boot(void) override {}
  uint32_t supportedMachineKindsMask() const override
  {
    return 3u;
  }
  bool supportsAutoProvision() const override
  {
    return true;
  }
  bool supportsIncrementalProvisioningCallbacks() const override
  {
    return true;
  }
  bool bgpEnabledForEnvironment(void) const override
  {
    return true;
  }

  void inferMachineSchemaCpuCapability(CoroutineStack *coro, const MachineConfig& config, MachineSchemaCpuCapability& capability, String& error) override
  {
    capability = {};
    error.clear();

    if (config.providerMachineType.size() == 0)
    {
      error.assign("vultr schema cpu inference requires providerMachineType"_ctv);
      co_return;
    }

    String storageType = {};
    String planType = {};
    String cpuVendor = {};
    if (co_await lookupPlanMetadata(coro, config.providerMachineType,
                                    storageType, planType, cpuVendor, error) == false)
    {
      co_return;
    }

    (void)vultrInferPlanCpuCapability(config.providerMachineType, planType, cpuVendor, capability, &error);
  }

  void spinMachinesForCall(BrainIaaSProvisioningCall& call, CoroutineStack *coro, MachineLifetime lifetime,
                           const MachineConfig& config, uint32_t count, bool isBrain,
                           bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    const String expectedSeedID = recoveryExpectedSeedID;
    String provisioningClusterUUIDTagValue;
    if (call.clusterUUID) provisioningClusterUUIDTagValue.assignItoh(call.clusterUUID);
    auto& provisioningProgress = call.progress;
    if (lifetime == MachineLifetime::owned)
    {
      error.assign("vultr auto provisioning does not support MachineLifetime::owned"_ctv);
      co_return;
    }
    VultrHttpTransport client = transport();
    if (coro == nullptr || client.available() == false)
    {
      error.assign("vultr api key missing"_ctv);
      co_return;
    }
    if (provisioningClusterUUIDTagValue.empty())
    {
      error.assign("vultr provisioning cluster UUID required"_ctv);
      co_return;
    }
    if (call.operationID == 0)
    {
      error.assign("vultr durable provisioning operation ID required"_ctv);
      co_return;
    }

    // Region and plan: assume Brain metro = VULTR region; fallback to configured provider scope if needed
    String region = thisNeuron && thisNeuron->metro.size() ? thisNeuron->metro : runtimeEnvironment.providerScope;
    if (region.size() == 0)
    {
      error.assign("region/metro missing"_ctv);
      co_return;
    }

    const bool bound = call.purchaseBound();
    const String scope = runtimeEnvironment.providerScope;
    if (bound && (scope.empty() || !count))
    {
      error.assign("vultr purchase scope or count missing"_ctv);
      co_return;
    }
    std::vector<ProdigyPurchaseAttempt> attempts;
    if (bound) attempts.reserve(count);

    if (!expectedSeedID.empty())
    {
      if (count != 1 || config.slug.empty())
      { error.assign("vultr recovery requires exactly one named seed"_ctv); co_return; }
      String label = {}, hostname = {}, recovered = {}, lookupFailure = {};
      uint32_t matches = 0;
      if (!vultrBuildProvisioningMachineIdentity(provisioningClusterUUIDTagValue, call.operationID,
              call.instructionIndex, config.slug, config.kind, isBrain, 0, label, hostname) ||
          !co_await findMachineIDByLabelAcrossInventory(coro, config.kind, label, recovered, matches, lookupFailure))
      { error = std::move(lookupFailure); if (error.empty()) error.assign("vultr recovery identity lookup failed"_ctv); co_return; }
      if (!vultrRecoverySeedIdentityMatches(expectedSeedID, matches, recovered))
      { error.assign("vultr recovery seed identity missing or mismatched"_ctv); co_return; }
    }
    String url = {};
    url.snprintf<"https://api.vultr.com/v2/{}"_ctv>(String(resourcePath(config.kind)));
    String managedVPCID = {};
    if (vultrMachineKindUsesManagedVPC(config.kind))
    {
      if (co_await ensureManagedMachineVPC(coro, provisioningClusterUUIDTagValue, region, managedVPCID, error) == false)
      {
        co_return;
      }
    }

    String userData = {};
    if (bootstrapSSHPublicKey.size() > 0)
    {
      prodigyBuildBootstrapSSHUserData(bootstrapSSHUser, bootstrapSSHPublicKey, bootstrapSSHHostKeyPackage, userData);
      String encodedUserData = {};
      Base64::encodePadded(userData.data(), userData.size(), encodedUserData);
      userData = std::move(encodedUserData);
    }

    if (config.slug.size() == 0)
    {
      error.assign("vultr machine schema slug missing"_ctv);
      co_return;
    }

    if (config.providerMachineType.size() == 0)
    {
      error.assign("vultr providerMachineType missing"_ctv);
      co_return;
    }

    class PendingCreateSubmission
    {
    public:

      String hostname;
      String label;
      String body;
      String recoveredID;
      uint32_t requestIndex = UINT32_MAX;
      uint32_t requestedStorageMB = 0;
      bool managedVPCRequestedAtCreate = false;
    };

    if (!expectedSeedID.empty() && count != 1)
    {
      error.assign("vultr recovery requires exactly one seed"_ctv);
      co_return;
    }

    Vector<PendingCreateSubmission> submissions;
    Vector<MultiCurlClient::Request> requests;
    submissions.reserve(count);
    requests.reserve(count);
    for (uint32_t i = 0; i < count; ++i)
    {
      PendingCreateSubmission& submission = submissions.emplace_back();
      if (vultrBuildProvisioningMachineIdentity(
              provisioningClusterUUIDTagValue,
              call.operationID,
              call.instructionIndex,
              config.slug,
              config.kind,
              isBrain,
              i,
              submission.label,
              submission.hostname) == false)
      {
        error.assign("vultr provisioning identity invalid"_ctv);
        co_return;
      }
      String body;
      body.append("{\"region\":"_ctv);
      prodigyAppendEscapedJSONStringLiteral(body, region);
      body.append(",\"plan\":"_ctv);
      prodigyAppendEscapedJSONStringLiteral(body, config.providerMachineType);
      body.append(",\"label\":"_ctv);
      prodigyAppendEscapedJSONStringLiteral(body, submission.label);
      body.append(",\"hostname\":"_ctv);
      prodigyAppendEscapedJSONStringLiteral(body, submission.hostname);
      body.append(",\"enable_ipv6\":true,\"tags\":[\"prodigy\""_ctv);
      if (provisioningClusterUUIDTagValue.size() > 0)
      {
        String clusterTag;
        clusterTag.snprintf<"prodigy-cluster-{}"_ctv>(provisioningClusterUUIDTagValue);
        body.append(","_ctv);
        prodigyAppendEscapedJSONStringLiteral(body, clusterTag);
      }
      String operationTag = {};
      operationTag.snprintf<"prodigy-operation-{itoh}"_ctv>(call.operationID);
      body.append(","_ctv);
      prodigyAppendEscapedJSONStringLiteral(body, operationTag);
      const auto tagsEnd = body.size();
      body.append("]"_ctv);
      if (appendCreateImageFields(config, body, error) == false)
      {
        co_return;
      }

      if (co_await appendCreateStorageFields(coro,
                                             submission.label,
                                             config,
                                             body,
                                             error,
                                             &submission.requestedStorageMB) == false)
      {
        co_return;
      }
      if (managedVPCID.size() > 0)
      {
        vultrAppendManagedVPCCreateFields(config.kind, managedVPCID, body);
        submission.managedVPCRequestedAtCreate = config.kind == MachineConfig::MachineKind::vm;
      }
      if (userData.size() > 0)
      {
        body.append(",\"user_data\":"_ctv);
        prodigyAppendEscapedJSONStringLiteral(body, userData);
      }
      body.append("}"_ctv);
      if (bound)
      {
        auto& attempt = attempts.emplace_back();
        attempt.instruction.region = region;
        if (!vultrBindCreateRequest(scope, config.slug, lifetime, url, i, tagsEnd, body, attempt))
        {
          error.assign("vultr create request identity unavailable"_ctv);
          co_return;
        }
      }
      submission.body = std::move(body);
    }

    for (PendingCreateSubmission& submission : submissions)
    {
      uint32_t labelMatches = 0;
      String inventoryFailure = {};
      if (!co_await findMachineIDByLabelAcrossInventory(
              coro, config.kind, submission.label, submission.recoveredID,
              labelMatches, inventoryFailure))
      {
        error = std::move(inventoryFailure);
        co_return;
      }
      if (!vultrRecoverySeedIdentityMatches(expectedSeedID, labelMatches, submission.recoveredID))
      {
        error.assign("vultr recovery seed identity missing or mismatched"_ctv);
        co_return;
      }
      if (labelMatches == 1)
      {
        if (bound)
        {
          error.assign("vultr existing allocation requires independent confirmation"_ctv);
          co_return;
        }
        continue;
      }

      submission.requestIndex = requests.size();
      requests.push_back(client.request(MultiCurlClient::Method::post,
                                        url,
                                        &submission.body,
                                        VultrHttpTransport::createTimeout));
    }

    Vector<MultiCurlClient::Result> results = {};
    if (requests.empty() == false)
    {
      if (bound)
      {
        if (attempts.size() != count || requests.size() != count ||
            !runtimeEnvironment.providerScope.equals(scope) || !co_await call.preparePurchase(attempts) ||
            !runtimeEnvironment.providerScope.equals(scope))
        {
          error.assign("vultr purchase not confirmed"_ctv);
          co_return;
        }
        for (uint32_t i = 0; i < count; ++i)
          if (!call.takePurchasePermit(i))
          {
            error.assign("vultr purchase authority changed"_ctv);
            co_return;
          }
      }
      results = co_await client.sendBatch(coro, std::move(requests));
    }
    Vector<PendingMachineProvisioning> pendingMachines;
    Vector<Machine *> readyMachines;
    bool preserveForReview = false;
    auto parseCreateResponse = [&](const String& response, String& createdID, String& parseFailure) -> bool {
      simdjson::dom::parser parser;
      simdjson::dom::element doc = {};
      if (parser.parse(reinterpret_cast<const char *>(response.data()), response.size()).get(doc))
      {
        parseFailure.assign("create parse failed"_ctv);
        return false;
      }
      simdjson::dom::element resource = {};
      if (extractResourceObject(doc, config.kind, resource) == false)
      {
        parseFailure.snprintf<"vultr create response missing resource object body={}"_ctv>(response);
        return false;
      }
      String id;
      if (prodigyJSONString(resource["id"], id) != simdjson::SUCCESS || id.empty())
      {
        parseFailure.snprintf<"vultr create response missing id body={}"_ctv>(response);
        return false;
      }
      createdID.assign(id);
      return true;
    };

    for (uint32_t index = 0; index < submissions.size(); ++index)
    {
      PendingCreateSubmission& submission = submissions[index];
      String createdID = submission.recoveredID;
      String createFailure;
      if (createdID.empty())
      {
        MultiCurlClient::Result result = submission.requestIndex < results.size()
                                             ? std::move(results[submission.requestIndex])
                                             : MultiCurlClient::Result {};
        if (VultrHttpTransport::succeeded(result))
        {
          (void)parseCreateResponse(result.body, createdID, createFailure);
        }
        else
        {
          createFailure.snprintf<"vultr create failed http={itoa} body={}"_ctv>(
              uint32_t(result.statusCode), result.body);
        }
      }

      // A mutable label after an uncertain POST is not an accepted ID.
      if (bound && createdID.empty())
      {
        preserveForReview = true;
        if (error.empty()) error.assign("vultr create unconfirmed"_ctv);
        continue;
      }
      if (createdID.empty())
      {
        String recoveryFailure = {};
        if (!co_await recoverCreatedMachineIDByLabel(coro,
                                                     config.kind,
                                                     submission.label,
                                                     createdID,
                                                     recoveryFailure))
        {
          createdID.clear();
          if (!recoveryFailure.empty()) createFailure = std::move(recoveryFailure);
        }
        else
        {
          // Discovery identifies a possible allocation. Keep its identity for
          // reconciliation without treating the failed purchase as confirmed.
          preserveForReview = true;
          if (error.empty()) error.assign("vultr create unconfirmed after identity recovery"_ctv);
        }
      }
      if (createdID.empty())
      {
        if (error.empty())
        {
          error.assign(createFailure.empty() ? "vultr create failed"_ctv : createFailure);
        }
        continue;
      }

      MachineProvisioningProgress& progress = provisioningProgress.upsert(
          config.slug, config.providerMachineType, submission.label, createdID);
      progress.status.assign("launch-submitted"_ctv);
      progress.ready = false;
      provisioningProgress.notifyMachineProvisioningAccepted(createdID);
      provisioningProgress.emitMaybe(Time::now<TimeResolution::ms>());
      PendingMachineProvisioning& pending = pendingMachines.emplace_back();
      pending.hostname = submission.label;
      pending.createdID = std::move(createdID);
      pending.requestedStorageMB = submission.requestedStorageMB;
      pending.managedVPCRequestedAtCreate = submission.managedVPCRequestedAtCreate;
    }

    if (error.empty())
    {
      for (PendingMachineProvisioning& pending : pendingMachines)
      {
        Machine *machine = nullptr;
        if (co_await waitForMachine(coro, provisioningProgress,
                                    pending.createdID,
                                    config.slug,
                                    config.providerMachineType,
                                    config.kind,
                                    machine,
                                    error,
                                    managedVPCID.empty() ? nullptr : &managedVPCID,
                                    pending.managedVPCRequestedAtCreate) == false || !machine)
        {
          if (error.empty())
          {
            error.assign("vultr machine readiness unconfirmed"_ctv);
            preserveForReview = true;
          }
          break;
        }
        if (pending.requestedStorageMB > 0 && machine->totalStorageMB == 0)
        {
          machine->totalStorageMB = pending.requestedStorageMB;
        }
        readyMachines.push_back(machine);
      }
    }

    if (error.empty() == false)
    {
      for (Machine *machine : readyMachines)
      {
        delete machine;
      }
      readyMachines.clear();
      if (preserveForReview || !expectedSeedID.empty()) co_return;

      // Only a unique ID returned by this purchase belongs to its rollback.
      // Exclude inventory matches and aliases before selecting boot blocks too.
      bytell_hash_map<String, uint64_t> claims;
      for (const auto& submission : submissions)
        if (!submission.recoveredID.empty()) ++claims[submission.recoveredID];
      for (const auto& pending : pendingMachines) ++claims[pending.createdID];

      Vector<String> labels;
      for (const PendingMachineProvisioning& pending : pendingMachines)
      {
        if (claims[pending.createdID] != 1) continue;
        labels.push_back(pending.hostname);
        String destroyURL;
        destroyURL.snprintf<"https://api.vultr.com/v2/{}/{}"_ctv>(
            String(resourcePath(config.kind)), pending.createdID);
        (void)(co_await client.send(
            coro, client.request(MultiCurlClient::Method::delete_, destroyURL)));
      }
      if (config.kind == MachineConfig::MachineKind::vm && labels.empty() == false)
      {
        String cleanupFailure;
        (void)(co_await destroyBootBlocksForMachineLabels(coro, labels, cleanupFailure));
      }
      co_return;
    }

    for (Machine *machine : readyMachines)
    {
      newMachines.insert(machine);
    }
    call.settle();
  }

  // Account-wide observations are unresolved until the caller independently
  // matches durable authority. Tags and labels alone never establish ownership.
  void getAccountAllocations(CoroutineStack *coro, std::vector<AccountAllocation>& unresolved, String& failure) override
  {
    listMachines(coro, {}, nullptr, &unresolved, failure);
  }

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    // Legacy synchronous refresh cannot run Vultr I/O. Only the asynchronous
    // account scan may report a complete inventory for budget reconciliation.
    if (!coro)
    {
      failure.clear();
      return;
    }
    listMachines(coro, metro, &machines, nullptr, failure);
  }

private:
  void listMachines(CoroutineStack *coro, String metro, bytell_hash_set<Machine *> *machines,
                    std::vector<AccountAllocation> *unresolved, String& failure)
  {
    failure.assign("vultr machine inventory incomplete"_ctv);
    if (!coro) co_return;
    VultrHttpTransport client = transport();
    if (!client.available()) co_return;
    const auto complete = [](const auto& result) {
      if (!VultrHttpTransport::succeeded(result) || result.statusCode != 200 || result.curlCode != CURLE_OK)
        return false;
      if constexpr (requires { result.bodyTruncated; }) return !result.bodyTruncated;
      return true;
    };
    const auto uniqueObject = [](simdjson::dom::element object) {
      if (!object.is_object()) return false;
      bytell_hash_set<String> keys;
      for (auto field : object.get_object())
        if (!keys.insert(String(field.key)).second) return false;
      return true;
    };

    std::vector<std::unique_ptr<Machine>> staged;
    std::vector<AccountAllocation> allocations;
    bytell_hash_set<String> ids;
    for (MachineConfig::MachineKind kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
    {
      String cursor = {};
      bytell_hash_set<String> cursors;
      uint64_t expected = 0, seen = 0;
      for (uint32_t page = 0; ; ++page)
      {
        if (page >= 10'000) co_return;
        String url = {};
        url.snprintf<"https://api.vultr.com/v2/{}?per_page=200"_ctv>(String(resourcePath(kind)));
        if (!cursor.empty())
        {
          url.append("&cursor="_ctv);
          if (!vultrAppendURLEncodedQueryValue(url, cursor)) co_return;
        }
        MultiCurlClient::Result response = co_await client.send(
            coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                                 VultrHttpTransport::getTimeout));
        if (!complete(response)) co_return;
        simdjson::dom::parser parser;
        simdjson::dom::element doc = {}, meta = {}, links = {};
        uint64_t total = 0;
        std::string_view next;
        if (parser.parse(response.body.c_str(), response.body.size()).get(doc) || !uniqueObject(doc) ||
            doc["meta"].get(meta) || !uniqueObject(meta) || meta["total"].get(total) ||
            meta["links"].get(links) || !uniqueObject(links) || links["next"].get(next)) co_return;
        if (page == 0) expected = total;
        if (total != expected) co_return;

        const bool vm = kind == MachineConfig::MachineKind::vm;
        auto named = doc[vm ? "instances" : "bare_metals"];
        auto alternate = doc["items"];
        const bool namedArray = named.is_array() && alternate.error() == simdjson::NO_SUCH_FIELD;
        const bool itemsArray = alternate.is_array() && named.error() == simdjson::NO_SUCH_FIELD;
        if ((!namedArray && !itemsArray) ||
            doc[vm ? "bare_metals" : "instances"].error() != simdjson::NO_SUCH_FIELD) co_return;
        auto rows = getMachineArray(doc, kind);
        if (rows.size() > 200 || rows.size() > expected - seen || (!rows.size() && expected)) co_return;
        seen += rows.size();
        if (next.empty() != (seen == expected)) co_return;
        if (!next.empty() && (!vultrExtractPaginationNextCursor(doc, cursor) ||
                              !cursors.insert(cursor).second)) co_return;

        for (auto row : rows)
        {
          std::string_view id, region, plan, label;
          if (!uniqueObject(row) || row["id"].get(id) || id.empty() || !ids.insert(String(id)).second)
            co_return;
          const auto optionalString = [&](const char *key, std::string_view& value) {
            return row[key].error() == simdjson::NO_SUCH_FIELD || row[key].get(value) == simdjson::SUCCESS;
          };
          if (!optionalString("region", region) || !optionalString("plan", plan) ||
              !optionalString("label", label)) co_return;
          bool tagged = false;
          std::string_view clusterTag;
          String requestIdentity;
          if (row["tags"].error() != simdjson::NO_SUCH_FIELD)
          {
            if (!row["tags"].is_array()) co_return;
            for (auto tag : row["tags"].get_array())
            {
              std::string_view value;
              if (tag.get(value)) co_return;
              if (value == "prodigy") tagged = true;
              constexpr std::string_view requestPrefix = "prodigy-request-";
              if (unresolved && value.starts_with(requestPrefix))
              {
                if (!requestIdentity.empty()) co_return;
                requestIdentity.assign(value.substr(requestPrefix.size()));
                if (!prodigyIsSHA256HexDigest(requestIdentity)) co_return;
              }
              if (unresolved && vultrIsProdigyClusterMembershipTag(value))
              {
                if (!clusterTag.empty()) co_return;
                clusterTag = value;
              }
            }
          }
          if (unresolved)
          {
            auto& allocation = allocations.emplace_back();
            allocation.kind = kind;
            allocation.cloudID.assign(id);
            if (!region.empty()) allocation.region.assign(region);
            if (!plan.empty()) allocation.plan.assign(plan);
            if (!label.empty()) allocation.label.assign(label);
            if (!clusterTag.empty()) allocation.clusterTag.assign(clusterTag);
            allocation.prodigyTagged = tagged;
            allocation.requestIdentity = std::move(requestIdentity);
            // Neither the operation tag nor the request tag is a native launch token.
            continue;
          }
          if (!tagged) continue;
          if (region.empty() || plan.empty()) co_return;
          if (!metro.empty() && !String(region).equals(metro)) continue;
          std::unique_ptr<Machine> machine(buildMachineFromVultr(row, kind));
          if (!machine) co_return;
          (void)(co_await populateMachineAttachedVPCIPv4(coro, kind, *machine));
          if (!prodigyMachineProvisioningReady(*machine))
          {
            String detailResponse;
            if (co_await fetchMachineDetail(coro, machine->cloudID, kind, detailResponse))
            {
              simdjson::dom::parser detailParser;
              simdjson::dom::element detailDoc = {}, detail = {};
              std::string_view detailID, detailRegion, detailPlan;
              if (detailParser.parse(detailResponse.c_str(), detailResponse.size()).get(detailDoc) ||
                  !uniqueObject(detailDoc) || !extractResourceObject(detailDoc, kind, detail) ||
                  !uniqueObject(detail) || detail["id"].get(detailID) || detailID != id ||
                  detail["region"].get(detailRegion) || detailRegion != region ||
                  detail["plan"].get(detailPlan) || detailPlan != plan || !hasTag(detail, "prodigy")) co_return;
              machine.reset(buildMachineFromVultr(detail, kind));
              if (!machine) co_return;
              (void)(co_await populateMachineAttachedVPCIPv4(coro, kind, *machine));
            }
          }
          staged.push_back(std::move(machine));
        }
        if (next.empty()) break;
      }
    }
    if (unresolved)
    {
      *unresolved = std::move(allocations);
    }
    else
    {
      for (auto& machine : staged)
        machines->insert(machine.release());
    }
    failure.clear();
  }

public:
  void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) override
  {
    failure.clear();
    VultrHttpTransport client = transport();
    if (coro == nullptr || client.available() == false)
    {
      selfIsBrain = false;
      co_return;
    }
    selfIsBrain = false;
    for (MachineConfig::MachineKind kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
    {
      String url = {};
      url.snprintf<"https://api.vultr.com/v2/{}?per_page=200"_ctv>(String(resourcePath(kind)));
      MultiCurlClient::Result response = co_await client.send(
          coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                               VultrHttpTransport::getTimeout));
      if (VultrHttpTransport::succeeded(response) == false)
      {
        continue;
      }
      simdjson::dom::parser parser;
      simdjson::dom::element doc;
      if (parser.parse(response.body.c_str(), response.body.size()).get(doc))
      {
        continue;
      }
      auto arr = getMachineArray(doc, kind);
      for (auto v : arr)
      {
        if (hasTag(v, "brain") == false)
        {
          continue;
        }
        Machine *machine = buildMachineFromVultr(v, kind);
        if (machine == nullptr)
        {
          continue;
        }
        (void)(co_await populateMachineAttachedVPCIPv4(coro, kind, *machine));
        if (machine->uuid == selfUUID)
        {
          selfIsBrain = true;
          delete machine;
          continue;
        }

        IPAddress peerAddress = {};
        String peerAddressText = {};
        if (prodigyResolveMachinePeerAddress(*machine, peerAddress, &peerAddressText) == false)
        {
          String detailResponse;
          if (co_await fetchMachineDetail(coro, machine->cloudID, kind, detailResponse))
          {
            simdjson::dom::parser detailParser;
            simdjson::dom::element detailDoc;
            if (!detailParser.parse(detailResponse.c_str(), detailResponse.size()).get(detailDoc))
            {
              simdjson::dom::element detail = {};
              if (extractResourceObject(detailDoc, kind, detail))
              {
                delete machine;
                machine = buildMachineFromVultr(detail, kind);
                if (machine)
                {
                  (void)(co_await populateMachineAttachedVPCIPv4(coro, kind, *machine));
                  (void)prodigyResolveMachinePeerAddress(*machine, peerAddress, &peerAddressText);
                }
              }
            }
          }
        }

        if (machine == nullptr)
        {
          continue;
        }
        BrainView *bv = new BrainView();
        bv->uuid = machine->uuid;
        bv->private4 = machine->private4;
        bv->gatewayPrivate4 = machine->gatewayPrivate4;
        bv->peerAddress = peerAddress;
        bv->peerAddressText = peerAddressText;
        bv->connectTimeoutMs = BrainBase::controlPlaneConnectTimeoutMs();
        bv->nDefaultAttemptsBudget = BrainBase::controlPlaneConnectAttemptsBudget();
        brains.insert(bv);
        delete machine;
      }
    }
  }

  void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    failure.clear();
    if (cloudID.size() == 0)
    {
      failure.assign("vultr machine cloudID required"_ctv);
      co_return;
    }

    VultrHttpTransport client = transport();
    if (coro == nullptr || client.available() == false)
    {
      failure.assign("vultr auth failed"_ctv);
      co_return;
    }
    for (MachineConfig::MachineKind kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
    {
      String detail;
      if (co_await fetchMachineDetail(coro, cloudID, kind, detail) == false)
      {
        continue;
      }
      String url;
      url.snprintf<"https://api.vultr.com/v2/{}/reboot"_ctv>(String(resourcePath(kind)));
      String body;
      if (kind == MachineConfig::MachineKind::bareMetal)
      {
        body.assign("{\"baremetal_ids\":["_ctv);
      }
      else
      {
        body.assign("{\"instance_ids\":["_ctv);
      }
      prodigyAppendEscapedJSONStringLiteral(body, cloudID);
      body.append("]}"_ctv);
      // Use Vultr's batch endpoint even for one machine.  Its explicit JSON
      // body keeps the asynchronous HTTP transport from treating a bodyless
      // POST as an upload whose end-of-stream was never framed.
      MultiCurlClient::Request request =
          client.request(MultiCurlClient::Method::post, url, &body);
      MultiCurlClient::Result result = co_await client.send(coro, std::move(request));
      if (VultrHttpTransport::succeeded(result) == false)
      {
        failure.snprintf<"vultr reboot request failed transport={itoa} http={itoa}"_ctv>(
            uint32_t(result.status), uint32_t(result.statusCode));
      }
      co_return;
    }
    failure.assign("vultr machine not found"_ctv);
  }

  void reportHardwareFailure(uint128_t uuid, const String& report) override
  {
    (void)uuid;
    (void)report;
  }

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) override
  {
    (void)coro;
    (void)decommissionedIDs;
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    failure.clear();
    if (cloudID.size() == 0)
    {
      failure.assign("vultr machine cloudID required"_ctv);
      co_return;
    }
    VultrHttpTransport client = transport();
    if (coro == nullptr || client.available() == false)
    {
      failure.assign("vultr auth failed"_ctv);
      co_return;
    }
    Vector<String> vmLabels = {};
    for (MachineConfig::MachineKind kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
    {
      String detailResponse;
      MultiCurlClient::Status detailStatus = MultiCurlClient::Status::initializationFailure;
      long detailStatusCode = 0;
      if (co_await fetchMachineDetail(coro, cloudID, kind, detailResponse, &detailStatus, &detailStatusCode) == false)
      {
        if (vultrVerifiedResourceNotFound(detailStatus, detailStatusCode))
        {
          continue;
        }
        failure.assign("vultr machine deletion failed"_ctv);
        co_return;
      }
      auto validDetail = [&](const String& body, String *label) {
        simdjson::dom::parser parser; simdjson::dom::element doc = {}, detail = {};
        String id = {};
        if (parser.parse(reinterpret_cast<const char *>(body.data()), body.size()).get(doc) ||
            !extractResourceObject(doc, kind, detail) ||
            prodigyJSONString(detail["id"], id) != simdjson::SUCCESS || id != cloudID) return false;
        if (label) (void)vultrExtractResourceLabel(detail, *label);
        return true;
      };
      String label = {};
      if (!validDetail(detailResponse, kind == MachineConfig::MachineKind::vm ? &label : nullptr))
      {
        failure.assign("vultr machine deletion received invalid machine detail"_ctv);
        co_return;
      }
      if (!label.empty()) vmLabels.push_back(std::move(label));
      String url;
      url.snprintf<"https://api.vultr.com/v2/{}/{}"_ctv>(String(resourcePath(kind)), cloudID);
      MultiCurlClient::Result response = co_await client.send(
          coro, client.request(MultiCurlClient::Method::delete_, url));
      if (!VultrHttpTransport::succeeded(response) &&
          !vultrVerifiedResourceNotFound(response.status, response.statusCode))
      {
        failure.assign("vultr machine deletion failed"_ctv);
        co_return;
      }
      bool verifiedAbsent = false;
      for (uint32_t attempt = 0; attempt < vultrMachineDeleteMaxAttempts; ++attempt)
      {
        detailResponse.clear(); detailStatus = MultiCurlClient::Status::initializationFailure; detailStatusCode = 0;
        if (!(co_await fetchMachineDetail(coro, cloudID, kind, detailResponse, &detailStatus, &detailStatusCode)))
        {
          if (vultrVerifiedResourceNotFound(detailStatus, detailStatusCode)) { verifiedAbsent = true; break; }
          failure.assign("vultr machine deletion verification failed"_ctv);
          co_return;
        }
        if (!validDetail(detailResponse, nullptr)) {
          failure.assign("vultr machine deletion received invalid machine detail"_ctv);
          co_return;
        }
        if (attempt + 1 < vultrMachineDeleteMaxAttempts &&
            !(co_await client.wait(coro, std::chrono::milliseconds(vultrMachineDeleteRetryMs)))) {
          failure.assign("vultr machine deletion verification interrupted"_ctv);
          co_return;
        }
      }
      if (!verifiedAbsent) {
        failure.assign("timed out waiting for vultr machine deletion"_ctv);
        co_return;
      }
      if (!vmLabels.empty()) {
        if (!(co_await destroyBootBlocksForMachineLabels(coro, vmLabels, failure))) co_return;
        vmLabels.clear();
      }
    }
    co_return;
  }

private:

  ProdigyHostTask<bool> collectClusterMachines(CoroutineStack *coro,
                                               MachineConfig::MachineKind kind,
                                               const String& clusterTag,
                                               Vector<String>& cloudIDs,
                                               Vector<String> *labels,
                                               String& error)
  {
    cloudIDs.clear();
    if (labels)
    {
      labels->clear();
    }
    String url;
    url.snprintf<"https://api.vultr.com/v2/{}?per_page=200"_ctv>(String(resourcePath(kind)));
    VultrHttpTransport client = transport();
    MultiCurlClient::Result response = co_await client.send(
        coro, client.request(MultiCurlClient::Method::get, url, nullptr,
                             VultrHttpTransport::getTimeout));
    if (VultrHttpTransport::succeeded(response) == false)
    {
      error.assign("vultr list machines failed"_ctv);
      co_return false;
    }

    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    if (parser.parse(response.body.c_str(), response.body.size()).get(doc))
    {
      error.assign("vultr machine list json parse failed"_ctv);
      co_return false;
    }
    for (auto machine : getMachineArray(doc, kind))
    {
      if (hasTag(machine, "prodigy"_ctv) == false || hasTag(machine, clusterTag) == false)
      {
        continue;
      }
      String cloudID;
      if (prodigyJSONString(machine["id"], cloudID) == simdjson::SUCCESS && cloudID.empty() == false)
      {
        cloudIDs.push_back(cloudID);
      }
      if (labels)
      {
        String label;
        if (vultrExtractResourceLabel(machine, label))
        {
          labels->push_back(std::move(label));
        }
      }
    }
    co_return true;
  }

  ProdigyHostTask<bool> destroyClusterMachinesInline(CoroutineStack *coro,
                                                      const String& clusterUUID,
                                                      uint32_t& destroyed,
                                                      String& error)
  {
    destroyed = 0;
    error.clear();
    if (clusterUUID.empty())
    {
      error.assign("vultr clusterUUID tag value required"_ctv);
      co_return false;
    }

    String clusterTag;
    clusterTag.snprintf<"prodigy-cluster-{}"_ctv>(clusterUUID);
    Vector<String> vmCloudIDs;
    Vector<String> vmLabels;
    Vector<String> bareMetalCloudIDs;
    if (co_await collectClusterMachines(coro, MachineConfig::MachineKind::vm,
                                        clusterTag, vmCloudIDs, &vmLabels, error) == false ||
        co_await collectClusterMachines(coro, MachineConfig::MachineKind::bareMetal,
                                        clusterTag, bareMetalCloudIDs, nullptr, error) == false)
    {
      co_return false;
    }
    if (vmCloudIDs.empty() == false || bareMetalCloudIDs.empty() == false)
    {
      destroyed = uint32_t(vmCloudIDs.size() + bareMetalCloudIDs.size());
      VultrHttpTransport client = transport();
      Vector<MultiCurlClient::Request> deletes;
      for (const auto& group : {
               std::pair {MachineConfig::MachineKind::vm,        &vmCloudIDs       },
               std::pair {MachineConfig::MachineKind::bareMetal, &bareMetalCloudIDs}
      })
      {
        for (const String& cloudID : *group.second)
        {
          String url;
          url.snprintf<"https://api.vultr.com/v2/{}/{}"_ctv>(
              String(resourcePath(group.first)), cloudID);
          deletes.push_back(client.request(MultiCurlClient::Method::delete_, url));
        }
      }
      Vector<MultiCurlClient::Result> deleteResults = co_await client.sendBatch(coro, std::move(deletes));
      if (deleteResults.size() != destroyed)
      {
        error.assign("vultr delete machine submission failed"_ctv);
        co_return false;
      }
      for (const MultiCurlClient::Result& result : deleteResults)
      {
        if (VultrHttpTransport::succeeded(result) == false)
        {
          error.assign("vultr delete machine failed"_ctv);
          co_return false;
        }
      }

      for (uint32_t attempt = 0; attempt < 30; ++attempt)
      {
        if (co_await collectClusterMachines(coro, MachineConfig::MachineKind::vm,
                                            clusterTag, vmCloudIDs, nullptr, error) == false ||
            co_await collectClusterMachines(coro, MachineConfig::MachineKind::bareMetal,
                                            clusterTag, bareMetalCloudIDs, nullptr, error) == false)
        {
          co_return false;
        }
        if (vmCloudIDs.empty() && bareMetalCloudIDs.empty())
        {
          break;
        }
        if (co_await client.wait(coro, std::chrono::seconds(2)) == false)
        {
          co_return false;
        }
      }
      if (vmCloudIDs.empty() == false || bareMetalCloudIDs.empty() == false)
      {
        error.assign("timed out waiting for vultr cluster machines to terminate"_ctv);
        co_return false;
      }
    }

    if (vmLabels.empty() == false &&
        co_await destroyBootBlocksForMachineLabels(coro, vmLabels, error) == false)
    {
      co_return false;
    }

    // A configured provisioning UUID creates a VPC that is owned by exactly
    // this cluster.  Legacy region-global VPCs intentionally have no cleanup
    // path here because their users cannot be proven from this cluster.
    if (runtimeEnvironment.providerScope.size() == 0)
    {
      error.assign("vultr managed vpc cleanup requires provider region"_ctv);
      co_return false;
    }
    String description = {};
    vultrManagedVPCDescription(runtimeEnvironment.providerScope, clusterUUID, description);
    String wantedSubnet = {};
    uint32_t wantedPrefixLength = 0;
    vultrManagedVPCSubnet(runtimeEnvironment.providerScope, wantedSubnet, wantedPrefixLength);
    String targetVPCID = {};
    {
      VultrHttpTransport client = transport();
      uint32_t matches = 0;
      String cursor = {};
      Vector<String> scannedCursors = {};
      bool inventoryComplete = false;
      for (uint32_t page = 0; page < 10'000; ++page)
      {
        String listURL;
        listURL.assign("https://api.vultr.com/v2/vpcs?per_page=200"_ctv);
        if (cursor.empty() == false)
        {
          listURL.append("&cursor="_ctv);
          if (vultrAppendURLEncodedQueryValue(listURL, cursor, &error) == false)
          {
            co_return false;
          }
        }
        MultiCurlClient::Result listResult = co_await client.send(
            coro, client.request(MultiCurlClient::Method::get, listURL, nullptr,
                                 VultrHttpTransport::getTimeout));
        if (VultrHttpTransport::succeeded(listResult) == false)
        {
          error.assign("vultr managed vpc cleanup list failed"_ctv);
          co_return false;
        }
        simdjson::dom::parser parser;
        simdjson::dom::element doc = {};
        if (parser.parse(listResult.body.c_str(), listResult.body.size()).get(doc))
        {
          error.assign("vultr managed vpc cleanup list parse failed"_ctv);
          co_return false;
        }
        simdjson::dom::array vpcs = {};
        if (doc["vpcs"].get(vpcs) != simdjson::SUCCESS)
        {
          error.assign("vultr managed vpc cleanup list missing vpcs array"_ctv);
          co_return false;
        }
        for (auto vpc : vpcs)
        {
          std::string_view region = {}, candidateDescription = {}, id = {};
          if (vpc["region"].get(region) != simdjson::SUCCESS ||
              vpc["description"].get(candidateDescription) != simdjson::SUCCESS ||
              vpc["id"].get(id) != simdjson::SUCCESS || id.empty() ||
              region != std::string_view(reinterpret_cast<const char *>(runtimeEnvironment.providerScope.data()), size_t(runtimeEnvironment.providerScope.size())) ||
              candidateDescription != std::string_view(reinterpret_cast<const char *>(description.data()), size_t(description.size())))
          {
            continue;
          }
          String subnet = {};
          uint32_t prefixLength = 0;
          if (vultrExtractVPCSubnetPlan(vpc, subnet, prefixLength) == false ||
              subnet != wantedSubnet || prefixLength != wantedPrefixLength)
          {
            error.snprintf<"vultr managed vpc cleanup '{}' does not match its subnet identity"_ctv>(description);
            co_return false;
          }
          targetVPCID.assign(id);
          matches += 1;
        }
        if (matches > 1)
        {
          error.snprintf<"vultr managed vpc cleanup '{}' is ambiguous"_ctv>(description);
          co_return false;
        }
        String nextCursor = {};
        (void)vultrExtractPaginationNextCursor(doc, nextCursor);
        if (nextCursor.empty())
        {
          inventoryComplete = true;
          break;
        }
        for (const String& scannedCursor : scannedCursors)
        {
          if (nextCursor == scannedCursor)
          {
            error.assign("vultr managed vpc cleanup pagination cycle"_ctv);
            co_return false;
          }
        }
        scannedCursors.push_back(cursor);
        if (nextCursor == cursor)
        {
          error.assign("vultr managed vpc cleanup pagination did not advance"_ctv);
          co_return false;
        }
        cursor = std::move(nextCursor);
      }
      if (inventoryComplete == false)
      {
        error.assign("vultr managed vpc cleanup pagination limit exceeded"_ctv);
        co_return false;
      }
      if (matches == 0) co_return true;
      String deleteURL = {};
      deleteURL.snprintf<"https://api.vultr.com/v2/vpcs/{}"_ctv>(targetVPCID);
      MultiCurlClient::Result deleteResult = {};
      for (uint32_t attempt = 0; attempt < vultrManagedVPCDeleteMaxAttempts; ++attempt)
      {
        deleteResult = co_await client.send(
            coro, client.request(MultiCurlClient::Method::delete_, deleteURL));
        if (VultrHttpTransport::succeeded(deleteResult) ||
            vultrVerifiedResourceNotFound(deleteResult.status, deleteResult.statusCode))
        {
          co_return true;
        }
        if (!vultrManagedVPCDeleteBlockedByLingeringAttachment(deleteResult) ||
            attempt + 1 == vultrManagedVPCDeleteMaxAttempts)
        {
          break;
        }
        if (!co_await client.wait(
                coro, std::chrono::milliseconds(vultrManagedVPCDeleteRetryMs)))
        {
          error.assign("vultr managed vpc cleanup attachment retry interrupted"_ctv);
          co_return false;
        }
      }
      error.snprintf<"vultr managed vpc cleanup delete failed http={itoa} body={}"_ctv>(
          uint32_t(deleteResult.statusCode), deleteResult.body);
      co_return false;
    }
    co_return true;
  }

public:

  void destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error) override
  {
    (void)(co_await destroyClusterMachinesInline(coro, clusterUUID, destroyed, error));
    co_return;
  }

  void ensureProdigyMachineTags(CoroutineStack *coro,
                                const String& clusterUUID,
                                const String& cloudID,
                                String& error) override
  {
    error.clear();

    if (cloudID.size() == 0)
    {
      error.assign("vultr machine cloudID required"_ctv);
      co_return;
    }

    if (clusterUUID.size() == 0)
    {
      error.assign("vultr clusterUUID tag value required"_ctv);
      co_return;
    }

    String failures = {};
    for (MachineConfig::MachineKind kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
    {
      String kindFailure = {};
      if (co_await ensureMachineTagsForKind(coro, cloudID, kind, clusterUUID, kindFailure))
      {
        co_return;
      }
      if (failures.size() > 0)
      {
        failures.append("; "_ctv);
      }
      failures.append(kindFailure);
    }

    error.snprintf<"vultr machine tag update failed: {}"_ctv>(failures);
  }

  void clearProdigyMachineTags(CoroutineStack *coro,
                               const String& clusterUUID,
                               const String& cloudID,
                               String& error) override
  {
    error.clear();
    if (cloudID.empty() || clusterUUID.empty())
    {
      error.assign("vultr retiring machine cloudID and clusterUUID required"_ctv);
      co_return;
    }
    // Retirement-side Mothership authorization is explicitly VM-only.  Do
    // not fall through to bare metal or try a second provider resource kind.
    String kindFailure = {};
    if (co_await clearMachineMembershipTagForKind(
            coro, cloudID, MachineConfig::MachineKind::vm, clusterUUID, kindFailure) == false)
    {
      error.snprintf<"vultr machine tag retirement failed: {}"_ctv>(kindFailure);
    }
  }
};
