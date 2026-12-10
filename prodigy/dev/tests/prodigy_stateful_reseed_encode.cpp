#include <charconv>
#include <cstdio>
#include <string_view>

#include <prodigy/containerstore.h>
#include <prodigy/mothership/mothership.stateful.reseed.h>

template <typename T>
static bool parseNumber(std::string_view text, T& value)
{
  const bool hex = text.starts_with("0x");
  if (hex) text.remove_prefix(2);
  const char *end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, value, hex ? 16 : 10);
  return parsed.ec == std::errc{} && parsed.ptr == end;
}

int main(int argc, char **argv)
{
  if (argc != 20 && argc != 21) {
    std::fputs("usage: prodigy_stateful_reseed_encode OUTPUT TARGET_CLUSTER STALE_DEPLOYMENT "
        "STALE_CONTAINER SOURCE_CLUSTER DONOR_DEPLOYMENT DONOR_CONTAINER SHARD SHARD_COUNT "
        "OPERATION REQUEST RETAIN_UNTIL_MS REPLACEMENT_DEPLOYMENT REPLACEMENT_CONTAINER "
        "PLAN_SHA256 0 0 0 SEED_GENERATION [TRUTH_HOLDER_GENERATION]\n"
        "The three zero arguments are the retired cross-cluster route and gateway slots.\n", stderr);
    return 2;
  }
  MothershipStatefulReseedIntent intent;
  auto& stale = intent.stale;
  auto& source = intent.source;
  // The reseed donor is always a member of the same cluster; the retired
  // cross-cluster route and gateway arguments must be zero.
  uint128_t retiredRoute = 0, retiredTargetGateway = 0, retiredSourceGateway = 0;
  if (!parseNumber(argv[2], stale.targetClusterUUID) || !parseNumber(argv[3], stale.targetDeploymentID) ||
      !parseNumber(argv[4], stale.targetContainerUUID) || !parseNumber(argv[5], source.sourceClusterUUID) ||
      !parseNumber(argv[6], source.sourceDeploymentID) || !parseNumber(argv[7], source.sourceContainerUUID) ||
      !parseNumber(argv[8], source.shardGroup) || !parseNumber(argv[9], source.nShardGroups) ||
      !parseNumber(argv[10], source.operationUUID) || !parseNumber(argv[11], source.requestUUID) ||
      !parseNumber(argv[12], source.retainUntilMilliseconds) || !parseNumber(argv[13], intent.replacementDeploymentID) ||
      !parseNumber(argv[14], intent.replacementContainerUUID) || !parseNumber(argv[16], retiredRoute) ||
      !parseNumber(argv[17], retiredTargetGateway) || !parseNumber(argv[18], retiredSourceGateway) ||
      !parseNumber(argv[19], intent.seedGeneration) ||
      retiredRoute != 0 || retiredTargetGateway != 0 || retiredSourceGateway != 0 ||
      source.sourceClusterUUID != stale.targetClusterUUID) return 2;
  source.applicationID = stale.applicationID = uint16_t(stale.targetDeploymentID >> 48);
  if (stale.applicationID == MeshRegistry::Truth::applicationID) {
    if (argc != 21 || !parseNumber(argv[20], source.sourceHolderGeneration) ||
        !source.sourceHolderGeneration) return 2;
    source.protocolVersion = ProdigyStatefulStoreSourceCut::singleHolderVersion;
    source.staleContainerUUID = stale.targetContainerUUID;
    source.storeKind = stale.storeKind = DeploymentIdentityStoreKind::truth;
  } else {
    if (argc != 20) return 2;
    source.storeKind = stale.storeKind = DeploymentIdentityStoreKind::kv;
  }
  stale.shardGroup = source.shardGroup;
  stale.nShardGroups = source.nShardGroups;
  intent.replacementPlanSHA256.assign(argv[15]);

  String bytes, failure;
  if (!BitseryEngine::serialize(bytes, intent) ||
      !ContainerStore::atomicWriteRuntimeFile(String(argv[1]), bytes, &failure)) {
    std::fprintf(stderr, "could not write reseed intent: %s\n", failure.c_str());
    return 1;
  }
  return 0;
}
