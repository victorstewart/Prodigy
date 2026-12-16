#include <networking/includes.h>
#include <services/prodigy.h>
#include <prodigy/types.h>
#include <prodigy/wire.h>
#include <prodigy/sha256.digest.h>
#include <prodigy/container.inplace.update.h>
#include <prodigy/single.holder.wire.h>
#include <prodigy/stateful.shard.groups.h>

// Bound on the serialized stateful-store control envelopes (receipts, proof
// recovery and the source baseline) relayed over control streams.
constexpr inline uint32_t ProdigyStatefulControlEnvelopeMaximumBytes = 16384;

#pragma once

namespace ProdigyIngressValidation {
constexpr static uint32_t maxMetricPairsPerFrame = 1024;
constexpr static uint32_t maxContainerMessagePayloadBytes = 1U << 20;
constexpr static uint32_t applicationIDEnrollmentMaximumBytes = 16U << 20;

template <typename T>
static bool extractFixed(uint8_t *& cursor, uint8_t *terminal, T& value)
{
  static_assert(std::is_trivially_copyable_v<T>);

  constexpr uintptr_t alignmentMask = uintptr_t(alignof(T) - 1);
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if ((terminal - alignedCursor) < ptrdiff_t(sizeof(T)))
  {
    return false;
  }

  memcpy(&value, alignedCursor, sizeof(T));
  cursor = alignedCursor + sizeof(T);
  return true;
}

template <typename LengthType = uint32_t>
static bool consumeVariable(uint8_t *& cursor, uint8_t *terminal)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  cursor = alignedCursor + payloadLength;
  return true;
}

template <typename LengthType = uint32_t>
static bool extractVariableStringView(uint8_t *& cursor, uint8_t *terminal, String& value)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  value.setInvariant(alignedCursor, payloadLength);
  cursor = alignedCursor + payloadLength;
  return true;
}

// Brain -> Neuron carries the recipient container UUID before the frame,
// which names the deployment. Neuron -> container carries the member-facing
// notice, which names none.
static bool validateShardGroups(uint8_t *cursor, uint8_t *terminal, bool relay)
{
  uint128_t recipient = 0;
  String encoded;
  if (relay)
  {
    StatefulShardGroups frame;
    return extractFixed(cursor, terminal, recipient) && recipient &&
        extractVariableStringView(cursor, terminal, encoded) && cursor == terminal &&
        encoded.size() == prodigyStatefulShardGroupsWireBytes &&
        BitseryEngine::deserializeSafe(encoded, frame) && prodigyStatefulShardGroupsValid(frame);
  }
  StatefulShardGroupsNotice notice;
  return extractVariableStringView(cursor, terminal, encoded) && cursor == terminal &&
      encoded.size() == prodigyStatefulShardGroupsNoticeWireBytes &&
      BitseryEngine::deserializeSafe(encoded, notice) && prodigyStatefulShardGroupsNoticeValid(notice);
}

template <typename LengthType = uint32_t>
static bool consumeVariableBounded(uint8_t *& cursor, uint8_t *terminal, uint64_t maxPayloadLength)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  if (payloadLength > maxPayloadLength)
  {
    return false;
  }

  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  cursor = alignedCursor + payloadLength;
  return true;
}

static bool consumeMetricPairs(uint8_t *& cursor, uint8_t *terminal, uint32_t maxPairs = maxMetricPairsPerFrame)
{
  uint32_t nPairs = 0;
  while (cursor < terminal)
  {
    uint64_t metricKey = 0;
    uint64_t metricValue = 0;

    if (nPairs >= maxPairs)
    {
      return false;
    }

    if (extractFixed(cursor, terminal, metricKey) == false)
    {
      return false;
    }

    if (extractFixed(cursor, terminal, metricValue) == false)
    {
      return false;
    }

    nPairs += 1;
  }

  return (cursor == terminal);
}

static bool consumeBytes(uint8_t *& cursor, uint8_t *terminal, uint64_t length)
{
  if (length > uint64_t(terminal - cursor))
  {
    return false;
  }

  cursor += length;
  return true;
}

static bool consumeNeuronPairingControlPayload(uint8_t *& cursor, uint8_t *terminal)
{
  ProdigyWire::NeuronPairingControl control = {};
  bool ok = ProdigyWire::deserializeNeuronPairingControlPayload(cursor, uint64_t(terminal - cursor), control);
  if (ok)
  {
    cursor = terminal;
  }
  return ok;
}

static bool extractMachinePurchasesRequest(uint8_t *cursor, uint8_t *terminal, ListMachinePurchases& request)
{
  String bytes = {};
  return cursor && terminal && cursor <= terminal && extractVariableStringView(cursor, terminal, bytes) &&
         cursor == terminal && bytes.size() == ListMachinePurchases::requestBytes &&
         BitseryEngine::deserializeSafe(bytes, request) && ListMachinePurchases::supportsVersion(request.version) &&
         request.outcome == ListMachinePurchases::query && request.clusterUUID &&
         !request.generation && request.rows.empty();
}

// Bounded by the id list: header, one action byte and at most identityLimit
// IDs of textLimit bytes with their one-byte (or short) length prefixes.
static constexpr uint32_t resolveMachinePurchaseMaximumBytes =
    4 + 16 + 8 + 1 + 4 + ListMachinePurchases::identityLimit * (ListMachinePurchases::textLimit + 2) + 1 + 4;

static bool extractResolveMachinePurchaseRequest(uint8_t *cursor, uint8_t *terminal, ResolveMachinePurchase& request)
{
  String bytes = {};
  return cursor && terminal && cursor <= terminal && extractVariableStringView(cursor, terminal, bytes) &&
         cursor == terminal && bytes.size() <= resolveMachinePurchaseMaximumBytes &&
         BitseryEngine::deserializeSafe(bytes, request) && prodigyResolveMachinePurchaseRequestValid(request);
}

static bool validateMothershipPayload(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (MothershipTopic(rawTopic))
  {
    case MothershipTopic::statefulStoreProofRecovery:
    case MothershipTopic::statefulStoreSourceCut:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case MothershipTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case MothershipTopic::listMachinePurchases:
      {
        ListMachinePurchases request = {};
        return extractMachinePurchasesRequest(cursor, terminal, request);
      }
    case MothershipTopic::resolveMachinePurchase:
      {
        ResolveMachinePurchase request = {};
        return extractResolveMachinePurchaseRequest(cursor, terminal, request);
      }
    case MothershipTopic::configureManagementEndpoint:
      return consumeVariableBounded(cursor, terminal, 512) && cursor == terminal;
    case MothershipTopic::statefulStoreSeedPairingPreflight:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case MothershipTopic::applyStatefulStoreSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case MothershipTopic::configure:
    case MothershipTopic::upsertMachineSchemas:
    case MothershipTopic::deltaMachineBudget:
    case MothershipTopic::deleteMachineSchema:
    case MothershipTopic::measureApplication:
    case MothershipTopic::addMachines:
    case MothershipTopic::reserveApplicationID:
    case MothershipTopic::reserveDeploymentVersionID:
    case MothershipTopic::upsertTlsVaultFactory:
    case MothershipTopic::upsertApiCredentialSet:
    case MothershipTopic::credentialExpiryNotices:
    case MothershipTopic::mintClientTlsIdentity:
    case MothershipTopic::registerRoutableSubnet:
    case MothershipTopic::unregisterRoutableSubnet:
    case MothershipTopic::upsertDNSBinding:
    case MothershipTopic::deleteDNSBinding:
    case MothershipTopic::presentACMEDNS01Challenge:
    case MothershipTopic::cleanupACMEDNS01Challenge:
    case MothershipTopic::importACMELineage:
    case MothershipTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::updateProdigy:
      {
        String first = {};
        if (!extractVariableStringView(cursor, terminal, first)) return false;
        // Preserve the legacy single-bundle shape. A tagged request has an
        // exact trailing layout, which legacy ingress rejects before staging.
        if (!first.equals(String(ProdigyUpdateSelfConcurrencyRequestTag))) return cursor == terminal;
        uint8_t concurrency = 0;
        return extractFixed(cursor, terminal, concurrency) &&
               concurrency >= ProdigyUpdateSelfMinimumConcurrency &&
               concurrency <= ProdigyUpdateSelfMaximumConcurrency &&
               consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::spinApplication:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case MothershipTopic::destroyApplication:
    case MothershipTopic::pullApplicationReport:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case MothershipTopic::cancelDeployment:
    case MothershipTopic::repairLocalBundleRecoveryWitness:
    case MothershipTopic::commitDeploymentPlacementPolicy:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::updateProdigyAdmitted:
      {
        return consumeVariable(cursor, terminal) && consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::pullTaskReport:
      {
        uint64_t deploymentID = 0;
        return extractFixed(cursor, terminal, deploymentID) && cursor == terminal;
      }
    case MothershipTopic::pullDeploymentIdentity:
      {
        uint64_t deploymentID = 0;
        if (!extractFixed(cursor, terminal, deploymentID) || deploymentID == 0) return false;
        if (cursor == terminal) return true;
        uint32_t requestedVersion = 0;
        return extractFixed(cursor, terminal, requestedVersion) && cursor == terminal &&
            (requestedVersion == 6 || requestedVersion == 7);
      }
    // Retired cross-cluster stateless admission and paired source-retirement
    // frames. Their slots stay reserved; every payload is rejected.
    case MothershipTopic::reserved37:
    case MothershipTopic::reserved38:
    case MothershipTopic::reserved39:
    case MothershipTopic::reserved40:
    // Retired named-service reservation.
    case MothershipTopic::reserved12:
    // Retired Mothership tunnel-provider configuration.
    case MothershipTopic::reserved27:
    // Retired materialized stateful recovery and retained stateful re-arm.
    case MothershipTopic::reserved31:
    case MothershipTopic::reserved68:
    // Retired three-site qualification matrix.
    case MothershipTopic::reserved63:
    // Retired cluster-pair enrollment, revocation and epoch rotation.
    case MothershipTopic::reserved41:
    case MothershipTopic::reserved42:
    case MothershipTopic::reserved43:
    case MothershipTopic::reserved44:
    case MothershipTopic::reserved45:
    case MothershipTopic::reserved46:
    // Retired cross-cluster COUSIN service permission and counterparts.
    case MothershipTopic::reserved47:
    case MothershipTopic::reserved48:
    case MothershipTopic::reserved49:
    // Retired COUSIN route authority.
    case MothershipTopic::reserved52:
    case MothershipTopic::reserved53:
    // Retired kv retained handoff.
    case MothershipTopic::reserved54:
    // Retired MASQUE gateway authority, private BGP secret and readiness.
    case MothershipTopic::reserved55:
    case MothershipTopic::reserved56:
    case MothershipTopic::reserved57:
    case MothershipTopic::reserved58:
    case MothershipTopic::reserved59:
    case MothershipTopic::reserved60:
    case MothershipTopic::reserved61:
    // Retired cross-cluster gateway path fault.
    case MothershipTopic::reserved67:
    // Retired global single-writer membership, placement and control.
    case MothershipTopic::reserved70:
    case MothershipTopic::reserved71:
    case MothershipTopic::reserved72:
    // Parked operator push notification directories and providers.
    case MothershipTopic::reserved78:
    case MothershipTopic::reserved79:
    case MothershipTopic::reserved80:
    // Retired qualification final-log dispatch.
    case MothershipTopic::reserved82:
      {
        return false;
      }
    case MothershipTopic::requestTransportCredentialLifecycle:
    case MothershipTopic::pullTransportCredentialLifecycle:
      {
        String encoded;
        return extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 4096 && cursor == terminal;
      }
    case MothershipTopic::pullUpgradeAdmissionReport:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::pullClusterReport:
    case MothershipTopic::pullUpgradeRolloutReport:
    case MothershipTopic::pullRoutableSubnets:
    case MothershipTopic::pullRoutableResourceLeases:
    case MothershipTopic::pullDNSBindings:
    case MothershipTopic::teardownDNSBindings:
      {
        return (cursor == terminal);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateBrainPayload(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (BrainTopic(rawTopic))
  {
    case BrainTopic::replicateMetricsAppend:
      {
        uint64_t deploymentID = 0;
        uint128_t containerUUID = 0;
        int64_t sampleTimeMs = 0;
        uint64_t metricKey = 0;
        uint64_t metricValue = 0;

        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, sampleTimeMs) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, metricKey) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, metricValue) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateContainerHealthy:
    case BrainTopic::replicateContainerRuntimeReady:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateContainerRuntimeState:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateDeployment:
      {
        if ((terminal - args) == ptrdiff_t(sizeof(uint64_t)))
        {
          uint64_t deploymentID = 0;
          if (extractFixed(cursor, terminal, deploymentID) == false)
          {
            return false;
          }
          return (cursor == terminal);
        }

        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    // Retired system-container artifact replication. The slot stays
    // reserved; every payload is rejected.
    case BrainTopic::reserved25:
      {
        return false;
      }
    case BrainTopic::cullDeployment:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::reconcileState:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case BrainTopic::registration:
      {
        uint128_t uuid = 0;
        int64_t boottimens = 0;
        uint64_t version = 0;
        uint128_t existingMasterUUID = 0;

        if (extractFixed(cursor, terminal, uuid) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, boottimens) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, version) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, existingMasterUUID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::advertiseCapabilities:
    case BrainTopic::acknowledgeCapabilities:
      {
        uint64_t capabilities = 0;
        return extractFixed(cursor, terminal, capabilities) && cursor == terminal;
      }
    case BrainTopic::peerAddressCandidates:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::masterMissing:
      {
        if (cursor == terminal)
        {
          return true;
        }

        bool isMissing = false;
        if (extractFixed(cursor, terminal, isMissing) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::enrollApplicationIDs:
      {
        String envelope;
        return extractVariableStringView(cursor, terminal, envelope) && cursor == terminal &&
               !envelope.empty() && envelope.size() <= applicationIDEnrollmentMaximumBytes;
      }
    case BrainTopic::observeAuthorityElection:
      {
        uint8_t response = 0;
        uint64_t nonce = 0, generation = 0;
        String digest;
        if (!extractFixed(cursor, terminal, response) || response > 1 ||
            !extractFixed(cursor, terminal, nonce) || nonce == 0 ||
            !extractFixed(cursor, terminal, generation) ||
            !extractVariableStringView(cursor, terminal, digest) || cursor != terminal) return false;
        return response ? generation != 0 && prodigyIsSHA256HexDigest(digest) :
                          generation == 0 && digest.empty();
      }
    case BrainTopic::peerHeartbeat:
      {
        bool isResponse = false;
        uint64_t heartbeatNonce = 0;
        if (extractFixed(cursor, terminal, isResponse) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, heartbeatNonce) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::updateBundle:
      {
        if (cursor == terminal)
        {
          return true;
        }

        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::transitionToNewBundle:
      {
        if (cursor == terminal)
        {
          return true;
        }

        uint8_t marker = 0;
        if (extractFixed(cursor, terminal, marker) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::relinquishMasterStatus:
      {
        if (cursor == terminal)
        {
          return true;
        }

        uint8_t marker = 0;
        if (extractFixed(cursor, terminal, marker) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        uint128_t designatedMasterUUID = 0;
        if (extractFixed(cursor, terminal, designatedMasterUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::observeUpgradeAdmission:
    case BrainTopic::observeUpgradeAdmissionResponse:
    case BrainTopic::replicateBrainConfig:
    case BrainTopic::replicateClusterTopology:
    case BrainTopic::replicateMasterAuthorityState:
    case BrainTopic::replicateMetricsSnapshot:
    case BrainTopic::replicateApplicationServiceReservation:
    case BrainTopic::replicateTlsVaultFactory:
    case BrainTopic::replicateApiCredentialSet:
    case BrainTopic::replicateDeploymentCancellation:
    case BrainTopic::acknowledgeDeploymentCancellation:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateApplicationIDReservation:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::reconcileMetrics:
    case BrainTopic::reconcileTd:
    case BrainTopic::replicateTdAppend:
      {
        return true;
      }
    default:
      {
        return false;
      }
  }
}

// The Neuron's reply to adjustContainerResources. Version 1: what the cgroup
// and backing hold and whether that is the target. Version 2 (resize
// adoption) adds the Brain's deltaID, the outcome (ProdigyResizeOutcome:
// 0 notDeclared, 1 adopted, 2 rejected, 3 deferred, 4 timedOut, 5 failed) and
// the container's reason (at most 256 bytes).
constexpr inline uint8_t containerResourceObservationResizeAdoptionVersion = 2;
constexpr inline uint8_t containerResourceObservationOutcomeMax = 5;
constexpr inline uint32_t containerResourceObservationReasonMaxBytes = 256;

static bool extractContainerResourceObservation(uint8_t *& cursor, uint8_t *terminal,
    uint128_t& uuid, uint16_t& cores, uint32_t& memoryMB, uint32_t& storageMB, uint8_t& applied,
    uint64_t *deltaID = nullptr, uint8_t *outcome = nullptr, String *reason = nullptr, uint8_t *reasonCode = nullptr)
{
  uint8_t version = 0;
  if (!(extractFixed(cursor, terminal, version) && (version == 1 || version == containerResourceObservationResizeAdoptionVersion) &&
        extractFixed(cursor, terminal, uuid) && uuid != 0 &&
        extractFixed(cursor, terminal, cores) && cores != 0 &&
        extractFixed(cursor, terminal, memoryMB) && memoryMB != 0 &&
        extractFixed(cursor, terminal, storageMB) &&
        extractFixed(cursor, terminal, applied) && applied <= 1)) return false;
  uint64_t id = 0;
  uint8_t result = 0, code = 0;
  String text = {};
  if (version == containerResourceObservationResizeAdoptionVersion &&
      !(extractFixed(cursor, terminal, id) && id != 0 &&
        extractFixed(cursor, terminal, result) && result <= containerResourceObservationOutcomeMax &&
        extractFixed(cursor, terminal, code) && code <= uint8_t(ProdigyWire::ResourceDeltaReasonCode::belowAllocated) &&
        extractVariableStringView(cursor, terminal, text) && text.size() <= containerResourceObservationReasonMaxBytes))
    return false;
  if (cursor != terminal) return false;
  if (deltaID) *deltaID = id;
  if (outcome) *outcome = result;
  if (reason) reason->assign(text);
  if (reasonCode) *reasonCode = code;
  return true;
}

constexpr inline uint8_t solicitWorkerBundleResetReceipt = 3;
constexpr inline uint8_t workerBundleResetResult = 4;
// A retaining reset deliberately keeps the inherited exec carrier alive until
// Brain has replayed its authoritative routes and inventory.  This separate,
// directional round trip is the only way a worker may subsequently discard
// that carrier.
constexpr inline uint8_t retireWorkerBundleResetCarrier = 5;
constexpr inline uint8_t workerBundleResetRetirementResult = 6;
// A master promoted after the issuing master failed re-binds a worker's
// inherited exec carrier to itself before it solicits the carrier receipt.
// Only a Brain running the worker's own post-exec bundle sends it.
constexpr inline uint8_t rebindWorkerBundleResetCarrier = 7;

static bool decodeWorkerBundleBinding(uint8_t *& args, uint8_t *terminal,
    ProdigyWorkerBundleTransitionBinding& binding)
{
  String encoded;
  constexpr uint32_t bindingBytes = 3 * 16 + 2 * (1 + 64) + 2 * 8;
  return extractVariableStringView(args, terminal, encoded) && encoded.size() == bindingBytes &&
      BitseryEngine::deserializeSafe(encoded, binding) && prodigyWorkerBundleTransitionBindingValid(binding);
}

struct WorkerBundleResetReceipt {
  uint8_t marker = 0;
  ProdigyWorkerBundleTransitionBinding binding;
  uint64_t sequence = 0;
  uint8_t applied = 0;
};

static bool decodeWorkerBundleResetReceipt(uint8_t *args, uint8_t *terminal, WorkerBundleResetReceipt& receipt)
{
  receipt = {};
  if (!args || !terminal || args >= terminal ||
      !extractFixed(args, terminal, receipt.marker) ||
      (receipt.marker != solicitWorkerBundleResetReceipt && receipt.marker != workerBundleResetResult &&
       receipt.marker != workerBundleResetRetirementResult) ||
      !decodeWorkerBundleBinding(args, terminal, receipt.binding)) return false;
  if (receipt.marker == solicitWorkerBundleResetReceipt) return args == terminal;
  return extractFixed(args, terminal, receipt.sequence) && receipt.sequence != 0 &&
      extractFixed(args, terminal, receipt.applied) && receipt.applied <= 1 && args == terminal;
}

// A legacy frame ends here. Otherwise the only suffix is one aligned
// fixed argument, outside the spin bootstrap and its length.
static bool decodeLaunchOperationID(uint8_t *cursor, uint8_t *terminal, uint64_t& operationID)
{
  uint64_t id = 0;
  if (cursor != terminal && (!extractFixed(cursor, terminal, id) || !id || cursor != terminal))
    return false;
  operationID = id;
  return true;
}

static bool decodeContainerLaunched(uint8_t *cursor, uint8_t *terminal, ProdigyWire::ContainerLaunched& result)
{
  ProdigyWire::ContainerLaunched decoded;
  if (!cursor || !terminal || cursor > terminal ||
      !extractFixed(cursor, terminal, decoded.containerUUID) || !decoded.containerUUID ||
      !decodeLaunchOperationID(cursor, terminal, decoded.operationID)) return false;
  result = decoded;
  return true;
}

static bool decodeSpinContainer(uint8_t *cursor, uint8_t *terminal, uint128_t& replaceContainerUUID,
                                String& bootstrap, uint64_t& operationID)
{
  uint128_t replacement = 0;
  if (!cursor || !terminal || cursor > terminal ||
      !extractFixed(cursor, terminal, replacement) || !extractVariableStringView(cursor, terminal, bootstrap) ||
      (replacement && cursor != terminal) || !decodeLaunchOperationID(cursor, terminal, operationID))
    return false;
  replaceContainerUUID = replacement;
  return true;
}

static bool validateNeuronPayloadForBrain(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (NeuronTopic(rawTopic))
  {
    // Retired cross-cluster stateful data authority and three-site
    // qualification. The slots stay reserved; every payload is rejected.
    case NeuronTopic::reserved54:
    case NeuronTopic::reserved63:
    case NeuronTopic::reserved64:
    case NeuronTopic::reserved69:
    case NeuronTopic::reserved70:
    case NeuronTopic::reserved72:
    case NeuronTopic::reserved73:
    case NeuronTopic::reserved74:
    case NeuronTopic::reserved75:
    // Retired cluster-pair control credentials and epoch status.
    case NeuronTopic::reserved40:
    case NeuronTopic::reserved41:
    case NeuronTopic::reserved42:
    // Retired COUSIN discovery, session and admission.
    case NeuronTopic::reserved43:
    case NeuronTopic::reserved44:
    case NeuronTopic::reserved45:
    case NeuronTopic::reserved46:
    case NeuronTopic::reserved47:
    case NeuronTopic::reserved48:
    case NeuronTopic::reserved49:
    case NeuronTopic::reserved50:
    case NeuronTopic::reserved51:
    // Retired MASQUE gateway authority snapshot and private BGP secret
    // delivery, revocation and withdrawal.
    case NeuronTopic::reserved55:
    case NeuronTopic::reserved56:
    case NeuronTopic::reserved57:
    case NeuronTopic::reserved58:
    // Retired single-writer mesh receipt.
    case NeuronTopic::reserved59:
    // Retired gateway and private BGP readiness receipts.
    case NeuronTopic::reserved62:
    case NeuronTopic::reserved65:
    // Retired cross-cluster path fault.
    case NeuronTopic::reserved71:
    // Retired global single-writer control.
    case NeuronTopic::reserved76:
    // Retired local topology handoff.
    case NeuronTopic::reserved78:
    // Retired kv retained handoff member control.
    case NeuronTopic::reserved80:
      return false;
    case NeuronTopic::conditionalHandoff:
    case NeuronTopic::statefulStoreSourceCut:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case NeuronTopic::statefulMemberRetired:
      {
        uint128_t recipientUUID = 0;
        return extractFixed(cursor, terminal, recipientUUID) && recipientUUID != 0 &&
            consumeVariableBounded(cursor, terminal, prodigyStatefulMemberRetirementAckBytes) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreReceipt:
    case NeuronTopic::statefulStoreProofRecovery:
    case NeuronTopic::statefulStoreSourceBaseline:
      return consumeVariableBounded(cursor, terminal, ProdigyStatefulControlEnvelopeMaximumBytes) && cursor == terminal;
    case NeuronTopic::registration:
      {
        int64_t bootTimeMs = 0;
        bool haveData = false;

        if (extractFixed(cursor, terminal, bootTimeMs) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, haveData) == false)
        {
          return false;
        }
        // New Neurons attest the installed bundle on registration. Accept the
        // legacy frame without an attestation so mixed-version recovery can
        // still establish control before an upgrade is requested.
        if (cursor == terminal) return true;
        if (!consumeVariable(cursor, terminal)) return false;
        if (cursor == terminal) return true;
        uint8_t projectionVersion = 0;
        if (!extractFixed(cursor, terminal, projectionVersion) || projectionVersion != 1) return false;
        if (cursor == terminal) return true;
        // The next two positional bytes were the retired cluster-pair
        // projection and COUSIN discovery capability versions, and the last
        // byte the retired COUSIN purpose version. They carry no state: a
        // current Neuron writes 0 for each; a Neuron from
        // before the removal still registers during a rolling upgrade with
        // its established values.
        uint8_t retiredPairProjectionVersion = 0;
        if (!extractFixed(cursor, terminal, retiredPairProjectionVersion) || retiredPairProjectionVersion > 3) return false;
        if (cursor == terminal) return true;
        uint8_t retiredCousinDiscoveryVersion = 0;
        if (!extractFixed(cursor, terminal, retiredCousinDiscoveryVersion) || retiredCousinDiscoveryVersion > 1) return false;
        if (cursor == terminal) return true;
        uint8_t lifecycleVersion = 0;
        if (!extractFixed(cursor, terminal, lifecycleVersion) || lifecycleVersion != 1) return false;
        if (cursor == terminal) return true;
        uint8_t retiredCousinPurposeVersion = 0;
        if (!extractFixed(cursor, terminal, retiredCousinPurposeVersion) ||
            (retiredCousinPurposeVersion != 0 && retiredCousinPurposeVersion != 2 && retiredCousinPurposeVersion != 3))
          return false;
        if (cursor == terminal) return true;
        // binaryVersion(8): the Neuron's ProdigyBinaryVersion, then the
        // processInstance{4} it runs as (see Machine::prodigyInstance).
        uint64_t binaryVersion = 0;
        return extractFixed(cursor, terminal, binaryVersion) && binaryVersion != 0 &&
            consumeVariableBounded(cursor, terminal, 64) && cursor == terminal;
      }
    case NeuronTopic::transportCredentialPeersAck:
    case NeuronTopic::transportCredentialLifecycleAck:
      {
        uint128_t nonce = 0;
        uint64_t generation = 0;
        uint8_t accepted = 0;
        return extractFixed(cursor, terminal, nonce) && nonce != 0 &&
            extractFixed(cursor, terminal, generation) && generation != 0 &&
            extractFixed(cursor, terminal, accepted) && accepted <= 1 && cursor == terminal;
      }
    case NeuronTopic::machineHardwareProfile:
    case NeuronTopic::machineHardwareInventoryFailure:
    case NeuronTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::stateUpload:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          if (consumeVariable(cursor, terminal) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::hardwareFailure:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::containerHealthy:
    case NeuronTopic::containerRuntimeReady:
    case NeuronTopic::killContainer:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::containerRecoveryProgress:
      {
        uint128_t containerUUID = 0;
        int64_t lastAdvanceMs = 0;
        ProdigyRecoveryProgress progress = {};
        return ProdigyWire::deserializeRecoveryProgressRelayPayload(args, uint64_t(terminal - args), containerUUID,
                                                                   progress, lastAdvanceMs);
      }
    case NeuronTopic::pairingActivationRefused:
      {
        // containerUUID(16) service(8) advertisement(1)
        uint128_t containerUUID = 0;
        uint64_t service = 0;
        uint8_t advertisement = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            extractFixed(cursor, terminal, service) && prodigyPairingServiceRole(service) != 0 &&
            extractFixed(cursor, terminal, advertisement) && advertisement <= 1 && cursor == terminal;
      }
    case NeuronTopic::containerLaunched:
      {
        ProdigyWire::ContainerLaunched launch;
        return decodeContainerLaunched(cursor, terminal, launch);
      }
    case NeuronTopic::updateContainerInPlace:
      {
        // containerUUID(16) deploymentID(8) result(1) report{4}
        uint128_t containerUUID = 0;
        uint64_t deploymentID = 0;
        uint8_t result = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractFixed(cursor, terminal, deploymentID) && deploymentID != 0 &&
               extractFixed(cursor, terminal, result) && prodigyContainerInPlaceUpdateResultValid(result) &&
               consumeVariableBounded(cursor, terminal, prodigyContainerInPlaceUpdateReportMaximumBytes) &&
               cursor == terminal;
      }
    case NeuronTopic::stopDrainedReplacement:
      {
        uint128_t containerUUID = 0;
        uint64_t deploymentID = 0;
        uint32_t containerID = 0;
        uint64_t successorID = 0;
        uint8_t applied = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractFixed(cursor, terminal, deploymentID) && deploymentID != 0 &&
               extractFixed(cursor, terminal, containerID) && containerID != 0 &&
               extractFixed(cursor, terminal, successorID) && successorID != 0 &&
               extractFixed(cursor, terminal, applied) && applied <= 1 && cursor == terminal;
      }
    case NeuronTopic::openSwitchboardWormholes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::adjustContainerResources:
      {
        uint128_t uuid = 0;
        uint16_t cores = 0;
        uint32_t memoryMB = 0, storageMB = 0;
        uint8_t applied = 0;
        return extractContainerResourceObservation(cursor, terminal, uuid, cores, memoryMB, storageMB, applied);
      }
    case NeuronTopic::containerStatistics:
      {
        uint64_t deploymentID = 0;
        uint128_t containerUUID = 0;
        int64_t sampleTimeMs = 0;

        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, sampleTimeMs) == false)
        {
          return false;
        }
        return consumeMetricPairs(cursor, terminal);
      }
    case NeuronTopic::containerFailed:
      {
        uint128_t containerUUID = 0;
        int64_t approxTimeMs = 0;
        int signal = 0;
        bool restarted = false;

        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, approxTimeMs) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, signal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, restarted) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::taskAttemptTerminal:
      {
        uint64_t deploymentID = 0;
        uint32_t attemptNumber = 0;
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, attemptNumber) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::requestContainerBlob:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::refreshContainerCredentials:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (cursor == terminal)
        {
          return true;
        }

        String serializedAck = {};
        if (extractVariableStringView(cursor, terminal, serializedAck) == false || cursor != terminal)
        {
          return false;
        }

        CredentialApplyAck credentialAck;
        TlsResumptionApplyAck resumptionAck;
        return ProdigyWire::deserializeCredentialApplyAck(serializedAck, credentialAck) ||
               ProdigyWire::deserializeTlsResumptionApplyAck(serializedAck, resumptionAck);
      }
    case NeuronTopic::spotTerminationImminent:
    case NeuronTopic::ping:
    case NeuronTopic::pong:
      {
        return (cursor == terminal);
      }
    case NeuronTopic::updateBundle:
      {
        bool success = false;
        return extractFixed(cursor, terminal, success) &&
               consumeVariable(cursor, terminal) &&
               consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::transitionToNewBundle:
      {
        WorkerBundleResetReceipt receipt;
        return decodeWorkerBundleResetReceipt(cursor, terminal, receipt);
      }
    default:
      {
        return false;
      }
  }
}

constexpr inline uint8_t legacyWorkerBundleTransition = 1;
constexpr inline uint8_t boundWorkerBundleTransition = 2;
// The legacy updateBundle decoder accepts a variable status field on
// success, and the legacy Brain only reads its contents on failure.
constexpr inline auto workerBundleTransitionStageCapabilityV1 = "worker-bundle-transition/1"_ctv;
// Version 2 adds the authenticated post-replay carrier-retirement exchange.
// Keep v1 named for mixed-cohort admission, while fixed workers advertise v2.
constexpr inline auto workerBundleTransitionStageCapability = "worker-bundle-transition/2"_ctv;

// A refusal before quiescence is a negative acknowledgment on the existing
// updateBundle reply, which older Brains already understand as a failure.
constexpr inline char workerBundlePreparationRefusalPrefix[] = "worker refused bundle preparation before quiescence for ";
static inline String workerBundlePreparationRefusal(uint128_t operation)
{
  String status(workerBundlePreparationRefusalPrefix);
  status.append(String::toHex(operation));
  return status;
}

static bool decodeWorkerBundleTransitionPayload(uint8_t *args, uint8_t *terminal,
    ProdigyWorkerBundleTransitionBinding& binding, uint8_t *decodedMarker = nullptr,
    uint64_t *decodedSequence = nullptr)
{
  binding = {};
  if (decodedSequence) *decodedSequence = 0;
  if (!args || !terminal || args >= terminal) return false;
  uint8_t marker = 0;
  if (!extractFixed(args, terminal, marker)) return false;
  if (decodedMarker) *decodedMarker = marker;
  if (marker == legacyWorkerBundleTransition || marker == solicitWorkerBundleResetReceipt) return args == terminal;
  if (marker == boundWorkerBundleTransition || marker == rebindWorkerBundleResetCarrier)
    return decodeWorkerBundleBinding(args, terminal, binding) && args == terminal;
  if (marker == retireWorkerBundleResetCarrier)
  {
    uint64_t sequence = 0;
    if (!decodeWorkerBundleBinding(args, terminal, binding) || !extractFixed(args, terminal, sequence) ||
        sequence == 0 || args != terminal) return false;
    if (decodedSequence) *decodedSequence = sequence;
    return true;
  }
  return false;
}

static bool validateNeuronPayloadForNeuron(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (NeuronTopic(rawTopic))
  {
    case NeuronTopic::statefulStoreSourceBaseline:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, ProdigyStatefulControlEnvelopeMaximumBytes) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreProofRecovery:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreSeedAuthority:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
      }
    case NeuronTopic::statefulShardGroups:
      return validateShardGroups(cursor, terminal, true);
    case NeuronTopic::statefulMemberRetired:
      {
        uint128_t recipientUUID = 0;
        return extractFixed(cursor, terminal, recipientUUID) && recipientUUID != 0 &&
            consumeVariableBounded(cursor, terminal, prodigyStatefulMemberRetirementControlBytes) && cursor == terminal;
      }
    // Retired cross-cluster stateful data authority and three-site
    // qualification. The slots stay reserved; every payload is rejected.
    case NeuronTopic::reserved54:
    case NeuronTopic::reserved63:
    case NeuronTopic::reserved64:
    case NeuronTopic::reserved69:
    case NeuronTopic::reserved70:
    case NeuronTopic::reserved72:
    case NeuronTopic::reserved73:
    case NeuronTopic::reserved74:
    case NeuronTopic::reserved75:
    // Retired cluster-pair control credentials and epoch status.
    case NeuronTopic::reserved40:
    case NeuronTopic::reserved41:
    case NeuronTopic::reserved42:
    // Retired COUSIN discovery, session and admission.
    case NeuronTopic::reserved43:
    case NeuronTopic::reserved44:
    case NeuronTopic::reserved45:
    case NeuronTopic::reserved46:
    case NeuronTopic::reserved47:
    case NeuronTopic::reserved48:
    case NeuronTopic::reserved49:
    case NeuronTopic::reserved50:
    case NeuronTopic::reserved51:
    // Retired MASQUE gateway authority snapshot and private BGP secret
    // delivery, revocation and withdrawal.
    case NeuronTopic::reserved55:
    case NeuronTopic::reserved56:
    case NeuronTopic::reserved57:
    case NeuronTopic::reserved58:
    // Retired single-writer mesh receipt.
    case NeuronTopic::reserved59:
    // Retired gateway and private BGP readiness receipts.
    case NeuronTopic::reserved62:
    case NeuronTopic::reserved65:
    // Retired cross-cluster path fault.
    case NeuronTopic::reserved71:
    // Retired global single-writer control.
    case NeuronTopic::reserved76:
    // Retired local topology handoff.
    case NeuronTopic::reserved78:
    // Retired kv retained handoff member control.
    case NeuronTopic::reserved80:
      return false;
    case NeuronTopic::conditionalHandoff:
    case NeuronTopic::statefulStoreSourceCut:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::transportCredentialPeers:
    case NeuronTopic::transportCredentialLifecycle:
      {
        uint128_t nonce = 0;
        return extractFixed(cursor, terminal, nonce) && nonce != 0 &&
            consumeVariableBounded(cursor, terminal, 1048576) && cursor == terminal;
      }
    case NeuronTopic::registration:
      {
        bool requiresState = false;
        if (extractFixed(cursor, terminal, requiresState) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::stateUpload:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          if (consumeVariable(cursor, terminal) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::assignFragment:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::requestContainerBlob:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::spinContainer:
      {
        uint128_t replaceContainerUUID = 0;
        String bootstrap;
        uint64_t operationID = 0;
        return decodeSpinContainer(cursor, terminal, replaceContainerUUID, bootstrap, operationID);
      }
    case NeuronTopic::adjustContainerResources:
      {
        uint128_t containerUUID = 0;
        uint16_t nLogicalCores = 0;
        uint32_t memoryMB = 0;
        uint32_t storageMB = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, nLogicalCores) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, memoryMB) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, storageMB) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        bool isDownscale = false;
        if (extractFixed(cursor, terminal, isDownscale) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        uint32_t graceSeconds = 0;
        if (extractFixed(cursor, terminal, graceSeconds) == false)
        {
          return false;
        }
        if (cursor == terminal) return true;
        // Version 2 asks for the resize adoption reply and carries the
        // Brain's deltaID for this resize.
        uint8_t observationVersion = 0;
        if (!extractFixed(cursor, terminal, observationVersion) || observationVersion == 0 ||
            observationVersion > containerResourceObservationResizeAdoptionVersion) return false;
        if (observationVersion == 1) return cursor == terminal;
        uint64_t deltaID = 0;
        return extractFixed(cursor, terminal, deltaID) && deltaID != 0 && cursor == terminal;
      }
    case NeuronTopic::changeContainerLifetime:
      {
        uint128_t containerUUID = 0;
        ApplicationLifetime lifetime = ApplicationLifetime::base;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, lifetime) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::killContainer:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::containerLaunched:
      {
        ProdigyWire::ContainerLaunched launch;
        return decodeContainerLaunched(cursor, terminal, launch);
      }
    case NeuronTopic::updateContainerInPlace:
      {
        // containerUUID(16) bootstrap{4}
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::singleHolder:
      {
        // containerUUID(16) body{4}: the exact 16-byte single-holder notice
        uint128_t containerUUID = 0;
        String body = {};
        ProdigySingleHolderNotice notice = {};
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractVariableStringView(cursor, terminal, body) && cursor == terminal &&
               prodigyDecodeSingleHolderNotice(body.data(), body.size(), notice);
      }
    case NeuronTopic::stopDrainedReplacement:
      {
        uint128_t containerUUID = 0;
        uint64_t deploymentID = 0;
        uint32_t containerID = 0;
        uint64_t successorID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractFixed(cursor, terminal, deploymentID) && deploymentID != 0 &&
               extractFixed(cursor, terminal, containerID) && containerID != 0 &&
               extractFixed(cursor, terminal, successorID) && successorID != 0 && cursor == terminal;
      }
    case NeuronTopic::taskAttemptTerminalAck:
      {
        uint64_t deploymentID = 0;
        uint32_t attemptNumber = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, attemptNumber) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::updateOS:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::updateBundle:
      {
        if (cursor == terminal)
        {
          return true; // staging acknowledgement
        }
        return consumeVariable(cursor, terminal) && consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::transitionToNewBundle:
      {
        ProdigyWorkerBundleTransitionBinding binding;
        return decodeWorkerBundleTransitionPayload(cursor, terminal, binding);
      }
    case NeuronTopic::advertisementPairing:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeNeuronPairingControlPayload(cursor, terminal);
      }
    case NeuronTopic::subscriptionPairing:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeNeuronPairingControlPayload(cursor, terminal);
      }
    case NeuronTopic::resetSwitchboardState:
      {
        return cursor == terminal || (consumeVariable(cursor, terminal) && cursor == terminal);
      }
    case NeuronTopic::configureRuntimeEnvironment:
    case NeuronTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::configureSwitchboardRoutableSubnets:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::configureSwitchboardHostedIngressPrefixes:
      {
        // One hosted-route vector, then optional dedicated address ownership.
        return consumeVariable(cursor, terminal) &&
               (cursor == terminal || (consumeVariable(cursor, terminal) && cursor == terminal));
      }
    case NeuronTopic::configureSwitchboardOverlayRoutes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::configureManagementEndpointDelivery:
      {
        return consumeVariableBounded(cursor, terminal, 64) && cursor == terminal;
      }
    case NeuronTopic::openSwitchboardWormholes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::refreshContainerWormholes:
    case NeuronTopic::refreshContainerCredentials:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::closeSwitchboardWormholesToContainer:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::openSwitchboardWhiteholes:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          uint16_t sourcePort = 0;
          bool isIPv6 = false;
          ExternalAddressTransport transport = ExternalAddressTransport::tcp;
          uint64_t bindingNonce = 0;

          if (extractFixed(cursor, terminal, sourcePort) == false)
          {
            return false;
          }
          if (consumeBytes(cursor, terminal, 16) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, isIPv6) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, transport) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, bindingNonce) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::closeSwitchboardWhiteholesToContainer:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::machineHardwareInventoryFailure:
      {
        return (cursor == terminal);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateContainerPayloadForNeuron(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (ContainerTopic(rawTopic))
  {
    case ContainerTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case ContainerTopic::recoveryProgress:
      {
        ProdigyRecoveryProgress progress = {};
        return ProdigyWire::deserializeRecoveryProgressPayload(args, uint64_t(terminal - args), progress);
      }
    case ContainerTopic::statefulMemberRetired:
      {
        ProdigyStatefulMemberRetirementAck ack = {};
        return ProdigyWire::deserializeStatefulMemberRetirementAckPayload(args, uint64_t(terminal - args), ack);
      }
    // Retired cross-cluster stateful data authority and three-site
    // qualification. The slots stay reserved; every payload is rejected.
    case ContainerTopic::reserved19:
    case ContainerTopic::reserved24:
    case ContainerTopic::reserved25:
    case ContainerTopic::reserved29:
    case ContainerTopic::reserved30:
    case ContainerTopic::reserved31:
    case ContainerTopic::reserved32:
    // Retired COUSIN session request, command, acknowledgement and
    // reverse-carrier frame.
    case ContainerTopic::reserved16:
    case ContainerTopic::reserved17:
    case ContainerTopic::reserved18:
    case ContainerTopic::reserved20:
    // Retired single-writer mesh receipt.
    case ContainerTopic::reserved21:
    // Retired global single-writer control.
    case ContainerTopic::reserved33:
    // Retired single-application graceful-drain capability and receipt.
    case ContainerTopic::reserved36:
    // Retired local topology handoff. The name stays until the last store stops
    // naming it; every payload is rejected.
    case ContainerTopic::statefulLocalTopologyHandoff:
      return false;
    case ContainerTopic::conditionalHandoff:
    case ContainerTopic::statefulStoreSourceCut:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreReceipt:
    case ContainerTopic::statefulStoreProofRecovery:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case ContainerTopic::statefulStoreSourceBaseline:
      return consumeVariableBounded(cursor, terminal, ProdigyStatefulControlEnvelopeMaximumBytes) && cursor == terminal;
    case ContainerTopic::ping:
    case ContainerTopic::pong:
    case ContainerTopic::runtimeReady:
      {
        return (cursor == terminal);
      }
    case ContainerTopic::healthy:
      {
        // Always the resize adoption declaration; an empty frame is refused.
        ProdigyWire::ResizeAdoptionDeclaration declaration = {};
        return ProdigyWire::deserializeResizeAdoptionDeclaration(args, uint64_t(terminal - args), declaration);
      }
    case ContainerTopic::statistics:
      {
        return consumeMetricPairs(cursor, terminal);
      }
    case ContainerTopic::taskResult:
      {
        return uint64_t(terminal - cursor) <= prodigyTaskResultMaxBytes;
      }
    case ContainerTopic::resourceDelta:
      {
        // The container's answer: adopted, rejected or deferred.
        ProdigyWire::ResourceDelta answer = {};
        return ProdigyWire::deserializeResourceDelta(args, uint64_t(terminal - args), answer) &&
               answer.phase != ProdigyWire::ResourceDeltaPhase::request;
      }
    case ContainerTopic::resourceDeltaAck:
      {
        // Retired: resize answers travel on resourceDelta.
        return false;
      }
    case ContainerTopic::credentialsRefresh:
      {
        if (cursor == terminal)
        {
          return true;
        }

        CredentialApplyAck credentialAck;
        TlsResumptionApplyAck resumptionAck;
        return ProdigyWire::deserializeCredentialApplyAckFramePayload(args, uint64_t(terminal - args), credentialAck) ||
               ProdigyWire::deserializeTlsResumptionApplyAckFramePayload(args, uint64_t(terminal - args), resumptionAck);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateContainerPayloadForHub(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (ContainerTopic(rawTopic))
  {
    // Retired cross-cluster stateful data authority and three-site
    // qualification. The slots stay reserved; every payload is rejected.
    case ContainerTopic::reserved19:
    case ContainerTopic::reserved24:
    case ContainerTopic::reserved25:
    case ContainerTopic::reserved29:
    case ContainerTopic::reserved30:
    case ContainerTopic::reserved31:
    case ContainerTopic::reserved32:
    // Retired COUSIN session request, command, acknowledgement and
    // reverse-carrier frame.
    case ContainerTopic::reserved16:
    case ContainerTopic::reserved17:
    case ContainerTopic::reserved18:
    case ContainerTopic::reserved20:
    // Retired single-writer mesh receipt.
    case ContainerTopic::reserved21:
    // Retired global single-writer control.
    case ContainerTopic::reserved33:
    // Retired single-application graceful-drain capability and receipt.
    case ContainerTopic::reserved36:
    // Retired local topology handoff. The name stays until the last store stops
    // naming it; every payload is rejected.
    case ContainerTopic::statefulLocalTopologyHandoff:
      return false;
    case ContainerTopic::conditionalHandoff:
    case ContainerTopic::statefulStoreSourceCut:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case ContainerTopic::statefulStoreReceipt:
    case ContainerTopic::statefulStoreProofRecovery:
    case ContainerTopic::statefulStoreSourceBaseline:
      return consumeVariableBounded(cursor, terminal, ProdigyStatefulControlEnvelopeMaximumBytes) && cursor == terminal;
    case ContainerTopic::statefulShardGroups:
      return validateShardGroups(cursor, terminal, false);
    case ContainerTopic::statefulMemberRetired:
      {
        ProdigyStatefulMemberRetirementNotice notice = {};
        return ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(args, uint64_t(terminal - args), notice);
      }
    case ContainerTopic::none:
    case ContainerTopic::ping:
    case ContainerTopic::pong:
    case ContainerTopic::healthy:
    case ContainerTopic::stop:
      {
        return (cursor == terminal);
      }
    case ContainerTopic::singleHolder:
      {
        ProdigySingleHolderNotice notice = {};
        return prodigyDecodeSingleHolderNotice(args, uint64_t(terminal - args), notice);
      }
    case ContainerTopic::resourceDelta:
      {
        ProdigyWire::ResourceDelta request = {};
        return ProdigyWire::deserializeResourceDelta(args, uint64_t(terminal - args), request) &&
               request.phase == ProdigyWire::ResourceDeltaPhase::request;
      }
    case ContainerTopic::advertisementPairing:
    case ContainerTopic::subscriptionPairing:
      {
        ProdigyPairingFrame pairing = {};
        return ProdigyWire::deserializeContainerPairingPayload(args, uint64_t(terminal - args), pairing);
      }
    case ContainerTopic::datacenterUniqueTag:
      {
        uint8_t datacenterUniqueTag = 0;
        if (extractFixed(cursor, terminal, datacenterUniqueTag) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case ContainerTopic::statistics:
      {
        return consumeMetricPairs(cursor, terminal);
      }
    case ContainerTopic::taskResult:
      {
        return uint64_t(terminal - cursor) <= prodigyTaskResultMaxBytes;
      }
    case ContainerTopic::resourceDeltaAck:
      {
        // Retired: resize answers travel on resourceDelta.
        return false;
      }
    case ContainerTopic::credentialsRefresh:
      {
        if (cursor == terminal)
        {
          return true;
        }

        CredentialDelta delta;
        return ProdigyWire::deserializeCredentialDeltaFramePayload(args, uint64_t(terminal - args), delta);
      }
    case ContainerTopic::message:
      {
        return (uint32_t(terminal - args) <= maxContainerMessagePayloadBytes);
      }
    case ContainerTopic::wormholesRefresh:
      {
        return consumeVariableBounded(cursor, terminal, maxContainerMessagePayloadBytes);
      }
    default:
      {
        return false;
      }
  }
}
} // namespace ProdigyIngressValidation
