#pragma once

// Prodigy no longer runs the local topology handoff. A dependent store still names
// these definitions; they leave with the shared types.
#include <algorithm>
#include <prodigy/types.h>

static inline bool prodigyStatefulLocalTopologyHandoffMemberMatches(const StatefulLocalTopologyHandoffAuthority& a, StatefulLocalTopologyHandoffMemberRole role, uint128_t member, uint128_t container, uint128_t machine) {
  return std::any_of(a.members.begin(), a.members.end(), [&](const auto& v) { return v.role == role && v.memberUUID == member && v.containerUUID == container && v.machineUUID == machine; });
}

// A source may still carry the catch-up plan from its original launch.
static inline bool prodigyStatefulLocalTopologyHandoffPlanIsPriorTargetSource(
    const StatefulTopology& topology,
    const StatefulLocalTopologyHandoffAuthority& authority,
    StatefulLocalTopologyHandoffMemberRole role)
{
  return role == StatefulLocalTopologyHandoffMemberRole::source &&
      authority.phase == StatefulLocalTopologyHandoffPhase::sourceFenceRequested &&
      topology.operationID != 0 &&
      topology.operationID != authority.operationUUID &&
      topology.topologyEpoch == authority.sourceTopologyEpoch &&
      topology.targetEpoch == authority.sourceTopologyEpoch &&
      topology.servingMode == StatefulTopologyServingMode::catchupOnly &&
      topology.bridgeMode == StatefulTopologyBridgeMode::none;
}

static inline bool prodigyStatefulLocalTopologyHandoffCanAdvance(const StatefulLocalTopologyHandoffAuthority& previous, const StatefulLocalTopologyHandoffAuthority& next) {
  if (!prodigyStatefulLocalTopologyHandoffAuthorityValid(previous) || !prodigyStatefulLocalTopologyHandoffAuthorityValid(next) || next.previousAuthorityRevision != previous.authorityRevision || uint8_t(next.phase) != uint8_t(previous.phase) + 1) return false;
  auto a = previous, b = next;
  a.authorityRevision = b.authorityRevision = 0;
  a.previousAuthorityRevision = b.previousAuthorityRevision = 0;
  a.phase = b.phase = StatefulLocalTopologyHandoffPhase::sourceFenceRequested;
  a.seedReceiptSHA256.clear(); a.terminalFrontierSHA256.clear(); a.sourceFenceReceiptSHA256.clear(); a.targetStagingReceiptSHA256.clear();
  b.seedReceiptSHA256.clear(); b.terminalFrontierSHA256.clear(); b.sourceFenceReceiptSHA256.clear(); b.targetStagingReceiptSHA256.clear();
  String left, right;
  if (!BitseryEngine::serialize(left, a) || !BitseryEngine::serialize(right, b) || left != right) return false;
  if (next.phase == StatefulLocalTopologyHandoffPhase::targetStaged && (next.terminalFrontierSHA256 != previous.terminalFrontierSHA256 || next.sourceFenceReceiptSHA256 != previous.sourceFenceReceiptSHA256)) return false;
  if (next.phase == StatefulLocalTopologyHandoffPhase::targetActivated && (next.seedReceiptSHA256 != previous.seedReceiptSHA256 || next.targetStagingReceiptSHA256 != previous.targetStagingReceiptSHA256 || next.terminalFrontierSHA256 != previous.terminalFrontierSHA256 ||
       next.sourceFenceReceiptSHA256 != previous.sourceFenceReceiptSHA256)) return false;
  return true;
}


// One authenticated request/response topic uses this single frame. Direction
// supplies the role: request installs an authority phase; response attests the
// exact local member's durable observation. No legacy authority frame is reused.
class StatefulLocalTopologyHandoffFrame {
public:
  static constexpr uint32_t currentVersion = 2;
  uint32_t version = currentVersion;
  bool response = false;
  bool accepted = false;
  StatefulLocalTopologyHandoffAuthority authority;
  StatefulLocalTopologyHandoffMemberRole role = StatefulLocalTopologyHandoffMemberRole::source;
  uint128_t memberUUID = 0, containerUUID = 0, machineUUID = 0;
  String appliedFrontierSHA256;
  String sourceFenceReceiptSHA256;
  String targetStagingReceiptSHA256;
  String failure;
  String seedReceiptSHA256;
};
template <typename S> static void serialize(S&& s, StatefulLocalTopologyHandoffFrame& v) {
  s.value4b(v.version); s.value1b(v.response); s.value1b(v.accepted); s.object(v.authority); s.value1b(v.role);
  s.value16b(v.memberUUID); s.value16b(v.containerUUID); s.value16b(v.machineUUID);
  s.text1b(v.appliedFrontierSHA256, 64); s.text1b(v.sourceFenceReceiptSHA256, 64);
  s.text1b(v.targetStagingReceiptSHA256, 64); s.text1b(v.failure, 1024);
  if (v.version >= 2) s.text1b(v.seedReceiptSHA256, 64);
}
static inline bool prodigyStatefulLocalTopologyHandoffFrameValid(const StatefulLocalTopologyHandoffFrame& f) {
  if (f.version != StatefulLocalTopologyHandoffFrame::currentVersion ||
      !prodigyStatefulLocalTopologyHandoffAuthorityValid(f.authority) ||
      !prodigyStatefulLocalTopologyHandoffMemberMatches(f.authority, f.role, f.memberUUID, f.containerUUID, f.machineUUID)) return false;
  const bool hasProof = !f.appliedFrontierSHA256.empty() || !f.sourceFenceReceiptSHA256.empty() ||
      !f.targetStagingReceiptSHA256.empty() || !f.seedReceiptSHA256.empty();
  if (!f.response) return !f.accepted && !hasProof && f.failure.empty();
  if (!f.accepted) return !hasProof && !f.failure.empty();
  if (!f.failure.empty()) return false;
  // A source-fence request has no aggregate proof yet. Its source member
  // returns the native frontier and its member-bound local fence digest; Brain
  // aggregates all source attestations into the next sourceFenced authority.
  if (f.authority.phase == StatefulLocalTopologyHandoffPhase::sourceFenceRequested)
    return f.role == StatefulLocalTopologyHandoffMemberRole::source &&
        prodigyIsSHA256HexDigest(f.appliedFrontierSHA256) && prodigyIsSHA256HexDigest(f.sourceFenceReceiptSHA256) &&
        f.targetStagingReceiptSHA256.empty() && f.seedReceiptSHA256.empty();
  if (f.authority.phase == StatefulLocalTopologyHandoffPhase::sourceFenced)
    return f.role == StatefulLocalTopologyHandoffMemberRole::target &&
        prodigyIsSHA256HexDigest(f.appliedFrontierSHA256) && prodigyIsSHA256HexDigest(f.sourceFenceReceiptSHA256) &&
        prodigyIsSHA256HexDigest(f.targetStagingReceiptSHA256) && prodigyIsSHA256HexDigest(f.seedReceiptSHA256) &&
        f.appliedFrontierSHA256 == f.authority.terminalFrontierSHA256 && f.sourceFenceReceiptSHA256 == f.authority.sourceFenceReceiptSHA256;
  if (f.authority.phase == StatefulLocalTopologyHandoffPhase::targetStaged || f.authority.phase == StatefulLocalTopologyHandoffPhase::targetActivated)
    return f.role == StatefulLocalTopologyHandoffMemberRole::target && f.seedReceiptSHA256.empty() &&
        f.sourceFenceReceiptSHA256.empty() &&
        f.appliedFrontierSHA256 == f.authority.terminalFrontierSHA256 && f.targetStagingReceiptSHA256 == f.authority.targetStagingReceiptSHA256;
  return false;
}
