#pragma once

#include <array>
#include <cstdint>
#include <services/prodigy.h>

// ProdigyMetrics::metricKeyForName("runtime.stateful.shard.handoff.version").
// A legacy container has no such observation on its current control stream.
inline constexpr uint64_t prodigyStatefulShardHandoffCapabilityKey = 0x61dedc1e49d20b6dULL;
inline constexpr uint64_t ProdigyShardHandoffCapability = uint64_t(1) << 28;
inline constexpr uint64_t ProdigyShardSuccessorCapability = uint64_t(1) << 29;
inline constexpr uint64_t prodigyStatefulShardHandoffVersion = 2;

// A client receives one command for this deployment (both member IDs zero).
// A database receives an edge of the old-writer to new-member product. All
// IDs identify containers, independent of the current machine or stream.
// Direction distinguishes the command from the participant's confirmation.
enum class StatefulShardHandoffPhase : uint8_t {
  stable, copy, drain, ready, activate, retire, abort, reprove, reactivate, reretire
};

struct StatefulShardHandoffFrame {
  uint64_t deploymentID = 0, generation = 0;
  uint128_t transition = 0, participant = 0, sourceMember = 0, recipientMember = 0;
  uint128_t sourceAddress = 0, recipientAddress = 0;
  uint32_t sourceGroup = 0, recipientGroup = 0, groups = 0;
  StatefulShardHandoffPhase phase = StatefulShardHandoffPhase::stable;
  uint64_t frontier = 0;
  std::array<uint8_t, 32> frontierSHA256 = {};
  // Echoed unchanged. A new control connection or incarnation must receive
  // its own command before a confirmation can count.
  uint128_t challenge = 0;
  bool transfersBase = false, confirmed = false;

  // A new recipient in the same committed operation must prove every
  // original cut and the same full current frontier as the survivors.
  uint64_t previousGeneration = 0;
  uint128_t previousMember = 0, replacementMember = 0;
  uint128_t seedDonor = 0, seedOperation = 0, seedCut = 0;
  uint64_t seedGeneration = 0, tail = 0;
  std::array<uint8_t, 32> tailSHA256 = {};

  bool replacesMember() const { return phase >= StatefulShardHandoffPhase::reprove; }

  bool operator==(const StatefulShardHandoffFrame&) const = default;
};

template <typename S>
static void serialize(S&& s, StatefulShardHandoffFrame& f)
{
  s.value8b(f.deploymentID); s.value8b(f.generation);
  s.value16b(f.transition); s.value16b(f.participant);
  s.value16b(f.sourceMember); s.value16b(f.recipientMember);
  s.value16b(f.sourceAddress); s.value16b(f.recipientAddress);
  s.value4b(f.sourceGroup); s.value4b(f.recipientGroup); s.value4b(f.groups);
  s.value1b(f.phase); s.value8b(f.frontier);
  for (auto& byte : f.frontierSHA256) s.value1b(byte);
  s.value16b(f.challenge); s.value1b(f.transfersBase); s.value1b(f.confirmed);
  if (f.replacesMember())
  {
    s.value8b(f.previousGeneration);
    s.value16b(f.previousMember); s.value16b(f.replacementMember);
    s.value16b(f.seedDonor); s.value16b(f.seedOperation); s.value16b(f.seedCut);
    s.value8b(f.seedGeneration); s.value8b(f.tail);
    for (auto& byte : f.tailSHA256) s.value1b(byte);
  }
}

static inline bool prodigyStatefulShardHandoffFrameValid(const StatefulShardHandoffFrame& f)
{
  using Phase = StatefulShardHandoffPhase;
  if (!f.deploymentID || !f.generation || !f.transition || !f.participant ||
      f.groups < 2 || f.groups > maxStatefulShardGroups || f.recipientGroup != f.groups - 1 ||
      f.sourceGroup >= f.recipientGroup || f.phase <= Phase::stable || f.phase > Phase::reretire) return false;
  const bool tailProof = f.tailSHA256 != std::array<uint8_t, 32>{};
  if (f.replacesMember())
  {
    if (!f.seedDonor || !f.seedOperation || !f.seedCut || !f.seedGeneration ||
        f.seedDonor == f.previousMember || f.seedDonor == f.replacementMember ||
        f.previousGeneration < 2 || f.previousGeneration >= f.generation || !f.previousMember ||
        !f.replacementMember || f.previousMember == f.replacementMember ||
        f.previousMember == f.participant || f.previousMember == f.recipientMember ||
        f.previousMember == f.sourceMember || f.replacementMember == f.sourceMember ||
        (!f.sourceMember && f.replacementMember == f.participant)) return false;
    const bool requiresTail = f.phase != Phase::reprove || (f.confirmed && f.participant == f.recipientMember);
    if (requiresTail != tailProof || (!tailProof && f.tail)) return false;
  }
  else if (f.previousGeneration || f.previousMember || f.replacementMember || f.tail || tailProof ||
           f.seedDonor || f.seedOperation || f.seedCut || f.seedGeneration) return false;
  if (!f.sourceMember && !f.recipientMember)
    return !f.transfersBase && !f.sourceAddress && !f.recipientAddress && !f.sourceGroup && (f.phase == Phase::drain || f.phase == Phase::activate ||
        f.phase == Phase::abort || f.phase == Phase::reactivate) &&
        !f.frontier && f.frontierSHA256 == std::array<uint8_t, 32>{};
  if (!f.sourceAddress || !f.recipientAddress || f.sourceAddress == f.recipientAddress ||
      !f.sourceMember || !f.recipientMember || f.sourceMember == f.recipientMember ||
      (f.participant != f.sourceMember && f.participant != f.recipientMember)) return false;
  const bool source = f.participant == f.sourceMember;
  if ((f.phase == Phase::ready && source) ||
      ((f.phase == Phase::drain || f.phase == Phase::retire || f.phase == Phase::reretire) && !source)) return false;
  const bool proof = (f.phase == Phase::drain && f.confirmed) || f.phase == Phase::ready ||
                     f.phase == Phase::activate || f.phase == Phase::retire || f.replacesMember();
  const bool digest = f.frontierSHA256 != std::array<uint8_t, 32>{};
  return proof ? digest : !digest && !f.frontier;
}

// Only a source finishing its durable drain can supply a new terminal cut.
// Every target must echo that source's exact cut, even for an empty range.
static inline bool prodigyStatefulShardHandoffConfirms(StatefulShardHandoffFrame command,
                                                      const StatefulShardHandoffFrame& reply)
{
  if (command.confirmed || !command.challenge || !reply.confirmed ||
      !prodigyStatefulShardHandoffFrameValid(command) || !prodigyStatefulShardHandoffFrameValid(reply)) return false;
  command.confirmed = true;
  if (command.phase == StatefulShardHandoffPhase::drain && command.sourceMember)
  {
    command.frontier = reply.frontier;
    command.frontierSHA256 = reply.frontierSHA256;
  }
  if (command.phase == StatefulShardHandoffPhase::reprove && command.participant == command.recipientMember)
  {
    command.tail = reply.tail;
    command.tailSHA256 = reply.tailSHA256;
  }
  return command == reply;
}
