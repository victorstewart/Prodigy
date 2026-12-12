#pragma once

#include <prodigy/stateful.shard.handoff.h>
#include <algorithm>
#include <set>

// Members are ordered by group, then container UUID. A receipt is one bit
// at an exact index in that immutable product, never a count of responders.
struct ProdigyShardParticipant {
  uint128_t uuid = 0, machine = 0, address = 0;
  bool operator==(const ProdigyShardParticipant&) const = default;
};

struct ProdigyShardTransfer {
  uint8_t receipts = 0;
  uint64_t frontier = 0;
  std::array<uint8_t, 32> digest = {};
  bool operator==(const ProdigyShardTransfer&) const = default;
};

// One freshly seeded recipient may replace an excluded member while every
// client is still drained. Frozen members keep their original slot order.
struct ProdigyShardSuccessor {
  uint64_t previousGeneration = 0, retirementSequence = 0, retirementGeneration = 0;
  uint128_t previousMember = 0;
  ProdigyShardParticipant replacement;
  uint128_t seedDonor = 0, seedOperation = 0, seedCut = 0;
  uint64_t seedGeneration = 0;
  bool operator==(const ProdigyShardSuccessor&) const = default;
};

struct ProdigyShardHandoff {
  using Phase = StatefulShardHandoffPhase;
  enum class Step { preparing, copy, drainClients, drainWriters, ready, reprove, activateMembers,
                    activateClients, retire, complete, restoreMembers, restoreClients, restoreTargets, aborted };
  enum Receipt : uint8_t { sourceCopied = 1, targetCopied = 2, drained = 4, installed = 8,
                           sourceActive = 16, targetActive = 32, retired = 64 };
  static constexpr uint32_t replicas = statefulShardGroupReplicaCount;
  static constexpr uint32_t maxClients = 65535;
  uint64_t deploymentID = 0, generation = 0, revision = 0;
  uint128_t transition = 0;
  uint32_t groups = 0;
  bool aborting = false;
  Vector<ProdigyShardParticipant> members, clients;
  Vector<ProdigyShardTransfer> transfers;
  Vector<uint8_t> clientReceipts;
  ProdigyShardSuccessor successor;
  uint64_t tail = 0;
  std::array<uint8_t, 32> tailSHA256 = {};

  bool replacing() const { return successor.previousMember != 0; }

  const ProdigyShardParticipant& participant(size_t index) const
  {
    const auto& original = members[index];
    return replacing() && original.uuid == successor.previousMember ? successor.replacement : original;
  }

  bool matchesRoster(Vector<ProdigyShardParticipant> observed) const
  {
    if (!replacing()) return observed == members;
    if (observed.size() != members.size() || observed.size() < replicas) return false;
    auto it = std::find(observed.begin(), observed.end(), successor.replacement);
    if (it == observed.end() || size_t(it - observed.begin()) / replicas != groups - 1) return false;
    for (const auto& original : members)
      if (original.uuid == successor.previousMember) *it = original;
    std::sort(observed.end() - replicas, observed.end(), [](auto& a, auto& b) { return a.uuid < b.uuid; });
    return observed == members;
  }

  bool operator==(const ProdigyShardHandoff&) const = default;

  Step step() const
  {
    if (members.empty()) return Step::preparing;
    auto all = [&](uint8_t bits) {
      return std::all_of(transfers.begin(), transfers.end(), [=](const auto& t) { return (t.receipts & bits) == bits; });
    };
    auto subscribers = [&](uint8_t bit) {
      return std::all_of(clientReceipts.begin(), clientReceipts.end(), [=](uint8_t r) { return (r & bit) != 0; });
    };
    if (aborting)
    {
      if (!all(sourceActive)) return Step::restoreMembers;
      if (!subscribers(2)) return Step::restoreClients;
      return all(targetActive) ? Step::aborted : Step::restoreTargets;
    }
    if (replacing())
    {
      if (!all(sourceCopied | targetCopied)) return Step::reprove;
    }
    else
    {
      if (!all(sourceCopied | targetCopied)) return Step::copy;
      if (!subscribers(1)) return Step::drainClients;
      if (!all(drained)) return Step::drainWriters;
      if (!all(installed)) return Step::ready;
    }
    // Publishing the last installation commits the new map. An activation
    // can be in flight even when no receipt for it has arrived yet.
    if (!all(sourceActive | targetActive)) return Step::activateMembers;
    if (!subscribers(2)) return Step::activateClients;
    return all(retired) ? Step::complete : Step::retire;
  }

  // One terminal cut per old writer. Separate recipients may reply at
  // different times, but every one must install that same exact cut.
  bool cutAgrees(const ProdigyShardTransfer& edge, uint64_t frontier, const std::array<uint8_t, 32>& digest) const
  {
    const size_t row = size_t(&edge - transfers.data()) / replicas * replicas;
    for (size_t i = row; i < row + replicas; ++i)
    {
      const auto& t = transfers[i];
      if ((replacing() || (t.receipts & drained)) && (t.frontier != frontier || t.digest != digest)) return false;
    }
    return true;
  }

  bool valid(uint64_t authorityGeneration) const
  {
    const auto app = deploymentID >> 48;
    if ((app != MeshRegistry::Hot::applicationID && app != MeshRegistry::Cold::applicationID) ||
        !transition || generation < 2 || revision < generation || revision > authorityGeneration ||
        groups < 2 || groups > maxStatefulShardGroups || clients.size() > maxClients ||
        clientReceipts.size() != clients.size()) return false;
    const bool hasTail = tailSHA256 != std::array<uint8_t, 32>{};
    if (!replacing() && (successor != ProdigyShardSuccessor{} || tail || hasTail)) return false;
    if (members.empty()) return !replacing() && !aborting && clients.empty() && transfers.empty();
    if (members.size() != groups * replicas || transfers.size() != (groups - 1) * replicas * replicas ||
        clients.empty()) return false;
    std::set<uint128_t> ids, addresses;
    for (const auto *collection : {&members, &clients})
    {
      for (size_t i = 0; i < collection->size(); ++i)
      {
        const auto& m = (*collection)[i];
        if (!m.uuid || !m.machine || !m.address || !ids.insert(m.uuid).second || !addresses.insert(m.address).second ||
            (i && (collection == &clients || i % replicas) && (*collection)[i-1].uuid >= m.uuid)) return false;
      }
    }
    if (replacing())
    {
      const auto& s = successor;
      const auto& r = s.replacement;
      const auto target = [&](uint128_t uuid, uint128_t machine = 0) {
        return std::any_of(members.end() - replicas, members.end(),
            [=](const auto& m) { return m.uuid == uuid && (!machine || m.machine == machine); });
      };
      if (aborting || s.previousGeneration < 2 || s.retirementGeneration <= s.previousGeneration ||
          s.retirementGeneration >= generation || !s.retirementSequence ||
          !target(s.previousMember, r.machine) || !r.uuid || !r.machine || !r.address ||
          ids.contains(r.uuid) || addresses.contains(r.address) || !s.seedOperation || !s.seedGeneration ||
          !s.seedCut || !target(s.seedDonor) || s.seedDonor == s.previousMember ||
          (!hasTail && tail) || hasTail != std::any_of(transfers.begin(), transfers.end(),
              [](const auto& t) { return t.receipts & targetCopied; })) return false;
    }
    const Step current = step();
    for (uint8_t r : clientReceipts)
    {
      if (replacing() && (r & 1)) return false;
      if (aborting ? ((r & ~2) || (r && current < Step::restoreClients)) :
          ((r & ~3) || ((r & 1) && current < Step::drainClients) || ((r & 2) && current < Step::activateClients))) return false;
    }
    for (const auto& t : transfers)
    {
      const auto r = t.receipts;
      const bool proof = t.digest != std::array<uint8_t, 32>{};
      if (replacing() && (r & (drained | installed))) return false;
      if (proof != (replacing() || bool(r & drained)) || (!proof && t.frontier) ||
          (proof && !cutAgrees(t, t.frontier, t.digest))) return false;
      if (aborting)
      {
        if ((r & ~(sourceActive | targetActive)) || ((r & targetActive) && current < Step::restoreTargets)) return false;
      }
      else if ((r & 128) || ((r & drained) && current < Step::drainWriters) ||
               ((r & installed) && current < Step::ready) ||
               ((r & (sourceActive | targetActive)) && current < Step::activateMembers) ||
               ((r & retired) && current < Step::retire)) return false;
    }
    return true;
  }

  bool succeeds(const ProdigyShardHandoff& old) const
  {
    if (old.deploymentID != deploymentID || revision < old.revision || generation < old.generation) return false;
    if (old.revision == revision) return *this == old;
    if (generation != old.generation)
    {
      if (generation <= old.revision) return false;
      if (old.step() == Step::complete) return !replacing() && groups == old.groups + 1 && transition != old.transition;
      if (replacing())
      {
        if (old.replacing() || old.step() != Step::activateMembers || successor.previousGeneration != old.generation ||
            successor.retirementGeneration <= old.revision || members != old.members || clients != old.clients ||
            transition != old.transition || groups != old.groups || transfers.size() != old.transfers.size()) return false;
        for (size_t i = 0; i < transfers.size(); ++i)
          if (old.transfers[i].frontier != transfers[i].frontier || old.transfers[i].digest != transfers[i].digest)
            return false;
        return true;
      }
      if (old.step() == Step::aborted) return groups == old.groups && transition != old.transition;
      return aborting && !old.replacing() && old.step() < Step::activateMembers && transition == old.transition &&
             groups == old.groups && clients == old.clients && members == old.members;
    }
    if (old.transition != transition || old.groups != groups || old.aborting != aborting || old.successor != successor ||
        (old.tailSHA256 != std::array<uint8_t, 32>{} && (old.tail != tail || old.tailSHA256 != tailSHA256))) return false;
    if (old.members.empty()) return true;
    if (old.members != members || old.clients != clients || old.transfers.size() != transfers.size() ||
        old.clientReceipts.size() != clientReceipts.size()) return false;
    for (size_t i = 0; i < transfers.size(); ++i)
    {
      const auto& before = old.transfers[i];
      const auto& after = transfers[i];
      if ((before.receipts & ~after.receipts) ||
          ((replacing() || (before.receipts & drained)) && (before.digest != after.digest || before.frontier != after.frontier)))
        return false;
    }
    for (size_t i = 0; i < clients.size(); ++i)
      if (old.clientReceipts[i] & ~clientReceipts[i]) return false;
    return true;
  }

  bool supersede(const ProdigyShardSuccessor& witness, uint64_t next)
  {
    if (replacing() || step() != Step::activateMembers || next <= revision) return false;
    auto candidate = *this;
    candidate.successor = witness;
    candidate.generation = candidate.revision = next;
    std::fill(candidate.clientReceipts.begin(), candidate.clientReceipts.end(), uint8_t(0));
    for (auto& edge : candidate.transfers) edge.receipts = 0;
    if (!candidate.valid(next) || !candidate.succeeds(*this)) return false;
    *this = std::move(candidate);
    return true;
  }

  bool abortBeforeActivation(uint64_t next)
  {
    if (replacing() || step() < Step::copy || step() >= Step::activateMembers || next <= revision) return false;
    aborting = true;
    generation = revision = next;
    std::fill(transfers.begin(), transfers.end(), ProdigyShardTransfer{});
    std::fill(clientReceipts.begin(), clientReceipts.end(), uint8_t(0));
    return true;
  }

  // Dispatch and receipt admission use the same outstanding commands.
  template <typename Visit>
  void outstanding(Visit visit)
  {
    const auto current = step();
    StatefulShardHandoffFrame f;
    f.deploymentID = deploymentID; f.generation = generation; f.transition = transition;
    f.groups = groups; f.recipientGroup = groups - 1;
    if (replacing())
    {
      f.previousGeneration = successor.previousGeneration;
      f.previousMember = successor.previousMember; f.replacementMember = successor.replacement.uuid;
      f.seedDonor = successor.seedDonor; f.seedOperation = successor.seedOperation;
      f.seedCut = successor.seedCut; f.seedGeneration = successor.seedGeneration;
      if (current != Step::reprove) { f.tail = tail; f.tailSHA256 = tailSHA256; }
    }
    const auto activate = replacing() ? Phase::reactivate : Phase::activate;
    if (current == Step::drainClients || current == Step::activateClients || current == Step::restoreClients)
    {
      const uint8_t bit = current == Step::drainClients ? 1 : 2;
      f.phase = aborting ? Phase::abort : bit == 1 ? Phase::drain : activate;
      for (size_t i = 0; i < clients.size(); ++i)
      {
        if (clientReceipts[i] & bit) continue;
        f.participant = clients[i].uuid;
        if (visit(f, clientReceipts[i], bit, nullptr)) return;
      }
      return;
    }
    if (current == Step::preparing || current == Step::complete || current == Step::aborted) return;
    for (size_t i = 0; i < transfers.size(); ++i)
    {
      auto& t = transfers[i];
      const auto& source = members[i / replicas];
      const auto& target = participant((groups - 1) * replicas + i % replicas);
      f.sourceGroup = uint32_t(i / (replicas * replicas));
      f.transfersBase = (i / replicas) % replicas == i % replicas;
      f.sourceMember = source.uuid; f.recipientMember = target.uuid;
      f.sourceAddress = source.address; f.recipientAddress = target.address;
      f.frontier = t.frontier; f.frontierSHA256 = t.digest;
      auto offer = [&](Phase phase, bool sender, Receipt bit) {
        if (t.receipts & bit) return false;
        f.phase = phase;
        f.participant = sender ? source.uuid : target.uuid;
        return visit(f, t.receipts, uint8_t(bit), &t);
      };
      switch (current)
      {
        case Step::reprove:
          if (offer(Phase::reprove, true, sourceCopied) || offer(Phase::reprove, false, targetCopied)) return;
          break;
        case Step::copy:
          if (offer(Phase::copy, true, sourceCopied) || offer(Phase::copy, false, targetCopied)) return;
          break;
        case Step::drainWriters: if (offer(Phase::drain, true, drained)) return; break;
        case Step::ready: if (offer(Phase::ready, false, installed)) return; break;
        case Step::activateMembers:
          if (offer(activate, true, sourceActive) || offer(activate, false, targetActive)) return;
          break;
        case Step::retire: if (offer(replacing() ? Phase::reretire : Phase::retire, true, retired)) return; break;
        case Step::restoreMembers: if (offer(Phase::abort, true, sourceActive)) return; break;
        case Step::restoreTargets: if (offer(Phase::abort, false, targetActive)) return; break;
        default: return;
      }
    }
  }

  bool acknowledge(const StatefulShardHandoffFrame& command, const StatefulShardHandoffFrame& reply, uint64_t next)
  {
    if (next <= revision || !prodigyStatefulShardHandoffConfirms(command, reply)) return false;
    bool found = false;
    outstanding([&](StatefulShardHandoffFrame f, uint8_t& receipts, uint8_t bit, ProdigyShardTransfer *t) {
      f.challenge = command.challenge;
      if (f != command) return false;
      if (t && bit == drained)
      {
        if (!cutAgrees(*t, reply.frontier, reply.frontierSHA256)) return false;
        t->frontier = reply.frontier;
        t->digest = reply.frontierSHA256;
      }
      if (replacing() && bit == targetCopied)
      {
        if (tailSHA256 != std::array<uint8_t, 32>{} &&
            (tail != reply.tail || tailSHA256 != reply.tailSHA256)) return false;
        tail = reply.tail;
        tailSHA256 = reply.tailSHA256;
      }
      receipts |= bit;
      revision = next;
      found = true;
      return true;
    });
    return found;
  }
};

template <typename S>
static void serialize(S&& s, ProdigyShardParticipant& p)
{
  s.value16b(p.uuid); s.value16b(p.machine); s.value16b(p.address);
}

template <typename S>
static void serialize(S&& s, ProdigyShardSuccessor& w)
{
  s.value8b(w.previousGeneration); s.value8b(w.retirementSequence); s.value8b(w.retirementGeneration);
  s.value16b(w.previousMember); s.object(w.replacement);
  s.value16b(w.seedDonor); s.value16b(w.seedOperation); s.value16b(w.seedCut); s.value8b(w.seedGeneration);
}

template <typename S>
static void serialize(S&& s, ProdigyShardTransfer& t)
{
  s.value1b(t.receipts); s.value8b(t.frontier);
  for (auto& byte : t.digest) s.value1b(byte);
}

template <typename S>
static void serialize(S&& s, ProdigyShardHandoff& h)
{
  s.value8b(h.deploymentID); s.value8b(h.generation); s.value8b(h.revision);
  s.value16b(h.transition); s.value4b(h.groups); s.value1b(h.aborting);
  s.container(h.members, size_t(maxStatefulHorizontalInstances));
  s.container(h.clients, size_t(ProdigyShardHandoff::maxClients));
  s.container(h.transfers, size_t(maxStatefulHorizontalInstances * statefulShardGroupReplicaCount));
  s.container1b(h.clientReceipts, size_t(ProdigyShardHandoff::maxClients));
}
