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

struct ProdigyShardHandoff {
  using Phase = StatefulShardHandoffPhase;
  enum class Step { preparing, copy, drainClients, drainWriters, ready, activateMembers,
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
    if (!all(sourceCopied | targetCopied)) return Step::copy;
    if (!subscribers(1)) return Step::drainClients;
    if (!all(drained)) return Step::drainWriters;
    if (!all(installed)) return Step::ready;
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
      if ((t.receipts & drained) && (t.frontier != frontier || t.digest != digest)) return false;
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
    if (members.empty()) return !aborting && clients.empty() && transfers.empty();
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
    const Step current = step();
    for (uint8_t r : clientReceipts)
    {
      if (aborting ? ((r & ~2) || (r && current < Step::restoreClients)) :
          ((r & ~3) || ((r & 1) && current < Step::drainClients) || ((r & 2) && current < Step::activateClients))) return false;
    }
    for (const auto& t : transfers)
    {
      const auto r = t.receipts;
      const bool proof = t.digest != std::array<uint8_t, 32>{};
      if (proof != bool(r & drained) || (!proof && t.frontier) ||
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
      if (old.step() == Step::complete) return groups == old.groups + 1 && transition != old.transition;
      if (old.step() == Step::aborted) return groups == old.groups && transition != old.transition;
      return aborting && old.step() < Step::activateMembers && transition == old.transition &&
             groups == old.groups && clients == old.clients && members == old.members;
    }
    if (old.transition != transition || old.groups != groups || old.aborting != aborting) return false;
    if (old.members.empty()) return true;
    if (old.members != members || old.clients != clients || old.transfers.size() != transfers.size() ||
        old.clientReceipts.size() != clientReceipts.size()) return false;
    for (size_t i = 0; i < transfers.size(); ++i)
    {
      const auto& before = old.transfers[i];
      const auto& after = transfers[i];
      if ((before.receipts & ~after.receipts) ||
          ((before.receipts & drained) && (before.digest != after.digest || before.frontier != after.frontier)))
        return false;
    }
    for (size_t i = 0; i < clients.size(); ++i)
      if (old.clientReceipts[i] & ~clientReceipts[i]) return false;
    return true;
  }

  bool abortBeforeActivation(uint64_t next)
  {
    if (step() < Step::copy || step() >= Step::activateMembers || next <= revision) return false;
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
    if (current == Step::drainClients || current == Step::activateClients || current == Step::restoreClients)
    {
      const uint8_t bit = current == Step::drainClients ? 1 : 2;
      f.phase = aborting ? Phase::abort : bit == 1 ? Phase::drain : Phase::activate;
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
      const auto& target = members[(groups - 1) * replicas + i % replicas];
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
        case Step::copy:
          if (offer(Phase::copy, true, sourceCopied) || offer(Phase::copy, false, targetCopied)) return;
          break;
        case Step::drainWriters: if (offer(Phase::drain, true, drained)) return; break;
        case Step::ready: if (offer(Phase::ready, false, installed)) return; break;
        case Step::activateMembers:
          if (offer(Phase::activate, true, sourceActive) || offer(Phase::activate, false, targetActive)) return;
          break;
        case Step::retire: if (offer(Phase::retire, true, retired)) return; break;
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
