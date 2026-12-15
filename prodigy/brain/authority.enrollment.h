#pragma once

#include <map>
#include <set>

// One ordered representation covers both reservation indexes in replication
// and election digests. A zero cursor denotes an absent (pre-v12) frontier.
struct ProdigyApplicationIDFrontier {
  uint16_t cursor = 0;
  Vector<std::pair<uint16_t, String>> entries;
};

template <typename ValidName = decltype(&prodigyApplicationNameValid)>
static inline bool prodigyApplicationIDFrontierValid(
    const ProdigyApplicationIDFrontier& frontier, ValidName validName = prodigyApplicationNameValid)
{
  if (!frontier.cursor || frontier.entries.size() > UINT16_MAX) return false;
  uint16_t previous = 0;
  bytell_hash_set<String> names;
  for (const auto& [id, name] : frontier.entries)
  {
    // Explicit reservation of the final ID cannot advance the cursor past
    // it. Earlier free IDs remain available until allocation reaches the end.
    if (id <= previous || (id != UINT16_MAX && id >= frontier.cursor) ||
        !validName(name) || !names.insert(name).second) return false;
    previous = id;
  }
  return true;
}

template <typename S>
static void serialize(S&& serializer, ProdigyApplicationIDFrontier& frontier)
{
  using Serializer = std::remove_cvref_t<S>;
  serializer.value2b(frontier.cursor);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if (!frontier.cursor)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  serializer.container(frontier.entries, UINT16_MAX, [](auto& nested, auto& entry) {
    nested.value2b(entry.first);
    if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
      nested.text1b(entry.second, ProdigySDK::MaxApplicationNameBytes);
    else
    {
      String name;
      nested.text1b(name, ProdigySDK::MaxApplicationNameBytes);
      entry.second.assign(name);
    }
  });
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if (!prodigyApplicationIDFrontierValid(frontier)) serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

template <typename Owner>
static inline bool prodigyCaptureApplicationIDFrontier(const Owner& owner, ProdigyApplicationIDFrontier& out)
{
  out = {};
  if (owner.reservedApplicationNamesByID.size() != owner.reservedApplicationIDsByName.size() ||
      owner.reservedApplicationNamesByID.size() > UINT16_MAX) return false;
  ProdigyApplicationIDFrontier captured;
  captured.cursor = owner.nextReservableApplicationID;
  captured.entries.reserve(owner.reservedApplicationNamesByID.size());
  for (const auto& [id, name] : owner.reservedApplicationNamesByID)
  {
    const auto reverse = owner.reservedApplicationIDsByName.find(name);
    if (reverse == owner.reservedApplicationIDsByName.end() || reverse->second != id) return false;
    auto& entry = captured.entries.emplace_back();
    entry.first = id;
    entry.second.assign(name);
  }
  std::sort(captured.entries.begin(), captured.entries.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  if (!prodigyApplicationIDFrontierValid(captured)) return false;
  out = std::move(captured);
  return true;
}

static inline std::optional<ProdigyApplicationIDFrontier> prodigyPreflightApplicationIDUnion(
    const ClusterTopology& topology, size_t expectedVoters,
    const std::vector<std::pair<uint128_t, ProdigyApplicationIDFrontier>>& histories)
{
  if (!expectedVoters || histories.size() != expectedVoters) return std::nullopt;
  bytell_hash_set<uint128_t> missing;
  for (const auto& member : topology.machines)
    if (member.isBrain && (!member.uuid || !missing.insert(member.uuid).second)) return std::nullopt;
  if (missing.size() != expectedVoters) return std::nullopt;

  ProdigyApplicationIDFrontier proposal;
  std::map<uint16_t, const String *> assignments;
  for (const auto& [voter, history] : histories)
  {
    if (!missing.erase(voter) || !prodigyApplicationIDFrontierValid(history)) return std::nullopt;
    proposal.cursor = std::max(proposal.cursor, history.cursor);
    for (const auto& [id, name] : history.entries)
    {
      const auto [it, added] = assignments.emplace(id, &name);
      if (!added && !it->second->equals(name)) return std::nullopt;
    }
  }
  proposal.entries.reserve(assignments.size());
  for (const auto& [id, name] : assignments)
  {
    auto& entry = proposal.entries.emplace_back();
    entry.first = id;
    entry.second.assign(*name);
  }
  // Also catches the same name bound to different IDs across voters.
  if (!prodigyApplicationIDFrontierValid(proposal)) return std::nullopt;
  return proposal;
}

// A prepared voter can finish even if another voter has already activated
// and advanced its live IDs. The original enrollment digest remains frozen.
static constexpr uint64_t ProdigyApplicationIDEnrollmentCapability = uint64_t(1) << 36;

static inline std::vector<uint128_t> prodigyEnrollmentVoters(const ClusterTopology& topology)
{
  std::vector<uint128_t> voters;
  for (const auto& member : topology.machines)
    if (member.isBrain) voters.push_back(member.uuid);
  std::sort(voters.begin(), voters.end());
  return voters;
}

static inline bool prodigySameEnrollment(const ProdigyAuthorityEnrollment& a,
                                        const ProdigyAuthorityEnrollment& b)
{
  return a.clusterUUID == b.clusterUUID && a.topologyVersion == b.topologyVersion &&
         a.timeoutMs == b.timeoutMs && a.voters == b.voters;
}

static inline bool prodigyApplicationIDMapDigest(const ProdigyApplicationIDFrontier& frontier, String& digest)
{
  String bytes;
  return prodigyApplicationIDFrontierValid(frontier) && BitseryEngine::serialize(bytes, frontier) &&
         prodigyComputeSHA256Hex(bytes, digest);
}

static inline bool prodigyEnrollmentHistoryValid(const ProdigyAuthorityEnrollment& marker,
    const ProdigyApplicationIDFrontier& frontier, uint64_t generation)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  if (!marker.valid() || marker.phase == Phase::inactive || generation < marker.generation ||
      prodigyMasterAuthorityTerm(generation) >= prodigyMasterAuthorityTermLimit) return false;
  if (marker.phase == Phase::active && generation > marker.generation)
    return prodigyApplicationIDFrontierValid(frontier);
  if (generation != marker.generation) return false;
  if (marker.phase == Phase::collecting)
    return prodigyMasterAuthorityTerm(generation + 1) == prodigyMasterAuthorityTerm(generation) &&
           prodigyApplicationIDFrontierValid(frontier);
  String digest;
  return prodigyApplicationIDMapDigest(frontier, digest) && digest.equals(marker.digest);
}

// Bootstrap is the only place an inactive voter may opt in. A restart without
// the flag must resume its durable decision, including interrupted preparation.
static inline bool prodigyStartAuthorityEnrollment(ProdigyAuthorityEnrollment& marker,
    const ProdigyPersistentMasterAuthorityPackage& saved, const ClusterTopology& topology,
    uint128_t cluster, uint128_t voter, uint32_t requestedTimeout, bool peerTransport)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  if (!marker.valid()) return false;
  if (!requestedTimeout && marker.phase == Phase::inactive) return true;
  if (!cluster || !voter || !saved.runtimeState.hasCompletedInitialMasterElection) return false;
  auto voters = prodigyEnrollmentVoters(topology);
  if (!topology.version || voters.empty() || voters.size() > UINT8_MAX || !voters.front() ||
      std::adjacent_find(voters.begin(), voters.end()) != voters.end() ||
      !std::binary_search(voters.begin(), voters.end(), voter) || (voters.size() > 1 && !peerTransport))
    return false;
  auto candidate = marker;
  if (marker.phase == Phase::inactive)
    candidate = {Phase::collecting, cluster, voter, topology.version, saved.runtimeState.generation,
                 requestedTimeout, voters, {}};
  else if (marker.clusterUUID != cluster || marker.voterUUID != voter ||
           (requestedTimeout && marker.timeoutMs != requestedTimeout) ||
           (marker.phase != Phase::active && (marker.topologyVersion != topology.version || marker.voters != voters)))
    return false;
  ProdigyApplicationIDFrontier frontier;
  if (!prodigyCaptureApplicationIDFrontier(saved, frontier) ||
      !prodigyEnrollmentHistoryValid(candidate, frontier, saved.runtimeState.generation)) return false;
  marker = std::move(candidate);
  return true;
}

struct ProdigyApplicationIDEnrollmentFrame {
  uint8_t response = 0;
  uint64_t nonce = 0;
  ProdigyAuthorityEnrollment marker;
  ProdigyApplicationIDFrontier frontier;

  bool carriesHistory() const
  {
    return response && marker.phase != ProdigyAuthorityEnrollment::Phase::active;
  }

  bool valid() const
  {
    using Phase = ProdigyAuthorityEnrollment::Phase;
    return nonce && response <= 1 && marker.valid() && marker.phase != Phase::inactive &&
           (response || marker.phase != Phase::active) &&
           (carriesHistory() ? prodigyEnrollmentHistoryValid(marker, frontier, marker.generation) :
                               (!frontier.cursor && frontier.entries.empty()));
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyApplicationIDEnrollmentFrame& frame)
{
  uint8_t version = 1;
  serializer.value1b(version);
  serializer.value1b(frame.response);
  serializer.value8b(frame.nonce);
  serializer.object(frame.marker);
  if (frame.carriesHistory()) serializer.object(frame.frontier);
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    if (version != 1 || !frame.valid() || !serializer.adapter().isCompletedSuccessfully())
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

// Each voter computes the same union independently, then polls every other
// voter again after its own snapshot and boot record are confirmed.
static inline bool prodigyAdvanceAuthorityEnrollment(const ClusterTopology& topology,
    const ProdigyAuthorityEnrollment& local, const ProdigyApplicationIDFrontier& saved,
    const std::vector<const ProdigyApplicationIDEnrollmentFrame *>& peers,
    ProdigyAuthorityEnrollment& next, ProdigyApplicationIDFrontier& proposal)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  if ((local.phase != Phase::collecting && local.phase != Phase::prepared) ||
      !prodigyEnrollmentHistoryValid(local, saved, local.generation) ||
      topology.version != local.topologyVersion || prodigyEnrollmentVoters(topology) != local.voters ||
      peers.size() + 1 != local.voters.size()) return false;
  std::set<uint128_t> observed{local.voterUUID};
  std::vector<std::pair<uint128_t, ProdigyApplicationIDFrontier>> histories;
  if (local.phase == Phase::collecting) histories.emplace_back(local.voterUUID, saved);
  for (const auto *peer : peers)
  {
    if (!peer || !peer->response || !peer->valid() || !prodigySameEnrollment(local, peer->marker) ||
        !observed.insert(peer->marker.voterUUID).second) return false;
    if (local.phase == Phase::prepared)
    {
      if (!peer->marker.digest.equals(local.digest)) return false;
    }
    else
    {
      if (peer->marker.phase == Phase::active) return false;
      histories.emplace_back(peer->marker.voterUUID, peer->frontier);
    }
  }
  auto candidate = local;
  if (local.phase == Phase::collecting)
  {
    auto merged = prodigyPreflightApplicationIDUnion(topology, local.voters.size(), histories);
    if (!merged || !prodigyApplicationIDMapDigest(*merged, candidate.digest)) return false;
    for (const auto *peer : peers)
      if (peer->marker.phase == Phase::prepared && !peer->marker.digest.equals(candidate.digest)) return false;
    candidate.phase = Phase::prepared;
    ++candidate.generation;
    proposal = std::move(*merged);
  }
  else
  {
    candidate.phase = Phase::active;
    proposal = saved;
  }
  next = std::move(candidate);
  return true;
}
