#pragma once

static void testAuthorityEnrollmentRounds(Suite& suite)
{
  using Frame = ProdigyApplicationIDEnrollmentFrame;
  using Phase = ProdigyAuthorityEnrollment::Phase;
  ClusterTopology topology = {};
  topology.version = 17;
  for (uint128_t id : {19u, 3u, 7u})
  {
    auto& member = topology.machines.emplace_back();
    member.uuid = id;
    member.isBrain = true;
  }

  // Distinct local generations and cursor gaps are legal. One pair is shared.
  Frame a = {}, b = {}, c = {};
  auto collect = [&](Frame& frame, uint128_t voter, uint64_t generation, uint16_t cursor,
                     uint16_t id, const String& name) {
    ProdigyPersistentMasterAuthorityPackage saved = {};
    saved.runtimeState.hasCompletedInitialMasterElection = true;
    saved.runtimeState.generation = generation;
    saved.nextReservableApplicationID = cursor;
    saved.reservedApplicationIDsByName.emplace(name, id);
    saved.reservedApplicationNamesByID.emplace(id, name);
    frame.nonce = 100 + uint64_t(voter);
    frame.response = 1;
    return prodigyStartAuthorityEnrollment(frame.marker, saved, topology, 41, voter, 1500, true) &&
           prodigyCaptureApplicationIDFrontier(saved, frame.frontier) && frame.valid();
  };
  const bool started = collect(a, 3, 21, 42, 41, "linkPreview"_ctv) &&
                       collect(b, 7, 24, 43, 42, "profileMediaR2"_ctv) &&
                       collect(c, 19, 23, 70, 41, "linkPreview"_ctv);
  suite.expect(started, "enrollment_round_three_local_histories");
  if (!started) return;

  auto advance = [&](const Frame& local, const std::vector<const Frame *>& peers, Frame& out) {
    out.response = 1;
    out.nonce = local.nonce + 100;
    return prodigyAdvanceAuthorityEnrollment(topology, local.marker, local.frontier, peers, out.marker, out.frontier);
  };
  Frame ignored = {};
  suite.expect(!advance(a, {&b}, ignored) && !advance(a, {&b, nullptr}, ignored),
               "enrollment_round_requires_every_voter");
  suite.expect(!advance(a, {&b, &b}, ignored) && !advance(a, {&a, &c}, ignored),
               "enrollment_round_rejects_duplicate_and_self");
  auto altered = b;
  altered.frontier.entries.front().first = 41;
  suite.expect(altered.valid() && !advance(a, {&altered, &c}, ignored), "enrollment_round_conflicting_id");
  altered = b;
  altered.frontier.entries.front().second = a.frontier.entries.front().second;
  suite.expect(altered.valid() && !advance(a, {&c, &altered}, ignored), "enrollment_round_conflicting_name");
  altered = b;
  ++altered.marker.clusterUUID;
  suite.expect(altered.valid() && !advance(a, {&altered, &c}, ignored), "enrollment_round_other_cluster");
  altered = b;
  ++altered.marker.timeoutMs;
  suite.expect(altered.valid() && !advance(a, {&altered, &c}, ignored), "enrollment_round_other_timeout");
  altered = b;
  altered.marker.voters.back() = 20;
  suite.expect(altered.valid() && !advance(a, {&altered, &c}, ignored), "enrollment_round_other_voter_set");

  Frame pa = {}, pb = {}, pc = {};
  const bool prepared = advance(a, {&c, &b}, pa) && advance(b, {&a, &c}, pb) &&
                        advance(c, {&b, &a}, pc);
  suite.expect(prepared, "enrollment_round_independent_preparations");
  if (!prepared) return;
  auto matches = [&](const Frame& result, const Frame& original) {
    return result.valid() && result.marker.phase == Phase::prepared &&
           result.marker.voterUUID == original.marker.voterUUID && prodigySameEnrollment(result.marker, original.marker) &&
           result.marker.generation == original.marker.generation + 1 && result.marker.digest.equals(pa.marker.digest) &&
           result.frontier.cursor == 70 && result.frontier.entries.size() == 2 &&
           result.frontier.entries[0] == a.frontier.entries.front() &&
           result.frontier.entries[1] == b.frontier.entries.front();
  };
  suite.expect(matches(pa, a) && matches(pb, b) && matches(pc, c), "enrollment_round_same_union_digest_and_max_cursor");
  Frame late = {};
  suite.expect(advance(c, {&pa, &b}, late) && matches(late, c), "enrollment_round_collect_with_matching_prepared_peer");
  suite.expect(!advance(pa, {&pb, &c}, ignored), "enrollment_round_collecting_peer_cannot_confirm");
  ++topology.version;
  suite.expect(!advance(pa, {&pb, &pc}, ignored), "enrollment_round_topology_changed_before_activation");
  --topology.version;

  // A valid proof for a different cursor must neither change the proposed
  // union during collection nor count as a confirmation of this preparation.
  altered = pb;
  --altered.frontier.cursor;
  suite.expect(!advance(pa, {&altered, &pc}, ignored) && !advance(altered, {&pa, &pc}, ignored),
               "enrollment_round_rejects_local_or_peer_history_digest_mismatch");
  String otherDigest;
  const bool hashed = prodigyApplicationIDMapDigest(altered.frontier, otherDigest);
  altered.marker.digest = otherDigest;
  suite.expect(hashed && altered.valid() && !advance(c, {&a, &altered}, ignored) &&
               !advance(pa, {&altered, &pc}, ignored), "enrollment_round_foreign_preparation_cannot_confirm");

  // Active responses retain the frozen marker but carry no live history.
  auto activate = [&](const Frame& local, const Frame& left, const Frame& right, Frame& out) {
    if (!advance(local, {&left, &right}, out)) return false;
    auto expected = local.marker;
    expected.phase = Phase::active;
    if (!(out.marker == expected) || out.frontier.cursor != local.frontier.cursor ||
        out.frontier.entries != local.frontier.entries) return false;
    out.frontier = {};
    return out.valid();
  };
  Frame aa = {}, ab = {}, ac = {};
  const bool activated = activate(pa, pb, pc, aa);
  suite.expect(activated, "enrollment_round_two_matching_prepared_confirmations");
  if (!activated) return;
  suite.expect(!advance(c, {&aa, &pb}, ignored), "enrollment_round_active_peer_cannot_supply_missing_history");
  altered = aa;
  altered.marker.digest = otherDigest;
  suite.expect(altered.valid() && !advance(pb, {&altered, &pc}, ignored), "enrollment_round_wrong_active_digest");
  suite.expect(activate(pb, aa, pc, ab) && activate(pc, ab, aa, ac),
               "enrollment_round_remaining_voters_finish_with_active_peers");
}

static void testAuthorityEnrollmentPersistence(Suite& suite)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  class Voter final : public EffectProbeBrain {
  public:
    ProdigyPersistentMasterAuthorityPackage saved, staged;
    ProdigyAuthorityEnrollment marker, candidate;

    uint64_t liveVersion = 11;
    bool replaced = false;

    Voter()
    {
      nBrains = 1;
      brainConfig.clusterUUID = 41;
      masterAuthorityRuntimeStateDurable = hasCompletedInitialMasterElection = true;
      durableMasterAuthorityRuntimeStateGeneration = masterAuthorityRuntimeState.generation = 23;
      saved.runtimeState = masterAuthorityRuntimeState;
      saved.runtimeState.hasCompletedInitialMasterElection = true;
      saved.nextReservableApplicationID = nextReservableApplicationID;
      saved.reservedApplicationIDsByName = reservedApplicationIDsByName;
      saved.reservedApplicationNamesByID = reservedApplicationNamesByID;
      marker = authorityEnrollment = {Phase::collecting, 41, selfBrainUUID(), 11, 23, 1500, {selfBrainUUID()}, {}};
    }
    bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
    {
      EffectProbeBrain::loadAuthoritativeClusterTopology(topology);
      topology.version = liveVersion;
      if (replaced) ++topology.machines.back().uuid;
      return true;
    }
    const ProdigyPersistentMasterAuthorityPackage *committedWorkerTransitionPackage() const override { return &saved; }
    const ProdigyAuthorityEnrollment *committedAuthorityEnrollment() const override { return &marker; }
    bool persistAuthorityEnrollment(const ProdigyAuthorityEnrollment& next,
        const ProdigyApplicationIDFrontier& proposal, PersistenceCompletion completion) override
    {
      ++writes;
      staged = saved;
      staged.runtimeState.generation = next.generation;
      prodigyInstallApplicationIDs(proposal, staged.reservedApplicationIDsByName,
                                   staged.reservedApplicationNamesByID, staged.nextReservableApplicationID);
      candidate = next;
      write = std::move(completion);
      return true;
    }
    void finish(bool confirmed)
    {
      if (confirmed) { marker = candidate; saved = staged; }
      auto done = std::move(write);
      if (done) done(confirmed);
    }
  };
  auto voter = std::make_unique<Voter>();
  auto& local = *voter;
  uint64_t generation = 0;
  String digest;
  suite.expect(!local.enrollmentAllowsElection() && !local.localAuthorityElectionFrontier(generation, digest) &&
               !local.selfElectAsMaster() && !local.activateElectedMaster(1, false) && !local.weAreMaster,
               "enrollment_pending_blocks_election_and_listener");
  local.driveAuthorityEnrollment();
  local.driveAuthorityEnrollment();
  suite.expect(local.writes == 1 && local.enrollmentWritePending && local.candidate.phase == Phase::prepared &&
               local.authorityEnrollment.phase == Phase::collecting && !local.authorityCommitTimeoutMs,
               "enrollment_delayed_prepare_never_exposes_candidate");
  local.finish(false);
  suite.expect(!local.enrollmentWritePending && !local.authorityCommitTimeoutMs &&
               local.authorityEnrollment.phase == Phase::collecting, "enrollment_refused_prepare_stays_collecting");
  local.driveAuthorityEnrollment();
  local.finish(true);
  suite.expect(local.writes == 3 && local.enrollmentWritePending && local.candidate.phase == Phase::active &&
               local.authorityEnrollment.phase == Phase::prepared && local.durableMasterAuthorityRuntimeStateGeneration == 24 &&
               !local.authorityCommitTimeoutMs, "enrollment_waits_for_second_durable_receipt");
  local.finish(false);
  suite.expect(local.authorityEnrollment.phase == Phase::prepared && !local.authorityCommitTimeoutMs &&
               !local.enrollmentAllowsElection(), "enrollment_refused_activation_stays_prepared");
  local.driveAuthorityEnrollment();
  ++local.masterAuthorityEpoch;
  local.finish(true);
  suite.expect(local.authorityWriterFenced() && !local.authorityCommitTimeoutMs && !local.weAreMaster,
               "enrollment_stale_epoch_cannot_activate");

  // This fixture has no peer transport. Even with a saved activation
  // receipt it must never fall back to an immediate legacy promotion.
  auto cohort = std::make_unique<Voter>();
  auto& active = *cohort;
  const auto id = active.selfBrainUUID();
  active.nBrains = 3;
  active.authorityEnrollment = local.authorityEnrollment;
  active.authorityEnrollment.voters = {id, id + 1, id + 2};
  active.marker = active.authorityEnrollment;
  active.marker.phase = Phase::active;
  active.saved = local.saved;
  active.masterAuthorityRuntimeState.generation = active.durableMasterAuthorityRuntimeStateGeneration = 24;
  active.enrollmentWritePending = true;
  active.finishAuthorityEnrollmentWrite(active.masterAuthorityEpoch, active.authorityEnrollment, active.marker, true);
  suite.expect(active.authorityEnrollment.phase == Phase::active && active.authorityCommitTimeoutMs == 1500 &&
               !active.enrollmentAllowsElection() && !active.selfElectAsMaster() && !active.weAreMaster,
               "enrollment_confirmed_activation_rejects_legacy_promotion");
  // The final prepared voter can still need the original confirmation after
  // a metadata update changed the active peer's topology revision.
  ClusterTopology current;
  ProdigyApplicationIDEnrollmentFrame request{0, 19, active.marker, {}};
  request.marker.phase = Phase::prepared;
  request.marker.voterUUID = id + 1;
  ++active.liveVersion;
  suite.expect(request.valid() && active.enrollmentScopeCurrent(current, &request),
               "enrollment_active_can_confirm_after_metadata_update");
  auto other = request;
  other.marker.digest = String(std::string(64, 'a').c_str());
  suite.expect(other.valid() && !active.enrollmentScopeCurrent(current, &other),
               "enrollment_active_rejects_different_preparation_after_update");
  other = request;
  ++other.marker.topologyVersion;
  suite.expect(other.valid() && !active.enrollmentScopeCurrent(current, &other),
               "enrollment_active_rejects_different_enrollment_after_update");
  suite.expect(!active.enrollmentScopeCurrent(current),
               "enrollment_metadata_exception_cannot_advance_local_round");
  active.replaced = true;
  suite.expect(!active.enrollmentScopeCurrent(current, &request),
               "enrollment_active_cannot_confirm_after_voter_replacement");
  active.replaced = false;
  active.liveVersion = 10;
  suite.expect(!active.enrollmentScopeCurrent(current, &request),
               "enrollment_active_cannot_confirm_before_enrolled_revision");
  active.liveVersion = 11;

  BrainView peer;
  peer.authorityElectionCapabilityAcknowledged = true;
  suite.expect(!active.authorityElectionPeerCapable(&peer) && !active.enrollmentPeerCurrent(&peer),
               "enrollment_peer_requires_negotiated_capability");

  uint64_t next = 40;
  auto& poll = active.authorityReplicationPeer(&peer).enrollment;
  poll.epoch = active.masterAuthorityEpoch;
  poll.nonce = poll.requestNonce(poll.epoch, next);
  suite.expect(poll.nonce == 40 && poll.requestNonce(poll.epoch, next) == 40 && next == 41 &&
               poll.requestNonce(poll.epoch + 1, next) == 41, "enrollment_slow_poll_reuses_nonce_only_in_same_epoch");
  ++peer.transportEpoch;
  suite.expect(!active.authorityReplicationPeer(&peer).enrollment.nonce,
               "enrollment_new_registration_discards_old_nonce");
}
