#pragma once

static void testAuthorityEnrollmentBoot(Suite& suite)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  ProdigyPersistentMasterAuthorityPackage saved = {};
  ClusterTopology topology = {};
  ProdigyAuthorityEnrollment marker = {};
  auto start = [&](uint32_t timeout = 0, uint128_t cluster = 41, uint128_t voter = 7, bool peers = true) {
    return prodigyStartAuthorityEnrollment(marker, saved, topology, cluster, voter, timeout, peers);
  };
  suite.expect(start(0, 0, 0, false) && marker == ProdigyAuthorityEnrollment{},
               "inactive_legacy_boot_needs_no_enrollment_inputs");
  marker.timeoutMs = 1500;
  suite.expect(!start(), "inactive_boot_rejects_malformed_marker");
  marker = {};

  auto& generation = saved.runtimeState.generation;
  generation = 21;
  const String name("firstApp"_ctv);
  auto& cursor = saved.nextReservableApplicationID;
  cursor = 42;
  saved.reservedApplicationIDsByName.emplace(name, 41);
  saved.reservedApplicationNamesByID.emplace(41, name);
  topology.version = 11;
  for (uint128_t id : {19u, 7u, 3u, 8u})
  {
    auto& member = topology.machines.emplace_back();
    member.uuid = id;
    member.isBrain = id != 8;
  }
  constexpr uint32_t timeoutMs = 1500;
  auto refused = [&] { return !start(timeoutMs) && marker == ProdigyAuthorityEnrollment{}; };
  suite.expect(refused(), "enrollment_requires_completed_initial_election");
  saved.runtimeState.hasCompletedInitialMasterElection = true;
  suite.expect(!start(timeoutMs, 0) && !start(timeoutMs, 41, 0) && !start(timeoutMs, 41, 8),
               "enrollment_requires_cluster_and_local_brain");
  suite.expect(!start(timeoutMs, 41, 7, false), "enrollment_requires_multivoter_transport");
  topology.version = 0;
  suite.expect(refused(), "enrollment_requires_topology_version");
  topology.version = 11;
  auto& peer = topology.machines[0];
  peer.uuid = 3;
  suite.expect(refused(), "enrollment_rejects_duplicate_voter");
  peer.uuid = 0;
  suite.expect(refused(), "enrollment_rejects_zero_voter");
  peer.uuid = 19;

  saved.reservedApplicationIDsByName.clear();
  suite.expect(refused(), "enrollment_rejects_missing_index");
  saved.reservedApplicationIDsByName.emplace(name, 40);
  suite.expect(refused(), "enrollment_rejects_conflicting_indexes");
  saved.reservedApplicationIDsByName.insert_or_assign(name, uint16_t(41));
  cursor = 0;
  suite.expect(refused(), "enrollment_rejects_absent_cursor");
  cursor = 41;
  suite.expect(refused(), "enrollment_rejects_cursor_behind_reservation");
  cursor = 42;
  generation = 0;
  suite.expect(refused(), "enrollment_rejects_missing_generation");
  generation = (uint64_t(1) << prodigyMasterAuthorityTermShift) - 1;
  suite.expect(refused(), "enrollment_requires_room_for_prepare_in_current_term");
  generation = (prodigyMasterAuthorityTermLimit - 1) << prodigyMasterAuthorityTermShift;
  suite.expect(refused(), "enrollment_requires_room_for_following_election_term");

  generation = 21;
  const ProdigyAuthorityEnrollment collecting{Phase::collecting, 41, 7, 11, 21, timeoutMs, {3, 7, 19}, {}};
  suite.expect(start(timeoutMs) && marker == collecting, "enrollment_freezes_sorted_brain_voters_only");
  suite.expect(start() && start(timeoutMs) && marker == collecting, "collecting_restart_preserves_policy");
  ++topology.version;
  suite.expect(!start() && marker == collecting, "collecting_restart_rejects_new_epoch");
  --topology.version;
  peer.uuid = 20;
  suite.expect(!start() && marker == collecting, "collecting_restart_rejects_changed_voters");
  peer.uuid = 19;
  ++generation;
  suite.expect(!start() && marker == collecting, "collecting_restart_rejects_advanced_history");

  auto prepared = collecting;
  prepared.phase = Phase::prepared;
  prepared.generation = generation;
  ProdigyApplicationIDFrontier frontier;
  const bool captured = prodigyCaptureApplicationIDFrontier(saved, frontier) &&
                        prodigyApplicationIDMapDigest(frontier, prepared.digest);
  suite.expect(captured, "enrollment_boot_captures_prepared_digest");
  if (!captured) return;
  marker = prepared;
  marker.generation = generation = UINT64_MAX;
  suite.expect(!marker.valid() && !start(), "prepared_restart_rejects_reserved_term");
  generation = prepared.generation;
  marker = prepared;
  suite.expect(start() && marker == prepared, "prepared_restart_keeps_durable_decision");
  ++cursor;
  suite.expect(!start() && marker == prepared, "prepared_restart_rejects_changed_digest");
  ++generation;
  suite.expect(!start() && marker == prepared, "prepared_restart_rejects_higher_generation");

  auto active = prepared;
  active.phase = Phase::active;
  marker = active;
  generation = UINT64_MAX;
  suite.expect(!start(), "active_restart_rejects_reserved_term");
  generation = active.generation - 1;
  suite.expect(!start(), "active_restart_rejects_older_generation");
  generation = active.generation;
  suite.expect(!start(), "active_restart_requires_original_digest_at_enrollment_generation");
  --cursor;
  suite.expect(start() && marker == active, "active_restart_accepts_matching_enrollment_history");
  ++cursor;
  ++generation;
  ++topology.version;
  peer.uuid = 20;
  suite.expect(start() && start(timeoutMs) && marker == active,
               "active_restart_allows_new_epoch_voters_and_advanced_cursor_without_rewriting_marker");
  suite.expect(!start(timeoutMs + 1) && !start(0, 42) && !start(0, 41, 3) && marker == active,
               "active_restart_pins_timeout_cluster_and_voter");
  cursor = 0;
  suite.expect(!start(), "active_higher_generation_still_requires_valid_frontier");
  cursor = 43;
  topology.machines.clear();
  suite.expect(!start() && marker == active, "active_restart_requires_current_topology");
  auto& self = topology.machines.emplace_back();
  self.uuid = 7;
  self.isBrain = true;
  suite.expect(start(0, 41, 7, false) && marker == active, "single_voter_restart_needs_no_peer_transport");
}
