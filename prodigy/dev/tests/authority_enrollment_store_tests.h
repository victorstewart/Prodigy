#pragma once

// Drive both rounds with three independent stores. Only a record read back
// after closing its store can supply an enrollment reply to another voter.
static bool enrollmentThreeStores(const std::filesystem::path& root)
{
  using Phase = ProdigyAuthorityEnrollment::Phase;
  using Frame = ProdigyApplicationIDEnrollmentFrame;
  ClusterTopology topology;
  topology.version = 11;
  for (unsigned i = 1; i <= 3; ++i)
  {
    auto& member = topology.machines.emplace_back();
    member.isBrain = true;
    member.uuid = i;
  }
  ProdigyApplicationIDFrontier thirdHistory;
  std::array<Frame, 3> votes = {};
  for (auto phase : {Phase::collecting, Phase::prepared, Phase::active})
  {
    std::array<Frame, 3> replies = {};
    for (unsigned i = 0; i < 3; ++i)
    {
      const auto path = root / ("brain-" + std::to_string(i + 1));
      ProdigyPersistentStateStore store{String(path.c_str())};
      ProdigyPersistentBrainSnapshot snapshot = {};
      ProdigyPersistentBootState boot = {};
      auto& package = snapshot.masterAuthority;
      auto& marker = snapshot.authorityEnrollment;
      if (phase == Phase::collecting)
      {
        boot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
        snapshot.brainConfig.clusterUUID = 41;
        snapshot.topology = topology;
        package.runtimeState.hasCompletedInitialMasterElection = true;
        package.runtimeState.generation = 21 + i;
        package.nextReservableApplicationID = i == 2 ? 70 : 42 + i;
        const String name = i == 1 ? String("profileMediaR2"_ctv) : String("linkPreview"_ctv);
        const uint16_t id = i == 1 ? 42 : 41;
        package.reservedApplicationNamesByID.emplace(id, name);
        package.reservedApplicationIDsByName.emplace(name, id);
        if (!store.saveBrainSnapshot(snapshot) ||
            !prodigyStartAuthorityEnrollment(marker, package, topology, 41, i + 1, 1500, true)) return false;
      }
      else
      {
        if (!store.loadBrainSnapshot(snapshot) || !store.loadBootState(boot)) return false;
        ProdigyAuthorityEnrollment next;
        ProdigyApplicationIDFrontier proposal;
        if (!prodigyAdvanceAuthorityEnrollment(snapshot.topology, marker, votes[i].frontier,
                {&votes[(i + 1) % 3], &votes[(i + 2) % 3]}, next, proposal) || next.phase != phase ||
            proposal.cursor != 70 || proposal.entries.size() != 2) return false;
        prodigyProjectAuthorityEnrollment(snapshot, next, proposal);
      }
      String failure;
      bool cached = false;
      ProdigyPersistentBrainSnapshot cache = {};
      ProdigyPersistentBootState cachedBoot = {};
      if (prodigyCommitBrainSnapshot(store, std::move(snapshot), std::move(boot), cache, cachedBoot, cached, failure) !=
          ProdigyBrainSnapshotCommitResult::snapshotAndBootStateCommitted || !cached) return false;
      if (phase == Phase::active && i == 2)
      {
        // Voter three supplied the maximum cursor but lacked voter two's ID.
        // Retry its actual collecting history under the current active marker.
        auto stale = cache;
        auto& prior = stale.masterAuthority;
        ++prior.runtimeState.generation;
        prodigyInstallApplicationIDs(thirdHistory, prior.reservedApplicationIDsByName,
            prior.reservedApplicationNamesByID, prior.nextReservableApplicationID);
        auto refused = [&](ProdigyPersistentStateStore& writer) {
          String reason;
          return !writer.saveBrainSnapshot(stale, &reason) && !reason.empty();
        };
        if (!refused(store)) return false;
        store.close();
        ProdigyPersistentStateStore fresh{String(path.c_str())};
        if (!refused(fresh)) return false;
      }
      else store.close();
      ProdigyPersistentBrainSnapshot recovered = {};
      ProdigyPersistentBootState recoveredBoot = {};
      if (!store.loadBrainSnapshot(recovered) || !store.loadBootState(recoveredBoot) ||
          recoveredBoot.bootstrapConfig.nodeRole != ProdigyBootstrapNodeRole::brain ||
          !prodigyStartAuthorityEnrollment(recovered.authorityEnrollment, recovered.masterAuthority,
              recovered.topology, recovered.brainConfig.clusterUUID, i + 1, 0, true) ||
          recovered.authorityEnrollment != cache.authorityEnrollment) return false;

      if (phase == Phase::active && i == 2)
      {
        ProdigyApplicationIDFrontier saved;
        if (!prodigyCaptureApplicationIDFrontier(recovered.masterAuthority, saved) ||
            saved.cursor != votes[i].frontier.cursor || saved.entries != votes[i].frontier.entries ||
            recovered.masterAuthority.runtimeState.generation != cache.masterAuthority.runtimeState.generation)
          return false;
      }
      Frame reply{1, 100 + i, recovered.authorityEnrollment, {}};
      if (reply.carriesHistory() && !prodigyCaptureApplicationIDFrontier(recovered.masterAuthority, reply.frontier))
        return false;
      String wire;
      if (!BitseryEngine::serialize(wire, reply) || !BitseryEngine::deserializeSafe(wire, replies[i])) return false;
    }
    if (phase == Phase::collecting) thirdHistory = replies[2].frontier;
    votes = std::move(replies);
  }
  return votes[0].marker.phase == Phase::active && votes[0].marker.digest.equals(votes[1].marker.digest) &&
         votes[1].marker.digest.equals(votes[2].marker.digest);
}

static void testAuthorityEnrollmentStore(Suite& suite)
{
  using Enrollment = ProdigyAuthorityEnrollment;
  using Phase = Enrollment::Phase;
  namespace fs = std::filesystem;

  std::error_code error;
  auto parent = fs::temp_directory_path(error);
  if (!error) parent = fs::canonical(parent, error);
  const char *overridePath = std::getenv("PRODIGY_STATE_SECRETS_DB");
  const bool isolated = !error && prodigyTestPrivateScratchParent(parent) && (!overridePath || !*overridePath);
  suite.expect(isolated, "enrollment_store_private_scratch_without_sidecar_override");
  if (!isolated) return;
  std::string pattern = (parent / "prodigy-enrollment-XXXXXX").string();
  const char *created = ::mkdtemp(pattern.data());
  suite.expect(created != nullptr, "enrollment_store_fresh_directory");
  if (!created) return;
  const fs::path root(created);

  {
    const auto path = root / "state";
    ProdigyPersistentStateStore store{String(path.c_str())};
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID = 41;
    snapshot.topology.version = 11;
    for (uint128_t uuid : {19u, 7u, 3u})
    {
      auto& voter = snapshot.topology.machines.emplace_back();
      voter.uuid = uuid;
      voter.isBrain = true;
    }
    ProdigyMasterAuthorityStateTransition staged = {};
    staged.version = 12;
    staged.runtimeState.generation = 21;
    staged.runtimeState.hasCompletedInitialMasterElection = true;
    staged.applicationIDs.cursor = 42;
    staged.applicationIDs.entries.emplace_back(uint16_t(41), String("firstApp"_ctv));
    prodigyProjectMasterAuthorityCandidate(snapshot, staged);

    const Enrollment collecting{Phase::collecting, 41, 7, 11, 21, 1500, {3, 7, 19}, {}};
    auto save = [&](const Enrollment& candidate, String& failure) {
      snapshot.authorityEnrollment = candidate;
      failure.clear();
      return store.saveBrainSnapshot(snapshot, &failure);
    };
    auto reopen = [&](const Enrollment& expected) {
      // loadBrainSnapshot opens the database lazily. close also clears the
      // cached enrollment so the next save checks the on-disk predecessor.
      store.close();
      ProdigyPersistentBrainSnapshot loaded = {};
      ProdigyApplicationIDFrontier restored;
      auto& saved = loaded.masterAuthority;
      if (!store.loadBrainSnapshot(loaded) || loaded.authorityEnrollment != expected ||
          loaded.brainConfig.clusterUUID != 41 || loaded.topology.version != 11 ||
          saved.runtimeState.generation != staged.runtimeState.generation ||
          !saved.runtimeState.hasCompletedInitialMasterElection ||
          !prodigyCaptureApplicationIDFrontier(saved, restored) ||
          restored.cursor != staged.applicationIDs.cursor || restored.entries != staged.applicationIDs.entries)
        return false;
      auto resume = [&](uint32_t timeout = 0) {
        return prodigyStartAuthorityEnrollment(loaded.authorityEnrollment, saved, loaded.topology,
                                               loaded.brainConfig.clusterUUID, 7, timeout, true);
      };
      if (!resume() || loaded.authorityEnrollment != expected) return false;
      if (expected.phase == Phase::inactive)
        return resume(collecting.timeoutMs) && loaded.authorityEnrollment == collecting;
      if (expected.phase == Phase::active && saved.runtimeState.generation > expected.generation)
      {
        // The new assignment belongs to later history. It cannot replace
        // the original application map at the activation generation.
        saved.runtimeState.generation = expected.generation;
        if (resume()) return false;
      }
      return true;
    };
    auto publish = [&](const Enrollment& candidate, const char *name) {
      String failure;
      const bool ok = save(candidate, failure) && save(candidate, failure) && reopen(candidate);
      suite.expect(ok, name);
      return ok;
    };
    auto refuse = [&](const Enrollment& candidate, const char *name) {
      String failure;
      suite.expect(candidate.valid() && !save(candidate, failure) &&
                       failure.equals("authority enrollment would regress or change identity"_ctv), name);
    };

    Enrollment prepared = collecting;
    prepared.phase = Phase::prepared;
    ++prepared.generation;
    suite.expect(prodigyApplicationIDMapDigest(staged.applicationIDs, prepared.digest),
                 "enrollment_store_digest_from_staged_mapping");
    Enrollment active = prepared;
    active.phase = Phase::active;

    if (publish({}, "enrollment_store_reopens_inactive"))
      refuse(prepared, "enrollment_store_cannot_skip_collection");
    if (publish(collecting, "enrollment_store_reopens_collecting"))
    {
      Enrollment changed = prepared;
      ++changed.timeoutMs;
      refuse(changed, "enrollment_store_preparation_cannot_change_timeout");
      changed = prepared;
      changed.voterUUID = 19;
      refuse(changed, "enrollment_store_preparation_cannot_change_local_voter");
      changed = prepared;
      ++changed.clusterUUID;
      refuse(changed, "enrollment_store_preparation_cannot_change_cluster");
      changed = prepared;
      ++changed.topologyVersion;
      refuse(changed, "enrollment_store_preparation_cannot_change_topology");
      changed = prepared;
      changed.voters.back() = 23;
      refuse(changed, "enrollment_store_preparation_cannot_change_voter_set");
      changed = prepared;
      ++changed.generation;
      refuse(changed, "enrollment_store_preparation_cannot_skip_generation");
      refuse(active, "enrollment_store_cannot_skip_preparation");
      suite.expect(reopen(collecting), "enrollment_store_refusals_preserve_collection");
    }
    staged.runtimeState.generation = prepared.generation;
    prodigyProjectMasterAuthorityCandidate(snapshot, staged);
    if (publish(prepared, "enrollment_store_reopens_prepared"))
    {
      Enrollment changed = active;
      changed.digest.assign(active.digest.substr(0, active.digest.size(), Copy::yes));
      if (!changed.digest.empty()) changed.digest[0] = active.digest[0] == 'a' ? 'b' : 'a';
      refuse(changed, "enrollment_store_activation_requires_prepared_digest");
      changed = active;
      ++changed.generation;
      refuse(changed, "enrollment_store_activation_requires_prepared_generation");
      refuse(collecting, "enrollment_store_prepared_cannot_regress");
      suite.expect(reopen(prepared), "enrollment_store_refusals_preserve_preparation");
    }
    if (publish(active, "enrollment_store_reopens_active"))
    {
      refuse({}, "enrollment_store_active_cannot_clear");
      refuse(prepared, "enrollment_store_active_cannot_regress");
      Enrollment changed = active;
      ++changed.timeoutMs;
      refuse(changed, "enrollment_store_active_retry_cannot_change_timeout");
      suite.expect(reopen(active), "enrollment_store_refusals_preserve_activation");

      ++staged.runtimeState.generation;
      staged.applicationIDs.entries.emplace_back(staged.applicationIDs.cursor, String("secondApp"_ctv));
      ++staged.applicationIDs.cursor;
      prodigyProjectMasterAuthorityCandidate(snapshot, staged);
      if (publish(active, "enrollment_store_reopens_newer_assignment_with_original_activation_digest"))
      {
        // Each candidate is internally consistent. Only comparison with the
        // previous durable frontier can reject it. Keep staged as the oracle
        // for both indexes, the generation and the cursor after reopening.
        auto refuseHistory = [&](ProdigyApplicationIDFrontier candidate, const char *name) {
          auto attempted = snapshot;
          auto& package = attempted.masterAuthority;
          ++package.runtimeState.generation;
          prodigyInstallApplicationIDs(candidate, package.reservedApplicationIDsByName,
                                       package.reservedApplicationNamesByID, package.nextReservableApplicationID);
          String failure;
          const bool rejected = prodigyApplicationIDFrontierValid(candidate) &&
                                !store.saveBrainSnapshot(attempted, &failure) && !failure.empty();
          suite.expect(rejected && reopen(active), name);
        };
        auto dropped = staged.applicationIDs;
        dropped.entries.pop_back();
        refuseHistory(std::move(dropped), "enrollment_store_preserves_newer_assignment_after_drop_attempt");
        auto renamed = staged.applicationIDs;
        renamed.entries.back().second = "renamedApp"_ctv;
        refuseHistory(std::move(renamed), "enrollment_store_preserves_newer_assignment_after_rename_attempt");

        ++staged.runtimeState.generation;
        staged.applicationIDs.entries.emplace_back(staged.applicationIDs.cursor, String("thirdApp"_ctv));
        staged.applicationIDs.cursor += 2; // Leave room for a structurally valid cursor rewind.
        prodigyProjectMasterAuthorityCandidate(snapshot, staged);
        if (publish(active, "enrollment_store_accepts_second_extension_after_refusals"))
        {
          auto rewind = staged.applicationIDs;
          --rewind.cursor;
          refuseHistory(std::move(rewind), "enrollment_store_preserves_advanced_cursor_after_rewind_attempt");
        }
      }
    }
    store.close();
    suite.expect(!fs::exists(root / "state.secrets", error) && !error, "enrollment_store_no_secret_sidecar");
  }
  suite.expect(enrollmentThreeStores(root), "enrollment_three_reopened_voters_confirm_same_durable_union");
  const auto removed = fs::remove_all(root, error);
  suite.expect(!error && removed > 0, "enrollment_store_private_directory_removed");
}
