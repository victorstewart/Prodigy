#pragma once

static void testAuthorityEnrollmentStorage(Suite& suite)
{
  using Stored = ProdigyPersistentStoredBrainSnapshot;
  using Phase = ProdigyAuthorityEnrollment::Phase;
  Stored record = {};
  record.checkpoint.slot = 2;
  record.checkpoint.frame = 63;

  // Before enrollment the stored envelope was the version, public state and
  // the six bytes read directly by the metric checkpoint reader.
  constexpr uint8_t trailer[] = {'P', 'M', 'C', '1', 2, 63};
  static_assert(sizeof(trailer) == ProdigyMetricCheckpointRef::wireBytes);
  String body, legacy;
  BitseryEngine::serialize(body, record.state);
  BitseryEngine::serialize(legacy, record);
  const auto offset = sizeof(record.secretVersion) + body.size();
  auto hasCheckpoint = [&](const String& bytes) {
    return bytes.size() >= sizeof(trailer) &&
        !std::memcmp(bytes.data() + bytes.size() - sizeof(trailer), trailer, sizeof(trailer));
  };
  const bool unchanged = body.size() && legacy.size() == offset + sizeof(trailer) &&
      !std::memcmp(legacy.data(), &record.secretVersion, sizeof(record.secretVersion)) &&
      !std::memcmp(legacy.data() + sizeof(record.secretVersion), body.data(), body.size()) && hasCheckpoint(legacy);
  suite.expect(unchanged, "inactive_enrollment_preserves_original_snapshot_and_checkpoint_bytes");
  if (!unchanged) return;

  auto& enrollment = record.state.authorityEnrollment;
  enrollment.clusterUUID = 41;
  enrollment.voterUUID = 7;
  enrollment.topologyVersion = 11;
  enrollment.timeoutMs = 1500;
  enrollment.voters = {3, 7, 19};
  String bytes;
  for (const auto phase : {Phase::collecting, Phase::prepared, Phase::active})
  {
    enrollment.phase = phase;
    enrollment.generation = phase == Phase::collecting ? 21 : 22;
    if (phase == Phase::prepared)
      enrollment.digest.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
    bytes.clear();
    Stored restored = {};
    const bool roundTrip = enrollment.valid() && BitseryEngine::serialize(bytes, record) &&
        bytes.size() >= legacy.size() + 5 && !std::memcmp(bytes.data(), legacy.data(), offset) &&
        !std::memcmp(bytes.data() + offset, "PAE1", 4) && hasCheckpoint(bytes) &&
        BitseryEngine::deserializeSafe(bytes, restored) && restored.checkpoint == record.checkpoint &&
        restored.state.authorityEnrollment == enrollment;
    suite.expect(roundTrip, phase == Phase::collecting ? "collecting_enrollment_round_trip" :
        phase == Phase::prepared ? "prepared_enrollment_round_trip" : "active_enrollment_round_trip");
    if (!roundTrip) return;
  }

  Stored previous = {};
  previous.state.authorityEnrollment = enrollment;
  suite.expect(BitseryEngine::deserializeSafe(legacy, previous) && previous.checkpoint == record.checkpoint &&
                   previous.state.authorityEnrollment == ProdigyAuthorityEnrollment{},
               "legacy_snapshot_read_clears_prior_local_enrollment");

  auto rejectedAt = [&](size_t position, uint8_t replacement) {
    String damaged = bytes.substr(0, bytes.size(), Copy::yes);
    if (damaged.size() != bytes.size() || position >= damaged.size()) return false;
    damaged[position] = replacement;
    Stored ignored = {};
    return !BitseryEngine::deserializeSafe(damaged, ignored);
  };
  suite.expect(rejectedAt(offset, 'X'), "snapshot_rejects_unknown_enrollment_marker");
  suite.expect(rejectedAt(offset + 4, uint8_t(Phase::inactive)), "snapshot_rejects_explicit_inactive_enrollment");
  suite.expect(rejectedAt(bytes.size() - sizeof(trailer) - 1, 'z'), "snapshot_rejects_nonhex_enrollment_digest");
  suite.expect(rejectedAt(bytes.size() - 1, 64), "enrolled_snapshot_rejects_invalid_checkpoint_frame");

  Stored changed = {};
  String rewritten;
  const bool decoded = BitseryEngine::deserializeSafe(bytes, changed) &&
      changed.state.authorityEnrollment == enrollment &&
      prodigyPersistentBrainSnapshotsEqual(record.state, changed.state);
  if (decoded) changed.state.authorityEnrollment.digest[0] = 'a';
  suite.expect(decoded && changed.state.authorityEnrollment.valid() &&
                   !prodigyPersistentBrainSnapshotsEqual(record.state, changed.state) &&
                   BitseryEngine::serialize(rewritten, changed) && !rewritten.equals(bytes) && hasCheckpoint(rewritten),
               "changed_valid_enrollment_digest_distinguishes_stored_snapshots");
}
static void testWriterLocalEnrollment(Suite& suite)
{
  using Writer = ProdigyPersistentStateWriter;
  using Phase = ProdigyAuthorityEnrollment::Phase;
  ProdigyPersistentBrainSnapshot snapshot = {};
  auto& enrollment = snapshot.authorityEnrollment;
  const uint64_t inactive = Writer::retainedBytesFor(snapshot);
  enrollment.phase = Phase::collecting;
  enrollment.clusterUUID = 10;
  enrollment.voterUUID = 11;
  enrollment.topologyVersion = 2;
  enrollment.generation = 3;
  enrollment.timeoutMs = 500;
  enrollment.voters = {11};
  const uint64_t one = Writer::retainedBytesFor(snapshot);
  suite.expect(enrollment.valid() && inactive != 0 && one > inactive,
               "writer_charges_local_enrollment");
  enrollment.voters = {11, 12, 13};
  const uint64_t three = Writer::retainedBytesFor(snapshot);
  suite.expect(enrollment.valid() && three >= one + 2 * sizeof(uint128_t),
               "writer_charges_additional_voters");

  char backing[65];
  std::memset(backing, 'a', 64);
  backing[64] = 0;
  enrollment.phase = Phase::prepared;
  enrollment.digest.setInvariant(backing, 64);
  const auto *borrowed = enrollment.digest.data();
  suite.expect(enrollment.valid() && !enrollment.digest.ownsMemory(),
               "writer_fixture_borrows_valid_digest");
  const uint64_t prepared = Writer::retainedBytesFor(snapshot);
  suite.expect(prepared >= three + 64 && prepared <= Writer::maximumRetainedBytes,
               "writer_charges_prepared_digest");
  const bool detached = Writer::detach(snapshot);
  std::memset(backing, 'b', 64);
  suite.expect(detached && enrollment.valid() && enrollment.digest.ownsMemory() &&
                   enrollment.digest.data() != borrowed && enrollment.digest.size() == 64 &&
                   enrollment.digest.equals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv),
               "writer_detaches_local_enrollment_digest");
  suite.expect(enrollment.voters.size() == 3 && enrollment.voters[0] == 11 &&
                   enrollment.voters[1] == 12 && enrollment.voters[2] == 13 &&
                   Writer::retainedBytesFor(snapshot) == prepared,
               "writer_preserves_enrollment_and_charge_after_detach");
}
