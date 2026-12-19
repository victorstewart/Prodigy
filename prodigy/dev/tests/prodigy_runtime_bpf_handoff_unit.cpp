// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// The live runtime BPF handoff's order and journal, through a fake attach
// backend that can crash after any step. After every crash point, recovery
// from the last durable journal must leave each hook on one generation, the
// one the installed bundle runs, and never on a program of neither.
#include <prodigy/neuron/runtime.bpf.journal.h>

#include <cstdio>
#include <cstdlib>
#include <map>
#include <tuple>

namespace {

unsigned failures = 0;

void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "ok" : "FAIL", name);
  if (!ok) ++failures;
}

struct Crash {};

// Hooks are keyed by (kind, ifindex). A crash fires after `crashAfter`
// mutating steps (an exchange or a persist): the step itself happened, the
// process died before the next.
struct FakeBackend {
  std::map<std::tuple<uint8_t, uint32_t>, uint32_t> attachedPrograms;
  String durable = {}; // the last persisted journal bytes
  int steps = 0, crashAfter = -1;
  uint32_t refuseIfindex = 0; // an exchange on this hook is refused
  uint32_t vanishIfindex = 0; // this hook's device disappears before its swap

  uint32_t attached(const ProdigyRuntimeBPFHandoffHook& hook)
  {
    if (hook.ifindex == vanishIfindex) attachedPrograms.erase({uint8_t(hook.kind), hook.ifindex});
    auto it = attachedPrograms.find({uint8_t(hook.kind), hook.ifindex});
    return it == attachedPrograms.end() ? 0 : it->second;
  }

  void step(void)
  {
    if (crashAfter >= 0 && ++steps > crashAfter) throw Crash {};
  }

  bool exchange(const ProdigyRuntimeBPFHandoffHook& hook, uint32_t expected, uint32_t replacement)
  {
    auto it = attachedPrograms.find({uint8_t(hook.kind), hook.ifindex});
    if (it == attachedPrograms.end() || it->second != expected) return false;
    if (hook.ifindex == refuseIfindex && replacement == hook.successorProgramID) return false;
    it->second = replacement;
    step();
    return true;
  }

  bool persist(const ProdigyRuntimeBPFHandoffJournal& journal, String& failure)
  {
    String bytes = {};
    if (!journal.valid() || !BitseryEngine::serialize(bytes, const_cast<ProdigyRuntimeBPFHandoffJournal&>(journal)))
    {
      failure.assign("serialize"_ctv);
      return false;
    }
    durable = bytes;
    step();
    return true;
  }
};

String digest(char c)
{
  String text = {};
  for (int i = 0; i < 64; ++i) text.append(uint8_t(c));
  return text;
}

ProdigyRuntimeBPFHandoffJournal preparedJournal(FakeBackend& backend)
{
  ProdigyRuntimeBPFHandoffJournal journal = {};
  journal.clusterUUID = 0xc1;
  journal.operationID = 0x5150;
  for (uint8_t index = 0; index < ProdigyRuntimeBPFHandoffMaximumObjects; ++index)
    journal.objects.push_back({index, digest('d'), digest('e')});
  journal.operationBindingSHA256 = digest('a');
  journal.sourceBundleSHA256 = digest('b');
  journal.targetBundleSHA256 = digest('c');
  // Every object class: the balancer's XDP, host TCX links, and a
  // container's netkit primary, netkit peer and link-ingress TCX.
  const ProdigyRuntimeBPFHandoffHook hooks[] = {
      {0, ProdigyRuntimeBPFAttachKind::xdp, 2, 0, 10, 110},
      {1, ProdigyRuntimeBPFAttachKind::tcxIngress, 2, 0, 11, 111},
      {2, ProdigyRuntimeBPFAttachKind::tcxEgress, 3, 0, 12, 112},
      {3, ProdigyRuntimeBPFAttachKind::netkitPrimary, 40, 0x77, 13, 113},
      {5, ProdigyRuntimeBPFAttachKind::netkitPeer, 40, 0x77, 14, 114},
      {5, ProdigyRuntimeBPFAttachKind::tcxIngress, 40, 0x77, 15, 115},
  };
  for (const auto& hook : hooks)
  {
    journal.hooks.push_back(hook);
    backend.attachedPrograms[{uint8_t(hook.kind), hook.ifindex}] = hook.predecessorProgramID;
  }
  String failure = {};
  (void)backend.persist(journal, failure);
  return journal;
}

// Every live hook holds the generation `successor` names.
bool oneGeneration(FakeBackend& backend, const ProdigyRuntimeBPFHandoffJournal& journal, bool successor)
{
  for (const auto& hook : journal.hooks)
  {
    auto it = backend.attachedPrograms.find({uint8_t(hook.kind), hook.ifindex});
    if (it == backend.attachedPrograms.end()) continue;
    if (it->second != (successor ? hook.successorProgramID : hook.predecessorProgramID)) return false;
  }
  return true;
}

void testApply(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  String failure = {};
  expect(journal.valid(), "prepared_journal_is_valid");
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::successor &&
             oneGeneration(backend, journal, true) && journal.phase == ProdigyRuntimeBPFHandoffPhase::verified,
         "apply_swaps_every_object_class_to_its_successor");
  ProdigyRuntimeBPFHandoffJournal reloaded = {};
  expect(BitseryEngine::deserializeSafe(backend.durable, reloaded) && reloaded.phase == ProdigyRuntimeBPFHandoffPhase::verified &&
             reloaded.clusterUUID == journal.clusterUUID && reloaded.objects.size() == journal.objects.size() &&
             reloaded.objects[5].targetSHA256 == digest('e') &&
             reloaded.hooks.size() == journal.hooks.size() && reloaded.hooks[3].phase == ProdigyRuntimeBPFHookPhase::swapped,
         "apply_journals_the_verified_generation");
}

void testRefusedSwapRollsBack(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  backend.refuseIfindex = 40;
  String failure = {};
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::predecessor &&
             oneGeneration(backend, journal, false) && journal.phase == ProdigyRuntimeBPFHandoffPhase::rolledBack &&
             failure.size() > 0,
         "a_refused_swap_rolls_every_hook_back_and_names_the_hook");
}

void testUnknownProgramFailsClosed(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  backend.attachedPrograms[{uint8_t(ProdigyRuntimeBPFAttachKind::tcxEgress), 3}] = 999;
  String failure = {};
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed &&
             backend.attachedPrograms[{uint8_t(ProdigyRuntimeBPFAttachKind::tcxEgress), 3}] == 999,
         "a_hook_holding_neither_program_fails_closed_and_is_left_alone");
}

void testVanishedContainerClosesItsHooks(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  backend.vanishIfindex = 40;
  String failure = {};
  bool closed = true;
  const auto outcome = prodigyApplyRuntimeBPFHandoff(journal, backend, failure);
  for (const auto& hook : journal.hooks) closed = closed && (hook.ifindex != 40 || hook.phase == ProdigyRuntimeBPFHookPhase::closed);
  expect(outcome == ProdigyRuntimeBPFHandoffOutcome::successor && closed && oneGeneration(backend, journal, true),
         "a_container_that_left_closes_its_hooks");
}

// Crash after every step, in both the apply and the rollback, then recover
// with either bundle installed.
void testRecoveryAtEveryCrashPoint(void)
{
  unsigned points = 0, consistent = 0;
  for (int refuse = 0; refuse < 2; ++refuse)
  {
    for (int crashAfter = -1; crashAfter < 64; ++crashAfter)
    {
      for (int targetInstalled = 0; targetInstalled < 2; ++targetInstalled)
      {
        FakeBackend backend;
        ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
        backend.refuseIfindex = refuse ? 40 : 0;
        backend.crashAfter = crashAfter;
        backend.steps = 0;
        String failure = {};
        bool crashed = false;
        try
        {
          if (crashAfter < 0) throw Crash {}; // prepared journal durable, no apply yet
          (void)prodigyApplyRuntimeBPFHandoff(journal, backend, failure);
        }
        catch (const Crash&)
        {
          crashed = true;
        }
        if (!crashed) continue;
        ++points;
        backend.crashAfter = -1;
        backend.refuseIfindex = 0;
        ProdigyRuntimeBPFHandoffJournal recovered = {};
        failure.clear();
        const bool loaded = BitseryEngine::deserializeSafe(backend.durable, recovered) && recovered.valid();
        const auto outcome = loaded ? prodigyRecoverRuntimeBPFHandoff(recovered, targetInstalled, backend, failure)
                                    : ProdigyRuntimeBPFHandoffOutcome::failed;
        const auto wanted = targetInstalled ? ProdigyRuntimeBPFHandoffOutcome::successor
                                            : ProdigyRuntimeBPFHandoffOutcome::predecessor;
        if (outcome == wanted && oneGeneration(backend, recovered, targetInstalled)) ++consistent;
        else
          std::printf("crash point refuse=%d after=%d target=%d: outcome=%u failure=%s\n", refuse, crashAfter, targetInstalled,
                      unsigned(outcome), failure.c_str());
      }
    }
  }
  std::printf("crash points: %u, recovered to one generation: %u\n", points, consistent);
  expect(points > 20 && consistent == points, "recovery_at_every_crash_point_leaves_one_generation");
}

void testCommittedRecovery(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  String failure = {};
  (void)prodigyApplyRuntimeBPFHandoff(journal, backend, failure);
  journal.phase = ProdigyRuntimeBPFHandoffPhase::committed;
  expect(backend.persist(journal, failure) && BitseryEngine::deserializeSafe(backend.durable, journal),
         "committed_record_survives_restart");
  expect(prodigyRecoverRuntimeBPFHandoff(journal, true, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::successor,
         "a_committed_handoff_needs_no_swap");
  expect(prodigyRecoverRuntimeBPFHandoff(journal, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed,
         "a_committed_handoff_under_the_source_bundle_fails_closed");
  const auto& hook = journal.hooks[0];
  backend.attachedPrograms[{uint8_t(hook.kind), hook.ifindex}] = hook.predecessorProgramID;
  expect(prodigyRecoverRuntimeBPFHandoff(journal, true, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed &&
             backend.attached(hook) == hook.predecessorProgramID,
         "committed_recovery_requires_live_readback_and_never_swaps");
}

void testMissingHooks(void)
{
  FakeBackend backend;
  auto journal = preparedJournal(backend);
  String failure = {};
  backend.vanishIfindex = 2;
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed &&
             journal.hooks[0].phase != ProdigyRuntimeBPFHookPhase::closed,
         "a_missing_host_device_never_closes");
  backend.vanishIfindex = 0;
  journal = preparedJournal(backend);
  const auto& hook = journal.hooks[3];
  backend.attachedPrograms[{uint8_t(hook.kind), hook.ifindex}] = ProdigyRuntimeBPFHookUnreadable;
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed &&
             hook.phase != ProdigyRuntimeBPFHookPhase::closed,
         "an_unreadable_container_hook_never_closes");
}

void testInactiveObjects(void)
{
  FakeBackend backend;
  auto journal = preparedJournal(backend);
  journal.hooks.clear();
  String failure = {};
  expect(prodigyApplyRuntimeBPFHandoff(journal, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::successor &&
             prodigyRecoverRuntimeBPFHandoff(journal, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::predecessor,
         "changed_objects_without_active_hooks_can_upgrade_and_roll_back");
}

void testJournalStore(void)
{
  using Store = ProdigyRuntimeBPFJournalStore;
  char directory[] = "/tmp/prodigy-runtime-journal-XXXXXX";
  if (!::mkdtemp(directory)) return expect(false, "create_journal_scratch");
  String path = {};
  path.assign(directory);
  path.append("/journal"_ctv);
  FakeBackend backend;
  auto journal = preparedJournal(backend);
  ProdigyRuntimeBPFHandoffJournal loaded = {};
  String failure = {};
  bool found = true;
  auto load = [&]() { return Store::load(path, loaded, found, failure); };
  expect(load() && !found, "absent_journal_is_distinct_from_invalid");
  expect(Store::persist(path, journal, failure) && load() && found && loaded.clusterUUID == journal.clusterUUID &&
             loaded.objects.size() == journal.objects.size() && loaded.hooks.size() == journal.hooks.size(),
         "journal_survives_atomic_write_and_reload");
  journal.clusterUUID = 0;
  expect(!Store::persist(path, journal, failure) && load() && found && loaded.clusterUUID != 0,
         "invalid_write_preserves_last_durable_record");
  expect(::chmod(path.c_str(), 0666) == 0 && !load(), "writable_by_others_is_rejected");
  expect(::chmod(path.c_str(), 0600) == 0 && ::truncate(path.c_str(), 7) == 0 && !load(),
         "truncated_journal_is_rejected");
  expect(::truncate(path.c_str(), 1 << 20) == 0 && !load(), "oversized_journal_is_rejected");
  expect(Store::remove(path, failure) && load() && !found, "retired_record_is_absent");
  expect(::symlink("absent", path.c_str()) == 0 && !load(), "dangling_symlink_is_not_absence");
  expect(Store::remove(path, failure) && ::rmdir(directory) == 0, "journal_scratch_removed");
}

void testInvalidJournals(void)
{
  FakeBackend backend;
  ProdigyRuntimeBPFHandoffJournal journal = preparedJournal(backend);
  ProdigyRuntimeBPFHandoffJournal same = journal;
  same.targetBundleSHA256 = same.sourceBundleSHA256;
  ProdigyRuntimeBPFHandoffJournal unchanged = journal;
  unchanged.hooks[1].successorProgramID = unchanged.hooks[1].predecessorProgramID;
  ProdigyRuntimeBPFHandoffJournal noOperation = journal;
  noOperation.operationID = 0;
  auto rejects = [&](auto mutate) {
    auto invalid = journal;
    mutate(invalid);
    return !invalid.valid();
  };
  expect(rejects([](auto& j) { j.clusterUUID = 0; }) &&
             rejects([](auto& j) { j.objects.clear(); }) &&
             rejects([](auto& j) { j.objects[0].object = 8; }) &&
             rejects([](auto& j) { j.objects[0].object = 1; }) &&
             rejects([](auto& j) { j.objects[0].sourceSHA256 = j.objects[0].targetSHA256; }) &&
             rejects([](auto& j) { j.objects[0].sourceSHA256.clear(); }) &&
             rejects([](auto& j) { j.objects[5].object = 7; j.objects.pop_back(); }),
         "invalid_cluster_missing_or_duplicate_object_bindings_are_refused");
  expect(rejects([](auto& j) { j.hooks[0].object = 255; }) &&
             rejects([](auto& j) { j.hooks[0].object = 1; }) &&
             rejects([](auto& j) { j.hooks[1] = j.hooks[0]; }) &&
             rejects([](auto& j) { j.hooks[3].containerUUID = 0; }) &&
             rejects([](auto& j) { j.hooks[4].containerUUID = 123; }) &&
             rejects([](auto& j) { j.hooks[2].successorProgramID = ProdigyRuntimeBPFHookUnreadable; }) &&
             rejects([](auto& j) { j.hooks.resize(ProdigyRuntimeBPFHandoffMaximumHooks + 1); }),
         "invalid_hook_bindings_and_counts_are_refused");
  expect(rejects([](auto& j) { j.phase = ProdigyRuntimeBPFHandoffPhase::verified; }) &&
             rejects([](auto& j) { j.phase = ProdigyRuntimeBPFHandoffPhase::committed; }) &&
             rejects([](auto& j) { j.phase = ProdigyRuntimeBPFHandoffPhase::rolledBack; }) &&
             rejects([](auto& j) { j.hooks[2].phase = ProdigyRuntimeBPFHookPhase::swapped; }) &&
             rejects([](auto& j) {
               j.phase = ProdigyRuntimeBPFHandoffPhase::applying;
               j.hooks[2].phase = ProdigyRuntimeBPFHookPhase::closed;
             }), "incoherent_operation_and_hook_phases_are_refused");
  expect(!same.valid() && !unchanged.valid() && !noOperation.valid(), "invalid_journals_are_refused");
}

} // namespace

int main(void)
{
  testApply();
  testRefusedSwapRollsBack();
  testUnknownProgramFailsClosed();
  testVanishedContainerClosesItsHooks();
  testRecoveryAtEveryCrashPoint();
  testCommittedRecovery();
  testMissingHooks();
  testInactiveObjects();
  testJournalStore();
  testInvalidJournals();
  std::printf("failures=%u\n", failures);
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
