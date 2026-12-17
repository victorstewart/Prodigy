// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// The live runtime BPF handoff's order and journal, through a fake attach
// backend that can crash after any step. After every crash point, recovery
// from the last durable journal must leave each hook on one generation, the
// one the installed bundle runs, and never on a program of neither.
#include <prodigy/runtime.bpf.handoff.h>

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
    if (!BitseryEngine::serialize(bytes, const_cast<ProdigyRuntimeBPFHandoffJournal&>(journal)))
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
  journal.operationID = 0x5150;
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
    for (int crashAfter = 0; crashAfter < 64; ++crashAfter)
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
  expect(prodigyRecoverRuntimeBPFHandoff(journal, true, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::successor,
         "a_committed_handoff_needs_no_swap");
  expect(prodigyRecoverRuntimeBPFHandoff(journal, false, backend, failure) == ProdigyRuntimeBPFHandoffOutcome::failed,
         "a_committed_handoff_under_the_source_bundle_fails_closed");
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
  testInvalidJournals();
  std::printf("failures=%u\n", failures);
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
