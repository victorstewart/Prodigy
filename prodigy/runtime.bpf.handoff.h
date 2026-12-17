#pragma once

#include <prodigy/bundle.upgrade.h>

// A live runtime BPF upgrade replaces the program at every retained hook of
// one machine: XDP on the boundary NICs, TCX links on the host NICs and on
// each container's host device, and the netkit primary and peer programs.
// Each hook changes by one compare-and-swap that names the program it
// replaces, so a hook always holds the old or the new program and never
// passes a packet with neither. Maps are reused or prepared before any swap.
//
// One journal records the operation and every hook. It is written before the
// first swap and after each one, so a crash at any point resumes or rolls
// back to one generation per hook: recovery drives every hook toward the
// bundle that is installed, the same rule as the primary balancer handoff.

enum class ProdigyRuntimeBPFAttachKind : uint8_t {
  xdp = 0,
  tcxIngress = 1,
  tcxEgress = 2,
  netkitPrimary = 3,
  netkitPeer = 4,
};

enum class ProdigyRuntimeBPFHandoffPhase : uint8_t {
  prepared = 0,   // successors loaded and pinned, nothing swapped
  applying = 1,   // swaps toward the successors are under way
  verified = 2,   // every hook holds its successor
  rollingBack = 3,
  rolledBack = 4, // every hook holds its predecessor again
  committed = 5,  // the successor generation is final; pins may be released
};

enum class ProdigyRuntimeBPFHookPhase : uint8_t {
  prepared = 0,
  swapped = 1,    // holds the successor
  restored = 2,   // holds the predecessor after a rollback
  closed = 3,     // the hook's device is gone (a container left)
};

struct ProdigyRuntimeBPFHandoffHook {
  uint8_t object = 0; // index into prodigyRetainedRuntimeObjects
  ProdigyRuntimeBPFAttachKind kind = ProdigyRuntimeBPFAttachKind::xdp;
  uint32_t ifindex = 0;
  uint128_t containerUUID = 0; // zero for a host hook
  uint32_t predecessorProgramID = 0, successorProgramID = 0;
  ProdigyRuntimeBPFHookPhase phase = ProdigyRuntimeBPFHookPhase::prepared;
};

template <typename S>
static void serialize(S&& serializer, ProdigyRuntimeBPFHandoffHook& hook)
{
  serializer.value1b(hook.object);
  serializer.value1b(hook.kind);
  serializer.value4b(hook.ifindex);
  serializer.value16b(hook.containerUUID);
  serializer.value4b(hook.predecessorProgramID);
  serializer.value4b(hook.successorProgramID);
  serializer.value1b(hook.phase);
}

static inline String prodigyRetainedRuntimeObjectName(uint8_t object)
{
  String name = {};
  if (object < std::size(prodigyRetainedRuntimeObjects)) name.assign(prodigyRetainedRuntimeObjects[object]);
  else name.assign("unknown runtime object"_ctv);
  return name;
}

inline constexpr const char ProdigyRuntimeBPFHandoffJournalVarLibPath[] = "prodigy/runtime-bpf-handoff.v2";
inline constexpr uint32_t ProdigyRuntimeBPFHandoffMaximumHooks = 4096;

struct ProdigyRuntimeBPFHandoffJournal {
  uint128_t operationID = 0;
  String operationBindingSHA256 = {}, sourceBundleSHA256 = {}, targetBundleSHA256 = {};
  ProdigyRuntimeBPFHandoffPhase phase = ProdigyRuntimeBPFHandoffPhase::prepared;
  Vector<ProdigyRuntimeBPFHandoffHook> hooks;

  // A journal names one operation, two distinct bundles, and hooks that each
  // change from one program to a different one.
  bool valid(void) const
  {
    if (operationID == 0 || !prodigyIsSHA256HexDigest(operationBindingSHA256) ||
        !prodigyIsSHA256HexDigest(sourceBundleSHA256) || !prodigyIsSHA256HexDigest(targetBundleSHA256) ||
        sourceBundleSHA256 == targetBundleSHA256 || phase > ProdigyRuntimeBPFHandoffPhase::committed ||
        hooks.size() > ProdigyRuntimeBPFHandoffMaximumHooks)
    {
      return false;
    }
    for (const ProdigyRuntimeBPFHandoffHook& hook : hooks)
    {
      if (hook.ifindex == 0 || hook.predecessorProgramID == 0 || hook.successorProgramID == 0 ||
          hook.predecessorProgramID == hook.successorProgramID || hook.kind > ProdigyRuntimeBPFAttachKind::netkitPeer ||
          hook.phase > ProdigyRuntimeBPFHookPhase::closed)
      {
        return false;
      }
    }
    return true;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyRuntimeBPFHandoffJournal& journal)
{
  serializer.value16b(journal.operationID);
  serializer.text1b(journal.operationBindingSHA256, 64);
  serializer.text1b(journal.sourceBundleSHA256, 64);
  serializer.text1b(journal.targetBundleSHA256, 64);
  serializer.value1b(journal.phase);
  serializer.container(journal.hooks, ProdigyRuntimeBPFHandoffMaximumHooks, [](auto& nested, auto& hook) { nested.object(hook); });
}

// What a hook holds now. Backends report the program ID attached, zero when
// the hook's device no longer exists, and unreadable when the kernel cannot
// be asked.
inline constexpr uint32_t ProdigyRuntimeBPFHookUnreadable = UINT32_MAX;

// The backend owns the kernel calls; the reconciler owns the order and the
// journal. Backend contract:
//   uint32_t attached(const ProdigyRuntimeBPFHandoffHook&);
//   bool exchange(const ProdigyRuntimeBPFHandoffHook&, uint32_t expected, uint32_t replacement);
//       a compare-and-swap: replaces only when expected is attached
//   bool persist(const ProdigyRuntimeBPFHandoffJournal&, String& failure);
//       a durable atomic write of the whole journal
enum class ProdigyRuntimeBPFHandoffDirection : uint8_t { successor, predecessor };

template <typename Backend>
static inline bool prodigyReconcileRuntimeBPFHandoff(ProdigyRuntimeBPFHandoffJournal& journal,
                                                     ProdigyRuntimeBPFHandoffDirection direction,
                                                     Backend& backend, String& failure)
{
  const bool forward = direction == ProdigyRuntimeBPFHandoffDirection::successor;
  const ProdigyRuntimeBPFHandoffPhase moving = forward ? ProdigyRuntimeBPFHandoffPhase::applying
                                                       : ProdigyRuntimeBPFHandoffPhase::rollingBack;
  if (journal.phase != moving)
  {
    journal.phase = moving;
    if (!backend.persist(journal, failure)) return false;
  }

  for (ProdigyRuntimeBPFHandoffHook& hook : journal.hooks)
  {
    const uint32_t want = forward ? hook.successorProgramID : hook.predecessorProgramID;
    const uint32_t other = forward ? hook.predecessorProgramID : hook.successorProgramID;
    const ProdigyRuntimeBPFHookPhase done = forward ? ProdigyRuntimeBPFHookPhase::swapped
                                                    : ProdigyRuntimeBPFHookPhase::restored;
    if (hook.phase == ProdigyRuntimeBPFHookPhase::closed) continue;
    uint32_t now = backend.attached(hook);
    if (now == 0)
    {
      // The device left with its container; nothing is attached to swap.
      hook.phase = ProdigyRuntimeBPFHookPhase::closed;
      if (!backend.persist(journal, failure)) return false;
      continue;
    }
    if (now == other)
    {
      // The compare-and-swap's result is read back either way: a refusal may
      // still leave the hook where it should be after a concurrent restore.
      (void)backend.exchange(hook, other, want);
      now = backend.attached(hook);
    }
    if (now != want)
    {
      failure.snprintf<"runtime BPF hook {} on ifindex {itoa} holds program {itoa}, expected {itoa} or {itoa}"_ctv>(
          prodigyRetainedRuntimeObjectName(hook.object), hook.ifindex, now, other, want);
      return false;
    }
    if (hook.phase != done)
    {
      hook.phase = done;
      if (!backend.persist(journal, failure)) return false;
    }
  }

  journal.phase = forward ? ProdigyRuntimeBPFHandoffPhase::verified : ProdigyRuntimeBPFHandoffPhase::rolledBack;
  return backend.persist(journal, failure);
}

enum class ProdigyRuntimeBPFHandoffOutcome : uint8_t {
  successor,  // every hook holds its successor
  predecessor, // every hook holds its predecessor; the reason is reported
  failed,      // neither generation could be proved; fail closed
};

// Apply a prepared journal: swap every hook to its successor. A refused swap
// rolls every hook back and reports why; only a failed rollback fails closed.
template <typename Backend>
static inline ProdigyRuntimeBPFHandoffOutcome prodigyApplyRuntimeBPFHandoff(ProdigyRuntimeBPFHandoffJournal& journal,
                                                                            Backend& backend, String& failure)
{
  if (!journal.valid())
  {
    failure.assign("runtime BPF handoff journal is invalid"_ctv);
    return ProdigyRuntimeBPFHandoffOutcome::failed;
  }
  if (prodigyReconcileRuntimeBPFHandoff(journal, ProdigyRuntimeBPFHandoffDirection::successor, backend, failure))
  {
    return ProdigyRuntimeBPFHandoffOutcome::successor;
  }
  String rollbackFailure = {};
  if (prodigyReconcileRuntimeBPFHandoff(journal, ProdigyRuntimeBPFHandoffDirection::predecessor, backend, rollbackFailure))
  {
    return ProdigyRuntimeBPFHandoffOutcome::predecessor;
  }
  failure.append("; rollback: "_ctv);
  failure.append(rollbackFailure);
  return ProdigyRuntimeBPFHandoffOutcome::failed;
}

// Recovery on start. The installed bundle decides the generation: the target
// bundle runs successors, the source bundle runs predecessors. A committed
// journal needs no swap.
template <typename Backend>
static inline ProdigyRuntimeBPFHandoffOutcome prodigyRecoverRuntimeBPFHandoff(ProdigyRuntimeBPFHandoffJournal& journal,
                                                                              bool targetInstalled,
                                                                              Backend& backend, String& failure)
{
  if (!journal.valid())
  {
    failure.assign("runtime BPF handoff journal is invalid"_ctv);
    return ProdigyRuntimeBPFHandoffOutcome::failed;
  }
  if (journal.phase == ProdigyRuntimeBPFHandoffPhase::committed)
  {
    if (!targetInstalled)
    {
      failure.assign("committed runtime BPF handoff found with its source bundle installed"_ctv);
      return ProdigyRuntimeBPFHandoffOutcome::failed;
    }
    return ProdigyRuntimeBPFHandoffOutcome::successor;
  }
  const auto direction = targetInstalled ? ProdigyRuntimeBPFHandoffDirection::successor
                                         : ProdigyRuntimeBPFHandoffDirection::predecessor;
  if (!prodigyReconcileRuntimeBPFHandoff(journal, direction, backend, failure))
  {
    return ProdigyRuntimeBPFHandoffOutcome::failed;
  }
  return targetInstalled ? ProdigyRuntimeBPFHandoffOutcome::successor : ProdigyRuntimeBPFHandoffOutcome::predecessor;
}
