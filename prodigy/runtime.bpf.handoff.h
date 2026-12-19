#pragma once

#include <prodigy/bundle.upgrade.h>
#include <map>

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

// Zero denotes a device that is gone. An empty hook on a live device,
// or an unsuccessful query, must never be reported as a departed container.
inline constexpr uint32_t ProdigyRuntimeBPFHookUnreadable = UINT32_MAX;

struct ProdigyRuntimeBPFHandoffObject {
  uint8_t object = 0;
  String sourceSHA256 = {}, targetSHA256 = {};
  uint8_t convertsState = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyRuntimeBPFHandoffObject& object)
{
  serializer.value1b(object.object);
  serializer.text1b(object.sourceSHA256, 64);
  serializer.text1b(object.targetSHA256, 64);
  serializer.value1b(object.convertsState);
}

// The remaining retained objects belong to the test datacenter provider.
inline constexpr size_t ProdigyRuntimeBPFHandoffMaximumObjects = 8;
static_assert(ProdigyRuntimeBPFHandoffMaximumObjects <= std::size(prodigyRetainedRuntimeObjects));

static inline bool prodigyRuntimeBPFHookMatchesObject(const ProdigyRuntimeBPFHandoffHook& hook)
{
  using Kind = ProdigyRuntimeBPFAttachKind;
  switch (hook.object)
  {
    case 0: return !hook.containerUUID && hook.kind == Kind::xdp;
    case 1: case 7: return !hook.containerUUID && hook.kind == Kind::tcxIngress;
    case 2: return !hook.containerUUID && hook.kind == Kind::tcxEgress;
    case 3: case 4: return hook.containerUUID && hook.kind == Kind::netkitPrimary;
    case 5: case 6: return hook.containerUUID && (hook.kind == Kind::netkitPeer || hook.kind == Kind::tcxIngress);
    default: return false;
  }
}

struct ProdigyRuntimeBPFHandoffJournal {
  uint128_t clusterUUID = 0, operationID = 0;
  String operationBindingSHA256 = {}, sourceBundleSHA256 = {}, targetBundleSHA256 = {};
  ProdigyRuntimeBPFHandoffPhase phase = ProdigyRuntimeBPFHandoffPhase::prepared;
  Vector<ProdigyRuntimeBPFHandoffObject> objects;
  Vector<ProdigyRuntimeBPFHandoffHook> hooks;

  bool valid(void) const
  {
    using Phase = ProdigyRuntimeBPFHandoffPhase;
    using HookPhase = ProdigyRuntimeBPFHookPhase;
    if (!clusterUUID || !operationID || !prodigyIsSHA256HexDigest(operationBindingSHA256) ||
        !prodigyIsSHA256HexDigest(sourceBundleSHA256) || !prodigyIsSHA256HexDigest(targetBundleSHA256) ||
        sourceBundleSHA256 == targetBundleSHA256 || phase > Phase::committed ||
        objects.empty() || objects.size() > ProdigyRuntimeBPFHandoffMaximumObjects ||
        hooks.size() > ProdigyRuntimeBPFHandoffMaximumHooks)
    {
      return false;
    }
    // A changed variant need not be active on this machine.
    std::array<bool, ProdigyRuntimeBPFHandoffMaximumObjects> bound = {};
    for (const auto& object : objects)
    {
      if (object.object >= bound.size() || bound[object.object] || object.convertsState > 1 ||
          !prodigyIsSHA256HexDigest(object.sourceSHA256) || !prodigyIsSHA256HexDigest(object.targetSHA256) ||
          object.sourceSHA256 == object.targetSHA256) return false;
      bound[object.object] = true;
    }

    struct Device { uint128_t owner; unsigned kinds; };
    std::map<uint32_t, Device> devices;
    for (const auto& hook : hooks)
    {
      if (hook.object >= bound.size() || !bound[hook.object] || !prodigyRuntimeBPFHookMatchesObject(hook) ||
          !hook.ifindex || !hook.predecessorProgramID || !hook.successorProgramID ||
          hook.predecessorProgramID == ProdigyRuntimeBPFHookUnreadable ||
          hook.successorProgramID == ProdigyRuntimeBPFHookUnreadable ||
          hook.predecessorProgramID == hook.successorProgramID || hook.phase > HookPhase::closed)
        return false;

      auto& device = devices.try_emplace(hook.ifindex, Device{hook.containerUUID, 0}).first->second;
      const unsigned bit = 1u << unsigned(hook.kind);
      if (device.owner != hook.containerUUID || (device.kinds & bit)) return false;
      device.kinds |= bit;

      // A restart can reverse an in-flight operation, so either moving
      // phase may contain a mixture of prepared, swapped and restored hooks.
      if (phase == Phase::prepared && hook.phase != HookPhase::prepared) return false;
      if (hook.phase == HookPhase::closed)
      {
        if (!hook.containerUUID) return false;
        continue;
      }
      if ((phase == Phase::verified || phase == Phase::committed) && hook.phase != HookPhase::swapped) return false;
      if (phase == Phase::rolledBack && hook.phase != HookPhase::restored) return false;
    }
    return true;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyRuntimeBPFHandoffJournal& journal)
{
  serializer.value16b(journal.clusterUUID);
  serializer.value16b(journal.operationID);
  serializer.text1b(journal.operationBindingSHA256, 64);
  serializer.text1b(journal.sourceBundleSHA256, 64);
  serializer.text1b(journal.targetBundleSHA256, 64);
  serializer.value1b(journal.phase);
  serializer.container(journal.objects, ProdigyRuntimeBPFHandoffMaximumObjects, [](auto& nested, auto& object) { nested.object(object); });
  serializer.container(journal.hooks, ProdigyRuntimeBPFHandoffMaximumHooks, [](auto& nested, auto& hook) { nested.object(hook); });
}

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
    if (now == other)
    {
      // The compare-and-swap's result is read back either way: a refusal may
      // still leave the hook where it should be after a concurrent restore.
      (void)backend.exchange(hook, other, want);
      now = backend.attached(hook);
    }
    if (now == 0 && hook.containerUUID)
    {
      // The device left with its container; nothing is attached to swap.
      hook.phase = ProdigyRuntimeBPFHookPhase::closed;
      if (!backend.persist(journal, failure)) return false;
      continue;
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
  if (journal.phase != ProdigyRuntimeBPFHandoffPhase::prepared || !journal.valid())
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
// journal may already have lost its pins. Verify without trying to swap.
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
    for (const auto& hook : journal.hooks)
    {
      if (hook.phase == ProdigyRuntimeBPFHookPhase::closed) continue;
      const uint32_t now = backend.attached(hook);
      if (now == 0 && hook.containerUUID) continue;
      if (now != hook.successorProgramID)
      {
        failure.snprintf<"committed runtime BPF hook {} on ifindex {itoa} holds program {itoa}, expected {itoa}"_ctv>(
            prodigyRetainedRuntimeObjectName(hook.object), hook.ifindex, now, hook.successorProgramID);
        return ProdigyRuntimeBPFHandoffOutcome::failed;
      }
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
