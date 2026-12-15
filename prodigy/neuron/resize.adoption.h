#pragma once

#include <prodigy/wire.h>

// The Neuron's decisions for one container's in-place resize (the resize
// adoption contract). This owner holds no descriptors and runs no system
// calls: each event returns the actions the Neuron then performs, in order:
// cancel the timer, revert, apply, send, arm the timer, reply.
//
// - Undeclared container: apply the grant, then complete. The request is
//   still sent so the container learns its new grant.
// - Upscale: apply (grow) first, then ask. A rejection reverts CPU and memory
//   to the previous grant. A timeout reverts them only when memory.current is
//   below the previous grant with a margin; otherwise the grant stays,
//   reported as granted but not adopted. Storage never shrinks.
// - Downscale: ask first; apply (shrink) only after an adopted answer that
//   meets the target. A rejection or timeout leaves the cgroup untouched.
// - Deferred: the timer does not run while the latest answer is deferred; a
//   later adopted answer that does not yet meet the target restarts it.
// - Only the pending deltaID is answered; other ids are ignored.
// - Before the container's first ready frame its declaration is unknown: the
//   request waits for that frame, and the timer starts there, not at send.

struct ProdigyResizeGrant {
  uint16_t cores = 0;
  uint32_t cpuMillis = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;

  bool operator==(const ProdigyResizeGrant&) const = default;

  static ProdigyResizeGrant of(const ProdigyWire::ResourceDelta& delta)
  {
    return {delta.nLogicalCores, delta.cpuMillis, delta.memoryMB, delta.storageMB};
  }
};

// ProdigyResizeOutcome (prodigy/types.h) is what each resize concluded.

class ProdigyResizeAdoption {
public:

  struct Action {
    bool cancelTimer = false;
    bool revert = false;       // put CPU and memory back to the previous grant
    bool apply = false;        // apply the target (async); then call applied()
    bool send = false;         // send the request to the container
    bool armTimer = false;
    bool reply = false;        // report outcome to the Brain
    bool finished = false;     // this resize is over
    ProdigyResizeOutcome outcome = ProdigyResizeOutcome::notDeclared;
    bool granted = false;      // the cgroup holds the target after this action
    ProdigyWire::ResourceDeltaReasonCode reasonCode = ProdigyWire::ResourceDeltaReasonCode::unspecified;
    String reason;
  };

  enum class Stage : uint8_t { awaitingReady, applying, asking, finished };

  ProdigyWire::ResourceDelta request = {};
  ProdigyResizeGrant previous = {};
  bool declared = false;
  uint16_t timeoutSeconds = ProdigyWire::ResizeAdoptionDeclaration::defaultTimeoutSeconds;
  Stage stage = Stage::finished;
  bool timerRunning = false;
  bool deferred = false;
  // The cgroup holds the target (upscale after apply; downscale after the
  // shrink). Undeclared resizes apply once and finish.
  bool granted = false;
  ProdigyResizeGrant adopted = {};
  bool answered = false;

  ProdigyResizeGrant target(void) const { return ProdigyResizeGrant::of(request); }

  // Margin below the previous memory grant under which a timed-out upscale's
  // memory.current proves the container never used the growth.
  static uint64_t revertMarginMB(uint32_t previousMemoryMB)
  {
    return std::max<uint64_t>(16, previousMemoryMB / 16);
  }

  bool meetsTarget(const ProdigyResizeGrant& values) const
  {
    const ProdigyResizeGrant goal = target();
    if (request.isDownscale)
      return values.cores <= goal.cores && values.cpuMillis <= goal.cpuMillis && values.memoryMB <= goal.memoryMB &&
             values.storageMB <= goal.storageMB;
    return values.cores >= goal.cores && values.cpuMillis >= goal.cpuMillis && values.memoryMB >= goal.memoryMB &&
           values.storageMB >= goal.storageMB;
  }

  // declarationKnown: the container has sent a ready frame, so declaration
  // is its own. Otherwise the resize waits for containerReady().
  Action begin(const ProdigyWire::ResourceDelta& delta, const ProdigyResizeGrant& current,
               const ProdigyWire::ResizeAdoptionDeclaration& declaration, bool declarationKnown = true,
               uint32_t backgroundChildMemoryPercent = 0)
  {
    request = delta;
    request.phase = ProdigyWire::ResourceDeltaPhase::request;
    request.reasonCode = ProdigyWire::ResourceDeltaReasonCode::unspecified;
    request.reason.clear();
    previous = current;
    timerRunning = deferred = granted = answered = false;
    adopted = {};
    // The delta carries the parent budget only. Check the retained share
    // before asking the container to shrink or changing any resource.
    if (backgroundChildMemoryPercent)
    {
      ApplicationConfig targetConfig = {};
      targetConfig.memoryMB = request.memoryMB;
      targetConfig.backgroundChildMemoryPercent = backgroundChildMemoryPercent;
      if (!prodigyApplicationBackgroundChildValid(targetConfig))
      {
        stage = Stage::finished;
        Action action = {};
        action.reply = action.finished = true;
        action.outcome = ProdigyResizeOutcome::failed;
        action.reason.assign("invalid background child cgroup bounds"_ctv);
        return action;
      }
    }
    if (!declarationKnown)
    {
      stage = Stage::awaitingReady;
      return {};
    }
    return start(declaration);
  }

  Action start(const ProdigyWire::ResizeAdoptionDeclaration& declaration)
  {
    declared = declaration.acknowledgesResize;
    timeoutSeconds = declaration.adoptionTimeoutSeconds;
    timerRunning = deferred = granted = answered = false;
    adopted = {};
    Action action = {};
    if (!declared || !request.isDownscale)
    {
      stage = Stage::applying;
      action.apply = true;
      return action;
    }
    // Downscale: ask first; the cgroup stays as it is until adopted.
    stage = Stage::asking;
    action.send = true;
    action.armTimer = timerRunning = true;
    return action;
  }

  // The apply step finished. ok=false means the cgroup and storage still hold
  // what the Neuron reports (the step undoes its own partial work).
  Action applied(bool ok, const String& failure = {})
  {
    Action action = {};
    if (stage != Stage::applying) return action;
    if (!ok)
    {
      action.reply = action.finished = true;
      action.outcome = ProdigyResizeOutcome::failed;
      action.reason.assign(failure);
      stage = Stage::finished;
      return action;
    }
    granted = true;
    action.send = true;
    if (!declared || request.isDownscale)
    {
      // Undeclared: the Neuron's step is the resize. A downscale reaches
      // here only after the container adopted it.
      action.reply = action.finished = true;
      action.granted = true;
      action.outcome = declared ? ProdigyResizeOutcome::adopted : ProdigyResizeOutcome::notDeclared;
      // The container already has its answer; it needs no second request.
      if (declared) action.send = false;
      stage = Stage::finished;
      return action;
    }
    stage = Stage::asking;
    action.armTimer = timerRunning = true;
    return action;
  }

  Action answer(const ProdigyWire::ResourceDelta& reply)
  {
    Action action = {};
    if (stage != Stage::asking || reply.deltaID != request.deltaID ||
        reply.phase == ProdigyWire::ResourceDeltaPhase::request) return action;
    answered = true;
    if (reply.phase == ProdigyWire::ResourceDeltaPhase::deferred)
    {
      action.cancelTimer = timerRunning;
      timerRunning = false;
      if (deferred) return action;
      deferred = true;
      action.reply = true;
      action.granted = granted;
      action.outcome = ProdigyResizeOutcome::deferred;
      action.reasonCode = reply.reasonCode;
      action.reason.assign(reply.reason);
      return action;
    }
    if (reply.phase == ProdigyWire::ResourceDeltaPhase::rejected)
    {
      action.cancelTimer = timerRunning;
      timerRunning = false;
      // An upscale's grant goes back; a downscale was never applied.
      action.revert = granted;
      granted = false;
      action.reply = action.finished = true;
      action.outcome = ProdigyResizeOutcome::rejected;
      action.reasonCode = reply.reasonCode;
      action.reason.assign(reply.reason);
      stage = Stage::finished;
      return action;
    }
    adopted = ProdigyResizeGrant::of(reply);
    deferred = false;
    if (!meetsTarget(adopted))
    {
      // Partial progress: the timeout runs again from now.
      action.cancelTimer = timerRunning;
      action.armTimer = timerRunning = true;
      return action;
    }
    action.cancelTimer = timerRunning;
    timerRunning = false;
    if (request.isDownscale)
    {
      // Only now does the Neuron lower the cgroup.
      stage = Stage::applying;
      action.apply = true;
      return action;
    }
    action.reply = action.finished = true;
    action.granted = true;
    action.outcome = ProdigyResizeOutcome::adopted;
    stage = Stage::finished;
    return action;
  }

  // memoryCurrentMB: the container's memory.current when the timer fired.
  Action timedOut(uint64_t memoryCurrentMB)
  {
    Action action = {};
    if (stage != Stage::asking || !timerRunning) return action;
    timerRunning = false;
    if (granted && memoryCurrentMB <= previous.memoryMB &&
        previous.memoryMB - memoryCurrentMB >= revertMarginMB(previous.memoryMB))
    {
      action.revert = true;
      granted = false;
    }
    action.reply = action.finished = true;
    action.granted = granted;
    action.outcome = ProdigyResizeOutcome::timedOut;
    stage = Stage::finished;
    return action;
  }

  // The container connected again and sent its ready frame. The pending
  // request is sent again with the same deltaID. A container that no longer
  // declares adoption completes on the Neuron's own step.
  Action containerReady(const ProdigyWire::ResizeAdoptionDeclaration& declaration)
  {
    // The first ready frame: the request starts now, under that declaration.
    if (stage == Stage::awaitingReady) return start(declaration);
    Action action = {};
    if (stage != Stage::asking) return action;
    if (declaration.acknowledgesResize)
    {
      action.send = true;
      return action;
    }
    action.cancelTimer = timerRunning;
    timerRunning = false;
    declared = false;
    if (granted)
    {
      action.reply = action.finished = true;
      action.granted = true;
      action.outcome = ProdigyResizeOutcome::notDeclared;
      stage = Stage::finished;
      return action;
    }
    stage = Stage::applying;
    action.apply = true;
    return action;
  }
};

// The container's resize in flight and the newest one queued behind it. A
// request for the deltaID already held is the same resize: it is coalesced,
// and the container is asked again if it is being asked. A request for the
// deltaID that just finished is answered with the same reply, not reapplied.
class ProdigyResizeAdoptionQueue {
public:

  struct Queued {
    ProdigyWire::ResourceDelta request = {};
    uint8_t observationVersion = 0;
  };

  bool active = false;
  ProdigyResizeAdoption current = {};
  uint8_t currentObservationVersion = 0;
  bool hasNext = false;
  Queued next = {};
  // The last finished resize's deltaID and final reply.
  uint64_t finishedDeltaID = 0;
  ProdigyResizeAdoption::Action finishedReply = {};

  enum class Admission : uint8_t { start, coalesced, queued, finished };

  Admission admit(const ProdigyWire::ResourceDelta& request, uint8_t observationVersion)
  {
    if (!active && finishedDeltaID == request.deltaID)
    {
      if (observationVersion > currentObservationVersion) currentObservationVersion = observationVersion;
      return Admission::finished;
    }
    if (active && current.request.deltaID == request.deltaID)
    {
      if (observationVersion > currentObservationVersion) currentObservationVersion = observationVersion;
      return Admission::coalesced;
    }
    if (active)
    {
      if (hasNext && next.request.deltaID == request.deltaID) return Admission::coalesced;
      next.request = request;
      next.observationVersion = observationVersion;
      hasNext = true;
      return Admission::queued;
    }
    active = true;
    current = {};
    current.request = request;
    currentObservationVersion = observationVersion;
    return Admission::start;
  }

  // Ends the current resize with its final reply; true with the next request
  // when one waits.
  bool finish(const ProdigyResizeAdoption::Action& reply, Queued& upNext)
  {
    finishedDeltaID = current.request.deltaID;
    finishedReply = reply;
    active = false;
    current.stage = ProdigyResizeAdoption::Stage::finished;
    if (!hasNext) return false;
    upNext = std::move(next);
    next = {};
    hasNext = false;
    active = true;
    current = {};
    current.request = upNext.request;
    currentObservationVersion = upNext.observationVersion;
    return true;
  }
};
