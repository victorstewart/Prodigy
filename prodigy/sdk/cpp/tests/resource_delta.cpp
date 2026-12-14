// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// The resize adoption frame (ContainerTopic::resourceDelta) and the ready
// frame's declaration (ContainerTopic::healthy): fixture decode and byte-equal
// encode, strict rejection, every answer the hub can give, the re-sent answer
// after a ready frame and on a repeated request, and the undeclared path.

#include "../neuron_hub.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace {
std::vector<std::uint8_t> readFixture(const char *name)
{
  const std::filesystem::path path = std::filesystem::path(PRODIGY_SDK_FIXTURES_DIR) / name;
  std::ifstream input(path, std::ios::binary);
  if (input.good() == false)
  {
    return {};
  }

  return std::vector<std::uint8_t>(
      std::istreambuf_iterator<char>(input),
      std::istreambuf_iterator<char>());
}

int failures = 0;

void expect(bool condition, const std::string& message)
{
  if (condition == false)
  {
    std::cerr << "FAIL: " << message << '\n';
    failures += 1;
  }
}

class RecordingDispatch : public ProdigySDK::Dispatch {
public:

  std::vector<ProdigySDK::ResourceDelta> requests;

  void resourceDelta(ProdigySDK::NeuronHub& hub, const ProdigySDK::ResourceDelta& delta) override
  {
    (void)hub;
    requests.push_back(delta);
  }
};

ProdigySDK::MessageFrame resourceDeltaFrame(const char *payloadFixture)
{
  return ProdigySDK::MessageFrame {ProdigySDK::ContainerTopic::resourceDelta, readFixture(payloadFixture)};
}

// The frames the hub queued since the last drain, as frames.
std::vector<ProdigySDK::MessageFrame> drained(ProdigySDK::NeuronHub& hub)
{
  std::vector<ProdigySDK::Bytes> bytes;
  std::vector<ProdigySDK::MessageFrame> frames;
  if (hub.drainQueuedResponseBytes(bytes) != ProdigySDK::Result::ok)
  {
    failures += 1;
    return frames;
  }

  for (const ProdigySDK::Bytes& frameBytes : bytes)
  {
    ProdigySDK::MessageFrame frame;
    if (ProdigySDK::parseMessageFrame(frameBytes, frame) != ProdigySDK::Result::ok)
    {
      failures += 1;
      continue;
    }
    frames.push_back(std::move(frame));
  }
  return frames;
}

bool sameFrame(const ProdigySDK::MessageFrame& frame, ProdigySDK::ContainerTopic topic, const char *payloadFixture)
{
  return frame.topic == topic && frame.payload == readFixture(payloadFixture);
}

ProdigySDK::ResourceDelta decoded(const char *payloadFixture)
{
  ProdigySDK::ResourceDelta delta;
  expect(ProdigySDK::decodeResourceDeltaPayload(readFixture(payloadFixture), delta) == ProdigySDK::Result::ok, std::string("decode ") + payloadFixture);
  return delta;
}

void testCodec(void)
{
  using namespace ProdigySDK;

  expect(static_cast<std::uint16_t>(ContainerTopic::resourceDelta) == 8, "resourceDelta is topic 8");
  expect(static_cast<std::uint16_t>(ContainerTopic::healthy) == 6, "healthy is topic 6");

  ResourceDelta request = decoded("payload.resource_delta.request_dedicated.bin");
  ResourceDelta expected;
  expected.deltaID = 41;
  expected.logicalCores = 6;
  expected.cpuMillis = 6000;
  expected.memoryMB = 2048;
  expected.storageMB = 8192;
  expected.lowCPU = 2;
  expected.highCPU = 7;
  expected.graceSeconds = 45;
  expect(request == expected, "dedicated request fields");
  expect(readFixture("payload.resource_delta.request_dedicated.bin").size() == 37, "a request is 37 bytes");

  ResourceDelta shared = decoded("payload.resource_delta.request_shared.bin");
  expect(shared.deltaID == 42 && shared.cpuMode == ResourceDeltaCPUMode::shared && shared.logicalCores == 2 &&
             shared.cpuMillis == 1500 && shared.memoryMB == 1024 && shared.storageMB == 4096 && shared.lowCPU == 0 &&
             shared.highCPU == 0 && shared.isDownscale && shared.graceSeconds == 30,
         "shared request fields");

  ResourceDelta belowAllocated = decoded("payload.resource_delta.rejected_below_allocated.bin");
  expect(belowAllocated.phase == ResourceDeltaPhase::rejected && belowAllocated.reasonCode == ResourceDeltaReasonCode::belowAllocated &&
             belowAllocated.reason == "storage below allocated",
         "below-allocated rejection fields");

  for (const char *name : {
           "payload.resource_delta.request_dedicated.bin",
           "payload.resource_delta.request_shared.bin",
           "payload.resource_delta.adopted.bin",
           "payload.resource_delta.rejected_unspecified.bin",
           "payload.resource_delta.rejected_relaunch_required.bin",
           "payload.resource_delta.rejected_below_allocated.bin",
           "payload.resource_delta.deferred.bin",
       })
  {
    Bytes encoded;
    expect(buildResourceDeltaPayload(encoded, decoded(name)) == Result::ok && encoded == readFixture(name), std::string("re-encode ") + name);
  }

  const std::pair<const char *, const char *> frames[] = {
      {"frame.resource_delta.request_dedicated.bin", "payload.resource_delta.request_dedicated.bin"},
      {"frame.resource_delta.adopted.bin", "payload.resource_delta.adopted.bin"},
      {"frame.resource_delta.rejected_below_allocated.bin", "payload.resource_delta.rejected_below_allocated.bin"},
      {"frame.resource_delta.deferred.bin", "payload.resource_delta.deferred.bin"},
  };
  for (const auto& [frameName, payloadName] : frames)
  {
    Bytes built;
    expect(buildResourceDeltaFrame(built, decoded(payloadName)) == Result::ok && built == readFixture(frameName), std::string("build ") + frameName);
  }

  ResizeAdoptionDeclaration declaration;
  expect(decodeResizeAdoptionDeclarationPayload(readFixture("payload.healthy.declared.bin"), declaration) == Result::ok &&
             declaration == ResizeAdoptionDeclaration {true, 45},
         "declared declaration");
  expect(decodeResizeAdoptionDeclarationPayload(readFixture("payload.healthy.undeclared.bin"), declaration) == Result::ok &&
             declaration == ResizeAdoptionDeclaration {false, 30},
         "undeclared declaration");
  Bytes ready;
  expect(buildReadyFrame(ready) == Result::ok && ready == readFixture("frame.healthy.undeclared.bin"), "undeclared ready frame");
  expect(buildReadyFrame(ready, ResizeAdoptionDeclaration {true, 45}) == Result::ok && ready == readFixture("frame.healthy.declared.bin"), "declared ready frame");
  expect(buildReadyFrame(ready, ResizeAdoptionDeclaration {true, 601}) == Result::argument, "a 601 s timeout is refused");
  expect(decodeResizeAdoptionDeclarationPayload(Bytes {1, 1, 0, 0}, declaration) == Result::protocol, "a zero declared timeout is refused");

  // Malformed requests: old version, zero deltaID, a reason code on a
  // request, a shared CPU range, an inverted dedicated range, trailing and
  // missing bytes.
  const Bytes requestBytes = readFixture("payload.resource_delta.request_dedicated.bin");
  std::vector<Bytes> rejects;
  auto mutated = [&](auto mutate) {
    Bytes bytes = requestBytes;
    mutate(bytes);
    rejects.push_back(bytes);
  };
  mutated([](Bytes& bytes) { bytes[0] = 1; });
  mutated([](Bytes& bytes) { std::fill(bytes.begin() + 2, bytes.begin() + 10, 0); });
  mutated([](Bytes& bytes) { bytes[34] = 1; });
  mutated([](Bytes& bytes) { bytes[10] = 1; });
  mutated([](Bytes& bytes) { bytes[25] = 9; bytes[26] = 0; });
  mutated([](Bytes& bytes) { bytes.push_back(0); });
  mutated([](Bytes& bytes) { bytes.pop_back(); });
  for (std::size_t index = 0; index < rejects.size(); ++index)
  {
    ResourceDelta delta;
    expect(decodeResourceDeltaPayload(rejects[index], delta) == Result::protocol, "malformed request " + std::to_string(index) + " is refused");
  }

  ResourceDelta tooLong = request;
  tooLong.phase = ResourceDeltaPhase::rejected;
  tooLong.reason.assign(257, 'x');
  Bytes encoded;
  expect(buildResourceDeltaPayload(encoded, tooLong) == Result::argument, "a reason over 256 bytes is refused");

  // Topic 11 carried the retired ack; the hub refuses it.
  RecordingDispatch dispatch;
  NeuronHub hub(&dispatch, ContainerParameters {});
  std::vector<MessageFrame> responses;
  expect(hub.handleFrame(MessageFrame {ContainerTopic::reserved11, Bytes {1}}, responses) == Result::protocol, "topic 11 is refused");
}

void testDeclaredHub(void)
{
  using namespace ProdigySDK;

  ContainerParameters startup;
  startup.logicalCores = 4;
  startup.memoryMB = 1024;
  startup.storageMB = 4096;
  startup.lowCPU = 2;
  startup.highCPU = 5;
  RecordingDispatch dispatch;
  NeuronHub hub(&dispatch, startup);
  std::vector<MessageFrame> responses;

  expect(hub.declareResizeAdoption(0) == Result::argument && hub.declareResizeAdoption(601) == Result::argument, "declaration timeout bounds");
  expect(hub.declareResizeAdoption(45) == Result::ok, "declare resize adoption");
  hub.queueReady();
  std::vector<MessageFrame> frames = drained(hub);
  expect(frames.size() == 1 && sameFrame(frames[0], ContainerTopic::healthy, "payload.healthy.declared.bin"), "declared ready frame");
  expect(hub.adoptResourceDelta(41, 6, 6000, 2048, 8192) == Result::argument, "no answer without a pending request");

  expect(hub.handleFrame(resourceDeltaFrame("payload.resource_delta.request_dedicated.bin"), responses) == Result::ok && responses.empty(), "request accepted");
  expect(dispatch.requests.size() == 1 && dispatch.requests[0] == decoded("payload.resource_delta.request_dedicated.bin"), "request dispatched");
  expect(hub.parameters.memoryMB == 1024, "declared request leaves parameters alone");
  expect(hub.adoptResourceDelta(40, 6, 6000, 2048, 8192) == Result::argument, "no answer for another deltaID");

  struct Answer {
    const char *fixture;
    Result result;
  };
  const Answer answers[] = {
      {"payload.resource_delta.rejected_unspecified.bin", hub.rejectResourceDelta(41, "not now")},
      {"payload.resource_delta.rejected_relaunch_required.bin", hub.rejectResourceDelta(41, "caches sized at start", ResourceDeltaReasonCode::relaunchRequired)},
      {"payload.resource_delta.rejected_below_allocated.bin", hub.rejectResourceDelta(41, "storage below allocated", ResourceDeltaReasonCode::belowAllocated)},
      {"payload.resource_delta.deferred.bin", hub.deferResourceDelta(41, "workers quiescing")},
      {"payload.resource_delta.adopted.bin", hub.adoptResourceDelta(41, 5, 5000, 2048, 8192)},
  };
  frames = drained(hub);
  expect(frames.size() == std::size(answers), "one frame per answer");
  for (std::size_t index = 0; index < std::size(answers) && index < frames.size(); ++index)
  {
    expect(answers[index].result == Result::ok && sameFrame(frames[index], ContainerTopic::resourceDelta, answers[index].fixture), std::string("answer ") + answers[index].fixture);
  }
  expect(hub.parameters.logicalCores == 5 && hub.parameters.memoryMB == 2048 && hub.parameters.storageMB == 8192 &&
             hub.parameters.lowCPU == 2 && hub.parameters.highCPU == 7,
         "adoption updates parameters");

  // A new connection: the ready frame, then the latest answer.
  hub.queueReady();
  frames = drained(hub);
  expect(frames.size() == 2 && sameFrame(frames[0], ContainerTopic::healthy, "payload.healthy.declared.bin") &&
             sameFrame(frames[1], ContainerTopic::resourceDelta, "payload.resource_delta.adopted.bin"),
         "ready frame then the latest answer");
  Bytes signalled;
  Bytes expectedSignal = readFixture("frame.healthy.declared.bin");
  Bytes adoptedFrame = readFixture("frame.resource_delta.adopted.bin");
  expectedSignal.insert(expectedSignal.end(), adoptedFrame.begin(), adoptedFrame.end());
  expect(hub.signalReady(signalled) == Result::ok && signalled == expectedSignal, "signalReady bytes carry the latest answer");

  // The Neuron re-sends the pending request: same deltaID, same resize.
  expect(hub.handleFrame(resourceDeltaFrame("payload.resource_delta.request_dedicated.bin"), responses) == Result::ok &&
             responses.size() == 1 && sameFrame(responses[0], ContainerTopic::resourceDelta, "payload.resource_delta.adopted.bin") &&
             dispatch.requests.size() == 1,
         "repeated request re-sends the answer without dispatch");
  responses.clear();
  expect(hub.handleFrame(resourceDeltaFrame("payload.resource_delta.deferred.bin"), responses) == Result::ok && responses.empty() &&
             dispatch.requests.size() == 1,
         "an answer-phase frame from the Neuron is ignored");

  // A new deltaID replaces the pending one and clears the old answer.
  expect(hub.handleFrame(resourceDeltaFrame("payload.resource_delta.request_shared.bin"), responses) == Result::ok &&
             responses.empty() && dispatch.requests.size() == 2,
         "new request dispatched");
  expect(hub.adoptResourceDelta(41, 5, 5000, 2048, 8192) == Result::argument, "the old deltaID is no longer pending");
  hub.queueReady();
  frames = drained(hub);
  expect(frames.size() == 1 && sameFrame(frames[0], ContainerTopic::healthy, "payload.healthy.declared.bin"), "new request clears the old answer");
  expect(hub.adoptResourceDelta(42, 2, 1500, 1024, 4096) == Result::ok, "adopt shared request");
  frames = drained(hub);
  ResourceDelta sharedAnswer;
  ResourceDelta sharedExpected = decoded("payload.resource_delta.request_shared.bin");
  sharedExpected.phase = ResourceDeltaPhase::adopted;
  expect(frames.size() == 1 && decodeResourceDeltaPayload(frames[0].payload, sharedAnswer) == Result::ok && sharedAnswer == sharedExpected,
         "shared adoption echoes the request");
  expect(hub.parameters.logicalCores == 2 && hub.parameters.lowCPU == 2 && hub.parameters.highCPU == 7, "shared adoption keeps the CPU range");
}

void testUndeclaredHub(void)
{
  using namespace ProdigySDK;

  RecordingDispatch dispatch;
  NeuronHub hub(&dispatch, ContainerParameters {});
  std::vector<MessageFrame> responses;
  hub.queueReady();
  std::vector<MessageFrame> frames = drained(hub);
  expect(frames.size() == 1 && sameFrame(frames[0], ContainerTopic::healthy, "payload.healthy.undeclared.bin"), "undeclared ready frame");
  expect(hub.handleFrame(resourceDeltaFrame("payload.resource_delta.request_dedicated.bin"), responses) == Result::ok && responses.empty() &&
             dispatch.requests.size() == 1,
         "undeclared request dispatched");
  expect(hub.parameters.logicalCores == 6 && hub.parameters.memoryMB == 2048 && hub.parameters.storageMB == 8192 &&
             hub.parameters.lowCPU == 2 && hub.parameters.highCPU == 7,
         "undeclared request applies the target");
}
} // namespace

int main(void)
{
  testCodec();
  testDeclaredHub();
  testUndeclaredHub();
  if (failures != 0)
  {
    std::cerr << failures << " resource delta checks failed\n";
    return 1;
  }

  std::cout << "cpp resource delta tests passed\n";
  return 0;
}
