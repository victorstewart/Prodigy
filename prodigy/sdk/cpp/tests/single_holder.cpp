// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// The single-holder notice (ContainerTopic::singleHolder): fixture decode, the
// Dispatch event and NeuronHub getter, latest wins, an unlisted service, and
// strict rejection with no event or state change.

#include "../neuron_hub.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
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

void expect(bool condition, const char *message)
{
  if (condition == false)
  {
    std::cerr << "FAIL: " << message << '\n';
    failures += 1;
  }
}

struct SingleHolderEvent {
  std::uint64_t service = 0;
  std::uint64_t generation = 0;
  bool isHolder = false;
};

class RecordingDispatch : public ProdigySDK::Dispatch {
public:

  std::vector<SingleHolderEvent> events;

  void singleHolder(ProdigySDK::NeuronHub& hub, std::uint64_t service, std::uint64_t generation, bool isHolder) override
  {
    (void)hub;
    events.push_back(SingleHolderEvent {service, generation, isHolder});
  }
};

constexpr std::uint64_t storeService = 0x0102010000000001ULL;
constexpr std::uint64_t clientsService = 0x1122010000000000ULL;

void expectState(const ProdigySDK::NeuronHub& hub, std::uint64_t service, bool known, std::uint64_t generation, bool isHolder, const char *message)
{
  ProdigySDK::SingleHolderState state = hub.singleHolderState(service);
  expect(state.known == known && state.generation == generation && state.isHolder == isHolder, message);
}
} // namespace

int main()
{
  const ProdigySDK::Bytes payload = readFixture("payload.single_holder.holder.bin");
  const ProdigySDK::Bytes frameBytes = readFixture("frame.single_holder.holder.bin");
  expect(payload.size() == ProdigySDK::SingleHolderNoticeBytes, "single holder payload fixture size");

  ProdigySDK::SingleHolderNotice notice;
  expect(ProdigySDK::decodeSingleHolderNotice(payload, notice) == ProdigySDK::Result::ok, "single holder payload fixture rejected");
  expect(notice == ProdigySDK::SingleHolderNotice {storeService, 7, true}, "unexpected single holder fixture notice");

  ProdigySDK::Bytes encoded;
  ProdigySDK::encodeSingleHolderNotice(notice, encoded);
  expect(encoded == payload, "single holder notice encode mismatch");

  ProdigySDK::Bytes built;
  expect(ProdigySDK::buildMessageFrame(built, ProdigySDK::ContainerTopic::singleHolder, payload) == ProdigySDK::Result::ok, "build single holder frame failed");
  expect(built == frameBytes, "built single holder frame fixture mismatch");

  ProdigySDK::MessageFrame frame;
  expect(ProdigySDK::parseMessageFrame(frameBytes, frame) == ProdigySDK::Result::ok, "single holder frame fixture rejected");
  expect(frame.topic == ProdigySDK::ContainerTopic::singleHolder && std::uint16_t(frame.topic) == 38, "unexpected single holder topic");
  expect(frame.payload == payload, "single holder frame payload mismatch");

  ProdigySDK::ContainerParameters parameters;
  parameters.advertises.push_back(ProdigySDK::AdvertisedPort {clientsService, 19111});
  parameters.advertises.push_back(ProdigySDK::AdvertisedPort {storeService, 19112});
  RecordingDispatch dispatch;
  ProdigySDK::NeuronHub hub(&dispatch, parameters);
  std::vector<ProdigySDK::MessageFrame> responses;

  expectState(hub, storeService, false, 0, false, "single holder state known before any notice");
  expect(hub.handleFrame(frame, responses) == ProdigySDK::Result::ok, "single holder frame not handled");
  expect(responses.empty(), "single holder frame should not auto-respond");
  expect(dispatch.events.size() == 1, "single holder event missing");
  if (dispatch.events.size() == 1)
  {
    const SingleHolderEvent& event = dispatch.events[0];
    expect(event.service == storeService && event.generation == 7 && event.isHolder, "unexpected single holder event");
  }
  expectState(hub, storeService, true, 7, true, "unexpected single holder state");
  expectState(hub, clientsService, false, 0, false, "clients should have no single holder state");

  // Wrong size (17, 19), version 2, is_holder 2, generation 0, service 0.
  for (int index = 0; index < 6; ++index)
  {
    ProdigySDK::MessageFrame bad {ProdigySDK::ContainerTopic::singleHolder, payload};
    switch (index)
    {
      case 0: bad.payload.resize(17); break;
      case 1: bad.payload.push_back(0); break;
      case 2: bad.payload[0] = 2; break;
      case 3: bad.payload[17] = 2; break;
      case 4: std::fill(bad.payload.begin() + 9, bad.payload.begin() + 17, std::uint8_t(0)); break;
      default: std::fill(bad.payload.begin() + 1, bad.payload.begin() + 9, std::uint8_t(0)); break;
    }
    expect(ProdigySDK::decodeSingleHolderNotice(bad.payload, notice) == ProdigySDK::Result::protocol, "malformed single holder notice decoded");
    expect(hub.handleFrame(bad, responses) == ProdigySDK::Result::protocol, "malformed single holder frame accepted");
  }
  expect(dispatch.events.size() == 1, "malformed single holder notice dispatched");
  expectState(hub, storeService, true, 7, true, "malformed single holder notice changed state");

  // Latest wins: the ex-holder learns it lost the role.
  ProdigySDK::MessageFrame lost {ProdigySDK::ContainerTopic::singleHolder, payload};
  lost.payload[9] = 8;
  lost.payload[17] = 0;
  expect(hub.handleFrame(lost, responses) == ProdigySDK::Result::ok, "lost single holder notice rejected");
  expectState(hub, storeService, true, 8, false, "latest single holder notice should win");

  // A service missing from the advertises table still delivers.
  lost.payload[1] = 2;
  expect(hub.handleFrame(lost, responses) == ProdigySDK::Result::ok, "unlisted single holder notice rejected");
  expect(dispatch.events.size() == 3 && dispatch.events[2].service == storeService + 1, "unlisted single holder notice should deliver");
  expectState(hub, storeService, true, 8, false, "unlisted notice changed the store state");

  if (failures != 0)
  {
    return 1;
  }

  std::cout << "cpp single holder test passed\n";
  return 0;
}
