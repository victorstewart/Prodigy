#pragma once

// Mothership's single-site Nametag source baseline: the authenticated request,
// response and durable records for one source-population operation.

#include <cstdint>

#include <networking/includes.h>
#include <prodigy/types.h>

// A source baseline is the single-site Nametag source-population exchange
// between Mothership and the cluster's Brain. It contains no fault authority.
class MothershipNametagSourceBaselineExchange {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ProdigyStatefulStoreSourceBaselineCommand command;
  ProdigyStatefulStoreSourceBaselineReceipt receipt;
  bool success = false;
  bool completed = false;
  String failure;
};
template <typename S>
static void serialize(S&& serializer, MothershipNametagSourceBaselineExchange& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt);
  serializer.value1b(value.success); serializer.value1b(value.completed); serializer.text1b(value.failure, 1024); }
static inline bool mothershipStatefulStoreSourceBaselineExchangeRequestValid(
    const MothershipNametagSourceBaselineExchange& value)
{ return value.protocolVersion == MothershipNametagSourceBaselineExchange::version &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
      prodigyStatefulStoreSourceBaselineReceiptEmpty(value.receipt) && !value.success && !value.completed && value.failure.empty(); }
static inline bool mothershipNametagSourceBaselineExchangeResponseValid(
    const MothershipNametagSourceBaselineExchange& request, const MothershipNametagSourceBaselineExchange& response)
{
  if (response.protocolVersion != MothershipNametagSourceBaselineExchange::version || !response.success ||
      !prodigyNametagSourceBaselineCommandSameOperation(request.command, response.command)) return false;
  if (request.command.action == ProdigyNametagSourceBaselineAction::execute)
    return !response.completed && prodigyStatefulStoreSourceBaselineReceiptEmpty(response.receipt);
  return response.completed && prodigyStatefulStoreSourceBaselineReceiptMatches(request.command, response.receipt);
}

class MothershipStatefulStoreSourceBaselineRecord {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ProdigyStatefulStoreSourceBaselineCommand command;
  ProdigyStatefulStoreSourceBaselineReceipt receipt;
};
class MothershipStatefulStoreSourceBaselineIntent {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  // The registered EWR name is an immutable caller input, while the UUID in
  // command is the resolved identity used on the wire.
  String ewrClusterName;
  uint32_t deadlineSeconds = 0;
  ProdigyStatefulStoreSourceBaselineCommand command;
};
template <typename S>
static void serialize(S&& serializer, MothershipStatefulStoreSourceBaselineIntent& value)
{ serializer.value4b(value.protocolVersion); serializer.text1b(value.ewrClusterName, 256); serializer.value4b(value.deadlineSeconds); serializer.object(value.command); }
static inline bool mothershipStatefulStoreSourceBaselineIntentValid(const MothershipStatefulStoreSourceBaselineIntent& value)
{ return value.protocolVersion == MothershipStatefulStoreSourceBaselineIntent::version && !value.ewrClusterName.empty() && value.deadlineSeconds != 0 && value.deadlineSeconds <= 3600 &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) && value.command.action == ProdigyNametagSourceBaselineAction::execute; }
template <typename S>
static void serialize(S&& serializer, MothershipStatefulStoreSourceBaselineRecord& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt); }
static inline bool mothershipStatefulStoreSourceBaselineRecordValid(const MothershipStatefulStoreSourceBaselineRecord& value)
{ return value.protocolVersion == MothershipStatefulStoreSourceBaselineRecord::version &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
      value.command.action == ProdigyNametagSourceBaselineAction::execute &&
      prodigyStatefulStoreSourceBaselineReceiptMatches(value.command, value.receipt); }
