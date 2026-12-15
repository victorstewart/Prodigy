#pragma once

// Mothership's single-site source baseline. Existing records must remain
// readable even when their protocol no longer admits new operations.

#include <cstdint>

#include <networking/includes.h>
#include <prodigy/types.h>

// Mothership and the Brain share one authenticated request and response
// envelope. It contains no fault authority.
class MothershipStatefulStoreSourceBaselineExchange {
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
static void serialize(S&& serializer, MothershipStatefulStoreSourceBaselineExchange& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt);
  serializer.value1b(value.success); serializer.value1b(value.completed); serializer.text1b(value.failure, 1024); }
static inline bool mothershipStatefulStoreSourceBaselineExchangeRequestValid(
    const MothershipStatefulStoreSourceBaselineExchange& value)
{ return value.protocolVersion == MothershipStatefulStoreSourceBaselineExchange::version &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
      prodigyStatefulStoreSourceBaselineReceiptEmpty(value.receipt) && !value.success && !value.completed && value.failure.empty(); }
static inline bool mothershipStatefulStoreSourceBaselineExchangeResponseValid(
    const MothershipStatefulStoreSourceBaselineExchange& request, const MothershipStatefulStoreSourceBaselineExchange& response)
{
  if (response.protocolVersion != MothershipStatefulStoreSourceBaselineExchange::version || !response.success ||
      !prodigyStatefulStoreSourceBaselineCommandSameOperation(request.command, response.command)) return false;
  if (request.command.action == ProdigyStatefulStoreSourceBaselineAction::execute)
    return !response.completed && prodigyStatefulStoreSourceBaselineReceiptEmpty(response.receipt);
  return response.completed && prodigyStatefulStoreSourceBaselineReceiptMatches(request.command, response.receipt);
}

// Keep existing callers on the shared exchange and validation path.
using MothershipNametagSourceBaselineExchange = MothershipStatefulStoreSourceBaselineExchange;
[[maybe_unused]] static constexpr auto& mothershipNametagSourceBaselineExchangeResponseValid =
    mothershipStatefulStoreSourceBaselineExchangeResponseValid;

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
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) && value.command.action == ProdigyStatefulStoreSourceBaselineAction::execute; }
template <typename S>
static void serialize(S&& serializer, MothershipStatefulStoreSourceBaselineRecord& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt); }
static inline bool mothershipStatefulStoreSourceBaselineRecordValid(const MothershipStatefulStoreSourceBaselineRecord& value)
{ return value.protocolVersion == MothershipStatefulStoreSourceBaselineRecord::version &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
      value.command.action == ProdigyStatefulStoreSourceBaselineAction::execute &&
      prodigyStatefulStoreSourceBaselineReceiptMatches(value.command, value.receipt); }

// The registry validates the records above before checking these first-write
// rules. Exact replays use stored bytes, including legacy multi-shard intents.
static inline bool mothershipStatefulStoreSourceBaselineCanStart(
    const MothershipStatefulStoreSourceBaselineIntent& proposed, String *failure)
{
  if (proposed.command.protocolVersion == proposed.command.singleShardVersion) return true;
  if (failure) failure->assign("new Nametag source baseline requires the single-shard protocol"_ctv);
  return false;
}

static inline bool mothershipStatefulStoreSourceBaselineCanComplete(
    const MothershipStatefulStoreSourceBaselineRecord& requested,
    const MothershipStatefulStoreSourceBaselineIntent *admitted, String *failure)
{
  // The receipt alone does not carry the deployment IDs of all five stores.
  if (admitted && prodigyStatefulStoreSourceBaselineCommandSameOperation(requested.command, admitted->command)) return true;
  if (failure && failure->empty()) failure->assign("source baseline receipt requires its exact admitted intent"_ctv);
  return false;
}
