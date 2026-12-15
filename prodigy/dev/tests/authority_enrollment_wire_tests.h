#pragma once

static void testAuthorityEnrollmentWire(Suite& suite)
{
  static_assert(uint8_t(BrainTopic::observeAuthorityElection) == 32 && uint8_t(BrainTopic::enrollApplicationIDs) == 33);
  static_assert(ProdigyApplicationIDEnrollmentCapability == (uint64_t(1) << 36));
  using Frame = ProdigyApplicationIDEnrollmentFrame;
  using Phase = ProdigyAuthorityEnrollment::Phase;
  auto ingress = [](String& bytes, bool extra = false, bool truncate = false) {
    String wire;
    if (extra) Message::construct(wire, BrainTopic::enrollApplicationIDs, bytes, uint8_t(1));
    else Message::construct(wire, BrainTopic::enrollApplicationIDs, bytes);
    auto *message = reinterpret_cast<Message *>(wire.data());
    return ProdigyIngressValidation::validateBrainPayload(
        message->topic, message->args, message->terminal() - (truncate ? 1 : 0));
  };
  auto roundtrip = [&](Frame& frame) {
    String bytes;
    Frame decoded = {};
    return frame.valid() && BitseryEngine::serialize(bytes, frame) && ingress(bytes) &&
           BitseryEngine::deserializeSafe(bytes, decoded) && decoded.nonce == frame.nonce &&
           decoded.response == frame.response && decoded.marker == frame.marker &&
           decoded.frontier.cursor == frame.frontier.cursor && decoded.frontier.entries == frame.frontier.entries;
  };
  auto rejected = [](Frame& frame) {
    String bytes;
    Frame decoded = {};
    return BitseryEngine::serialize(bytes, frame) && !BitseryEngine::deserializeSafe(bytes, decoded);
  };

  Frame request = {};
  request.nonce = 73;
  request.marker = {Phase::collecting, 41, 3, 11, 7, 1500, {3, 7}, {}};
  suite.expect(roundtrip(request), "enrollment_wire_collecting_request");

  Frame reply = request;
  reply.response = 1;
  reply.marker.voterUUID = 7;
  reply.frontier.cursor = 43;
  reply.frontier.entries.emplace_back(41, String("First"_ctv));
  reply.frontier.entries.emplace_back(42, String("Second"_ctv));
  suite.expect(roundtrip(reply), "enrollment_wire_collecting_reply_carries_history");

  String bytes;
  if (!BitseryEngine::serialize(bytes, reply) || bytes.empty())
  {
    suite.expect(false, "enrollment_wire_encoded_reply");
    return;
  }
  String empty;
  suite.expect(!ingress(empty) && !ingress(bytes, true) && !ingress(bytes, false, true),
               "enrollment_ingress_requires_one_nonempty_complete_argument");
  Frame decoded = {};
  bytes.data()[0] = 0xff;
  suite.expect(ingress(bytes) && !BitseryEngine::deserializeSafe(bytes, decoded),
               "enrollment_wire_unknown_version_rejected_after_framing");
  bytes.data()[0] = 1;
  bytes.append(uint8_t(0));
  suite.expect(ingress(bytes) && !BitseryEngine::deserializeSafe(bytes, decoded),
               "enrollment_wire_trailing_byte_inside_argument_rejected");
  bytes.resize(bytes.size() - 2);
  suite.expect(!BitseryEngine::deserializeSafe(bytes, decoded), "enrollment_wire_truncated_history_rejected");

  Frame invalid = reply;
  invalid.nonce = 0;
  suite.expect(rejected(invalid), "enrollment_wire_zero_nonce_rejected");
  invalid = reply;
  invalid.response = 2;
  suite.expect(rejected(invalid), "enrollment_wire_unknown_direction_rejected");
  invalid = reply;
  invalid.marker.phase = Phase(0xff);
  suite.expect(rejected(invalid), "enrollment_wire_unknown_phase_rejected");
  invalid = reply;
  invalid.frontier.cursor = 42;
  suite.expect(rejected(invalid), "enrollment_wire_id_at_cursor_rejected");

  reply.marker.phase = Phase::prepared;
  suite.expect(prodigyApplicationIDMapDigest(reply.frontier, reply.marker.digest) && roundtrip(reply),
               "enrollment_wire_prepared_reply_binds_history");
  invalid = reply;
  ++invalid.frontier.cursor;
  suite.expect(rejected(invalid), "enrollment_wire_changed_prepared_history_rejected");
  reply.marker.phase = Phase::active;
  reply.frontier = {};
  suite.expect(roundtrip(reply), "enrollment_wire_active_reply_retains_digest_without_history");
  reply.response = 0;
  suite.expect(rejected(reply), "enrollment_wire_active_request_rejected");

  constexpr auto limit = ProdigyIngressValidation::applicationIDEnrollmentMaximumBytes;
  std::vector<uint8_t> zeros(limit + 1);
  String payload;
  payload.setInvariant(zeros.data(), zeros.size());
  suite.expect(!ingress(payload), "enrollment_ingress_excess_payload_rejected");
  payload.setInvariant(zeros.data(), limit);
  suite.expect(ingress(payload), "enrollment_ingress_maximum_payload_accepted");
}
