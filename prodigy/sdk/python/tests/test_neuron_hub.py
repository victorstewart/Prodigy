# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import dataclasses
import os
from pathlib import Path
import socket
import struct
import sys
import threading

import neuron_hub as prodigy


def fixture_bytes(name: str) -> bytes:
   return (Path(__file__).resolve().parent.parent.parent / "fixtures" / name).read_bytes()


def encode_demo_current_container_parameters() -> bytes:
   writer = prodigy._Writer()
   writer.raw(b"PRDPAR01")
   writer.raw(bytes(range(16)))
   writer.u32(1024)
   writer.u32(2048)
   writer.u16(3)
   writer.raw(struct.pack("<i", 9))
   writer.raw(struct.pack("<i", 1))
   writer.raw(struct.pack("<i", 3))
   writer.u32(1)
   writer.u64(0x1122334455667788)
   writer.u16(19111)
   writer.u32(1)
   writer.raw(bytes(range(16, 32)))
   writer.raw(bytes(range(32, 48)))
   writer.u64(0x1234000000000001)
   writer.u16(3210)
   writer.u32(1)
   writer.raw(bytes(range(48, 64)))
   writer.raw(bytes(range(64, 80)))
   writer.u64(0x5678000000000002)
   writer.raw(bytes([0xFD]) + (b"\0" * 15))
   writer.boolean(True)
   writer.u8(64)
   writer.boolean(False)
   writer.u8(17)
   writer.u32(2)
   writer.u64(44)
   writer.u64(55)
   writer.boolean(False)
   return writer.finish()


def demo_subscription_pairing() -> prodigy.SubscriptionPairing:
   return prodigy.SubscriptionPairing(
      secret=prodigy.U128(
         bytes=bytes([
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
         ])
      ),
      address=prodigy.U128(
         bytes=bytes([
            0xFD, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
         ])
      ),
      service=0x2233000000001001,
      port=3210,
      application_id=0x2233,
      activate=True,
   )


def test_fixture_decoders() -> prodigy.ContainerParameters:
   bundle = prodigy.decode_credential_bundle(fixture_bytes("startup.credential_bundle.full.bin"))
   assert bundle.bundle_generation == 101
   assert bundle.tls_identities[0].name == "demo-cert"
   assert bundle.api_credentials[0].metadata["scope"] == "demo"
   assert len(bundle.tls_resumption_snapshots) == 1
   assert bundle.tls_resumption_snapshots[0].generation == 103
   assert bundle.tls_resumption_snapshots[0].wormhole_name == "public-api-quic"
   assert len(bundle.tls_resumption_snapshots[0].key_ring) == 1

   delta = prodigy.decode_credential_delta(fixture_bytes("startup.credential_delta.full.bin"))
   assert delta.bundle_generation == 102
   assert delta.removed_tls_names == ["legacy-cert"]
   assert delta.removed_api_names == ["legacy-token"]
   assert delta.reason == "fixture-rotation"
   assert len(delta.updated_resumption_snapshots) == 1
   assert delta.updated_resumption_snapshots[0].generation == 104
   assert delta.removed_resumption_wormhole_names == ["legacy-public-api-quic"]

   params = prodigy.decode_container_parameters(fixture_bytes("startup.container_parameters.full.bin"))
   assert params.memory_mb == 1536
   assert params.advertises[0].port == 24001
   assert params.subscription_pairings[0].application_id == 0x2233
   assert params.advertisement_pairings[0].application_id == 0x3344
   assert params.datacenter_unique_tag == 23
   assert params.credential_bundle is not None
   assert params.credential_bundle.bundle_generation == 101
   assert len(params.credential_bundle.tls_resumption_snapshots) == 1

   current_params = prodigy.decode_container_parameters(encode_demo_current_container_parameters())
   assert current_params.memory_mb == 1024
   assert current_params.just_crashed is False
   return params


def test_frame_helpers(params: prodigy.ContainerParameters) -> None:
   frame = fixture_bytes("frame.resource_delta.request_dedicated.bin")
   size, topic, padding, header_size = prodigy._FRAME_HEADER.unpack(frame[:prodigy._FRAME_HEADER.size])
   assert size == len(frame)
   assert topic == int(prodigy.ContainerTopic.RESOURCE_DELTA)
   assert header_size == prodigy._FRAME_HEADER.size
   assert padding == len(frame) - prodigy._FRAME_HEADER.size - 37
   assert prodigy.parse_message_frame(frame).payload == fixture_bytes("payload.resource_delta.request_dedicated.bin")
   assert prodigy._decode_metric_pairs(fixture_bytes("payload.statistics.demo.bin")) == [
      prodigy.MetricPair(1, 2),
      prodigy.MetricPair(3, 4),
   ]
   assert prodigy.build_ready_frame() == fixture_bytes("frame.healthy.undeclared.bin")
   assert prodigy.build_ready_frame(prodigy.ResizeAdoptionDeclaration(True, 45)) == fixture_bytes("frame.healthy.declared.bin")
   runtime_ready = prodigy.parse_message_frame(prodigy.build_runtime_ready_frame())
   assert runtime_ready.topic == prodigy.ContainerTopic.RUNTIME_READY
   assert runtime_ready.payload == b""
   assert prodigy.build_statistics_frame([prodigy.MetricPair(1, 2), prodigy.MetricPair(3, 4)]) == fixture_bytes("frame.statistics.demo.bin")
   assert prodigy.build_credentials_refresh_ack_frame() == fixture_bytes("frame.credentials_refresh_ack.empty.bin")
   credential_ack = prodigy.parse_message_frame(prodigy.build_credentials_refresh_ack_frame(b"PRDCAC01payload"))
   assert credential_ack.topic == prodigy.ContainerTopic.CREDENTIALS_REFRESH
   assert credential_ack.payload == b"PRDCAC01payload"

   decoder = prodigy.FrameDecoder()
   ping = prodigy.build_message_frame(prodigy.ContainerTopic.PING)
   assert decoder.feed(ping[:3]) == []
   decoded = decoder.feed(ping[3:])
   assert len(decoded) == 1

   class Dispatch(prodigy.NeuronHubDispatch):
      def __init__(self) -> None:
         self.wormholes_payloads: list[bytes] = []

      def begin_shutdown(self, hub: prodigy.NeuronHub) -> None:
         del hub

      def wormholes_refresh(self, hub: prodigy.NeuronHub, payload: bytes) -> None:
         del hub
         self.wormholes_payloads.append(bytes(payload))

   dispatch = Dispatch()
   borrowed_fd = os.open(os.devnull, os.O_RDONLY)
   hub = prodigy.NeuronHub.borrowed_transport(dispatch, params, fd=borrowed_fd)
   hub.close()
   os.fstat(borrowed_fd)
   outbound = hub.handle_frame(decoded[0])
   assert outbound == [prodigy.MessageFrame(prodigy.ContainerTopic.PING, b"")]
   assert hub.handle_frame(runtime_ready) == []
   assert hub.handle_frame(prodigy.MessageFrame(prodigy.ContainerTopic.WORMHOLES_REFRESH, b"worm")) == []
   assert dispatch.wormholes_payloads == [b"worm"]
   os.close(borrowed_fd)


# Each decoded collection: (name, minimum encoded element size). A minimal
# element of every collection is that many zero bytes.
LIMIT_PARAMS_COLLECTIONS = [
   ("advertises", 10),
   ("subscription_pairings", 42),
   ("advertisement_pairings", 40),
   ("flags", 8),
   ("tls_identities", 52),
   ("dns_sans", 4),
   ("ip_sans", 17),
   ("tags", 4),
   ("api_credentials", 48),
   ("metadata", 8),
   ("tls_resumption_snapshots", 16),
   ("key_ring", 73),
]
LIMIT_DELTA_COLLECTIONS = [
   ("updated_tls", 52),
   ("removed_tls_names", 4),
   ("updated_api", 48),
   ("removed_api_names", 4),
   ("updated_resumption_snapshots", 16),
   ("removed_resumption_wormhole_names", 4),
]


def _limit_collection(out: bytearray, name: str, min_bytes: int, target: str, count: int, elements: bool) -> None:
   if name != target:
      out += struct.pack("<I", 0)
      return
   out += struct.pack("<I", count)
   if elements:
      out += bytes(count * min_bytes)


def encode_limit_container_parameters(target: str, count: int, elements: bool = True) -> bytes:
   minimum = dict(LIMIT_PARAMS_COLLECTIONS)
   out = bytearray(b"PRDPAR01" + bytes(16) + struct.pack("<IIHiii", 1, 1, 1, 3, 0, 0))
   for name in ("advertises", "subscription_pairings", "advertisement_pairings"):
      _limit_collection(out, name, minimum[name], target, count, elements)
   out += bytes(18 + 2)  # private6 prefix, just_crashed, datacenter tag
   _limit_collection(out, "flags", 8, target, count, elements)
   out += b"\x01"  # credential bundle present
   if target == "tls_identities":
      _limit_collection(out, "tls_identities", 52, target, count, elements)
   else:
      out += struct.pack("<I", 1) + bytes(4 + 8 + 8 + 8 + 12)
      for name in ("dns_sans", "ip_sans", "tags"):
         _limit_collection(out, name, minimum[name], target, count, elements)
   if target == "api_credentials":
      _limit_collection(out, "api_credentials", 48, target, count, elements)
   else:
      out += struct.pack("<I", 1) + bytes(4 + 4 + 8 + 24 + 4)
      _limit_collection(out, "metadata", 8, target, count, elements)
   out += bytes(8)  # bundle generation
   if target == "tls_resumption_snapshots":
      _limit_collection(out, "tls_resumption_snapshots", 16, target, count, elements)
   else:
      out += struct.pack("<I", 1) + bytes(8 + 4)
      _limit_collection(out, "key_ring", 73, target, count, elements)
   return bytes(out)


def encode_limit_credential_delta(target: str, count: int, elements: bool = True) -> bytes:
   minimum = dict(LIMIT_DELTA_COLLECTIONS)
   out = bytearray(b"PRDDEL01" + bytes(8))
   for name in ("updated_tls", "removed_tls_names", "updated_api", "removed_api_names"):
      _limit_collection(out, name, minimum[name], target, count, elements)
   out += bytes(4)  # reason
   for name in ("updated_resumption_snapshots", "removed_resumption_wormhole_names"):
      _limit_collection(out, name, minimum[name], target, count, elements)
   return bytes(out)


def _expect_protocol_error(decode, data: bytes, label: str) -> None:
   try:
      decode(data)
   except prodigy.ProtocolError:
      return
   raise AssertionError(f"{label}: expected ProtocolError")


SINGLE_HOLDER_SERVICE = 0x0102010000000001


class _SingleHolderDispatch(prodigy.DefaultDispatch):
   def __init__(self) -> None:
      self.events: list[tuple[int, int, bool]] = []

   def single_holder(self, hub: prodigy.NeuronHub, service: int, generation: int, is_holder: bool) -> None:
      del hub
      self.events.append((service, generation, is_holder))


def test_single_holder(params: prodigy.ContainerParameters) -> None:
   payload = fixture_bytes("payload.single_holder.holder.bin")
   frame_bytes = fixture_bytes("frame.single_holder.holder.bin")
   assert len(payload) == prodigy.SINGLE_HOLDER_NOTICE_BYTES
   notice = prodigy.decode_single_holder_notice(payload)
   assert notice == prodigy.SingleHolderNotice(service=SINGLE_HOLDER_SERVICE, generation=7, is_holder=True)
   assert prodigy.encode_single_holder_notice(notice) == payload
   assert prodigy.build_message_frame(prodigy.ContainerTopic.SINGLE_HOLDER, payload) == frame_bytes
   frame = prodigy.parse_message_frame(frame_bytes)
   assert frame.topic == prodigy.ContainerTopic.SINGLE_HOLDER
   assert int(frame.topic) == 38
   assert bytes(frame.payload) == payload

   clients_service = params.advertises[0].service
   parameters = dataclasses.replace(params, advertises=[*params.advertises, prodigy.AdvertisedPort(SINGLE_HOLDER_SERVICE, 24002)])
   dispatch = _SingleHolderDispatch()
   hub = prodigy.NeuronHub.borrowed_transport(dispatch, parameters, fd=0)
   assert hub.single_holder_state(SINGLE_HOLDER_SERVICE) == prodigy.SingleHolderState(known=False, generation=0, is_holder=False)

   assert hub.handle_frame(frame) == []
   assert dispatch.events == [(SINGLE_HOLDER_SERVICE, 7, True)]
   held = prodigy.SingleHolderState(known=True, generation=7, is_holder=True)
   assert hub.single_holder_state(SINGLE_HOLDER_SERVICE) == held
   assert hub.single_holder_state(clients_service) == prodigy.SingleHolderState()

   # Wrong size (17, 19), version 2, is_holder 2, generation 0, service 0.
   def mutated(index: int, value: bytes) -> bytes:
      bad = bytearray(payload)
      bad[index : index + len(value)] = value
      return bytes(bad)

   rejected = [
      payload[:17],
      payload + b"\x00",
      mutated(0, b"\x02"),
      mutated(17, b"\x02"),
      mutated(9, bytes(8)),
      mutated(1, bytes(8)),
   ]
   for index, bad in enumerate(rejected):
      _expect_protocol_error(prodigy.decode_single_holder_notice, bad, f"single holder notice {index}")
      _expect_protocol_error(
         lambda data: hub.handle_frame(prodigy.MessageFrame(prodigy.ContainerTopic.SINGLE_HOLDER, data)),
         bad,
         f"single holder frame {index}",
      )
   assert len(dispatch.events) == 1
   assert hub.single_holder_state(SINGLE_HOLDER_SERVICE) == held

   # Latest wins: the ex-holder learns it lost the role.
   lost = bytearray(payload)
   lost[9] = 8
   lost[17] = 0
   hub.handle_frame(prodigy.MessageFrame(prodigy.ContainerTopic.SINGLE_HOLDER, bytes(lost)))
   lost_state = prodigy.SingleHolderState(known=True, generation=8, is_holder=False)
   assert hub.single_holder_state(SINGLE_HOLDER_SERVICE) == lost_state

   # A service missing from the advertises table still delivers.
   lost[1] = 2
   hub.handle_frame(prodigy.MessageFrame(prodigy.ContainerTopic.SINGLE_HOLDER, bytes(lost)))
   assert dispatch.events[2] == (SINGLE_HOLDER_SERVICE + 1, 8, False)
   assert hub.single_holder_state(SINGLE_HOLDER_SERVICE) == lost_state


def test_collection_limits() -> None:
   limit = prodigy.MAX_WIRE_COLLECTION_ELEMENTS
   assert limit == 16 * 1024
   cases = [(name, encode_limit_container_parameters, prodigy.decode_container_parameters) for name, _ in LIMIT_PARAMS_COLLECTIONS]
   cases += [(name, encode_limit_credential_delta, prodigy.decode_credential_delta) for name, _ in LIMIT_DELTA_COLLECTIONS]
   for name, encode, decode in cases:
      # Exactly at the limit with every element present still decodes.
      decode(encode(name, limit))
      # One past the limit is rejected even though every element is present.
      _expect_protocol_error(decode, encode(name, limit + 1), f"{name} over limit")
      # Counts the remaining bytes cannot encode are rejected up front.
      _expect_protocol_error(decode, encode(name, limit, elements=False), f"{name} past remaining bytes")
      _expect_protocol_error(decode, encode(name, 0xFFFFFFFF, elements=False), f"{name} u32 max count")

   flags = prodigy.decode_container_parameters(encode_limit_container_parameters("flags", limit))
   assert len(flags.flags) == limit
   assert flags.credential_bundle is not None
   assert len(flags.credential_bundle.tls_resumption_snapshots[0].key_ring) == 0
   metadata = prodigy.decode_container_parameters(encode_limit_container_parameters("metadata", limit))
   assert metadata.credential_bundle is not None
   assert len(metadata.credential_bundle.api_credentials[0].metadata) == 1  # all keys are ""


def oversized_frame_header() -> bytes:
   return prodigy._FRAME_HEADER.pack(
      prodigy.MAX_MESSAGE_FRAME_BYTES + 16,
      int(prodigy.ContainerTopic.MESSAGE),
      0,
      prodigy._FRAME_HEADER.size,
   )


def test_frame_size_limit() -> None:
   assert prodigy.MAX_MESSAGE_FRAME_BYTES == 256 * 1024 * 1024
   header = oversized_frame_header()

   # The streaming decoder rejects the header instead of waiting to buffer 256 MiB.
   _expect_protocol_error(prodigy.FrameDecoder().feed, header, "decoder oversized frame")
   decoder = prodigy.FrameDecoder()
   assert decoder.feed(header[:5]) == []
   _expect_protocol_error(decoder.feed, header[5:], "decoder split oversized frame")

   # Blocking reads reject the header before allocating the body.
   reader, writer = socket.socketpair()
   try:
      writer.sendall(header)
      writer.close()
      _expect_protocol_error(lambda _: prodigy._read_frame(reader.fileno()), b"", "read oversized frame")
   finally:
      reader.close()

   # Valid frames, including back-to-back frames in one chunk, still decode.
   message = prodigy.build_message_frame(prodigy.ContainerTopic.MESSAGE, b"hello")
   frames = prodigy.FrameDecoder().feed(message + fixture_bytes("frame.ping.empty.bin") + message)
   assert [frame.topic for frame in frames] == [
      prodigy.ContainerTopic.MESSAGE,
      prodigy.ContainerTopic.PING,
      prodigy.ContainerTopic.MESSAGE,
   ]
   assert frames[0].payload == b"hello"
   reader, writer = socket.socketpair()
   try:
      writer.sendall(message)
      assert prodigy._read_frame(reader.fileno()) == (prodigy.ContainerTopic.MESSAGE, b"hello")
   finally:
      reader.close()
      writer.close()


def _u128_le(value: int) -> bytes:
   return value.to_bytes(16, "little")


def test_stateful_member_retired(params: prodigy.ContainerParameters) -> None:
   payload = fixture_bytes("payload.stateful_member_retired.notice.bin")
   notice_frame = fixture_bytes("frame.stateful_member_retired.notice.bin")
   ack_payload = fixture_bytes("payload.stateful_member_retired_ack.notice.bin")
   ack_frame = fixture_bytes("frame.stateful_member_retired_ack.notice.bin")

   retirement = prodigy.decode_stateful_member_retirement_payload(payload)
   assert retirement == prodigy.StatefulMemberRetirement(
      sequence=7,
      application_id=0x1234,
      deployment_id=(0x1234 << 48) | 9,
      container_uuid=prodigy.U128(_u128_le((0xAA << 64) | 0x11)),
      address=prodigy.U128(_u128_le((0xFD00 << 112) | 0x22)),
      shard_group=3,
      replacement_container_uuid=prodigy.U128(_u128_le((0xBB << 64) | 0x33)),
      replacement_address=prodigy.U128(_u128_le((0xFD00 << 112) | 0x44)),
   )
   assert prodigy.build_stateful_member_retired_ack_payload(retirement) == ack_payload
   assert prodigy.build_stateful_member_retired_ack_frame(retirement) == ack_frame

   notice = prodigy.parse_message_frame(notice_frame)
   assert notice.topic == prodigy.ContainerTopic.STATEFUL_MEMBER_RETIRED == 37
   assert notice.payload == payload

   # Topic 30 is Prodigy-internal and stays rejected; 37 parses.
   topic30 = bytearray(prodigy.build_message_frame(prodigy.ContainerTopic.PING))
   topic30[4:6] = (30).to_bytes(2, "little")
   _expect_protocol_error(prodigy.parse_message_frame, bytes(topic30), "topic 30")
   _expect_protocol_error(prodigy.FrameDecoder().feed, bytes(topic30), "decoder topic 30")

   def mutated(offset: int, value: bytes) -> bytes:
      out = bytearray(payload)
      out[offset : offset + len(value)] = value
      return bytes(out)

   wrong_version = mutated(0, b"\x02")
   rejects = {
      "short": payload[:-1],
      "long": payload + b"\x00",
      "version": wrong_version,
      "deployment application": mutated(17, (0x1235).to_bytes(2, "little")),
      "zero sequence": mutated(1, bytes(8)),
      "max sequence": mutated(1, b"\xff" * 8),
      "zero container": mutated(19, bytes(16)),
      "replacement equals retired": mutated(55, payload[19:35]),
      "address without replacement": mutated(55, bytes(16)),
   }
   for label, bad in rejects.items():
      _expect_protocol_error(prodigy.decode_stateful_member_retirement_payload, bad, label)
   no_replacement = prodigy.decode_stateful_member_retirement_payload(mutated(55, bytes(32)))
   assert no_replacement.replacement_container_uuid.bytes == bytes(16)
   for invalid in (
      dataclasses.replace(retirement, sequence=0),
      dataclasses.replace(retirement, container_uuid=prodigy.U128(bytes(16))),
   ):
      try:
         prodigy.build_stateful_member_retired_ack_payload(invalid)
      except ValueError:
         pass
      else:
         raise AssertionError("ack build accepted an invalid retirement")

   class Dispatch(prodigy.NeuronHubDispatch):
      def __init__(self, acknowledge: bool) -> None:
         self.acknowledge = acknowledge
         self.applied: list[prodigy.StatefulMemberRetirement] = []

      def begin_shutdown(self, hub: prodigy.NeuronHub) -> None:
         del hub

      def stateful_member_retired(self, hub: prodigy.NeuronHub, value: prodigy.StatefulMemberRetirement) -> bool:
         del hub
         self.applied.append(value)
         return self.acknowledge

   # Returning True auto-emits the acknowledgement.
   null_fd = os.open(os.devnull, os.O_RDONLY)
   try:
      auto = Dispatch(True)
      hub = prodigy.NeuronHub.borrowed_transport(auto, params, fd=null_fd)
      outbound = hub.handle_frame(notice)
      assert [prodigy.build_message_frame(frame.topic, frame.payload) for frame in outbound] == [ack_frame]
      assert auto.applied == [retirement]
      _expect_protocol_error(
         lambda data: hub.handle_frame(prodigy.MessageFrame(prodigy.ContainerTopic.STATEFUL_MEMBER_RETIRED, data)),
         wrong_version,
         "hub wrong version",
      )
      assert auto.applied == [retirement]
   finally:
      os.close(null_fd)

   # Returning False emits nothing; the explicit acknowledgement sends the ack frame.
   left, right = socket.socketpair()
   try:
      manual = Dispatch(False)
      hub = prodigy.NeuronHub.borrowed_transport(manual, params, fd=left.fileno())
      assert hub.handle_frame(notice) == []
      assert manual.applied == [retirement]
      assert prodigy.DefaultDispatch().stateful_member_retired(hub, retirement) is False
      hub.acknowledge_stateful_member_retired(manual.applied[0])
      right.settimeout(1.0)
      assert right.recv(len(ack_frame) + 16) == ack_frame
   finally:
      left.close()
      right.close()


def test_aegis_vectors() -> None:
   session = prodigy.AegisSession.from_subscription(demo_subscription_pairing())
   assert session.pairing_hash().to_bytes(8, "little") == fixture_bytes("aegis.hash.demo.bin")
   assert session.build_tfo_data(b"mesh-aegis") == fixture_bytes("aegis.tfo.demo.bin")

   frame = session.encrypt_with_nonce(
      b"frame-one",
      prodigy.U128(bytes=bytes([
         0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
         0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
      ])),
   )
   assert frame == fixture_bytes("aegis.frame.demo.bin")

   plaintext, header = session.decrypt(frame)
   assert plaintext == b"frame-one"
   assert header.size == len(frame)
   assert header.encrypted_data_size == len(b"frame-one") + prodigy.AEGIS_TAG_BYTES

   malformed = bytearray(frame)
   malformed[0] = 0
   try:
      prodigy.decode_aegis_frame_header(bytes(malformed))
   except prodigy.ProtocolError:
      pass
   else:
      raise AssertionError("decode_aegis_frame_header accepted malformed frame")


async def test_reactor(params: prodigy.ContainerParameters) -> None:
   reactor = prodigy.AsyncioReactor()
   app_event = object()
   source_event = object()
   neuron_a, neuron_b = socket.socketpair()
   try:
      neuron_a.setblocking(False)
      neuron_b.setblocking(False)
      handle = reactor.attach_neuron(
         prodigy.AsyncioNeuron(prodigy.DefaultDispatch(), params, fd=neuron_a.detach()).with_auto_acks()
      )
      reactor.source(asyncio.sleep(0, result=source_event))
      event = await reactor.next()
      assert event.app is source_event
      reactor.once(app_event, asyncio.sleep(0))
      event = await reactor.next()
      assert event.app is app_event
      await handle.ready()
      frame = await asyncio.wait_for(
         asyncio.get_running_loop().sock_recv(neuron_b, 16),
         timeout=1.0,
      )
      assert prodigy.parse_message_frame(frame).topic == prodigy.ContainerTopic.HEALTHY
      neuron_b.sendall(prodigy.build_message_frame(prodigy.ContainerTopic.STOP))
      event = await reactor.next()
      assert event.neuron == prodigy.NeuronEvent.SHUTDOWN
   finally:
      neuron_b.close()


def resource_delta_frame(name: str) -> prodigy.MessageFrame:
   return prodigy.MessageFrame(prodigy.ContainerTopic.RESOURCE_DELTA, fixture_bytes(f"payload.resource_delta.{name}.bin"))


def written_frames(read_end: socket.socket) -> list[prodigy.MessageFrame]:
   """Every frame the hub wrote to its transport so far."""
   data = b""
   while True:
      try:
         chunk = read_end.recv(65536)
      except BlockingIOError:
         break
      if not chunk:
         break
      data += chunk
   return prodigy.FrameDecoder().feed(data)


def test_resource_delta(startup: prodigy.ContainerParameters) -> None:
   assert prodigy.ContainerTopic.RESOURCE_DELTA == 8
   assert prodigy.ContainerTopic.HEALTHY == 6
   # Topic 11 carried the retired resource delta ack and stays rejected.
   topic11 = bytearray(prodigy.build_message_frame(prodigy.ContainerTopic.PING))
   struct.pack_into("<H", topic11, 4, 11)
   try:
      prodigy.parse_message_frame(bytes(topic11))
      raise AssertionError("topic 11 parsed")
   except prodigy.ProtocolError:
      pass

   request = prodigy.decode_resource_delta_payload(fixture_bytes("payload.resource_delta.request_dedicated.bin"))
   assert request == prodigy.ResourceDelta(
      phase=prodigy.ResourceDeltaPhase.REQUEST,
      delta_id=41,
      cpu_mode=prodigy.ResourceDeltaCPUMode.DEDICATED,
      logical_cores=6,
      cpu_millis=6000,
      memory_mb=2048,
      storage_mb=8192,
      low_cpu=2,
      high_cpu=7,
      is_downscale=False,
      grace_seconds=45,
   )
   assert len(fixture_bytes("payload.resource_delta.request_dedicated.bin")) == 37
   shared = prodigy.decode_resource_delta_payload(fixture_bytes("payload.resource_delta.request_shared.bin"))
   assert (
      shared.delta_id,
      shared.cpu_mode,
      shared.logical_cores,
      shared.cpu_millis,
      shared.memory_mb,
      shared.storage_mb,
      shared.low_cpu,
      shared.high_cpu,
      shared.is_downscale,
      shared.grace_seconds,
   ) == (42, prodigy.ResourceDeltaCPUMode.SHARED, 2, 1500, 1024, 4096, 0, 0, True, 30)
   for name in [
      "payload.resource_delta.request_dedicated.bin",
      "payload.resource_delta.request_shared.bin",
      "payload.resource_delta.adopted.bin",
      "payload.resource_delta.rejected_unspecified.bin",
      "payload.resource_delta.rejected_relaunch_required.bin",
      "payload.resource_delta.rejected_below_allocated.bin",
      "payload.resource_delta.deferred.bin",
   ]:
      data = fixture_bytes(name)
      assert prodigy.encode_resource_delta_payload(prodigy.decode_resource_delta_payload(data)) == data, name
   for frame_name, payload_name in [
      ("frame.resource_delta.request_dedicated.bin", "payload.resource_delta.request_dedicated.bin"),
      ("frame.resource_delta.adopted.bin", "payload.resource_delta.adopted.bin"),
      ("frame.resource_delta.rejected_below_allocated.bin", "payload.resource_delta.rejected_below_allocated.bin"),
      ("frame.resource_delta.deferred.bin", "payload.resource_delta.deferred.bin"),
   ]:
      parsed = prodigy.parse_message_frame(fixture_bytes(frame_name))
      assert parsed == prodigy.MessageFrame(prodigy.ContainerTopic.RESOURCE_DELTA, fixture_bytes(payload_name)), frame_name
      assert prodigy.build_resource_delta_frame(prodigy.decode_resource_delta_payload(fixture_bytes(payload_name))) == fixture_bytes(frame_name), frame_name
   assert prodigy.decode_resize_adoption_declaration(fixture_bytes("payload.healthy.declared.bin")) == prodigy.ResizeAdoptionDeclaration(True, 45)
   assert prodigy.decode_resize_adoption_declaration(fixture_bytes("payload.healthy.undeclared.bin")) == prodigy.ResizeAdoptionDeclaration()
   assert prodigy.encode_resize_adoption_declaration(prodigy.ResizeAdoptionDeclaration(True, 45)) == fixture_bytes("payload.healthy.declared.bin")
   assert prodigy.encode_resize_adoption_declaration(prodigy.ResizeAdoptionDeclaration()) == fixture_bytes("payload.healthy.undeclared.bin")

   # Malformed requests: old version, zero delta_id, a reason code on a
   # request, a shared CPU range, an inverted dedicated range, trailing bytes,
   # truncation.
   request_bytes = fixture_bytes("payload.resource_delta.request_dedicated.bin")

   def mutated(offset: int, value: bytes) -> bytes:
      data = bytearray(request_bytes)
      data[offset:offset + len(value)] = value
      return bytes(data)

   for data in [
      mutated(0, b"\x01"),
      mutated(2, bytes(8)),
      mutated(34, b"\x01"),
      mutated(10, b"\x01"),
      mutated(25, struct.pack("<H", 9)),
      request_bytes + b"\x00",
      request_bytes[:36],
   ]:
      try:
         prodigy.decode_resource_delta_payload(data)
         raise AssertionError(f"accepted malformed resource delta {data.hex()}")
      except prodigy.ProtocolError:
         pass
   try:
      prodigy.encode_resource_delta_payload(
         dataclasses.replace(request, phase=prodigy.ResourceDeltaPhase.REJECTED, reason="x" * 257)
      )
      raise AssertionError("accepted an oversized reason")
   except ValueError:
      pass

   class Dispatch(prodigy.NeuronHubDispatch):
      def __init__(self) -> None:
         self.requests: list[prodigy.ResourceDelta] = []

      def begin_shutdown(self, hub: prodigy.NeuronHub) -> None:
         del hub

      def resource_delta(self, hub: prodigy.NeuronHub, delta: prodigy.ResourceDelta) -> None:
         del hub
         self.requests.append(delta)

   declared_frame = prodigy.MessageFrame(prodigy.ContainerTopic.HEALTHY, fixture_bytes("payload.healthy.declared.bin"))
   undeclared_frame = prodigy.MessageFrame(prodigy.ContainerTopic.HEALTHY, fixture_bytes("payload.healthy.undeclared.bin"))
   hub_end, read_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
   read_end.setblocking(False)
   try:
      # Declared: the handler answers; each answer goes out once and comes
      # back after every ready frame and on a repeated request.
      dispatch = Dispatch()
      parameters = dataclasses.replace(startup)
      hub = prodigy.NeuronHub.borrowed_transport(dispatch, parameters, fd=hub_end.fileno())
      for bad_timeout in (0, 601):
         try:
            hub.declare_resize_adoption(bad_timeout)
            raise AssertionError(f"accepted timeout {bad_timeout}")
         except ValueError:
            pass
      hub.declare_resize_adoption(45)
      hub.signal_ready()
      assert written_frames(read_end) == [declared_frame]
      try:
         hub.adopt_resource_delta(41, 6, 6000, 2048, 8192)
         raise AssertionError("answered without a pending request")
      except ValueError:
         pass

      assert hub.handle_frame(resource_delta_frame("request_dedicated")) == []
      assert dispatch.requests == [request]
      assert parameters.memory_mb == startup.memory_mb
      try:
         hub.adopt_resource_delta(40, 6, 6000, 2048, 8192)
         raise AssertionError("answered another delta_id")
      except ValueError:
         pass
      answers = [
         ("rejected_unspecified", lambda: hub.reject_resource_delta(41, "not now")),
         (
            "rejected_relaunch_required",
            lambda: hub.reject_resource_delta(41, "caches sized at start", prodigy.ResourceDeltaReasonCode.RELAUNCH_REQUIRED),
         ),
         (
            "rejected_below_allocated",
            lambda: hub.reject_resource_delta(41, "storage below allocated", prodigy.ResourceDeltaReasonCode.BELOW_ALLOCATED),
         ),
         ("deferred", lambda: hub.defer_resource_delta(41, "workers quiescing")),
         ("adopted", lambda: hub.adopt_resource_delta(41, 5, 5000, 2048, 8192)),
      ]
      for name, answer in answers:
         answer()
         assert written_frames(read_end) == [resource_delta_frame(name)], name
      assert (parameters.logical_cores, parameters.memory_mb, parameters.storage_mb, parameters.low_cpu, parameters.high_cpu) == (
         5,
         2048,
         8192,
         2,
         7,
      )

      # A new connection: the ready frame, then the latest answer.
      hub.signal_ready()
      assert written_frames(read_end) == [declared_frame, resource_delta_frame("adopted")]
      # The Neuron re-sends the pending request: same delta_id, same resize.
      assert hub.handle_frame(resource_delta_frame("request_dedicated")) == [resource_delta_frame("adopted")]
      assert len(dispatch.requests) == 1
      # A reply-phase frame from the Neuron is ignored.
      assert hub.handle_frame(resource_delta_frame("deferred")) == []

      # A new delta_id replaces the pending one and clears the old answer.
      assert hub.handle_frame(resource_delta_frame("request_shared")) == []
      assert len(dispatch.requests) == 2
      try:
         hub.adopt_resource_delta(41, 5, 5000, 2048, 8192)
         raise AssertionError("answered a replaced delta_id")
      except ValueError:
         pass
      hub.signal_ready()
      assert written_frames(read_end) == [declared_frame]
      hub.adopt_resource_delta(42, 2, 1500, 1024, 4096)
      shared_answer = prodigy.decode_resource_delta_payload(written_frames(read_end)[0].payload)
      assert shared_answer == dataclasses.replace(shared, phase=prodigy.ResourceDeltaPhase.ADOPTED)
      assert (parameters.logical_cores, parameters.low_cpu, parameters.high_cpu) == (2, 2, 7)

      # Undeclared: the ready frame says so, the Neuron's step completes the
      # resize and the parameters follow the request.
      undeclared_dispatch = Dispatch()
      undeclared_parameters = dataclasses.replace(startup)
      undeclared = prodigy.NeuronHub.borrowed_transport(undeclared_dispatch, undeclared_parameters, fd=hub_end.fileno())
      undeclared.signal_ready()
      assert written_frames(read_end) == [undeclared_frame]
      assert undeclared.handle_frame(resource_delta_frame("request_dedicated")) == []
      assert len(undeclared_dispatch.requests) == 1
      assert (
         undeclared_parameters.logical_cores,
         undeclared_parameters.memory_mb,
         undeclared_parameters.storage_mb,
         undeclared_parameters.low_cpu,
         undeclared_parameters.high_cpu,
      ) == (6, 2048, 8192, 2, 7)
   finally:
      hub_end.close()
      read_end.close()


def test_container_cpu_range() -> None:
   # On its own thread, so the main thread keeps its affinity.
   if not sys.platform.startswith("linux"):
      return
   failures: list[BaseException] = []

   def check() -> None:
      try:
         try:
            cpu_range = prodigy.current_container_cpu_range()
         except ValueError:
            return  # this host's cpuset is not one contiguous range
         assert 0 <= cpu_range.low_cpu <= cpu_range.high_cpu
         last = cpu_range.high_cpu - cpu_range.low_cpu
         assert prodigy.pin_this_thread_to_container_cpu_index(last) == cpu_range.high_cpu
         assert os.sched_getaffinity(0) == {cpu_range.high_cpu}
         assert prodigy.current_container_cpu_range() == cpu_range
         try:
            prodigy.pin_this_thread_to_container_cpu_index(last + 1)
            raise AssertionError("an index past the range was not refused")
         except IndexError:
            pass
      except BaseException as error:
         failures.append(error)

   thread = threading.Thread(target=check)
   thread.start()
   thread.join()
   if failures:
      raise failures[0]


def main() -> None:
   params = test_fixture_decoders()
   test_frame_helpers(params)
   test_single_holder(params)
   test_collection_limits()
   test_frame_size_limit()
   test_stateful_member_retired(params)
   test_resource_delta(params)
   test_aegis_vectors()
   test_container_cpu_range()
   asyncio.run(test_reactor(params))
   print("python prodigy-sdk tests passed")


if __name__ == "__main__":
   main()
