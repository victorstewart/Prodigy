# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import abc
import asyncio
import errno
import ipaddress
import os
import socket
import struct
import sys
import threading
from dataclasses import dataclass, field, replace
from enum import Enum, IntEnum, auto
from typing import Any, Awaitable, Iterable

from gxhash import GxHash64
from pyaegis import Aegis128L

SDK_VERSION = "1.0.0"
WIRE_SERIES = "WIRE_V2"
WIRE_PROTOCOL_VERSION = 5
AEGIS_ALIGNMENT = 16
AEGIS_HEADER_BYTES = 24
AEGIS_MAX_FRAME_BYTES = 2 * 1024 * 1024
AEGIS_MIN_FRAME_BYTES = 48
AEGIS_NONCE_BYTES = 16
AEGIS_PAIRING_HASH_SEED = 0x4D595DF4D0F33173
AEGIS_TAG_BYTES = 16
# Decoder limits shared by every Prodigy SDK. A frame larger than
# MAX_MESSAGE_FRAME_BYTES (the neuron's own control-frame ceiling) is rejected
# before its body is buffered, and a collection count is rejected before any
# allocation when it exceeds MAX_WIRE_COLLECTION_ELEMENTS or when the remaining
# payload is too short to encode that many elements.
MAX_MESSAGE_FRAME_BYTES = 256 * 1024 * 1024
MAX_WIRE_COLLECTION_ELEMENTS = 16 * 1024


class ProtocolError(RuntimeError):
   pass


@dataclass(frozen=True)
class U128:
   bytes: bytes

   def __post_init__(self) -> None:
      if len(self.bytes) != 16:
         raise ValueError("u128 values must be 16 bytes")


@dataclass(frozen=True)
class IPAddress:
   address: bytes
   is_ipv6: bool

   def __post_init__(self) -> None:
      if len(self.address) != 16:
         raise ValueError("IP addresses must be 16 bytes")


@dataclass(frozen=True)
class IPPrefix:
   address: bytes
   cidr: int
   is_ipv6: bool

   def __post_init__(self) -> None:
      if len(self.address) != 16:
         raise ValueError("IP prefixes must be 16 bytes")


class ServiceRole(IntEnum):
   """The role of a paired service. The values match Prodigy's
   prodigy/sdk/cpp/prodigy_service_role.h; 0 and 6-255 are invalid on the wire."""

   CLIENTS = 1
   SIBLINGS = 2
   COUSINS = 3
   SEEDING = 4
   SHARDING = 5


# A stateless application's service, or a peer that has no shard group.
NO_SHARD_GROUP = 0xFFFFFFFF
MAX_APPLICATION_NAME_BYTES = 96
_APPLICATION_NAME_BYTES = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def service_role_valid(role: int) -> bool:
   return ServiceRole.CLIENTS <= role <= ServiceRole.SHARDING


def application_name_valid(name: str | bytes) -> bool:
   """Application names are 1-96 bytes of [A-Za-z0-9_.-] that do not start with a digit."""
   if isinstance(name, str):
      if not name.isascii():
         return False
      name = name.encode("ascii")
   return 0 < len(name) <= MAX_APPLICATION_NAME_BYTES and not (0x30 <= name[0] <= 0x39) and all(byte in _APPLICATION_NAME_BYTES for byte in name)


@dataclass(frozen=True)
class OwnService:
   """One service this member advertises."""

   role: ServiceRole
   shard_group: int
   port: int


@dataclass(frozen=True)
class Pairing:
   """A pairing as a container sees it: the peer application's name, the role of
   the paired service and its shard groups, then the address and the rest.

   The subscription (topic 5) and advertisement (topic 4) frames carry this one
   record; the direction supplies the meaning. In a subscriber's pairing the
   peer is the advertiser. In an advertiser's pairing the peer is the
   subscriber, and role/service_shard_group say which of this container's own
   services it is for.

   pairing_token is transitional and opaque: Prodigy removes it in a later wire
   version. Applications must not read it; AegisSession uses it for the
   pairing hash.
   """

   activate: bool
   role: ServiceRole
   # The paired service's group, or NO_SHARD_GROUP for a stateless advertiser.
   service_shard_group: int
   # The peer member's own group, or NO_SHARD_GROUP if the peer is stateless.
   peer_shard_group: int
   # The advertiser's port.
   port: int
   secret: U128
   # The peer container's address.
   address: U128
   pairing_token: int
   peer_application_name: str

   def ipv6_addr(self) -> ipaddress.IPv6Address:
      return ipaddress.IPv6Address(self.address.bytes)


AdvertisementPairing = Pairing
SubscriptionPairing = Pairing


class ResourceDeltaPhase(IntEnum):
   """One resize operation on ContainerTopic.RESOURCE_DELTA, both directions.

   The Neuron sends REQUEST with the target; the container answers with the
   same delta_id and ADOPTED (what it now uses; it may answer more than once
   as adoption progresses), REJECTED, or DEFERRED (grant fine, adoption
   pending).
   """

   REQUEST = 0
   ADOPTED = 1
   REJECTED = 2
   DEFERRED = 3


class ResourceDeltaCPUMode(IntEnum):
   DEDICATED = 0
   SHARED = 1


class ResourceDeltaReasonCode(IntEnum):
   """Why a store rejected or deferred: UNSPECIFIED; RELAUNCH_REQUIRED (only a
   relaunch at the new size can do this); BELOW_ALLOCATED (the target is below
   what the store has allocated)."""

   UNSPECIFIED = 0
   RELAUNCH_REQUIRED = 1
   BELOW_ALLOCATED = 2


RESOURCE_DELTA_VERSION = 2
RESOURCE_DELTA_MAX_REASON_BYTES = 256


@dataclass(frozen=True)
class ResourceDelta:
   phase: ResourceDeltaPhase
   delta_id: int
   cpu_mode: ResourceDeltaCPUMode
   # Dedicated: whole cores. Shared: the core hint only; cpu_millis is the grant.
   logical_cores: int
   cpu_millis: int
   memory_mb: int
   storage_mb: int
   # Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
   low_cpu: int
   high_cpu: int
   is_downscale: bool
   grace_seconds: int
   # REJECTED and DEFERRED only; UNSPECIFIED otherwise.
   reason_code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.UNSPECIFIED
   reason: str = ""


# Payload of every ready frame (ContainerTopic.HEALTHY): whether this container
# answers resizes and, when it does, how long the Neuron waits for an answer
# that is not DEFERRED.
RESIZE_ADOPTION_DECLARATION_VERSION = 1
RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS = 30
RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS = 600


@dataclass(frozen=True)
class ResizeAdoptionDeclaration:
   acknowledges_resize: bool = False
   adoption_timeout_seconds: int = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True)
class StatefulMemberRetirement:
   """Another member of this container's stateful application is permanently
   retired: its identity never returns. Restarts, in-place updates and transient
   disconnects never produce one. A non-zero replacement names the member that
   took its place; that member's pairings were delivered first."""

   sequence: int
   container_uuid: U128
   address: U128
   shard_group: int
   replacement_container_uuid: U128
   replacement_address: U128


@dataclass(frozen=True)
class MetricPair:
   key: int
   value: int


class AegisRole(IntEnum):
   """Which side of a pairing an Aegis session serves."""

   NONE = 0
   ADVERTISER = 1
   SUBSCRIBER = 2


@dataclass(frozen=True)
class MessageFrame:
   topic: "ContainerTopic"
   payload: bytes


@dataclass(frozen=True)
class TlsIdentity:
   name: str
   generation: int
   not_before_ms: int
   not_after_ms: int
   cert_pem: str
   key_pem: str
   chain_pem: str
   dns_sans: list[str] = field(default_factory=list)
   ip_sans: list[IPAddress] = field(default_factory=list)
   tags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ApiCredential:
   name: str
   provider: str
   generation: int
   expires_at_ms: int
   active_from_ms: int
   sunset_at_ms: int
   material: str
   metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TlsResumptionKeyEpoch:
   generation: int
   role: int
   key_id: bytes
   master_secret: bytes
   issue_until_ms: int
   accept_until_ms: int


@dataclass(frozen=True)
class TlsResumptionSnapshot:
   generation: int
   wormhole_name: str
   key_ring: list[TlsResumptionKeyEpoch]


@dataclass(frozen=True)
class CredentialBundle:
   tls_identities: list[TlsIdentity] = field(default_factory=list)
   api_credentials: list[ApiCredential] = field(default_factory=list)
   tls_resumption_snapshots: list[TlsResumptionSnapshot] = field(default_factory=list)
   bundle_generation: int = 0


@dataclass(frozen=True)
class CredentialDelta:
   bundle_generation: int = 0
   updated_tls: list[TlsIdentity] = field(default_factory=list)
   removed_tls_names: list[str] = field(default_factory=list)
   updated_api: list[ApiCredential] = field(default_factory=list)
   removed_api_names: list[str] = field(default_factory=list)
   updated_resumption_snapshots: list[TlsResumptionSnapshot] = field(default_factory=list)
   removed_resumption_wormhole_names: list[str] = field(default_factory=list)
   reason: str = ""


@dataclass
class ContainerParameters:
   uuid: U128
   memory_mb: int
   storage_mb: int
   logical_cores: int
   neuron_fd: int
   low_cpu: int
   high_cpu: int
   # Inherited cgroup FDs supplied by the runtime before the neuron FD.
   isolated_child_cgroups: list[int] = field(default_factory=list)
   # The background child's inherited cgroup FD, or -1 when there is none.
   background_child_cgroup: int = -1
   # This container's own application name.
   application_name: str = ""
   # Bit r is set when this member holds role r (siblings, cousins, seeding,
   # sharding). The sharding bit means the plan is sharded.
   own_roles: int = 0
   # This member's shard group, or NO_SHARD_GROUP when stateless.
   shard_group: int = NO_SHARD_GROUP
   # The plan's shard group count, or 0 when stateless.
   shard_groups: int = 0
   own_services: list[OwnService] = field(default_factory=list)
   subscription_pairings: list[SubscriptionPairing] = field(default_factory=list)
   advertisement_pairings: list[AdvertisementPairing] = field(default_factory=list)
   private6: IPPrefix | None = None
   just_crashed: bool = False
   datacenter_unique_tag: int = 0
   flags: list[int] = field(default_factory=list)
   credential_bundle: CredentialBundle | None = None
   task_attempt_number: int = 0


@dataclass(frozen=True)
class AegisFrameHeader:
   size: int
   nonce: U128
   encrypted_data_size: int


@dataclass(frozen=True)
class AegisSession:
   secret: U128
   pairing_token: int
   role: AegisRole = AegisRole.NONE

   @classmethod
   def from_advertisement(cls, pairing: AdvertisementPairing) -> "AegisSession":
      return cls(secret=pairing.secret, pairing_token=pairing.pairing_token, role=AegisRole.ADVERTISER)

   @classmethod
   def from_subscription(cls, pairing: SubscriptionPairing) -> "AegisSession":
      return cls(secret=pairing.secret, pairing_token=pairing.pairing_token, role=AegisRole.SUBSCRIBER)

   def pairing_hash(self) -> int:
      """gxhash64(secret[16] || pairing_token[8], AEGIS_PAIRING_HASH_SEED)."""
      data = self.secret.bytes + struct.pack("<Q", self.pairing_token)
      return GxHash64(seed=AEGIS_PAIRING_HASH_SEED).hash(data)

   def build_tfo_data(self, aux: bytes = b"") -> bytes:
      return struct.pack("<Q", self.pairing_hash()) + aux

   def encrypt(
      self,
      plaintext: bytes,
      *,
      nonce: U128 | None = None,
      into: bytearray | None = None,
   ) -> bytes:
      if nonce is None:
         nonce = U128(os.urandom(AEGIS_NONCE_BYTES))
      return self.encrypt_with_nonce(plaintext, nonce, into=into)

   def encrypt_with_nonce(
      self,
      plaintext: bytes,
      nonce: U128,
      *,
      into: bytearray | None = None,
   ) -> bytes:
      frame_bytes = aegis_frame_bytes_for_plaintext(len(plaintext))
      _validate_aegis_frame_bytes(frame_bytes)

      frame = into if into is not None else bytearray(frame_bytes)
      if len(frame) < frame_bytes:
         raise ValueError("provided Aegis output buffer is too small")

      encrypted_data_size = len(plaintext) + AEGIS_TAG_BYTES
      struct.pack_into("<I", frame, 0, frame_bytes)
      frame[4:20] = nonce.bytes
      struct.pack_into("<I", frame, 20, encrypted_data_size)

      _AEGIS_128L.encrypt(
         self.secret.bytes,
         nonce.bytes,
         plaintext,
         bytes(memoryview(frame)[:4]),
         into=memoryview(frame)[AEGIS_HEADER_BYTES:AEGIS_HEADER_BYTES + encrypted_data_size],
      )
      if frame_bytes > (AEGIS_HEADER_BYTES + encrypted_data_size):
         frame[AEGIS_HEADER_BYTES + encrypted_data_size:frame_bytes] = b"\0" * (
            frame_bytes - (AEGIS_HEADER_BYTES + encrypted_data_size)
         )
      return bytes(memoryview(frame)[:frame_bytes])

   def decrypt(self, frame: bytes, *, into: bytearray | None = None) -> tuple[bytes, AegisFrameHeader]:
      header = decode_aegis_frame_header(frame)
      plaintext = _AEGIS_128L.decrypt(
         self.secret.bytes,
         header.nonce.bytes,
         frame[AEGIS_HEADER_BYTES:AEGIS_HEADER_BYTES + header.encrypted_data_size],
         frame[:4],
         into=into,
      )
      return plaintext, header


class ContainerTopic(IntEnum):
   NONE = 0
   PING = 1
   PONG = 2
   STOP = 3
   ADVERTISEMENT_PAIRING = 4
   SUBSCRIPTION_PAIRING = 5
   HEALTHY = 6
   MESSAGE = 7
   RESOURCE_DELTA = 8
   DATACENTER_UNIQUE_TAG = 9
   STATISTICS = 10
   # 11 carried the retired resource delta ack; never reused, parsing rejects it.
   CREDENTIALS_REFRESH = 12
   WORMHOLES_REFRESH = 13
   RUNTIME_READY = 14
   # 15-22, 24-26 and 29-36 are not SDK topics (30-36 are Prodigy-internal);
   # parsing rejects them.
   # Neuron -> container stateful-store authority, source cut and proof
   # recovery. The SDK accepts them and ignores the body.
   STATEFUL_STORE_SEED_AUTHORITY = 23
   STATEFUL_STORE_SOURCE_CUT = 27
   STATEFUL_STORE_PROOF_RECOVERY = 28
   STATEFUL_MEMBER_RETIRED = 37
   # Neuron -> container only: this member's status for one of its
   # single-holder advertisements.
   SINGLE_HOLDER = 38
   # Neuron -> container only: the member's shard group and the deployment's
   # current shard-group count, sent when the count grows. No reply; the SDK
   # accepts it and ignores the body.
   STATEFUL_SHARD_GROUPS = 39
   # 40 is container -> Neuron recovery progress, which no SDK sends yet.
   # One encoded conditional handoff, relayed to a member of a group with
   # conditional routing. The SDK accepts it and ignores the body.
   CONDITIONAL_HANDOFF = 41


_CONTAINER_PARAMETERS_MAGIC = b"PRDPAR03"
_CREDENTIAL_BUNDLE_MAGIC = b"PRDBUN01"
_CREDENTIAL_DELTA_MAGIC = b"PRDDEL01"
_FRAME_HEADER = struct.Struct("<I H B B")
_METRIC_PAIR = struct.Struct("<Q Q")

# Smallest wire encoding of one element of each decoded collection.
_WIRE_STRING_MIN_BYTES = 4  # u32 length
_WIRE_STRING_PAIR_MIN_BYTES = 8  # two strings
_WIRE_IP_ADDRESS_MIN_BYTES = 17  # 16 bytes + bool
_WIRE_TLS_IDENTITY_MIN_BYTES = 52  # 4 strings, u64, 2 i64, 3 arrays
_WIRE_API_CREDENTIAL_MIN_BYTES = 48  # 3 strings, u64, 3 i64, map
_WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES = 73  # u64, u8, 16, 32, 2 i64
_WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES = 16  # u64, string, array
_WIRE_OWN_SERVICE_MIN_BYTES = 7  # u8, u32, u16
_WIRE_STARTUP_PAIRING_MIN_BYTES = 54  # pairing tail with a 1-byte name
_WIRE_FLAG_MIN_BYTES = 8  # u64
_AEGIS_128L = Aegis128L(AEGIS_TAG_BYTES)


class _Reader:
   def __init__(self, data: bytes):
      self._data = memoryview(data)
      self._offset = 0

   def remaining(self) -> int:
      return len(self._data) - self._offset

   def done(self) -> bool:
      return self.remaining() == 0

   def raw(self, count: int) -> bytes:
      if count < 0 or count > self.remaining():
         raise ProtocolError("truncated payload")
      start = self._offset
      self._offset += count
      return bytes(self._data[start:self._offset])

   def expect(self, marker: bytes) -> None:
      if self.raw(len(marker)) != marker:
         raise ProtocolError("unexpected magic")

   def u8(self) -> int:
      return self.raw(1)[0]

   def boolean(self) -> bool:
      value = self.u8()
      if value not in (0, 1):
         raise ProtocolError("invalid boolean")
      return bool(value)

   def u16(self) -> int:
      return struct.unpack("<H", self.raw(2))[0]

   def u32(self) -> int:
      return struct.unpack("<I", self.raw(4))[0]

   def collection_count(self, min_element_bytes: int) -> int:
      count = self.u32()
      if count > MAX_WIRE_COLLECTION_ELEMENTS:
         raise ProtocolError("wire collection exceeds limit")
      if count > self.remaining() // min_element_bytes:
         raise ProtocolError("wire collection exceeds remaining payload")
      return count

   def i32(self) -> int:
      return struct.unpack("<i", self.raw(4))[0]

   def u64(self) -> int:
      return struct.unpack("<Q", self.raw(8))[0]

   def i64(self) -> int:
      return struct.unpack("<q", self.raw(8))[0]

   def u128(self) -> U128:
      return U128(self.raw(16))

   def string(self) -> str:
      return self.raw(self.u32()).decode("utf-8")


class _Writer:
   def __init__(self):
      self._parts: list[bytes] = []

   def raw(self, value: bytes) -> None:
      self._parts.append(value)

   def u8(self, value: int) -> None:
      self.raw(struct.pack("<B", value))

   def boolean(self, value: bool) -> None:
      self.u8(1 if value else 0)

   def u16(self, value: int) -> None:
      self.raw(struct.pack("<H", value))

   def u32(self, value: int) -> None:
      self.raw(struct.pack("<I", value))

   def u64(self, value: int) -> None:
      self.raw(struct.pack("<Q", value))

   def string(self, value: str) -> None:
      encoded = value.encode("utf-8")
      self.u32(len(encoded))
      self.raw(encoded)

   def finish(self) -> bytes:
      return b"".join(self._parts)


def _decode_ip_address(reader: _Reader) -> IPAddress:
   return IPAddress(reader.raw(16), reader.boolean())


def _decode_ip_prefix(reader: _Reader) -> IPPrefix:
   address = _decode_ip_address(reader)
   return IPPrefix(address.address, reader.u8(), address.is_ipv6)


def _decode_string_array(reader: _Reader) -> list[str]:
   return [reader.string() for _ in range(reader.collection_count(_WIRE_STRING_MIN_BYTES))]


def _skip_string_array(reader: _Reader) -> None:
   for _ in range(reader.collection_count(_WIRE_STRING_MIN_BYTES)):
      reader.string()


def _decode_tls_resumption_key_epoch(reader: _Reader) -> TlsResumptionKeyEpoch:
   generation = reader.u64()
   role = reader.u8()
   if role > 1:
      raise ProtocolError("invalid tls resumption key role")
   return TlsResumptionKeyEpoch(
      generation=generation,
      role=role,
      key_id=reader.raw(16),
      master_secret=reader.raw(32),
      issue_until_ms=reader.i64(),
      accept_until_ms=reader.i64(),
   )


def _decode_tls_resumption_snapshots(reader: _Reader) -> list[TlsResumptionSnapshot]:
   snapshots: list[TlsResumptionSnapshot] = []
   for _ in range(reader.collection_count(_WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES)):
      generation = reader.u64()
      wormhole_name = reader.string()
      snapshots.append(TlsResumptionSnapshot(
         generation=generation,
         wormhole_name=wormhole_name,
         key_ring=[_decode_tls_resumption_key_epoch(reader) for _ in range(
            reader.collection_count(_WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES))],
      ))
   return snapshots


def _decode_ip_address_array(reader: _Reader) -> list[IPAddress]:
   return [_decode_ip_address(reader) for _ in range(reader.collection_count(_WIRE_IP_ADDRESS_MIN_BYTES))]


def _decode_tls_identity(reader: _Reader) -> TlsIdentity:
   return TlsIdentity(
      name=reader.string(),
      generation=reader.u64(),
      not_before_ms=reader.i64(),
      not_after_ms=reader.i64(),
      cert_pem=reader.string(),
      key_pem=reader.string(),
      chain_pem=reader.string(),
      dns_sans=_decode_string_array(reader),
      ip_sans=_decode_ip_address_array(reader),
      tags=_decode_string_array(reader),
   )


def _decode_api_credential(reader: _Reader) -> ApiCredential:
   metadata: dict[str, str] = {}
   name = reader.string()
   provider = reader.string()
   generation = reader.u64()
   expires_at_ms = reader.i64()
   active_from_ms = reader.i64()
   sunset_at_ms = reader.i64()
   material = reader.string()
   for _ in range(reader.collection_count(_WIRE_STRING_PAIR_MIN_BYTES)):
      key = reader.string()
      metadata[key] = reader.string()
   return ApiCredential(
      name=name,
      provider=provider,
      generation=generation,
      expires_at_ms=expires_at_ms,
      active_from_ms=active_from_ms,
      sunset_at_ms=sunset_at_ms,
      material=material,
      metadata=metadata,
   )


def _decode_credential_bundle_fields(reader: _Reader) -> CredentialBundle:
   tls_identities = [_decode_tls_identity(reader) for _ in range(reader.collection_count(_WIRE_TLS_IDENTITY_MIN_BYTES))]
   api_credentials = [_decode_api_credential(reader) for _ in range(reader.collection_count(_WIRE_API_CREDENTIAL_MIN_BYTES))]
   bundle_generation = reader.u64()
   tls_resumption_snapshots = _decode_tls_resumption_snapshots(reader)
   return CredentialBundle(
      tls_identities=tls_identities,
      api_credentials=api_credentials,
      tls_resumption_snapshots=tls_resumption_snapshots,
      bundle_generation=bundle_generation,
   )


def decode_credential_bundle(data: bytes) -> CredentialBundle:
   reader = _Reader(data)
   reader.expect(_CREDENTIAL_BUNDLE_MAGIC)
   bundle = _decode_credential_bundle_fields(reader)
   if not reader.done():
      raise ProtocolError("credential bundle has trailing bytes")
   return bundle


def decode_credential_delta(data: bytes) -> CredentialDelta:
   reader = _Reader(data)
   reader.expect(_CREDENTIAL_DELTA_MAGIC)
   delta = CredentialDelta(
      bundle_generation=reader.u64(),
      updated_tls=[_decode_tls_identity(reader) for _ in range(reader.collection_count(_WIRE_TLS_IDENTITY_MIN_BYTES))],
      removed_tls_names=_decode_string_array(reader),
      updated_api=[_decode_api_credential(reader) for _ in range(reader.collection_count(_WIRE_API_CREDENTIAL_MIN_BYTES))],
      removed_api_names=_decode_string_array(reader),
      reason=reader.string(),
      updated_resumption_snapshots=_decode_tls_resumption_snapshots(reader),
      removed_resumption_wormhole_names=_decode_string_array(reader),
   )
   if not reader.done():
      raise ProtocolError("credential delta has trailing bytes")
   return delta


def _decode_pairing_tail(reader: _Reader, activate: bool) -> Pairing:
   """Decodes the pairing body from `role` onward, as the startup parameters
   carry it: role u8, reserved u8 (0), service_shard_group u32,
   peer_shard_group u32, port u16, secret u128, address u128,
   pairing_token u64, name_length u8, name."""
   role = reader.u8()
   reserved = reader.u8()
   service_shard_group = reader.u32()
   peer_shard_group = reader.u32()
   port = reader.u16()
   secret = reader.u128()
   address = reader.u128()
   pairing_token = reader.u64()
   name = reader.raw(reader.u8())
   if reserved != 0:
      raise ProtocolError("pairing reserved byte is not zero")
   if not service_role_valid(role):
      raise ProtocolError(f"invalid pairing role {role}")
   if not application_name_valid(name):
      raise ProtocolError("invalid pairing peer application name")
   return Pairing(
      activate=activate,
      role=ServiceRole(role),
      service_shard_group=service_shard_group,
      peer_shard_group=peer_shard_group,
      port=port,
      secret=secret,
      address=address,
      pairing_token=pairing_token,
      peer_application_name=name.decode("ascii"),
   )


_MAX_ISOLATED_CHILD_CGROUPS = 64
_OWN_ROLES_VALID_BITS = 0b0011_1110


def decode_container_parameters(data: bytes) -> ContainerParameters:
   reader = _Reader(data)
   reader.expect(_CONTAINER_PARAMETERS_MAGIC)

   uuid = reader.u128()
   memory_mb = reader.u32()
   storage_mb = reader.u32()
   logical_cores = reader.u16()
   cgroup_count = reader.u8()
   if cgroup_count > _MAX_ISOLATED_CHILD_CGROUPS:
      raise ProtocolError("too many isolated child cgroups")
   isolated_child_cgroups = [reader.i32() for _ in range(cgroup_count)]
   if any(fd < 3 for fd in isolated_child_cgroups):
      raise ProtocolError("invalid isolated child cgroup fd")
   background_child_cgroup = reader.i32()
   if background_child_cgroup != -1 and background_child_cgroup < 3:
      raise ProtocolError("invalid background child cgroup fd")

   params = ContainerParameters(
      uuid=uuid,
      memory_mb=memory_mb,
      storage_mb=storage_mb,
      logical_cores=logical_cores,
      neuron_fd=reader.i32(),
      low_cpu=reader.i32(),
      high_cpu=reader.i32(),
      isolated_child_cgroups=isolated_child_cgroups,
      background_child_cgroup=background_child_cgroup,
   )

   application_name = reader.raw(reader.u8())
   if not application_name_valid(application_name):
      raise ProtocolError("invalid application name")
   params.application_name = application_name.decode("ascii")
   params.own_roles = reader.u8()
   if params.own_roles & ~_OWN_ROLES_VALID_BITS:
      raise ProtocolError("invalid own roles")
   params.shard_group = reader.u32()
   params.shard_groups = reader.u32()
   for _ in range(reader.collection_count(_WIRE_OWN_SERVICE_MIN_BYTES)):
      role = reader.u8()
      if not service_role_valid(role):
         raise ProtocolError(f"invalid own service role {role}")
      params.own_services.append(OwnService(ServiceRole(role), reader.u32(), reader.u16()))
   params.subscription_pairings = [
      _decode_pairing_tail(reader, True)
      for _ in range(reader.collection_count(_WIRE_STARTUP_PAIRING_MIN_BYTES))
   ]
   params.advertisement_pairings = [
      _decode_pairing_tail(reader, True)
      for _ in range(reader.collection_count(_WIRE_STARTUP_PAIRING_MIN_BYTES))
   ]
   params.private6 = _decode_ip_prefix(reader)
   params.just_crashed = reader.boolean()
   params.datacenter_unique_tag = reader.u8()
   params.flags = [reader.u64() for _ in range(reader.collection_count(_WIRE_FLAG_MIN_BYTES))]
   if reader.boolean():
      params.credential_bundle = _decode_credential_bundle_fields(reader)
   # deployment_id is carried on the wire but not exposed to applications.
   reader.u64()
   params.task_attempt_number = reader.u32()
   if not reader.done():
      raise ProtocolError("container parameters have trailing bytes")
   return params


def _read_all(fd: int) -> bytes:
   chunks: list[bytes] = []
   total = 0
   while True:
      chunk = os.read(fd, 65536)
      if not chunk:
         return b"".join(chunks)
      total += len(chunk)
      if total > MAX_MESSAGE_FRAME_BYTES:
         raise ProtocolError("bootstrap payload exceeds limit")
      chunks.append(chunk)


def load_container_parameters_from_env_or_argv(
   argv: list[str] | None = None,
   env: dict[str, str] | None = None,
) -> ContainerParameters:
   if env is None:
      env = os.environ
   if argv is None:
      argv = sys.argv

   fd_text = env.get("PRODIGY_PARAMS_FD")
   if fd_text:
      fd = int(fd_text)
      try:
         os.lseek(fd, 0, os.SEEK_SET)
         return decode_container_parameters(_read_all(fd))
      finally:
         try:
            os.close(fd)
         except OSError:
            pass

   if len(argv) > 1:
      return decode_container_parameters(os.fsencode(argv[1]))

   raise ProtocolError("missing PRODIGY_PARAMS_FD and argv bootstrap payload")


def _read_exact(fd: int, count: int) -> bytes:
   data = bytearray()
   while len(data) < count:
      chunk = os.read(fd, count - len(data))
      if not chunk:
         raise EOFError("socket closed")
      data.extend(chunk)
   return bytes(data)


def _write_all(fd: int, data: bytes) -> None:
   view = memoryview(data)
   total = 0
   while total < len(view):
      written = os.write(fd, view[total:])
      if written <= 0:
         raise OSError("short write")
      total += written


def _validate_message_frame_size(size: int) -> None:
   if size < _FRAME_HEADER.size or size > MAX_MESSAGE_FRAME_BYTES:
      raise ProtocolError("invalid frame size")
   if size % 16 != 0:
      raise ProtocolError("frame is not 16-byte padded")


def _build_frame(topic: ContainerTopic, payload: bytes = b"") -> bytes:
   if len(payload) > MAX_MESSAGE_FRAME_BYTES - _FRAME_HEADER.size:
      raise ProtocolError("frame exceeds limit")
   padding = (-(_FRAME_HEADER.size + len(payload))) % 16
   size = _FRAME_HEADER.size + len(payload) + padding
   return _FRAME_HEADER.pack(size, int(topic), padding, _FRAME_HEADER.size) + payload + (b"\0" * padding)


def build_message_frame(topic: ContainerTopic, payload: bytes = b"") -> bytes:
   return _build_frame(topic, payload)


def encode_resize_adoption_declaration(declaration: ResizeAdoptionDeclaration) -> bytes:
   if declaration.acknowledges_resize and not (
      isinstance(declaration.adoption_timeout_seconds, int)
      and 1 <= declaration.adoption_timeout_seconds <= RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS
   ):
      raise ValueError("resize adoption timeout must be 1..600 seconds")
   writer = _Writer()
   writer.u8(RESIZE_ADOPTION_DECLARATION_VERSION)
   writer.boolean(declaration.acknowledges_resize)
   writer.u16(
      declaration.adoption_timeout_seconds if declaration.acknowledges_resize else RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS
   )
   return writer.finish()


def decode_resize_adoption_declaration(payload: bytes) -> ResizeAdoptionDeclaration:
   reader = _Reader(payload)
   if reader.u8() != RESIZE_ADOPTION_DECLARATION_VERSION:
      raise ProtocolError("unsupported resize adoption declaration version")
   acknowledges_resize = reader.boolean()
   timeout_seconds = reader.u16()
   if not reader.done():
      raise ProtocolError("resize adoption declaration has trailing bytes")
   if not acknowledges_resize:
      return ResizeAdoptionDeclaration()
   if timeout_seconds < 1 or timeout_seconds > RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS:
      raise ProtocolError("resize adoption timeout out of range")
   return ResizeAdoptionDeclaration(True, timeout_seconds)


def build_ready_frame(declaration: ResizeAdoptionDeclaration = ResizeAdoptionDeclaration()) -> bytes:
   """The ready frame always carries the declaration; the default declares
   that this container does not answer resizes."""
   return build_message_frame(ContainerTopic.HEALTHY, encode_resize_adoption_declaration(declaration))


def build_runtime_ready_frame() -> bytes:
   return build_message_frame(ContainerTopic.RUNTIME_READY)


def build_statistics_frame(metrics: Iterable[MetricPair]) -> bytes:
   return build_message_frame(ContainerTopic.STATISTICS, _encode_metric_pairs(metrics))


def _resource_delta_reasoned(phase: int) -> bool:
   return phase in (ResourceDeltaPhase.REJECTED, ResourceDeltaPhase.DEFERRED)


def _resource_delta_cpu_range_valid(cpu_mode: int, low_cpu: int, high_cpu: int) -> bool:
   if cpu_mode == ResourceDeltaCPUMode.SHARED:
      return low_cpu == 0 and high_cpu == 0
   return low_cpu <= high_cpu


def encode_resource_delta_payload(delta: ResourceDelta) -> bytes:
   reason = delta.reason.encode("utf-8")
   reasoned = _resource_delta_reasoned(delta.phase)
   if (
      delta.phase not in tuple(ResourceDeltaPhase)
      or delta.cpu_mode not in tuple(ResourceDeltaCPUMode)
      or delta.reason_code not in tuple(ResourceDeltaReasonCode)
      or not 0 < delta.delta_id <= 0xFFFFFFFFFFFFFFFF
      or len(reason) > RESOURCE_DELTA_MAX_REASON_BYTES
      or (not reasoned and (reason or delta.reason_code != ResourceDeltaReasonCode.UNSPECIFIED))
      or not _resource_delta_cpu_range_valid(delta.cpu_mode, delta.low_cpu, delta.high_cpu)
   ):
      raise ValueError("invalid resource delta")
   writer = _Writer()
   writer.u8(RESOURCE_DELTA_VERSION)
   writer.u8(int(delta.phase))
   writer.u64(delta.delta_id)
   writer.u8(int(delta.cpu_mode))
   writer.u16(delta.logical_cores)
   writer.u32(delta.cpu_millis)
   writer.u32(delta.memory_mb)
   writer.u32(delta.storage_mb)
   writer.u16(delta.low_cpu)
   writer.u16(delta.high_cpu)
   writer.boolean(delta.is_downscale)
   writer.u32(delta.grace_seconds)
   writer.u8(int(delta.reason_code))
   writer.u16(len(reason))
   writer.raw(reason)
   return writer.finish()


def decode_resource_delta_payload(payload: bytes) -> ResourceDelta:
   reader = _Reader(payload)
   if reader.u8() != RESOURCE_DELTA_VERSION:
      raise ProtocolError("unsupported resource delta version")
   phase = reader.u8()
   delta_id = reader.u64()
   cpu_mode = reader.u8()
   if phase > ResourceDeltaPhase.DEFERRED or delta_id == 0 or cpu_mode > ResourceDeltaCPUMode.SHARED:
      raise ProtocolError("invalid resource delta")
   logical_cores = reader.u16()
   cpu_millis = reader.u32()
   memory_mb = reader.u32()
   storage_mb = reader.u32()
   low_cpu = reader.u16()
   high_cpu = reader.u16()
   is_downscale = reader.boolean()
   grace_seconds = reader.u32()
   reason_code = reader.u8()
   reason_bytes = reader.u16()
   if reason_code > ResourceDeltaReasonCode.BELOW_ALLOCATED or reason_bytes > RESOURCE_DELTA_MAX_REASON_BYTES:
      raise ProtocolError("invalid resource delta reason")
   reason = reader.raw(reason_bytes)
   if not reader.done():
      raise ProtocolError("resource delta has trailing bytes")
   if (not _resource_delta_reasoned(phase) and (reason_bytes or reason_code)) or not _resource_delta_cpu_range_valid(
      cpu_mode, low_cpu, high_cpu
   ):
      raise ProtocolError("invalid resource delta")
   try:
      reason_text = reason.decode("utf-8")
   except UnicodeDecodeError as exc:
      raise ProtocolError("resource delta reason is not UTF-8") from exc
   return ResourceDelta(
      phase=ResourceDeltaPhase(phase),
      delta_id=delta_id,
      cpu_mode=ResourceDeltaCPUMode(cpu_mode),
      logical_cores=logical_cores,
      cpu_millis=cpu_millis,
      memory_mb=memory_mb,
      storage_mb=storage_mb,
      low_cpu=low_cpu,
      high_cpu=high_cpu,
      is_downscale=is_downscale,
      grace_seconds=grace_seconds,
      reason_code=ResourceDeltaReasonCode(reason_code),
      reason=reason_text,
   )


def build_resource_delta_frame(delta: ResourceDelta) -> bytes:
   return build_message_frame(ContainerTopic.RESOURCE_DELTA, encode_resource_delta_payload(delta))


def build_credentials_refresh_ack_frame(payload: bytes = b"") -> bytes:
   return build_message_frame(ContainerTopic.CREDENTIALS_REFRESH, payload)


_STATEFUL_MEMBER_RETIREMENT_VERSION = 2
_STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES = 1 + 8 + 16 + 16 + 4 + 16 + 16
_STATEFUL_MEMBER_RETIREMENT_ACK_VERSION = 1
_U64_MAX = 0xFFFFFFFFFFFFFFFF
_ZERO_U128 = bytes(16)


def decode_stateful_member_retirement_payload(payload: bytes) -> StatefulMemberRetirement:
   """Decodes version(1) = 2, sequence(8) containerUUID(16) address(16)
   shardGroup(4) replacementContainerUUID(16) replacementAddress(16): exactly
   77 bytes."""
   if len(payload) != _STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES:
      raise ProtocolError("stateful member retirement has invalid length")
   reader = _Reader(payload)
   if reader.u8() != _STATEFUL_MEMBER_RETIREMENT_VERSION:
      raise ProtocolError("unsupported stateful member retirement version")
   retirement = StatefulMemberRetirement(
      sequence=reader.u64(),
      container_uuid=reader.u128(),
      address=reader.u128(),
      shard_group=reader.u32(),
      replacement_container_uuid=reader.u128(),
      replacement_address=reader.u128(),
   )
   if (
      not reader.done()
      or retirement.sequence in (0, _U64_MAX)
      or retirement.container_uuid.bytes == _ZERO_U128
      or retirement.replacement_container_uuid == retirement.container_uuid
      or (
         retirement.replacement_container_uuid.bytes == _ZERO_U128
         and retirement.replacement_address.bytes != _ZERO_U128
      )
   ):
      raise ProtocolError("invalid stateful member retirement")
   return retirement


def build_stateful_member_retired_ack_payload(retirement: StatefulMemberRetirement) -> bytes:
   """Builds version(1) sequence(8) retiredContainerUUID(16)."""
   if retirement.sequence in (0, _U64_MAX) or retirement.container_uuid.bytes == _ZERO_U128:
      raise ValueError("invalid stateful member retirement acknowledgement")
   writer = _Writer()
   writer.u8(_STATEFUL_MEMBER_RETIREMENT_ACK_VERSION)
   writer.u64(retirement.sequence)
   writer.raw(retirement.container_uuid.bytes)
   return writer.finish()


def build_stateful_member_retired_ack_frame(retirement: StatefulMemberRetirement) -> bytes:
   return build_message_frame(
      ContainerTopic.STATEFUL_MEMBER_RETIRED,
      build_stateful_member_retired_ack_payload(retirement),
   )


def aegis_frame_bytes_for_plaintext(plaintext_bytes: int) -> int:
   return (AEGIS_HEADER_BYTES + plaintext_bytes + AEGIS_TAG_BYTES + (AEGIS_ALIGNMENT - 1)) & ~(AEGIS_ALIGNMENT - 1)


def decode_aegis_frame_header(frame: bytes) -> AegisFrameHeader:
   if len(frame) < AEGIS_HEADER_BYTES:
      raise ProtocolError("Aegis frame is truncated")

   (size,) = struct.unpack_from("<I", frame, 0)
   _validate_aegis_frame_bytes(size)
   if len(frame) != size:
      raise ProtocolError("Aegis frame byte length does not match declared size")

   nonce = U128(bytes(frame[4:20]))
   (encrypted_data_size,) = struct.unpack_from("<I", frame, 20)
   if encrypted_data_size < AEGIS_TAG_BYTES:
      raise ProtocolError("Aegis encrypted payload is smaller than the authentication tag")
   if encrypted_data_size > (size - AEGIS_HEADER_BYTES):
      raise ProtocolError("Aegis encrypted payload exceeds the declared frame size")

   return AegisFrameHeader(
      size=size,
      nonce=nonce,
      encrypted_data_size=encrypted_data_size,
   )


def _validate_aegis_frame_bytes(frame_bytes: int) -> None:
   if frame_bytes < AEGIS_MIN_FRAME_BYTES:
      raise ProtocolError("Aegis frame is smaller than the minimum supported size")
   if frame_bytes > AEGIS_MAX_FRAME_BYTES:
      raise ProtocolError("Aegis frame exceeds the maximum supported size")
   if frame_bytes % AEGIS_ALIGNMENT != 0:
      raise ProtocolError("Aegis frame is not aligned to 16 bytes")


def parse_message_frame(data: bytes) -> MessageFrame:
   if len(data) < _FRAME_HEADER.size:
      raise ProtocolError("truncated frame")

   size, topic_raw, padding, header_size = _FRAME_HEADER.unpack(data[:_FRAME_HEADER.size])
   if header_size != _FRAME_HEADER.size:
      raise ProtocolError("unexpected frame header size")
   if size != len(data):
      raise ProtocolError("invalid frame size")
   _validate_message_frame_size(size)

   body = data[header_size:]
   if padding > len(body):
      raise ProtocolError("invalid frame padding")

   try:
      topic = ContainerTopic(topic_raw)
   except ValueError as exc:
      raise ProtocolError(f"unknown topic {topic_raw}") from exc

   return MessageFrame(topic, body[: len(body) - padding])


class FrameDecoder:
   def __init__(self) -> None:
      self._buffer = bytearray()

   def feed(self, data: bytes) -> list[MessageFrame]:
      self._buffer.extend(data)
      frames: list[MessageFrame] = []
      while True:
         frame = self._try_pop_frame()
         if frame is None:
            return frames
         frames.append(frame)

   def _try_pop_frame(self) -> MessageFrame | None:
      if len(self._buffer) < _FRAME_HEADER.size:
         return None

      size, topic_raw, padding, header_size = _FRAME_HEADER.unpack(self._buffer[:_FRAME_HEADER.size])
      if header_size != _FRAME_HEADER.size:
         raise ProtocolError("unexpected frame header size")
      _validate_message_frame_size(size)
      if size > len(self._buffer):
         return None

      frame = bytes(self._buffer[:size])
      del self._buffer[:size]
      return parse_message_frame(frame)


def _read_frame(fd: int) -> tuple[ContainerTopic, bytes]:
   size, topic_raw, padding, header_size = _FRAME_HEADER.unpack(_read_exact(fd, _FRAME_HEADER.size))
   if header_size != _FRAME_HEADER.size:
      raise ProtocolError("unexpected frame header size")
   _validate_message_frame_size(size)
   if padding > size - header_size:
      raise ProtocolError("invalid frame size")

   body = _read_exact(fd, size - header_size)
   payload_size = size - header_size - padding
   if payload_size < 0:
      raise ProtocolError("negative payload size")
   try:
      topic = ContainerTopic(topic_raw)
   except ValueError as exc:
      raise ProtocolError(f"unknown topic {topic_raw}") from exc
   return topic, body[:payload_size]


def _encode_metric_pairs(metrics: Iterable[MetricPair]) -> bytes:
   writer = _Writer()
   for metric in metrics:
      writer.u64(metric.key)
      writer.u64(metric.value)
   return writer.finish()


def _decode_metric_pairs(payload: bytes) -> list[MetricPair]:
   if len(payload) % _METRIC_PAIR.size != 0:
      raise ProtocolError("statistics payload is not pair aligned")
   return [
      MetricPair(*_METRIC_PAIR.unpack_from(payload, offset))
      for offset in range(0, len(payload), _METRIC_PAIR.size)
   ]


PAIRING_FRAME_VERSION = 1
PAIRING_FRAME_FIXED_BYTES = 55


def decode_pairing_payload(payload: bytes) -> Pairing:
   """Strict: version 1, activate 0 or 1, a role of 1-5, reserved 0, a valid
   peer name of 1-96 bytes, and no byte beyond the name."""
   if len(payload) < PAIRING_FRAME_FIXED_BYTES:
      raise ProtocolError("pairing is truncated")
   reader = _Reader(payload)
   if reader.u8() != PAIRING_FRAME_VERSION:
      raise ProtocolError("unsupported pairing version")
   activate = reader.u8()
   if activate > 1:
      raise ProtocolError("invalid pairing activate flag")
   pairing = _decode_pairing_tail(reader, activate == 1)
   if not reader.done():
      raise ProtocolError("pairing has trailing bytes")
   return pairing


def encode_pairing_payload(pairing: Pairing) -> bytes:
   if not service_role_valid(pairing.role) or not application_name_valid(pairing.peer_application_name):
      raise ValueError("pairing needs a role of 1-5 and a valid peer application name")
   name = pairing.peer_application_name.encode("ascii")
   writer = _Writer()
   writer.u8(PAIRING_FRAME_VERSION)
   writer.boolean(pairing.activate)
   writer.u8(int(pairing.role))
   writer.u8(0)
   writer.u32(pairing.service_shard_group)
   writer.u32(pairing.peer_shard_group)
   writer.u16(pairing.port)
   writer.raw(pairing.secret.bytes)
   writer.raw(pairing.address.bytes)
   writer.u64(pairing.pairing_token)
   writer.u8(len(name))
   writer.raw(name)
   return writer.finish()


# The single-holder notice body: exactly 16 bytes, little-endian, packed:
# version u8 (2), role u8 (1-5), is_holder u8 (0/1), reserved u8 (0),
# shard_group u32, generation u64 (never 0).
SINGLE_HOLDER_NOTICE_VERSION = 2
SINGLE_HOLDER_NOTICE_BYTES = 16
_SINGLE_HOLDER_NOTICE = struct.Struct("<B B B B I Q")


@dataclass(frozen=True)
class SingleHolderNotice:
   role: ServiceRole
   shard_group: int
   generation: int
   is_holder: bool


@dataclass(frozen=True)
class SingleHolderState:
   """This member's latest status for one single-holder advertisement.

   Before the first notice it is unknown, generation 0 and not the holder.
   """

   known: bool = False
   generation: int = 0
   is_holder: bool = False


def decode_single_holder_notice(payload: bytes) -> SingleHolderNotice:
   """Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
   reserved 0 and a nonzero generation."""
   if len(payload) != SINGLE_HOLDER_NOTICE_BYTES:
      raise ProtocolError("single holder notice must be exactly 16 bytes")
   version, role, is_holder, reserved, shard_group, generation = _SINGLE_HOLDER_NOTICE.unpack(bytes(payload))
   if version != SINGLE_HOLDER_NOTICE_VERSION:
      raise ProtocolError("unsupported single holder notice version")
   if not service_role_valid(role):
      raise ProtocolError(f"invalid single holder role {role}")
   if is_holder > 1:
      raise ProtocolError("invalid single holder flag")
   if reserved != 0:
      raise ProtocolError("single holder reserved byte is not zero")
   if generation == 0:
      raise ProtocolError("single holder notice needs a nonzero generation")
   return SingleHolderNotice(
      role=ServiceRole(role),
      shard_group=shard_group,
      generation=generation,
      is_holder=is_holder == 1,
   )


def encode_single_holder_notice(notice: SingleHolderNotice) -> bytes:
   return _SINGLE_HOLDER_NOTICE.pack(
      SINGLE_HOLDER_NOTICE_VERSION,
      int(notice.role),
      1 if notice.is_holder else 0,
      0,
      notice.shard_group,
      notice.generation,
   )


@dataclass(frozen=True)
class ContainerCPURange:
   """A dedicated-CPU container's cores as the kernel holds them now.

   ContainerParameters.low_cpu and high_cpu are only the cores the container
   launched on: the Neuron may move them while it runs (a defrag shifts them,
   an in-place step extends them) and re-pins every pinned thread to the same
   index.
   """

   low_cpu: int
   high_cpu: int


# cpu_set_t: 1024 bits.
_CPU_SET_SIZE = 1024


def current_container_cpu_range() -> ContainerCPURange:
   """The container's current cores, one contiguous range (Linux only).

   Containers do not mount cgroupfs: a short-lived thread asks for every CPU
   and the kernel clamps the request to the container's cpuset. A shared-CPU
   container may not set its affinity, so it reads the shared cores it already
   has. Raises ValueError if the cores are not one contiguous range.
   """
   granted: list[set[int]] = []
   failure: list[BaseException] = []

   def probe() -> None:
      try:
         try:
            # pid 0 is the calling thread.
            os.sched_setaffinity(0, range(_CPU_SET_SIZE))
         except OSError:
            pass
         granted.append(set(os.sched_getaffinity(0)))
      except BaseException as error:  # reported on the caller's thread
         failure.append(error)

   thread = threading.Thread(target=probe, name="prodigy-cpu-range-probe")
   thread.start()
   thread.join()
   if failure:
      raise failure[0]
   cpus = sorted(granted[0])
   if not cpus or cpus[-1] - cpus[0] + 1 != len(cpus):
      raise ValueError("the container's cores are not one contiguous range")
   return ContainerCPURange(low_cpu=cpus[0], high_cpu=cpus[-1])


def pin_this_thread_to_container_cpu_index(index: int) -> int:
   """Pin the calling thread to the index-th core of the container's current range.

   The range is read again after pinning: if the Neuron moved the cores in
   between, the thread is pinned again on the new range. Returns the core.
   A move after this returns is the Neuron's to follow.
   """
   for _ in range(16):
      before = current_container_cpu_range()
      if index < 0 or index > before.high_cpu - before.low_cpu:
         raise IndexError("the index is past the container's last core")
      cpu = before.low_cpu + index
      try:
         os.sched_setaffinity(0, {cpu})
      except OSError as error:
         # EINVAL: the core left the container between the read and the pin.
         if error.errno == errno.EINVAL:
            continue
         raise
      if current_container_cpu_range() == before:
         return cpu
   raise BlockingIOError(errno.EAGAIN, "the container's cores kept moving")


class NeuronHubDispatch(abc.ABC):
   def end_of_dynamic_args(self, hub: "NeuronHub") -> None:
      del hub

   @abc.abstractmethod
   def begin_shutdown(self, hub: "NeuronHub") -> None:
      raise NotImplementedError

   def advertisement_pairing(self, hub: "NeuronHub", pairing: AdvertisementPairing) -> None:
      del hub, pairing

   def subscription_pairing(self, hub: "NeuronHub", pairing: SubscriptionPairing) -> None:
      del hub, pairing

   def resource_delta(self, hub: "NeuronHub", delta: ResourceDelta) -> None:
      """A resize request. A hub that called declare_resize_adoption answers it,
      now or later, with adopt_resource_delta, reject_resource_delta or
      defer_resource_delta and the request's delta_id; otherwise the Neuron's
      own step has completed it and the hub's parameters already show the
      target."""
      del hub, delta

   def credentials_refresh(self, hub: "NeuronHub", delta: CredentialDelta) -> None:
      del hub, delta

   def wormholes_refresh(self, hub: "NeuronHub", payload: bytes) -> None:
      del hub, payload

   def message_from_prodigy(self, hub: "NeuronHub", payload: bytes) -> None:
      del hub, payload

   def stateful_member_retired(self, hub: "NeuronHub", retirement: StatefulMemberRetirement) -> bool:
      """Another member of this container's stateful application is permanently
      retired; its identity never returns. Restarts, in-place updates and
      transient disconnects never produce one. A non-zero replacement names the
      member that took its place; its pairings were delivered first. Return True
      once durably applied to auto-acknowledge (handle_frame then returns the
      ack among its outbound frames); return False to acknowledge later with
      NeuronHub.acknowledge_stateful_member_retired. Until acknowledged Prodigy
      redelivers to each new process incarnation, so apply idempotently."""
      del hub, retirement
      return False

   def single_holder(
      self,
      hub: "NeuronHub",
      role: ServiceRole,
      shard_group: int,
      generation: int,
      is_holder: bool,
   ) -> None:
      """This member's status for its shard group's single-holder service,
      named by role and shard group.

      Prodigy pairs subscribers of other applications only with the holder;
      the generation grows on every holder change.
      """
      del hub, role, shard_group, generation, is_holder


class DefaultDispatch(NeuronHubDispatch):
   def begin_shutdown(self, hub: "NeuronHub") -> None:
      del hub


class NeuronHub:
   def __init__(
      self,
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: int | None = None,
      owns_transport: bool = True,
   ):
      self.dispatch = dispatch
      self.parameters = parameters
      self.fd = parameters.neuron_fd if fd is None else fd
      self._owns_transport = owns_transport
      # The latest single-holder notice per (role, shard group).
      self._single_holder_states: dict[tuple[int, int], SingleHolderState] = {}
      # Set by declare_resize_adoption; None declares that this container does
      # not answer resizes.
      self._resize_adoption_timeout_seconds: int | None = None
      # The pending request and this container's latest answer to it. The
      # answer is re-sent after every ready frame and on a repeated request, so
      # an adoption finished while disconnected is still heard.
      self._pending_resource_delta: ResourceDelta | None = None
      self._pending_resource_delta_reply: bytes | None = None
      if self.fd < 0:
         raise ValueError("invalid neuron fd")

   @classmethod
   def from_env_or_argv(
      cls,
      dispatch: NeuronHubDispatch,
      argv: list[str] | None = None,
      env: dict[str, str] | None = None,
      fd: int | None = None,
   ) -> "NeuronHub":
      return cls(dispatch, load_container_parameters_from_env_or_argv(argv=argv, env=env), fd=fd)

   @classmethod
   def for_event_loop(
      cls,
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: int | None = None,
   ) -> "NeuronHub":
      return cls.borrowed_transport(dispatch, parameters, fd=fd)

   @classmethod
   def borrowed_transport(
      cls,
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: int | None = None,
   ) -> "NeuronHub":
      return cls(dispatch, parameters, fd=fd, owns_transport=False)

   @classmethod
   def from_env_or_argv_for_event_loop(
      cls,
      dispatch: NeuronHubDispatch,
      argv: list[str] | None = None,
      env: dict[str, str] | None = None,
      fd: int | None = None,
   ) -> "NeuronHub":
      return cls.from_env_or_argv_borrowed_transport(
         dispatch,
         argv=argv,
         env=env,
         fd=fd,
      )

   @classmethod
   def from_env_or_argv_borrowed_transport(
      cls,
      dispatch: NeuronHubDispatch,
      argv: list[str] | None = None,
      env: dict[str, str] | None = None,
      fd: int | None = None,
   ) -> "NeuronHub":
      return cls.borrowed_transport(
         dispatch,
         load_container_parameters_from_env_or_argv(argv=argv, env=env),
         fd=fd,
      )

   def close(self) -> None:
      if self._owns_transport:
         os.close(self.fd)

   def _send(self, topic: ContainerTopic, payload: bytes = b"") -> None:
      _write_all(self.fd, _build_frame(topic, payload))

   def send_frame(self, frame: MessageFrame) -> None:
      self._send(frame.topic, frame.payload)

   def declare_resize_adoption(self, timeout_seconds: int = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS) -> None:
      """Declare that this container answers resizes. Call before signal_ready;
      the timeout (1..600 s) bounds how long the Neuron waits for an answer
      that is not DEFERRED."""
      encode_resize_adoption_declaration(ResizeAdoptionDeclaration(True, timeout_seconds))
      self._resize_adoption_timeout_seconds = timeout_seconds

   def resize_adoption_declaration(self) -> ResizeAdoptionDeclaration:
      if self._resize_adoption_timeout_seconds is None:
         return ResizeAdoptionDeclaration()
      return ResizeAdoptionDeclaration(True, self._resize_adoption_timeout_seconds)

   def ready_frames(self) -> list[MessageFrame]:
      """The ready frame, then the latest answer to the pending resize."""
      frames = [
         MessageFrame(ContainerTopic.HEALTHY, encode_resize_adoption_declaration(self.resize_adoption_declaration()))
      ]
      if self._pending_resource_delta_reply is not None:
         frames.append(MessageFrame(ContainerTopic.RESOURCE_DELTA, self._pending_resource_delta_reply))
      return frames

   def signal_ready(self) -> None:
      for frame in self.ready_frames():
         self.send_frame(frame)

   def signal_runtime_ready(self) -> None:
      self._send(ContainerTopic.RUNTIME_READY)

   def publish_statistic(self, metric: MetricPair) -> None:
      self.publish_statistics([metric])

   def publish_statistics(self, metrics: Iterable[MetricPair]) -> None:
      self._send(ContainerTopic.STATISTICS, _encode_metric_pairs(metrics))

   def pending_resource_delta(self) -> ResourceDelta | None:
      return self._pending_resource_delta

   def _answer_resource_delta(self, delta_id: int, phase: ResourceDeltaPhase, **values: Any) -> None:
      """Answer the pending request; the answer echoes the request's CPU mode,
      CPU range, is_downscale and grace_seconds. ADOPTED carries what the
      container now uses and may be sent more than once as adoption
      progresses; the latest wins."""
      pending = self._pending_resource_delta
      if pending is None or delta_id != pending.delta_id:
         raise ValueError(f"no pending resource delta {delta_id}")
      reply = replace(
         pending,
         **{"phase": phase, "reason_code": ResourceDeltaReasonCode.UNSPECIFIED, "reason": "", **values},
      )
      payload = encode_resource_delta_payload(reply)
      if phase == ResourceDeltaPhase.ADOPTED:
         self._apply_resource_delta(reply)
      self._pending_resource_delta_reply = payload
      self._send(ContainerTopic.RESOURCE_DELTA, payload)

   def adopt_resource_delta(
      self,
      delta_id: int,
      logical_cores: int,
      cpu_millis: int,
      memory_mb: int,
      storage_mb: int,
   ) -> None:
      self._answer_resource_delta(
         delta_id,
         ResourceDeltaPhase.ADOPTED,
         logical_cores=logical_cores,
         cpu_millis=cpu_millis,
         memory_mb=memory_mb,
         storage_mb=storage_mb,
      )

   def reject_resource_delta(
      self,
      delta_id: int,
      reason: str,
      code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.UNSPECIFIED,
   ) -> None:
      """code says why in machine-readable form: RELAUNCH_REQUIRED when only a
      relaunch at the new size can do it, BELOW_ALLOCATED when the target is
      below what the store has allocated."""
      self._answer_resource_delta(delta_id, ResourceDeltaPhase.REJECTED, reason_code=code, reason=reason)

   def defer_resource_delta(
      self,
      delta_id: int,
      reason: str,
      code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.UNSPECIFIED,
   ) -> None:
      self._answer_resource_delta(delta_id, ResourceDeltaPhase.DEFERRED, reason_code=code, reason=reason)

   def _apply_resource_delta(self, delta: ResourceDelta) -> None:
      self.parameters.logical_cores = delta.logical_cores
      self.parameters.memory_mb = delta.memory_mb
      self.parameters.storage_mb = delta.storage_mb
      if delta.cpu_mode == ResourceDeltaCPUMode.DEDICATED:
         self.parameters.low_cpu = delta.low_cpu
         self.parameters.high_cpu = delta.high_cpu

   def acknowledge_credentials_refresh(self, payload: bytes = b"") -> None:
      self._send(ContainerTopic.CREDENTIALS_REFRESH, payload)

   def acknowledge_stateful_member_retired(self, retirement: StatefulMemberRetirement) -> None:
      """Acknowledges a retirement the application has durably applied. Needed
      only when NeuronHubDispatch.stateful_member_retired returned False."""
      self._send(
         ContainerTopic.STATEFUL_MEMBER_RETIRED,
         build_stateful_member_retired_ack_payload(retirement),
      )

   def single_holder_state(self, role: ServiceRole, shard_group: int) -> SingleHolderState:
      """Status of one of this member's advertised services, by role and shard
      group.

      Before the first notice it is unknown (and not the holder).
      """
      return self._single_holder_states.get((int(role), shard_group), SingleHolderState())

   def handle_frame(self, frame: MessageFrame) -> list[MessageFrame]:
      topic = frame.topic
      payload = frame.payload
      outbound: list[MessageFrame] = []
      if topic == ContainerTopic.NONE:
         self.dispatch.end_of_dynamic_args(self)
      elif topic == ContainerTopic.PING:
         outbound.append(MessageFrame(ContainerTopic.PING, b""))
      elif topic == ContainerTopic.STOP:
         self.dispatch.begin_shutdown(self)
      elif topic == ContainerTopic.ADVERTISEMENT_PAIRING:
         self.dispatch.advertisement_pairing(self, decode_pairing_payload(payload))
      elif topic == ContainerTopic.SUBSCRIPTION_PAIRING:
         self.dispatch.subscription_pairing(self, decode_pairing_payload(payload))
      elif topic == ContainerTopic.RESOURCE_DELTA:
         request = decode_resource_delta_payload(payload)
         if request.phase != ResourceDeltaPhase.REQUEST:
            pass
         elif self._pending_resource_delta is not None and request.delta_id == self._pending_resource_delta.delta_id:
            # The Neuron re-sends a pending request on every connection. The
            # same delta_id is the same resize: repeat the latest answer.
            if self._pending_resource_delta_reply is not None:
               outbound.append(MessageFrame(ContainerTopic.RESOURCE_DELTA, self._pending_resource_delta_reply))
         else:
            self._pending_resource_delta = request
            self._pending_resource_delta_reply = None
            if self._resize_adoption_timeout_seconds is None:
               # Undeclared: the Neuron's own step completed the resize.
               self._apply_resource_delta(request)
            self.dispatch.resource_delta(self, request)
      elif topic == ContainerTopic.DATACENTER_UNIQUE_TAG:
         reader = _Reader(payload)
         self.parameters.datacenter_unique_tag = reader.u8()
         if not reader.done():
            raise ProtocolError("datacenter tag has trailing bytes")
      elif topic == ContainerTopic.MESSAGE:
         self.dispatch.message_from_prodigy(self, payload)
      elif topic == ContainerTopic.CREDENTIALS_REFRESH:
         if payload:
            self.dispatch.credentials_refresh(self, decode_credential_delta(payload))
      elif topic == ContainerTopic.WORMHOLES_REFRESH:
         self.dispatch.wormholes_refresh(self, bytes(payload))
      elif topic == ContainerTopic.STATEFUL_MEMBER_RETIRED:
         retirement = decode_stateful_member_retirement_payload(payload)
         if self.dispatch.stateful_member_retired(self, retirement):
            outbound.append(
               MessageFrame(
                  ContainerTopic.STATEFUL_MEMBER_RETIRED,
                  build_stateful_member_retired_ack_payload(retirement),
               )
            )
      elif topic == ContainerTopic.SINGLE_HOLDER:
         notice = decode_single_holder_notice(payload)
         self._single_holder_states[(int(notice.role), notice.shard_group)] = SingleHolderState(
            known=True,
            generation=notice.generation,
            is_holder=notice.is_holder,
         )
         self.dispatch.single_holder(
            self,
            notice.role,
            notice.shard_group,
            notice.generation,
            notice.is_holder,
         )
      elif topic in (ContainerTopic.PONG, ContainerTopic.HEALTHY, ContainerTopic.RUNTIME_READY, ContainerTopic.STATISTICS):
         pass
      elif topic in (
         ContainerTopic.STATEFUL_STORE_SEED_AUTHORITY,
         ContainerTopic.STATEFUL_STORE_SOURCE_CUT,
         ContainerTopic.STATEFUL_STORE_PROOF_RECOVERY,
         ContainerTopic.STATEFUL_SHARD_GROUPS,
         ContainerTopic.CONDITIONAL_HANDOFF,
      ):
         pass
      else:
         raise ProtocolError(f"unsupported inbound topic {int(topic)}")
      return outbound

   def run_once(self) -> ContainerTopic:
      frame = MessageFrame(*_read_frame(self.fd))
      for outbound in self.handle_frame(frame):
         self.send_frame(outbound)
      return frame.topic

   def run_forever(self) -> None:
      while True:
         self.run_once()


class NeuronEvent(Enum):
   SHUTDOWN = auto()
   CLOSED = auto()


@dataclass(frozen=True)
class ReactorEvent:
   app: Any | None = None
   neuron: NeuronEvent | None = None


class ReactorSink:
   def __init__(self, queue: asyncio.Queue[ReactorEvent | BaseException]):
      self._queue = queue

   async def app(self, event: Any) -> None:
      await self._queue.put(ReactorEvent(app=event))

   async def _neuron(self, event: NeuronEvent) -> None:
      await self._queue.put(ReactorEvent(neuron=event))

   async def _error(self, error: BaseException) -> None:
      await self._queue.put(error)


class AsyncioReactor:
   def __init__(self):
      self._queue: asyncio.Queue[ReactorEvent | BaseException] = asyncio.Queue()

   def sink(self) -> ReactorSink:
      return ReactorSink(self._queue)

   def source(self, awaitable: Awaitable[Any]) -> asyncio.Task[None]:
      async def _runner() -> None:
         sink = self.sink()
         try:
            await sink.app(await awaitable)
         except BaseException as error:
            await sink._error(error)

      return asyncio.create_task(_runner())

   def once(self, event: Any, awaitable: Awaitable[Any]) -> asyncio.Task[None]:
      async def _emit() -> Any:
         await awaitable
         return event

      return self.source(_emit())

   def attach_neuron(self, neuron: "AsyncioNeuron") -> "AsyncioNeuronHandle":
      return neuron._attach(self.sink())

   async def next(self) -> ReactorEvent:
      event = await self._queue.get()
      if isinstance(event, BaseException):
         raise event
      return event


class _AsyncioDispatchAdapter(NeuronHubDispatch):
   def __init__(self, inner: NeuronHubDispatch):
      self._inner = inner
      self.owner: AsyncioNeuron | None = None

   def end_of_dynamic_args(self, hub: NeuronHub) -> None:
      self._inner.end_of_dynamic_args(hub)

   def begin_shutdown(self, hub: NeuronHub) -> None:
      if self.owner is not None:
         self.owner._shutdown_requested = True
      self._inner.begin_shutdown(hub)

   def advertisement_pairing(self, hub: NeuronHub, pairing: AdvertisementPairing) -> None:
      self._inner.advertisement_pairing(hub, pairing)

   def subscription_pairing(self, hub: NeuronHub, pairing: SubscriptionPairing) -> None:
      self._inner.subscription_pairing(hub, pairing)

   def resource_delta(self, hub: NeuronHub, delta: ResourceDelta) -> None:
      self._inner.resource_delta(hub, delta)

   def credentials_refresh(self, hub: NeuronHub, delta: CredentialDelta) -> None:
      if self.owner is not None and self.owner._auto_ack_credentials_refresh:
         hub.acknowledge_credentials_refresh()
      self._inner.credentials_refresh(hub, delta)

   def wormholes_refresh(self, hub: NeuronHub, payload: bytes) -> None:
      self._inner.wormholes_refresh(hub, payload)

   def message_from_prodigy(self, hub: NeuronHub, payload: bytes) -> None:
      self._inner.message_from_prodigy(hub, payload)

   def stateful_member_retired(self, hub: NeuronHub, retirement: StatefulMemberRetirement) -> bool:
      return self._inner.stateful_member_retired(hub, retirement)

   def single_holder(
      self,
      hub: NeuronHub,
      role: ServiceRole,
      shard_group: int,
      generation: int,
      is_holder: bool,
   ) -> None:
      self._inner.single_holder(hub, role, shard_group, generation, is_holder)


class AsyncioNeuron:
   def __init__(self, dispatch: NeuronHubDispatch, parameters: ContainerParameters, fd: int | None = None):
      self._dispatch = _AsyncioDispatchAdapter(dispatch)
      self.hub = NeuronHub.borrowed_transport(self._dispatch, parameters, fd=fd)
      self._dispatch.owner = self
      self._socket = socket.socket(fileno=self.hub.fd)
      self._socket.setblocking(False)
      self._decoder = FrameDecoder()
      self._shutdown_requested = False
      self._auto_ack_credentials_refresh = False

   @classmethod
   def from_env_or_argv(
      cls,
      dispatch: NeuronHubDispatch,
      argv: list[str] | None = None,
      env: dict[str, str] | None = None,
      fd: int | None = None,
   ) -> "AsyncioNeuron":
      return cls(dispatch, load_container_parameters_from_env_or_argv(argv=argv, env=env), fd=fd)

   def with_resize_adoption(self, timeout_seconds: int = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS) -> "AsyncioNeuron":
      """Declare resize adoption on the hub; see NeuronHub.declare_resize_adoption."""
      self.hub.declare_resize_adoption(timeout_seconds)
      return self

   def with_credentials_refresh_ack(self) -> "AsyncioNeuron":
      self._auto_ack_credentials_refresh = True
      return self

   def with_auto_acks(self) -> "AsyncioNeuron":
      return self.with_credentials_refresh_ack()

   def parameters(self) -> ContainerParameters:
      return self.hub.parameters

   async def _run(self, commands: "asyncio.Queue[str]", sink: ReactorSink) -> None:
      loop = asyncio.get_running_loop()
      while True:
         recv_task = asyncio.create_task(loop.sock_recv(self._socket, 4096))
         command_task = asyncio.create_task(commands.get())
         done, pending = await asyncio.wait(
            {recv_task, command_task},
            return_when=asyncio.FIRST_COMPLETED,
         )
         for task in pending:
            task.cancel()

         if recv_task in done:
            data = recv_task.result()
            if not data:
               await sink._neuron(NeuronEvent.CLOSED)
               return
            for frame in self._decoder.feed(data):
               for outbound in self.hub.handle_frame(frame):
                  self.hub.send_frame(outbound)
            if self._shutdown_requested:
               await sink._neuron(NeuronEvent.SHUTDOWN)
               return

         if command_task in done:
            if command_task.result() == "ready":
               self.hub.signal_ready()

   def _attach(self, sink: ReactorSink) -> "AsyncioNeuronHandle":
      commands: asyncio.Queue[str] = asyncio.Queue()

      async def _runner() -> None:
         try:
            await self._run(commands, sink)
         except BaseException as error:
            await sink._error(error)

      asyncio.create_task(_runner())
      return AsyncioNeuronHandle(self.hub.parameters, commands)


class AsyncioNeuronHandle:
   def __init__(self, parameters: ContainerParameters, commands: "asyncio.Queue[str]"):
      self._parameters = parameters
      self._commands = commands
      self._ready_sent = False

   def parameters(self) -> ContainerParameters:
      return self._parameters

   async def ready(self) -> None:
      if self._ready_sent:
         return
      await self._commands.put("ready")
      self._ready_sent = True
