// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

import * as fs from "node:fs"
import * as net from "node:net"
import { randomBytes } from "node:crypto"
import process from "node:process"
import { aegis128l } from "aegis-ts/aegis128l.js"

export const SDK_VERSION = "1.0.0"
export const WIRE_SERIES = "WIRE_V2"
export const WIRE_PROTOCOL_VERSION = 5
export const AEGIS_ALIGNMENT = 16
export const AEGIS_HEADER_BYTES = 24
export const AEGIS_MAX_FRAME_BYTES = 2 * 1024 * 1024
export const AEGIS_MIN_FRAME_BYTES = 48
export const AEGIS_NONCE_BYTES = 16
export const AEGIS_PAIRING_HASH_SEED = 0x4d595df4d0f33173n
export const AEGIS_TAG_BYTES = 16

const CONTAINER_PARAMETERS_MAGIC = Buffer.from("PRDPAR03", "ascii")
const CREDENTIAL_BUNDLE_MAGIC = Buffer.from("PRDBUN01", "ascii")
const CREDENTIAL_DELTA_MAGIC = Buffer.from("PRDDEL01", "ascii")
const FRAME_HEADER_SIZE = 8
const FRAME_ALIGNMENT = 16
const METRIC_PAIR_SIZE = 16

// Decoder limits shared by every Prodigy SDK. A frame larger than
// MAX_MESSAGE_FRAME_BYTES (the neuron's own control-frame ceiling) is rejected
// before its body is buffered, and a collection count is rejected before any
// allocation when it exceeds MAX_WIRE_COLLECTION_ELEMENTS or when the remaining
// payload is too short to encode that many elements.
export const MAX_MESSAGE_FRAME_BYTES = 256 * 1024 * 1024
export const MAX_WIRE_COLLECTION_ELEMENTS = 16 * 1024

// Smallest wire encoding of one element of each decoded collection.
const WIRE_STRING_MIN_BYTES = 4 // u32 length
const WIRE_STRING_PAIR_MIN_BYTES = 8 // two strings
const WIRE_IP_ADDRESS_MIN_BYTES = 17 // 16 bytes + bool
const WIRE_TLS_IDENTITY_MIN_BYTES = 52 // 4 strings, u64, 2 i64, 3 arrays
const WIRE_API_CREDENTIAL_MIN_BYTES = 48 // 3 strings, u64, 3 i64, map
const WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES = 73 // u64, u8, 16, 32, 2 i64
const WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES = 16 // u64, string, array
const WIRE_OWN_SERVICE_MIN_BYTES = 7 // u8, u32, u16
const WIRE_STARTUP_PAIRING_MIN_BYTES = 54 // pairing tail with a 1-byte name
const WIRE_FLAG_MIN_BYTES = 8 // u64

export class ProtocolError extends Error
{
   constructor(message: string)
   {
      super(message)
      this.name = "ProtocolError"
   }
}

export class U128
{
   readonly bytes: Uint8Array

   constructor(bytes: Uint8Array)
   {
      if (bytes.length !== 16)
      {
         throw new TypeError("u128 values must be 16 bytes")
      }

      this.bytes = Uint8Array.from(bytes)
   }
}

export class IPAddress
{
   readonly address: Uint8Array
   readonly isIPv6: boolean

   constructor(address: Uint8Array, isIPv6: boolean)
   {
      if (address.length !== 16)
      {
         throw new TypeError("IP addresses must be 16 bytes")
      }

      this.address = Uint8Array.from(address)
      this.isIPv6 = isIPv6
   }
}

export class IPPrefix
{
   readonly address: Uint8Array
   readonly cidr: number
   readonly isIPv6: boolean

   constructor(address: Uint8Array, cidr: number, isIPv6: boolean)
   {
      if (address.length !== 16)
      {
         throw new TypeError("IP prefixes must be 16 bytes")
      }

      this.address = Uint8Array.from(address)
      this.cidr = cidr
      this.isIPv6 = isIPv6
   }
}

// The role of a paired service. The values match Prodigy's
// prodigy/sdk/cpp/prodigy_service_role.h; 0 and 6-255 are invalid on the wire.
export const ServiceRole =
{
   Clients: 1,
   Siblings: 2,
   Cousins: 3,
   Seeding: 4,
   Sharding: 5
} as const

export type ServiceRole = (typeof ServiceRole)[keyof typeof ServiceRole]

// A stateless application's service, or a peer that has no shard group.
export const NO_SHARD_GROUP = 0xffffffff
export const MAX_APPLICATION_NAME_BYTES = 96

export function serviceRoleValid(role: number): role is ServiceRole
{
   return Number.isInteger(role) && role >= ServiceRole.Clients && role <= ServiceRole.Sharding
}

// Application names are 1-96 bytes of [A-Za-z0-9_.-] that do not start with a
// digit.
export function applicationNameValid(name: string | Uint8Array): boolean
{
   const bytes = typeof name === "string" ? Buffer.from(name, "latin1") : name
   if (typeof name === "string" && Buffer.byteLength(name, "utf8") !== bytes.length)
   {
      return false
   }
   if (bytes.length === 0 || bytes.length > MAX_APPLICATION_NAME_BYTES || (bytes[0] >= 0x30 && bytes[0] <= 0x39))
   {
      return false
   }

   for (const byte of bytes)
   {
      const valid = (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x30 && byte <= 0x39)
         || byte === 0x5f || byte === 0x2d || byte === 0x2e
      if (!valid)
      {
         return false
      }
   }

   return true
}

// One service this member advertises.
export interface OwnService
{
   role: ServiceRole
   shardGroup: number
   port: number
}

// A pairing as a container sees it: the peer application's name, the role of
// the paired service and its shard groups, then the address and the rest. The
// subscription (topic 5) and advertisement (topic 4) frames carry this one
// record; the direction supplies the meaning. In a subscriber's pairing the
// peer is the advertiser. In an advertiser's pairing the peer is the
// subscriber, and role/serviceShardGroup say which of this container's own
// services it is for.
export interface Pairing
{
   activate: boolean
   role: ServiceRole
   // The paired service's group, or NO_SHARD_GROUP for a stateless advertiser.
   serviceShardGroup: number
   // The peer member's own group, or NO_SHARD_GROUP if the peer is stateless.
   peerShardGroup: number
   // The advertiser's port.
   port: number
   secret: U128
   // The peer container's address.
   address: U128
   // Transitional and opaque: Prodigy removes it in a later wire version.
   // Applications must not read it; AegisSession uses it for the pairing hash.
   pairingToken: bigint
   peerApplicationName: string
}

export type AdvertisementPairing = Pairing
export type SubscriptionPairing = Pairing

// One resize operation on ContainerTopic.ResourceDelta, both directions. The
// Neuron sends phase Request with the target; the container answers with the
// same deltaId and Adopted (what it now uses; it may answer more than once as
// adoption progresses), Rejected, or Deferred (grant fine, adoption pending).
export const ResourceDeltaPhase =
{
   Request: 0,
   Adopted: 1,
   Rejected: 2,
   Deferred: 3
} as const

export type ResourceDeltaPhase = (typeof ResourceDeltaPhase)[keyof typeof ResourceDeltaPhase]

export const ResourceDeltaCPUMode =
{
   Dedicated: 0,
   Shared: 1
} as const

export type ResourceDeltaCPUMode = (typeof ResourceDeltaCPUMode)[keyof typeof ResourceDeltaCPUMode]

// Why a store rejected or deferred: unspecified; RelaunchRequired (only a
// relaunch at the new size can do this); BelowAllocated (the target is below
// what the store has allocated).
export const ResourceDeltaReasonCode =
{
   Unspecified: 0,
   RelaunchRequired: 1,
   BelowAllocated: 2
} as const

export type ResourceDeltaReasonCode = (typeof ResourceDeltaReasonCode)[keyof typeof ResourceDeltaReasonCode]

export const RESOURCE_DELTA_VERSION = 2
export const RESOURCE_DELTA_MAX_REASON_BYTES = 256

export interface ResourceDelta
{
   phase: ResourceDeltaPhase
   deltaId: bigint
   cpuMode: ResourceDeltaCPUMode
   // Dedicated: whole cores. Shared: the core hint only; cpuMillis is the grant.
   logicalCores: number
   cpuMillis: number
   memoryMB: number
   storageMB: number
   // Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
   lowCPU: number
   highCPU: number
   isDownscale: boolean
   graceSeconds: number
   // Rejected and Deferred only; Unspecified otherwise.
   reasonCode: ResourceDeltaReasonCode
   reason: string
}

// Payload of every ready frame (ContainerTopic.Healthy): whether this
// container answers resizes and, when it does, how long the Neuron waits for
// an answer that is not Deferred.
export const RESIZE_ADOPTION_DECLARATION_VERSION = 1
export const RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS = 30
export const RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS = 600

export interface ResizeAdoptionDeclaration
{
   acknowledgesResize: boolean
   adoptionTimeoutSeconds: number
}

// Another member of this container's stateful application is permanently
// retired: its identity never returns. Restarts, in-place updates and transient
// disconnects never produce one. A non-zero replacement names the member that
// took its place; that member's pairings were delivered first.
export interface StatefulMemberRetirement
{
   sequence: bigint
   containerUuid: U128
   address: U128
   shardGroup: number
   replacementContainerUuid: U128
   replacementAddress: U128
}

export interface MetricPair
{
   key: bigint
   value: bigint
}

export interface TlsIdentity
{
   name: string
   generation: bigint
   notBeforeMs: bigint
   notAfterMs: bigint
   certPEM: string
   keyPEM: string
   chainPEM: string
   dnsSANs: string[]
   ipSANs: IPAddress[]
   tags: string[]
}

export interface ApiCredential
{
   name: string
   provider: string
   generation: bigint
   expiresAtMs: bigint
   activeFromMs: bigint
   sunsetAtMs: bigint
   material: string
   metadata: Map<string, string>
}

export interface TlsResumptionKeyEpoch
{
   generation: bigint
   role: number
   keyID: Buffer
   masterSecret: Buffer
   issueUntilMs: bigint
   acceptUntilMs: bigint
}

export interface TlsResumptionSnapshot
{
   generation: bigint
   wormholeName: string
   keyRing: TlsResumptionKeyEpoch[]
}

export interface CredentialBundle
{
   tlsIdentities: TlsIdentity[]
   apiCredentials: ApiCredential[]
   tlsResumptionSnapshots: TlsResumptionSnapshot[]
   bundleGeneration: bigint
}

export interface CredentialDelta
{
   bundleGeneration: bigint
   updatedTLS: TlsIdentity[]
   removedTLSNames: string[]
   updatedAPI: ApiCredential[]
   removedAPINames: string[]
   updatedResumptionSnapshots: TlsResumptionSnapshot[]
   removedResumptionWormholeNames: string[]
   reason: string
}

export interface ContainerParameters
{
   uuid: U128
   memoryMB: number
   storageMB: number
   logicalCores: number
   // Inherited cgroup FDs supplied by the runtime before the neuron FD.
   isolatedChildCgroups: number[]
   // The background child's inherited cgroup FD, or -1 when there is none.
   backgroundChildCgroup: number
   neuronFD: number
   lowCPU: number
   highCPU: number
   // This container's own application name.
   applicationName: string
   // Bit r is set when this member holds role r (siblings, cousins, seeding,
   // sharding). The sharding bit means the plan is sharded.
   ownRoles: number
   // This member's shard group, or NO_SHARD_GROUP when stateless.
   shardGroup: number
   // The plan's shard group count, or 0 when stateless.
   shardGroups: number
   ownServices: OwnService[]
   subscriptionPairings: SubscriptionPairing[]
   advertisementPairings: AdvertisementPairing[]
   private6: IPPrefix
   justCrashed: boolean
   datacenterUniqueTag: number
   flags: bigint[]
   credentialBundle: CredentialBundle | null
   taskAttemptNumber: number
}

// Which side of a pairing an Aegis session serves.
export const AegisRole =
{
   None: 0,
   Advertiser: 1,
   Subscriber: 2
} as const

export type AegisRole = (typeof AegisRole)[keyof typeof AegisRole]

export interface AegisFrameHeader
{
   size: number
   nonce: U128
   encryptedDataSize: number
}

export class AegisSession
{
   readonly secret: U128
   readonly pairingToken: bigint
   readonly role: AegisRole

   constructor(secret: U128, pairingToken: bigint, role: AegisRole = AegisRole.None)
   {
      this.secret = secret
      this.pairingToken = pairingToken
      this.role = role
   }

   static fromAdvertisement(pairing: AdvertisementPairing): AegisSession
   {
      return new AegisSession(pairing.secret, pairing.pairingToken, AegisRole.Advertiser)
   }

   static fromSubscription(pairing: SubscriptionPairing): AegisSession
   {
      return new AegisSession(pairing.secret, pairing.pairingToken, AegisRole.Subscriber)
   }

   // gxhash64(secret[16] || pairingToken[8], AEGIS_PAIRING_HASH_SEED)
   pairingHash(): bigint
   {
      const input = Buffer.allocUnsafe(24)
      input.set(this.secret.bytes, 0)
      input.writeBigUInt64LE(this.pairingToken, 16)
      return gxhash24(input)
   }

   buildTFOData(aux: Uint8Array = Buffer.alloc(0)): Buffer
   {
      const out = Buffer.allocUnsafe(8 + aux.length)
      out.writeBigUInt64LE(this.pairingHash(), 0)
      out.set(aux, 8)
      return out
   }

   encrypt(plaintext: Uint8Array, nonce = new U128(randomBytes(AEGIS_NONCE_BYTES))): Buffer
   {
      const frame = Buffer.allocUnsafe(aegisFrameBytesForPlaintext(plaintext.length))
      return this.encryptInto(plaintext, frame, nonce)
   }

   encryptInto(plaintext: Uint8Array, out: Uint8Array, nonce = new U128(randomBytes(AEGIS_NONCE_BYTES))): Buffer
   {
      const frameBytes = aegisFrameBytesForPlaintext(plaintext.length)
      validateAegisFrameBytes(frameBytes)
      if (out.length < frameBytes)
      {
         throw new RangeError(`Aegis output buffer too small: have ${out.length}, need ${frameBytes}`)
      }

      const frame = Buffer.from(out.buffer, out.byteOffset, frameBytes)
      frame.writeUInt32LE(frameBytes, 0)
      frame.set(nonce.bytes, 4)
      frame.writeUInt32LE(plaintext.length + AEGIS_TAG_BYTES, 20)

      const ciphertext = Buffer.from(
         aegis128l(
            this.secret.bytes,
            nonce.bytes,
            frame.subarray(0, 4),
            { tagLength: AEGIS_TAG_BYTES }
         ).encrypt(plaintext)
      )
      ciphertext.copy(frame, AEGIS_HEADER_BYTES)
      frame.fill(0, AEGIS_HEADER_BYTES + ciphertext.length, frameBytes)
      return frame
   }

   decrypt(frameBytes: Uint8Array): { plaintext: Buffer, header: AegisFrameHeader }
   {
      const header = decodeAegisFrameHeader(frameBytes)
      const frame = Buffer.from(frameBytes)
      const plaintext = Buffer.from(
         aegis128l(
            this.secret.bytes,
            header.nonce.bytes,
            frame.subarray(0, 4),
            { tagLength: AEGIS_TAG_BYTES }
         ).decrypt(frame.subarray(AEGIS_HEADER_BYTES, AEGIS_HEADER_BYTES + header.encryptedDataSize))
      )
      return { plaintext, header }
   }
}

export const ContainerTopic =
{
   None: 0,
   Ping: 1,
   Pong: 2,
   Stop: 3,
   AdvertisementPairing: 4,
   SubscriptionPairing: 5,
   Healthy: 6,
   Message: 7,
   ResourceDelta: 8,
   DatacenterUniqueTag: 9,
   Statistics: 10,
   // 11 carried the retired resource delta ack; never reused.
   CredentialsRefresh: 12,
   WormholesRefresh: 13,
   RuntimeReady: 14,
   // 15-22, 24-26 and 29-36 are not SDK topics (30-36 are Prodigy-internal);
   // parsing rejects them.
   // Neuron -> container stateful-store authority, source cut and proof
   // recovery. The SDK accepts them and ignores the body.
   StatefulStoreSeedAuthority: 23,
   StatefulStoreSourceCut: 27,
   StatefulStoreProofRecovery: 28,
   StatefulMemberRetired: 37,
   // Neuron -> container only: this member's status for one of its
   // single-holder advertisements.
   SingleHolder: 38,
   // Neuron -> container only: the member's shard group and the deployment's
   // current shard-group count, sent when the count grows. No reply; the SDK
   // accepts it and ignores the body.
   StatefulShardGroups: 39,
   // 40 is container -> Neuron recovery progress, which no SDK sends yet.
   // One encoded conditional handoff, relayed to a member of a group with
   // conditional routing. The SDK accepts it and ignores the body.
   ConditionalHandoff: 41
} as const

export type ContainerTopic = (typeof ContainerTopic)[keyof typeof ContainerTopic]

export interface MessageFrame
{
   topic: ContainerTopic
   payload: Buffer
}

function parseTopic(value: number): ContainerTopic
{
   switch (value)
   {
      case ContainerTopic.None:
      case ContainerTopic.Ping:
      case ContainerTopic.Pong:
      case ContainerTopic.Stop:
      case ContainerTopic.AdvertisementPairing:
      case ContainerTopic.SubscriptionPairing:
      case ContainerTopic.Healthy:
      case ContainerTopic.Message:
      case ContainerTopic.ResourceDelta:
      case ContainerTopic.DatacenterUniqueTag:
      case ContainerTopic.Statistics:
      case ContainerTopic.CredentialsRefresh:
      case ContainerTopic.WormholesRefresh:
      case ContainerTopic.RuntimeReady:
      case ContainerTopic.StatefulStoreSeedAuthority:
      case ContainerTopic.StatefulStoreSourceCut:
      case ContainerTopic.StatefulStoreProofRecovery:
      case ContainerTopic.StatefulMemberRetired:
      case ContainerTopic.SingleHolder:
      case ContainerTopic.StatefulShardGroups:
      case ContainerTopic.ConditionalHandoff:
      {
         return value
      }
      default:
      {
         throw new ProtocolError(`unknown topic ${value}`)
      }
   }
}

class Reader
{
   private readonly data: Buffer
   private offset = 0

   constructor(data: Uint8Array)
   {
      this.data = Buffer.from(data)
   }

   done(): boolean
   {
      return this.offset === this.data.length
   }

   raw(count: number): Buffer
   {
      if (count < 0 || this.offset + count > this.data.length)
      {
         throw new ProtocolError("truncated payload")
      }

      const start = this.offset
      this.offset += count
      return this.data.subarray(start, this.offset)
   }

   expect(marker: Uint8Array): void
   {
      if (!this.raw(marker.length).equals(Buffer.from(marker)))
      {
         throw new ProtocolError("unexpected magic")
      }
   }

   u8(): number
   {
      return this.raw(1)[0]
   }

   boolean(): boolean
   {
      const value = this.u8()
      if (value !== 0 && value !== 1)
      {
         throw new ProtocolError("invalid boolean")
      }

      return value === 1
   }

   u16(): number
   {
      return this.raw(2).readUInt16LE(0)
   }

   u32(): number
   {
      return this.raw(4).readUInt32LE(0)
   }

   collectionCount(minElementBytes: number): number
   {
      const count = this.u32()
      if (count > MAX_WIRE_COLLECTION_ELEMENTS)
      {
         throw new ProtocolError("wire collection exceeds limit")
      }
      if (count > Math.floor((this.data.length - this.offset) / minElementBytes))
      {
         throw new ProtocolError("wire collection exceeds remaining payload")
      }

      return count
   }

   i32(): number
   {
      return this.raw(4).readInt32LE(0)
   }

   u64(): bigint
   {
      return this.raw(8).readBigUInt64LE(0)
   }

   i64(): bigint
   {
      return this.raw(8).readBigInt64LE(0)
   }

   u128(): U128
   {
      return new U128(this.raw(16))
   }

   string(): string
   {
      return this.raw(this.u32()).toString("utf8")
   }
}

class Writer
{
   private readonly parts: Buffer[] = []

   raw(value: Uint8Array): void
   {
      this.parts.push(Buffer.from(value))
   }

   u8(value: number): void
   {
      const buffer = Buffer.allocUnsafe(1)
      buffer[0] = value & 0xff
      this.parts.push(buffer)
   }

   boolean(value: boolean): void
   {
      this.u8(value ? 1 : 0)
   }

   u16(value: number): void
   {
      const buffer = Buffer.allocUnsafe(2)
      buffer.writeUInt16LE(value, 0)
      this.parts.push(buffer)
   }

   u32(value: number): void
   {
      const buffer = Buffer.allocUnsafe(4)
      buffer.writeUInt32LE(value, 0)
      this.parts.push(buffer)
   }

   i32(value: number): void
   {
      const buffer = Buffer.allocUnsafe(4)
      buffer.writeInt32LE(value, 0)
      this.parts.push(buffer)
   }

   u64(value: bigint): void
   {
      const buffer = Buffer.allocUnsafe(8)
      buffer.writeBigUInt64LE(value, 0)
      this.parts.push(buffer)
   }

   i64(value: bigint): void
   {
      const buffer = Buffer.allocUnsafe(8)
      buffer.writeBigInt64LE(value, 0)
      this.parts.push(buffer)
   }

   string(value: string): void
   {
      const encoded = Buffer.from(value, "utf8")
      this.u32(encoded.length)
      this.raw(encoded)
   }

   finish(): Buffer
   {
      return Buffer.concat(this.parts)
   }
}

function decodeIPAddress(reader: Reader): IPAddress
{
   return new IPAddress(reader.raw(16), reader.boolean())
}

function decodeIPPrefix(reader: Reader): IPPrefix
{
   const address = decodeIPAddress(reader)
   return new IPPrefix(address.address, reader.u8(), address.isIPv6)
}

function decodeStringArray(reader: Reader): string[]
{
   const values: string[] = []
   const count = reader.collectionCount(WIRE_STRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      values.push(reader.string())
   }

   return values
}

function skipStringArray(reader: Reader): void
{
   const count = reader.collectionCount(WIRE_STRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      reader.string()
   }
}

function decodeTlsResumptionKeyEpoch(reader: Reader): TlsResumptionKeyEpoch
{
   const generation = reader.u64()
   const role = reader.u8()
   if (role > 1)
   {
      throw new ProtocolError("invalid tls resumption key role")
   }
   return {
      generation,
      role,
      keyID: reader.raw(16),
      masterSecret: reader.raw(32),
      issueUntilMs: reader.i64(),
      acceptUntilMs: reader.i64()
   }
}

function decodeTlsResumptionSnapshots(reader: Reader): TlsResumptionSnapshot[]
{
   const snapshots: TlsResumptionSnapshot[] = []
   const count = reader.collectionCount(WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      const generation = reader.u64()
      const wormholeName = reader.string()
      snapshots.push({
         generation,
         wormholeName,
         keyRing: Array.from({ length: reader.collectionCount(WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES) }, () => decodeTlsResumptionKeyEpoch(reader))
      })
   }
   return snapshots
}

function decodeIPAddressArray(reader: Reader): IPAddress[]
{
   const values: IPAddress[] = []
   const count = reader.collectionCount(WIRE_IP_ADDRESS_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      values.push(decodeIPAddress(reader))
   }

   return values
}

function decodeTLSIdentity(reader: Reader): TlsIdentity
{
   return {
      name: reader.string(),
      generation: reader.u64(),
      notBeforeMs: reader.i64(),
      notAfterMs: reader.i64(),
      certPEM: reader.string(),
      keyPEM: reader.string(),
      chainPEM: reader.string(),
      dnsSANs: decodeStringArray(reader),
      ipSANs: decodeIPAddressArray(reader),
      tags: decodeStringArray(reader)
   }
}

function decodeApiCredential(reader: Reader): ApiCredential
{
   const metadata = new Map<string, string>()
   const name = reader.string()
   const provider = reader.string()
   const generation = reader.u64()
   const expiresAtMs = reader.i64()
   const activeFromMs = reader.i64()
   const sunsetAtMs = reader.i64()
   const material = reader.string()
   const metadataCount = reader.collectionCount(WIRE_STRING_PAIR_MIN_BYTES)

   for (let index = 0; index < metadataCount; index += 1)
   {
      metadata.set(reader.string(), reader.string())
   }

   return {
      name,
      provider,
      generation,
      expiresAtMs,
      activeFromMs,
      sunsetAtMs,
      material,
      metadata
   }
}

function decodeCredentialBundleFields(reader: Reader): CredentialBundle
{
   const tlsIdentities: TlsIdentity[] = []
   const apiCredentials: ApiCredential[] = []
   const tlsCount = reader.collectionCount(WIRE_TLS_IDENTITY_MIN_BYTES)

   for (let index = 0; index < tlsCount; index += 1)
   {
      tlsIdentities.push(decodeTLSIdentity(reader))
   }

   const apiCount = reader.collectionCount(WIRE_API_CREDENTIAL_MIN_BYTES)
   for (let index = 0; index < apiCount; index += 1)
   {
      apiCredentials.push(decodeApiCredential(reader))
   }

   const bundleGeneration = reader.u64()
   const tlsResumptionSnapshots = decodeTlsResumptionSnapshots(reader)
   return {
      tlsIdentities,
      apiCredentials,
      tlsResumptionSnapshots,
      bundleGeneration
   }
}

export function decodeCredentialBundle(data: Uint8Array): CredentialBundle
{
   const reader = new Reader(data)
   reader.expect(CREDENTIAL_BUNDLE_MAGIC)
   const bundle = decodeCredentialBundleFields(reader)
   if (!reader.done())
   {
      throw new ProtocolError("credential bundle has trailing bytes")
   }

   return bundle
}

export function decodeCredentialDelta(data: Uint8Array): CredentialDelta
{
   const reader = new Reader(data)
   reader.expect(CREDENTIAL_DELTA_MAGIC)
   const delta: CredentialDelta = {
      bundleGeneration: reader.u64(),
      updatedTLS: [],
      removedTLSNames: [],
      updatedAPI: [],
      removedAPINames: [],
      updatedResumptionSnapshots: [],
      removedResumptionWormholeNames: [],
      reason: ""
   }
   const updatedTLSCount = reader.collectionCount(WIRE_TLS_IDENTITY_MIN_BYTES)

   for (let index = 0; index < updatedTLSCount; index += 1)
   {
      delta.updatedTLS.push(decodeTLSIdentity(reader))
   }

   delta.removedTLSNames = decodeStringArray(reader)

   const updatedAPICount = reader.collectionCount(WIRE_API_CREDENTIAL_MIN_BYTES)
   for (let index = 0; index < updatedAPICount; index += 1)
   {
      delta.updatedAPI.push(decodeApiCredential(reader))
   }

   delta.removedAPINames = decodeStringArray(reader)
   delta.reason = reader.string()
   delta.updatedResumptionSnapshots = decodeTlsResumptionSnapshots(reader)
   delta.removedResumptionWormholeNames = decodeStringArray(reader)

   if (!reader.done())
   {
      throw new ProtocolError("credential delta has trailing bytes")
   }

   return delta
}

// The pairing body from `role` onward, as the startup parameters carry it:
// role u8, reserved u8 (0), serviceShardGroup u32, peerShardGroup u32, port u16,
// secret u128, address u128, pairingToken u64, nameLength u8, name.
function decodePairingTail(reader: Reader, activate: boolean): Pairing
{
   const role = reader.u8()
   const reserved = reader.u8()
   const serviceShardGroup = reader.u32()
   const peerShardGroup = reader.u32()
   const port = reader.u16()
   const secret = reader.u128()
   const address = reader.u128()
   const pairingToken = reader.u64()
   const name = reader.raw(reader.u8())
   if (reserved !== 0)
   {
      throw new ProtocolError("pairing reserved byte is not zero")
   }
   if (!serviceRoleValid(role))
   {
      throw new ProtocolError(`invalid pairing role ${role}`)
   }
   if (!applicationNameValid(name))
   {
      throw new ProtocolError("invalid pairing peer application name")
   }

   return {
      activate,
      role,
      serviceShardGroup,
      peerShardGroup,
      port,
      secret,
      address,
      pairingToken,
      peerApplicationName: name.toString("latin1")
   }
}

function decodeStartupPairings(reader: Reader): Pairing[]
{
   const pairings: Pairing[] = []
   const count = reader.collectionCount(WIRE_STARTUP_PAIRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      pairings.push(decodePairingTail(reader, true))
   }

   return pairings
}

const MAX_ISOLATED_CHILD_CGROUPS = 64
const OWN_ROLES_VALID_BITS = 0b0011_1110

export function decodeContainerParameters(data: Uint8Array): ContainerParameters
{
   const reader = new Reader(data)
   reader.expect(CONTAINER_PARAMETERS_MAGIC)

   const uuid = reader.u128()
   const memoryMB = reader.u32()
   const storageMB = reader.u32()
   const logicalCores = reader.u16()
   const isolatedChildCgroups: number[] = []
   const cgroupCount = reader.u8()
   if (cgroupCount > MAX_ISOLATED_CHILD_CGROUPS)
   {
      throw new ProtocolError("too many isolated child cgroups")
   }
   for (let index = 0; index < cgroupCount; index += 1)
   {
      const fd = reader.i32()
      if (fd < 3)
      {
         throw new ProtocolError("invalid isolated child cgroup fd")
      }
      isolatedChildCgroups.push(fd)
   }

   const backgroundChildCgroup = reader.i32()
   if (backgroundChildCgroup !== -1 && backgroundChildCgroup < 3)
   {
      throw new ProtocolError("invalid background child cgroup fd")
   }
   const neuronFD = reader.i32()
   const lowCPU = reader.i32()
   const highCPU = reader.i32()
   const applicationName = reader.raw(reader.u8())
   if (!applicationNameValid(applicationName))
   {
      throw new ProtocolError("invalid application name")
   }

   const ownRoles = reader.u8()
   if ((ownRoles & ~OWN_ROLES_VALID_BITS) !== 0)
   {
      throw new ProtocolError("invalid own roles")
   }

   const shardGroup = reader.u32()
   const shardGroups = reader.u32()
   const ownServices: OwnService[] = []
   const ownServiceCount = reader.collectionCount(WIRE_OWN_SERVICE_MIN_BYTES)
   for (let index = 0; index < ownServiceCount; index += 1)
   {
      const role = reader.u8()
      if (!serviceRoleValid(role))
      {
         throw new ProtocolError(`invalid own service role ${role}`)
      }
      ownServices.push({ role, shardGroup: reader.u32(), port: reader.u16() })
   }

   const parameters: ContainerParameters = {
      uuid,
      memoryMB,
      storageMB,
      logicalCores,
      isolatedChildCgroups,
      backgroundChildCgroup,
      neuronFD,
      lowCPU,
      highCPU,
      applicationName: applicationName.toString("latin1"),
      ownRoles,
      shardGroup,
      shardGroups,
      ownServices,
      subscriptionPairings: decodeStartupPairings(reader),
      advertisementPairings: decodeStartupPairings(reader),
      private6: decodeIPPrefix(reader),
      justCrashed: reader.boolean(),
      datacenterUniqueTag: reader.u8(),
      flags: [],
      credentialBundle: null,
      taskAttemptNumber: 0
   }

   const flagCount = reader.collectionCount(WIRE_FLAG_MIN_BYTES)
   for (let index = 0; index < flagCount; index += 1)
   {
      parameters.flags.push(reader.u64())
   }

   if (reader.boolean())
   {
      parameters.credentialBundle = decodeCredentialBundleFields(reader)
   }

   // deployment_id is carried on the wire but not exposed to applications.
   reader.u64()
   parameters.taskAttemptNumber = reader.u32()

   if (!reader.done())
   {
      throw new ProtocolError("container parameters have trailing bytes")
   }

   return parameters
}

function readAllFromFD(fd: number): Buffer
{
   if (fd < 0)
   {
      throw new ProtocolError(`invalid fd ${fd}`)
   }

   const chunks: Buffer[] = []
   let position = 0
   for (;;)
   {
      const buffer = Buffer.allocUnsafe(65536)
      const bytesRead = fs.readSync(fd, buffer, 0, buffer.length, position)
      if (bytesRead === 0)
      {
         return Buffer.concat(chunks)
      }

      chunks.push(buffer.subarray(0, bytesRead))
      position += bytesRead
      if (position > MAX_MESSAGE_FRAME_BYTES)
      {
         throw new ProtocolError("bootstrap payload exceeds limit")
      }
   }
}

export function loadContainerParametersFromEnvOrArgv(
   argv: string[] = process.argv,
   env: NodeJS.ProcessEnv = process.env): ContainerParameters
{
   const fdText = env.PRODIGY_PARAMS_FD
   if (fdText)
   {
      const fd = Number.parseInt(fdText, 10)
      if (!Number.isInteger(fd))
      {
         throw new ProtocolError(`invalid PRODIGY_PARAMS_FD ${fdText}`)
      }

      try
      {
         return decodeContainerParameters(readAllFromFD(fd))
      }
      finally
      {
         fs.closeSync(fd)
      }
   }

   if (argv.length > 2)
   {
      return decodeContainerParameters(Buffer.from(argv[2], "latin1"))
   }

   throw new ProtocolError("missing PRODIGY_PARAMS_FD and argv bootstrap payload")
}

function readExact(fd: number, size: number): Buffer
{
   const buffer = Buffer.allocUnsafe(size)
   let offset = 0
   while (offset < size)
   {
      const bytesRead = fs.readSync(fd, buffer, offset, size - offset, null)
      if (bytesRead === 0)
      {
         throw new ProtocolError("socket closed")
      }

      offset += bytesRead
   }

   return buffer
}

function writeAll(fd: number, data: Uint8Array): void
{
   let offset = 0
   const buffer = Buffer.from(data)
   while (offset < buffer.length)
   {
      const bytesWritten = fs.writeSync(fd, buffer, offset, buffer.length - offset)
      if (bytesWritten <= 0)
      {
         throw new ProtocolError("short write")
      }

      offset += bytesWritten
   }
}

export function buildMessageFrame(topic: ContainerTopic, payload: Uint8Array = Buffer.alloc(0)): Buffer
{
   if (payload.length > MAX_MESSAGE_FRAME_BYTES - FRAME_HEADER_SIZE)
   {
      throw new ProtocolError("frame exceeds limit")
   }
   const padding = (FRAME_ALIGNMENT - ((FRAME_HEADER_SIZE + payload.length) % FRAME_ALIGNMENT)) % FRAME_ALIGNMENT
   const size = FRAME_HEADER_SIZE + payload.length + padding
   const frame = Buffer.alloc(size)

   frame.writeUInt32LE(size, 0)
   frame.writeUInt16LE(topic, 4)
   frame[6] = padding
   frame[7] = FRAME_HEADER_SIZE
   Buffer.from(payload).copy(frame, FRAME_HEADER_SIZE)
   return frame
}

export function encodeResizeAdoptionDeclaration(declaration: ResizeAdoptionDeclaration): Buffer
{
   if (declaration.acknowledgesResize &&
      (!Number.isInteger(declaration.adoptionTimeoutSeconds) || declaration.adoptionTimeoutSeconds < 1 ||
         declaration.adoptionTimeoutSeconds > RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS))
   {
      throw new RangeError("resize adoption timeout must be 1..600 seconds")
   }

   const writer = new Writer()
   writer.u8(RESIZE_ADOPTION_DECLARATION_VERSION)
   writer.boolean(declaration.acknowledgesResize)
   writer.u16(declaration.acknowledgesResize ? declaration.adoptionTimeoutSeconds : RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS)
   return writer.finish()
}

export function decodeResizeAdoptionDeclaration(payload: Uint8Array): ResizeAdoptionDeclaration
{
   const reader = new Reader(payload)
   if (reader.u8() !== RESIZE_ADOPTION_DECLARATION_VERSION)
   {
      throw new ProtocolError("unsupported resize adoption declaration version")
   }

   const acknowledgesResize = reader.boolean()
   const timeoutSeconds = reader.u16()
   if (!reader.done())
   {
      throw new ProtocolError("resize adoption declaration has trailing bytes")
   }
   if (!acknowledgesResize)
   {
      return { acknowledgesResize, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }
   }
   if (timeoutSeconds < 1 || timeoutSeconds > RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS)
   {
      throw new ProtocolError("resize adoption timeout out of range")
   }

   return { acknowledgesResize, adoptionTimeoutSeconds: timeoutSeconds }
}

// The ready frame always carries the declaration; without one it declares
// that this container does not answer resizes.
export function buildReadyFrame(
   declaration: ResizeAdoptionDeclaration = { acknowledgesResize: false, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }): Buffer
{
   return buildMessageFrame(ContainerTopic.Healthy, encodeResizeAdoptionDeclaration(declaration))
}

export function buildRuntimeReadyFrame(): Buffer
{
   return buildMessageFrame(ContainerTopic.RuntimeReady)
}

export function buildStatisticsFrame(metrics: Iterable<MetricPair>): Buffer
{
   return buildMessageFrame(ContainerTopic.Statistics, encodeMetricPairs(metrics))
}

function resourceDeltaReasoned(phase: ResourceDeltaPhase): boolean
{
   return phase === ResourceDeltaPhase.Rejected || phase === ResourceDeltaPhase.Deferred
}

function resourceDeltaCPURangeValid(delta: ResourceDelta): boolean
{
   return delta.cpuMode === ResourceDeltaCPUMode.Shared ? (delta.lowCPU | delta.highCPU) === 0 : delta.lowCPU <= delta.highCPU
}

export function encodeResourceDeltaPayload(delta: ResourceDelta): Buffer
{
   const reason = Buffer.from(delta.reason, "utf8")
   const reasoned = resourceDeltaReasoned(delta.phase)
   if (delta.phase < ResourceDeltaPhase.Request || delta.phase > ResourceDeltaPhase.Deferred ||
      (delta.cpuMode !== ResourceDeltaCPUMode.Dedicated && delta.cpuMode !== ResourceDeltaCPUMode.Shared) ||
      delta.deltaId <= 0n || delta.deltaId > 0xffffffffffffffffn ||
      delta.reasonCode < ResourceDeltaReasonCode.Unspecified || delta.reasonCode > ResourceDeltaReasonCode.BelowAllocated ||
      reason.length > RESOURCE_DELTA_MAX_REASON_BYTES ||
      (!reasoned && (reason.length > 0 || delta.reasonCode !== ResourceDeltaReasonCode.Unspecified)) ||
      !resourceDeltaCPURangeValid(delta))
   {
      throw new RangeError("invalid resource delta")
   }

   const writer = new Writer()
   writer.u8(RESOURCE_DELTA_VERSION)
   writer.u8(delta.phase)
   writer.u64(delta.deltaId)
   writer.u8(delta.cpuMode)
   writer.u16(delta.logicalCores)
   writer.u32(delta.cpuMillis)
   writer.u32(delta.memoryMB)
   writer.u32(delta.storageMB)
   writer.u16(delta.lowCPU)
   writer.u16(delta.highCPU)
   writer.boolean(delta.isDownscale)
   writer.u32(delta.graceSeconds)
   writer.u8(delta.reasonCode)
   writer.u16(reason.length)
   writer.raw(reason)
   return writer.finish()
}

export function buildResourceDeltaFrame(delta: ResourceDelta): Buffer
{
   return buildMessageFrame(ContainerTopic.ResourceDelta, encodeResourceDeltaPayload(delta))
}

export function buildCredentialsRefreshAckFrame(payload: Uint8Array = Buffer.alloc(0)): Buffer
{
   return buildMessageFrame(ContainerTopic.CredentialsRefresh, payload)
}

const STATEFUL_MEMBER_RETIREMENT_VERSION = 2
const STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES = 1 + 8 + 16 + 16 + 4 + 16 + 16
const STATEFUL_MEMBER_RETIREMENT_ACK_VERSION = 1
const U64_MAX = 0xffffffffffffffffn

function isZeroU128(value: U128): boolean
{
   return value.bytes.every((byte) => byte === 0)
}

function sameU128(left: U128, right: U128): boolean
{
   return Buffer.from(left.bytes).equals(Buffer.from(right.bytes))
}

// version(1) = 2, sequence(8) containerUUID(16) address(16) shardGroup(4)
// replacementContainerUUID(16) replacementAddress(16): exactly 77 bytes.
export function decodeStatefulMemberRetirementPayload(payload: Uint8Array): StatefulMemberRetirement
{
   if (payload.length !== STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES)
   {
      throw new ProtocolError("stateful member retirement has invalid length")
   }

   const reader = new Reader(payload)
   if (reader.u8() !== STATEFUL_MEMBER_RETIREMENT_VERSION)
   {
      throw new ProtocolError("unsupported stateful member retirement version")
   }

   const retirement: StatefulMemberRetirement = {
      sequence: reader.u64(),
      containerUuid: reader.u128(),
      address: reader.u128(),
      shardGroup: reader.u32(),
      replacementContainerUuid: reader.u128(),
      replacementAddress: reader.u128()
   }

   if (!reader.done()
      || retirement.sequence === 0n
      || retirement.sequence === U64_MAX
      || isZeroU128(retirement.containerUuid)
      || sameU128(retirement.replacementContainerUuid, retirement.containerUuid)
      || (isZeroU128(retirement.replacementContainerUuid) && !isZeroU128(retirement.replacementAddress)))
   {
      throw new ProtocolError("invalid stateful member retirement")
   }

   return retirement
}

// version(1) sequence(8) retiredContainerUUID(16)
export function buildStatefulMemberRetiredAckPayload(retirement: StatefulMemberRetirement): Buffer
{
   if (retirement.sequence === 0n || retirement.sequence === U64_MAX || isZeroU128(retirement.containerUuid))
   {
      throw new RangeError("invalid stateful member retirement acknowledgement")
   }

   const writer = new Writer()
   writer.u8(STATEFUL_MEMBER_RETIREMENT_ACK_VERSION)
   writer.u64(retirement.sequence)
   writer.raw(retirement.containerUuid.bytes)
   return writer.finish()
}

export function buildStatefulMemberRetiredAckFrame(retirement: StatefulMemberRetirement): Buffer
{
   return buildMessageFrame(ContainerTopic.StatefulMemberRetired, buildStatefulMemberRetiredAckPayload(retirement))
}

export function aegisFrameBytesForPlaintext(plaintextBytes: number): number
{
   return (AEGIS_HEADER_BYTES + plaintextBytes + AEGIS_TAG_BYTES + (AEGIS_ALIGNMENT - 1)) & ~(AEGIS_ALIGNMENT - 1)
}

export function decodeAegisFrameHeader(frameBytes: Uint8Array): AegisFrameHeader
{
   const frame = Buffer.from(frameBytes)
   if (frame.length < AEGIS_HEADER_BYTES)
   {
      throw new ProtocolError("Aegis frame is truncated")
   }

   const size = frame.readUInt32LE(0)
   validateAegisFrameBytes(size)
   if (frame.length !== size)
   {
      throw new ProtocolError("Aegis frame byte length does not match declared size")
   }

   const encryptedDataSize = frame.readUInt32LE(20)
   if (encryptedDataSize < AEGIS_TAG_BYTES)
   {
      throw new ProtocolError("Aegis encrypted payload is smaller than the authentication tag")
   }
   if (encryptedDataSize > (size - AEGIS_HEADER_BYTES))
   {
      throw new ProtocolError("Aegis encrypted payload exceeds the declared frame size")
   }

   return {
      size,
      nonce: new U128(frame.subarray(4, 20)),
      encryptedDataSize,
   }
}

function validateAegisFrameBytes(frameBytes: number): void
{
   if (frameBytes < AEGIS_MIN_FRAME_BYTES)
   {
      throw new ProtocolError("Aegis frame is smaller than the minimum supported size")
   }
   if (frameBytes > AEGIS_MAX_FRAME_BYTES)
   {
      throw new ProtocolError("Aegis frame exceeds the maximum supported size")
   }
   if (frameBytes % AEGIS_ALIGNMENT !== 0)
   {
      throw new ProtocolError("Aegis frame is not aligned to 16 bytes")
   }
}

function validateMessageFrameSize(size: number): void
{
   if (size < FRAME_HEADER_SIZE || size > MAX_MESSAGE_FRAME_BYTES || size % FRAME_ALIGNMENT !== 0)
   {
      throw new ProtocolError("invalid frame size")
   }
}

export function parseMessageFrame(data: Uint8Array): MessageFrame
{
   const frame = Buffer.from(data)
   if (frame.length < FRAME_HEADER_SIZE)
   {
      throw new ProtocolError("truncated frame")
   }

   const size = frame.readUInt32LE(0)
   const topic = parseTopic(frame.readUInt16LE(4))
   const padding = frame[6]
   const headerSize = frame[7]

   if (headerSize !== FRAME_HEADER_SIZE)
   {
      throw new ProtocolError(`unexpected frame header size ${headerSize}`)
   }

   validateMessageFrameSize(size)

   if (size !== frame.length)
   {
      throw new ProtocolError("frame size does not match buffer length")
   }

   const bodyLength = size - FRAME_HEADER_SIZE
   if (padding > bodyLength)
   {
      throw new ProtocolError("invalid frame padding")
   }

   return {
      topic,
      payload: Buffer.from(frame.subarray(FRAME_HEADER_SIZE, size - padding))
   }
}

export class FrameDecoder
{
   private readonly buffer: number[] = []

   feed(data: Uint8Array): MessageFrame[]
   {
      for (const byte of data)
      {
         this.buffer.push(byte)
      }

      const frames: MessageFrame[] = []
      for (;;)
      {
         const frame = this.tryPopFrame()
         if (frame === null)
         {
            return frames
         }
         frames.push(frame)
      }
   }

   private tryPopFrame(): MessageFrame | null
   {
      if (this.buffer.length < FRAME_HEADER_SIZE)
      {
         return null
      }

      const header = Buffer.from(this.buffer.slice(0, FRAME_HEADER_SIZE))
      const size = header.readUInt32LE(0)
      const headerSize = header[7]
      if (headerSize !== FRAME_HEADER_SIZE)
      {
         throw new ProtocolError(`unexpected frame header size ${headerSize}`)
      }
      validateMessageFrameSize(size)
      if (size > this.buffer.length)
      {
         return null
      }

      const frame = Buffer.from(this.buffer.splice(0, size))
      return parseMessageFrame(frame)
   }
}

function readMessageFrame(fd: number): MessageFrame
{
   const header = readExact(fd, FRAME_HEADER_SIZE)
   const size = header.readUInt32LE(0)
   const padding = header[6]
   const headerSize = header[7]

   if (headerSize !== FRAME_HEADER_SIZE)
   {
      throw new ProtocolError(`unexpected frame header size ${headerSize}`)
   }

   validateMessageFrameSize(size)

   const bodyLength = size - FRAME_HEADER_SIZE
   if (padding > bodyLength)
   {
      throw new ProtocolError("invalid frame padding")
   }

   const body = readExact(fd, bodyLength)
   return parseMessageFrame(Buffer.concat([header, body]))
}

function encodeMetricPairs(metrics: Iterable<MetricPair>): Buffer
{
   const writer = new Writer()
   for (const metric of metrics)
   {
      writer.u64(metric.key)
      writer.u64(metric.value)
   }

   return writer.finish()
}

export function decodeMetricPairs(payload: Uint8Array): MetricPair[]
{
   const buffer = Buffer.from(payload)
   if (buffer.length % METRIC_PAIR_SIZE !== 0)
   {
      throw new ProtocolError("statistics payload is not pair aligned")
   }

   const metrics: MetricPair[] = []
   for (let offset = 0; offset < buffer.length; offset += METRIC_PAIR_SIZE)
   {
      metrics.push({
         key: buffer.readBigUInt64LE(offset),
         value: buffer.readBigUInt64LE(offset + 8)
      })
   }

   return metrics
}

export const PAIRING_FRAME_VERSION = 1
export const PAIRING_FRAME_FIXED_BYTES = 55

// Strict: version 1, activate 0 or 1, a role of 1-5, reserved 0, a valid peer
// name of 1-96 bytes, and no byte beyond the name.
export function decodePairingPayload(payload: Uint8Array): Pairing
{
   if (payload.length < PAIRING_FRAME_FIXED_BYTES)
   {
      throw new ProtocolError("pairing is truncated")
   }

   const reader = new Reader(payload)
   if (reader.u8() !== PAIRING_FRAME_VERSION)
   {
      throw new ProtocolError("unsupported pairing version")
   }

   const activate = reader.u8()
   if (activate > 1)
   {
      throw new ProtocolError("invalid pairing activate flag")
   }

   const pairing = decodePairingTail(reader, activate === 1)
   if (!reader.done())
   {
      throw new ProtocolError("pairing has trailing bytes")
   }

   return pairing
}

export function encodePairingPayload(pairing: Pairing): Buffer
{
   const name = Buffer.from(pairing.peerApplicationName, "latin1")
   if (!serviceRoleValid(pairing.role) || !applicationNameValid(pairing.peerApplicationName))
   {
      throw new RangeError("pairing needs a role of 1-5 and a valid peer application name")
   }

   const writer = new Writer()
   writer.u8(PAIRING_FRAME_VERSION)
   writer.boolean(pairing.activate)
   writer.u8(pairing.role)
   writer.u8(0)
   writer.u32(pairing.serviceShardGroup)
   writer.u32(pairing.peerShardGroup)
   writer.u16(pairing.port)
   writer.raw(pairing.secret.bytes)
   writer.raw(pairing.address.bytes)
   writer.u64(BigInt.asUintN(64, pairing.pairingToken))
   writer.u8(name.length)
   writer.raw(name)
   return writer.finish()
}

export function decodeResourceDeltaPayload(payload: Uint8Array): ResourceDelta
{
   const reader = new Reader(payload)
   if (reader.u8() !== RESOURCE_DELTA_VERSION)
   {
      throw new ProtocolError("unsupported resource delta version")
   }

   const phase = reader.u8()
   const deltaId = reader.u64()
   const cpuMode = reader.u8()
   if (phase > ResourceDeltaPhase.Deferred || deltaId === 0n || cpuMode > ResourceDeltaCPUMode.Shared)
   {
      throw new ProtocolError("invalid resource delta")
   }

   const logicalCores = reader.u16()
   const cpuMillis = reader.u32()
   const memoryMB = reader.u32()
   const storageMB = reader.u32()
   const lowCPU = reader.u16()
   const highCPU = reader.u16()
   const isDownscale = reader.boolean()
   const graceSeconds = reader.u32()
   const reasonCode = reader.u8()
   const reasonBytes = reader.u16()
   if (reasonCode > ResourceDeltaReasonCode.BelowAllocated || reasonBytes > RESOURCE_DELTA_MAX_REASON_BYTES)
   {
      throw new ProtocolError("invalid resource delta reason")
   }

   const reason = reader.raw(reasonBytes)
   if (!reader.done())
   {
      throw new ProtocolError("resource delta has trailing bytes")
   }

   const delta: ResourceDelta = {
      phase: phase as ResourceDeltaPhase,
      deltaId,
      cpuMode: cpuMode as ResourceDeltaCPUMode,
      logicalCores,
      cpuMillis,
      memoryMB,
      storageMB,
      lowCPU,
      highCPU,
      isDownscale,
      graceSeconds,
      reasonCode: reasonCode as ResourceDeltaReasonCode,
      reason: reason.toString("utf8")
   }
   if ((!resourceDeltaReasoned(delta.phase) && (reasonBytes > 0 || reasonCode !== ResourceDeltaReasonCode.Unspecified)) ||
      !resourceDeltaCPURangeValid(delta))
   {
      throw new ProtocolError("invalid resource delta")
   }

   return delta
}

// The single-holder notice body: exactly 16 bytes, little-endian, packed:
// version u8 (2), role u8 (1-5), is_holder u8 (0 or 1), reserved u8 (0),
// shard_group u32, generation u64 (never 0).
export const SINGLE_HOLDER_NOTICE_VERSION = 2
export const SINGLE_HOLDER_NOTICE_BYTES = 16

export interface SingleHolderNotice
{
   role: ServiceRole
   shardGroup: number
   generation: bigint
   isHolder: boolean
}

// This member's latest status for one single-holder advertisement.  Before
// the first notice it is unknown, generation 0 and not the holder.
export interface SingleHolderState
{
   known: boolean
   generation: bigint
   isHolder: boolean
}

// Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
// reserved 0 and a nonzero generation.
export function decodeSingleHolderNotice(payload: Uint8Array): SingleHolderNotice
{
   if (payload.length !== SINGLE_HOLDER_NOTICE_BYTES)
   {
      throw new ProtocolError("single holder notice must be exactly 16 bytes")
   }
   const buffer = Buffer.from(payload.buffer, payload.byteOffset, payload.length)
   if (buffer[0] !== SINGLE_HOLDER_NOTICE_VERSION)
   {
      throw new ProtocolError("unsupported single holder notice version")
   }
   const role = buffer[1]!
   if (!serviceRoleValid(role))
   {
      throw new ProtocolError(`invalid single holder role ${role}`)
   }
   const isHolder = buffer[2]!
   if (isHolder > 1)
   {
      throw new ProtocolError("invalid single holder flag")
   }
   if (buffer[3] !== 0)
   {
      throw new ProtocolError("single holder reserved byte is not zero")
   }
   const shardGroup = buffer.readUInt32LE(4)
   const generation = buffer.readBigUInt64LE(8)
   if (generation === 0n)
   {
      throw new ProtocolError("single holder notice needs a nonzero generation")
   }
   return { role, shardGroup, generation, isHolder: isHolder === 1 }
}

export function encodeSingleHolderNotice(notice: SingleHolderNotice): Buffer
{
   const body = Buffer.alloc(SINGLE_HOLDER_NOTICE_BYTES)
   body[0] = SINGLE_HOLDER_NOTICE_VERSION
   body[1] = notice.role
   body[2] = notice.isHolder ? 1 : 0
   body.writeUInt32LE(notice.shardGroup >>> 0, 4)
   body.writeBigUInt64LE(BigInt.asUintN(64, notice.generation), 8)
   return body
}

function singleHolderKey(role: ServiceRole, shardGroup: number): string
{
   return `${role}:${shardGroup >>> 0}`
}

export class NeuronHubDispatch
{
   endOfDynamicArgs(_hub: NeuronHub): void
   {
   }

   beginShutdown(_hub: NeuronHub): void
   {
   }

   advertisementPairing(_hub: NeuronHub, _pairing: AdvertisementPairing): void
   {
   }

   subscriptionPairing(_hub: NeuronHub, _pairing: SubscriptionPairing): void
   {
   }

   // A resize request. A hub that called declareResizeAdoption answers it, now
   // or later, with adoptResourceDelta, rejectResourceDelta or
   // deferResourceDelta and the request's deltaId; otherwise the Neuron's own
   // step has completed it and the hub's parameters already show the target.
   resourceDelta(_hub: NeuronHub, _delta: ResourceDelta): void
   {
   }

   credentialsRefresh(_hub: NeuronHub, _delta: CredentialDelta): void
   {
   }

   wormholesRefresh(_hub: NeuronHub, _payload: Buffer): void
   {
   }

   messageFromProdigy(_hub: NeuronHub, _payload: Buffer): void
   {
   }

   // Another member of this container's stateful application is permanently
   // retired; its identity never returns. Restarts, in-place updates and
   // transient disconnects never produce one. A non-zero replacement names the
   // member that took its place; its pairings were delivered first. Return
   // true once durably applied to auto-acknowledge (handleFrame then returns
   // the ack among its outbound frames); return false to acknowledge later
   // with NeuronHub.acknowledgeStatefulMemberRetired. Until acknowledged
   // Prodigy redelivers to each new process incarnation, so apply idempotently.
   statefulMemberRetired(_hub: NeuronHub, _retirement: StatefulMemberRetirement): boolean
   {
      return false
   }

   // This member's status for its shard group's single-holder service, named
   // by role and shard group.  Prodigy pairs subscribers of other applications
   // only with the holder; the generation grows on every holder change.
   singleHolder(_hub: NeuronHub, _role: ServiceRole, _shardGroup: number, _generation: bigint, _isHolder: boolean): void
   {
   }
}

export class DefaultDispatch extends NeuronHubDispatch
{
}

export class NeuronHub
{
   readonly dispatch: NeuronHubDispatch
   readonly fd: number
   readonly ownsTransport: boolean
   parameters: ContainerParameters
   // The latest single-holder notice per (role, shard group).
   private readonly singleHolderStates = new Map<string, SingleHolderState>()
   // Set by declareResizeAdoption; null declares that this container does not
   // answer resizes.
   private resizeAdoptionTimeoutSeconds: number | null = null
   // The pending request and this container's latest answer to it. The answer
   // is re-sent after every ready frame and on a repeated request, so an
   // adoption finished while disconnected is still heard.
   private pendingResourceDelta: ResourceDelta | null = null
   private pendingResourceDeltaReply: Buffer | null = null

   constructor(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null,
      ownsTransport = true)
   {
      this.dispatch = dispatch
      this.parameters = parameters
      this.fd = fd ?? parameters.neuronFD
      this.ownsTransport = ownsTransport
      if (this.fd < 0)
      {
         throw new ProtocolError("invalid neuron fd")
      }
   }

   static fromEnvOrArgv(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return new NeuronHub(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd)
   }

   static forEventLoop(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null): NeuronHub
   {
      return NeuronHub.borrowedTransport(dispatch, parameters, fd)
   }

   static borrowedTransport(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null): NeuronHub
   {
      return new NeuronHub(dispatch, parameters, fd, false)
   }

   static fromEnvOrArgvForEventLoop(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return NeuronHub.fromEnvOrArgvBorrowedTransport(dispatch, argv, env, fd)
   }

   static fromEnvOrArgvBorrowedTransport(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return NeuronHub.borrowedTransport(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd)
   }

   close(): void
   {
      if (this.ownsTransport)
      {
         fs.closeSync(this.fd)
      }
   }

   private send(topic: ContainerTopic, payload: Uint8Array = Buffer.alloc(0)): void
   {
      this.sendEncoded(buildMessageFrame(topic, payload))
   }

   private sendEncoded(frame: Uint8Array): void
   {
      writeAll(this.fd, frame)
   }

   sendFrame(frame: MessageFrame): void
   {
      this.send(frame.topic, frame.payload)
   }

   // Declare that this container answers resizes. Call before signalReady;
   // the timeout (1..600 s) bounds how long the Neuron waits for an answer
   // that is not Deferred.
   declareResizeAdoption(timeoutSeconds: number = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS): void
   {
      encodeResizeAdoptionDeclaration({ acknowledgesResize: true, adoptionTimeoutSeconds: timeoutSeconds })
      this.resizeAdoptionTimeoutSeconds = timeoutSeconds
   }

   resizeAdoptionDeclaration(): ResizeAdoptionDeclaration
   {
      return this.resizeAdoptionTimeoutSeconds === null
         ? { acknowledgesResize: false, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }
         : { acknowledgesResize: true, adoptionTimeoutSeconds: this.resizeAdoptionTimeoutSeconds }
   }

   // The ready frame, then the latest answer to the pending resize.
   readyFrames(): MessageFrame[]
   {
      const frames: MessageFrame[] = [{
         topic: ContainerTopic.Healthy,
         payload: encodeResizeAdoptionDeclaration(this.resizeAdoptionDeclaration())
      }]
      if (this.pendingResourceDeltaReply !== null)
      {
         frames.push({ topic: ContainerTopic.ResourceDelta, payload: Buffer.from(this.pendingResourceDeltaReply) })
      }
      return frames
   }

   signalReady(): void
   {
      for (const frame of this.readyFrames())
      {
         this.sendFrame(frame)
      }
   }

   signalRuntimeReady(): void
   {
      this.sendEncoded(buildRuntimeReadyFrame())
   }

   publishStatistic(metric: MetricPair): void
   {
      this.publishStatistics([metric])
   }

   publishStatistics(metrics: Iterable<MetricPair>): void
   {
      this.sendEncoded(buildStatisticsFrame(metrics))
   }

   pendingResourceDeltaRequest(): ResourceDelta | null
   {
      return this.pendingResourceDelta === null ? null : { ...this.pendingResourceDelta }
   }

   // Answer the pending request; the answer echoes the request's CPU mode,
   // CPU range, isDownscale and graceSeconds. Adopted carries what the
   // container now uses and may be sent more than once as adoption
   // progresses; the latest wins.
   private answerResourceDelta(deltaId: bigint, answer: Partial<ResourceDelta> & { phase: ResourceDeltaPhase }): void
   {
      const pending = this.pendingResourceDelta
      if (pending === null || deltaId !== pending.deltaId)
      {
         throw new RangeError(`no pending resource delta ${deltaId}`)
      }

      const reply: ResourceDelta = {
         ...pending,
         reasonCode: ResourceDeltaReasonCode.Unspecified,
         reason: "",
         ...answer,
         deltaId: pending.deltaId,
         cpuMode: pending.cpuMode,
         lowCPU: pending.lowCPU,
         highCPU: pending.highCPU,
         isDownscale: pending.isDownscale,
         graceSeconds: pending.graceSeconds
      }
      const payload = encodeResourceDeltaPayload(reply)
      if (reply.phase === ResourceDeltaPhase.Adopted)
      {
         this.applyResourceDelta(reply)
      }
      this.pendingResourceDeltaReply = payload
      this.send(ContainerTopic.ResourceDelta, payload)
   }

   adoptResourceDelta(deltaId: bigint, logicalCores: number, cpuMillis: number, memoryMB: number, storageMB: number): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Adopted, logicalCores, cpuMillis, memoryMB, storageMB })
   }

   // code says why in machine-readable form: RelaunchRequired when only a
   // relaunch at the new size can do it, BelowAllocated when the target is
   // below what the store has allocated.
   rejectResourceDelta(deltaId: bigint, reason: string, code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.Unspecified): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Rejected, reasonCode: code, reason })
   }

   deferResourceDelta(deltaId: bigint, reason: string, code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.Unspecified): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Deferred, reasonCode: code, reason })
   }

   private applyResourceDelta(delta: ResourceDelta): void
   {
      this.parameters.logicalCores = delta.logicalCores
      this.parameters.memoryMB = delta.memoryMB
      this.parameters.storageMB = delta.storageMB
      if (delta.cpuMode === ResourceDeltaCPUMode.Dedicated)
      {
         this.parameters.lowCPU = delta.lowCPU
         this.parameters.highCPU = delta.highCPU
      }
   }

   acknowledgeCredentialsRefresh(payload: Uint8Array = Buffer.alloc(0)): void
   {
      this.sendEncoded(buildCredentialsRefreshAckFrame(payload))
   }

   // Acknowledges a retirement the application has durably applied. Needed
   // only when NeuronHubDispatch.statefulMemberRetired returned false.
   acknowledgeStatefulMemberRetired(retirement: StatefulMemberRetirement): void
   {
      this.sendEncoded(buildStatefulMemberRetiredAckFrame(retirement))
   }

   // Status of one of this member's advertised services, by role and shard
   // group.  Before the first notice it is unknown (and not the holder).
   singleHolderState(role: ServiceRole, shardGroup: number): SingleHolderState
   {
      const state = this.singleHolderStates.get(singleHolderKey(role, shardGroup))
      return state === undefined ? { known: false, generation: 0n, isHolder: false } : { ...state }
   }

   handleFrame(frame: MessageFrame): MessageFrame[]
   {
      const outbound: MessageFrame[] = []

      switch (frame.topic)
      {
         case ContainerTopic.None:
         {
            this.dispatch.endOfDynamicArgs(this)
            break
         }
         case ContainerTopic.Ping:
         {
            outbound.push({
               topic: ContainerTopic.Ping,
               payload: Buffer.alloc(0)
            })
            break
         }
         case ContainerTopic.Pong:
         case ContainerTopic.Healthy:
         case ContainerTopic.RuntimeReady:
         case ContainerTopic.Statistics:
         {
            break
         }
         case ContainerTopic.Stop:
         {
            this.dispatch.beginShutdown(this)
            break
         }
         case ContainerTopic.AdvertisementPairing:
         {
            this.dispatch.advertisementPairing(this, decodePairingPayload(frame.payload))
            break
         }
         case ContainerTopic.SubscriptionPairing:
         {
            this.dispatch.subscriptionPairing(this, decodePairingPayload(frame.payload))
            break
         }
         case ContainerTopic.ResourceDelta:
         {
            const request = decodeResourceDeltaPayload(frame.payload)
            if (request.phase !== ResourceDeltaPhase.Request)
            {
               break
            }
            // The Neuron re-sends a pending request on every connection. The
            // same deltaId is the same resize: repeat the latest answer.
            if (this.pendingResourceDelta !== null && request.deltaId === this.pendingResourceDelta.deltaId)
            {
               if (this.pendingResourceDeltaReply !== null)
               {
                  outbound.push({ topic: ContainerTopic.ResourceDelta, payload: Buffer.from(this.pendingResourceDeltaReply) })
               }
               break
            }
            this.pendingResourceDelta = request
            this.pendingResourceDeltaReply = null
            if (this.resizeAdoptionTimeoutSeconds === null)
            {
               // Undeclared: the Neuron's own step completed the resize.
               this.applyResourceDelta(request)
            }
            this.dispatch.resourceDelta(this, { ...request })
            break
         }
         case ContainerTopic.DatacenterUniqueTag:
         {
            const reader = new Reader(frame.payload)
            this.parameters.datacenterUniqueTag = reader.u8()
            if (!reader.done())
            {
               throw new ProtocolError("datacenter tag has trailing bytes")
            }
            break
         }
         case ContainerTopic.Message:
         {
            this.dispatch.messageFromProdigy(this, Buffer.from(frame.payload))
            break
         }
         case ContainerTopic.CredentialsRefresh:
         {
            if (frame.payload.length > 0)
            {
               this.dispatch.credentialsRefresh(this, decodeCredentialDelta(frame.payload))
            }
            break
         }
         case ContainerTopic.WormholesRefresh:
         {
            this.dispatch.wormholesRefresh(this, Buffer.from(frame.payload))
            break
         }
         case ContainerTopic.StatefulMemberRetired:
         {
            const retirement = decodeStatefulMemberRetirementPayload(frame.payload)
            if (this.dispatch.statefulMemberRetired(this, retirement))
            {
               outbound.push({
                  topic: ContainerTopic.StatefulMemberRetired,
                  payload: buildStatefulMemberRetiredAckPayload(retirement)
               })
            }
            break
         }
         case ContainerTopic.SingleHolder:
         {
            const notice = decodeSingleHolderNotice(frame.payload)
            this.singleHolderStates.set(singleHolderKey(notice.role, notice.shardGroup), { known: true, generation: notice.generation, isHolder: notice.isHolder })
            this.dispatch.singleHolder(this, notice.role, notice.shardGroup, notice.generation, notice.isHolder)
            break
         }
         case ContainerTopic.StatefulStoreSeedAuthority:
         case ContainerTopic.StatefulStoreSourceCut:
         case ContainerTopic.StatefulStoreProofRecovery:
         case ContainerTopic.StatefulShardGroups:
         case ContainerTopic.ConditionalHandoff:
         {
            break
         }
         default:
         {
            throw new ProtocolError(`unsupported inbound topic ${frame.topic}`)
         }
      }

      return outbound
   }

   runOnce(): ContainerTopic
   {
      const frame = readMessageFrame(this.fd)
      for (const outbound of this.handleFrame(frame))
      {
         this.sendFrame(outbound)
      }

      return frame.topic
   }

   runForever(): never
   {
      for (;;)
      {
         this.runOnce()
      }
   }
}

export const NeuronEvent = {
   Shutdown: "shutdown",
   Closed: "closed"
} as const

export type NeuronEvent = (typeof NeuronEvent)[keyof typeof NeuronEvent]

export type ReactorEvent<E> =
   | { app: E, neuron?: undefined }
   | { neuron: NeuronEvent, app?: undefined }

class AsyncQueue<T>
{
   private readonly values: T[] = []
   private readonly waiters: ((value: T) => void)[] = []

   push(value: T): void
   {
      const waiter = this.waiters.shift()
      if (waiter !== undefined)
      {
         waiter(value)
         return
      }

      this.values.push(value)
   }

   next(): Promise<T>
   {
      const value = this.values.shift()
      if (value !== undefined)
      {
         return Promise.resolve(value)
      }

      return new Promise((resolve) => {
         this.waiters.push(resolve)
      })
   }
}

export class ReactorSink<E>
{
   private readonly queue: AsyncQueue<ReactorEvent<E> | Error>

   constructor(queue: AsyncQueue<ReactorEvent<E> | Error>)
   {
      this.queue = queue
   }

   app(event: E): void
   {
      this.queue.push({ app: event })
   }

   neuron(event: NeuronEvent): void
   {
      this.queue.push({ neuron: event })
   }

   error(error: unknown): void
   {
      this.queue.push(error instanceof Error ? error : new Error(String(error)))
   }
}

export class Reactor<E>
{
   private readonly queue = new AsyncQueue<ReactorEvent<E> | Error>()

   sink(): ReactorSink<E>
   {
      return new ReactorSink(this.queue)
   }

   once(event: E, promise: PromiseLike<unknown>): void
   {
      const sink = this.sink()
      Promise.resolve(promise).then(
         () => sink.app(event),
         (error: unknown) => sink.error(error),
      )
   }

   attachNeuron(neuron: AsyncNeuron): AsyncNeuronHandle
   {
      return neuron.attach(this.sink())
   }

   async next(): Promise<ReactorEvent<E>>
   {
      const event = await this.queue.next()
      if (event instanceof Error)
      {
         throw event
      }

      return event
   }

   async *events(): AsyncGenerator<ReactorEvent<E>, never, void>
   {
      for (;;)
      {
         yield await this.next()
      }
   }

   [Symbol.asyncIterator](): AsyncGenerator<ReactorEvent<E>, never, void>
   {
      return this.events()
   }
}

class NodeNeuronDispatch extends NeuronHubDispatch
{
   owner: AsyncNeuron | null = null
   private readonly inner: NeuronHubDispatch

   constructor(inner: NeuronHubDispatch)
   {
      super()
      this.inner = inner
   }

   override endOfDynamicArgs(hub: NeuronHub): void
   {
      this.inner.endOfDynamicArgs(hub)
   }

   override beginShutdown(hub: NeuronHub): void
   {
      if (this.owner !== null)
      {
         this.owner.shutdownRequested = true
      }
      this.inner.beginShutdown(hub)
   }

   override advertisementPairing(hub: NeuronHub, pairing: AdvertisementPairing): void
   {
      this.inner.advertisementPairing(hub, pairing)
   }

   override subscriptionPairing(hub: NeuronHub, pairing: SubscriptionPairing): void
   {
      this.inner.subscriptionPairing(hub, pairing)
   }

   override resourceDelta(hub: NeuronHub, delta: ResourceDelta): void
   {
      this.inner.resourceDelta(hub, delta)
   }

   override credentialsRefresh(hub: NeuronHub, delta: CredentialDelta): void
   {
      if (this.owner?.autoAckCredentialsRefresh === true)
      {
         hub.acknowledgeCredentialsRefresh()
      }
      this.inner.credentialsRefresh(hub, delta)
   }

   override wormholesRefresh(hub: NeuronHub, payload: Buffer): void
   {
      this.inner.wormholesRefresh(hub, payload)
   }

   override messageFromProdigy(hub: NeuronHub, payload: Buffer): void
   {
      this.inner.messageFromProdigy(hub, payload)
   }

   override statefulMemberRetired(hub: NeuronHub, retirement: StatefulMemberRetirement): boolean
   {
      return this.inner.statefulMemberRetired(hub, retirement)
   }

   override singleHolder(hub: NeuronHub, role: ServiceRole, shardGroup: number, generation: bigint, isHolder: boolean): void
   {
      this.inner.singleHolder(hub, role, shardGroup, generation, isHolder)
   }
}

export class AsyncNeuron
{
   readonly hub: NeuronHub
   private readonly dispatch: NodeNeuronDispatch
   private readonly decoder = new FrameDecoder()
   private readonly socket: net.Socket
   shutdownRequested = false
   autoAckCredentialsRefresh = false

   constructor(dispatch: NeuronHubDispatch, parameters: ContainerParameters, fd: number | null = null)
   {
      this.dispatch = new NodeNeuronDispatch(dispatch)
      this.hub = NeuronHub.borrowedTransport(this.dispatch, parameters, fd)
      this.dispatch.owner = this
      this.socket = new net.Socket({
         fd: this.hub.fd,
         readable: true,
         writable: true,
      })
   }

   static fromEnvOrArgv(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): AsyncNeuron
   {
      return new AsyncNeuron(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd)
   }

   static fromProcess(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): AsyncNeuron
   {
      return AsyncNeuron.fromEnvOrArgv(dispatch, argv, env, fd)
   }

   // Declare resize adoption on the hub; see NeuronHub.declareResizeAdoption.
   withResizeAdoption(timeoutSeconds: number = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS): this
   {
      this.hub.declareResizeAdoption(timeoutSeconds)
      return this
   }

   withCredentialsRefreshAck(): this
   {
      this.autoAckCredentialsRefresh = true
      return this
   }

   withAutoAcks(): this
   {
      return this.withCredentialsRefreshAck()
   }

   attach<E>(sink: ReactorSink<E>): AsyncNeuronHandle
   {
      const cleanup = (): void =>
      {
         this.socket.removeAllListeners("data")
         this.socket.removeAllListeners("close")
         this.socket.removeAllListeners("error")
      }

      this.socket.on("data", (chunk: Buffer) => {
         try
         {
            for (const frame of this.decoder.feed(chunk))
            {
               for (const outbound of this.hub.handleFrame(frame))
               {
                  this.hub.sendFrame(outbound)
               }
            }
            if (this.shutdownRequested)
            {
               cleanup()
               sink.neuron(NeuronEvent.Shutdown)
            }
         }
         catch (error)
         {
            cleanup()
            sink.error(error)
         }
      })

      this.socket.once("close", () => {
         cleanup()
         sink.neuron(NeuronEvent.Closed)
      })
      this.socket.once("error", (error) => {
         cleanup()
         sink.error(error)
      })

      return new AsyncNeuronHandle(this.hub.parameters, this.hub)
   }
}

export class AsyncNeuronHandle
{
   private readySent = false
   private readonly parametersValue: ContainerParameters
   private readonly hub: NeuronHub

   constructor(
      parametersValue: ContainerParameters,
      hub: NeuronHub)
   {
      this.parametersValue = parametersValue
      this.hub = hub
   }

   parameters(): ContainerParameters
   {
      return this.parametersValue
   }

   private6Address(): string
   {
      if (!this.parametersValue.private6.isIPv6)
      {
         throw new ProtocolError("container does not have a private IPv6 address")
      }

      return formatIPv6Address(this.parametersValue.private6.address)
   }

   private6Addr(): string
   {
      return this.private6Address()
   }

   singleHolderState(role: ServiceRole, shardGroup: number): SingleHolderState
   {
      return this.hub.singleHolderState(role, shardGroup)
   }

   async ready(): Promise<void>
   {
      if (this.readySent)
      {
         return
      }

      this.hub.signalReady()
      this.readySent = true
   }
}

export { Reactor as NodeReactor, AsyncNeuron as NodeNeuron, AsyncNeuronHandle as NodeNeuronHandle }

export function formatIPv6Address(bytes: Uint8Array): string
{
   const groups: string[] = []
   for (let index = 0; index < 16; index += 2)
   {
      groups.push(((bytes[index] << 8) | bytes[index + 1]).toString(16))
   }

   return groups.join(":").replace(/(^|:)0(:0)+(:|$)/, "::")
}

export function sameIPv6Address(left: string, right: string): boolean
{
   const leftGroups = expandIPv6(left)
   const rightGroups = expandIPv6(right)
   if (leftGroups === null || rightGroups === null)
   {
      return false
   }

   return leftGroups.every((value, index) => value === rightGroups[index])
}

function expandIPv6(value: string): number[] | null
{
   if (net.isIP(value) !== 6)
   {
      return null
   }

   const sides = value.toLowerCase().split("::")
   if (sides.length > 2)
   {
      return null
   }

   const parseSide = (text: string): number[] => {
      if (text.length === 0)
      {
         return []
      }

      return text.split(":").map((field) => Number.parseInt(field || "0", 16))
   }

   const head = parseSide(sides[0] ?? "")
   const tail = parseSide(sides[1] ?? "")
   const zeroes = new Array(Math.max(0, 8 - head.length - tail.length)).fill(0)
   const expanded = sides.length === 1 ? head : head.concat(zeroes, tail)
   return expanded.length === 8 ? expanded : null
}

const AEGIS_PAIRING_HASH_KEYS = Uint32Array.of(
   0xF2784542, 0xB09D3E21, 0x89C222E5, 0xFC3BC28E,
   0x03FCE279, 0xCB6B2E9B, 0xB361DC58, 0x39132BD9,
   0xD0012E32, 0x689D2B7D, 0x5544B1B7, 0xC78B122B,
)

const AES_SBOX = Uint8Array.of(
   0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
   0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
   0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
   0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
   0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
   0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
   0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
   0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
   0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
   0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
   0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
   0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
   0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
   0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
   0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
   0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

function gxhash24(input: Buffer): bigint
{
   const partial = new Uint8Array(16)
   partial.set(input.subarray(0, 8))
   for (let index = 0; index < partial.length; index += 1)
   {
      partial[index] = (partial[index] + 8) & 0xff
   }

   const v0 = Uint8Array.from(input.subarray(8, 24))
   const key0 = loadAegisPairingHashKey(0)
   const key4 = loadAegisPairingHashKey(4)
   const key8 = loadAegisPairingHashKey(8)
   const seedVector = packRepeatedI64(AEGIS_PAIRING_HASH_SEED)

   let hash = aesEncryptLast(partial, aesEncrypt(aesEncrypt(v0, key0), key4))
   hash = aesEncrypt(hash, seedVector)
   hash = aesEncrypt(hash, key0)
   hash = aesEncrypt(hash, key4)
   hash = aesEncryptLast(hash, key8)
   return readBigUInt64LE(hash, 0)
}

function loadAegisPairingHashKey(offset: number): Uint8Array
{
   const key = Buffer.allocUnsafe(16)
   for (let index = 0; index < 4; index += 1)
   {
      key.writeUInt32LE(AEGIS_PAIRING_HASH_KEYS[offset + index]!, index * 4)
   }
   return key
}

function packRepeatedI64(value: bigint): Uint8Array
{
   const out = Buffer.allocUnsafe(16)
   out.writeBigInt64LE(value, 0)
   out.writeBigInt64LE(value, 8)
   return out
}

function aesEncrypt(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   return addRoundKey(mixColumns(shiftRows(subBytes(state))), roundKey)
}

function aesEncryptLast(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   return addRoundKey(shiftRows(subBytes(state)), roundKey)
}

function subBytes(state: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let index = 0; index < out.length; index += 1)
   {
      out[index] = AES_SBOX[out[index]!]!
   }
   return out
}

function shiftRows(state: Uint8Array): Uint8Array
{
   const out = new Uint8Array(16)
   for (let row = 0; row < 4; row += 1)
   {
      for (let column = 0; column < 4; column += 1)
      {
         const sourceColumn = (column + row) & 3
         out[row + (4 * column)] = state[row + (4 * sourceColumn)]!
      }
   }
   return out
}

function mixColumns(state: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let column = 0; column < 4; column += 1)
   {
      const offset = column * 4
      const s0 = out[offset + 0]!
      const s1 = out[offset + 1]!
      const s2 = out[offset + 2]!
      const s3 = out[offset + 3]!
      out[offset + 0] = gmul2(s0) ^ gmul3(s1) ^ s2 ^ s3
      out[offset + 1] = s0 ^ gmul2(s1) ^ gmul3(s2) ^ s3
      out[offset + 2] = s0 ^ s1 ^ gmul2(s2) ^ gmul3(s3)
      out[offset + 3] = gmul3(s0) ^ s1 ^ s2 ^ gmul2(s3)
   }
   return out
}

function addRoundKey(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let index = 0; index < out.length; index += 1)
   {
      out[index] ^= roundKey[index]!
   }
   return out
}

function gmul2(value: number): number
{
   return (value & 0x80) !== 0 ? (((value << 1) ^ 0x11b) & 0xff) : ((value << 1) & 0xff)
}

function gmul3(value: number): number
{
   return gmul2(value) ^ value
}

function readBigUInt64LE(bytes: Uint8Array, offset: number): bigint
{
   const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
   return view.getBigUint64(offset, true)
}
