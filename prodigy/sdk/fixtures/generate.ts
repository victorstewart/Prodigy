import * as assert from "node:assert/strict"
import { createHash } from "node:crypto"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

import {
   buildMessageFrame,
   buildStatefulMemberRetiredAckPayload,
   ContainerTopic,
   decodeResizeAdoptionDeclaration,
   decodeResourceDeltaPayload,
   encodeResizeAdoptionDeclaration,
   encodeResourceDeltaPayload,
   ResourceDeltaCPUMode,
   ResourceDeltaPhase,
   ResourceDeltaReasonCode,
   type ResourceDelta,
   decodeContainerParameters,
   decodeCredentialBundle,
   decodeCredentialDelta,
   decodeMetricPairs,
   decodePairingPayload,
   decodeStatefulMemberRetirementPayload,
   decodeSingleHolderNotice,
   NO_SHARD_GROUP,
   parseMessageFrame,
   ServiceRole
} from "../typescript/neuron_hub.ts"

const FIXTURE_DIR = path.dirname(fileURLToPath(import.meta.url))
const VERSIONING_PATH = path.join(FIXTURE_DIR, "..", "versioning.json")

type FixtureKind = "startup" | "payload" | "frame" | "aegis"

interface VersioningPolicy
{
   wireSeries: string
   wireProtocolVersion: number
   fixtureManifestVersion: number
   fixtureCorpusVersion: number
   containerParametersMagic: string
   credentialBundleMagic: string
   credentialDeltaMagic: string
   policy: {
      breakingWireChangesRequireNewWireSeries: boolean
      nonBreakingWireByteChangesRequireWireProtocolVersionBump: boolean
      fixtureByteChangesRequireFixtureCorpusVersionBump: boolean
      manifestShapeChangesRequireFixtureManifestVersionBump: boolean
   }
}

interface TLSFixture
{
   name: string
   generation: bigint
   notBeforeMs: bigint
   notAfterMs: bigint
   certPEM: string
   keyPEM: string
   chainPEM: string
   dnsSANs: string[]
   ipSANs: Uint8Array[]
   tags: string[]
}

interface APIFixture
{
   name: string
   provider: string
   generation: bigint
   expiresAtMs: bigint
   activeFromMs: bigint
   sunsetAtMs: bigint
   material: string
   metadata: Array<[string, string]>
}

interface BundleFixture
{
   tlsIdentities: TLSFixture[]
   apiCredentials: APIFixture[]
   bundleGeneration: bigint
}

interface DeltaFixture
{
   bundleGeneration: bigint
   updatedTLS: TLSFixture[]
   removedTLSNames: string[]
   updatedAPI: APIFixture[]
   removedAPINames: string[]
   reason: string
}

interface FixtureEntry
{
   description: string
   file: string
   kind: FixtureKind
   name: string
   sha256: string
   size: number
   topic?: string
}

// The strict decoder each malformed fixture targets; every SDK maps these
// names onto its own decoder and must reject the bytes.
type MalformedDecoder = "pairingPayload" | "containerParameters" | "singleHolderNotice" | "statefulMemberRetiredNotice"

interface MalformedEntry
{
   decoder: MalformedDecoder
   file: string
   name: string
   reason: string
   sha256: string
   size: number
}

interface FixtureManifest
{
   manifestVersion: number
   wireSeries: string
   wireProtocolVersion: number
   fixtureCorpusVersion: number
   containerParametersMagic: string
   credentialBundleMagic: string
   credentialDeltaMagic: string
   policy: VersioningPolicy["policy"]
   fixtures: FixtureEntry[]
   malformed: MalformedEntry[]
}

const VERSIONING = JSON.parse(fs.readFileSync(VERSIONING_PATH, "utf8")) as VersioningPolicy
const CONTAINER_PARAMETERS_MAGIC = Buffer.from(VERSIONING.containerParametersMagic, "ascii")
const CREDENTIAL_BUNDLE_MAGIC = Buffer.from(VERSIONING.credentialBundleMagic, "ascii")
const CREDENTIAL_DELTA_MAGIC = Buffer.from(VERSIONING.credentialDeltaMagic, "ascii")

class Writer
{
   private readonly parts: Buffer[] = []

   raw(bytes: Uint8Array): void
   {
      this.parts.push(Buffer.from(bytes))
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

function writeU128(writer: Writer, bytes: Uint8Array): void
{
   assert.equal(bytes.length, 16)
   writer.raw(bytes)
}

function writeIPAddress(writer: Writer, address: Uint8Array, isIPv6: boolean): void
{
   assert.equal(address.length, 16)
   writer.raw(address)
   writer.boolean(isIPv6)
}

function writeIPPrefix(writer: Writer, address: Uint8Array, cidr: number, isIPv6: boolean): void
{
   writeIPAddress(writer, address, isIPv6)
   writer.u8(cidr)
}

function writeStringArray(writer: Writer, values: string[]): void
{
   writer.u32(values.length)
   for (const value of values)
   {
      writer.string(value)
   }
}

function writeIPAddressArray(writer: Writer, values: Uint8Array[]): void
{
   writer.u32(values.length)
   for (const value of values)
   {
      writeIPAddress(writer, value, true)
   }
}

function writeTLSIdentity(writer: Writer, identity: TLSFixture): void
{
   writer.string(identity.name)
   writer.u64(identity.generation)
   writer.i64(identity.notBeforeMs)
   writer.i64(identity.notAfterMs)
   writer.string(identity.certPEM)
   writer.string(identity.keyPEM)
   writer.string(identity.chainPEM)
   writeStringArray(writer, identity.dnsSANs)
   writeIPAddressArray(writer, identity.ipSANs)
   writeStringArray(writer, identity.tags)
}

function writeAPICredential(writer: Writer, credential: APIFixture): void
{
   writer.string(credential.name)
   writer.string(credential.provider)
   writer.u64(credential.generation)
   writer.i64(credential.expiresAtMs)
   writer.i64(credential.activeFromMs)
   writer.i64(credential.sunsetAtMs)
   writer.string(credential.material)
   writer.u32(credential.metadata.length)
   for (const [key, value] of credential.metadata)
   {
      writer.string(key)
      writer.string(value)
   }
}

function writeFixtureResumptionSnapshot(writer: Writer, generation: bigint): void
{
   writer.u64(generation)
   writer.string("public-api-quic")
   writer.u32(1)
   writer.u64(generation)
   writer.u8(0)
   writer.raw(Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x90 + index)))
   writer.raw(Uint8Array.from(Array.from({ length: 32 }, (_value, index) => 0xa0 + index)))
   writer.i64(1710003600000n)
   writer.i64(1710007200000n)
}

function encodeCredentialBundleFields(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.u32(bundle.tlsIdentities.length)
   for (const identity of bundle.tlsIdentities)
   {
      writeTLSIdentity(writer, identity)
   }

   writer.u32(bundle.apiCredentials.length)
   for (const credential of bundle.apiCredentials)
   {
      writeAPICredential(writer, credential)
   }

   writer.u64(bundle.bundleGeneration)
   writer.u32(1)
   writeFixtureResumptionSnapshot(writer, 103n)
   return writer.finish()
}

function encodeCredentialBundle(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CREDENTIAL_BUNDLE_MAGIC)
   writer.raw(encodeCredentialBundleFields(bundle))
   return writer.finish()
}

function encodeCredentialDelta(delta: DeltaFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CREDENTIAL_DELTA_MAGIC)
   writer.u64(delta.bundleGeneration)
   writer.u32(delta.updatedTLS.length)
   for (const identity of delta.updatedTLS)
   {
      writeTLSIdentity(writer, identity)
   }

   writeStringArray(writer, delta.removedTLSNames)
   writer.u32(delta.updatedAPI.length)
   for (const credential of delta.updatedAPI)
   {
      writeAPICredential(writer, credential)
   }

   writeStringArray(writer, delta.removedAPINames)
   writer.string(delta.reason)
   writer.u32(1)
   writeFixtureResumptionSnapshot(writer, 104n)
   writeStringArray(writer, ["legacy-public-api-quic"])
   return writer.finish()
}

function byteRange(first: number): Uint8Array
{
   return Uint8Array.from(Array.from({ length: 16 }, (_value, index) => first + index))
}

// The canonical pairing every SDK asserts: secret 0x00..0x0f, address
// 0x20..0x2f, the transitional pairing token, role clients, port 3210.
interface PairingFixture
{
   activate: boolean
   role: number
   serviceShardGroup: number
   peerShardGroup: number
   port: number
   peerApplicationName: string
}

const PAIRING_FIXTURE_SECRET = byteRange(0x00)
const PAIRING_FIXTURE_ADDRESS = byteRange(0x20)
const PAIRING_FIXTURE_TOKEN = 0x0003010000000003n

// The subscriber is paired with an Inventory member in shard group 2.
const SUBSCRIPTION_PAIRING_FIXTURE: PairingFixture = {
   activate: true,
   role: ServiceRole.Clients,
   serviceShardGroup: 2,
   peerShardGroup: 2,
   port: 3210,
   peerApplicationName: "Inventory"
}

// The advertiser (shard group 2) is paired with a stateless Gateway subscriber.
const ADVERTISEMENT_PAIRING_FIXTURE: PairingFixture = {
   activate: true,
   role: ServiceRole.Clients,
   serviceShardGroup: 2,
   peerShardGroup: NO_SHARD_GROUP,
   port: 3210,
   peerApplicationName: "Gateway"
}

// The pairing body from `role` onward (the startup form, activate implied 1).
function encodePairingTail(pairing: PairingFixture): Buffer
{
   const name = Buffer.from(pairing.peerApplicationName, "ascii")
   const writer = new Writer()
   writer.u8(pairing.role)
   writer.u8(0)
   writer.u32(pairing.serviceShardGroup)
   writer.u32(pairing.peerShardGroup)
   writer.u16(pairing.port)
   writeU128(writer, PAIRING_FIXTURE_SECRET)
   writeU128(writer, PAIRING_FIXTURE_ADDRESS)
   writer.u64(PAIRING_FIXTURE_TOKEN)
   writer.u8(name.length)
   writer.raw(name)
   return writer.finish()
}

// version u8 (1), activate u8, then the tail: 55 + n bytes.
function encodePairingPayload(pairing: PairingFixture): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.boolean(pairing.activate)
   writer.raw(encodePairingTail(pairing))
   return writer.finish()
}

function encodeContainerParameters(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CONTAINER_PARAMETERS_MAGIC)
   writeU128(writer, byteRange(0x80))
   writer.u32(512)
   writer.u32(1024)
   writer.u16(2)

   // isolated_child_cgroups: u8 count, then i32 fds
   writer.u8(1)
   writer.i32(7)
   // background_child_cgroup: i32, -1 when absent
   writer.i32(8)
   writer.i32(3)
   writer.i32(4)
   writer.i32(5)

   const applicationName = Buffer.from("Inventory", "ascii")
   writer.u8(applicationName.length)
   writer.raw(applicationName)
   writer.u8(0x16)
   writer.u32(2)
   writer.u32(4)

   // own_services: { role u8, shard_group u32, port u16 }
   writer.u32(2)
   writer.u8(ServiceRole.Clients)
   writer.u32(2)
   writer.u16(3210)
   writer.u8(ServiceRole.Siblings)
   writer.u32(2)
   writer.u16(3211)

   writer.u32(1)
   writer.raw(encodePairingTail(SUBSCRIPTION_PAIRING_FIXTURE))
   writer.u32(1)
   writer.raw(encodePairingTail(ADVERTISEMENT_PAIRING_FIXTURE))

   writeIPPrefix(writer, Buffer.concat([Buffer.from([0xfd, 0x42]), Buffer.alloc(14)]), 64, true)
   writer.boolean(false)
   writer.u8(23)
   writer.u32(3)
   writer.u64(44n)
   writer.u64(55n)
   writer.u64(66n)
   writer.boolean(true)
   writer.raw(encodeCredentialBundleFields(bundle))
   writer.u64(0x0005000000000009n)
   writer.u32(1)
   return writer.finish()
}

// The resize fixtures every SDK test shares. Each reply answers the dedicated
// request (deltaId 41) and echoes its CPU mode, CPU range, isDownscale and
// graceSeconds; rejected and deferred carry the request's target values.
const RESOURCE_DELTA_REQUEST_DEDICATED: ResourceDelta = {
   phase: ResourceDeltaPhase.Request,
   deltaId: 41n,
   cpuMode: ResourceDeltaCPUMode.Dedicated,
   logicalCores: 6,
   cpuMillis: 6000,
   memoryMB: 2048,
   storageMB: 8192,
   lowCPU: 2,
   highCPU: 7,
   isDownscale: false,
   graceSeconds: 45,
   reasonCode: ResourceDeltaReasonCode.Unspecified,
   reason: ""
}

const RESOURCE_DELTA_REQUEST_SHARED: ResourceDelta = {
   phase: ResourceDeltaPhase.Request,
   deltaId: 42n,
   cpuMode: ResourceDeltaCPUMode.Shared,
   logicalCores: 2,
   cpuMillis: 1500,
   memoryMB: 1024,
   storageMB: 4096,
   lowCPU: 0,
   highCPU: 0,
   isDownscale: true,
   graceSeconds: 30,
   reasonCode: ResourceDeltaReasonCode.Unspecified,
   reason: ""
}

const RESOURCE_DELTA_ADOPTED: ResourceDelta = {
   ...RESOURCE_DELTA_REQUEST_DEDICATED,
   phase: ResourceDeltaPhase.Adopted,
   logicalCores: 5,
   cpuMillis: 5000
}

function resourceDeltaAnswer(phase: ResourceDeltaPhase, reasonCode: ResourceDeltaReasonCode, reason: string): ResourceDelta
{
   return { ...RESOURCE_DELTA_REQUEST_DEDICATED, phase, reasonCode, reason }
}

const RESOURCE_DELTA_REJECTED_UNSPECIFIED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.Unspecified, "not now")
const RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.RelaunchRequired, "caches sized at start")
const RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.BelowAllocated, "storage below allocated")
const RESOURCE_DELTA_DEFERRED = resourceDeltaAnswer(ResourceDeltaPhase.Deferred, ResourceDeltaReasonCode.Unspecified, "workers quiescing")

// version u8 (2), sequence u64, container_uuid u128, address u128,
// shard_group u32, replacement_container_uuid u128, replacement_address u128.
function encodeStatefulMemberRetirementPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(2)
   writer.u64(9n)
   writeU128(writer, byteRange(0x40))
   writeU128(writer, byteRange(0x50))
   writer.u32(2)
   writeU128(writer, byteRange(0x60))
   writeU128(writer, byteRange(0x70))
   return writer.finish()
}

// version u8 (1), sequence u64, container_uuid u128: the notice's ack.
function encodeStatefulMemberRetiredAckPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.u64(9n)
   writeU128(writer, byteRange(0x40))
   return writer.finish()
}

// The single-holder notice: version 2, role clients, holder, reserved 0,
// shard group 2, generation 7.
function encodeSingleHolderPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(2)
   writer.u8(ServiceRole.Clients)
   writer.boolean(true)
   writer.u8(0)
   writer.u32(2)
   writer.u64(7n)
   return writer.finish()
}

function encodeStatisticsPayload(): Buffer
{
   const writer = new Writer()
   writer.u64(1n)
   writer.u64(2n)
   writer.u64(3n)
   writer.u64(4n)
   return writer.finish()
}

function fixtureTLSIdentity(): TLSFixture
{
   return {
      name: "demo-cert",
      generation: 11n,
      notBeforeMs: 1710000000000n,
      notAfterMs: 1810000000000n,
      certPEM: "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
      keyPEM: "-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n",
      chainPEM: "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n",
      dnsSANs: ["demo.internal", "demo.prodigy.invalid"],
      ipSANs: [Buffer.concat([Buffer.from([0x20, 0x01, 0x0d, 0xb8, 0, 1]), Buffer.alloc(10)])],
      tags: ["default", "fixture"]
   }
}

function fixtureAPICredential(): APIFixture
{
   return {
      name: "demo-token",
      provider: "fixture-provider",
      generation: 22n,
      expiresAtMs: 1910000000000n,
      activeFromMs: 1710000000000n,
      sunsetAtMs: 1920000000000n,
      material: "token-material-123",
      metadata: [
         ["scope", "demo"],
         ["region", "ord"]
      ]
   }
}

function buildBundleFixture(): BundleFixture
{
   return {
      tlsIdentities: [fixtureTLSIdentity()],
      apiCredentials: [fixtureAPICredential()],
      bundleGeneration: 101n
   }
}

function buildDeltaFixture(): DeltaFixture
{
   return {
      bundleGeneration: 102n,
      updatedTLS: [{
         ...fixtureTLSIdentity(),
         generation: 12n,
         tags: ["rotated", "fixture"]
      }],
      removedTLSNames: ["legacy-cert"],
      updatedAPI: [{
         ...fixtureAPICredential(),
         generation: 23n,
         material: "token-material-456"
      }],
      removedAPINames: ["legacy-token"],
      reason: "fixture-rotation"
   }
}

function sha256(bytes: Uint8Array): string
{
   return createHash("sha256").update(bytes).digest("hex")
}

function writeFixture(
   entries: FixtureEntry[],
   name: string,
   kind: FixtureKind,
   description: string,
   bytes: Buffer,
   topic?: string): void
{
   const file = `${name}.bin`
   fs.writeFileSync(path.join(FIXTURE_DIR, file), bytes)
   entries.push({
      description,
      file,
      kind,
      name,
      sha256: sha256(bytes),
      size: bytes.length,
      ...(topic ? { topic } : {})
   })
}

const MALFORMED_DIR = path.join(FIXTURE_DIR, "malformed")

function withByte(bytes: Buffer, offset: number, value: number): Buffer
{
   const copy = Buffer.from(bytes)
   assert.ok(offset < copy.length)
   copy[offset] = value
   return copy
}

// Each defect derives from one valid fixture and breaks exactly one rule of
// the strict decoders in WIRE.md, so every SDK must reject every file.
function writeMalformedFixtures(
   entries: MalformedEntry[],
   subscriptionPairingPayload: Buffer,
   containerParametersBytes: Buffer,
   singleHolderPayload: Buffer,
   statefulMemberRetirementPayload: Buffer): void
{
   const startupTailOffset = containerParametersBytes.indexOf(encodePairingTail(SUBSCRIPTION_PAIRING_FIXTURE))
   assert.ok(startupTailOffset > 0)
   // Keep the complete startup tail, so a count of 65 cannot fail on truncation.
   const countOffset = 8 + 16 + 4 + 4 + 2
   const withChildren = (isolated: number[], background = 8, neuronFD = 3): Buffer => {
      const writer = new Writer()
      writer.raw(containerParametersBytes.subarray(0, countOffset))
      writer.u8(isolated.length)
      for (const fd of isolated) writer.i32(fd)
      writer.i32(background)
      writer.i32(neuronFD)
      // Replace the original count, single isolated FD, background FD and neuron FD.
      writer.raw(containerParametersBytes.subarray(countOffset + 1 + 3 * 4))
      return writer.finish()
   }
   assert.deepEqual(withChildren([7]), containerParametersBytes)
   const atLimit = Array.from({ length: 64 }, (_, index) => index + 3)
   assert.deepEqual(decodeContainerParameters(withChildren(atLimit, 68, 69)).isolatedChildCgroups, atLimit)
   const renamed = (peerApplicationName: string): Buffer =>
      encodePairingPayload({ ...SUBSCRIPTION_PAIRING_FIXTURE, peerApplicationName })
   const defects: Array<[string, MalformedDecoder, string, Buffer]> = [
      ["pairing.version_2", "pairingPayload", "version is 2, not 1", withByte(subscriptionPairingPayload, 0, 2)],
      ["pairing.activate_2", "pairingPayload", "activate is 2, not 0 or 1", withByte(subscriptionPairingPayload, 1, 2)],
      ["pairing.role_0", "pairingPayload", "role is 0, below clients", withByte(subscriptionPairingPayload, 2, 0)],
      ["pairing.role_6", "pairingPayload", "role is 6, above sharding", withByte(subscriptionPairingPayload, 2, 6)],
      ["pairing.reserved_1", "pairingPayload", "reserved byte is 1, not 0", withByte(subscriptionPairingPayload, 3, 1)],
      ["pairing.name_length_0", "pairingPayload", "peer name is empty (55 bytes)", renamed("")],
      ["pairing.name_length_97", "pairingPayload", "peer name is 97 bytes, above 96", renamed("A".repeat(97))],
      ["pairing.name_byte_invalid", "pairingPayload", "peer name byte '@' is outside [A-Za-z0-9_.-]", renamed("Invent@ry")],
      ["pairing.name_digit_first", "pairingPayload", "peer name 9lives starts with a digit", renamed("9lives")],
      ["pairing.truncated", "pairingPayload", "one byte short of 55 + n", subscriptionPairingPayload.subarray(0, subscriptionPairingPayload.length - 1)],
      ["pairing.trailing_byte", "pairingPayload", "one byte follows the name", Buffer.concat([subscriptionPairingPayload, Buffer.from([0])])],
      ["startup.magic_prdpar01", "containerParameters", "retired PRDPAR01 magic", Buffer.concat([Buffer.from("PRDPAR01", "ascii"), containerParametersBytes.subarray(8)])],
      ["startup.isolated_child_cgroups_65", "containerParameters", "65 complete isolated child descriptors exceed the limit of 64", withChildren([...atLimit, 67], 68, 69)],
      ["startup.isolated_child_cgroup_2", "containerParameters", "isolated child descriptor is below 3", withChildren([2])],
      ["startup.isolated_child_cgroup_minus_1", "containerParameters", "isolated child descriptor cannot use the background sentinel", withChildren([-1])],
      ["startup.background_child_cgroup_minus_2", "containerParameters", "background child descriptor is below -1", withChildren([7], -2)],
      ["startup.background_child_cgroup_2", "containerParameters", "background_child_cgroup is 2, neither -1 nor at least 3", withChildren([7], 2)],
      ["startup.pairing_role_6", "containerParameters", "subscription pairing tail role is 6", withByte(containerParametersBytes, startupTailOffset, 6)],
      ["startup.truncated", "containerParameters", "one byte short of task_attempt_number", containerParametersBytes.subarray(0, containerParametersBytes.length - 1)],
      ["startup.trailing_byte", "containerParameters", "one byte follows task_attempt_number", Buffer.concat([containerParametersBytes, Buffer.from([0])])],
      ["single_holder.version_1", "singleHolderNotice", "version is 1, not 2", withByte(singleHolderPayload, 0, 1)],
      ["single_holder.length_15", "singleHolderNotice", "15 bytes, not 16", singleHolderPayload.subarray(0, 15)],
      ["stateful_member_retired.length_76", "statefulMemberRetiredNotice", "76 bytes, not 77", statefulMemberRetirementPayload.subarray(0, 76)]
   ]

   fs.rmSync(MALFORMED_DIR, { recursive: true, force: true })
   fs.mkdirSync(MALFORMED_DIR)
   for (const [name, decoder, reason, bytes] of defects)
   {
      const file = `malformed/${name}.bin`
      fs.writeFileSync(path.join(FIXTURE_DIR, file), bytes)
      entries.push({ decoder, file, name, reason, sha256: sha256(bytes), size: bytes.length })
   }
}

function decodeMalformed(decoder: MalformedDecoder, bytes: Buffer): unknown
{
   switch (decoder)
   {
      case "pairingPayload": return decodePairingPayload(bytes)
      case "containerParameters": return decodeContainerParameters(bytes)
      case "singleHolderNotice": return decodeSingleHolderNotice(bytes)
      case "statefulMemberRetiredNotice": return decodeStatefulMemberRetirementPayload(bytes)
   }
}

function main(): void
{
   const entries: FixtureEntry[] = []
   const bundle = buildBundleFixture()
   const delta = buildDeltaFixture()
   const credentialBundleBytes = encodeCredentialBundle(bundle)
   const credentialDeltaBytes = encodeCredentialDelta(delta)
   const containerParametersBytes = encodeContainerParameters(bundle)
   const resourceDeltaPayloads = [
      { name: "request_dedicated", delta: RESOURCE_DELTA_REQUEST_DEDICATED, description: "Dedicated-CPU resize request with its CPU range" },
      { name: "request_shared", delta: RESOURCE_DELTA_REQUEST_SHARED, description: "Shared-CPU downscale request" },
      { name: "adopted", delta: RESOURCE_DELTA_ADOPTED, description: "Partial adoption of the dedicated request" },
      { name: "rejected_unspecified", delta: RESOURCE_DELTA_REJECTED_UNSPECIFIED, description: "Rejection of the dedicated request without a reason code" },
      { name: "rejected_relaunch_required", delta: RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED, description: "Rejection of the dedicated request: relaunch required" },
      { name: "rejected_below_allocated", delta: RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED, description: "Rejection of the dedicated request: below allocated" },
      { name: "deferred", delta: RESOURCE_DELTA_DEFERRED, description: "Deferral of the dedicated request" }
   ].map((entry) => ({ ...entry, bytes: encodeResourceDeltaPayload(entry.delta) }))
   const resourceDeltaPayload = (name: string): Buffer => resourceDeltaPayloads.find((entry) => entry.name === name)!.bytes
   const declaredPayload = encodeResizeAdoptionDeclaration({ acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   const undeclaredPayload = encodeResizeAdoptionDeclaration({ acknowledgesResize: false, adoptionTimeoutSeconds: 30 })
   const advertisementPairingPayload = encodePairingPayload(ADVERTISEMENT_PAIRING_FIXTURE)
   const subscriptionPairingPayload = encodePairingPayload(SUBSCRIPTION_PAIRING_FIXTURE)
   const datacenterUniqueTagPayload = Buffer.from([23])
   const statisticsPayload = encodeStatisticsPayload()
   const messagePayload = Buffer.from("hello-prodigy", "utf8")
   const statefulMemberRetirementPayload = encodeStatefulMemberRetirementPayload()
   const statefulMemberRetirement = decodeStatefulMemberRetirementPayload(statefulMemberRetirementPayload)
   const statefulMemberRetiredAckPayload = encodeStatefulMemberRetiredAckPayload()
   const singleHolderPayload = encodeSingleHolderPayload()

   const frames = [
      {
         bytes: buildMessageFrame(ContainerTopic.Ping),
         description: "Empty ping frame",
         kind: "frame" as const,
         name: "frame.ping.empty",
         topic: "ping"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Stop),
         description: "Empty stop frame",
         kind: "frame" as const,
         name: "frame.stop.empty",
         topic: "stop"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Healthy, declaredPayload),
         description: "Ready frame declaring resize adoption with a 45 s timeout",
         kind: "frame" as const,
         name: "frame.healthy.declared",
         topic: "healthy"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Healthy, undeclaredPayload),
         description: "Ready frame declaring no resize adoption",
         kind: "frame" as const,
         name: "frame.healthy.undeclared",
         topic: "healthy"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Message, messagePayload),
         description: "Opaque message frame",
         kind: "frame" as const,
         name: "frame.message.demo",
         topic: "message"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("request_dedicated")),
         description: "Dedicated-CPU resize request frame",
         kind: "frame" as const,
         name: "frame.resource_delta.request_dedicated",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("adopted")),
         description: "Adopted resize answer frame",
         kind: "frame" as const,
         name: "frame.resource_delta.adopted",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("rejected_below_allocated")),
         description: "Rejected resize answer frame: below allocated",
         kind: "frame" as const,
         name: "frame.resource_delta.rejected_below_allocated",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("deferred")),
         description: "Deferred resize answer frame",
         kind: "frame" as const,
         name: "frame.resource_delta.deferred",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.AdvertisementPairing, advertisementPairingPayload),
         description: "Advertisement pairing frame",
         kind: "frame" as const,
         name: "frame.advertisement_pairing.activate",
         topic: "advertisementPairing"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.SubscriptionPairing, subscriptionPairingPayload),
         description: "Subscription pairing frame",
         kind: "frame" as const,
         name: "frame.subscription_pairing.activate",
         topic: "subscriptionPairing"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.DatacenterUniqueTag, datacenterUniqueTagPayload),
         description: "Datacenter unique tag frame",
         kind: "frame" as const,
         name: "frame.datacenter_unique_tag.23",
         topic: "datacenterUniqueTag"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Statistics, statisticsPayload),
         description: "Statistics frame",
         kind: "frame" as const,
         name: "frame.statistics.demo",
         topic: "statistics"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CredentialsRefresh, credentialDeltaBytes),
         description: "Credential refresh frame with full delta payload",
         kind: "frame" as const,
         name: "frame.credentials_refresh.full",
         topic: "credentialsRefresh"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CredentialsRefresh),
         description: "Empty credentials refresh ack frame",
         kind: "frame" as const,
         name: "frame.credentials_refresh_ack.empty",
         topic: "credentialsRefresh"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.StatefulMemberRetired, statefulMemberRetirementPayload),
         description: "Stateful member retirement notice frame with a replacement",
         kind: "frame" as const,
         name: "frame.stateful_member_retired.notice",
         topic: "statefulMemberRetired"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.StatefulMemberRetired, statefulMemberRetiredAckPayload),
         description: "Stateful member retirement ack frame for the notice fixture",
         kind: "frame" as const,
         name: "frame.stateful_member_retired_ack.notice",
         topic: "statefulMemberRetired"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.SingleHolder, singleHolderPayload),
         description: "Single-holder notice frame: this member holds the role",
         kind: "frame" as const,
         name: "frame.single_holder.holder",
         topic: "singleHolder"
      }
   ]

   writeFixture(entries, "startup.container_parameters.full", "startup", "ContainerParameters fixture with embedded credential bundle", containerParametersBytes)
   writeFixture(entries, "startup.credential_bundle.full", "startup", "Standalone CredentialBundle fixture", credentialBundleBytes)
   writeFixture(entries, "startup.credential_delta.full", "startup", "Standalone CredentialDelta fixture", credentialDeltaBytes)
   for (const entry of resourceDeltaPayloads)
   {
      writeFixture(entries, `payload.resource_delta.${entry.name}`, "payload", entry.description, entry.bytes, "resourceDelta")
   }
   writeFixture(entries, "payload.healthy.declared", "payload", "Resize adoption declaration: acknowledges, 45 s timeout", declaredPayload, "healthy")
   writeFixture(entries, "payload.healthy.undeclared", "payload", "Resize adoption declaration: does not acknowledge", undeclaredPayload, "healthy")
   writeFixture(entries, "payload.advertisement_pairing.activate", "payload", "Packed advertisement pairing payload", advertisementPairingPayload, "advertisementPairing")
   writeFixture(entries, "payload.subscription_pairing.activate", "payload", "Packed subscription pairing payload", subscriptionPairingPayload, "subscriptionPairing")
   writeFixture(entries, "payload.datacenter_unique_tag.23", "payload", "Single-byte datacenter tag payload", datacenterUniqueTagPayload, "datacenterUniqueTag")
   writeFixture(entries, "payload.statistics.demo", "payload", "Packed metric pairs payload", statisticsPayload, "statistics")
   writeFixture(entries, "payload.stateful_member_retired.notice", "payload", "Packed stateful member retirement notice payload", statefulMemberRetirementPayload, "statefulMemberRetired")
   writeFixture(entries, "payload.stateful_member_retired_ack.notice", "payload", "Packed stateful member retirement ack payload for the notice fixture", statefulMemberRetiredAckPayload, "statefulMemberRetired")
   writeFixture(entries, "payload.single_holder.holder", "payload", "Packed single-holder notice payload: this member holds the role", singleHolderPayload, "singleHolder")
   writeFixture(entries, "payload.credentials_refresh.full", "payload", "Credential refresh payload using CredentialDelta bytes", credentialDeltaBytes, "credentialsRefresh")

   for (const frame of frames)
   {
      writeFixture(entries, frame.name, frame.kind, frame.description, frame.bytes, frame.topic)
   }

   const decodedBundle = decodeCredentialBundle(credentialBundleBytes)
   assert.equal(decodedBundle.tlsIdentities[0]?.name, "demo-cert")
   assert.equal(decodedBundle.apiCredentials[0]?.metadata.get("scope"), "demo")
   assert.equal(decodedBundle.tlsResumptionSnapshots[0]?.wormholeName, "public-api-quic")

   const decodedDelta = decodeCredentialDelta(credentialDeltaBytes)
   assert.equal(decodedDelta.reason, "fixture-rotation")
   assert.deepEqual(decodedDelta.removedTLSNames, ["legacy-cert"])
   assert.equal(decodedDelta.updatedResumptionSnapshots[0]?.generation, 104n)
   assert.deepEqual(decodedDelta.removedResumptionWormholeNames, ["legacy-public-api-quic"])

   const decodedParameters = decodeContainerParameters(containerParametersBytes)
   assert.deepEqual(decodedParameters.isolatedChildCgroups, [7])
   assert.equal(decodedParameters.backgroundChildCgroup, 8)
   assert.equal(decodedParameters.neuronFD, 3)
   assert.equal(decodedParameters.applicationName, "Inventory")
   assert.equal(decodedParameters.ownRoles, 0x16)
   assert.equal(decodedParameters.shardGroup, 2)
   assert.equal(decodedParameters.shardGroups, 4)
   assert.deepEqual(decodedParameters.ownServices, [
      { role: ServiceRole.Clients, shardGroup: 2, port: 3210 },
      { role: ServiceRole.Siblings, shardGroup: 2, port: 3211 }
   ])
   assert.equal(decodedParameters.subscriptionPairings[0]?.peerApplicationName, "Inventory")
   assert.equal(decodedParameters.advertisementPairings[0]?.peerShardGroup, NO_SHARD_GROUP)
   assert.equal(decodedParameters.taskAttemptNumber, 1)
   assert.equal(decodedParameters.datacenterUniqueTag, 23)
   assert.equal(decodedParameters.flags.length, 3)
   assert.equal(decodedParameters.credentialBundle?.bundleGeneration, 101n)
   assert.equal(decodedParameters.credentialBundle?.tlsResumptionSnapshots[0]?.keyRing.length, 1)

   const parsedStatistics = decodeMetricPairs(statisticsPayload)
   assert.deepEqual(parsedStatistics, [
      { key: 1n, value: 2n },
      { key: 3n, value: 4n }
   ])

   for (const entry of resourceDeltaPayloads)
   {
      const reasoned = entry.delta.phase === ResourceDeltaPhase.Rejected || entry.delta.phase === ResourceDeltaPhase.Deferred
      assert.equal(entry.bytes.length, 37 + (reasoned ? Buffer.byteLength(entry.delta.reason, "utf8") : 0))
      assert.deepEqual(decodeResourceDeltaPayload(entry.bytes), entry.delta)
   }
   assert.deepEqual(Array.from(declaredPayload), [1, 1, 45, 0])
   assert.deepEqual(Array.from(undeclaredPayload), [1, 0, 30, 0])
   assert.deepEqual(decodeResizeAdoptionDeclaration(declaredPayload), { acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   assert.deepEqual(decodeResizeAdoptionDeclaration(undeclaredPayload), { acknowledgesResize: false, adoptionTimeoutSeconds: 30 })

   assert.equal(subscriptionPairingPayload.length, 64)
   assert.equal(advertisementPairingPayload.length, 62)
   for (const [payload, fixture] of [
      [subscriptionPairingPayload, SUBSCRIPTION_PAIRING_FIXTURE],
      [advertisementPairingPayload, ADVERTISEMENT_PAIRING_FIXTURE]
   ] as const)
   {
      const pairing = decodePairingPayload(payload)
      assert.equal(pairing.activate, fixture.activate)
      assert.equal(pairing.role, fixture.role)
      assert.equal(pairing.serviceShardGroup, fixture.serviceShardGroup)
      assert.equal(pairing.peerShardGroup, fixture.peerShardGroup)
      assert.equal(pairing.port, fixture.port)
      assert.deepEqual(pairing.secret.bytes, PAIRING_FIXTURE_SECRET)
      assert.deepEqual(pairing.address.bytes, PAIRING_FIXTURE_ADDRESS)
      assert.equal(pairing.pairingToken, PAIRING_FIXTURE_TOKEN)
      assert.equal(pairing.peerApplicationName, fixture.peerApplicationName)
   }
   assert.deepEqual(decodedParameters.subscriptionPairings[0], decodePairingPayload(subscriptionPairingPayload))
   assert.deepEqual(decodedParameters.advertisementPairings[0], decodePairingPayload(advertisementPairingPayload))

   assert.equal(statefulMemberRetirementPayload.length, 77)
   assert.equal(statefulMemberRetiredAckPayload.length, 25)
   assert.equal(statefulMemberRetirement.sequence, 9n)
   assert.equal(statefulMemberRetirement.shardGroup, 2)
   assert.deepEqual(buildStatefulMemberRetiredAckPayload(statefulMemberRetirement), statefulMemberRetiredAckPayload)
   assert.equal(singleHolderPayload.length, 16)
   assert.deepEqual(decodeSingleHolderNotice(singleHolderPayload), {
      role: ServiceRole.Clients,
      shardGroup: 2,
      generation: 7n,
      isHolder: true
   })

   for (const frame of frames)
   {
      const parsed = parseMessageFrame(frame.bytes)
      assert.equal(parsed.topic, frame.bytes.readUInt16LE(4))
      if (frame.name === "frame.statistics.demo")
      {
         assert.deepEqual(decodeMetricPairs(parsed.payload), parsedStatistics)
      }
   }

   const malformed: MalformedEntry[] = []
   writeMalformedFixtures(malformed, subscriptionPairingPayload, containerParametersBytes, singleHolderPayload, statefulMemberRetirementPayload)
   for (const entry of malformed)
   {
      const bytes = fs.readFileSync(path.join(FIXTURE_DIR, entry.file))
      assert.throws(() => decodeMalformed(entry.decoder, bytes), `${entry.name} must be rejected`)
   }

   entries.sort((left, right) => left.name.localeCompare(right.name))
   malformed.sort((left, right) => left.name.localeCompare(right.name))
   const manifest: FixtureManifest = {
      manifestVersion: VERSIONING.fixtureManifestVersion,
      wireSeries: VERSIONING.wireSeries,
      wireProtocolVersion: VERSIONING.wireProtocolVersion,
      fixtureCorpusVersion: VERSIONING.fixtureCorpusVersion,
      containerParametersMagic: VERSIONING.containerParametersMagic,
      credentialBundleMagic: VERSIONING.credentialBundleMagic,
      credentialDeltaMagic: VERSIONING.credentialDeltaMagic,
      policy: VERSIONING.policy,
      fixtures: entries,
      malformed
   }
   fs.writeFileSync(path.join(FIXTURE_DIR, "manifest.json"), `${JSON.stringify(manifest, null, 3)}\n`)
   console.log(`generated ${entries.length} fixtures and ${malformed.length} malformed fixtures in ${FIXTURE_DIR}`)
}

main()
