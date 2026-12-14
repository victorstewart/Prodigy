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
   decodeStatefulMemberRetirementPayload,
   decodeSingleHolderNotice,
   parseMessageFrame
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

function encodeContainerParameters(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CONTAINER_PARAMETERS_MAGIC)
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0xa0 + index)))
   writer.u32(1536)
   writer.u32(4096)
   writer.u16(5)
   writer.i32(11)
   writer.i32(2)
   writer.i32(4)

   writer.u32(1)
   writer.u64(0x445566778899aabbn)
   writer.u16(24001)

   writer.u32(1)
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x10 + index)))
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x20 + index)))
   writer.u64(0x2233000000001001n)
   writer.u16(3210)

   writer.u32(1)
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x30 + index)))
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x40 + index)))
   writer.u64(0x3344000000002002n)

   writeIPPrefix(writer, Buffer.concat([Buffer.from([0xfd, 0x42]), Buffer.alloc(14)]), 64, true)
   writer.boolean(false)
   writer.u8(23)
   writer.u32(3)
   writer.u64(44n)
   writer.u64(55n)
   writer.u64(66n)
   writer.boolean(true)
   writer.raw(encodeCredentialBundleFields(bundle))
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

function encodeAdvertisementPairingPayload(): Buffer
{
   const writer = new Writer()
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x51 + index)))
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x61 + index)))
   writer.u64(0x5566000000003003n)
   writer.u16(0x5566)
   writer.boolean(true)
   return writer.finish()
}

function encodeSubscriptionPairingPayload(): Buffer
{
   const writer = new Writer()
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x71 + index)))
   writeU128(writer, Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x81 + index)))
   writer.u64(0x6677000000004004n)
   writer.u16(8123)
   writer.u16(0x6677)
   writer.boolean(true)
   return writer.finish()
}

function u128LE(value: bigint): Uint8Array
{
   const bytes = Buffer.alloc(16)
   bytes.writeBigUInt64LE(value & 0xffffffffffffffffn, 0)
   bytes.writeBigUInt64LE(value >> 64n, 8)
   return bytes
}

function encodeStatefulMemberRetirementPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.u64(7n)
   writer.u16(0x1234)
   writer.u64((0x1234n << 48n) | 9n)
   writeU128(writer, u128LE((0xaan << 64n) | 0x11n))
   writeU128(writer, u128LE((0xfd00n << 112n) | 0x22n))
   writer.u32(3)
   writeU128(writer, u128LE((0xbbn << 64n) | 0x33n))
   writeU128(writer, u128LE((0xfd00n << 112n) | 0x44n))
   return writer.finish()
}

// The single-holder notice: version 1, the member's own service number for the
// role (application 0x0102, slot 1, shard group 0), generation 7, holder.
const SINGLE_HOLDER_FIXTURE_SERVICE = (0x0102n << 48n) | (1n << 40n) | 1n

function encodeSingleHolderPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.u64(SINGLE_HOLDER_FIXTURE_SERVICE)
   writer.u64(7n)
   writer.boolean(true)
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
   const advertisementPairingPayload = encodeAdvertisementPairingPayload()
   const subscriptionPairingPayload = encodeSubscriptionPairingPayload()
   const datacenterUniqueTagPayload = Buffer.from([23])
   const statisticsPayload = encodeStatisticsPayload()
   const messagePayload = Buffer.from("hello-prodigy", "utf8")
   const statefulMemberRetirementPayload = encodeStatefulMemberRetirementPayload()
   const statefulMemberRetirement = decodeStatefulMemberRetirementPayload(statefulMemberRetirementPayload)
   const statefulMemberRetiredAckPayload = buildStatefulMemberRetiredAckPayload(statefulMemberRetirement)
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

   assert.equal(statefulMemberRetirementPayload.length, 87)
   assert.equal(statefulMemberRetiredAckPayload.length, 25)
   assert.equal(statefulMemberRetirement.sequence, 7n)
   assert.equal(statefulMemberRetirement.applicationId, 0x1234)
   assert.equal(statefulMemberRetirement.deploymentId, (0x1234n << 48n) | 9n)
   assert.equal(statefulMemberRetirement.shardGroup, 3)
   assert.equal(singleHolderPayload.length, 18)
   assert.deepEqual(decodeSingleHolderNotice(singleHolderPayload), {
      service: SINGLE_HOLDER_FIXTURE_SERVICE,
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

   entries.sort((left, right) => left.name.localeCompare(right.name))
   const manifest: FixtureManifest = {
      manifestVersion: VERSIONING.fixtureManifestVersion,
      wireSeries: VERSIONING.wireSeries,
      wireProtocolVersion: VERSIONING.wireProtocolVersion,
      fixtureCorpusVersion: VERSIONING.fixtureCorpusVersion,
      containerParametersMagic: VERSIONING.containerParametersMagic,
      credentialBundleMagic: VERSIONING.credentialBundleMagic,
      credentialDeltaMagic: VERSIONING.credentialDeltaMagic,
      policy: VERSIONING.policy,
      fixtures: entries
   }
   fs.writeFileSync(path.join(FIXTURE_DIR, "manifest.json"), `${JSON.stringify(manifest, null, 3)}\n`)
   console.log(`generated ${entries.length} fixtures in ${FIXTURE_DIR}`)
}

main()
