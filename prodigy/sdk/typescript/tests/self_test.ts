// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

import * as assert from "node:assert/strict"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

import * as sdk from "../neuron_hub.ts"

function fixtureBytes(name: string): Buffer
{
   return fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "fixtures", name))
}

function encodeCurrentDemoContainerParameters(): Buffer
{
   const parts: Buffer[] = []
   const pushU8 = (value: number): void => parts.push(Buffer.from([value]))
   const pushBool = (value: boolean): void => pushU8(value ? 1 : 0)
   const pushU16 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(2)
      bytes.writeUInt16LE(value, 0)
      parts.push(bytes)
   }
   const pushU32 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(4)
      bytes.writeUInt32LE(value, 0)
      parts.push(bytes)
   }
   const pushI32 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(4)
      bytes.writeInt32LE(value, 0)
      parts.push(bytes)
   }
   const pushU64 = (value: bigint): void => {
      const bytes = Buffer.allocUnsafe(8)
      bytes.writeBigUInt64LE(value, 0)
      parts.push(bytes)
   }

   parts.push(Buffer.from("PRDPAR01", "ascii"))
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => index)))
   pushU32(1024)
   pushU32(2048)
   pushU16(3)
   pushI32(9)
   pushI32(1)
   pushI32(3)
   pushU32(1)
   pushU64(0x1122334455667788n)
   pushU16(19111)
   pushU32(1)
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => 16 + index)))
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => 32 + index)))
   pushU64(0x1234000000000001n)
   pushU16(3210)
   pushU32(1)
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => 48 + index)))
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => 64 + index)))
   pushU64(0x5678000000000002n)
   parts.push(Buffer.concat([Buffer.from([0xfd]), Buffer.alloc(15)]))
   pushBool(true)
   pushU8(64)
   pushBool(false)
   pushU8(17)
   pushU32(2)
   pushU64(44n)
   pushU64(55n)
   pushBool(false)
   return Buffer.concat(parts)
}

function demoSubscriptionPairing(): sdk.SubscriptionPairing
{
   return {
      secret: new sdk.U128(Uint8Array.from([
         0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
         0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
      ])),
      address: new sdk.U128(Uint8Array.from([
         0xfd, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
      ])),
      service: 0x2233000000001001n,
      port: 3210,
      applicationId: 0x2233,
      activate: true,
   }
}

// Each decoded collection with its minimum encoded element size. A minimal
// element of every collection is that many zero bytes.
const limitParamsCollections: Array<[string, number]> = [
   ["advertises", 10],
   ["subscriptionPairings", 42],
   ["advertisementPairings", 40],
   ["flags", 8],
   ["tlsIdentities", 52],
   ["dnsSANs", 4],
   ["ipSANs", 17],
   ["tags", 4],
   ["apiCredentials", 48],
   ["metadata", 8],
   ["tlsResumptionSnapshots", 16],
   ["keyRing", 73],
]
const limitDeltaCollections: Array<[string, number]> = [
   ["updatedTLS", 52],
   ["removedTLSNames", 4],
   ["updatedAPI", 48],
   ["removedAPINames", 4],
   ["updatedResumptionSnapshots", 16],
   ["removedResumptionWormholeNames", 4],
]

function u32Bytes(value: number): Buffer
{
   const bytes = Buffer.alloc(4)
   bytes.writeUInt32LE(value, 0)
   return bytes
}

function limitCollection(parts: Buffer[], name: string, minBytes: number, target: string, count: number, elements: boolean): void
{
   if (name !== target)
   {
      parts.push(u32Bytes(0))
      return
   }
   parts.push(u32Bytes(count))
   if (elements)
   {
      parts.push(Buffer.alloc(count * minBytes))
   }
}

function encodeLimitContainerParameters(target: string, count: number, elements = true): Buffer
{
   const minimum = new Map(limitParamsCollections)
   const collection = (name: string): void => limitCollection(parts, name, minimum.get(name)!, target, count, elements)
   const parts: Buffer[] = [Buffer.from("PRDPAR01", "ascii"), Buffer.alloc(16)]
   const scalars = Buffer.alloc(22)
   scalars.writeUInt32LE(1, 0)
   scalars.writeUInt32LE(1, 4)
   scalars.writeUInt16LE(1, 8)
   scalars.writeInt32LE(3, 10)
   parts.push(scalars)
   collection("advertises")
   collection("subscriptionPairings")
   collection("advertisementPairings")
   parts.push(Buffer.alloc(18 + 2)) // private6 prefix, justCrashed, datacenter tag
   collection("flags")
   parts.push(Buffer.from([1])) // credential bundle present
   if (target === "tlsIdentities")
   {
      collection("tlsIdentities")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(4 + 8 + 8 + 8 + 12))
      collection("dnsSANs")
      collection("ipSANs")
      collection("tags")
   }
   if (target === "apiCredentials")
   {
      collection("apiCredentials")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(4 + 4 + 8 + 24 + 4))
      collection("metadata")
   }
   parts.push(Buffer.alloc(8)) // bundle generation
   if (target === "tlsResumptionSnapshots")
   {
      collection("tlsResumptionSnapshots")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(8 + 4))
      collection("keyRing")
   }
   return Buffer.concat(parts)
}

function encodeLimitCredentialDelta(target: string, count: number, elements = true): Buffer
{
   const minimum = new Map(limitDeltaCollections)
   const parts: Buffer[] = [Buffer.from("PRDDEL01", "ascii"), Buffer.alloc(8)]
   const collection = (name: string): void => limitCollection(parts, name, minimum.get(name)!, target, count, elements)
   collection("updatedTLS")
   collection("removedTLSNames")
   collection("updatedAPI")
   collection("removedAPINames")
   parts.push(Buffer.alloc(4)) // reason
   collection("updatedResumptionSnapshots")
   collection("removedResumptionWormholeNames")
   return Buffer.concat(parts)
}

function testCollectionLimits(): void
{
   const limit = sdk.MAX_WIRE_COLLECTION_ELEMENTS
   assert.equal(limit, 16 * 1024)
   const cases: Array<[string, (target: string, count: number, elements?: boolean) => Buffer, (data: Uint8Array) => unknown]> = [
      ...limitParamsCollections.map(([name]): [string, typeof encodeLimitContainerParameters, typeof sdk.decodeContainerParameters] =>
         [name, encodeLimitContainerParameters, sdk.decodeContainerParameters]),
      ...limitDeltaCollections.map(([name]): [string, typeof encodeLimitCredentialDelta, typeof sdk.decodeCredentialDelta] =>
         [name, encodeLimitCredentialDelta, sdk.decodeCredentialDelta]),
   ]
   for (const [name, encode, decode] of cases)
   {
      // Exactly at the limit with every element present still decodes.
      decode(encode(name, limit))
      // One past the limit is rejected even though every element is present.
      assert.throws(() => decode(encode(name, limit + 1)), sdk.ProtocolError, `${name} over limit`)
      // Counts the remaining bytes cannot encode are rejected up front.
      assert.throws(() => decode(encode(name, limit, false)), sdk.ProtocolError, `${name} past remaining bytes`)
      assert.throws(() => decode(encode(name, 0xffffffff, false)), sdk.ProtocolError, `${name} u32 max count`)
   }

   const flags = sdk.decodeContainerParameters(encodeLimitContainerParameters("flags", limit))
   assert.equal(flags.flags.length, limit)
   assert.equal(flags.credentialBundle?.tlsResumptionSnapshots[0]?.keyRing.length, 0)
}

function oversizedFrameHeader(): Buffer
{
   const header = Buffer.alloc(8)
   header.writeUInt32LE(sdk.MAX_MESSAGE_FRAME_BYTES + 16, 0)
   header.writeUInt16LE(sdk.ContainerTopic.Message, 4)
   header[7] = 8
   return header
}

function testFrameSizeLimit(parameters: sdk.ContainerParameters): void
{
   assert.equal(sdk.MAX_MESSAGE_FRAME_BYTES, 256 * 1024 * 1024)
   const header = oversizedFrameHeader()

   // The streaming decoder rejects the header instead of waiting to buffer 256 MiB.
   assert.throws(() => new sdk.FrameDecoder().feed(header), sdk.ProtocolError)
   const split = new sdk.FrameDecoder()
   assert.deepEqual(split.feed(header.subarray(0, 5)), [])
   assert.throws(() => split.feed(header.subarray(5)), sdk.ProtocolError)

   // Blocking reads reject the header before allocating the body.
   const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prodigy-sdk-frame-"))
   try
   {
      const headerPath = path.join(directory, "oversized")
      fs.writeFileSync(headerPath, header)
      const fd = fs.openSync(headerPath, "r")
      try
      {
         const hub = sdk.NeuronHub.borrowedTransport(new sdk.NeuronHubDispatch(), parameters, fd)
         assert.throws(() => hub.runOnce(), /invalid frame size/)
      }
      finally
      {
         fs.closeSync(fd)
      }
   }
   finally
   {
      fs.rmSync(directory, { recursive: true, force: true })
   }

   // Valid frames, including back-to-back frames in one chunk, still decode.
   const message = sdk.buildMessageFrame(sdk.ContainerTopic.Message, Buffer.from("hello", "ascii"))
   const frames = new sdk.FrameDecoder().feed(Buffer.concat([message, fixtureBytes("frame.ping.empty.bin"), message]))
   assert.deepEqual(frames.map((frame) => frame.topic), [sdk.ContainerTopic.Message, sdk.ContainerTopic.Ping, sdk.ContainerTopic.Message])
   assert.deepEqual(frames[0]?.payload, Buffer.from("hello", "ascii"))
}

function u128LE(value: bigint): Buffer
{
   const bytes = Buffer.alloc(16)
   bytes.writeBigUInt64LE(value & 0xffffffffffffffffn, 0)
   bytes.writeBigUInt64LE(value >> 64n, 8)
   return bytes
}

function testStatefulMemberRetired(parameters: sdk.ContainerParameters): void
{
   const payload = fixtureBytes("payload.stateful_member_retired.notice.bin")
   const noticeFrame = fixtureBytes("frame.stateful_member_retired.notice.bin")
   const ackPayload = fixtureBytes("payload.stateful_member_retired_ack.notice.bin")
   const ackFrame = fixtureBytes("frame.stateful_member_retired_ack.notice.bin")

   const retirement = sdk.decodeStatefulMemberRetirementPayload(payload)
   assert.equal(retirement.sequence, 7n)
   assert.equal(retirement.applicationId, 0x1234)
   assert.equal(retirement.deploymentId, (0x1234n << 48n) | 9n)
   assert.deepEqual(Buffer.from(retirement.containerUuid.bytes), u128LE((0xaan << 64n) | 0x11n))
   assert.deepEqual(Buffer.from(retirement.address.bytes), u128LE((0xfd00n << 112n) | 0x22n))
   assert.equal(retirement.shardGroup, 3)
   assert.deepEqual(Buffer.from(retirement.replacementContainerUuid.bytes), u128LE((0xbbn << 64n) | 0x33n))
   assert.deepEqual(Buffer.from(retirement.replacementAddress.bytes), u128LE((0xfd00n << 112n) | 0x44n))
   assert.deepEqual(sdk.buildStatefulMemberRetiredAckPayload(retirement), ackPayload)
   assert.deepEqual(sdk.buildStatefulMemberRetiredAckFrame(retirement), ackFrame)

   const parsedNotice = sdk.parseMessageFrame(noticeFrame)
   assert.equal(parsedNotice.topic, sdk.ContainerTopic.StatefulMemberRetired)
   assert.equal(sdk.ContainerTopic.StatefulMemberRetired, 37)
   assert.deepEqual(parsedNotice.payload, payload)

   // Topic 30 is Prodigy-internal and stays rejected; 37 parses.
   const topic30 = Buffer.from(sdk.buildMessageFrame(sdk.ContainerTopic.Ping))
   topic30.writeUInt16LE(30, 4)
   assert.throws(() => sdk.parseMessageFrame(topic30), sdk.ProtocolError)
   assert.throws(() => new sdk.FrameDecoder().feed(topic30), sdk.ProtocolError)

   // Rejections: wrong length, wrong version, deployment application mismatch,
   // zero sequence, zero container, replacement equal to retired, and a
   // replacement address without a replacement container.
   const mutated = (mutate: (bytes: Buffer) => void): Buffer => {
      const bytes = Buffer.from(payload)
      mutate(bytes)
      return bytes
   }
   const rejects: Buffer[] = [
      payload.subarray(0, payload.length - 1),
      Buffer.concat([payload, Buffer.from([0])]),
      mutated((bytes) => { bytes[0] = 2 }),
      mutated((bytes) => { bytes.writeUInt16LE(0x1235, 17) }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0n, 1) }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0xffffffffffffffffn, 1) }),
      mutated((bytes) => { bytes.fill(0, 19, 35) }),
      mutated((bytes) => { bytes.copy(bytes, 55, 19, 35) }),
      mutated((bytes) => { bytes.fill(0, 55, 71) }),
   ]
   for (const bad of rejects)
   {
      assert.throws(() => sdk.decodeStatefulMemberRetirementPayload(bad), sdk.ProtocolError)
   }
   // A retirement without a replacement is valid.
   const noReplacement = sdk.decodeStatefulMemberRetirementPayload(mutated((bytes) => { bytes.fill(0, 55, 87) }))
   assert.equal(noReplacement.replacementContainerUuid.bytes.every((byte) => byte === 0), true)
   assert.throws(() => sdk.buildStatefulMemberRetiredAckPayload({ ...retirement, sequence: 0n }), RangeError)
   assert.throws(() => sdk.buildStatefulMemberRetiredAckPayload({ ...retirement, containerUuid: new sdk.U128(new Uint8Array(16)) }), RangeError)

   class RetirementDispatch extends sdk.NeuronHubDispatch
   {
      applied: sdk.StatefulMemberRetirement[] = []
      private readonly acknowledge: boolean

      constructor(acknowledge: boolean)
      {
         super()
         this.acknowledge = acknowledge
      }

      override statefulMemberRetired(_hub: sdk.NeuronHub, value: sdk.StatefulMemberRetirement): boolean
      {
         this.applied.push(value)
         return this.acknowledge
      }
   }

   const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prodigy-sdk-retirement-"))
   try
   {
      const nullFD = fs.openSync("/dev/null", "r")
      try
      {
         // Returning true auto-emits the acknowledgement.
         const autoDispatch = new RetirementDispatch(true)
         const autoHub = sdk.NeuronHub.borrowedTransport(autoDispatch, parameters, nullFD)
         const autoOutbound = autoHub.handleFrame(parsedNotice)
         assert.equal(autoOutbound.length, 1)
         assert.deepEqual(sdk.buildMessageFrame(autoOutbound[0]!.topic, autoOutbound[0]!.payload), ackFrame)
         assert.deepEqual(autoDispatch.applied, [retirement])

         // Malformed notices are protocol errors before dispatch.
         assert.throws(() => autoHub.handleFrame({ topic: sdk.ContainerTopic.StatefulMemberRetired, payload: rejects[2]! }), sdk.ProtocolError)
         assert.equal(autoDispatch.applied.length, 1)
      }
      finally
      {
         fs.closeSync(nullFD)
      }

      // Returning false emits nothing; the explicit acknowledgement writes the ack frame.
      const ackPath = path.join(directory, "ack")
      const ackFD = fs.openSync(ackPath, "w")
      try
      {
         const manualDispatch = new RetirementDispatch(false)
         const manualHub = sdk.NeuronHub.borrowedTransport(manualDispatch, parameters, ackFD)
         assert.deepEqual(manualHub.handleFrame(parsedNotice), [])
         assert.deepEqual(manualDispatch.applied, [retirement])
         assert.deepEqual(new sdk.DefaultDispatch().statefulMemberRetired(manualHub, retirement), false)
         manualHub.acknowledgeStatefulMemberRetired(manualDispatch.applied[0]!)
      }
      finally
      {
         fs.closeSync(ackFD)
      }
      assert.deepEqual(fs.readFileSync(ackPath), ackFrame)
   }
   finally
   {
      fs.rmSync(directory, { recursive: true, force: true })
   }
}

const SINGLE_HOLDER_SERVICE = 0x0102010000000001n

function testSingleHolder(startup: sdk.ContainerParameters): void
{
   const payload = fixtureBytes("payload.single_holder.holder.bin")
   const frameBytes = fixtureBytes("frame.single_holder.holder.bin")
   assert.equal(payload.length, sdk.SINGLE_HOLDER_NOTICE_BYTES)
   assert.deepEqual(sdk.decodeSingleHolderNotice(payload), { service: SINGLE_HOLDER_SERVICE, generation: 7n, isHolder: true })
   assert.deepEqual(sdk.encodeSingleHolderNotice({ service: SINGLE_HOLDER_SERVICE, generation: 7n, isHolder: true }), payload)
   assert.deepEqual(sdk.buildMessageFrame(sdk.ContainerTopic.SingleHolder, payload), frameBytes)
   const frame = sdk.parseMessageFrame(frameBytes)
   assert.equal(frame.topic, sdk.ContainerTopic.SingleHolder)
   assert.equal(frame.topic, 38)
   assert.deepEqual(frame.payload, payload)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      events: Array<{ service: bigint, generation: bigint, isHolder: boolean }> = []

      override singleHolder(_hub: sdk.NeuronHub, service: bigint, generation: bigint, isHolder: boolean): void
      {
         this.events.push({ service, generation, isHolder })
      }
   }

   const parameters: sdk.ContainerParameters = {
      ...startup,
      advertises: [...startup.advertises, { service: SINGLE_HOLDER_SERVICE, port: 24002 }],
   }
   const clientsService = startup.advertises[0].service
   const dispatch = new Dispatch()
   const fd = fs.openSync("/dev/null", "r")
   const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, fd)
   assert.deepEqual(hub.singleHolderState(SINGLE_HOLDER_SERVICE), { known: false, generation: 0n, isHolder: false })

   assert.deepEqual(hub.handleFrame(frame), [])
   assert.deepEqual(dispatch.events, [{ service: SINGLE_HOLDER_SERVICE, generation: 7n, isHolder: true }])
   assert.deepEqual(hub.singleHolderState(SINGLE_HOLDER_SERVICE), { known: true, generation: 7n, isHolder: true })
   assert.deepEqual(hub.singleHolderState(clientsService), { known: false, generation: 0n, isHolder: false })

   const malformed = (mutate: (bytes: Buffer) => Buffer): Buffer => mutate(Buffer.from(payload))
   const rejected = [
      malformed((bytes) => bytes.subarray(0, 17)),
      malformed((bytes) => Buffer.concat([bytes, Buffer.from([0])])),
      malformed((bytes) => { bytes[0] = 2; return bytes }),
      malformed((bytes) => { bytes[17] = 2; return bytes }),
      malformed((bytes) => { bytes.fill(0, 9, 17); return bytes }),
      malformed((bytes) => { bytes.fill(0, 1, 9); return bytes }),
   ]
   for (const bad of rejected)
   {
      assert.throws(() => sdk.decodeSingleHolderNotice(bad), sdk.ProtocolError)
      assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: bad }), sdk.ProtocolError)
   }
   assert.equal(dispatch.events.length, 1)
   assert.deepEqual(hub.singleHolderState(SINGLE_HOLDER_SERVICE), { known: true, generation: 7n, isHolder: true })

   // Latest wins: the ex-holder learns it lost the role.
   const lost = Buffer.from(payload)
   lost.writeBigUInt64LE(8n, 9)
   lost[17] = 0
   hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: lost })
   assert.deepEqual(hub.singleHolderState(SINGLE_HOLDER_SERVICE), { known: true, generation: 8n, isHolder: false })

   // A service missing from the advertises table still delivers.
   const unknown = Buffer.from(payload)
   unknown.writeBigUInt64LE(SINGLE_HOLDER_SERVICE + 1n, 1)
   hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: unknown })
   assert.deepEqual(dispatch.events[2], { service: SINGLE_HOLDER_SERVICE + 1n, generation: 7n, isHolder: true })
   fs.closeSync(fd)
}

// Every frame the hub wrote to its transport (a temporary file).
function writtenFrames(path: string): sdk.MessageFrame[]
{
   const frames = new sdk.FrameDecoder().feed(fs.readFileSync(path))
   fs.truncateSync(path, 0)
   return frames
}

function resourceDeltaFrame(name: string): sdk.MessageFrame
{
   return { topic: sdk.ContainerTopic.ResourceDelta, payload: fixtureBytes(`payload.resource_delta.${name}.bin`) }
}

// Every resize and ready fixture, by file name.
const RESIZE_FIXTURES = [
   "payload.resource_delta.request_dedicated.bin",
   "payload.resource_delta.request_shared.bin",
   "payload.resource_delta.adopted.bin",
   "payload.resource_delta.rejected_unspecified.bin",
   "payload.resource_delta.rejected_relaunch_required.bin",
   "payload.resource_delta.rejected_below_allocated.bin",
   "payload.resource_delta.deferred.bin",
   "frame.resource_delta.request_dedicated.bin",
   "frame.resource_delta.adopted.bin",
   "frame.resource_delta.rejected_below_allocated.bin",
   "frame.resource_delta.deferred.bin",
   "payload.healthy.declared.bin",
   "payload.healthy.undeclared.bin",
   "frame.healthy.declared.bin",
   "frame.healthy.undeclared.bin"
]

function testResourceDelta(startup: sdk.ContainerParameters): void
{
   assert.equal(sdk.ContainerTopic.ResourceDelta, 8)
   assert.equal(sdk.ContainerTopic.Healthy, 6)
   // Topic 11 carried the retired resource delta ack and stays rejected.
   const topic11 = Buffer.from(sdk.buildMessageFrame(sdk.ContainerTopic.Ping))
   topic11.writeUInt16LE(11, 4)
   assert.throws(() => sdk.parseMessageFrame(topic11), sdk.ProtocolError)

   const request = sdk.decodeResourceDeltaPayload(fixtureBytes("payload.resource_delta.request_dedicated.bin"))
   assert.deepEqual(request, {
      phase: sdk.ResourceDeltaPhase.Request, deltaId: 41n, cpuMode: sdk.ResourceDeltaCPUMode.Dedicated,
      logicalCores: 6, cpuMillis: 6000, memoryMB: 2048, storageMB: 8192, lowCPU: 2, highCPU: 7,
      isDownscale: false, graceSeconds: 45, reasonCode: sdk.ResourceDeltaReasonCode.Unspecified, reason: ""
   })
   assert.equal(fixtureBytes("payload.resource_delta.request_dedicated.bin").length, 37)
   const shared = sdk.decodeResourceDeltaPayload(fixtureBytes("payload.resource_delta.request_shared.bin"))
   assert.deepEqual([shared.deltaId, shared.cpuMode, shared.logicalCores, shared.cpuMillis, shared.memoryMB, shared.storageMB, shared.lowCPU, shared.highCPU, shared.isDownscale, shared.graceSeconds],
      [42n, sdk.ResourceDeltaCPUMode.Shared, 2, 1500, 1024, 4096, 0, 0, true, 30])
   for (const name of ["request_dedicated", "request_shared", "adopted", "rejected_unspecified", "rejected_relaunch_required", "rejected_below_allocated", "deferred"])
   {
      const bytes = fixtureBytes(`payload.resource_delta.${name}.bin`)
      assert.deepEqual(sdk.encodeResourceDeltaPayload(sdk.decodeResourceDeltaPayload(bytes)), bytes, name)
   }
   for (const name of RESIZE_FIXTURES)
   {
      const bytes = fixtureBytes(name)
      if (name.startsWith("frame."))
      {
         const frame = sdk.parseMessageFrame(bytes)
         const payload = name.includes(".healthy.")
            ? sdk.encodeResizeAdoptionDeclaration(sdk.decodeResizeAdoptionDeclaration(frame.payload))
            : sdk.encodeResourceDeltaPayload(sdk.decodeResourceDeltaPayload(frame.payload))
         assert.deepEqual(sdk.buildMessageFrame(frame.topic, payload), bytes, name)
      }
   }
   assert.deepEqual(sdk.decodeResizeAdoptionDeclaration(fixtureBytes("payload.healthy.declared.bin")), { acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   assert.deepEqual(sdk.decodeResizeAdoptionDeclaration(fixtureBytes("payload.healthy.undeclared.bin")), { acknowledgesResize: false, adoptionTimeoutSeconds: 30 })

   // Malformed requests: old version, zero deltaId, a reason on a request, a
   // shared CPU range, an inverted dedicated range, trailing bytes.
   const requestBytes = fixtureBytes("payload.resource_delta.request_dedicated.bin")
   const mutated = (mutate: (bytes: Buffer) => void): Buffer => {
      const bytes = Buffer.from(requestBytes)
      mutate(bytes)
      return bytes
   }
   for (const bytes of [
      mutated((bytes) => { bytes[0] = 1 }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0n, 2) }),
      mutated((bytes) => { bytes[34] = 1 }),
      mutated((bytes) => { bytes[10] = 1 }),
      mutated((bytes) => { bytes.writeUInt16LE(9, 25) }),
      Buffer.concat([requestBytes, Buffer.from([0])]),
      requestBytes.subarray(0, 36)
   ])
   {
      assert.throws(() => sdk.decodeResourceDeltaPayload(bytes), sdk.ProtocolError)
   }
   assert.throws(() => sdk.encodeResourceDeltaPayload({ ...request, reason: "x".repeat(257), phase: sdk.ResourceDeltaPhase.Rejected }), RangeError)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      requests: sdk.ResourceDelta[] = []

      override resourceDelta(_hub: sdk.NeuronHub, delta: sdk.ResourceDelta): void
      {
         this.requests.push(delta)
      }
   }

   const transportPath = path.join(os.tmpdir(), `prodigy-sdk-resize-${process.pid}.bin`)
   const transport = fs.openSync(transportPath, "a+")
   try
   {
      // Declared: the handler answers; each answer goes out once and comes
      // back after every ready frame and on a repeated request.
      const dispatch = new Dispatch()
      const parameters = { ...startup }
      const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, transport)
      assert.throws(() => hub.declareResizeAdoption(0), RangeError)
      assert.throws(() => hub.declareResizeAdoption(601), RangeError)
      hub.declareResizeAdoption(45)
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") }])
      assert.throws(() => hub.adoptResourceDelta(41n, 6, 6000, 2048, 8192), RangeError)

      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_dedicated")), [])
      assert.deepEqual(dispatch.requests, [request])
      assert.equal(parameters.memoryMB, startup.memoryMB)
      assert.throws(() => hub.adoptResourceDelta(40n, 6, 6000, 2048, 8192), RangeError)
      const answers: Array<[string, () => void]> = [
         ["rejected_unspecified", () => hub.rejectResourceDelta(41n, "not now")],
         ["rejected_relaunch_required", () => hub.rejectResourceDelta(41n, "caches sized at start", sdk.ResourceDeltaReasonCode.RelaunchRequired)],
         ["rejected_below_allocated", () => hub.rejectResourceDelta(41n, "storage below allocated", sdk.ResourceDeltaReasonCode.BelowAllocated)],
         ["deferred", () => hub.deferResourceDelta(41n, "workers quiescing")],
         ["adopted", () => hub.adoptResourceDelta(41n, 5, 5000, 2048, 8192)]
      ]
      for (const [name, answer] of answers)
      {
         answer()
         assert.deepEqual(writtenFrames(transportPath), [resourceDeltaFrame(name)], name)
      }
      assert.deepEqual([parameters.logicalCores, parameters.memoryMB, parameters.storageMB, parameters.lowCPU, parameters.highCPU], [5, 2048, 8192, 2, 7])

      // A new connection: the ready frame, then the latest answer.
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [
         { topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") },
         resourceDeltaFrame("adopted")
      ])
      // The Neuron re-sends the pending request: same deltaId, same resize.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_dedicated")), [resourceDeltaFrame("adopted")])
      assert.equal(dispatch.requests.length, 1)
      // A reply-phase frame from the Neuron is ignored.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("deferred")), [])

      // A new deltaId replaces the pending one and clears the old answer.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_shared")), [])
      assert.equal(dispatch.requests.length, 2)
      assert.throws(() => hub.adoptResourceDelta(41n, 5, 5000, 2048, 8192), RangeError)
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") }])
      hub.adoptResourceDelta(42n, 2, 1500, 1024, 4096)
      const sharedAnswer = sdk.decodeResourceDeltaPayload(writtenFrames(transportPath)[0]!.payload)
      assert.deepEqual(sharedAnswer, { ...shared, phase: sdk.ResourceDeltaPhase.Adopted })
      assert.deepEqual([parameters.logicalCores, parameters.lowCPU, parameters.highCPU], [2, 2, 7])

      // Undeclared: the ready frame says so, the Neuron's step completes the
      // resize and the parameters follow the request.
      const undeclaredDispatch = new Dispatch()
      const undeclaredParameters = { ...startup }
      const undeclared = sdk.NeuronHub.borrowedTransport(undeclaredDispatch, undeclaredParameters, transport)
      undeclared.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.undeclared.bin") }])
      assert.deepEqual(undeclared.handleFrame(resourceDeltaFrame("request_dedicated")), [])
      assert.equal(undeclaredDispatch.requests.length, 1)
      assert.deepEqual([undeclaredParameters.logicalCores, undeclaredParameters.memoryMB, undeclaredParameters.storageMB, undeclaredParameters.lowCPU, undeclaredParameters.highCPU], [6, 2048, 8192, 2, 7])
   }
   finally
   {
      fs.closeSync(transport)
      fs.rmSync(transportPath, { force: true })
   }
}

async function main(): Promise<void>
{
   const bundle = sdk.decodeCredentialBundle(fixtureBytes("startup.credential_bundle.full.bin"))
   assert.equal(bundle.bundleGeneration, 101n)
   assert.equal(bundle.tlsIdentities[0]?.name, "demo-cert")
   assert.equal(bundle.apiCredentials[0]?.metadata.get("scope"), "demo")
   assert.equal(bundle.tlsResumptionSnapshots.length, 1)
   assert.equal(bundle.tlsResumptionSnapshots[0]?.generation, 103n)
   assert.equal(bundle.tlsResumptionSnapshots[0]?.wormholeName, "public-api-quic")
   assert.equal(bundle.tlsResumptionSnapshots[0]?.keyRing.length, 1)

   const delta = sdk.decodeCredentialDelta(fixtureBytes("startup.credential_delta.full.bin"))
   assert.equal(delta.bundleGeneration, 102n)
   assert.deepEqual(delta.removedTLSNames, ["legacy-cert"])
   assert.deepEqual(delta.removedAPINames, ["legacy-token"])
   assert.equal(delta.reason, "fixture-rotation")
   assert.equal(delta.updatedResumptionSnapshots.length, 1)
   assert.equal(delta.updatedResumptionSnapshots[0]?.generation, 104n)
   assert.deepEqual(delta.removedResumptionWormholeNames, ["legacy-public-api-quic"])

   const parameters = sdk.decodeContainerParameters(fixtureBytes("startup.container_parameters.full.bin"))
   assert.equal(parameters.memoryMB, 1536)
   assert.equal(parameters.advertises[0]?.port, 24001)
   assert.equal(parameters.subscriptionPairings[0]?.applicationId, 0x2233)
   assert.equal(parameters.advertisementPairings[0]?.applicationId, 0x3344)
   assert.equal(parameters.datacenterUniqueTag, 23)
   assert.equal(parameters.credentialBundle?.bundleGeneration, 101n)
   assert.equal(parameters.credentialBundle?.tlsResumptionSnapshots.length, 1)

   const currentParameters = sdk.decodeContainerParameters(encodeCurrentDemoContainerParameters())
   assert.equal(currentParameters.memoryMB, 1024)
   assert.equal(currentParameters.justCrashed, false)

   const frame = fixtureBytes("frame.resource_delta.request_dedicated.bin")
   assert.equal(frame.readUInt32LE(0), frame.length)
   assert.equal(frame.readUInt16LE(4), sdk.ContainerTopic.ResourceDelta)
   assert.equal(frame[7], 8)
   assert.equal(frame[6], frame.length - 8 - 37)

   const parsed = sdk.parseMessageFrame(frame)
   assert.equal(parsed.topic, sdk.ContainerTopic.ResourceDelta)
   assert.deepEqual(parsed.payload, fixtureBytes("payload.resource_delta.request_dedicated.bin"))

   assert.deepEqual(sdk.decodeMetricPairs(fixtureBytes("payload.statistics.demo.bin")), [
      { key: 1n, value: 2n },
      { key: 3n, value: 4n },
   ])
   assert.deepEqual(sdk.buildReadyFrame(), fixtureBytes("frame.healthy.undeclared.bin"))
   assert.deepEqual(sdk.buildReadyFrame({ acknowledgesResize: true, adoptionTimeoutSeconds: 45 }), fixtureBytes("frame.healthy.declared.bin"))
   const runtimeReady = sdk.parseMessageFrame(sdk.buildRuntimeReadyFrame())
   assert.equal(runtimeReady.topic, sdk.ContainerTopic.RuntimeReady)
   assert.equal(runtimeReady.payload.length, 0)
   assert.deepEqual(sdk.buildStatisticsFrame([{ key: 1n, value: 2n }, { key: 3n, value: 4n }]), fixtureBytes("frame.statistics.demo.bin"))
   assert.deepEqual(sdk.buildCredentialsRefreshAckFrame(), fixtureBytes("frame.credentials_refresh_ack.empty.bin"))
   const credentialAck = sdk.parseMessageFrame(sdk.buildCredentialsRefreshAckFrame(Buffer.from("PRDCAC01payload")))
   assert.equal(credentialAck.topic, sdk.ContainerTopic.CredentialsRefresh)
   assert.deepEqual(credentialAck.payload, Buffer.from("PRDCAC01payload"))

   const decoder = new sdk.FrameDecoder()
   const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
   assert.deepEqual(decoder.feed(ping.subarray(0, 5)), [])
   const decoded = decoder.feed(ping.subarray(5))
   assert.equal(decoded.length, 1)
   testCollectionLimits()
   testFrameSizeLimit(parameters)
   testStatefulMemberRetired(parameters)
   testSingleHolder(parameters)
   testResourceDelta(parameters)
   class Dispatch extends sdk.NeuronHubDispatch
   {
      wormholesPayloads: Buffer[] = []

      override wormholesRefresh(_hub: sdk.NeuronHub, payload: Buffer): void
      {
         this.wormholesPayloads.push(Buffer.from(payload))
      }
   }

   const dispatch = new Dispatch()
   const borrowedFD = fs.openSync("/dev/null", "r")
   const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, borrowedFD)
   hub.close()
   fs.fstatSync(borrowedFD)
   assert.deepEqual(hub.handleFrame(decoded[0]!), [{
      topic: sdk.ContainerTopic.Ping,
      payload: Buffer.alloc(0),
   }])
   assert.deepEqual(hub.handleFrame(runtimeReady), [])
   assert.deepEqual(hub.handleFrame({
      topic: sdk.ContainerTopic.WormholesRefresh,
      payload: Buffer.from("worm", "ascii"),
   }), [])
   assert.deepEqual(dispatch.wormholesPayloads, [Buffer.from("worm", "ascii")])
   fs.closeSync(borrowedFD)

   const session = sdk.AegisSession.fromSubscription(demoSubscriptionPairing())
   assert.equal(session.pairingHash(), fixtureBytes("aegis.hash.demo.bin").readBigUInt64LE(0))
   assert.deepEqual(session.buildTFOData(Buffer.from("mesh-aegis", "ascii")), fixtureBytes("aegis.tfo.demo.bin"))
   const deterministicFrame = session.encrypt(
      Buffer.from("frame-one", "ascii"),
      new sdk.U128(Uint8Array.from([
         0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
         0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
      ]))
   )
   assert.deepEqual(deterministicFrame, fixtureBytes("aegis.frame.demo.bin"))
   const decrypted = session.decrypt(deterministicFrame)
   assert.deepEqual(decrypted.plaintext, Buffer.from("frame-one", "ascii"))
   assert.equal(decrypted.header.encryptedDataSize, "frame-one".length + sdk.AEGIS_TAG_BYTES)

   const malformed = Buffer.from(deterministicFrame)
   malformed[0] = 0
   assert.throws(() => sdk.decodeAegisFrameHeader(malformed))

   const reactor = new sdk.Reactor<string>()
   reactor.once("probe-ready", Promise.resolve())
   assert.deepEqual(await reactor.next(), { app: "probe-ready" })

   reactor.sink().neuron(sdk.NeuronEvent.Shutdown)
   const iterator = reactor[Symbol.asyncIterator]()
   assert.deepEqual((await iterator.next()).value, { neuron: sdk.NeuronEvent.Shutdown })

   console.log("typescript prodigy-sdk tests passed")
}

await main()
