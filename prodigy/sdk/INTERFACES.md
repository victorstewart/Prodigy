# Prodigy Interfaces

Canonical SDK contract and implementer guide for writing Prodigy runtimes in any language.

## Status

- Document version: `4`
- Wire series: `WIRE_V2`
- [Wire protocol version](./versioning.json) (`wireProtocolVersion`)

Latest writer and launcher references:

- [`../wire.h`](../wire.h): packed startup, credential, and control-payload writers/readers
- [`../neuron/containers.h`](../neuron/containers.h): startup payload selection and `PRODIGY_PARAMS_FD` handoff

If this file conflicts with older examples or older SDK readers, treat this file plus [`WIRE.md`](./WIRE.md) and the current writers above as authoritative. Historical `public6` bootstrap fields are not part of the latest contract.

## Scope

This file defines the SDK-facing Prodigy interfaces:

- startup bootstrap objects
- neuron `<->` container control stream frames
- control-topic payload semantics
- credential object encodings
- pairing payloads
- paired-service Aegis session contract
- SDK design rules needed for cross-language implementations

This file does not define:

- Mothership CLI or deployment-plan JSON
- internal Brain/Neuron/Mothership RPCs
- removed bootstrap compatibility formats
- `AegisHub`

## Authoritative Sources And Precedence

Use the sources in this order:

1. [`INTERFACES.md`](./INTERFACES.md) for semantic contract and lifecycle rules.
2. [`WIRE.md`](./WIRE.md) for byte layout, parser invariants, and exact field order.
3. [`AEGIS.md`](./AEGIS.md) for the paired-service Aegis contract and deterministic vectors.
4. [`../wire.h`](../wire.h) and [`../neuron/containers.h`](../neuron/containers.h) for the currently emitted bytes.
5. Checked-in examples for integration shape and expected usage patterns.

Examples are usage references, not wire-format authorities. If an example disagrees with the canonical docs or current writers, the example is stale.

## Performance Rules

Every SDK should be written with maximal performance in mind within its language boundary.

- Treat caller-owned transport as a first-class path. A borrowed socket/stream integration should not be a second-class feature.
- Support incremental frame decoding from arbitrary byte chunks. Do not require callers to hand the SDK one whole frame at a time.
- Minimize copies and allocations on the hot path. Borrow frame payload bytes when the language makes that safe and ergonomic.
- Reuse decode buffers, outbound scratch buffers, and metric/frame containers when practical.
- Keep the control protocol binary. Do not add JSON, reflection, or dynamic schema layers on the hot path.
- Preserve batching opportunities:
  - one read may yield many frames
  - one handler pass may queue many outbound frames
  - one statistics frame may carry many metric pairs
- Zero-fill tail padding on writes so fixtures remain deterministic.
- Avoid runtime-imposed event loops in the transport-neutral layer. The core SDK should compose cleanly with the host language's fastest mainstream I/O model.

## Common Encoding Rules

All scalar fields are little-endian.

- `u8`: 1 byte
- `u16`: 2 bytes
- `u32`: 4 bytes
- `u64`: 8 bytes
- `i32`: 4 bytes two's-complement
- `i64`: 8 bytes two's-complement
- `u128`: 16 bytes little-endian
- `bool`: `u8`, where `0` is false and `1` is true
- `bytes`: `u32 length` followed by raw bytes
- `string`: `bytes`, UTF-8 by convention
- `array<T>`: `u32 count` followed by `count` encoded elements
- `map<string,string>`: `u32 count` followed by repeated `string key, string value`
- `name`: `u8 length` (1-96) followed by that many bytes of `[A-Za-z0-9_.-]`, the first not a digit; an application name

The protocol never uses host alignment, native `bool`, compiler padding, or object layout as wire semantics.

## Bootstrap Objects

### `IPAddress`

Field order:

1. `address: u128`
2. `is_ipv6: bool`

### `IPPrefix`

Field order:

1. `address: u128`
2. `is_ipv6: bool`
3. `cidr: u8`

### `TlsIdentity`

Field order:

1. `name: string`
2. `generation: u64`
3. `not_before_ms: i64`
4. `not_after_ms: i64`
5. `cert_pem: string`
6. `key_pem: string`
7. `chain_pem: string`
8. `dns_sans: array<string>`
9. `ip_sans: array<IPAddress>`
10. `tags: array<string>`

### `ApiCredential`

Field order:

1. `name: string`
2. `provider: string`
3. `generation: u64`
4. `expires_at_ms: i64`
5. `active_from_ms: i64`
6. `sunset_at_ms: i64`
7. `material: string`
8. `metadata: map<string,string>`

### `CredentialBundle`

Magic: `PRDBUN01`

Field order:

1. `tls_identities: array<TlsIdentity>`
2. `api_credentials: array<ApiCredential>`
3. `bundle_generation: u64`
4. `tls_resumption_snapshots: array<TlsResumptionSnapshot>`

### `CredentialDelta`

Magic: `PRDDEL01`

Field order:

1. `bundle_generation: u64`
2. `updated_tls: array<TlsIdentity>`
3. `removed_tls_names: array<string>`
4. `updated_api: array<ApiCredential>`
5. `removed_api_names: array<string>`
6. `reason: string`
7. `updated_resumption_snapshots: array<TlsResumptionSnapshot>`
8. `removed_resumption_wormhole_names: array<string>`

`TlsResumptionSnapshot` is the minimal delivery contract for TLS session resumption key rings: `generation`, `wormhole_name`, and `key_ring`. SDKs deliver those wormhole-marked key epochs to the application; application code owns TLS/QUIC stack integration, storage, and ticket behavior.

### `TlsResumptionApplyAck`

Magic: `PRDACK01`

Field order:

1. `results: array<TlsResumptionApplyResult>`

### `ContainerParameters`

Magic: `PRDPAR03`. Readers reject all other tags, including `PRDPAR01` and `PRDPAR02`.

Bootstrap acquisition precedence:

1. If `PRODIGY_PARAMS_FD` is present and non-empty, parse it as a decimal file descriptor, read the full blob from that inherited fd, and decode it.
2. Otherwise, if `argv[1]` exists, decode the raw bytes of `argv[1]`.
3. Otherwise, bootstrap is missing and startup must fail.

Latest startup field order:

1. `uuid: u128`
2. `memory_mb: u32`
3. `storage_mb: u32`
4. `logical_cores: u16`
5. `isolated_child_cgroups: u8 count` (at most 64), then `count × i32` (each at least 3)
6. `background_child_cgroup: i32`, the background child's cgroup FD, `-1` when there is none, otherwise at least 3
7. `neuron_fd: i32`
8. `low_cpu: i32`
9. `high_cpu: i32`
10. `application_name: name`, this container's own application
11. `own_roles: u8`, bit `r` set when this member holds role `r`; bits 0, 6 and 7 must be 0
12. `shard_group: u32`, `NoShardGroup` (`0xFFFFFFFF`) when stateless
13. `shard_groups: u32`, `0` when stateless
14. `own_services: array<{ role: u8, shard_group: u32, port: u16 }>`
15. `subscription_pairings: array<pairing tail>`
16. `advertisement_pairings: array<pairing tail>`
17. `private6: IPPrefix`
18. `just_crashed: bool`
19. `datacenter_unique_tag: u8`
20. `flags: array<u64>`
21. `has_credential_bundle: bool`
22. `credential_bundle` if present
23. `deployment_id: u64`
24. `task_attempt_number: u32`

The SDK record exposes `application_name`, `own_roles`, `shard_group`, `shard_groups`, `own_services` (`{ role, shard_group, port }`), the two pairing arrays, `isolated_child_cgroups`, `background_child_cgroup` and `task_attempt_number`, plus the unchanged fields. It has no `advertises` table: what the member advertises is `own_services`, keyed by role and shard group.

`low_cpu` and `high_cpu` are the cores a dedicated-CPU container launched on, or -1 for a shared-CPU container. The Neuron may move a dedicated container's cores while it runs: a defrag shifts them, and an in-place step extends them. The Neuron moves each pinned thread to the same index in the new range. A container that pins a thread later reads its current cores from the kernel at that moment, never from these launch values. It does this with a short-lived thread that asks for every CPU and reads back the affinity the kernel grants, which is the container's cpuset. It then pins, reads the range again, and pins again if the range changed. Prodigy's C++ hub exposes this as `NeuronHub::currentCPURange` and `NeuronHub::pinThisThreadToCPUIndex` (`prodigy/container.cpu.range.h`). The SDKs expose the same pair on Linux: C `prodigy_container_current_cpu_range` and `prodigy_pin_this_thread_to_container_cpu_index`; C++ `ProdigySDK::NeuronHub::currentCPURange` and `pinThisThreadToCPUIndex`; Rust `container_current_cpu_range` and `pin_this_thread_to_container_cpu_index`; Go `CurrentContainerCPURange` and `PinThisThreadToContainerCPUIndex` (after `runtime.LockOSThread`); Python `current_container_cpu_range` and `pin_this_thread_to_container_cpu_index`. Node.js has no thread-affinity interface, so the TypeScript SDK offers neither.

Startup pairing rules:

- a startup pairing is the [pairing body](#pairings) from `role` onward (53 + n bytes): no `version`, no `activate`
- bootstrap pairings imply `activate = true` and decode into the same record type as live pairings
- every startup pairing is validated exactly like a live one

Startup state rules:

- seed your local pairing state from the startup pairing arrays before processing live control frames
- `application_name` and `own_roles` identify this container; `own_roles` bit 5 (`sharding`) means the plan is sharded
- `deployment_id` is carried on the wire but read and discarded by the SDKs; it is not exposed to applications (Rust still exposes it pending a decision)
- `private6` is the container's private IPv6 prefix for mesh traffic and local binding decisions
- `datacenter_unique_tag` is mutable state and may later be updated by a control frame

Current scope note:

- Startup payloads with `wormholes`, `whiteholes`, or full stateful topology currently use the runtime’s full serializer (prefixed `PRDPBF03`), rather than the public SDK’s compact startup format. See the [writer compatibility boundary](WIRE.md#containerparameters).

Compatibility note:

- historical readers and fixtures may have included `public6`, `requires_public4`, and `requires_public6` between `private6` and `just_crashed`
- the current `ProdigyWire::serializeContainerParameters(...)` writer does not emit those fields
- new SDKs should implement the latest shape above and reject removed bootstrap/control payload variants

## Control Socket Frame

The neuron `<->` container control stream uses one shared outer frame:

1. `size: u32`
2. `topic: u16`
3. `padding: u8`
4. `header_size: u8`
5. `payload: bytes`
6. `tail_padding: bytes`

Frame rules:

- `header_size` is always `8`
- `size` includes header, payload, and tail padding
- `padding` is the number of tail bytes after the payload
- frames are padded to a 16-byte boundary
- payload bytes are packed with no internal alignment gaps
- writers should zero-fill tail padding bytes
- readers may ignore tail padding contents after validating the declared layout

Recommended incremental parse algorithm:

1. Wait until at least 8 bytes are available.
2. Read `size` and `header_size`.
3. Reject the frame if:
   - `header_size != 8`
   - `size < 8`
   - `size % 16 != 0`
4. If fewer than `size` bytes are currently buffered, wait for more bytes.
5. Read `topic` and `padding`.
6. Reject the frame if:
   - `topic` is not a defined control topic
   - `padding > size - 8`
7. Payload bytes are `size - 8 - padding`.
8. Dispatch the payload and drop exactly `size` bytes from the buffer.

Recommended frame build algorithm:

1. Compute `base_size = 8 + payload_size`.
2. Compute `padding = (16 - (base_size % 16)) % 16`.
3. Emit `size = base_size + padding`.
4. Emit `topic`, `padding`, and `header_size = 8`.
5. Emit payload bytes.
6. Emit `padding` zero bytes.

## Control Topics

Topic values:

- `0`: `none`
- `1`: `ping`
- `2`: `pong`
- `3`: `stop`
- `4`: `advertisementPairing`
- `5`: `subscriptionPairing`
- `6`: `healthy`
- `7`: `message`
- `8`: `resourceDelta`
- `9`: `datacenterUniqueTag`
- `10`: `statistics`
- `11`: retired (it carried the old resource delta ack); never reused, and SDK parsing rejects it
- `12`: `credentialsRefresh`
- `13`: `wormholesRefresh`
- `14`: `runtimeReady`
- `23`: `statefulStoreSeedAuthority`, `27`: `statefulStoreSourceCut`, `28`: `statefulStoreProofRecovery` (Neuron -> container; every SDK accepts them and ignores the body)
- `37`: `statefulMemberRetired` (topics `30` through `36` are Prodigy-internal and SDK parsing rejects them)
- `38`: `singleHolder` (Neuron -> container only)
- `39`: `statefulShardGroups` (Neuron -> container only; accepted and ignored)
- `41`: `conditionalHandoff` (accepted and ignored)

Inbound semantics for the shared frame handler:

- `none`
  - payload: empty
  - meaning: end-of-dynamic-args sentinel
  - handler behavior: notify the `endOfDynamicArgs`-style callback
- `ping`
  - payload: empty
  - meaning: keepalive
  - handler behavior: return exactly one empty `ping` response frame and do not surface a callback by default
- `pong`
  - payload: empty
  - meaning: protocol housekeeping only
  - handler behavior: no-op
- `stop`
  - payload: empty
  - meaning: begin shutdown; for a stateless container whose TCP wormholes are being withdrawn behind a successor, also the drain signal, sent after every router has stopped admitting new flows
  - handler behavior: mark local shutdown state and notify the `beginShutdown`-style callback
  - bound: a stateless container still running 15 seconds after `stop` (or its shorter `sTilKillable`) is killed with every process in its cgroup, so an application that ignores `stop` or leaves `beginShutdown` at its no-op default only delays its own exit to that bound
  - topic `36` (a retired single-application graceful-drain capability and receipt) is reserved and rejected; there is no separate drain topic or opt-in
- `advertisementPairing`
  - payload: the packed [pairing body](#pairings); the peer is the subscriber
  - handler behavior: decode strictly and notify the advertisement-pairing callback; a malformed body rejects the frame with no callback
- `subscriptionPairing`
  - payload: the packed [pairing body](#pairings); the peer is the advertiser
  - handler behavior: decode strictly and notify the subscription-pairing callback; a malformed body rejects the frame with no callback
- `runtimeReady`
  - The container sends an empty payload to the Neuron when it can process live pairings, before waiting for its first dependency.
  - All six SDK handlers ignore an empty inbound frame without replying.
- `healthy`
  - The container sends a four-byte `ResizeAdoptionDeclaration` to the Neuron when the application can serve requests. The SDK then re-sends its latest answer to the pending resize, if any.
  - Both readiness topics are outbound. On inbound dispatch C rejects a nonempty payload on either topic with `PRODIGY_RESULT_PROTOCOL`. C++, Rust, Go, Python and TypeScript ignore both topics.
- `message`
  - payload: opaque bytes
  - handler behavior: deliver exactly as bytes to the application callback
- `resourceDelta`
  - payload: packed `ResourceDelta`; one topic carries the request and every answer
  - handler behavior: decode strictly; ignore a frame whose phase is not request; a request with the pending `delta_id` re-sends the latest answer (if any) as an automatic response without a callback; a new `delta_id` replaces the pending request and clears the stored answer, applies the target to the cached parameters when the hub has not declared resize adoption, then notifies the resource-delta callback
  - answer behavior: a hub that declared resize adoption answers the pending request, now or later, with adopt, reject (with a reason code) or defer; an adopted answer updates the cached parameters; there is no automatic answer
- `datacenterUniqueTag`
  - payload: exactly one byte
  - handler behavior: update cached `parameters.datacenter_unique_tag`
  - no application callback is required
- `statistics`
  - payload: repeated packed metric pairs
  - meaning: normally outbound from container to neuron
  - handler behavior: no-op if observed on the inbound parser path
- `credentialsRefresh`
  - inbound payload: either empty or raw `CredentialDelta` bytes
  - handler behavior:
    - empty payload means ack/no-op
    - non-empty payload may be delivered raw or decoded to `CredentialDelta`, depending on SDK boundary
    - the C SDK intentionally delivers this payload raw
    - apps using `updatedTls` must install the new cert/key/chain source for future handshakes before ACKing; existing connections keep their current TLS context
  - ack behavior: if the SDK offers auto-ack policy, it may queue an empty outbound `credentialsRefresh` frame after a successful non-resumption callback; Prodigy uses this ACK to mark non-resumption TLS identity generations fresh for that container
  - typed ack behavior: `CredentialApplyAck` reports `TlsIdentity` generation success or rejection and may also include per-wormhole resumption results
  - resumption ack behavior: legacy resumption-only ACKs may still carry `TlsResumptionApplyAck` with only per-wormhole resumption results
- `statefulMemberRetired`
  - inbound payload: packed retirement notice (77 bytes, version `2`); any notice failing the [`WIRE.md`](./WIRE.md#validation-requirements) rules is a protocol error and never reaches the application
  - meaning: another member of this container's stateful application is permanently retired; its identity never returns. Restarts, in-place updates and transient disconnects never produce one. A non-zero replacement names the member that took its place; its pairings were delivered first
  - handler behavior: decode and notify the stateful-member-retired callback, which returns whether the retirement is durably applied
  - ack behavior: when the callback returns true the handler emits the 25-byte `statefulMemberRetired` acknowledgement among its automatic responses; when it returns false (or no callback is installed) nothing is emitted and the application acknowledges later through the SDK's explicit ack helper
  - redelivery: until acknowledged, Prodigy redelivers the notice to each new process incarnation, so applications must apply it idempotently

- `singleHolder`
  - payload: exactly 16 bytes, `{ version: u8 = 2, role: u8, is_holder: u8, reserved: u8 = 0, shard_group: u32, generation: u64 }`
  - handler behavior: decode strictly, store the notice as the latest state for `(role, shard_group)`, then notify the single-holder callback with `(role, shard_group, generation, is_holder)`
  - a `(role, shard_group)` missing from the startup `own_services` table still delivers
  - a malformed payload (wrong size, `version != 2`, a role outside `1`-`5`, `is_holder > 1`, `reserved != 0`, or `generation == 0`) rejects the frame with no callback and no state change
  - no ack is sent

## Single-Holder Advertisements

A stateful deployment whose `stateful.writerMode` is not `allMasters` (for example `localSingleWriter`) has one holder per shard group. Every member still declares its group's `clients` service with its own port at launch, but Prodigy pairs subscribers of other applications with only one member per shard group, the holder; subscribers of the same application (siblings, cousins, seeding) are paired with every member. Prodigy picks the holder at random among healthy members and moves the role when the holder dies, fails health checks, is updated, or fails over.

Prodigy tells each member its own status per `(role, shard_group)` with the `singleHolder` notice:

- only the holder receives pairings with subscribers of other applications; the other members keep their advertised port but get no such traffic
- `generation` is never `0` and grows on every holder change, including a revoke that leaves no holder
- the member that lost the role receives a notice with `is_holder = 0` and the new generation, so an ex-holder learns it no longer holds the role
- the other members (siblings) also receive the new generation with `is_holder = 0`
- the application fences its own writes with the generation: it accepts a write only under the generation it currently holds, and treats a larger generation from anywhere as proof that its hold has ended
- a later notice for the same `(role, shard_group)` replaces the earlier one; SDKs store the latest notice and do not enforce generation order themselves (Prodigy never sends a member a lower generation)

Each SDK exposes the notice as a no-op-by-default event plus a getter keyed by `(role, shard_group)`. Before the first notice for a key, the getter returns `known = false`, `generation = 0`, `is_holder = false`.

| SDK | Event | Getter |
| --- | --- | --- |
| C | `prodigy_neuron_hub_callbacks.single_holder(context, hub, role, shard_group, generation, is_holder)` | `prodigy_neuron_hub_single_holder_state(hub, role, shard_group)` returning `prodigy_single_holder_state { known, generation, is_holder }` |
| C++ | `virtual void Dispatch::singleHolder(NeuronHub&, ServiceRole role, std::uint32_t shardGroup, std::uint64_t generation, bool isHolder)` | `NeuronHub::singleHolderState(ServiceRole, std::uint32_t)` returning `SingleHolderState { known, generation, isHolder }` |
| Rust | `Dispatch::single_holder(&mut self, hub, role: ServiceRole, shard_group: u32, generation: u64, is_holder: bool)` (default no-op) | `NeuronHub::single_holder_state(&self, ServiceRole, u32) -> SingleHolderState { known, generation, is_holder }` |
| Go | optional `SingleHolderDispatch` interface: `SingleHolder(hub *NeuronHub, role ServiceRole, shardGroup uint32, generation uint64, isHolder bool)` (no-op on `DispatchBase`) | `(*NeuronHub).SingleHolderState(role ServiceRole, shardGroup uint32) SingleHolderState { Known, Generation, IsHolder }` |
| Python | `NeuronHubDispatch.single_holder(self, hub, role, shard_group, generation, is_holder)` | `NeuronHub.single_holder_state(role, shard_group) -> SingleHolderState(known, generation, is_holder)` |
| TypeScript | `NeuronHubDispatch.singleHolder(hub, role: ServiceRole, shardGroup: number, generation: bigint, isHolder: boolean)` | `NeuronHub.singleHolderState(role: ServiceRole, shardGroup: number): SingleHolderState { known, generation, isHolder }` (also on `AsyncNeuronHandle`) |

Each SDK also exports a strict decoder for the 16-byte body (`prodigy_decode_single_holder_notice`, `decodeSingleHolderNotice`, `SingleHolderNotice::decode_payload`, `DecodeSingleHolderNotice`, `decode_single_holder_notice`).

The C SDK's callback table, pairing record, container parameters (`deployment_id` was removed), resource delta record and ready-frame helpers changed, so `PRODIGY_NEURON_HUB_ABI_VERSION` is `10`; a binary built against an older header fails closed at `prodigy_neuron_hub_create`.

## Control Payloads

### `resourceDelta`

Field order:

1. `version: u8` (currently `2`)
2. `phase: u8`: `0` request (Neuron -> container); `1` adopted, `2` rejected, `3` deferred (container -> Neuron)
3. `delta_id: u64`: assigned by the Brain, non-zero, monotonic per container; every answer echoes it
4. `cpu_mode: u8`: `0` dedicated, `1` shared
5. `logical_cores: u16`: dedicated: whole cores; shared: the core hint only
6. `cpu_millis: u32`: shared: the real grant; dedicated: cores * 1000
7. `memory_mb: u32`
8. `storage_mb: u32`
9. `low_cpu: u16`, `high_cpu: u16`: dedicated: the inclusive CPU range of the grant; shared: `0`, `0`
10. `is_downscale: bool`
11. `grace_seconds: u32`
12. `reason_code: u8`: `0` unspecified, `1` relaunchRequired (only a relaunch at the new size can do this), `2` belowAllocated (the target is below what the store has allocated); non-zero only on rejected and deferred
13. `reason_length: u16`, then that many reason bytes (at most 256; rejected and deferred only)

A request carries the target for every dimension (an unchanged dimension carries its current value). An adopted answer carries what the container now uses and may be sent more than once as adoption progresses; the latest wins. Rejected and deferred carry the request's values with a reason code and reason. Every answer echoes the request's `cpu_mode`, `low_cpu`, `high_cpu`, `is_downscale` and `grace_seconds`. Deferred means the grant is fine and an adopted answer will follow with the same `delta_id`.

### `ResizeAdoptionDeclaration` (the `healthy` payload)

Field order:

1. `version: u8` (currently `1`)
2. `acknowledges_resize: bool`
3. `adoption_timeout_seconds: u16`: `1` through `600` when `acknowledges_resize` is true (default `30`); written as `30` and ignored otherwise

Declaring is how a container registers its resize handler: C `prodigy_neuron_hub_declare_resize_adoption`, C++ `NeuronHub::declareResizeAdoption`, Rust `NeuronHub::declare_resize_adoption`, Go `NeuronHub.DeclareResizeAdoption`, Python `NeuronHub.declare_resize_adoption`, TypeScript `NeuronHub.declareResizeAdoption`. Declare before the first `healthy` frame. Without a declaration the Neuron completes each resize on its own cgroup and storage step. With one, the Neuron waits for the answer: it applies a downscale only after `adopted`, reverts a rejected upscale, and does not time out while the latest answer is `deferred`.

The answers are `adoptResourceDelta(delta_id, logical_cores, cpu_millis, memory_mb, storage_mb)`, `rejectResourceDelta(delta_id, reason, reason_code)` and `deferResourceDelta(delta_id, reason, reason_code)` (each language's own spelling). They refuse a `delta_id` that is not the pending one. The SDK keeps the latest answer for the pending `delta_id` and re-sends it after every `healthy` frame and whenever the Neuron repeats the request, so answers are idempotent and an adoption finished while disconnected is still heard.

### Pairings

Topics `4` (`advertisementPairing`) and `5` (`subscriptionPairing`) carry one body; the direction supplies the meaning. The reference encoder and decoder is [`../pairing.wire.h`](../pairing.wire.h).

Field order (55 + n bytes, at most 151):

1. `version: u8`, always `1`
2. `activate: u8`, `0` revoke, `1` add or refresh
3. `role: u8`, `ServiceRole` of the paired service
4. `reserved: u8`, always `0`
5. `service_shard_group: u32`, the paired service's group, or `NoShardGroup` for a stateless advertiser
6. `peer_shard_group: u32`, the peer member's own group, or `NoShardGroup` if the peer is stateless
7. `port: u16`, the advertiser's port
8. `secret: u128`
9. `address: u128`, the peer container's address
10. `pairing_token: u64`, transitional and opaque
11. `peer_application_name: name`

Readers reject the frame for a wrong length, trailing bytes, `version != 1`, `activate > 1`, `reserved != 0`, a role outside `1`-`5`, a name length of `0` or above `96`, a name byte outside `[A-Za-z0-9_.-]`, or a name starting with a digit.

Meaning in each direction:

- subscriber's frame (topic 5): the peer is the advertiser, with the role it advertises and its group
- advertiser's frame (topic 4): the peer is the subscriber's application; `role` and `service_shard_group` say which of the container's own services the pairing is for, and `peer_shard_group` is the subscriber's own group

The one role enum, with the same values in every language:

| Role | Value |
| --- | --- |
| `clients` | `1` |
| `siblings` | `2` |
| `cousins` | `3` |
| `seeding` | `4` |
| `sharding` | `5` |

`NoShardGroup` is `0xFFFFFFFF`. `0` and `6`-`255` are invalid roles on the wire.

Every SDK delivers both directions as one record with the fields `activate`, `role`, `service_shard_group`, `peer_shard_group`, `port`, `secret`, `address`, `pairing_token` and `peer_application_name` (in the language's naming convention). There is no `service` and no `application_id`.

| SDK | Record | Role enum | No group |
| --- | --- | --- | --- |
| C | `prodigy_pairing` (`prodigy_advertisement_pairing` and `prodigy_subscription_pairing` are typedefs) | `prodigy_service_role` (`PRODIGY_SERVICE_ROLE_CLIENTS` ...) | `PRODIGY_NO_SHARD_GROUP` |
| C++ | `Pairing` (`AdvertisementPairing` and `SubscriptionPairing` are aliases) | `ProdigySDK::ServiceRole` ([`cpp/prodigy_service_role.h`](./cpp/prodigy_service_role.h)) | `ProdigySDK::NoShardGroup` |
| Rust | `Pairing` (`AdvertisementPairing` and `SubscriptionPairing` are type aliases) | `ServiceRole` | `NO_SHARD_GROUP` |
| Go | `Pairing` (`AdvertisementPairing` and `SubscriptionPairing` are type aliases) | `ServiceRole` (`ServiceRoleClients` ...) | `NoShardGroup` |
| Python | `Pairing` (`AdvertisementPairing` and `SubscriptionPairing` are aliases) | `ServiceRole` (`CLIENTS` ...) | `NO_SHARD_GROUP` |
| TypeScript | `Pairing` (`AdvertisementPairing` and `SubscriptionPairing` are type aliases) | `ServiceRole` (`Clients` ...) | `NO_SHARD_GROUP` |

Identifying a peer:

- name a peer service by `(peer_application_name, role, service_shard_group)`, and one specific pairing by its `secret`; key pairing tables, connection pools, and DNS clients that way
- the DNS resolver is the peer named `"DNS"` with role `clients`
- applications must not compute or compare internal service numbers

`pairing_token` is Prodigy's internal service number. It exists only for the transition: Prodigy will remove it, bump the body to version `2`, and change the Aegis hash to the secret alone. Applications must not read it; SDKs keep it only to feed the Aegis pairing hash.

### `datacenterUniqueTag`

Field order:

1. `datacenter_unique_tag: u8`

### `statistics`

Payload is repeated packed pairs until payload end:

1. `metric_key: u64`
2. `metric_value: u64`

Payload length must be a multiple of 16 bytes.

### `credentialsRefresh`

- neuron -> container: raw `CredentialDelta` blob including `PRDDEL01`
- container -> neuron: empty payload means non-resumption success ACK
- container -> neuron for TLS identity success/failure: raw `CredentialApplyAck` blob including `PRDCAC01`
- container -> neuron for resumption-only legacy ACKs: raw `TlsResumptionApplyAck` blob including `PRDACK01`

### `message`

- opaque payload
- SDKs should not impose a second schema on it

### `statefulMemberRetired`

Neuron -> container field order:

1. `version: u8`, always `2` (version `1` is rejected)
2. `sequence: u64`
3. `container_uuid: u128`
4. `address: u128`
5. `shard_group: u32`
6. `replacement_container_uuid: u128`
7. `replacement_address: u128`

Exactly 77 bytes. The notice carries no application or deployment ID; the retired member is another member of the container's own application.

Container -> neuron acknowledgement field order (25 bytes, unchanged):

1. `version: u8`, always `1`
2. `sequence: u64`
3. `container_uuid: u128` (the retired member's UUID from the notice)

SDK surface (every record carries `sequence`, `container_uuid`, `address`, `shard_group`, `replacement_container_uuid` and `replacement_address`, and no application or deployment ID):

| Language | Record | Callback | Decode | Ack payload / frame | Explicit ack |
| --- | --- | --- | --- | --- | --- |
| C | `prodigy_stateful_member_retirement` | `callbacks.stateful_member_retired` (returns `uint8_t`) | `prodigy_decode_stateful_member_retirement_payload` | `prodigy_build_stateful_member_retired_ack_payload` / `_frame` | `prodigy_neuron_hub_acknowledge_stateful_member_retired` |
| C++ | `StatefulMemberRetirement` | `Dispatch::statefulMemberRetired` | `decodeStatefulMemberRetirementPayload` | `buildStatefulMemberRetiredAckPayload` | `NeuronHub::queueStatefulMemberRetiredAck` |
| Rust | `StatefulMemberRetirement` | `Dispatch::stateful_member_retired` | `decode_stateful_member_retirement_payload` | `build_stateful_member_retired_ack_payload` / `_frame` | `NeuronHub::queue_stateful_member_retired_ack`, `acknowledge_stateful_member_retired` |
| Go | `StatefulMemberRetirement` | `Dispatch.StatefulMemberRetired` | `DecodeStatefulMemberRetirementPayload` | `BuildStatefulMemberRetiredAckPayload` / `Frame` | `NeuronHub.AcknowledgeStatefulMemberRetired` |
| Python | `StatefulMemberRetirement` | `NeuronHubDispatch.stateful_member_retired` | `decode_stateful_member_retirement_payload` | `build_stateful_member_retired_ack_payload` / `_frame` | `NeuronHub.acknowledge_stateful_member_retired` |
| TypeScript | `StatefulMemberRetirement` | `NeuronHubDispatch.statefulMemberRetired` | `decodeStatefulMemberRetirementPayload` | `buildStatefulMemberRetiredAckPayload` / `Frame` | `NeuronHub.acknowledgeStatefulMemberRetired` |

### `singleHolder`

Field order, exactly 16 bytes:

1. `version: u8` (always `2`)
2. `role: u8` (`1`-`5`)
3. `is_holder: u8` (`1` holds the role, `0` does not)
4. `reserved: u8` (always `0`)
5. `shard_group: u32`
6. `generation: u64` (never `0`)

## Implementation Recipe

This is the intended order for a clean-room SDK implementation.

1. Implement the primitive readers and writers from [`WIRE.md`](./WIRE.md).
2. Implement the `ServiceRole` enum (`clients = 1` through `sharding = 5`), `NoShardGroup = 0xFFFFFFFF`, and the application-name check (1-96 bytes of `[A-Za-z0-9_.-]`, the first not a digit).
3. Implement the strict pairing-body decoder and its tail form, producing one pairing record for both directions.
4. Implement `PRDPAR03` `ContainerParameters` and `CredentialBundle` decoding, reusing the pairing tail decoder for both startup pairing arrays. Implement `CredentialDelta` decoding only if the SDK exposes typed refresh callbacks.
5. Implement startup loading with the exact precedence:
   - `PRODIGY_PARAMS_FD`
   - `argv[1]`
   - fail if neither exists
6. Implement the outer control-frame decoder as an incremental parser over arbitrary byte chunks.
7. Implement a transport-neutral frame handler with the topic semantics above, keeping single-holder state per `(role, shard_group)`.
8. Expose outbound helpers for:
   - `runtimeReady` with an empty payload for pairing readiness
   - `healthy` with the resize adoption declaration, followed by the latest pending resize answer, if any
   - `statistics`
   - `resourceDelta` answers: adopted, rejected and deferred
   - empty `credentialsRefresh` ack
   - `statefulMemberRetired` ack
9. Seed local pairing state from startup pairings before processing live pairing updates. Key it by `secret`, or by `(peer_application_name, role, service_shard_group)`, never by a service number.
10. Treat automatic responses as a separate output stream from the parser:
   - `ping` echo
   - optional auto-queued acks
   - `statefulMemberRetired` acks for retirements the callback reported as applied
11. Add examples that show:
   - borrowed transport integration
   - startup-seeded pairings
   - live pairing updates
   - explicit or configured ack behavior, and the undeclared resize path
   - `runtimeReady` before waiting for a pairing and `healthy` once the application can serve
12. Only after the control contract is correct should you add the optional Aegis helper layer.

## Aegis Paired-Service Interface

Pairing events are not sufficient by themselves. For paired-service traffic, the SDK contract also needs an Aegis session layer.

### Pairing Semantics

- `advertisementPairing` authorizes the advertiser side for `(secret, pairing_token)`
- `subscriptionPairing` authorizes the subscriber side to connect to `(address, port)` for `(secret, pairing_token)`
- an Aegis session is built from the pairing record itself; applications never pass the token by hand
- `activate = true` means add or refresh the pairing
- `activate = false` means revoke the pairing

### Pairing Hash

Derive the pairing hash from:

1. `secret` as 16 little-endian bytes
2. `pairing_token` as 8 little-endian bytes (the same bytes the retired `service` field carried)
3. `gxhash64(input[24], seed=0x4d595df4d0f33173)`

This hash must be stable across processes and languages.

### TCP Fast Open Data

The base Aegis TFO payload is:

1. `pairing_hash: u64`
2. optional implementation-specific auxiliary bytes

### Aegis Frame

Algorithm: `AEGIS-128L`

Base frame layout:

1. `size: u32`
2. `nonce: bytes[16]`
3. `encrypted_data_size: u32`
4. `ciphertext_plus_tag: bytes[encrypted_data_size]`
5. `tail_padding: zero-filled bytes to 16-byte alignment`

Rules:

- `min_frame_size = 48`
- `max_frame_size = 2 MiB`
- `encrypted_data_size = plaintext_size + 16`
- `encrypted_data_size` must be at least `16`
- associated data is the 4-byte little-endian `size`
- key is the 16-byte pairing `secret`
- nonce is a fresh 16-byte cryptographically random value per frame
- nonce reuse with the same `secret` is forbidden
- writers pad the full frame to a 16-byte boundary with zero bytes
- readers must reject malformed size, tag, or alignment combinations

Validation rules for decrypt:

- reject if `size < 24`
- reject if `size < min_frame_size` or `size > max_frame_size`
- reject if `size % 16 != 0`
- reject if `encrypted_data_size < 16`
- reject if `encrypted_data_size > size - 24`
- reject if authentication fails

### SDK Boundary

- transport-neutral SDKs should expose caller-owned Aegis session or codec helpers
- opinionated SDKs may expose a convenience `AegisStream`-style wrapper
- `AegisHub` is out of SDK scope

## Authoritative Examples

These are the current examples new SDK authors should copy first:

- C: [`c/examples/mesh_pingpong.c`](./c/examples/mesh_pingpong.c)
- C++: [`cpp/examples/io_uring_mesh_pingpong.cpp`](./cpp/examples/io_uring_mesh_pingpong.cpp)
- Rust: [`rust/examples/mesh_pingpong.rs`](./rust/examples/mesh_pingpong.rs)
- Go: [`go/examples/mesh_pingpong/main.go`](./go/examples/mesh_pingpong/main.go)
- Python: [`python/examples/async_mesh_pingpong.py`](./python/examples/async_mesh_pingpong.py)
- TypeScript: [`typescript/examples/mesh_pingpong.ts`](./typescript/examples/mesh_pingpong.ts)

Those examples demonstrate the current intended model:

- startup pairings are seeded into local state before live updates
- pairings drive IPv6 mesh connect or listen decisions
- `credentialsRefresh` is explicitly acked; the examples declare no resize adoption, so the Neuron completes each resize itself
- `healthy` is sent only when the application can serve requests

Legacy compatibility note:

- older public-egress examples are no longer checked in because the packed startup writer no longer emits `public6`, `requires_public4`, or `requires_public6`

## Conformance Checklist

An SDK implementation is conformant when it can:

- decode `ContainerParameters`
- decode `CredentialBundle`
- deliver raw `CredentialDelta` bytes or decode `CredentialDelta`
- build raw `credentialsRefresh` ACK frames, and encode `CredentialApplyAck` when it exposes typed TLS identity apply results
- load startup parameters from `PRODIGY_PARAMS_FD` first and `argv[1]` second
- parse and build control frames incrementally
- handle all current control topics with the semantics in this file
- maintain cached `datacenter_unique_tag` state from bootstrap and live updates
- decode pairing bodies and startup pairing tails strictly into one record with `peer_application_name`, `role` and both shard groups
- decode `singleHolder` strictly, keep the latest state per `(role, shard_group)`, and expose the event and getter described under Single-Holder Advertisements
- signal pairing readiness with an empty `runtimeReady` frame and serving readiness with a four-byte `healthy` declaration
- publish `statistics`, `resourceDeltaAck`, empty `credentialsRefresh` ack frames, typed `CredentialApplyAck` frames, and legacy typed resumption ACK frames when needed
- decode packed pairing, resource, credential, and `statefulMemberRetired` payloads, and acknowledge retirements automatically or explicitly
- reject removed compatibility payloads in the in-tree contract
- if it implements Aegis support, match the pairing-hash, TFO, frame, and encrypt/decrypt rules above
- pass the shared fixture corpus and the mesh example smoke path for that language

## Supporting Documents

- [`AEGIS.md`](./AEGIS.md): paired-service session contract and deterministic vectors
- [`WIRE.md`](./WIRE.md): packed byte encodings and parser invariants
- [`CONTRACT.md`](./CONTRACT.md): callback and lifecycle mapping
- [`VERSIONING.md`](./VERSIONING.md): bump rules for wire bytes and fixture corpus changes
