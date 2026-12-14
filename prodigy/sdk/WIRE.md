# Prodigy Wire

Document version: `4`

Wire series: `WIRE_V1`

This document defines the packed wire format native C, C++, Rust, Go, Python, and TypeScript runtimes should target.

For the canonical SDK contract surface, including callback semantics, pairing rules, and Aegis session rules, see [`INTERFACES.md`](./INTERFACES.md).

## Status

Current authoritative emitters and readers live in:

- [`../wire.h`](../wire.h)
- [`../neuron/containers.h`](../neuron/containers.h)

If this file conflicts with an older SDK or an older fixture, the current writers above win.

## Encoding Rules

All scalar fields are little-endian.

- `u8`: 1 byte
- `u16`: 2 bytes
- `u32`: 4 bytes
- `u64`: 8 bytes
- `i32`: 4 bytes two's-complement
- `i64`: 8 bytes two's-complement
- `u128`: 16 bytes little-endian
- `bool`: encoded as `u8`, where `0` is false and `1` is true
- `bytes`: `u32 length` followed by `length` raw bytes
- `string`: `bytes`, UTF-8 by convention
- `array<T>`: `u32 count` followed by `count` encoded elements
- `map<string,string>`: `u32 count` followed by repeated `string key, string value`

The wire format never uses host alignment, native `bool`, native `int`, or compiler padding as protocol semantics.

Decoder limits (identical in every SDK, exported as `MaxMessageFrameBytes` /
`MaxWireCollectionElements` or the language's naming equivalent):

- a control frame, and a bootstrap blob read from `PRODIGY_PARAMS_FD`, may be at most 256 MiB
  (`256 * 1024 * 1024` bytes, the neuron's own control-frame ceiling)
- every `array<T>` and `map<string,string>` count may be at most 16384 (`16 * 1024`)
- a count is also rejected when the bytes remaining in the blob cannot hold that many minimally
  encoded elements (for example 4 bytes per `string`, 8 per `u64`, 17 per IP address)
- both checks run before any allocation for the collection

## Startup Objects

### `ContainerParameters`

Magic: `PRDPAR01`

Readers must reject any startup payload whose magic is not `PRDPAR01`.

`low_cpu` and `high_cpu` are the cores a dedicated-CPU container launched on, or -1 for a shared-CPU container. The Neuron may move a dedicated container's cores while it runs: a defrag shifts them, and an in-place step extends them. The Neuron moves each pinned thread to the same index in the new range. A container that pins a thread later reads its current cores from the kernel at that moment, never from these launch values. It does this with a short-lived thread that asks for every CPU and reads back the affinity the kernel grants, which is the container's cpuset. It then pins, reads the range again, and pins again if the range changed. Prodigy's C++ hub exposes this as `NeuronHub::currentCPURange` and `NeuronHub::pinThisThreadToCPUIndex` (`prodigy/container.cpu.range.h`). The SDKs expose the same pair on Linux: C `prodigy_container_current_cpu_range` and `prodigy_pin_this_thread_to_container_cpu_index`; C++ `ProdigySDK::NeuronHub::currentCPURange` and `pinThisThreadToCPUIndex`; Rust `container_current_cpu_range` and `pin_this_thread_to_container_cpu_index`; Go `CurrentContainerCPURange` and `PinThisThreadToContainerCPUIndex` (after `runtime.LockOSThread`); Python `current_container_cpu_range` and `pin_this_thread_to_container_cpu_index`. Node.js has no thread-affinity interface, so the TypeScript SDK offers neither.

Field order:

1. `uuid: u128`
2. `memory_mb: u32`
3. `storage_mb: u32`
4. `logical_cores: u16`
5. `neuron_fd: i32`
6. `low_cpu: i32`
7. `high_cpu: i32`
8. `advertises: array<{ service: u64, port: u16 }>`
9. `subscription_pairings: array<{ secret: u128, address: u128, service: u64, port: u16 }>`
10. `advertisement_pairings: array<{ secret: u128, address: u128, service: u64 }>`
11. `private6: { address: u128, is_ipv6: bool, cidr: u8 }`
12. `just_crashed: bool`
13. `datacenter_unique_tag: u8`
14. `flags: array<u64>`
15. `has_credential_bundle: bool`
16. `credential_bundle` if present

Bootstrap loading precedence:

1. `PRODIGY_PARAMS_FD`
2. `argv[1]`
3. fail if neither is present

Bootstrap pairing rules:

- startup pairings do not carry `application_id`
- startup readers infer `application_id` from the top 16 bits of `service`
- startup pairings imply `activate = true`

Current writer boundary:

- The compact stateless startup path is serialized as `PRDPAR01`.
- The current [runtime startup writer](../neuron/containers.h) uses the full Bitsery serializer when wormholes, whiteholes, or full stateful topology are present. The public C++ SDK’s `PRDPAR01` reader does not accept that payload. The [HTTP evaluation example](../../examples/hello-prodigy/README.md) uses the existing native runtime hub for this path; these formats must not be treated as interchangeable.

Compatibility note:

- some historical SDKs and historical fixtures carried `public6`, `requires_public4`, and `requires_public6` between `private6` and `just_crashed`
- current `ProdigyWire::serializeContainerParameters(...)` writers do not emit those fields
- those fields are not part of the latest wire contract

### `CredentialBundle`

Magic: `PRDBUN01`

Readers must reject any credential bundle whose magic is not `PRDBUN01`.

Field order:

1. `tls_identities: array<TlsIdentity>`
2. `api_credentials: array<ApiCredential>`
3. `bundle_generation: u64`
4. `tls_resumption_snapshots: array<TlsResumptionSnapshot>`

### `CredentialDelta`

Magic: `PRDDEL01`

Readers must reject any credential delta whose magic is not `PRDDEL01`.

Field order:

1. `bundle_generation: u64`
2. `updated_tls: array<TlsIdentity>`
3. `removed_tls_names: array<string>`
4. `updated_api: array<ApiCredential>`
5. `removed_api_names: array<string>`
6. `reason: string`
7. `updated_resumption_snapshots: array<TlsResumptionSnapshot>`
8. `removed_resumption_wormhole_names: array<string>`

### `TlsResumptionSnapshot`

Field order:

1. `generation: u64`
2. `wormhole_name: string`
3. `key_ring: array<TlsResumptionKeyEpoch>`

The delivered snapshot is keyed by `wormhole_name` and only carries the key epochs for that declared wormhole. Application IDs, deployment IDs, ports, SNI/ALPN declarations, and policy metadata are not part of the SDK delivery contract. Key material is secret and must not be logged.

### `TlsResumptionApplyAck`

Magic: `PRDACK01`

Legacy container-to-neuron credential-refresh ACKs may carry this payload when only resumption snapshots or deltas were applied.

Field order:

1. `results: array<TlsResumptionApplyResult>`

### `TlsResumptionApplyResult`

Field order:

1. `wormhole_name: string`
2. `generation: u64`
3. `success: bool`
4. `failure_reason: string`

This ACK result must never include ticket values, key IDs, master secrets, TLS private keys, API credential material, or other secret material.

### `CredentialApplyAck`

Magic: `PRDCAC01`

Container-to-neuron credential-refresh ACKs should carry this payload when the application wants to report TLS identity apply success or rejection, optionally alongside resumption results.

Field order:

1. `tls_results: array<TlsIdentityApplyResult>`
2. `resumption_results: array<TlsResumptionApplyResult>`

### `TlsIdentityApplyResult`

Field order:

1. `identity_name: string`
2. `generation: u64`
3. `success: bool`
4. `failure_reason: string`

## Control Socket Frame

The neuron `<->` container control stream keeps one shared outer frame:

1. `size: u32`
2. `topic: u16`
3. `padding: u8`
4. `header_size: u8`
5. `payload: bytes`
6. `tail_padding: padding bytes`

Header rules:

- `header_size` is always `8`
- `size` includes header, payload, and tail padding
- `padding` is the number of tail bytes after the payload
- `size` must be a multiple of 16
- payload bytes are packed with no internal alignment gaps
- writers should zero-fill tail padding bytes

Parser requirements:

1. Wait until at least 8 bytes are buffered.
2. Read `size` and `header_size`.
3. Reject the frame if:
   - `header_size != 8`
   - `size < 8`
   - `size > 256 MiB`
   - `size % 16 != 0`
4. Wait until `size` bytes are buffered.
5. Read `topic` and `padding`.
6. Reject the frame if:
   - `topic` is not a defined control topic
   - `padding > size - 8`
7. Payload length is `size - 8 - padding`.
8. Parse exactly that payload region and ignore the tail padding bytes after validation.

Builder requirements:

1. Compute `base_size = 8 + payload_size`.
2. Compute `padding = (16 - (base_size % 16)) % 16`.
3. Emit `size = base_size + padding`.
4. Emit `topic`, `padding`, and `header_size = 8`.
5. Emit payload bytes.
6. Emit `padding` zero bytes.

## Topics

### Neuron -> Container

#### `none`

Payload: empty

#### `ping`

Payload: empty

#### `stop`

Payload: empty

`stop` is the only shutdown and drain signal; no application opts in to
draining. For a stateless container whose TCP wormholes are being replaced by
a successor deployment, Neuron sends `stop` only after every router has
stopped admitting new flows to it, so the application can finish its existing
connections and exit. A stateless container that has not exited 15 seconds
after `stop` (or sooner, if its `sTilKillable` is shorter) is killed with
every process in its cgroup. Stateful and task containers are killed when
their own `sTilKillable` expires: Mothership accepts 1 to 120000 seconds.
Topic `36`, which carried a retired App6-only
graceful-drain capability and receipt, is reserved; both directions reject it.

#### `resourceDelta`

The same payload in both directions: the Neuron's request (phase `0`) and the container's answers (phases `1` to `3`).

Payload:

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

Packed payload length: 37 bytes plus the reason bytes. A request and an adopted answer carry no reason.

A request carries the target for every dimension (an unchanged dimension carries its current value). An adopted answer carries what the container now uses and may be sent more than once as adoption progresses; the latest wins. Rejected and deferred carry the request's values with a reason code and reason. Every answer echoes the request's `cpu_mode`, `low_cpu`, `high_cpu`, `is_downscale` and `grace_seconds`. Deferred means the grant is fine and an adopted answer will follow with the same `delta_id`.

#### `advertisementPairing`

Payload:

1. `secret: u128`
2. `address: u128`
3. `service: u64`
4. `application_id: u16`
5. `activate: bool`

Packed payload length: 43 bytes

#### `subscriptionPairing`

Payload:

1. `secret: u128`
2. `address: u128`
3. `service: u64`
4. `port: u16`
5. `application_id: u16`
6. `activate: bool`

Packed payload length: 45 bytes

#### `datacenterUniqueTag`

Payload:

1. `datacenter_unique_tag: u8`

Packed payload length: 1 byte

#### `message`

Payload: raw remaining frame payload

This stays opaque to the SDK layer.

#### `credentialsRefresh`

Payload: raw `CredentialDelta` blob encoded with `PRDDEL01`

No extra length prefix is needed inside the frame because frame size already bounds the payload.

#### `statefulMemberRetired`

Topic value: `37`. Topics `30` through `36` are Prodigy-internal; SDK frame parsing must keep rejecting them.

Payload:

1. `version: u8` (currently `1`)
2. `sequence: u64`
3. `application_id: u16`
4. `deployment_id: u64`
5. `container_uuid: u128` (the retired member)
6. `address: u128`
7. `shard_group: u32`
8. `replacement_container_uuid: u128` (zero when nothing replaced the member)
9. `replacement_address: u128`

Packed payload length: 87 bytes

#### `singleHolder` (topic 38)

Direction: Neuron -> container only. A container never sends it.

This member's status for its shard group's single-holder `clients` service (a stateful deployment whose `stateful.writerMode` is not `allMasters`). The core encoder and decoder live in [`../single.holder.wire.h`](../single.holder.wire.h); Brain relays the same body through the member's Neuron unchanged.

Payload, little-endian, packed:

1. `version: u8`, always `1`
2. `service: u64`, the member's own service number for the role
3. `generation: u64`, the holder generation of that service number, never `0`
4. `is_holder: u8`, `1` when this member holds the role, `0` when it does not

Packed payload length: exactly 18 bytes

Decode is strict. A reader rejects the whole frame, with no event and no state change, when:

- the payload is not exactly 18 bytes
- `version != 1`
- `is_holder` is not `0` or `1`
- `service == 0` or `generation == 0`

A later notice for the same `service` replaces the earlier one. Readers store the latest notice as delivered and do not enforce generation order themselves; Prodigy never sends a member a lower generation for a service.

Fixtures: `payload.single_holder.holder.bin` and `frame.single_holder.holder.bin` (service `0x0102010000000001`, generation `7`, holder).

### Container -> Neuron

#### `ping`

Payload: empty

#### `healthy`

Payload: `ResizeAdoptionDeclaration`, never empty:

1. `version: u8` (currently `1`)
2. `acknowledges_resize: bool`
3. `adoption_timeout_seconds: u16`: `1` through `600` when `acknowledges_resize` is true (default `30`); written as `30` and ignored otherwise

Packed payload length: 4 bytes. Every ready frame carries it, on every Neuron connection. Right after the ready frame the SDK re-sends its latest `resourceDelta` answer for the pending `delta_id`, if it has one.

#### `resourceDelta` (answers)

See `resourceDelta` above: adopted, rejected and deferred share the request's payload and topic. Topic `11`, which carried the retired one-byte resource delta ack, is reserved and rejected in both directions.

#### `statistics`

Payload: repeated packed pairs until payload end:

1. `metric_key: u64`
2. `metric_value: u64`

Payload length must be a multiple of 16 bytes.

#### `credentialsRefresh`

Payload: empty, raw `CredentialApplyAck` encoded with `PRDCAC01`, or raw legacy `TlsResumptionApplyAck` encoded with `PRDACK01`

Empty payload is accepted only as a success ACK for a non-resumption credential refresh. `CredentialApplyAck` reports TLS identity apply success or rejection. A typed resumption result is required when acknowledging TLS resumption snapshots or deltas, because resumption readiness depends on `wormhole_name`, generation, and success/failure.

#### `statefulMemberRetired`

Acknowledgement of a `statefulMemberRetired` notice.

Payload:

1. `version: u8` (currently `1`)
2. `sequence: u64` (copied from the notice)
3. `container_uuid: u128` (the retired member's UUID, copied from the notice)

Packed payload length: 25 bytes

## Validation Requirements

These checks should be enforced even in high-performance implementations.

- bootstrap decode must consume the full input blob
- credential decode must consume the full input blob
- control frame decode must reject invalid `topic`, `header_size`, `padding`, or `size`
- frames above 256 MiB and collection counts above 16384 (or above what the remaining bytes can
  encode) must be rejected before buffering or allocating
- `datacenterUniqueTag` payload length must be exactly 1 byte
- `singleHolder` payload length must be exactly 18 bytes, with `version == 1`, `is_holder` of `0` or `1`, and a nonzero `service` and `generation`
- `resourceDelta` payloads must have `version == 2`, a phase of at most `3`, a non-zero `delta_id`, a `cpu_mode` of `0` or `1`, a `reason_code` of at most `2`, at most 256 reason bytes, no reason code or reason outside rejected and deferred, `low_cpu == high_cpu == 0` when shared and `low_cpu <= high_cpu` when dedicated, and no trailing bytes
- `healthy` payloads must be exactly 4 bytes with `version == 1`, `acknowledges_resize` of `0` or `1`, and a timeout of `1` through `600` when it is `1`
- topic `11` is rejected
- `statefulMemberRetired` notices must be exactly 87 bytes with `version == 1`, `sequence` neither `0`
  nor `2^64 - 1`, non-zero `application_id`, `deployment_id >> 48 == application_id`, non-zero
  `container_uuid`, `replacement_container_uuid != container_uuid`, and a zero
  `replacement_address` whenever `replacement_container_uuid` is zero; any other notice is a
  protocol error
- `statefulMemberRetired` acknowledgements are exactly 25 bytes; builders reject a `sequence` of `0`
  or `2^64 - 1` and a zero `container_uuid`
- `statistics` payload length must be a multiple of 16 bytes
- `credentialsRefresh` payload is either:
  - from neuron to container: a full `PRDDEL01` blob
  - from container to neuron: empty success ACK, `PRDCAC01` credential apply ACK, or legacy `PRDACK01` resumption apply ACK

## Performance Notes

The wire format is designed so high-performance SDKs can stay simple:

- fixed 8-byte outer header
- 16-byte frame alignment
- packed payloads with no C++ layout dependencies
- count-prefixed collections for single-pass decode
- no alternate control-plane serialization

Recommended implementation tactics:

- parse directly from a reusable byte buffer
- expose builder helpers for common outbound frames instead of rebuilding them by hand in every example
- avoid per-field heap allocation where the language provides slices, views, or borrowed strings
- keep a borrowed-transport integration path available even if the SDK also offers owned convenience loops

## Compatibility Notes

Compatibility behavior may exist in older SDKs, but it is not part of the latest wire contract:

- historical startup readers may have accepted `public6`, `requires_public4`, and `requires_public6`
- older out-of-tree integrations may still use `public6` startup paths
- new SDKs should target the current packed startup shape and reject removed bootstrap/control payload variants

## Supporting Documents

- [`INTERFACES.md`](./INTERFACES.md): semantic contract, lifecycle rules, and Aegis session rules
- [`CONTRACT.md`](./CONTRACT.md): callback mapping and handler behavior summary
- [`VERSIONING.md`](./VERSIONING.md): bump rules for wire bytes and fixture corpus changes
