# Neuron <-> Container Contract

This file is the short lifecycle summary for the current Prodigy SDK contract.

Use [`INTERFACES.md`](./INTERFACES.md) as the canonical semantic reference and [`WIRE.md`](./WIRE.md) as the packed byte-format reference. This file exists to make the runtime callback model easy to scan.

## Current Sources Of Truth

The current contract is implemented by:

- the transport-agnostic SDKs under [`./`](./)
- the standard-library-only C++ SDK in [`cpp/neuron_hub.h`](./cpp/neuron_hub.h)
- the current packed writers in [`../wire.h`](../wire.h)

The older Ring-backed implementation in Prodigy follows the same control-topic model, but it is not the canonical contract source for new SDKs.

## Startup Contract

Bootstrap loading precedence:

1. `PRODIGY_PARAMS_FD`
2. `argv[1]`
3. fail if neither is present

Startup payload type:

- packed `PRDPAR02` `ContainerParameters`, which names the container's own `application_name`, `own_roles`, `shard_group`, `shard_groups` and `own_services`
- current runtimes should reject older bootstrap encodings, including `PRDPAR01`, instead of silently falling back

Before processing live control frames, runtimes should seed local state from startup pairings and initial parameters.

## Inbound Callback Mapping

These are the semantic callbacks every SDK should expose, even if the exact language names vary.

- `none`
  - callback: `endOfDynamicArgs`
  - note: payload is empty
- `stop`
  - callback: `beginShutdown`
  - note: set local shutdown state before or alongside callback delivery
- `advertisementPairing`
  - callback: `advertisementPairing`
- `subscriptionPairing`
  - callback: `subscriptionPairing`
  - note: both callbacks carry one pairing record: `activate`, `role`, `serviceShardGroup`, `peerShardGroup`, `port`, `secret`, `address`, `pairingToken` (transitional and opaque; applications must not read it) and `peerApplicationName`; a malformed body is rejected with no callback
- `resourceDelta`
  - callback: `resourceDelta`
  - note: only for a request with a new `delta_id`; a repeated request re-sends the latest answer instead, and an answer-phase frame is ignored
- `credentialsRefresh`
  - callback: `credentialsRefresh`
  - note: only when payload is non-empty
  - TLS note: apply `updatedTls` to the in-memory identity source for future handshakes before ACKing; leave existing connections on their current context
- `message`
  - callback: `messageFromProdigy`
  - note: payload stays opaque bytes
- `singleHolder` (topic 38, Neuron -> container only)
  - callback: `singleHolder(role, shardGroup, generation, isHolder)`, no-op by default
  - note: store the latest state per `(role, shardGroup)` before the callback and expose it through a `singleHolderState(role, shardGroup)` getter; reject a malformed 16-byte body with no callback and no state change

No callback is required for:

- `ping`
- `pong`
- `runtimeReady`
- `healthy`
- `statistics`
- `datacenterUniqueTag`
- empty inbound `credentialsRefresh` ack frames
- typed inbound `credentialsRefresh` credential/resumption ACK frames

## Default Frame-Handler Semantics

The shared frame handler should behave like this:

- `ping`
  - return one empty outbound `ping` frame
- `pong`
  - no-op
- `runtimeReady` and `healthy`
  - Neither triggers a callback or reply. The C handler rejects nonempty inbound payloads on either topic with `PRODIGY_RESULT_PROTOCOL`. The other five SDK handlers ignore both topics.
- `statistics`
  - no-op
- `resourceDelta`
  - request with the pending `delta_id`: return the latest answer, if any; no callback
  - request with a new `delta_id`: store it, clear the old answer, apply the target to the cached parameters if undeclared, then notify the callback
  - answer phases: no-op
- topic `11`
  - retired; reject
- `datacenterUniqueTag`
  - update cached `parameters.datacenter_unique_tag`
- `singleHolder`
  - decode strictly, record `{ known: true, generation, isHolder }` for the `(role, shardGroup)` (latest wins), then notify the callback
- empty inbound `credentialsRefresh`
  - treat as ack or no-op, not as a callback
- typed inbound `credentialsRefresh`
  - treat as a resumption ACK, not as a credentials-refresh callback
  - resumption entries must identify `wormholeName`, generation, success/failure, and must not carry secret material

Ack behavior is policy-driven:

- `resourceDelta`
  - an application that declared resize adoption answers with adopt, reject or defer and the request's `delta_id`; there is no automatic answer
  - an undeclared application sends nothing; the Neuron's own step completes the resize
- `credentialsRefresh`
  - application may explicitly send an empty `credentialsRefresh` ack
  - empty ACK marks non-resumption credential updates, including public/private `TlsIdentity` generations, as successfully applied by that container for master-brain freshness tracking
  - application may send a typed `CredentialApplyAck` to report `TlsIdentity` generation success or rejection
  - application must include typed resumption results when it applies TLS resumption snapshots or deltas, because resumption readiness is per wormhole and generation
  - or the SDK may auto-queue one if configured

## Required Outbound Operations

Every SDK should provide helpers for:

- `signalRuntimeReady`
  - Send an empty `runtimeReady` frame when the process can handle live pairings. Subscribers must signal before waiting for their first pairing.
- `declareResizeAdoption(timeoutSeconds)`
  - Register the resize handler before the first `healthy` frame to declare `acknowledgesResize = 1` with that timeout.
- `signalReady`
  - When the application can serve requests, send `healthy` with the four-byte resize adoption declaration. Follow it with the latest answer to the pending resize, if any.
- `publishStatistic`
  - sends one metric pair inside `statistics`
- `publishStatistics`
  - sends many metric pairs inside `statistics`
- `adoptResourceDelta`, `rejectResourceDelta`, `deferResourceDelta`
  - send a `resourceDelta` answer for the pending `delta_id` and keep it for re-sending
- `acknowledgeCredentialsRefresh`
  - sends an empty `credentialsRefresh` frame

If an SDK offers queueing helpers, queued responses should preserve caller order and should be encodable without rebuilding frame logic in user code.

## Transport Model

The transport-neutral SDK contract is intentionally scheduler-agnostic:

- borrowed transport is a first-class path
- the SDK should expose an incremental decoder and a frame handler
- owned blocking or reactor helpers are convenience layers, not the protocol boundary

The control contract should not require:

- Bitsery
- C++ object layout knowledge
- runtime-private headers
- a specific reactor, scheduler, or async framework

## Networking Rules

- Prodigy-managed container-to-container traffic stays IPv6-only.
- The SDK should not add a parallel control-plane protocol.
- The control stream is one shared framed byte stream for all current control topics.

## Supporting Documents

- [`AEGIS.md`](./AEGIS.md)
- [`INTERFACES.md`](./INTERFACES.md)
- [`WIRE.md`](./WIRE.md)
- [`README.md`](./README.md)
