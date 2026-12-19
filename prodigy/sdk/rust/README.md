# prodigy-sdk

Rust SDK for the Prodigy neuron/container control protocol and paired-service Aegis helpers.

- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `6`

The crate keeps transport ownership with the caller by default. Borrowed-fd integration is the primary model; blocking helpers remain optional convenience paths.

The crate surface is split into:

- transport-neutral control-plane types and `NeuronHub`
- portable Aegis helpers under `prodigy_sdk::aegis`
- opinionated pairing-driven helpers under `prodigy_sdk::opinionated`
- optional Tokio integration under `prodigy_sdk::tokio_support`

Pairings and identity:

- Each pairing arrives as one `Pairing` record (`AdvertisementPairing` and `SubscriptionPairing` are aliases) carrying the peer's `peer_application_name`, the paired service's `role` (`ServiceRole::Clients`, `Siblings`, `Cousins`, `Seeding` or `Sharding`), `service_shard_group`, `peer_shard_group` (`NO_SHARD_GROUP` when stateless), `port`, `secret` and `address`.
- A subscription names the advertiser and its service. An advertisement names the subscriber and the receiving member’s own service. The peer group belongs to the peer in either direction.
- Key pairing tables by `(peer_application_name, role, service_shard_group)`, or by `secret` for one specific pairing. The DNS resolver is the peer named `"DNS"` with role `Clients`.
- Live pairings use version 2 (47 bytes plus the peer name). Startup pairings use 45 bytes plus the name. The eight-byte Aegis hash uses gxhash64 over the 16 secret bytes alone.
- `ContainerParameters` (startup magic `PRDPAR04`) carries this member's own `application_name`, `own_roles` bitmask (`holds_role(...)`), `shard_group`, `shard_groups` and `own_services`, plus the startup pairing arrays.
- `Dispatch::single_holder(hub, role, shard_group, generation, is_holder)` reports single-holder status; `NeuronHub::single_holder_state(role, shard_group)` returns the latest.
- Decoders reject malformed or truncated pairing, single-holder and retirement frames with an `io::Error`.

Core features:

- `DefaultDispatch` for no-op callback handling
- `NeuronHub::handle_bytes(...)` for decode-and-dispatch in one step
- `NeuronHub::declare_resize_adoption(timeout_seconds)` to answer resizes with `adopt_resource_delta`, `reject_resource_delta` or `defer_resource_delta`, and `NeuronHub::with_credentials_refresh_ack()` for the credentials ACK policy
- `NeuronHub::queue_ready()` plus `NeuronHub::drain_outbound_bytes()` for ready/queued outbound writes without manual frame building
- `aegis::AegisSession` (built from a `Pairing`; its side is an `aegis::AegisRole`) for pairing hash, TFO bytes, and AEGIS-128L frame encode/decode
- `opinionated::AegisStream` and `opinionated::PairingBook` for the higher-level paired-service flow
- `tokio_support::TokioReactor` and `TokioNeuron::with_auto_acks()` behind the optional `tokio` feature for a reactor-style Tokio integration where the neuron socket is just one event source among others

Licensed under Apache-2.0.

Recommended example order:

- [`examples/aegis_roundtrip.rs`](./examples/aegis_roundtrip.rs)
  Current transport-neutral Aegis quickstart. It starts from a `SubscriptionPairing`, builds TFO bytes, encrypts one frame, and decrypts it on the peer side.
- [`examples/mesh_pingpong.rs`](./examples/mesh_pingpong.rs)
  The advertiser calls `runtime_ready().await?` after binding its listener. The subscriber calls it before waiting for a pairing, then calls `ready().await?` after three successful exchanges. The subscriber recognizes its pairing by the advertiser's application name and the `clients` role. Submit both deployment plans with `mothership deploy ... --submit-only` and check both applications with `applicationReport`. The subscriber can initialize while the advertiser starts.
- [`examples/opinionated_aegis_roundtrip.rs`](./examples/opinionated_aegis_roundtrip.rs)
  Higher-level paired-service example using `PairingBook` and `AegisStream`.

Build the transport-neutral Aegis example with:

`cargo run --example aegis_roundtrip`

Build the mesh example binary with:

`cargo build --example mesh_pingpong --features tokio`

Build the opinionated Aegis example with:

`cargo run --example opinionated_aegis_roundtrip`
