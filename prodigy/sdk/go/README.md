# prodigy-sdk (Go)

Transport-neutral Go module for the Prodigy neuron/container control protocol.

- Module path: `github.com/victorstewart/prodigy/prodigy/sdk/go/v2`
- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `6`

The module keeps socket ownership external by default so applications can integrate the decoder and frame builders into their own netpoll or goroutine model.

Pairings and identity:

- Each pairing arrives as one `Pairing` record (`AdvertisementPairing` and `SubscriptionPairing` are aliases) carrying the peer's `PeerApplicationName`, the paired service's `Role` (`ServiceRoleClients`, `ServiceRoleSiblings`, `ServiceRoleCousins`, `ServiceRoleSeeding` or `ServiceRoleSharding`), `ServiceShardGroup`, `PeerShardGroup` (`NoShardGroup` when stateless), `Port`, `Secret` and `Address`. `DecodePairingPayload` and `EncodePairingPayload` handle the frame body.
- A subscription names the advertiser and its service. An advertisement names the subscriber and the receiving member’s own service. The peer group belongs to the peer in either direction.
- Key pairing tables by `(PeerApplicationName, Role, ServiceShardGroup)`, or by `Secret` for one specific pairing. The DNS resolver is the peer named `"DNS"` with role `ServiceRoleClients`.
- Live pairings use version 2 (47 bytes plus the peer name). Startup pairings use 45 bytes plus the name. The eight-byte Aegis hash uses gxhash64 over the 16 secret bytes alone.
- `ContainerParameters` (startup magic `PRDPAR04`) carries this member's own `ApplicationName`, `OwnRoles` bitmask (`HoldsRole(...)`), `ShardGroup`, `ShardGroups` and `OwnServices`, plus `IsolatedChildCgroups`, `TaskAttemptNumber` and the startup pairing arrays. The wire's `deployment_id` is read and discarded.
- The optional `SingleHolderDispatch.SingleHolder(hub, role, shardGroup, generation, isHolder)` reports single-holder status; `NeuronHub.SingleHolderState(role, shardGroup)` returns the latest.
- Decoders reject malformed or truncated pairing, single-holder and retirement frames with an error.

For ergonomic goroutine-based integration, the module now also includes:

- `Reactor[T]` for generic app/neuron event multiplexing
- `Reactor.Sink()` for feeding app events back into the same reactor from pairing callbacks or other goroutines
- `AttachNeuron(...)` for treating an initialized `NeuronHub` as one reactor source
- `SubscriptionPairing.Target()` and `AdvertisementPairing.PeerAddr()` for turning pairing payloads into `netip` addresses
- `AegisSession` (built from a `Pairing`; its side is an `AegisRole`) for transport-neutral paired-service encrypt/decrypt, pairing hash derivation, and TFO payload construction
- `examples/aegis_roundtrip/main.go` for the minimal pairing-driven secure exchange example
- `examples/mesh_pingpong/main.go` for the minimal service-mesh pingpong example
- `examples/mesh_pingpong.advertiser.deployment.plan.v1.json` and `examples/mesh_pingpong.subscriber.deployment.plan.v1.json` for the matching mesh plans

Recommended example order:

1. `examples/aegis_roundtrip/main.go`
   Standalone Aegis quickstart with pairing hash, TFO bytes, and one encrypt/decrypt cycle.
2. `examples/mesh_pingpong/main.go`
   Current control-plane reference example with startup pairings, live updates, ACK policy, and ready signaling. The subscriber recognizes its pairing by the advertiser's application name and the `clients` role. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.

Example shape:

```go
reactor := neuronhub.NewReactor[meshEvent]()
dispatch := &meshDispatch{sink: reactor.Sink()}
hub, _ := neuronhub.NewNeuronHub(dispatch, nil)
neuron, _ := reactor.AttachNeuron(hub.WithAutoAcks())

reactor.Once(meshEvent{Kind: eventSubscriberPong}, func() error {
   return runSubscriberPing(pairing)
})
```

Verification:

- `go test ./...`
- `go run ./examples/aegis_roundtrip`
- `go run ./examples/mesh_pingpong`

Licensed under Apache-2.0.
