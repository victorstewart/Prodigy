# C SDK

Rebuild the application and library together for C ABI 12. Pairing bodies use version 2. The eight-byte Aegis pairing hash covers only the 16-byte secret. The startup record always includes the background child descriptor, with `-1` when absent.

`prodigy_neuron_hub.h` is the full C SDK surface. It covers:

- transport-neutral startup decode (`PRDPAR04`) and control-frame handling
- pairings by name and role: each `prodigy_pairing` names the peer application
  (`peer_application_name`), the paired service's role
  (`prodigy_service_role`: clients, siblings, cousins, seeding, sharding) and
  its shard groups, then the port, secret and address; key a pairing by
  `(peer_application_name, role, service_shard_group)`, or by `secret` for one
  pairing, with `prodigy_pairing_peer_is` for the common check
- the container's own identity at startup: `application_name`, `own_roles`,
  `shard_group`, `shard_groups` and `own_services`
- outbound ACK, ready (with the resize adoption declaration), resize answer (`prodigy_neuron_hub_adopt_resource_delta`, `_reject_`, `_defer_`), and statistics helpers
- portable paired-service Aegis helpers for pairing hash, TFO bytes, and frame encrypt/decrypt

Start here:

1. [`examples/aegis_roundtrip.c`](./examples/aegis_roundtrip.c)
   Small standalone paired-service example using `prodigy_aegis_session`, deterministic TFO bytes, and one encrypt/decrypt cycle.
2. [`examples/mesh_pingpong.c`](./examples/mesh_pingpong.c)
   Current control-plane reference example that loads startup state, reacts to live pairings (dialling only the advertiser's `clients` service, matched by name and role), counts `resourceDelta` requests (it declares no resize adoption, so the Neuron applies each grant itself), ACKs `credentialsRefresh`, and only signals ready after the IPv6 mesh exchange succeeds. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.

Installed-package boundary:

- `find_package(ProdigySDKC REQUIRED CONFIG)`
- link `Prodigy::SdkC`
- the installed package bootstraps its Aegis and gxhash dependencies through the SDK's shipped depofile inventory

Supporting files:

- [`examples/README.md`](./examples/README.md)
- [`../INTERFACES.md`](../INTERFACES.md)
- [`../WIRE.md`](../WIRE.md)
- [`../AEGIS.md`](../AEGIS.md)
