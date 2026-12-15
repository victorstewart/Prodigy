# Prodigy SDK Fixtures

This directory holds the shared binary fixture corpus for the native SDK runtimes.

## Format

- `manifest.json` is the versioned index.
- `.bin` files are raw wire bytes.
- `../versioning.json` is the source of truth for fixture and wire version metadata.
- The manifest records `manifestVersion`, `wireSeries`, `wireProtocolVersion`, `fixtureCorpusVersion`, the startup object magic tags, the declared bump policy, the per-fixture kind/topic/size/`sha256` entries, and a `malformed` list of decoder/file/name/reason/size/`sha256` entries.

## Scope

The corpus currently includes:

- startup objects
- standalone credential objects
- control-topic payloads
- full outer frames with deterministic zero-filled padding
- deterministic Aegis vectors for paired-service SDK layers
- `malformed/*.bin`: invalid pairing payloads, `PRDPAR03` startup records, single-holder notices and stateful-member-retired notices, each derived from a valid fixture with one defect; every SDK's tests iterate the manifest's `malformed` list and assert the named decoder (`pairingPayload`, `containerParameters`, `singleHolderNotice` or `statefulMemberRetiredNotice`) rejects each file

## Canonical Values

Every SDK checks these values for the wire protocol version in [the fixture manifest](manifest.json).

- pairings (`payload.*_pairing.activate.bin`, `frame.*_pairing.activate.bin`): `version = 1`, `activate = 1`, role `clients` (`1`), `service_shard_group = 2`, port `3210`, `secret` bytes `0x00..0x0f`, `address` bytes `0x20..0x2f`, `pairing_token = 0x0003010000000003`
  - subscription: `peer_shard_group = 2`, peer `"Inventory"` (64-byte payload)
  - advertisement: `peer_shard_group = 0xFFFFFFFF`, peer `"Gateway"` (62-byte payload)
- `payload.single_holder.holder.bin` (16 bytes): `version = 2`, role `clients`, `is_holder = 1`, `shard_group = 2`, `generation = 7`
- `payload.stateful_member_retired.notice.bin` (77 bytes): `version = 2`, `sequence = 9`, `container_uuid` bytes `0x40..0x4f`, `address` bytes `0x50..0x5f`, `shard_group = 2`, `replacement_container_uuid` bytes `0x60..0x6f`, `replacement_address` bytes `0x70..0x7f`; the 25-byte ack fixture echoes `sequence = 9` and `container_uuid`
- `startup.container_parameters.full.bin` (`PRDPAR03`): `uuid` bytes `0x80..0x8f`, `memory_mb = 512`, `storage_mb = 1024`, `logical_cores = 2`, `isolated_child_cgroups = [7]`, `background_child_cgroup = 8`, `neuron_fd = 3`, `low_cpu = 4`, `high_cpu = 5`, `application_name = "Inventory"`, `own_roles = 0x16`, `shard_group = 2`, `shard_groups = 4`, `own_services = [{clients, 2, 3210}, {siblings, 2, 3211}]`, one subscription pairing and one advertisement pairing equal to the two pairing fixtures (tail form, `activate` implied), `private6 = fd42::/64`, `just_crashed = 0`, `datacenter_unique_tag = 23`, `flags = [44, 55, 66]`, the credential bundle of `startup.credential_bundle.full.bin`, `deployment_id = 0x0005000000000009`, `task_attempt_number = 1`

The pairing bodies match the C++ reference encoder in [`../../pairing.wire.h`](../../pairing.wire.h) byte for byte.

## Regeneration

Run the control-plane fixture generator:

```bash
node --experimental-strip-types prodigy/sdk/fixtures/generate.ts
```

The generator rewrites `manifest.json`, validates the emitted control-plane bytes with the TypeScript runtime, and refreshes the checked-in startup/control `.bin` files.

The Aegis fixtures are deterministic vectors validated by the Rust SDK tests:

- `aegis.hash.demo.bin`
- `aegis.tfo.demo.bin`
- `aegis.frame.demo.bin`

Those vectors are specified in [`../AEGIS.md`](../AEGIS.md).

If fixture bytes, manifest shape, or startup magic tags change, bump the appropriate field in [`../versioning.json`](../versioning.json) first. The policy is documented in [`../VERSIONING.md`](../VERSIONING.md).

After regenerating fixtures, re-run the shared compatibility matrix from the Prodigy repo root:

```bash
prodigy/sdk/compatibility_matrix.sh
```

That command is the canonical local conformance pass for the checked-in SDK implementations. It also reruns `fixtures/generate.ts` and fails closed if regeneration would change the checked-in corpus.

## Intended Consumers

Each runtime test layer should read these files directly instead of re-embedding its own demo blobs.

- C: standalone self-test or future unit harness
- Rust: unit tests
- Go: package tests
- Python: self-test or pytest
- TypeScript: Node self-test or future test runner
