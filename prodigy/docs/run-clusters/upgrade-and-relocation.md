# Upgrade and relocation qualification

This is a qualification guide for the current candidate. It does not authorize
an update, cluster creation, provider action, or workload move. A passing unit
test is evidence for its named invariant only; it is never real-provider or
workload-continuity evidence.

Mothership is the coordinator for every upgrade and relocation of a registered
cluster. It owns the durable operation and commands that cluster's Brains through
their authenticated control paths. The Brains remain responsible for runtime,
routing, credentials, discovery and storage fences. Start, status, resume, abort
and crash recovery must use this same Mothership owner; neither a test harness nor
a separate controller may take that authority. Every route below stays inside one
cluster authority. Independent clusters exchange only BGP routes; Prodigy has no
inter-cluster tunnel, session or workload migration.

## Candidate behavior

Bundle approval owns the bytes. It extracts `containers/plans/upgrade-compatibility.json`
from an approved bundle, computes the embedded contract and component hashes, and
rejects a contract whose declarations do not match those computed values. The
read-only command is:

```bash
mothership inspectUpgradeBundle ./prodigy.aarch64.bundle.tar.zst
```

Ordinary local builds produce the explicit `local-build-unqualified` / `unsupported`
contract. A release build can classify an already-qualified compatibility claim only
by supplying `-DPRODIGY_UPGRADE_RELEASE_POLICY=/absolute/policy.json` at CMake
configure time. That policy must name the target release and architecture, every
compatibility axis, rollback and migration protocol, resource minima, and exact
source-release contract/prodigy/Mothership hashes. The generator computes the target
component hashes from the binaries it actually packages; a policy cannot supply or
override them. Omitted, malformed, incomplete, unknown-axis, wrong-architecture, or
non-one-to-one source policies fail closed or retain the unsupported local contract.

GitHub Release metadata is a distribution classification record, not update
authorization. A future publisher should upload a versioned metadata asset that
binds the tag and immutable source revision to each architecture's bundle SHA-256,
embedded-contract SHA-256, and computed component hashes, alongside the bundle and
checksum. The current candidate has no publisher-signature verifier or configured
publisher trust root; local artifact approval proves bytes are mutually consistent,
not that a release publisher authorized them. Do not mark a policy qualified until
the source compatibility matrix and the route-specific qualification below are
recorded. The exact-source policy must declare `transportIdentityMode: "preserveClusterIdentity"`
for an in-place rollout. Current commissioned-peer mTLS observations are checked
separately; they do not prove CA overlap/rotation or executable attestation.
Per-member capacity observations bind the operation, target bundle and contract,
and required staging bytes. Each asynchronous probe measures the staging and
installation-parent filesystems, including where replacement roots are created.
Aggregate schedulable storage is not accepted as update capacity evidence.

`planUpgrade` consumes an approved target plus a fresh typed Brain observation.
Mothership persists an immutable operation-keyed admission record before dispatch.
The admitted request binds operation ID, source and target bundle digests, target
contract digest, authority generation, master UUID and boot time, and the current
observation receipt version and nonce. Brain rechecks those facts, every observed
peer's installed source digest, target bytes, and the extracted embedded target
contract before publication. It repeats the authority/source check after
asynchronous artifact proof. Legacy `updateProdigy` is rejected as an admission
bypass; admitted success and failure replies use `updateProdigyAdmitted`.
Registration of an older peer also cannot trigger an automatic bundle push or
restart. That previous version-based path bypassed both admission and serial
follower coordination and has been removed.

Protocol version 21 introduces the capability and upgrade-observation topics.
Versions 19 and 20 reject unknown topics, so the candidate sends neither topic to
those peers. They remain required commissioned members when computing complete
admission; skipping an unsupported message does not remove a peer from the gate.
A version-21 registration alone grants no feature: support still needs an explicit
acknowledgement on the current authenticated connection.

The current update owner has serial follower behavior and durable authority/recovery
receipts. This is an implementation prerequisite, not a completed live rollout
qualification. The observation proves current commissioned-peer transport identity
under the configured transport and a fresh local receipt; it does **not** prove a
candidate trust-root transition, a future CA rotation, or executable attestation.
A successful target-bound capacity probe supplies a point-in-time minimum across
the relevant filesystems; it does not reserve that space. Installed bundle digest
is an installed byte identity, not proof that an uncompromised executable is running.

An empty isolated test cluster has a narrow mechanics-qualification path. Mothership
derives eligibility from its registered `deploymentMode: "test"` configuration with
no external IPv4 boundary and a fresh zero-workload observation. An exact registered
`deploymentMode: "remote"` or `deploymentMode: "local"` cluster may likewise receive an operation-bound
`no-managed-public-workloads` receipt when that same fresh observation contains no
Mothership-managed deployment. Neither receipt claims a healthy public application
baseline. Brain checks the empty-workload condition again before publication,
including admitted plans and pending artifact requests. A late workload fences the
operation. Workload-bearing clusters require the live workload evidence and, for any
non-test cluster, the serial-upgrade release gate described below. The empty registered-cluster receipt and
the new capacity observations still require exact-artifact real-runtime qualification.

Placement policy is a durable, operation-keyed authority record for one selected
application successor. It carries a canonical eligible-machine UUID set and is
accepted only after every commissioned peer explicitly acknowledges the capability.
It supports a newer, stateless, constructive successor only. The successor's
`nFitOnMachine` consults the restored policy; unrelated applications retain normal
scheduling. Policy admission rejects stateful requests. A policy is therefore a
placement prerequisite, not a complete LAN-to-cloud migration state machine and not
a zero-downtime guarantee for arbitrary applications.

The planner may describe `sameLogicalRollout` or `logicalClusterRelocation`. Its
receipt list and input hash are planning evidence; they do not shift traffic,
replicate an application, or retire a source. A contract that could only be
satisfied by moving workloads into a separate cluster is not an executable route:
Prodigy does not migrate workloads between clusters.

## Retained runtime BPF programs

A warm upgrade can change Neuron-owned programs in two isolated test
configurations. One is an empty single-machine cluster. The other has one
Brain and a verified set of private workloads on a serial worker rollout.
Both exclude the fake public IPv4 boundary. The public serial release gate
below still requires identical runtime objects.

Both bundles must advertise `runtimeBPFHandoffVersion` 1 for the general
handoff. The target must declare a compatible data plane. Mothership binds
the complete source and target runtime inventories to the operation. Brain
and the staged worker each verify those identities. Older receivers retain
the existing balancer-only path when both support it.

Neuron inventories the XDP, TCX and netkit attachments, pins each program
pair, then records the operation in `/var/lib/prodigy/runtime-bpf-handoff.v2`.
The installed bundle selects the direction of recovery. Each exchange
requires the expected live program and a successful readback. Leave the
journal and pins in place after an interrupted operation. The next admission
retires a verified handoff after checking the active programs.

Unchanged maps retain their kernel identities. New private maps start empty.
Compatible changes to private maps that programs can only read are copied
again after a staged userspace writer exits. Changes to shared layouts,
program-writable map layouts and provider-owned objects are refused.

## Serial-upgrade release gate

This gate is permanent. Mothership accepts a `same-cluster-rollout` target only
with a passing serial-upgrade qualification receipt for that exact target
bundle and the exact source bundle being upgraded. `planUpgrade` and
`updateProdigy` both enforce it on every cluster except a registered
Mothership-owned disposable test cluster (`deploymentMode: "test"`), where
receipts are produced. No environment variable, flag or configuration
disables it. `assert_upgrade_release_gate_contract.cmake` fails the build's
test suite if the gate, its required cases or its exemption are removed or
widened.

A receipt lives beside the target bundle:

```text
<target bundle>.upgrade-qualification/<source bundle SHA-256>.<case>.receipt
```

It is canonical text bound to the target bundle, contract and release IDs, the
source bundle, contract and release IDs, and the scenario version. It also
records the probe counts and the SHA-256 of the Mothership that sealed it. Every
required case must be present: `serial-normal`, `follower-link-flap` and
`controller-crash`. Raising `ProdigyUpgradeQualificationScenarioVersion`
invalidates every older receipt. The receipt is a release artifact, not a
signature. It stops an unqualified candidate from being admitted by mistake,
but it does not authenticate a publisher.

Only `mothership sealUpgradeQualification` writes a receipt. It evaluates
journals that Mothership wrote under `<test workspace>/upgrade-qualification/`
while running its own operations:

- `probeTestCluster` sampled the application's public endpoint;
- `faultTestCluster` injected a fault;
- `updateProdigy` dispatched the operation, after journaling every machine's
  provider runtime and the running container set;
- `upgradeRolloutReport` observed typed rollout receipts and cluster completion.

At sealing, Mothership observes the provider runtimes and container set again
and checks each machine's runtime BPF and legacy balancer journals under
its provider-owned `/var/lib/prodigy`.

The harness schedules these operations and never reads or edits the journals.

A case passes only if all of the following hold:

- The cluster has three Brains and at least two workers, and every machine is
  accounted for.
- Every rollout coordinator incarnation's typed receipts satisfy the serial
  contract.
- Every worker transitioned, registered on the target and uploaded its state
  before the master transfer.
- Every follower transitioned and reached `followerReady`.
- The master transfer was issued, and Mothership then observed every Brain
  runtime-ready on the target bundle while the master reported every active
  workload fully healthy. A promoted master resumes managing workloads only
  after its inherited inventory barrier opens.
- Every public endpoint was sampled with no gap over 3 s from dispatch to
  completion, and it served before dispatch and after completion. The public
  endpoints are the cluster's registered single-address wormhole prefixes, as
  the master reports them at sealing. Applications never share the host
  network namespace, so every probe is a fresh client connection through the
  Switchboard balancer on the ingress machine.
- No probe failed, except from the injected fault's start until the
  endpoint's first success after the fault ended.
- A fault case injected exactly one fault of its mode, after the first
  `followerReady` and before the master transfer. A link flap must hit that
  first follower. A crash must hit the coordinator.
- Every machine's Prodigy process was upgraded in place: same PID, start
  time and namespaces, now running the target executable. Only the crashed
  coordinator may restart, inside its namespaces.
- The original container set is still running, except in `controller-crash`.
- With an admitted BPF delta, every machine's matching handoff is `verified` or
  `committed` for this operation. Without one, no machine holds this
  operation's handoff or an unfinished one.

The typed receipts come from the coordinating master (`upgradeRolloutReport`):
`bundleStaged`, `followerTransitionIssued`, `registration`,
`installedBundleDigestVerified`, `stateUploaded`, `authorityAcknowledged`,
`followerReady` and `masterTransferIssued`, plus `workerBundleStaged`,
`workerTransitionIssued`, `workerRegistration` and `workerStateUploaded` for
each worker. Each receipt carries a monotonic
sequence number, the member Brain and machine, the member boot, and the
authority generation. The master records each one no later than the gate that
consumed it.

Live workload evidence now replaces the planner's hard-coded rejection.
Overlap capacity, the public continuity baseline and per-workload endpoint
strategy are derived from the master's cluster report. A workload is admitted
only if it is stateless, every instance is healthy and deployed, it runs on at
least two machines, and the source and target runtime BPF objects are
identical. Any unclassified, stateful, degraded or single-machine workload
keeps admission closed.

Container storage enforcement is also an admission input. A container that
declares `storageMB` on storage whose quota the runtime cannot enforce is
refused at its next warm restart, cold restart or redeploy. A rollout that
restarts or re-adopts it would take it down.

Each Brain member therefore reports, from its Neuron, its declared-storage
containers and how many of them are unenforceable. The master also counts
non-Brain machines that host declared-storage containers outside those
observations. The planner refuses the upgrade before anything starts if any of
the following is true:

- any member reports an unenforceable container;
- any member does not report its storage backing;
- any unobserved machine hosts declared storage.

The refusal reason names the unenforceable container storage. Accepting an
active-workload interruption does not bypass this check.

## Stateful source retirement

The existing Brain authority and deployment lifecycle owners now retain a durable
retirement journal for each source container of a stateful topology change. Before
sending a destructive command, the current master must durably store the exact
source identity and receive the same authority digest from every commissioned
Brain. Every peer must prove support for the journal on its current authenticated
connection. A mixed fleet without that support cannot activate this operation.

A Neuron kill acknowledgement first becomes a new durable authority revision.
Normal destruction completion waits for that revision's peer acknowledgements.
Recovery may adopt an existing source process for destruction, but its saved
bootstrap forbids restarting a missing source. Pending and terminal journal entries
exclude the source from runtime package capture and reject delayed healthy upserts.
Follower quarantine removes routing, scheduling and serving declarations while
retaining the object needed by the destruction receipt owner. Terminal entries are
not garbage-collected: the 4096-entry limit fails closed until a generation-fenced
runtime tombstone protocol permits safe compaction. Targets that cannot read the
journal cannot receive an upgrade while it is present.

This protects retirement within one cluster. It does not transfer application data,
volume ownership or credentials. The earlier four-case local runtime
matrix exercised even/odd core changes, controller crashes, and a five-minute
healthy hold, but a later exact-artifact crash rehearsal failed. A bounded trace
found that the matrix's numeric role prefixes collapsed to one service identity.
Those earlier passes do not qualify service ownership. Collision rejection at
Mothership/Brain admission and service construction now has passing regressions.
The corrected crash rehearsal exposed a second failure: cutover selects one client
advertiser, but recovery restores older catchup plans with no client advertiser.
The candidate now binds the exact serving cohort, machine identities, selected
client, topology and desired configuration to the existing authority receipt
before cutover effects. The decision survives transition clearing; delayed runtime
reports preserve observed liveness and allocation without replacing that desired
state. Desired plans and retirement bootstraps use the existing private snapshot
sidecar, with strict matching to the public authority identity. Initial green
launches are admitted serially as catchup-only members. Recovery waits for pending
authority materialization and fresh inventory before scheduling missing targets.

Corrected crash and four-case rehearsals have passed on their recorded artifacts.
Later changes still require qualification on their own exact artifacts. Neither
this matrix nor its counters establishes acknowledged application-write continuity.

Steady memory/storage adjustments also use the durable serving decision. Capacity
reserves the larger of desired and observed allocations until Neuron reports the
applied result. An optional versioned reply on the existing resource command avoids
resetting routing merely to observe a resource change. The extended command requires
the existing current-connection, current-authority witness for an installed bundle
identical to the Brain's measured bundle. Unsupported or mixed bundle identities
remain blocked; this is not a claim of general mixed-version resource compatibility.
Legacy commands omit the observation request and receive no new reply. Lost replies
retain the reservation and use the existing desired-state retry owner.

Ordinary new-UUID replacement within a sealed steady deployment is still rejected.
Enabling it requires a durable predecessor/successor binding and a machine-bound
terminal fence; missing inventory and generic destruction callbacks are insufficient.
Same-machine Neuron stop/drain/storage handoff is an existing execution primitive,
but cross-machine writer/volume fencing remains unimplemented. These limitations
must remain visible in release qualification and cannot be bypassed by a harness.

## First hop from runtime19b

Live revision `4ba7a897dce60b9c3f52bf196fbbe1053b199a8a` restarts every follower
in one update continuation. Adding Brains does not create a canary: ordinary
bootstrap uses that old runtime's artifact, and the updater still transitions every
follower. Its authority-transfer command is internal to the update and follows the
follower transitions. The candidate's serial updater cannot change this first hop.

Existing retained-fleet recovery also cannot substitute for a single-member live
update. It requires stopped controllers and sealed inventories for the whole fleet.
The local test-provider checkpoint path permits a worker or sole Brain, not one
member of a live three-Brain cluster. Ordinary remote bootstrap stops the service
and rewrites its installation/configuration without a retained-process adoption
receipt. None of these paths proves a first hop with continuous controller quorum.
Production admission must keep that requirement distinct from uninterrupted
application traffic, and neither property may be inferred from a staged bundle.
For a production application rollout, both are required: continuous controller quorum and
uninterrupted application service.

The bounded retained-follower investigation failed its interruption gate. In the
2026-10-03 ARM rehearsal of exact legacy source `4ba7a89`, the old master evacuated
the stopped follower and cleared its desired container index before the candidate
started. Original application processes, storage and retained TCX references still
existed, but the old master's subsequent state upload contained no plans. The
request history recorded 19 successes and 50 failures. A faster baseline passed;
that cannot qualify interruption or resume. This source rehearsal also does not
substitute for the actual production x86 artifact.

A safe retained restart would require a durable member-specific hold in the old
master before stopping the member. Runtime19b exposes no such operation. Private
flag changes, reconstructed plans or a shorter test pause would bypass the owner
or conceal the failure. The external retained-restart route is therefore closed
as an unqualified first hop. New-only state must remain dormant in mixed fleets.

Production stays on runtime19b until a qualified route satisfies both requirements.
A controller gap is not a fallback.

## Existing automated evidence

Run these only against the exact candidate build being qualified.

| Evidence | Target or selector | What it covers | What it does not cover |
| --- | --- | --- | --- |
| Contract parser and pure planner | `prodigy_mothership_upgrade_contract_unit` | computed contract/component binding; unsupported/incompatible rejection; planner route selection and stated preconditions | live report facts, persistence, dispatch, provider networking, application behavior |
| Admission registry | `prodigy_mothership_upgrade_admission_registry_unit` | immutable operation identity, replay/resume, changed-observation recording, conflicting target rejection | Brain dispatch or crash recovery across real processes |
| Wire framing | `prodigy_wire_unit` | valid/truncated/trailing framing for observation, capability, admitted-update, and placement topics | semantic behavior after decoding |
| Observation and admitted-update fences | `PRODIGY_TEST_UPGRADE_ADMISSION_OBSERVATION_ONLY=1 prodigy_brain_replication_credentials_unit` | nonce/master/boot/generation/transport/staleness rejection; admitted request fence and async contract-proof rejection | positive staging and update on a real bundle/fleet |
| Placement policy | `PRODIGY_TEST_ONLY=placement-policy prodigy_brain_replication_credentials_unit` | durable-before-success ordering; failure rollback; idempotent replay/conflict; capability guard; restored selected-app eligibility; stateful rejection | actual workload movement, traffic cutover, provider capacity |
| Container retirement journal | `prodigy_container_retirement_unit` and `prodigy_container_retirement_authority_unit` | immutable source identity; monotonic terminal acknowledgement; durability failures; adoption-only recovery; pending/terminal quarantine and delayed-report rejection; cold package restoration; valid unordered-map bootstrap encodings | storage/volume transfer, WAN behavior, production traffic continuity |
| Serial-update harness contract | `prodigy_dev_serial_upgrade_runtime_qualification_unit` | launcher, case and receipt-scheduling contract checks | a completed serial update on a real cluster |
| Release gate, receipts, workload owners, evaluator | `prodigy_upgrade_release_gate_unit`, `prodigy_upgrade_release_gate_contract` | receipt log prerequisites, serial validator, workload overlap/baseline derivation, receipt format and gate, journal evaluator, no-override source contract | a live rollout; run the qualification driver for that |
| Provider host runtime | `prodigy_mothership_host_runtime_unit` | bounded host-Ring execution and deferred provider operation sequencing | a provider API result, VM lifecycle, routes, or cleanup on an account |

The existing `prodigy_dev_os_update_reimage_matrix.sh` is not currently a valid
reimage qualification path. Its timeout switches are parsed but unused, the
provider does not propagate its fake OS identity and deadline controls, and no
typed Mothership test-provider reboot/reimage operation exists. Passing unit OS
policy tests or an incidental log match does not close this runtime gate.

The full `prodigy_brain_replication_credentials_unit` also contains authority,
credential, artifact, state-upload, and recovery fixtures. Treat its results as
component evidence, not a substitute for a full workload history.

## Independent-cluster coexistence

The coexistence scenario runs two independent three-Brain `deploymentMode: "test"`
clusters that Mothership creates, faults and removes on one disposable guest. It
has passed a real local run with exact installed-bundle observations, separate
cluster UUIDs, trust roots, private prefixes and eight network namespace
identities. It observed 33 healthy reports from one cluster during the other's
bounded link-fault command, then removed both through Mothership. This is
lifecycle/isolation evidence only: the clusters share no application, link,
volume or client traffic. The hardware-before-admission readiness defect was
subsequently repaired in `10b0226`, with focused regression evidence. The scenario
must be rerun on the final candidate; the earlier pass does not qualify later code
changes.

During the fault window, the scenario calls Mothership's existing `clusterReport local`
at the provider-published control socket. Named-target reports also write refresh
state to Mothership's registry; concurrent CLI processes currently fail fast on a
TidesDB lock. The scenario does not qualify concurrent registry command handling.
An upgrade or relocation must remain under one durable Mothership coordinator and
must explicitly handle busy/retry outcomes in any external invocation layer.

The test provider must give each cluster separate network boundaries, authorities,
storage/data ownership, machine identities, and lifecycle receipts. The harness may
request ordinary Mothership operations and typed provider fault injection; it must
not create the clusters, preattach networking, copy runtime state, or repair
lifecycle after a fault. A local pass proves deterministic control-plane and
provider-boundary behavior only. It does not prove WAN routing, public DNS, cloud
NAT, capacity, image behavior, or Vultr cleanup. Those remain real-provider gates
below.

## Required qualification matrix

Every route needs a real Discombobulator-built workload and an evidence bundle that
identifies candidate bundle digests, the cluster UUID, machine UUIDs,
operation IDs, contracts, receipt versions/nonces, timestamps, and cleanup results.
Repeat each durable phase with an injected crash before and after its durable receipt:
admission record, artifact proof/publication/fsync, authority/recovery receipt,
successor readiness, traffic cutover receipt, and source retirement. Resume must
either converge to the exact recorded operation or fail closed without moving an
unrelated application.

| Route | Candidate support | Required local and real qualification; stop gates |
| --- | --- | --- |
| In-place, same logical cluster | Typed admission plus serial follower prerequisite exists. | In one disposable cluster, qualify admitted update and serial follower recovery under crash/partition faults; the separate coexistence scenario checks that faults do not affect an adjacent independent cluster. Then run the route on the intended logical cluster: stateless service continuity first, followed by a stateful profile only after its replication/fencing contract exists. Verify follower-at-a-time update, quorum throughout, authority handoff, restart/resume, rollback boundary from the contract, and source/target installed-byte observations. Test full and asymmetric partitions, stale/replayed observation/registration/update frames, old or disconnected peer capability, wrong cluster/role/UUID, expired/revoked/rotated credentials, and CA/leaf rotation. Stop on any duplicate writer, lost durable receipt, unbounded retry, or admission after stale evidence. |
| Same logical cluster, LAN to cloud; cloud to cloud | Placement policy can constrain a stateless constructive successor. No relocation coordinator or traffic-move protocol exists. | First demonstrate selected-app-only placement between two admitted machine pools under the same cluster authority, with typed network faults between the pools. Before a real LAN-to-Vultr or cloud-to-cloud application move, prove scoped L3/L4 control and service paths, no host-network mutation, NAT directionality, IPv4/IPv6 routes, MTU/PMTU, DNS TTL/caching, TLS/SNI/client identity, service discovery, and endpoint reachability in both directions. Hold overlap capacity for destination-before-source retirement. Verify source stays live until destination health and client continuity are observed. Repeat partitions (including one-way/asymmetric), source/destination crash at each receipt, stale peer identity, credential rotation/revocation, and provider cleanup. Stateful and arbitrary-app zero-downtime moves are blocked: require a declared bridge, replicated volume history, writer lease/fence, promotion, rollback, and source-retirement proof. |

For every route, record request/response topic identities and peer TLS verification
results. Key possession authenticates the peer credential; it does not attest to the
binary. Do not infer expiry, revocation, rotation, or compromise resistance from a
successful handshake alone.

Virtual datacenter and unit evidence can exercise deterministic failures, but cannot
qualify WAN routing, provider NAT, real DNS propagation, cloud capacity, VM/image
behavior, host-key trust, or provider cleanup. Those require bounded real-provider
evidence for the exact route and candidate.

Migration between independent clusters and cross-cluster database replication are
not supported. Independent clusters exchange only BGP routes.

### G6 physical ingress evidence — 2026-10-18

BYO IPv4 BGP ingress was qualified at `23.144.200.49:19090`. That is ingress
evidence only. Earlier typed local-boundary qualification also established three
exact registered KVM-backed VM owners for a `deploymentMode: local` cluster.
