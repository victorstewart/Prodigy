# Mixed-version serial-upgrade runtime qualification

## Status

This scenario is the **hard Prodigy release gate** for in-place upgrades. A
`same-cluster-rollout` target is admitted on any non-test cluster only with a
passing receipt for every case below. The receipts must name this exact target
bundle and this exact source bundle. See
[upgrade-and-relocation.md](../../docs/run-clusters/upgrade-and-relocation.md#serial-upgrade-release-gate).

The driver runs one case per disposable test cluster of five machines:
three Brains (the coordinating master and two followers) and two workers.
Scenario version 3 requires both workers, because worker transitions are part
of the in-place rollout. Scenario version 4 also bounds the masterless
interval (see below).

The driver runs one case per disposable test cluster:

```bash
prodigy_dev_serial_upgrade_runtime_qualification.sh SOURCE_PRODIGY SOURCE_MOTHERSHIP \
   TARGET_BUNDLE SOURCE_BUNDLE APP_PLAN APP_ARTIFACT OPERATION_ID \
   serial-normal|follower-link-flap|controller-crash [tls|aegis-x25519-v1]
```

The last argument is the test cluster's `internalTransportProfile`. It
defaults to `tls`, the `createCluster` default. A live worker moves in place
only through the bound worker transition, which needs transport credentials:
on `tls` the worker's staging acknowledgement carries no transition
capability and the master fails the update with "worker staging
acknowledgement lacks bound transition capability".

The harness performs these steps:

1. Requests `planUpgrade`.
2. Registers the wormhole prefix `198.18.0.1/32` through Mothership, deploys
   the app with a wormhole on it, and starts a sequential `probeTestCluster`
   stream of fresh connections to that public address. Every probe crosses the
   Switchboard balancer on the ingress machine. The driver needs the fake IPv4
   boundary and an explicit `PRODIGY_DEV_ALLOW_BPF_ATTACH=1`.
3. Dispatches `updateProdigy`.
4. Polls `upgradeRolloutReport` until Mothership observes the master transfer
   and every Brain runtime-ready on the target bundle, with every active
   workload fully healthy as the master reports it.
5. Asks Mothership to `sealUpgradeQualification`.

For the fault cases, it calls `faultTestCluster` once, at the first
`followerReady` receipt:

- `follower-link-flap` runs two 1 s link flaps on that follower;
- `controller-crash` performs a 2 s whole-machine crash of the coordinator.

Mothership owns every observation journal and the evaluation. The harness only
schedules Mothership operations.

Implemented owners:

- Typed per-member rollout receipts come from the coordinating master
  (`pullUpgradeRolloutReport`). They are validated against the serial contract
  by `prodigyValidateSerialRolloutReceipts`.
- Live overlap capacity, public continuity baseline and endpoint strategy are
  derived from the master's cluster report
  (`mothership.upgrade.workload.h`).
- Mothership-owned journals and the evaluator are in
  `prodigy/upgrade.qualification.h`.
- Serial worker transitions record typed receipts in the same log
  (`workerBundleStaged`, `workerTransitionIssued`, `workerRegistration`,
  `workerStateUploaded`, report version 2). The validator allows one worker
  in flight, never overlaps a worker with a follower, requires each worker to
  register on the target digest, and requires every worker's state upload
  before the master transfer.
- In-place continuity is Mothership evidence. Just before dispatch,
  `updateProdigy` journals every provider runtime (PID, start time, mount,
  network and cgroup namespaces, SHA-256 of `/proc/PID/exe`) and the running
  container set. The seal observes them again. Every machine must keep its
  process and namespaces and run the target executable; the container set
  must be unchanged. Only the crashed coordinator in `controller-crash` may
  restart, inside the same namespaces, and only that case may reschedule
  containers.
- Master reachability is Mothership evidence. Every `upgradeRolloutReport`
  journals whether it reached an active master of the cluster; the master
  owns Mothership's control socket, so a failed connect or a non-master
  answer is a sample with no reachable master. Samples may be at most
  3 s apart from dispatch to completion. Every receipt records the
  provable masterless interval (`masterlessAtLeastMs`: first to last
  consecutive sample without a master) and the conservative one
  (`masterlessAtMostMs`: between the reachable samples around it).
  serial-normal fails when the provable interval exceeds
  `PRODIGY_BRAIN_MOTHERSHIP_LISTENER_REBIND_DELAY_MS`. A planned handoff is
  make-before-break: the designated successor is elected and has replaced
  the old master's control listener before it acknowledges the relinquish,
  and the old master forfeits only after every acknowledgement. No election
  or heartbeat timeout lies on that path, so the successor's rebind delay is
  the only interval with no listening master. The fault cases record their
  interval without this bound.
- The seal checks `primary-balancer-handoff.v1` and `runtime-bpf-handoff.v2`
  in each machine's provider-owned `/var/lib/prodigy`. An admitted change
  requires the matching journal to be `verified` or `committed` for this
  operation and target on every machine. The public three-Brain case
  requires identical runtime objects, so an unfinished handoff or a journal
  for this operation fails qualification.
- Mixed-version peer observation fails closed. Storage evidence travels only
  in request version 3 (`ProdigyUpgradeAdmissionPeerResponse`). An older peer
  ignores that request, so the observation stays incomplete. A report older
  than version 6 cannot prove container storage enforcement and is refused
  while any deployment is active.
- `faultTestCluster CLUSTER digest INDICES DURATION_MS 0 0 0` arms a bounded
  post-exec bundle digest mismatch for the last dispatched operation. While
  armed, a named machine running the target registers with the source digest.
  The master revokes its registration credit with "local post-exec bundle
  digest mismatch". When the duration ends, the provider removes the
  descriptor and the Neuron drops its control stream, so its next
  registration is fresh and matches.

Still open:

- No end-to-end run has passed yet. Main refuses host-network applications,
  so the only client path is a wormhole on the fake IPv4 boundary, and the
  test provider needs `bpftool` for that boundary. The nuc1 build host has no
  `bpftool`, so `createCluster` fails there before any rollout.
- Step 4 below has its fault operation (`faultTestCluster ... digest`) but no
  driver case or evaluator rule yet. It is not a required case.
- A source release that predates typed rollout receipts cannot produce a
  qualifying run, because its coordinator emits no receipts. The live
  `runtime19b` coordinator also restarts every follower in one continuation.
  See "First hop from runtime19b" in the upgrade guide. The gate has **no
  exception** for such a source: no pinned digest, operator acknowledgement,
  journaled hop or flag admits it. Such a cluster is replaced by a fresh
  install with data export and restore, not upgraded in place. The source
  contract rejects any bootstrap or acknowledgement path, any digest literal
  in the gate, any change to the gate helper's signature or call sites, and
  any return beyond its three.
- Binary version 70 is the first release that can move live workers in
  place. The master refuses an update with live workers unless both the
  running source and the target support the protected worker bundle
  transition (`ProdigyWorkerBundleTransitionBindingMinimumVersion`).
  A version 69 source is therefore a pre-receipt source and takes the
  fresh-install policy above. That policy is unchanged and is not an
  exception. The qualification's source bundle must be built at version 70
  or later.

## Required qualification once admission is available

Inputs are a source release pair, target release pair, one signed/approved
target bundle, and a Discombobulator-built stateless ping application. The
application plan names its application with the top-level
`"name": "HarnessApp.40"`, the harness application that
`prodigy_dev_harness_application_name` gives. Mothership derives the numeric
application ID and assigns the version (1 for this first deployment), so the plan carries no `config.versionID`. The
scenario must use the Mothership-owned test provider throughout.

1. Bootstrap three Brains and two workers on the admitted source release. Deploy the app through
   `mothership deploy`. Start a continuous Mothership `probeTestCluster`
   sample stream and record successful and failed samples, plus
   `applicationReport` snapshots. Require at least one healthy deployment
   before upgrade.

2. Submit the approved target with `updateProdigy`. Capture typed upgrade
   receipts, rather than infer ordering from sleeps. Require:
   `bundleStaged`, exactly one `followerTransitionIssued`, that follower's
   authenticated registration, verified target installed-bundle digest, state
   upload, and durable authority ACK before issuing the other follower. The
   report must identify peer/machine and monotonically ordered receipt IDs.

3. At `follower1Ready`, run one bounded `faultTestCluster` link flap against
   follower 1. In a separate run, crash the current controller at the same
   receipt. Require no second follower transition before the affected
   controller/reconnect path has re-established the first follower's digest,
   inventory, and authority receipt. The app probe stream may have bounded
   failures during a deliberate partition, but it must regain service and the
   application report must not become failed.

4. At the same first-follower gate, inject a test-provider-owned
   `postExecBundleDigestMismatch` for follower 1. Require no
   `follower2TransitionIssued`, no `masterTransferred`, and an explicit
   mismatch reason. Clear the bounded fault only through its Mothership
   operation; then require a fresh matching registration, inventory upload,
   and durable ACK before progress.

5. Permit follower 2 only after step 2's predicates repeat. Require
   `masterTransferred` only after both followers are ready, then require the
   old master to restart and the final cluster report to show all three
   Brains healthy and reporting the verified target installed-bundle digest. Require the probe stream to contain
   successes before and after the handoff and the application report to remain
   non-failed.

The candidate Brain already has diagnostic events for follower send, follower
reboot, and relinquish
([brain.h](../../brain/brain.h),
[brain.h](../../brain/brain.h),
[brain.h](../../brain/brain.h)).
They are useful diagnostics, but not a typed runtime-qualification interface.

## Blocking gaps and smallest owner changes

1. **Mixed release admission / first hop.** The harness rejects a bootstrap
   Prodigy that is not the sibling of its Mothership
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh)).
   `updateProdigy` also accepts only a bundle compiled into that Mothership's
   approval contract
   ([mothership.cpp](../../mothership/mothership.cpp)).
   Add a typed source/target admission record and a source-release-compatible
   Mothership path before attempting `live19b -> candidate`. Do not weaken
   the sibling or approval checks in a scenario script.

2. **Event-driven scheduling.** The harness now runs concurrent probes while
   `updateProdigy` is outstanding, but cannot safely schedule a fault at a
   durable follower receipt. Its existing generic fault sequence still starts
   after recovery
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh),
   [same file](../../dev/tests/prodigy_dev_netns_harness.sh)).
   Extend Mothership's typed rollout reporting and then add a receipt wait and
   a fault action keyed to that receipt. It should still invoke only
   `faultTestCluster` and `probeTestCluster`.

3. **Typed proof.** `clusterReport` currently lets the harness count healthy
   and runtime-ready machines, while the Brain's stage presentation is
   descriptive. Add typed per-member fields: source/target bundle digest,
   authenticated registration incarnation, inventory-upload receipt,
   authority-ACK generation/digest, and transition sequence. These fields are
   needed to prove the canary and to select the controller fault target.

4. **Digest mismatch fault.** Existing `faultTestCluster` exposes only
   `link|crash|flap`
   ([mothership.cpp](../../mothership/mothership.cpp)).
   `recoverTestClusterBundle` cannot replace a Brain in a three-Brain
   cluster: recovery only admits a worker after all Brains
   ([recovery header](../../mothership/mothership.virtual.datacenter.recovery.h)).
   Add a bounded Mothership test-provider bundle-digest observation fault that cannot
   be reached in production and is cleared by a new authenticated registration.
   It must not be implemented as harness filesystem mutation.

5. **Continuity evidence.** The normal driver now collects bounded Mothership
   probe and application-report samples while `updateProdigy` runs. The older
   `deploy_ping_after_fault` path remains later than its generic fault sequence
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh),
   [same file](../../dev/tests/prodigy_dev_netns_harness.sh)).
   The event-driven extension must run probes and application reports during
   the update and preserve their timestamped outcomes.

Items 2, 3 and 5 are now implemented: receipt-scheduled faults, typed
per-member receipts, and Mothership-journaled continuity evidence. Item 1
is closed by policy: a source that predates typed receipts is never upgraded
in place. Item 4 has its bounded
Mothership fault operation; its driver case is not yet required.
