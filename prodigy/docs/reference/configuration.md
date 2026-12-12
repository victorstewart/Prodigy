# Configuration reference

A test-cluster request needs a name, `deploymentMode: "test"`, a Brain count, a machine schema, and a `test` object with an absolute workspace root and machine count. The count must be at least the Brain count, and local/test architecture must match Mothership. The maintained [test template](../../dev/tests/manual/test/create_cluster.test.local.template.json) is canonical.

Any `createCluster` request may add `"managementEndpoint": {"address": "<IPv6>", "port": <1-65535>}`. The address must be a global unicast IPv6 literal (2000::/3) and both fields are required. Mothership generates and pins the keys; the request carries none. Once the seed is reachable over the bootstrap path, Mothership sends the cluster's half to the master Brain, and `createCluster` fails if the Brain refuses it. Without the field, control stays on the existing SSH or local socket path. The cluster listing shows the endpoint address and port, never its keys.

Application plans are separate from cluster configuration. They describe the deployment and pair with a Discombobulator app artifact. Every deployed application must implement the Neuron/container protocol; SDKs are optional language implementations. Use the checked-in SDK mesh plans as references, and use [Discombobulator](../discombobulator.md) for artifact requirements.

Mothership derives every numeric identity in a plan:

- A plan names its own application with a top-level `"name": "<UniqueName>"`: a string of 1-96 characters of `[A-Za-z0-9_.-]`. Mothership rejects a plan without it or with any other value. At deploy it resolves the name and reserves it if needed. A name reserved earlier with `reserveApplicationID` keeps its ID, including one set by `requestedApplicationID`.
- `config.applicationID` is removed in every form, symbolic or numeric; Mothership rejects it. Symbolic references to other applications, such as `${service:<App>/<service>}` in subscriptions and advertisements, are unchanged.
- `config.versionID` must not appear in a plan. At deploy, the master Brain assigns it: version 1 for an application's first release, then a version above every version the cluster has assigned or holds for every later release, task plans included. A release is its artifact plus its plan. Resubmitting exactly the latest release (same artifact SHA-256 and same plan) keeps its version, so a repeated submit is idempotent. Any other release, including an older one deployed again as a rollback, gets a new, higher version. The master answers only once the assignment is durable on every Brain, so a version is never given to a second release, even across a master failover.
- `tls` issues for the plan's own application, named by its top-level `name`. `tls.applicationID` is removed, and Mothership rejects it.
- `apiCredentials` declares `requiredCredentialNames` and optionally `refreshPushEnabled`. Its `applicationID` comes from the plan's `name`, and Mothership rejects a plan that sets it.
- A `stateful` section is allowed only when `isStateful` is `true`. It must not contain `clientPrefix`, `siblingPrefix`, `cousinPrefix`, `seedingPrefix`, or `shardingPrefix`. Mothership derives these role services from the application in fixed slots: clients 1, siblings 2, cousins 3, seeding 4 and sharding 5. A `neverShard` application has no sharding role.
- Every stateful application is durable. `stateful.seedingAlways` is removed, and Mothership rejects a plan that sets it.

Stateful deployments may combine horizontal and vertical scalers. Horizontal growth adds one shard group at a time when sharding is enabled. A stateless plan may populate only one scaler array. Its replica floor is `stateless.nBase`. Each resource's floor is its configured base.

A stateful vertical upscale may specify `maxValue`, an absolute limit per member. Both `increment` and `maxValue` must be positive integers, up to 65,535 logical cores for CPU or 4,294,967,295 MiB for memory or persistent storage. A maximum must be at least the corresponding `config.nLogicalCores`, `config.memoryMB` or `config.storageMB`. Fractional shared CPU requests round up for this comparison. All explicit maxima for one resource must agree. Omission on another rule for that resource leaves its cap in force. Without any explicit maximum, capacity and placement constraints still apply.

Mothership rejects `minValue` everywhere and rejects `maxValue` on horizontal, stateless or downscale rules. Upgrade readers before sending a capped plan. Earlier interval-aware readers reject the maximum tag.

Prodigy sets every container cgroup's `pids.max` to 4096. `config.maxPids` is removed, and Mothership rejects it as an unknown field. `config.isolatedChildMemoryMB` gives each isolated child cgroup its memory limit. `config.isolatedChildCgroups` is how many such children Neuron creates beside the main process. Set it between 1 and 64 when `isolatedChildMemoryMB` is positive, and leave it at 0 (or omit it) otherwise. Mothership and Brain admission reject any other combination.

## Single holder per shard group

`stateful.writerMode` decides who other applications are paired with. There is no other plan key for it.

- **`allMasters`.** Every member is paired with every subscriber.
- **`localSingleWriter`** (the default when `writerMode` is omitted). Every member declares its shard group's `clients` role and gets its port at launch. Prodigy chooses one holder per shard group at random among healthy members:
  - Only the holder is paired with subscribers of other applications.
  - Pairings with members of the same application (`siblings`, `seeding`, and any other subscriber of the same application) still reach every member.
- **Moves.** When the holder dies, fails health, is retired, replaced or drained, is updated in place, or loses its machine's control stream for about 5 s, Prodigy moves the role:
  1. It revokes every pairing between the old holder and other applications.
  2. It bumps the group's generation and persists it with the master authority.
  3. It pairs the new holder.
- **What members see.** Each member receives a `singleHolder` notice for its group's `clients` role with its own status and the generation (see the [SDK wire](../../sdk/WIRE.md)).
- **Versions.** A successor must keep `allMasters` (or not) like every live version of its application.

`canariesMustLiveForMinutes` must be positive when `canaryCount` is positive. With no canaries it has no effect: omit it, state `0` (the default), or state any positive value.

Runtime paths, TCP Fast Open, capacity reservation, Btrfs quotas, and OS-update policy are documented in [Runtime](../runtime.md). Provider fields belong in the [cloud runbooks](../run-clusters/cloud.md), not generic cluster templates.
