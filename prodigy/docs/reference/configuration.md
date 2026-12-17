# Configuration reference

A test-cluster request needs a name, `deploymentMode: "test"`, a Brain count, a machine schema, and a `test` object with an absolute workspace root and machine count. The count must be at least the Brain count, and local/test architecture must match Mothership. The maintained [test template](../../dev/tests/manual/test/create_cluster.test.local.template.json) is canonical.

Any `createCluster` request may add `"managementEndpoint": {"address": "<IPv6>", "port": <1-65535>}`. The address must be a global unicast IPv6 literal (2000::/3) and both fields are required. Mothership generates and pins the keys; the request carries none. Once the seed is reachable over the bootstrap path, Mothership sends the cluster's half to the master Brain, and `createCluster` fails if the Brain refuses it. Without the field, control stays on the existing SSH or local socket path. The cluster listing shows the endpoint address and port, never its keys.

Application plans are separate from cluster configuration. They describe the deployment and pair with a Discombobulator app artifact. Every deployed application must implement the Neuron/container protocol; SDKs are optional language implementations. Use the checked-in SDK mesh plans as references, and use [Discombobulator](../discombobulator.md) for artifact requirements.

Mothership derives every numeric identity in a plan:

- A plan names its own application with a top-level `"name": "<UniqueName>"`: a string of 1-96 characters of `[A-Za-z0-9_.-]` that does not start with a digit, so a deployment selector never reads it as a deployment ID. Mothership rejects a plan without it or with any other value. At deploy it resolves the name and reserves it if needed. A name reserved earlier with `reserveApplicationID` keeps its ID, including one set by `requestedApplicationID`.
- `config.applicationID` is removed in every form, symbolic or numeric; Mothership rejects it. Subscriptions and advertisements name a service as `${service:<App>/<role>}` or `${service:<App>/<role>.groupN}`, where the role is `clients`, `siblings`, `cousins`, `seeding` or `sharding`. Mothership resolves a role for any reserved application, stateful or stateless, and rejects any other service name with its reason. A referenced name that is not reserved yet is reserved at deploy, so deploy order does not matter; deploy prints `warning: application <App> referenced by <plan> has no deployment` for each referenced application without one, and `applicationReport` lists subscriptions whose application has no deployment.
- `config.versionID` must not appear in a plan. At deploy, the master Brain assigns it: version 1 for an application's first release, then a version above every version the cluster has assigned or holds for every later release, task plans included. A release is its artifact plus its plan. Resubmitting exactly the latest release (same artifact SHA-256 and same plan) keeps its version, so a repeated submit is idempotent. Any other release, including an older one deployed again as a rollback, gets a new, higher version. The master answers only once the assignment is durable on every Brain, so a version is never given to a second release, even across a master failover.
- `tls` issues for the plan's own application, named by its top-level `name`. `tls.applicationID` is removed, and Mothership rejects it.
- `apiCredentials` declares `requiredCredentialNames` and optionally `refreshPushEnabled`. Its `applicationID` comes from the plan's `name`, and Mothership rejects a plan that sets it.
- A `stateful` section is allowed only when `isStateful` is `true`. It must not contain `clientPrefix`, `siblingPrefix`, `cousinPrefix`, `seedingPrefix`, or `shardingPrefix`. Mothership derives these role services from the application in fixed slots: clients 1, siblings 2, cousins 3, seeding 4 and sharding 5. A `neverShard` application has no sharding role.
- Every stateful application is durable. `stateful.seedingAlways` is removed, and Mothership rejects a plan that sets it.

A stateless plan may populate only one scaler array. Its replica floor is `stateless.nBase`. Each resource's floor is its configured base.

A stateful plan scales through vertical CPU, memory and storage upscale rules. A fired rule grows its resource in place when every member's machine has room, otherwise by moving members to machines where the larger shape fits, otherwise by requesting a larger authorized machine and waiting. A shard group is added only when a rule fires on a resource that already fills the largest authorized machine shape (off-cloud and in test clusters, the largest machine the fleet offers). A budget that blocks a larger authorized shape is a request, never a reason to add a group. A `neverShard` store never adds a group. On shared CPUs a CPU rule raises each member's shared grant (its `cpu.max` ceiling and `cpu.weight` floor, see [runtime](../runtime.md)) in place by `increment` cores' worth of millicores, bounded by the machine's cores and the shared pool, while the worker count it implies holds; a step that changes the worker count builds a new cohort, as a dedicated-CPU step does. Mothership refuses stateful horizontal rules; Prodigy disables and reports any rule without an evaluation interval. A CPU `increment` may not exceed 65,535 logical cores.

Scalers have no plan bounds. Mothership rejects `minValue` and `maxValue` on every rule.

## Per-container sizes and child limits

Use JSON integers for these `config` fields. For each base size, choose one unit and specify the field only once. Mothership converts 1 GB to 1,024 MB. The ranges include both endpoints.

| Base size | MB field and range | GB field and range |
| --- | --- | --- |
| Memory | `memoryMB` 1–65,536 | `memoryGB` 1–64 |
| Storage | `storageMB` 0–1,048,576 | `storageGB` 0–1,024 |
| Filesystem | `filesystemMB` 1–1,024 | `filesystemGB` 1 |

Prodigy sets every container cgroup's `pids.max` to 4096. `config.maxPids` is removed, and Mothership rejects it as an unknown field.

For isolated children, set `config.isolatedChildMemoryMB` to 1–1,024 MB per child and `config.isolatedChildCgroups` to 1–64. Both fields default to zero. If either is zero, the other must also be zero.

For a single forked child that works in the background, such as writing a copy of the process’s state, set `config.backgroundChildMemoryPercent` to 1–50. The resulting share of the container's memory, rounded down to whole MB, must be at least 64 MB. The default of 0 disables the background cgroup.

- **Memory:** the child's `memory.max` is that share of `memoryMB`, its `memory.high` is seven eighths of that, and it has no swap. Both are rewritten whenever the container's memory changes in place. The share itself may change in place, but adding or removing the cgroup needs a new container.
- **CPU and processes:** the child holds one process and runs on `cpu.idle`, so it uses only CPU the main process leaves unused inside the container's grant.
- **Starting the child:** the container receives the cgroup as `backgroundChildCgroup` (-1 when absent) and starts the child into it with `CLONE_INTO_CGROUP`.
- **OOM kills:** an OOM kill there stops only the child. Neuron logs it as "background child OOM-killed" and counts it.
- **Metrics:** the child's working set and the container's peak usage while the child runs are separate metrics. Memory samples taken while the child is running stay out of memory scaling, unless it has run for longer than one 300-second scaler window.
- **Crash-backoff handoff:** before storage passes to a successor, Neuron kills whatever remains anywhere in the predecessor's slice (the background child or isolated children) and waits for the slice to empty.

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
