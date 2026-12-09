# Configuration reference

A test-cluster request needs a name, `deploymentMode: "test"`, a Brain count, a machine schema, and a `test` object with an absolute workspace root and machine count. The count must be at least the Brain count, and local/test architecture must match Mothership. The maintained [test template](../../dev/tests/manual/test/create_cluster.test.local.template.json) is canonical.

Application plans are separate from cluster configuration. They describe the deployment and pair with a Discombobulator app artifact. Every deployed application must implement the Neuron/container protocol; SDKs are optional language implementations. Use the checked-in SDK mesh plans as references, and use [Discombobulator](../discombobulator.md) for artifact requirements.

Mothership derives every numeric identity in a plan:

- A plan names its own application with a top-level `"name": "<UniqueName>"`: a string of 1-96 characters of `[A-Za-z0-9_.-]`. Mothership rejects a plan without it or with any other value. At deploy it resolves the name and reserves it if needed. A name reserved earlier with `reserveApplicationID` keeps its ID, including one set by `requestedApplicationID`.
- `config.applicationID` is removed in every form, symbolic or numeric; Mothership rejects it. Symbolic references to other applications, such as `${service:<App>/<service>}` in subscriptions and advertisements, are unchanged.
- `config.versionID` must not appear in a plan. At deploy, the master Brain assigns it: version 1 for an application's first release, then a version above every version the cluster has assigned or holds for every later release, task plans included. A release is its artifact plus its plan. Resubmitting exactly the latest release (same artifact SHA-256 and same plan) keeps its version, so a repeated submit is idempotent. Any other release, including an older one deployed again as a rollback, gets a new, higher version. The master answers only once the assignment is durable on every Brain, so a version is never given to a second release, even across a master failover.
- `tls` issues for the plan's own application, named by its top-level `name`. `tls.applicationID` is removed, and Mothership rejects it.
- `apiCredentials` declares `requiredCredentialNames` and optionally `refreshPushEnabled`. Its `applicationID` comes from the plan's `name`, and Mothership rejects a plan that sets it.
- A `stateful` section is allowed only when `isStateful` is `true`. It must not contain `clientPrefix`, `siblingPrefix`, `cousinPrefix`, `seedingPrefix`, or `shardingPrefix`. Mothership derives these role services from the application in fixed slots: clients 1, siblings 2, cousins 3, seeding 4 and sharding 5. A `neverShard` application has no sharding role.
- Every stateful application is durable. `stateful.seedingAlways` is removed, and Mothership rejects a plan that sets it.

Scalers have no plan bounds. `horizontalScalers[]` and `verticalScalers[]` entries must not contain `minValue` or `maxValue`; Mothership rejects either. Scaling grows while the scalers ask for it, until cluster resources run out. A stateless application never drops below `stateless.nBase`, and a vertical scaler never drops below the plan's own `config` resources. A stateful application starts with one shard group, or keeps its existing count, and grows one group at a time; a plan cannot pin it to a fixed number of groups. A plan may populate `horizontalScalers` or `verticalScalers`, not both; the other may be omitted or stated as `[]`.

Prodigy sets every container cgroup's `pids.max` to 4096. `config.maxPids` is removed, and Mothership rejects it as an unknown field. `config.isolatedChildMemoryMB` gives each isolated child cgroup its memory limit. `config.isolatedChildCgroups` is how many such children Neuron creates beside the main process. Set it between 1 and 64 when `isolatedChildMemoryMB` is positive, and leave it at 0 (or omit it) otherwise. Mothership and Brain admission reject any other combination.

`canariesMustLiveForMinutes` must be positive when `canaryCount` is positive. With no canaries it has no effect: omit it, state `0` (the default), or state any positive value.

Runtime paths, TCP Fast Open, capacity reservation, Btrfs quotas, and OS-update policy are documented in [Runtime](../runtime.md). Provider fields belong in the [cloud runbooks](../run-clusters/cloud.md), not generic cluster templates.
