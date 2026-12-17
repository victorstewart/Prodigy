# Mothership CLI reference

Run `mothership help` for the complete command list. The core lifecycle commands are:

```text
createCluster [json|-|@path]
clusterReport [target]
deploy [target] [json|-|@path] [container blob] [--submit-only|--wait[=seconds]]
applicationReport [target] [application]
containerLogs [target] [application] [maximum bytes]
updateProdigy [target] [binary or bundle]
removeCluster [name|clusterUUID]
```

Targets are `local`, a cluster name, or a cluster UUID where supported. JSON arguments accept inline content, `-` for standard input, or `@path`. Use `@file` in scripts to avoid shell quoting and preserve plan readability.

`deploy` against a test cluster returns once the Brain accepts the plan; against other clusters it waits for the deployment's outcome. `--submit-only` always returns on acceptance. `--wait` always waits for the outcome, so a deployment the Brain fails after accepting it, such as a halted in-place update, fails the command with the Brain's reason. The wait is bounded: `--wait` waits at most 1800 seconds and `--wait=<seconds>` sets the bound. Past it, or if the Brain's stream ends first, the command fails and names the deployment and the last progress the Brain reported.

A compressed container blob may be at most 256 MiB. It travels to the cluster in one Prodigy message frame, which is capped at 268435456 bytes (256 MiB) including the deployment plan sent with it. This is Prodigy's permanent artifact limit. `deploy` and `compareDeploymentPlan` refuse a larger blob before reserving or transferring anything, naming the blob size and the limit.

Additional commands manage provider credentials, machine schemas, budgets, application ID reservations, routable subnets, DNS bindings, TLS vault factories, and API credentials. Follow the task pages before invoking those operations.

For a geographic fleet, use `registerPublicIPv6FleetPool <canonical-ipv6-/40>`
at bootstrap. Use `queryPublicIPv6FleetPool` to read the pool or pass a
cluster name or UUID to see its derived /48. The normal `createCluster`
operation assigns new sites. See [geographic fleets](../run-clusters/cloud.md#geographic-fleets).
