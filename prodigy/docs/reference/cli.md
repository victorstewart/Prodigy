# Mothership CLI reference

Run `mothership help` for the complete command list. The core lifecycle commands are:

```text
createCluster [json|-|@path]
clusterReport [target]
compareDeploymentPlan [target] [json|-|@path] [accepted Bitsery plan path]
deploy [target] [json|-|@path] [container blob] [--submit-only|--wait[=seconds]]
applicationReport [target] [application]
containerLogs [target] [application] [maximum bytes]
updateProdigy [target] [binary or bundle]
removeCluster [name|clusterUUID]
```

Targets are `local`, a cluster name, or a cluster UUID where supported. JSON arguments accept inline content, `-` for standard input, or `@path`. Use `@file` in scripts to avoid shell quoting and preserve plan readability.

## Plan comparison and placement

`compareDeploymentPlan` compares a JSON plan with an accepted Bitsery plan and exits nonzero on a mismatch. It resolves application names and can reserve application IDs. It skips version reservation and does not check placement or compare container blobs.

Before sending the blob, `deploy` asks Brain to estimate capacity. If fewer than the requested base and surge instances fit in total, the command fails. The estimate uses an inflated base target, so machine and rack limits can still prevent placement at the requested size. This check runs after version assignment. There is no standalone placement preview.

A compressed container blob may be at most 256 MiB. It travels to the cluster in one Prodigy message frame, which is capped at 268435456 bytes (256 MiB) including the deployment plan sent with it. This is Prodigy's permanent artifact limit. `deploy` refuses a larger blob before reserving or transferring anything, naming the blob size and the limit.

## Deployment waits

- By default, `dev` and registered test clusters return on acceptance. Other targets wait for an outcome for up to 1,800 seconds after acceptance.
- `--submit-only` returns on acceptance for any target.
- `--wait` waits for an outcome for up to 1,800 seconds after acceptance. Use `--wait=<seconds>` for a limit of 1 to 86,400 seconds. A rejected deployment fails the command with Brain’s reason. A timeout reports the deployment ID and last progress. A timeout or an early stream closure fails the command without cancelling the deployment.

An already accepted duplicate can return `duplicate=1 ready=unverified` even with `--wait`. Check `applicationReport` for the current state.

## Other commands

Additional commands manage provider credentials, machine schemas, budgets, application ID reservations, routable subnets, DNS bindings, TLS vault factories, and API credentials. Follow the task pages before invoking those operations.

For a geographic fleet, use `registerPublicIPv6FleetPool <canonical-ipv6-/40>`
at bootstrap. Use `queryPublicIPv6FleetPool` to read the pool or pass a
cluster name or UUID to see its derived /48. The normal `createCluster`
operation assigns new sites. See [geographic fleets](../run-clusters/cloud.md#geographic-fleets).
