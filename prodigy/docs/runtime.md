# Runtime constraints and operations

This page is the short runtime reference. Follow task pages for procedures: [private machines](run-clusters/private-machines.md), [cloud](run-clusters/cloud.md), [inspection and update](run-clusters/inspect-and-update.md), and [removal](run-clusters/remove-cluster.md).

## Startup and state

Prodigy requires Linux kernel 7.0 or newer and fails closed on older kernels. First boot receives a seed through `--boot-json-path`, a private file; inline `--boot-json` is rejected because process arguments are visible to every local user; later boots load TidesDB state, normally from `/var/lib/prodigy/state`. A seed includes bootstrap peers, node role, and a control-socket path. Runtime network paths are explicit: `PRODIGY_HOST_INGRESS_EBPF`, optional `--netdev`, `--tunnel-ebpf`/`PRODIGY_TUNNEL_EBPF`, and internal state FDs for transitions.

## Capacity and isolation

Production placement reserves 2 logical CPU cores, 4 GiB memory, and 4 GiB storage by default. Non-production smoke clusters may use `"resourceReservation": "smoke"`. Btrfs-backed `/containers` can use squota for storage limits and metrics. Containers run behind a seccomp floor that denies host-control operations including BPF, mount/namespace mutation, module loading, and host-time control.

Runtime tests manipulate namespaces, BPF, cgroups, mounts, and containers. On macOS use the approved Apple Container launcher; on Linux use the supported disposable boundary. The [test-cluster manual flow](../dev/tests/manual/test/README.md) owns setup and cleanup.

## Updates and special modes

`updateProdigy` requires a retained `planUpgrade` operation ID, uses an approved bundle and coordinates cluster control-path recovery. `--brain-concurrency 1|2` selects the maximum follower Brains upgrading at once (default `1`); the master upgrades last, and worker Neurons remain serial. The installed Brain fleet must run version 24 or newer to honor this option. Update execution requires the configured Brain and switch majorities. See [Inspect and update a cluster](run-clusters/inspect-and-update.md) for recovery gates and legacy-fleet limits. Bundle approval, credentials, and identity are in [Security](security.md).

Mothership reaches the master Brain over SSH to its control socket (`mothershipConnectivity.kind=ssh`). The tunnel-provider system container was removed; no system-container kind remains valid, and a plan that carries one fails to decode.

For packet-path assumptions see [network packet budgets](network-packet-budgets.md); for application protocol and readiness see [workload lifecycle](understand/workload-lifecycle.md).
