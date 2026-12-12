# Runtime constraints and operations

This page is the short runtime reference. Follow task pages for procedures: [private machines](run-clusters/private-machines.md), [cloud](run-clusters/cloud.md), [inspection and update](run-clusters/inspect-and-update.md), and [removal](run-clusters/remove-cluster.md).

## Startup and state

Prodigy requires Linux kernel 7.0 or newer and fails closed on older kernels. First boot receives a seed through `--boot-json-path`, a private file; inline `--boot-json` is rejected because process arguments are visible to every local user; later boots load TidesDB state, normally from `/var/lib/prodigy/state`. A seed includes bootstrap peers, node role, and a control-socket path. Runtime network paths are explicit: `PRODIGY_HOST_INGRESS_EBPF`, optional `--netdev`, `--tunnel-ebpf`/`PRODIGY_TUNNEL_EBPF`, and internal state FDs for transitions.

## Capacity and isolation

Production placement reserves 2 logical CPU cores, 4 GiB memory, and 4 GiB storage by default. Non-production smoke clusters may use `"resourceReservation": "smoke"`. Containers run behind a seccomp floor that denies host-control operations including BPF, mount/namespace mutation, module loading, and host-time control.

### Container storage

Neuron requires Btrfs simple quotas (squota) on the machine's managed, root-owned `/containers`. On boot, it enables simple quotas only when it can prove quotas are disabled. **Enabling applies to the entire filesystem**, including the native root when it hosts `/containers`. Already active simple mode needs no change. Traditional quotas, uncertain status or failed readback block new service while existing processes remain supervised. Neuron never disables or converts existing quotas.

For the Prodigy-managed image pool, bootstrap reserves the entire 16 GiB loop file and leaves at least 16 GiB free on its backing filesystem when allocating space. Mothership growth checks the same margin. Preparation and reopening verify the loop identity and physical extents. Ordinary startup never formats a retained image, shrinks the pool or takes over an unrelated mount. Use an installed release that supports the storage preflight before requesting growth.

Neuron reports dedicated image capacity only after rechecking the mounted private loop, simple quotas and physical backing. Each fresh inventory withholds 8 GiB from the image filesystem, with a floor of zero. This **includes** 2 GiB designated for upgrades. A 16 GiB verified image filesystem therefore reports 8 GiB for container images. This leaves the separate data devices unchanged. The ordinary 4 GiB aggregate production machine reserve still applies once. Native shared roots and operator mounts do not gain the dedicated-pool marker from their size alone.

The stock receiver creates its own subvolume before Neuron can apply a limit. Neuron therefore isolates one temporary Btrfs filesystem per machine. It reserves and verifies every byte before receiving. Only its new empty anonymous backing file uses NOCOW, which disables the outer checksum for that disposable file. Inner checksumming remains enabled. The verified transfer goes into a new subvolume on the managed image pool with its full simple quota already set. Neuron compares metadata, links, attributes, sparse extents and bytes before normal ownership setup and publication.

Ordinary receives need the entire 2 GiB of staging space and a funded final image. A verified equal-size in-place update on the same machine and member may use that 2 GiB for both staging and the second image. A 64 MiB image leaves 1984 MiB for the temporary filesystem, including its metadata. The predecessor stays charged. New updates queue locally and must prove physical headroom and resolve any unfinished exchange or journal before reusing space. The compressed store and journals have no total byte limit enforced by this mechanism. A compressed size alone cannot establish whether an image will fit.

The deployer declares the full budgets in MiB. `filesystemMB` caps the writable artifact subvolume containing `rootfs` and launch metadata. It also bounds regular-file bytes at receive time. A positive `storageMB` requires a separate loop-backed Btrfs filesystem and an exact simple quota on its `data` subvolume mounted at `/storage`. The declared storage includes filesystem metadata, workload peaks, recovery space and reserve. Allow for those costs when sizing. The grant covers raw backing bytes, so a workload cannot fill the entire grant with application data.

Neuron allocates every backing file on an eligible data mount before service and verifies unshared physical extents on ext4, XFS or an already non-CoW Btrfs file. Keep the backing dedicated and avoid external discard, reflinks, snapshots or hole punching. Physical proof ends at the enrolled filesystem. Underlying thin provisioning requires separate capacity planning. Failed growth can leave a larger reserved file in place to preserve the earlier grant and its data.

A positive grant needs at least 128 MiB for each selected loop device. Disposable VDC tests must supply `storageDeviceCount` and sufficient `storageDeviceMB`, including outer filesystem overhead. A zero-device fixture or a positive grant below 128 MiB cannot launch through the direct legacy layout. A plan without a payload grant still requires a bounded root filesystem.

Runtime tests manipulate namespaces, BPF, cgroups, mounts, and containers. On macOS use the approved Apple Container launcher; on Linux use the supported disposable boundary. The [test-cluster manual flow](../dev/tests/manual/test/README.md) owns setup and cleanup.

## Updates and special modes

`updateProdigy` requires a retained `planUpgrade` operation ID, uses an approved bundle and coordinates cluster control-path recovery. `--brain-concurrency 1|2` selects the maximum follower Brains upgrading at once (default `1`); the master upgrades last, and worker Neurons remain serial. The installed Brain fleet must run version 24 or newer to honor this option. Update execution requires the configured Brain and switch majorities. See [Inspect and update a cluster](run-clusters/inspect-and-update.md) for recovery gates and legacy-fleet limits. Bundle approval, credentials, and identity are in [Security](security.md).

Mothership reaches the master Brain over SSH to its control socket (`mothershipConnectivity.kind=ssh`). The tunnel-provider system container was removed; no system-container kind remains valid, and a plan that carries one fails to decode.

For packet-path assumptions see [network packet budgets](network-packet-budgets.md); for application protocol and readiness see [workload lifecycle](understand/workload-lifecycle.md).
