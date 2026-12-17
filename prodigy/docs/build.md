# Build Prodigy

Prodigy is source-built. There are no published binary releases yet. The future distribution location is the [GitHub Releases page](https://github.com/victorstewart/prodigy/releases); an evaluation bundle may accompany a checkout while that distribution path is being established.

## Choose a build path

| Goal | Current path |
|---|---|
| Run an SDK example | Follow the language command in the [SDK quickstart](../sdk/README.md). No privileged runtime is required. |
| Build a container artifact | Build Discombobulator with Cargo, then follow [its artifact guide](discombobulator.md). |
| Build Prodigy and Mothership | Run `tools/build-evaluation.sh`; it remains candidate documentation until clean-room verification is recorded. |
| Run a test cluster | Use the [test-cluster boundary](../dev/tests/manual/test/README.md), never an ambient host. |

Clone the source:

```bash
git clone https://github.com/victorstewart/prodigy.git
cd prodigy
```

## Requirements

- CMake and Clang for the Prodigy/Mothership build (the pinned development image provides the tested toolchain).
- Rust and Cargo for Discombobulator; `curl` and `sha256sum` for the pinned Depos bootstrap.
- Linux for runtime, container, namespace, cgroup, BPF, and filesystem work.
- Provider CLIs only for cloud runbooks: `aws`, `az`, `gcloud`, or `curl`/`jq` for Vultr.

Build Discombobulator directly:

```bash
cargo build --release --manifest-path prodigy/discombobulator/Cargo.toml
```

The C++ project uses committed Depos recipes and configuration under `depos.project.cmake`, `depofiles/`, and `prodigy/{mothership,brain,neuron,iaas}/`. The repository wrapper is `tools/build-evaluation.sh`; package its output with `tools/package-evaluation.sh`. Treat both as candidate interfaces until their clean-room result is recorded.

## Runtime prerequisites

Mothership raises its process soft open-file limit to at least 16,384 before
starting an operation, using TidesDB's public limit helper. The launching shell
must have a hard `nofile` limit of at least 16,384; a systemd launcher can set
`LimitNOFILE=16384`. Mothership rejects an insufficient effective limit before
opening a registry. This provides recovery headroom for the cluster and
provider-credential registries while retaining their short exclusive-lock scopes.

Prodigy and Basics use the same checksummed [TidesDB fork](https://github.com/victorstewart/tidesdb/commit/c958a26b6a979df0695d1efa60f8c040c028c23b).
It includes upstream 10.3.0 at `0a02953`, with the fix for value-log reclamation
during a concurrent flush. Both recipes set `TIDESDB_ALLOW_ROOT=ON` for services
that own their stores as root. The fork defaults to OFF. Prodigy still keeps
new values inline.

Recovery removes validated header-only segments before adopting files into its
fixed table, so idle reopens do not accumulate them.
The 4,096-segment limit still applies to retained data-bearing or damaged files.
Mothership leaves segment cleanup to TidesDB and keeps its descriptor policy
separate from that storage limit.

Prodigy runtime and test-cluster paths require Linux kernel 7.0 or newer. Hosts that run Prodigy need TCP Fast Open enabled:

```bash
sudo sysctl -w net.ipv4.tcp_fastopen=3
```

Persist it through your host sysctl configuration:

```text
net.ipv4.tcp_fastopen = 3
```

Kernel enablement permits TFO; runtime paths must still use TFO-capable sockets where required.

## Enter the macOS development guest

Source builds and privileged evaluation packaging run in the required Apple Containers Linux guest, not on macOS. Use your own instance file rather than a maintainer-specific path:

```bash
APPLE_LINUX_DEV_LAUNCHER=/path/to/apple-linux-dev/bin/dev-container
INSTANCE=/path/to/your-prodigy-instance.json
"$APPLE_LINUX_DEV_LAUNCHER" run "$INSTANCE" -- \
  "$APPLE_LINUX_DEV_LAUNCHER" exec "$INSTANCE" -- env \
  PRODIGY_DEV_TEST_BOUNDARY=apple-container \
  PRODIGY_DEV_APPLE_CONTAINER_ID="$(jq -r .name "$INSTANCE")" \
  bash
```

The guest is created for that shell and destroyed when it exits; outputs that
must survive belong on the mounted checkout. Inside that shell, navigate to the mounted checkout and run `tools/build-evaluation.sh` and `tools/package-evaluation.sh`. The selected instance must satisfy the Apple Container and guest-only authorization checks enforced by the test launcher; those instance flags never authorize macOS BPF operations.

## Privileged test boundary

Runtime tests may manipulate network namespaces, bridges, veth pairs, BPF/XDP/TC hooks, cgroups, loop devices, Btrfs images, bind mounts, and container roots. Root privileges alone are insufficient.

On macOS, enter through [`prodigy_dev_test_cluster.sh`](../dev/tests/prodigy_dev_test_cluster.sh), which selects the approved Apple Container boundary. On an ordinary Linux workstation, use a KVM-accelerated disposable guest; a dedicated sacrificial runner may provide the required marker. The [test-cluster guide](../dev/tests/manual/test/README.md) owns those instructions and cleanup behavior. Do not run privileged test clusters directly on an unverified host.
