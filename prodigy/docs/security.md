# Security model

Prodigy minimizes credential spread and keeps bootstrap authority explicit.

## Core rules

- Remote cluster control is SSH key-only.
- Local provider credentials are used for bootstrap.
- Runtime machines should use provider-native identity where available.
- Application containers receive only the credentials explicitly delivered through the runtime protocol.
- Provider adapters should operate with the least authority needed to create, repair, and destroy machines in their cluster scope.

## Provider identity model

| Provider | Runtime identity model |
|---|---|
| AWS | EC2 instance profiles / IMDS rather than long-lived static AWS keys. |
| Azure | Cluster-scoped user-assigned managed identity rather than copied local Azure credentials. |
| GCP | Attached service account rather than propagated local `gcloud` user credential. |
| Vultr | Static API-key material; keep it local, ignored, restricted by source IP where possible, and scoped to dedicated automation use. |

## Bootstrap credentials

Bootstrap credentials should be treated as operator credentials, not application credentials. They are used to create provider resources, attach machine identity, install Prodigy, and form the initial cluster.

After bootstrap, runtime machines should rely on provider-native identity where the provider supports it.

## Application credentials

Application containers should receive only credentials explicitly delivered through the runtime protocol. The credential set should match the application service identity and should not inherit broad provider bootstrap authority by default.

Every deployment plan must declare `apiCredentials` with an explicit
`requiredCredentialNames` array. Mothership derives the credential set's
application from the plan's top-level `name` and rejects a plan that sets
`apiCredentials.applicationID`. Use `[]`
only when the application needs no API credentials. This declaration is the
application's dependency manifest; review it alongside the Discombobulator image
recipe. Prodigy cannot discover secrets hidden in arbitrary application files.
Do not embed credential material in images, build arguments, or deployment plans.

Register material separately with `mothership upsertApiCredentialSet`, using a
restricted input file or stdin. Brain checks that every declared credential is
registered, has a provider and material, is currently active, has not expired or
reached its sunset time, and is permitted to reach that container. It checks again
before launch. DNS management credentials remain in their control-plane owner;
declaring one as an application credential does not authorize its delivery.

Nonempty dependency lists must set `refreshPushEnabled: true`; Prodigy rejects
plans that disable delivery of required credential rotations. This delivers
registered rotations; it does not renew credentials. Credential
expiry notices are durably cataloged and delivered for required credentials at
the seven-day warning threshold and again when expired; acknowledgement and
resolution are tracked separately from credential delivery. Managed TLS
certificates use their separate certificate-renewal lifecycle. Recovery and
queued launches use the same validation as new admission. An older stored plan
without a declaration remains readable but cannot launch another container;
submit an explicit dependency policy before resuming that deployment.

## Bundle update signatures

Prodigy update bundles are intended to be signed with Ed25519 before in-place rollout. CI should produce the bundle plus a raw 64-byte `prodigy.sig`; the master Brain should attach the bundle and signature when pushing to peers; receivers should verify the signature against a pinned public key before writing and transitioning to the new bundle.

The pinned-key path is not currently wired into the shipping Prodigy build. Do not treat bundle-signature verification as active until that verification path is connected to the update flow.

Signature verification still matters when the transport is private: VPNs and SSH protect transport and identity, but signatures also catch insider mistakes and payload corruption before a fleet update.

## SSH access hardening

Managed remote cluster control is SSH key-only.

- Every cluster that Mothership reaches over SSH gets its own ed25519 bootstrap key, generated at `createCluster`. Mothership and that cluster's Brains use only that key for its machines. `createCluster` rejects a supplied `bootstrapSshKeyPackage`, and accepts `bootstrapSshPrivateKeyPath` only when the cluster declares adopted machines.
- An adopted machine cannot carry the cluster key before Mothership first reaches it. The request that adopts it (`createCluster` or `setLocalClusterMembership`) may name an operator key, cluster-wide through `bootstrapSshPrivateKeyPath` or per machine through `sshPrivateKeyPath`. Mothership uses that key once, only to append the cluster's public key to the machine's `authorized_keys`, and then checks that the cluster key logs in. The operator key path is not stored in the cluster record and is never sent to the cluster.
- Provider-created machines get an sshd drop-in that is read before the distribution's settings:
  - `AuthenticationMethods publickey`;
  - no password, keyboard-interactive or empty-password logins;
  - root login by key only, and only when root is the bootstrap user.

  sshd restarts only after `sshd -t` validates the whole configuration.
- Not yet built: restricting sshd by source address. Machines are reached over their public address, both from Mothership and from Brains that bootstrap new machines, and Brain egress addresses change as Brains come and go. A static `AllowUsers` list would lock Brain-driven provisioning out. The restriction needs Brain-to-new-machine SSH over the private underlay, plus Mothership's source prefixes carried to the Brains in a versioned configuration field.

Further hardening paths:

- OpenSSH CA-signed user certificates with short lifetimes and constrained sudoers entries for lifecycle commands.
- Provider command-session systems such as GCP OS Login or AWS SSM-style APIs, so lifecycle work can use centralized IAM and audit logs instead of inbound SSH.

## Mothership connectivity

Cluster records support only `mothershipConnectivity.kind=ssh`; omitted connectivity is SSH. The tunnel-provider connectivity kind, its gateway and its system container were removed. A stored cluster record that still names `tunnelProvider` fails closed when Mothership loads it, with a message naming the removed connectivity; recreate that cluster with SSH connectivity. Brain state that carries a tunnel-provider configuration is rejected at load, and the retired wire topics are refused.

A cluster created with a `managementEndpoint` is controlled through that public IPv6 address and port first. The connection runs the existing AEGIS transport (Noise with a PSK, then AEGIS-128L records) and additionally proves both static keys, so only the Mothership that created the cluster and that cluster's Brain can complete it. At `createCluster` Mothership generates its own static key, the cluster's static key and the PSK, keeps its half in the registry with the same care as bootstrap SSH private keys, and delivers the cluster's half to the master Brain over the bootstrap path; Mothership wipes its copy of the cluster's private key once the Brain accepts it. If the endpoint is unreachable, times out or fails authentication, Mothership logs one line and falls back automatically to SSH and the master's unix control socket. Bootstrap control never uses the endpoint, and dev and test clusters keep SSH or the local socket unless created with one.

## Cleanup and residual resources

Provider cleanup should remove or account for:

- instances;
- volumes/disks;
- templates;
- NICs;
- IP addresses;
- VPCs/VNets/subnets;
- resource groups or tags used for run ownership.

Runbooks should record post-cleanup checks for residual resources.
