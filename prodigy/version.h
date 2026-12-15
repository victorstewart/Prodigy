#pragma once

// Unified binary version for both Brain and Neuron.
// Bump this when shipping a new prodigy binary. Every *MinimumVersion gate
// must be reachable by this value; prodigy/version.gates.h asserts it.
// Version 70 is the first release that can move live workers in place (the
// protected worker bundle transition) and carries the private-retained and
// authenticated-supersession upgrade paths. The unreleased
// wip/multi-cluster-federation line numbered its binaries up to 129; when it
// resumes, renumber its binary version and gates above main's.
// Version 71 is reserved for exact operation IDs on opt-in cohort starts.
constexpr inline uint64_t ProdigyBinaryVersion = 71;

// Version 70 already confirms ordinary container launches. Only an identified
// initial cohort needs the operation ID in the launch receipt.
constexpr inline uint64_t ProdigyContainerLaunchConfirmationMinimumVersion = 70;
constexpr inline uint64_t ProdigyInitialLaunchReceiptMinimumVersion = 71;
// Earlier private builds also report 71. Handoff additionally requires the
// Brain capability and an exact current-stream Neuron bundle match.
constexpr inline uint64_t ProdigyConditionalHandoffMinimumVersion = 71;

// Versions 19 and 20 reject unknown Brain topics. This floor chooses the wire
// vocabulary only; an authenticated, current-connection acknowledgement is
// still required before capability-dependent operations may activate.
constexpr inline uint64_t ProdigyBrainUpgradeCapabilityProtocolMinimumVersion = 21;

// Retired Brain capability bits. Never reuse these values for a new
// capability: a mixed-version peer may still advertise them.
//   8 (1 << 3)         cross-cluster stateless deployment admission (min version 22)
//   16 (1 << 4)        paired source retirement (min version 23)
//   32 (1 << 5)        cluster-pair enrollment
//   64 (1 << 6)        cluster-pair operations
//   128 (1 << 7)       cluster-pair revocation
//   256 (1 << 8)       cluster-pair epoch rotation
//   512 (1 << 9)       local COUSIN service permission
//   1024 (1 << 10)     local COUSIN service permission baseline
//   8192 (1 << 13)     cross-cluster COUSIN route authority
//   16384 (1 << 14)    cross-cluster stateful data authority (min version 27)
//   32768 (1 << 15)    COUSIN service purpose
//   65536 (1 << 16)    cluster-pair private discovery
//   131072 (1 << 17)   cross-cluster qualification stateful cancellation
//   262144 (1 << 18)   remote all-masters seed bootstrap
//   524288 (1 << 19)   initial remote all-masters seed bootstrap
//   1048576 (1 << 20)  stateless deployment retirement (min version 44)
//   8388608 (1 << 23)  local topology handoff
//   16777216 (1 << 24) kv retained handoff
//   33554432 (1 << 25) kv retained handoff cancellation
//   67108864 (1 << 26) single-holder seed bootstrap (Prodigy-owned Truth reseed)
constexpr inline uint64_t ProdigyRetiredBrainCapabilityBits =
    uint64_t(8) | uint64_t(16) | uint64_t(32) | uint64_t(64) | uint64_t(128) | uint64_t(256) |
    uint64_t(512) | uint64_t(1024) | uint64_t(8192) | uint64_t(16384) | uint64_t(32768) |
    uint64_t(65536) | uint64_t(131072) | uint64_t(262144) | uint64_t(524288) | uint64_t(1048576) |
    (uint64_t(1) << 23) | (uint64_t(1) << 24) | (uint64_t(1) << 25) | (uint64_t(1) << 26);
