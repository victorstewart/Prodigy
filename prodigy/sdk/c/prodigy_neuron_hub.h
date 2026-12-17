/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

#ifndef PRODIGY_NEURON_HUB_H
#define PRODIGY_NEURON_HUB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PRODIGY_NEURON_HUB_SDK_VERSION_MAJOR 1u
#define PRODIGY_NEURON_HUB_SDK_VERSION_MINOR 0u
#define PRODIGY_NEURON_HUB_SDK_VERSION_PATCH 0u
#define PRODIGY_NEURON_HUB_SDK_VERSION_STRING "1.0.0"
#define PRODIGY_NEURON_HUB_WIRE_SERIES "WIRE_V2"
#define PRODIGY_NEURON_HUB_WIRE_PROTOCOL_VERSION 5u
#define PRODIGY_NEURON_HUB_ABI_VERSION 11u
/* Decoder limits shared by every Prodigy SDK. A frame larger than
 * PRODIGY_MAX_MESSAGE_FRAME_BYTES (the neuron's own control-frame ceiling) is
 * rejected before its body is buffered, and a collection count is rejected
 * before any allocation when it exceeds PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS or
 * when the remaining payload is too short to encode that many elements. */
#define PRODIGY_MAX_MESSAGE_FRAME_BYTES (256u * 1024u * 1024u)
#define PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS (16u * 1024u)
/* The single-holder notice body: exactly 16 bytes, little-endian, packed:
 * version u8 (2), role u8 (1-5), is_holder u8 (0/1), reserved u8 (0),
 * shard_group u32, generation u64 (never 0). */
#define PRODIGY_SINGLE_HOLDER_NOTICE_VERSION 2u
#define PRODIGY_SINGLE_HOLDER_NOTICE_BYTES 16u
/* A stateless application's service, or a peer that has no shard group. */
#define PRODIGY_NO_SHARD_GROUP 0xFFFFFFFFu
/* Application names are 1-96 bytes of [A-Za-z0-9_.-]. */
#define PRODIGY_MAX_APPLICATION_NAME_BYTES 96u
#define PRODIGY_MAX_ISOLATED_CHILD_CGROUPS 64u
/* The pairing body (topics 4 and 5): version u8 (1), activate u8 (0/1),
 * role u8 (1-5), reserved u8 (0), service_shard_group u32,
 * peer_shard_group u32, port u16, secret u128, address u128,
 * pairing_token u64, name_length u8 (1-96), peer_application_name. */
#define PRODIGY_PAIRING_FRAME_VERSION 1u
#define PRODIGY_PAIRING_FRAME_FIXED_BYTES 55u
#define PRODIGY_AEGIS_ALIGNMENT 16u
#define PRODIGY_AEGIS_HEADER_BYTES 24u
#define PRODIGY_AEGIS_MAX_FRAME_BYTES (2u * 1024u * 1024u)
#define PRODIGY_AEGIS_MIN_FRAME_BYTES 48u
#define PRODIGY_AEGIS_NONCE_BYTES 16u
#define PRODIGY_AEGIS_PAIRING_HASH_SEED INT64_C(0x4d595df4d0f33173)
#define PRODIGY_AEGIS_TAG_BYTES 16u

typedef enum prodigy_result {
  PRODIGY_RESULT_AGAIN = 1,
  PRODIGY_RESULT_OK = 0,
  PRODIGY_RESULT_EOF = -1,
  PRODIGY_RESULT_IO = -2,
  PRODIGY_RESULT_PROTOCOL = -3,
  PRODIGY_RESULT_ARGUMENT = -4,
  PRODIGY_RESULT_MEMORY = -5
} prodigy_result;

typedef enum prodigy_container_topic {
  PRODIGY_CONTAINER_TOPIC_NONE = 0,
  PRODIGY_CONTAINER_TOPIC_PING = 1,
  PRODIGY_CONTAINER_TOPIC_PONG = 2,
  PRODIGY_CONTAINER_TOPIC_STOP = 3,
  PRODIGY_CONTAINER_TOPIC_ADVERTISEMENT_PAIRING = 4,
  PRODIGY_CONTAINER_TOPIC_SUBSCRIPTION_PAIRING = 5,
  PRODIGY_CONTAINER_TOPIC_HEALTHY = 6,
  PRODIGY_CONTAINER_TOPIC_MESSAGE = 7,
  PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA = 8,
  PRODIGY_CONTAINER_TOPIC_DATACENTER_UNIQUE_TAG = 9,
  PRODIGY_CONTAINER_TOPIC_STATISTICS = 10,
  /* 11 carried the retired resource delta ack; never reused, and parsing
   * rejects it. */
  PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH = 12,
  PRODIGY_CONTAINER_TOPIC_WORMHOLES_REFRESH = 13,
  PRODIGY_CONTAINER_TOPIC_RUNTIME_READY = 14,
  /* 15-22, 24-26 and 29-36 are not SDK topics (30-36 are Prodigy-internal);
   * frame parsing rejects them. */
  /* Neuron -> container stateful-store authority, source cut and proof
   * recovery. The SDK accepts them and ignores the body. */
  PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SEED_AUTHORITY = 23,
  PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SOURCE_CUT = 27,
  PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_PROOF_RECOVERY = 28,
  PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED = 37,
  /* Neuron -> container only: this member's status for one of its
   * single-holder advertisements. */
  PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER = 38,
  /* Neuron -> container only: the member's shard group and the deployment's
   * current shard-group count, sent when the count grows. No reply; the SDK
   * accepts it and ignores the body. */
  PRODIGY_CONTAINER_TOPIC_STATEFUL_SHARD_GROUPS = 39,
  /* 40 is container -> Neuron recovery progress, which no SDK sends yet. */
  /* One encoded conditional handoff, relayed to a member of a group with
   * conditional routing. The SDK accepts it and ignores the body. */
  PRODIGY_CONTAINER_TOPIC_CONDITIONAL_HANDOFF = 41
} prodigy_container_topic;

typedef struct prodigy_neuron_hub prodigy_neuron_hub;

typedef struct prodigy_u128 {
  uint8_t bytes[16];
} prodigy_u128;

typedef struct prodigy_bytes {
  uint8_t *data;
  size_t size;
} prodigy_bytes;

typedef struct prodigy_message_frame {
  prodigy_container_topic topic;
  prodigy_bytes payload;
} prodigy_message_frame;

typedef struct prodigy_frame_decoder {
  uint8_t *data;
  size_t size;
  size_t capacity;
} prodigy_frame_decoder;

typedef struct prodigy_ip_address {
  uint8_t bytes[16];
  uint8_t is_ipv6;
} prodigy_ip_address;

typedef struct prodigy_ip_prefix {
  prodigy_ip_address address;
  uint8_t cidr;
} prodigy_ip_prefix;

typedef struct prodigy_string_pair {
  prodigy_bytes key;
  prodigy_bytes value;
} prodigy_string_pair;

/* The one role numbering every Prodigy application sees, mirroring
 * ProdigySDK::ServiceRole (prodigy/sdk/cpp/prodigy_service_role.h). Zero and
 * 6-255 are invalid on the wire. */
typedef enum prodigy_service_role {
  PRODIGY_SERVICE_ROLE_CLIENTS = 1,
  PRODIGY_SERVICE_ROLE_SIBLINGS = 2,
  PRODIGY_SERVICE_ROLE_COUSINS = 3,
  PRODIGY_SERVICE_ROLE_SEEDING = 4,
  PRODIGY_SERVICE_ROLE_SHARDING = 5
} prodigy_service_role;

/* One of this member's own advertised services. */
typedef struct prodigy_own_service {
  prodigy_service_role role;
  uint32_t shard_group;
  uint16_t port;
} prodigy_own_service;

/* A pairing as this container sees it. In a subscription pairing the peer is
 * the advertiser: its application, the role it advertises and its group. In an
 * advertisement pairing the peer is the subscriber's application; role and
 * service_shard_group say which of this container's own services it is for,
 * and peer_shard_group is the subscriber's own group. Both directions use this
 * one record; startup pairings have activate 1.
 *
 * pairing_token is transitional and opaque. Only the Aegis pairing hash reads
 * it; applications must not, and it will be removed. */
typedef struct prodigy_pairing {
  uint8_t activate;
  prodigy_service_role role;
  uint32_t service_shard_group;
  uint32_t peer_shard_group;
  uint16_t port;
  prodigy_u128 secret;
  prodigy_u128 address;
  uint64_t pairing_token;
  uint8_t peer_application_name_length;
  /* NUL-terminated for convenience; the length is authoritative. */
  char peer_application_name[PRODIGY_MAX_APPLICATION_NAME_BYTES + 1u];
} prodigy_pairing;

typedef prodigy_pairing prodigy_advertisement_pairing;
typedef prodigy_pairing prodigy_subscription_pairing;

/* Which end of a pairing an Aegis session is. */
typedef enum prodigy_pairing_side {
  PRODIGY_PAIRING_SIDE_NONE = 0,
  PRODIGY_PAIRING_SIDE_ADVERTISER = 1,
  PRODIGY_PAIRING_SIDE_SUBSCRIBER = 2
} prodigy_pairing_side;

typedef struct prodigy_aegis_frame_header {
  uint32_t size;
  prodigy_u128 nonce;
  uint32_t encrypted_data_size;
} prodigy_aegis_frame_header;

typedef struct prodigy_aegis_session {
  prodigy_u128 secret;
  uint64_t pairing_token;
  prodigy_pairing_side side;
} prodigy_aegis_session;

#define PRODIGY_RESOURCE_DELTA_VERSION 2u
#define PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES 256u
/* A request (or an answer without a reason) is exactly this long. */
#define PRODIGY_RESOURCE_DELTA_FIXED_BYTES 37u

/* One resize operation on PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, both
 * directions. The Neuron sends phase REQUEST with the target; the container
 * answers with the same delta_id and ADOPTED (what it now uses; it may answer
 * more than once as adoption progresses), REJECTED, or DEFERRED (grant fine,
 * adoption pending). */
typedef enum prodigy_resource_delta_phase {
  PRODIGY_RESOURCE_DELTA_PHASE_REQUEST = 0,
  PRODIGY_RESOURCE_DELTA_PHASE_ADOPTED = 1,
  PRODIGY_RESOURCE_DELTA_PHASE_REJECTED = 2,
  PRODIGY_RESOURCE_DELTA_PHASE_DEFERRED = 3
} prodigy_resource_delta_phase;

typedef enum prodigy_resource_delta_cpu_mode {
  PRODIGY_RESOURCE_DELTA_CPU_MODE_DEDICATED = 0,
  PRODIGY_RESOURCE_DELTA_CPU_MODE_SHARED = 1
} prodigy_resource_delta_cpu_mode;

/* Why a store rejected or deferred: unspecified; RELAUNCH_REQUIRED (only a
 * relaunch at the new size can do this); BELOW_ALLOCATED (the target is below
 * what the store has allocated). */
typedef enum prodigy_resource_delta_reason_code {
  PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED = 0,
  PRODIGY_RESOURCE_DELTA_REASON_RELAUNCH_REQUIRED = 1,
  PRODIGY_RESOURCE_DELTA_REASON_BELOW_ALLOCATED = 2
} prodigy_resource_delta_reason_code;

typedef struct prodigy_resource_delta {
  prodigy_resource_delta_phase phase;
  uint64_t delta_id;
  prodigy_resource_delta_cpu_mode cpu_mode;
  /* Dedicated: whole cores. Shared: the core hint only; cpu_millis is the
   * grant. */
  uint16_t logical_cores;
  uint32_t cpu_millis;
  uint32_t memory_mb;
  uint32_t storage_mb;
  /* Dedicated: the inclusive CPU range of the grant. Shared: 0, 0. */
  uint16_t low_cpu;
  uint16_t high_cpu;
  uint8_t is_downscale;
  uint32_t grace_seconds;
  /* REJECTED and DEFERRED only; UNSPECIFIED and empty otherwise. */
  prodigy_resource_delta_reason_code reason_code;
  uint16_t reason_length;
  uint8_t reason[PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES];
} prodigy_resource_delta;

#define PRODIGY_RESIZE_ADOPTION_DECLARATION_VERSION 1u
#define PRODIGY_RESIZE_ADOPTION_DECLARATION_BYTES 4u
#define PRODIGY_RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS 30u
#define PRODIGY_RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS 600u

/* Payload of every ready frame (PRODIGY_CONTAINER_TOPIC_HEALTHY): whether this
 * container answers resizes and, when it does, how long the Neuron waits for
 * an answer that is not DEFERRED (1..600 s). With acknowledges_resize 0 the
 * timeout is ignored and encodes as the default. */
typedef struct prodigy_resize_adoption_declaration {
  uint8_t acknowledges_resize;
  uint16_t adoption_timeout_seconds;
} prodigy_resize_adoption_declaration;

/* Another member of this container's stateful application is permanently
 * retired: its identity never returns. Restarts, in-place updates and transient
 * disconnects never produce one. A non-zero replacement names the member that
 * took its place; that member's pairings were delivered first. */
typedef struct prodigy_stateful_member_retirement {
  uint64_t sequence;
  prodigy_u128 container_uuid;
  prodigy_u128 address;
  uint32_t shard_group;
  prodigy_u128 replacement_container_uuid;
  prodigy_u128 replacement_address;
} prodigy_stateful_member_retirement;

typedef struct prodigy_metric_pair {
  uint64_t key;
  uint64_t value;
} prodigy_metric_pair;

typedef struct prodigy_tls_identity {
  prodigy_bytes name;
  uint64_t generation;
  int64_t not_before_ms;
  int64_t not_after_ms;
  prodigy_bytes cert_pem;
  prodigy_bytes key_pem;
  prodigy_bytes chain_pem;
  prodigy_bytes *dns_sans;
  size_t dns_san_count;
  prodigy_ip_address *ip_sans;
  size_t ip_san_count;
  prodigy_bytes *tags;
  size_t tag_count;
} prodigy_tls_identity;

typedef struct prodigy_api_credential {
  prodigy_bytes name;
  prodigy_bytes provider;
  uint64_t generation;
  int64_t expires_at_ms;
  int64_t active_from_ms;
  int64_t sunset_at_ms;
  prodigy_bytes material;
  prodigy_string_pair *metadata;
  size_t metadata_count;
} prodigy_api_credential;

typedef struct prodigy_tls_resumption_key_epoch {
  uint64_t generation;
  uint8_t role;
  uint8_t key_id[16];
  uint8_t master_secret[32];
  int64_t issue_until_ms;
  int64_t accept_until_ms;
} prodigy_tls_resumption_key_epoch;

typedef struct prodigy_tls_resumption_snapshot {
  uint64_t generation;
  prodigy_bytes wormhole_name;
  prodigy_tls_resumption_key_epoch *key_ring;
  size_t key_ring_count;
} prodigy_tls_resumption_snapshot;

typedef struct prodigy_credential_bundle {
  prodigy_tls_identity *tls_identities;
  size_t tls_identity_count;
  prodigy_api_credential *api_credentials;
  size_t api_credential_count;
  prodigy_tls_resumption_snapshot *tls_resumption_snapshots;
  size_t tls_resumption_snapshot_count;
  uint64_t bundle_generation;
} prodigy_credential_bundle;

typedef struct prodigy_container_parameters {
  prodigy_u128 uuid;
  uint32_t memory_mb;
  uint32_t storage_mb;
  uint16_t logical_cores;
  int32_t isolated_child_cgroups[PRODIGY_MAX_ISOLATED_CHILD_CGROUPS];
  size_t isolated_child_cgroup_count;
  /* The background child's inherited cgroup FD, or -1 when there is none. */
  int32_t background_child_cgroup;
  int32_t neuron_fd;
  int32_t low_cpu;
  int32_t high_cpu;
  /* This container's own application name, NUL-terminated. */
  uint8_t application_name_length;
  char application_name[PRODIGY_MAX_APPLICATION_NAME_BYTES + 1u];
  /* Bit r is set when this member holds role r (1-5); bit 5 (sharding) means
   * the plan is sharded. */
  uint8_t own_roles;
  /* PRODIGY_NO_SHARD_GROUP and 0 when stateless. */
  uint32_t shard_group;
  uint32_t shard_groups;
  prodigy_own_service *own_services;
  size_t own_service_count;
  prodigy_pairing *subscription_pairings;
  size_t subscription_pairing_count;
  prodigy_pairing *advertisement_pairings;
  size_t advertisement_pairing_count;
  prodigy_ip_prefix private6;
  uint8_t just_crashed;
  uint8_t datacenter_unique_tag;
  uint64_t *flags;
  size_t flag_count;
  uint8_t has_credential_bundle;
  prodigy_credential_bundle credential_bundle;
  uint32_t task_attempt_number;
} prodigy_container_parameters;

/* One decoded single-holder notice. */
typedef struct prodigy_single_holder_notice {
  prodigy_service_role role;
  uint32_t shard_group;
  uint64_t generation;
  uint8_t is_holder;
} prodigy_single_holder_notice;

/* This member's latest status for one single-holder advertisement. Before the
 * first notice it is unknown: known 0, generation 0, is_holder 0. */
typedef struct prodigy_single_holder_state {
  uint8_t known;
  uint64_t generation;
  uint8_t is_holder;
} prodigy_single_holder_state;

typedef struct prodigy_neuron_hub_callbacks {
  void (*end_of_dynamic_args)(void *context, prodigy_neuron_hub *hub);
  void (*begin_shutdown)(void *context, prodigy_neuron_hub *hub);
  void (*advertisement_pairing)(
      void *context,
      prodigy_neuron_hub *hub,
      const prodigy_advertisement_pairing *pairing);
  void (*subscription_pairing)(
      void *context,
      prodigy_neuron_hub *hub,
      const prodigy_subscription_pairing *pairing);
  /* A resize request. A hub that called
   * prodigy_neuron_hub_declare_resize_adoption answers it, now or later, with
   * prodigy_neuron_hub_adopt_resource_delta, _reject_ or _defer_ and the
   * request's delta_id; otherwise the Neuron's own step has completed it and
   * the hub's parameters already show the target. A repeated request for the
   * pending delta_id is not delivered again. */
  void (*resource_delta)(
      void *context,
      prodigy_neuron_hub *hub,
      const prodigy_resource_delta *delta);
  void (*credentials_refresh)(
      void *context,
      prodigy_neuron_hub *hub,
      const uint8_t *payload,
      size_t payload_size);
  void (*wormholes_refresh)(
      void *context,
      prodigy_neuron_hub *hub,
      const uint8_t *payload,
      size_t payload_size);
  void (*message_from_prodigy)(
      void *context,
      prodigy_neuron_hub *hub,
      const uint8_t *payload,
      size_t payload_size);
  /* Another member of this container's stateful application is permanently
   * retired; its identity never returns. Restarts, in-place updates and
   * transient disconnects never produce one. A non-zero replacement names the
   * member that took its place; its pairings were delivered first. Return
   * nonzero once durably applied to auto-acknowledge (the hub then returns the
   * ack as the automatic response); return zero to acknowledge later with
   * prodigy_neuron_hub_acknowledge_stateful_member_retired. Until acknowledged
   * Prodigy redelivers to each new process incarnation, so apply
   * idempotently. */
  uint8_t (*stateful_member_retired)(
      void *context,
      prodigy_neuron_hub *hub,
      const prodigy_stateful_member_retirement *retirement);
  /* This member's status for its single-holder service (role, shard_group).
   * Prodigy pairs subscribers of other applications only with the holder; the
   * generation grows on every holder change. */
  void (*single_holder)(
      void *context,
      prodigy_neuron_hub *hub,
      prodigy_service_role role,
      uint32_t shard_group,
      uint64_t generation,
      uint8_t is_holder);
} prodigy_neuron_hub_callbacks;

typedef struct prodigy_neuron_hub_options {
  uint32_t abi_version;
  int argc;
  char **argv;
  int neuron_fd_override;
  uint8_t preserve_neuron_fd;
} prodigy_neuron_hub_options;

void prodigy_bytes_free(prodigy_bytes *value);
void prodigy_message_frame_free(prodigy_message_frame *frame);
void prodigy_credential_bundle_free(prodigy_credential_bundle *bundle);
void prodigy_container_parameters_free(prodigy_container_parameters *parameters);

void prodigy_frame_decoder_init(prodigy_frame_decoder *decoder);
void prodigy_frame_decoder_free(prodigy_frame_decoder *decoder);

prodigy_aegis_session prodigy_aegis_session_from_advertisement(
    const prodigy_advertisement_pairing *pairing);

prodigy_aegis_session prodigy_aegis_session_from_subscription(
    const prodigy_subscription_pairing *pairing);

uint64_t prodigy_aegis_pairing_hash(const prodigy_aegis_session *session);

prodigy_result prodigy_aegis_build_tfo_data(
    const prodigy_aegis_session *session,
    const uint8_t *aux,
    size_t aux_size,
    prodigy_bytes *tfo_data);

prodigy_result prodigy_aegis_frame_bytes_for_plaintext(
    size_t plaintext_size,
    size_t *frame_size);

prodigy_result prodigy_aegis_encrypt(
    const prodigy_aegis_session *session,
    const uint8_t *plaintext,
    size_t plaintext_size,
    prodigy_bytes *frame,
    prodigy_u128 *nonce_out);

prodigy_result prodigy_aegis_encrypt_with_nonce(
    const prodigy_aegis_session *session,
    const uint8_t *plaintext,
    size_t plaintext_size,
    const prodigy_u128 *nonce,
    prodigy_bytes *frame);

prodigy_result prodigy_aegis_decode_frame_header(
    const uint8_t *frame,
    size_t frame_size,
    prodigy_aegis_frame_header *header);

prodigy_result prodigy_aegis_decrypt(
    const prodigy_aegis_session *session,
    const uint8_t *frame,
    size_t frame_size,
    prodigy_bytes *plaintext,
    prodigy_aegis_frame_header *header_out);

prodigy_result prodigy_frame_decoder_feed(
    prodigy_frame_decoder *decoder,
    const uint8_t *data,
    size_t size);

prodigy_result prodigy_frame_decoder_next(
    prodigy_frame_decoder *decoder,
    prodigy_message_frame *frame);

prodigy_result prodigy_parse_message_frame(
    const uint8_t *data,
    size_t size,
    prodigy_message_frame *frame);

prodigy_result prodigy_build_message_frame(
    prodigy_container_topic topic,
    const uint8_t *payload,
    size_t payload_size,
    prodigy_bytes *frame);

/* The ready frame always carries the declaration; NULL declares that this
 * container does not answer resizes. */
prodigy_result prodigy_build_ready_frame(
    const prodigy_resize_adoption_declaration *declaration,
    prodigy_bytes *frame);
prodigy_result prodigy_build_runtime_ready_frame(prodigy_bytes *frame);

prodigy_result prodigy_build_statistics_frame(
    const prodigy_metric_pair *metrics,
    size_t metric_count,
    prodigy_bytes *frame);

prodigy_result prodigy_encode_resize_adoption_declaration(
    const prodigy_resize_adoption_declaration *declaration,
    prodigy_bytes *payload);

/* Strict: version 1, acknowledges_resize 0 or 1, and when 1 a timeout of
 * 1..600; otherwise PRODIGY_RESULT_PROTOCOL. */
prodigy_result prodigy_decode_resize_adoption_declaration(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_resize_adoption_declaration *declaration);

/* Encodes version(1) phase(1) deltaID(8) cpuMode(1) cores(2) cpuMillis(4)
 * memoryMB(4) storageMB(4) lowCPU(2) highCPU(2) isDownscale(1) grace(4)
 * reasonCode(1) reasonLength(2) reason. PRODIGY_RESULT_ARGUMENT for a zero
 * delta_id, an out-of-range enum, a reason over 256 bytes, a reason or code
 * outside REJECTED and DEFERRED, a non-zero shared CPU range or an inverted
 * dedicated one. */
prodigy_result prodigy_encode_resource_delta_payload(
    const prodigy_resource_delta *delta,
    prodigy_bytes *payload);

/* The same checks as the encoder; any violation, an unknown version or
 * trailing bytes is PRODIGY_RESULT_PROTOCOL. */
prodigy_result prodigy_decode_resource_delta_payload(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_resource_delta *delta);

prodigy_result prodigy_build_resource_delta_frame(
    const prodigy_resource_delta *delta,
    prodigy_bytes *frame);

prodigy_result prodigy_build_credentials_refresh_ack_frame(prodigy_bytes *frame);

prodigy_result prodigy_build_credentials_refresh_ack_payload_frame(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_bytes *frame);

/* Decodes version(2) sequence(8) containerUUID(16) address(16) shardGroup(4)
 * replacementContainerUUID(16) replacementAddress(16), exactly 77 bytes; any
 * malformed or invalid notice, version 1 included, is PRODIGY_RESULT_PROTOCOL. */
prodigy_result prodigy_decode_stateful_member_retirement_payload(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_stateful_member_retirement *retirement);

/* Builds version(1) sequence(8) retiredContainerUUID(16). */
prodigy_result prodigy_build_stateful_member_retired_ack_payload(
    const prodigy_stateful_member_retirement *retirement,
    prodigy_bytes *payload);

prodigy_result prodigy_build_stateful_member_retired_ack_frame(
    const prodigy_stateful_member_retirement *retirement,
    prodigy_bytes *frame);

prodigy_result prodigy_decode_container_parameters(
    const uint8_t *data,
    size_t size,
    prodigy_container_parameters *parameters);

prodigy_result prodigy_decode_credential_bundle(
    const uint8_t *data,
    size_t size,
    prodigy_credential_bundle *bundle);

/* Strict: exactly PRODIGY_SINGLE_HOLDER_NOTICE_BYTES, version 2, a role of
 * 1-5, reserved 0, a nonzero generation, and is_holder 0 or 1; otherwise
 * PRODIGY_RESULT_PROTOCOL and `notice` is zeroed. */
prodigy_result prodigy_decode_single_holder_notice(
    const uint8_t *data,
    size_t size,
    prodigy_single_holder_notice *notice);

/* Nonzero when `role` is one of the five roles. */
int prodigy_service_role_valid(uint32_t role);

/* Nonzero when `name` is 1-96 bytes of [A-Za-z0-9_.-] not starting with a digit. */
int prodigy_application_name_valid(const uint8_t *name, size_t size);

/* Strict pairing body decode (topics 4 and 5): version 1, activate 0 or 1, a
 * role of 1-5, reserved 0, a valid peer name, and no trailing byte; otherwise
 * PRODIGY_RESULT_PROTOCOL and `pairing` is zeroed. */
prodigy_result prodigy_decode_pairing_payload(
    const uint8_t *data,
    size_t size,
    prodigy_pairing *pairing);

/* Nonzero when the pairing's peer is application `name` (NUL-terminated) in
 * `role`, e.g. ("DNS", PRODIGY_SERVICE_ROLE_CLIENTS) for the resolver. */
int prodigy_pairing_peer_is(
    const prodigy_pairing *pairing,
    const char *name,
    prodigy_service_role role);

/* Nonzero when this member holds `role` (own_roles bit). */
int prodigy_container_parameters_holds_role(
    const prodigy_container_parameters *parameters,
    prodigy_service_role role);

prodigy_neuron_hub *prodigy_neuron_hub_create(
    const prodigy_neuron_hub_callbacks *callbacks,
    void *context,
    const prodigy_neuron_hub_options *options);

prodigy_neuron_hub *prodigy_neuron_hub_create_from_process(
    const prodigy_neuron_hub_callbacks *callbacks,
    void *context,
    int argc,
    char **argv);

void prodigy_neuron_hub_destroy(prodigy_neuron_hub *hub);

int prodigy_neuron_hub_fd(const prodigy_neuron_hub *hub);

const prodigy_container_parameters *prodigy_neuron_hub_parameters(
    const prodigy_neuron_hub *hub);

/* The latest single-holder status of this member's own service
 * (role, shard_group); unknown before the first notice for it. */
prodigy_single_holder_state prodigy_neuron_hub_single_holder_state(
    const prodigy_neuron_hub *hub,
    prodigy_service_role role,
    uint32_t shard_group);

prodigy_result prodigy_neuron_hub_handle_message_frame(
    prodigy_neuron_hub *hub,
    const prodigy_message_frame *frame,
    prodigy_message_frame *automatic_response);

prodigy_result prodigy_neuron_hub_run_once(prodigy_neuron_hub *hub);
prodigy_result prodigy_neuron_hub_run_forever(prodigy_neuron_hub *hub);

/* Declare that this container answers resizes. Call before signalling ready;
 * the timeout (1..600 s) bounds how long the Neuron waits for an answer that
 * is not DEFERRED. */
prodigy_result prodigy_neuron_hub_declare_resize_adoption(
    prodigy_neuron_hub *hub,
    uint16_t timeout_seconds);

/* The ready frame carrying this hub's declaration, followed by its latest
 * answer to the pending resize when there is one. Send these bytes on every
 * new Neuron connection; prodigy_neuron_hub_signal_ready does. */
prodigy_result prodigy_neuron_hub_build_ready_frames(
    const prodigy_neuron_hub *hub,
    prodigy_bytes *frames);

prodigy_result prodigy_neuron_hub_signal_ready(prodigy_neuron_hub *hub);
prodigy_result prodigy_neuron_hub_signal_runtime_ready(prodigy_neuron_hub *hub);

prodigy_result prodigy_neuron_hub_publish_statistic(
    prodigy_neuron_hub *hub,
    uint64_t metric_key,
    uint64_t metric_value);

prodigy_result prodigy_neuron_hub_publish_statistics(
    prodigy_neuron_hub *hub,
    const prodigy_metric_pair *metrics,
    size_t metric_count);

/* The pending resize request, or NULL before the first one. */
const prodigy_resource_delta *prodigy_neuron_hub_pending_resource_delta(
    const prodigy_neuron_hub *hub);

/* Answer the pending request. Each answer needs the pending delta_id
 * (otherwise PRODIGY_RESULT_ARGUMENT) and echoes the request's CPU mode, CPU
 * range, is_downscale and grace_seconds; rejected and deferred carry the
 * request's target values. The hub keeps the latest answer and re-sends it
 * after every ready frame and on a repeated request. ADOPTED carries what the
 * container now uses, may be sent more than once as adoption progresses (the
 * latest wins) and updates the hub's parameters. */
prodigy_result prodigy_neuron_hub_adopt_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    uint16_t logical_cores,
    uint32_t cpu_millis,
    uint32_t memory_mb,
    uint32_t storage_mb);

/* code says why in machine-readable form: RELAUNCH_REQUIRED when only a
 * relaunch at the new size can do it, BELOW_ALLOCATED when the target is below
 * what the store has allocated. */
prodigy_result prodigy_neuron_hub_reject_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    const uint8_t *reason,
    size_t reason_length,
    prodigy_resource_delta_reason_code code);

prodigy_result prodigy_neuron_hub_defer_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    const uint8_t *reason,
    size_t reason_length,
    prodigy_resource_delta_reason_code code);

prodigy_result prodigy_neuron_hub_acknowledge_credentials_refresh(
    prodigy_neuron_hub *hub);

prodigy_result prodigy_neuron_hub_acknowledge_credentials_refresh_payload(
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size);

/* Acknowledges a retirement the application has durably applied. Needed only
 * when the stateful_member_retired callback returned zero. */
prodigy_result prodigy_neuron_hub_acknowledge_stateful_member_retired(
    prodigy_neuron_hub *hub,
    const prodigy_stateful_member_retirement *retirement);

/* A dedicated-CPU container's cores as the kernel holds them now. The Neuron
 * may move a container's cores while it runs (a defrag shifts them, an
 * in-place step extends them) and re-pins every pinned thread to the same
 * index, so low_cpu/high_cpu in prodigy_container_parameters are only the
 * cores the container launched on. Containers do not mount cgroupfs: a
 * short-lived thread asks for every CPU and the kernel clamps the request to
 * the container's cpuset. Returns PRODIGY_RESULT_PROTOCOL if the cores are
 * not one contiguous range (a shared-CPU container may not set its affinity,
 * so it reads the shared cores it already has) and PRODIGY_RESULT_IO with
 * errno set on a failed system call, or ENOSYS off Linux. */
prodigy_result prodigy_container_current_cpu_range(int32_t *low_cpu, int32_t *high_cpu);

/* Pins the calling thread to the index-th core of the container's current
 * range and reads the range again; if the Neuron moved the cores in between,
 * pins again on the new range. pinned_cpu (optional) receives the core.
 * Returns PRODIGY_RESULT_ARGUMENT if index is past the last core and
 * PRODIGY_RESULT_AGAIN if the cores kept moving. A move after this returns is
 * the Neuron's to follow. */
prodigy_result prodigy_pin_this_thread_to_container_cpu_index(uint32_t index, int32_t *pinned_cpu);

#ifdef __cplusplus
}
#endif

#endif
