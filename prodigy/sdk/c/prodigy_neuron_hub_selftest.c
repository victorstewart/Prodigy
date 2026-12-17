/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE /* the CPU_* macros for the CPU range checks */
#define _POSIX_C_SOURCE 200809L

#include "prodigy_neuron_hub.h"

#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

#ifndef PRODIGY_SDK_FIXTURES_DIR
#define PRODIGY_SDK_FIXTURES_DIR "prodigy/sdk/fixtures"
#endif

typedef struct test_buffer {
  uint8_t bytes[8192];
  size_t size;
} test_buffer;

typedef struct callback_state {
  int shutdown_count;
  int resource_delta_count;
  int credential_refresh_count;
  int message_count;
  int wormholes_refresh_count;
  prodigy_resource_delta last_resource_delta;
  uint8_t last_credentials_refresh_magic[8];
  size_t last_credentials_refresh_size;
  size_t last_message_size;
  size_t last_wormholes_refresh_size;
  int stateful_member_retired_count;
  uint8_t stateful_member_retired_acknowledge;
  prodigy_stateful_member_retirement last_stateful_member_retirement;
  int single_holder_count;
  prodigy_service_role last_single_holder_role;
  uint32_t last_single_holder_shard_group;
  uint64_t last_single_holder_generation;
  uint8_t last_single_holder_is_holder;
  int advertisement_pairing_count;
  int subscription_pairing_count;
  prodigy_pairing last_advertisement_pairing;
  prodigy_pairing last_subscription_pairing;
} callback_state;

static void fail_message(const char *message)
{
  fprintf(stderr, "%s\n", message);
  exit(1);
}

static void expect_true(int condition, const char *message)
{
  if (!condition)
  {
    fail_message(message);
  }
}

static void expect_bytes_equal(
    const uint8_t *actual,
    size_t actual_size,
    const uint8_t *expected,
    size_t expected_size,
    const char *message)
{
  if (actual_size != expected_size)
  {
    fail_message(message);
  }

  if (actual_size > 0 && memcmp(actual, expected, actual_size) != 0)
  {
    fail_message(message);
  }
}

static uint8_t *read_fixture_file(const char *path, size_t *size)
{
  FILE *input = NULL;
  long file_size = 0;
  uint8_t *buffer = NULL;

  input = fopen(path, "rb");
  if (input == NULL)
  {
    fail_message("failed to open fixture");
  }

  if (fseek(input, 0, SEEK_END) != 0)
  {
    fclose(input);
    fail_message("failed to seek fixture");
  }

  file_size = ftell(input);
  if (file_size < 0)
  {
    fclose(input);
    fail_message("failed to measure fixture");
  }

  if (fseek(input, 0, SEEK_SET) != 0)
  {
    fclose(input);
    fail_message("failed to rewind fixture");
  }

  buffer = (uint8_t *)malloc((size_t)file_size);
  if (buffer == NULL)
  {
    fclose(input);
    fail_message("failed to allocate fixture buffer");
  }

  if ((size_t)file_size > 0 && fread(buffer, 1, (size_t)file_size, input) != (size_t)file_size)
  {
    free(buffer);
    fclose(input);
    fail_message("failed to read fixture");
  }

  fclose(input);
  *size = (size_t)file_size;
  return buffer;
}

static uint8_t *read_fixture_named(const char *name, size_t *size)
{
  char path[512];
  int written = snprintf(path, sizeof(path), "%s/%s", PRODIGY_SDK_FIXTURES_DIR, name);
  if (written <= 0 || (size_t)written >= sizeof(path))
  {
    fail_message("fixture path too long");
  }

  return read_fixture_file(path, size);
}

static void append_u8(test_buffer *buffer, uint8_t value)
{
  buffer->bytes[buffer->size] = value;
  buffer->size += 1;
}

static void append_u16(test_buffer *buffer, uint16_t value)
{
  append_u8(buffer, (uint8_t)(value & 0xffu));
  append_u8(buffer, (uint8_t)((value >> 8) & 0xffu));
}

static void append_u32(test_buffer *buffer, uint32_t value)
{
  append_u8(buffer, (uint8_t)(value & 0xffu));
  append_u8(buffer, (uint8_t)((value >> 8) & 0xffu));
  append_u8(buffer, (uint8_t)((value >> 16) & 0xffu));
  append_u8(buffer, (uint8_t)((value >> 24) & 0xffu));
}

static void append_u64(test_buffer *buffer, uint64_t value)
{
  size_t index = 0;
  for (index = 0; index < 8; index += 1)
  {
    append_u8(buffer, (uint8_t)((value >> (index * 8)) & 0xffu));
  }
}

static void append_i32(test_buffer *buffer, int32_t value)
{
  append_u32(buffer, (uint32_t)value);
}

static void append_i64(test_buffer *buffer, int64_t value)
{
  append_u64(buffer, (uint64_t)value);
}

static void append_bool(test_buffer *buffer, int value)
{
  append_u8(buffer, value ? 1u : 0u);
}

static void append_bytes(test_buffer *buffer, const uint8_t *bytes, size_t size)
{
  memcpy(buffer->bytes + buffer->size, bytes, size);
  buffer->size += size;
}

static void append_magic(test_buffer *buffer, const char text[8])
{
  append_bytes(buffer, (const uint8_t *)text, 8);
}

static void append_string(test_buffer *buffer, const char *text)
{
  size_t size = strlen(text);
  append_u32(buffer, (uint32_t)size);
  append_bytes(buffer, (const uint8_t *)text, size);
}

static void append_sequence(test_buffer *buffer, uint8_t start)
{
  uint8_t bytes[16];
  size_t index = 0;
  for (index = 0; index < sizeof(bytes); index += 1)
  {
    bytes[index] = (uint8_t)(start + index);
  }

  append_bytes(buffer, bytes, sizeof(bytes));
}

static void append_ip_prefix(test_buffer *buffer, const uint8_t address[16], uint8_t cidr)
{
  append_bytes(buffer, address, 16);
  append_u8(buffer, 1);
  append_u8(buffer, cidr);
}

static void append_frame(test_buffer *buffer, uint16_t topic, const uint8_t *payload, size_t payload_size)
{
  size_t padding = (16u - ((8u + payload_size) & 15u)) & 15u;
  size_t frame_size = 8u + payload_size + padding;

  append_u32(buffer, (uint32_t)frame_size);
  append_u16(buffer, topic);
  append_u8(buffer, (uint8_t)padding);
  append_u8(buffer, 8u);
  if (payload_size > 0)
  {
    append_bytes(buffer, payload, payload_size);
  }

  while ((buffer->size & 15u) != 0u)
  {
    append_u8(buffer, 0);
  }
}

static void begin_shutdown(void *context, prodigy_neuron_hub *hub)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->shutdown_count += 1;
}

static void resource_delta(
    void *context,
    prodigy_neuron_hub *hub,
    const prodigy_resource_delta *delta)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->resource_delta_count += 1;
  state->last_resource_delta = *delta;
}

static void credentials_refresh(
    void *context,
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->credential_refresh_count += 1;
  state->last_credentials_refresh_size = payload_size;
  if (payload_size >= sizeof(state->last_credentials_refresh_magic))
  {
    memcpy(state->last_credentials_refresh_magic, payload, sizeof(state->last_credentials_refresh_magic));
  }
}

static void message_from_prodigy(
    void *context,
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  (void)payload;
  state->message_count += 1;
  state->last_message_size = payload_size;
}

static void wormholes_refresh(
    void *context,
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  (void)payload;
  state->wormholes_refresh_count += 1;
  state->last_wormholes_refresh_size = payload_size;
}

static uint8_t stateful_member_retired(
    void *context,
    prodigy_neuron_hub *hub,
    const prodigy_stateful_member_retirement *retirement)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->stateful_member_retired_count += 1;
  state->last_stateful_member_retirement = *retirement;
  return state->stateful_member_retired_acknowledge;
}

static void single_holder(
    void *context,
    prodigy_neuron_hub *hub,
    prodigy_service_role role,
    uint32_t shard_group,
    uint64_t generation,
    uint8_t is_holder)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->single_holder_count += 1;
  state->last_single_holder_role = role;
  state->last_single_holder_shard_group = shard_group;
  state->last_single_holder_generation = generation;
  state->last_single_holder_is_holder = is_holder;
}

static void advertisement_pairing(
    void *context,
    prodigy_neuron_hub *hub,
    const prodigy_advertisement_pairing *pairing)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->advertisement_pairing_count += 1;
  state->last_advertisement_pairing = *pairing;
}

static void subscription_pairing(
    void *context,
    prodigy_neuron_hub *hub,
    const prodigy_subscription_pairing *pairing)
{
  callback_state *state = (callback_state *)context;
  (void)hub;
  state->subscription_pairing_count += 1;
  state->last_subscription_pairing = *pairing;
}

static void write_all(int fd, const uint8_t *bytes, size_t size)
{
  size_t offset = 0;
  while (offset < size)
  {
    ssize_t written = write(fd, bytes + offset, size - offset);
    if (written <= 0)
    {
      fail_message("write failed");
    }

    offset += (size_t)written;
  }
}

static void read_all(int fd, uint8_t *bytes, size_t size)
{
  size_t offset = 0;
  while (offset < size)
  {
    ssize_t received = read(fd, bytes + offset, size - offset);
    if (received <= 0)
    {
      fail_message("read failed");
    }

    offset += (size_t)received;
  }
}

static void read_and_expect_topic(int fd, uint16_t expected_topic, uint8_t expected_first_payload, int expect_payload)
{
  uint8_t header[8];
  uint8_t payload[256];
  uint32_t frame_size = 0;
  size_t payload_and_padding = 0;
  size_t payload_size = 0;

  read_all(fd, header, sizeof(header));
  frame_size = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
  expect_true(frame_size >= 8u, "frame size too small");
  expect_true((uint16_t)(header[4] | ((uint16_t)header[5] << 8)) == expected_topic, "unexpected topic");
  expect_true(header[7] == 8u, "unexpected header size");
  payload_and_padding = (size_t)frame_size - 8u;
  expect_true(payload_and_padding <= sizeof(payload), "frame too large for test buffer");
  read_all(fd, payload, payload_and_padding);
  payload_size = payload_and_padding - header[6];
  if (expect_payload)
  {
    expect_true(payload_size > 0, "missing payload");
    expect_true(payload[0] == expected_first_payload, "unexpected payload byte");
  }
  else
  {
    expect_true(payload_size == 0, "unexpected payload");
  }
}

/* The canonical fixtures fill each 16-byte value with start, start+1, ... */
static void expect_u128_sequence(const prodigy_u128 *value, uint8_t start, const char *message)
{
  size_t index = 0;
  for (index = 0; index < sizeof(value->bytes); ++index)
  {
    expect_true(value->bytes[index] == (uint8_t)(start + index), message);
  }
}

static void expect_name(const char *name, uint8_t length, const char *expected, const char *message)
{
  expect_true(length == strlen(expected) && memcmp(name, expected, length) == 0 && name[length] == '\0', message);
}

/* A pairing tail (the body from `role` onward) as startup carries it. */
static void append_pairing_tail(
    test_buffer *buffer,
    uint8_t role,
    uint32_t service_shard_group,
    uint32_t peer_shard_group,
    uint16_t port,
    uint8_t secret_start,
    uint8_t address_start,
    uint64_t pairing_token,
    const char *name)
{
  append_u8(buffer, role);
  append_u8(buffer, 0);
  append_u32(buffer, service_shard_group);
  append_u32(buffer, peer_shard_group);
  append_u16(buffer, port);
  append_sequence(buffer, secret_start);
  append_sequence(buffer, address_start);
  append_u64(buffer, pairing_token);
  append_u8(buffer, (uint8_t)strlen(name));
  append_bytes(buffer, (const uint8_t *)name, strlen(name));
}

/* The canonical pairing every fixture shares, apart from the peer. */
static void expect_canonical_pairing(
    const prodigy_pairing *pairing,
    uint32_t peer_shard_group,
    const char *peer,
    const char *message)
{
  expect_true(pairing->activate == 1u, message);
  expect_true(pairing->role == PRODIGY_SERVICE_ROLE_CLIENTS, message);
  expect_true(pairing->service_shard_group == 2u, message);
  expect_true(pairing->peer_shard_group == peer_shard_group, message);
  expect_true(pairing->port == 3210u, message);
  expect_u128_sequence(&pairing->secret, 0x00u, message);
  expect_u128_sequence(&pairing->address, 0x20u, message);
  expect_true(pairing->pairing_token == UINT64_C(0x0003010000000003), message);
  expect_name(pairing->peer_application_name, pairing->peer_application_name_length, peer, message);
}

static void test_stateful_member_retired(prodigy_neuron_hub *hub, callback_state *state, int peer_fd)
{
  size_t payload_size = 0;
  size_t notice_frame_size = 0;
  size_t ack_payload_size = 0;
  size_t ack_frame_size = 0;
  uint8_t *payload = read_fixture_named("payload.stateful_member_retired.notice.bin", &payload_size);
  uint8_t *notice_frame = read_fixture_named("frame.stateful_member_retired.notice.bin", &notice_frame_size);
  uint8_t *ack_payload = read_fixture_named("payload.stateful_member_retired_ack.notice.bin", &ack_payload_size);
  uint8_t *ack_frame = read_fixture_named("frame.stateful_member_retired_ack.notice.bin", &ack_frame_size);
  prodigy_stateful_member_retirement retirement;
  prodigy_stateful_member_retirement invalid;
  prodigy_message_frame notice;
  prodigy_message_frame mutated_frame;
  prodigy_message_frame automatic_response;
  prodigy_message_frame decoded;
  prodigy_frame_decoder decoder;
  prodigy_bytes built;
  uint8_t mutated[128];
  uint8_t received[64];
  size_t index = 0;

  memset(&retirement, 0, sizeof(retirement));
  memset(&notice, 0, sizeof(notice));
  memset(&mutated_frame, 0, sizeof(mutated_frame));
  memset(&automatic_response, 0, sizeof(automatic_response));
  memset(&decoded, 0, sizeof(decoded));
  memset(&built, 0, sizeof(built));
  expect_true(payload_size == 77u, "unexpected retirement notice fixture size");
  expect_true(ack_payload_size == 25u, "unexpected retirement ack fixture size");
  expect_true(ack_frame_size <= sizeof(received), "retirement ack fixture too large");

  expect_true(
      prodigy_decode_stateful_member_retirement_payload(payload, payload_size, &retirement) == PRODIGY_RESULT_OK,
      "decode retirement notice fixture failed");
  expect_true(retirement.sequence == 9u, "unexpected retirement sequence");
  expect_u128_sequence(&retirement.container_uuid, 0x40u, "unexpected retired container");
  expect_u128_sequence(&retirement.address, 0x50u, "unexpected retired address");
  expect_true(retirement.shard_group == 2u, "unexpected retirement shard group");
  expect_u128_sequence(&retirement.replacement_container_uuid, 0x60u, "unexpected replacement container");
  expect_u128_sequence(&retirement.replacement_address, 0x70u, "unexpected replacement address");

  expect_true(
      prodigy_build_stateful_member_retired_ack_payload(&retirement, &built) == PRODIGY_RESULT_OK,
      "build retirement ack payload failed");
  expect_bytes_equal(built.data, built.size, ack_payload, ack_payload_size, "retirement ack payload fixture mismatch");
  prodigy_bytes_free(&built);
  expect_true(
      prodigy_build_stateful_member_retired_ack_frame(&retirement, &built) == PRODIGY_RESULT_OK,
      "build retirement ack frame failed");
  expect_bytes_equal(built.data, built.size, ack_frame, ack_frame_size, "retirement ack frame fixture mismatch");
  prodigy_bytes_free(&built);

  invalid = retirement;
  invalid.sequence = 0u;
  expect_true(
      prodigy_build_stateful_member_retired_ack_payload(&invalid, &built) == PRODIGY_RESULT_ARGUMENT,
      "retirement ack accepted zero sequence");
  invalid = retirement;
  memset(&invalid.container_uuid, 0, sizeof(invalid.container_uuid));
  expect_true(
      prodigy_build_stateful_member_retired_ack_payload(&invalid, &built) == PRODIGY_RESULT_ARGUMENT,
      "retirement ack accepted zero container");

  expect_true(
      prodigy_parse_message_frame(notice_frame, notice_frame_size, &notice) == PRODIGY_RESULT_OK,
      "parse retirement notice frame failed");
  expect_true(notice.topic == PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED, "unexpected retirement notice topic");
  expect_true(PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED == 37, "retirement topic is not 37");
  expect_bytes_equal(notice.payload.data, notice.payload.size, payload, payload_size, "retirement notice payload mismatch");

  /* Topic 30 is Prodigy-internal and stays rejected; 37 parses. */
  memcpy(mutated, notice_frame, notice_frame_size);
  mutated[4] = 30u;
  mutated[5] = 0u;
  expect_true(
      prodigy_parse_message_frame(mutated, notice_frame_size, &decoded) == PRODIGY_RESULT_PROTOCOL,
      "parse accepted topic 30");
  prodigy_frame_decoder_init(&decoder);
  expect_true(
      prodigy_frame_decoder_feed(&decoder, mutated, notice_frame_size) != PRODIGY_RESULT_OK ||
          prodigy_frame_decoder_next(&decoder, &decoded) == PRODIGY_RESULT_PROTOCOL,
      "decoder accepted topic 30");
  prodigy_frame_decoder_free(&decoder);

  /* Malformed notices: wrong length, version 1 or 3, zero or maximal
   * sequence, zero container, replacement equal to the retired member, and a
   * replacement address without a container. */
  expect_true(
      prodigy_decode_stateful_member_retirement_payload(payload, payload_size - 1u, &invalid) == PRODIGY_RESULT_PROTOCOL,
      "short retirement notice accepted");
  memcpy(mutated, payload, payload_size);
  mutated[payload_size] = 0u;
  expect_true(
      prodigy_decode_stateful_member_retirement_payload(mutated, payload_size + 1u, &invalid) == PRODIGY_RESULT_PROTOCOL,
      "long retirement notice accepted");
  for (index = 0; index < 7u; ++index)
  {
    memcpy(mutated, payload, payload_size);
    switch (index)
    {
      case 0:
        mutated[0] = 1u;
        break;
      case 1:
        mutated[0] = 3u;
        break;
      case 2:
        memset(mutated + 1, 0, 8u);
        break;
      case 3:
        memset(mutated + 1, 0xff, 8u);
        break;
      case 4:
        memset(mutated + 9, 0, 16u);
        break;
      case 5:
        memcpy(mutated + 45, payload + 9, 16u);
        break;
      default:
        memset(mutated + 45, 0, 16u);
        break;
    }
    expect_true(
        prodigy_decode_stateful_member_retirement_payload(mutated, payload_size, &invalid) == PRODIGY_RESULT_PROTOCOL,
        "invalid retirement notice accepted");
  }
  memcpy(mutated, payload, payload_size);
  memset(mutated + 45, 0, 32u);
  expect_true(
      prodigy_decode_stateful_member_retirement_payload(mutated, payload_size, &invalid) == PRODIGY_RESULT_OK,
      "retirement without replacement rejected");

  /* Returning nonzero auto-emits the acknowledgement. */
  state->stateful_member_retired_count = 0;
  state->stateful_member_retired_acknowledge = 1u;
  expect_true(
      prodigy_neuron_hub_handle_message_frame(hub, &notice, &automatic_response) == PRODIGY_RESULT_OK,
      "handle retirement notice failed");
  expect_true(state->stateful_member_retired_count == 1, "retirement callback missing");
  expect_true(memcmp(&state->last_stateful_member_retirement, &retirement, sizeof(retirement)) == 0, "unexpected dispatched retirement");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED, "retirement ack not auto-emitted");
  expect_true(
      prodigy_build_message_frame(
          automatic_response.topic,
          automatic_response.payload.data,
          automatic_response.payload.size,
          &built) == PRODIGY_RESULT_OK,
      "encode automatic retirement ack failed");
  expect_bytes_equal(built.data, built.size, ack_frame, ack_frame_size, "automatic retirement ack fixture mismatch");
  prodigy_bytes_free(&built);
  prodigy_message_frame_free(&automatic_response);

  write_all(peer_fd, notice_frame, notice_frame_size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "retirement run_once failed");
  read_all(peer_fd, received, ack_frame_size);
  expect_bytes_equal(received, ack_frame_size, ack_frame, ack_frame_size, "run_once retirement ack fixture mismatch");
  expect_true(state->stateful_member_retired_count == 2, "run_once retirement callback missing");

  memcpy(mutated, payload, payload_size);
  mutated[0] = 1u;
  mutated_frame.topic = PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED;
  mutated_frame.payload.data = mutated;
  mutated_frame.payload.size = payload_size;
  expect_true(
      prodigy_neuron_hub_handle_message_frame(hub, &mutated_frame, &automatic_response) == PRODIGY_RESULT_PROTOCOL,
      "hub accepted version 1 retirement notice");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE, "malformed retirement produced a response");
  expect_true(state->stateful_member_retired_count == 2, "malformed retirement reached the callback");

  /* Returning zero emits nothing; the explicit acknowledgement sends it. */
  state->stateful_member_retired_acknowledge = 0u;
  expect_true(
      prodigy_neuron_hub_handle_message_frame(hub, &notice, &automatic_response) == PRODIGY_RESULT_OK,
      "handle unacknowledged retirement notice failed");
  expect_true(state->stateful_member_retired_count == 3, "unacknowledged retirement callback missing");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE, "unacknowledged retirement auto-emitted an ack");
  expect_true(automatic_response.payload.size == 0u, "unacknowledged retirement produced a payload");
  expect_true(
      prodigy_neuron_hub_acknowledge_stateful_member_retired(hub, &state->last_stateful_member_retirement) == PRODIGY_RESULT_OK,
      "explicit retirement ack failed");
  read_all(peer_fd, received, ack_frame_size);
  expect_bytes_equal(received, ack_frame_size, ack_frame, ack_frame_size, "explicit retirement ack fixture mismatch");
  expect_true(
      prodigy_neuron_hub_acknowledge_stateful_member_retired(hub, &invalid) == PRODIGY_RESULT_OK,
      "explicit ack of a no-replacement retirement failed");
  read_all(peer_fd, received, ack_frame_size);
  invalid.sequence = 0u;
  expect_true(
      prodigy_neuron_hub_acknowledge_stateful_member_retired(hub, &invalid) == PRODIGY_RESULT_ARGUMENT,
      "explicit ack accepted zero sequence");

  prodigy_message_frame_free(&notice);
  free(payload);
  free(notice_frame);
  free(ack_payload);
  free(ack_frame);
}

typedef struct limit_buffer {
  uint8_t *bytes;
  size_t size;
  size_t capacity;
} limit_buffer;

typedef struct limit_collection {
  const char *name;
  size_t min_bytes;
  /* The minimal valid element, or NULL when it is min_bytes zero bytes. */
  const uint8_t *element;
} limit_collection;

/* role clients, shard group 0, port 0. */
static const uint8_t limit_own_service[7] = {1u};
/* role clients, zero groups, port, secret, address and token, name "A". */
static const uint8_t limit_pairing_tail[54] = {1u, [52] = 1u, [53] = 'A'};

/* Every decoded collection with its minimum encoded element size. */
static const limit_collection limit_collections[] = {
    {"own_services", 7u, limit_own_service},
    {"subscription_pairings", 54u, limit_pairing_tail},
    {"advertisement_pairings", 54u, limit_pairing_tail},
    {"flags", 8u, NULL},
    {"tls_identities", 52u, NULL},
    {"dns_sans", 4u, NULL},
    {"ip_sans", 17u, NULL},
    {"tags", 4u, NULL},
    {"api_credentials", 48u, NULL},
    {"metadata", 8u, NULL},
    {"tls_resumption_snapshots", 16u, NULL},
    {"key_ring", 73u, NULL},
};

static void limit_append(limit_buffer *buffer, const void *bytes, size_t size)
{
  if (buffer->size + size > buffer->capacity)
  {
    size_t capacity = buffer->capacity == 0 ? 256u : buffer->capacity;
    uint8_t *next = NULL;
    while (capacity < buffer->size + size)
    {
      capacity *= 2u;
    }
    next = (uint8_t *)realloc(buffer->bytes, capacity);
    expect_true(next != NULL, "limit buffer allocation failed");
    buffer->bytes = next;
    buffer->capacity = capacity;
  }
  if (bytes == NULL)
  {
    memset(buffer->bytes + buffer->size, 0, size);
  }
  else
  {
    memcpy(buffer->bytes + buffer->size, bytes, size);
  }
  buffer->size += size;
}

static void limit_zeros(limit_buffer *buffer, size_t size)
{
  limit_append(buffer, NULL, size);
}

static void limit_u32(limit_buffer *buffer, uint32_t value)
{
  uint8_t bytes[4] = {(uint8_t)value, (uint8_t)(value >> 8), (uint8_t)(value >> 16), (uint8_t)(value >> 24)};
  limit_append(buffer, bytes, sizeof(bytes));
}

static void limit_collection_field(
    limit_buffer *buffer,
    const char *name,
    const char *target,
    uint32_t count,
    int elements)
{
  size_t index = 0;

  if (strcmp(name, target) != 0)
  {
    limit_u32(buffer, 0u);
    return;
  }

  limit_u32(buffer, count);
  if (elements == 0)
  {
    return;
  }
  for (index = 0; index < sizeof(limit_collections) / sizeof(limit_collections[0]); index += 1)
  {
    if (strcmp(limit_collections[index].name, name) == 0)
    {
      if (limit_collections[index].element == NULL)
      {
        limit_zeros(buffer, (size_t)count * limit_collections[index].min_bytes);
      }
      else
      {
        uint32_t element = 0;
        for (element = 0; element < count; element += 1)
        {
          limit_append(buffer, limit_collections[index].element, limit_collections[index].min_bytes);
        }
      }
    }
  }
}

static limit_buffer encode_limit_container_parameters(const char *target, uint32_t count, int elements)
{
  /* memory, storage, cores, no isolated cgroups, no background child (-1),
   * neuron fd 3, cpus */
  static const uint8_t scalars[27] = {1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0xffu, 0xffu, 0xffu, 0xffu, 3u};
  /* name "A", own_roles 0, stateless shard group, 0 shard groups */
  static const uint8_t identity[11] = {1u, 'A', 0u, 0xffu, 0xffu, 0xffu, 0xffu};
  static const uint8_t bundle_present = 1u;
  limit_buffer buffer = {NULL, 0u, 0u};

  limit_append(&buffer, "PRDPAR03", 8u);
  limit_zeros(&buffer, 16u);
  limit_append(&buffer, scalars, sizeof(scalars));
  limit_append(&buffer, identity, sizeof(identity));
  limit_collection_field(&buffer, "own_services", target, count, elements);
  limit_collection_field(&buffer, "subscription_pairings", target, count, elements);
  limit_collection_field(&buffer, "advertisement_pairings", target, count, elements);
  limit_zeros(&buffer, 18u + 2u); /* private6 prefix, just_crashed, datacenter tag */
  limit_collection_field(&buffer, "flags", target, count, elements);
  limit_append(&buffer, &bundle_present, 1u);
  if (strcmp(target, "tls_identities") == 0)
  {
    limit_collection_field(&buffer, "tls_identities", target, count, elements);
  }
  else
  {
    limit_u32(&buffer, 1u);
    limit_zeros(&buffer, 4u + 8u + 8u + 8u + 12u);
    limit_collection_field(&buffer, "dns_sans", target, count, elements);
    limit_collection_field(&buffer, "ip_sans", target, count, elements);
    limit_collection_field(&buffer, "tags", target, count, elements);
  }
  if (strcmp(target, "api_credentials") == 0)
  {
    limit_collection_field(&buffer, "api_credentials", target, count, elements);
  }
  else
  {
    limit_u32(&buffer, 1u);
    limit_zeros(&buffer, 4u + 4u + 8u + 24u + 4u);
    limit_collection_field(&buffer, "metadata", target, count, elements);
  }
  limit_zeros(&buffer, 8u); /* bundle generation */
  if (strcmp(target, "tls_resumption_snapshots") == 0)
  {
    limit_collection_field(&buffer, "tls_resumption_snapshots", target, count, elements);
  }
  else
  {
    limit_u32(&buffer, 1u);
    limit_zeros(&buffer, 8u + 4u);
    limit_collection_field(&buffer, "key_ring", target, count, elements);
  }
  limit_zeros(&buffer, 8u + 4u); /* deployment id, task attempt number */
  return buffer;
}

static prodigy_result decode_limit_container_parameters(const char *target, uint32_t count, int elements)
{
  prodigy_container_parameters parameters;
  limit_buffer buffer = encode_limit_container_parameters(target, count, elements);
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&parameters, 0, sizeof(parameters));
  result = prodigy_decode_container_parameters(buffer.bytes, buffer.size, &parameters);
  if (result == PRODIGY_RESULT_OK)
  {
    prodigy_container_parameters_free(&parameters);
  }
  free(buffer.bytes);
  return result;
}

static void test_collection_limits(void)
{
  const uint32_t limit = PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS;
  prodigy_container_parameters parameters;
  limit_buffer buffer;
  size_t index = 0;
  char message[160];

  expect_true(PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS == 16u * 1024u, "unexpected collection limit");
  for (index = 0; index < sizeof(limit_collections) / sizeof(limit_collections[0]); index += 1)
  {
    const char *name = limit_collections[index].name;

    /* Exactly at the limit with every element present still decodes. */
    snprintf(message, sizeof(message), "%s at limit rejected", name);
    expect_true(decode_limit_container_parameters(name, limit, 1) == PRODIGY_RESULT_OK, message);
    /* One past the limit is rejected even though every element is present. */
    snprintf(message, sizeof(message), "%s over limit accepted", name);
    expect_true(decode_limit_container_parameters(name, limit + 1u, 1) == PRODIGY_RESULT_PROTOCOL, message);
    /* Counts the remaining bytes cannot encode are rejected before allocating. */
    snprintf(message, sizeof(message), "%s past remaining bytes not rejected as protocol", name);
    expect_true(decode_limit_container_parameters(name, limit, 0) == PRODIGY_RESULT_PROTOCOL, message);
    snprintf(message, sizeof(message), "%s u32 max count not rejected as protocol", name);
    expect_true(decode_limit_container_parameters(name, UINT32_MAX, 0) == PRODIGY_RESULT_PROTOCOL, message);
  }

  buffer = encode_limit_container_parameters("flags", limit, 1);
  memset(&parameters, 0, sizeof(parameters));
  expect_true(prodigy_decode_container_parameters(buffer.bytes, buffer.size, &parameters) == PRODIGY_RESULT_OK, "flags at limit failed");
  expect_true(parameters.flag_count == limit, "unexpected flag count at limit");
  expect_true(parameters.has_credential_bundle == 1u, "limit bundle missing");
  prodigy_container_parameters_free(&parameters);
  free(buffer.bytes);
}

static void oversized_frame_header(uint8_t header[8])
{
  const uint32_t size = PRODIGY_MAX_MESSAGE_FRAME_BYTES + 16u;
  memset(header, 0, 8u);
  header[0] = (uint8_t)size;
  header[1] = (uint8_t)(size >> 8);
  header[2] = (uint8_t)(size >> 16);
  header[3] = (uint8_t)(size >> 24);
  header[4] = (uint8_t)PRODIGY_CONTAINER_TOPIC_MESSAGE;
  header[7] = 8u;
}

static void test_application_name_rule(void)
{
  expect_true(prodigy_application_name_valid((const uint8_t *)"Inventory", 9u) != 0, "letter-first name rejected");
  expect_true(prodigy_application_name_valid((const uint8_t *)"9lives", 6u) == 0, "digit-first name accepted");
  expect_true(prodigy_application_name_valid((const uint8_t *)"12345", 5u) == 0, "numeric name accepted");
}

/* Every shared malformed fixture must be rejected by the decoder it targets. */
static void test_malformed_fixtures(void)
{
  static const char decoder_key[] = "\"decoder\": \"";
  static const char file_key[] = "\"file\": \"";
  size_t manifest_size = 0;
  uint8_t *manifest_bytes = read_fixture_named("manifest.json", &manifest_size);
  char *manifest = (char *)realloc(manifest_bytes, manifest_size + 1u);
  const char *cursor = NULL;
  int count = 0;

  expect_true(manifest != NULL, "failed to allocate manifest buffer");
  manifest[manifest_size] = '\0';
  cursor = strstr(manifest, "\"malformed\"");
  expect_true(cursor != NULL, "fixture manifest has no malformed list");
  while ((cursor = strstr(cursor, decoder_key)) != NULL)
  {
    char decoder[64];
    char file[256];
    const char *decoder_start = cursor + sizeof(decoder_key) - 1u;
    const char *decoder_end = strchr(decoder_start, '"');
    const char *file_start = NULL;
    const char *file_end = NULL;
    uint8_t *bytes = NULL;
    size_t size = 0;
    prodigy_result result = PRODIGY_RESULT_OK;

    expect_true(decoder_end != NULL && (size_t)(decoder_end - decoder_start) < sizeof(decoder), "malformed fixture decoder unreadable");
    memcpy(decoder, decoder_start, (size_t)(decoder_end - decoder_start));
    decoder[decoder_end - decoder_start] = '\0';
    file_start = strstr(decoder_end, file_key);
    expect_true(file_start != NULL, "malformed fixture has no file");
    file_start += sizeof(file_key) - 1u;
    file_end = strchr(file_start, '"');
    expect_true(file_end != NULL && (size_t)(file_end - file_start) < sizeof(file), "malformed fixture file unreadable");
    memcpy(file, file_start, (size_t)(file_end - file_start));
    file[file_end - file_start] = '\0';

    bytes = read_fixture_named(file, &size);
    if (strcmp(decoder, "pairingPayload") == 0)
    {
      prodigy_pairing pairing;
      result = prodigy_decode_pairing_payload(bytes, size, &pairing);
    }
    else if (strcmp(decoder, "containerParameters") == 0)
    {
      prodigy_container_parameters parameters;
      memset(&parameters, 0, sizeof(parameters));
      result = prodigy_decode_container_parameters(bytes, size, &parameters);
      if (result == PRODIGY_RESULT_OK)
      {
        prodigy_container_parameters_free(&parameters);
      }
    }
    else if (strcmp(decoder, "singleHolderNotice") == 0)
    {
      prodigy_single_holder_notice notice;
      result = prodigy_decode_single_holder_notice(bytes, size, &notice);
    }
    else if (strcmp(decoder, "statefulMemberRetiredNotice") == 0)
    {
      prodigy_stateful_member_retirement retirement;
      result = prodigy_decode_stateful_member_retirement_payload(bytes, size, &retirement);
    }
    else
    {
      fail_message("unknown malformed fixture decoder");
    }

    if (result == PRODIGY_RESULT_OK)
    {
      fprintf(stderr, "%s: ", file);
      fail_message("malformed fixture accepted");
    }
    free(bytes);
    cursor = file_end;
    count += 1;
  }

  expect_true(count > 0, "fixture manifest lists no malformed fixtures");
  free(manifest);
}

static void test_frame_size_limit(void)
{
  static const uint8_t hello[5] = {'h', 'e', 'l', 'l', 'o'};
  uint8_t header[8];
  prodigy_frame_decoder decoder;
  prodigy_message_frame frame;
  limit_buffer stream = {NULL, 0u, 0u};
  test_buffer message;
  test_buffer ping;

  expect_true(PRODIGY_MAX_MESSAGE_FRAME_BYTES == 256u * 1024u * 1024u, "unexpected frame limit");
  oversized_frame_header(header);

  /* The streaming decoder rejects the header instead of buffering 256 MiB. */
  prodigy_frame_decoder_init(&decoder);
  expect_true(prodigy_frame_decoder_feed(&decoder, header, sizeof(header)) == PRODIGY_RESULT_PROTOCOL, "decoder accepted oversized frame header");
  prodigy_frame_decoder_free(&decoder);
  prodigy_frame_decoder_init(&decoder);
  expect_true(prodigy_frame_decoder_feed(&decoder, header, 5u) == PRODIGY_RESULT_OK, "partial oversized header rejected early");
  expect_true(prodigy_frame_decoder_feed(&decoder, header + 5u, 3u) == PRODIGY_RESULT_PROTOCOL, "decoder accepted split oversized frame header");
  prodigy_frame_decoder_free(&decoder);

  /* Valid frames, including back-to-back frames in one chunk, still decode. */
  message.size = 0;
  append_frame(&message, PRODIGY_CONTAINER_TOPIC_MESSAGE, hello, sizeof(hello));
  ping.size = 0;
  append_frame(&ping, PRODIGY_CONTAINER_TOPIC_PING, NULL, 0);
  limit_append(&stream, message.bytes, message.size);
  limit_append(&stream, ping.bytes, ping.size);
  limit_append(&stream, message.bytes, message.size);
  prodigy_frame_decoder_init(&decoder);
  expect_true(prodigy_frame_decoder_feed(&decoder, stream.bytes, stream.size) == PRODIGY_RESULT_OK, "valid frame stream rejected");
  expect_true(prodigy_frame_decoder_next(&decoder, &frame) == PRODIGY_RESULT_OK, "first valid frame missing");
  expect_true(frame.topic == PRODIGY_CONTAINER_TOPIC_MESSAGE && frame.payload.size == sizeof(hello), "unexpected first valid frame");
  prodigy_message_frame_free(&frame);
  expect_true(prodigy_frame_decoder_next(&decoder, &frame) == PRODIGY_RESULT_OK, "second valid frame missing");
  expect_true(frame.topic == PRODIGY_CONTAINER_TOPIC_PING, "unexpected second valid frame");
  prodigy_message_frame_free(&frame);
  expect_true(prodigy_frame_decoder_next(&decoder, &frame) == PRODIGY_RESULT_OK, "third valid frame missing");
  prodigy_message_frame_free(&frame);
  expect_true(prodigy_frame_decoder_next(&decoder, &frame) == PRODIGY_RESULT_AGAIN, "unexpected extra frame");
  prodigy_frame_decoder_free(&decoder);
  free(stream.bytes);
}

/* Reads one whole frame (header, payload and padding) from the peer side. */
static void read_frame_bytes(int fd, test_buffer *frame)
{
  uint32_t frame_size = 0;
  struct pollfd peer;

  /* A frame the hub never sent fails here instead of blocking the test. */
  peer.fd = fd;
  peer.events = POLLIN;
  peer.revents = 0;
  expect_true(poll(&peer, 1, 2000) == 1, "expected frame from hub not sent");
  frame->size = 0;
  read_all(fd, frame->bytes, 8u);
  frame_size = (uint32_t)frame->bytes[0] | ((uint32_t)frame->bytes[1] << 8) | ((uint32_t)frame->bytes[2] << 16) |
               ((uint32_t)frame->bytes[3] << 24);
  expect_true(frame_size >= 8u && frame_size <= sizeof(frame->bytes), "unexpected frame size from hub");
  read_all(fd, frame->bytes + 8u, (size_t)frame_size - 8u);
  frame->size = frame_size;
}

static void expect_frame_fixture(int fd, const char *fixture_name, const char *message)
{
  test_buffer frame = {{0}, 0};
  size_t fixture_size = 0;
  uint8_t *fixture = read_fixture_named(fixture_name, &fixture_size);

  read_frame_bytes(fd, &frame);
  expect_bytes_equal(frame.bytes, frame.size, fixture, fixture_size, message);
  free(fixture);
}

/* The frame carrying a payload fixture, as the hub would send it. */
static void expect_payload_frame(int fd, uint16_t topic, const char *fixture_name, const char *message)
{
  test_buffer expected = {{0}, 0};
  test_buffer frame = {{0}, 0};
  size_t fixture_size = 0;
  uint8_t *fixture = read_fixture_named(fixture_name, &fixture_size);

  append_frame(&expected, topic, fixture, fixture_size);
  read_frame_bytes(fd, &frame);
  expect_bytes_equal(frame.bytes, frame.size, expected.bytes, expected.size, message);
  free(fixture);
}

static void expect_no_frame(int fd, const char *message)
{
  struct pollfd peer;
  peer.fd = fd;
  peer.events = POLLIN;
  peer.revents = 0;
  expect_true(poll(&peer, 1, 0) == 0, message);
}

static prodigy_result handle_resource_delta_fixture(
    prodigy_neuron_hub *hub,
    const char *fixture_name,
    prodigy_message_frame *automatic_response)
{
  prodigy_message_frame frame;
  size_t fixture_size = 0;
  uint8_t *fixture = read_fixture_named(fixture_name, &fixture_size);
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&frame, 0, sizeof(frame));
  frame.topic = PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA;
  frame.payload.data = fixture;
  frame.payload.size = fixture_size;
  memset(automatic_response, 0, sizeof(*automatic_response));
  result = prodigy_neuron_hub_handle_message_frame(hub, &frame, automatic_response);
  free(fixture);
  return result;
}

static prodigy_neuron_hub *create_resize_hub(callback_state *state, int neuron_fd)
{
  static const uint8_t private6[16] = {0xfdu};
  test_buffer parameters = {{0}, 0};
  prodigy_neuron_hub_callbacks callbacks;
  prodigy_neuron_hub_options options;
  prodigy_neuron_hub *hub = NULL;
  int bootstrap_pipe[2] = {-1, -1};
  char fd_text[32];
  char *argv[] = {(char *)"prodigy_neuron_hub_selftest", NULL};

  append_magic(&parameters, "PRDPAR03");
  append_sequence(&parameters, 0);
  append_u32(&parameters, 1024);
  append_u32(&parameters, 2048);
  append_u16(&parameters, 3);
  append_u8(&parameters, 0); /* isolated child cgroups */
  append_i32(&parameters, -1); /* no background child */
  append_i32(&parameters, 9);
  append_i32(&parameters, 1);
  append_i32(&parameters, 3);
  append_u8(&parameters, 7);
  append_bytes(&parameters, (const uint8_t *)"Resizer", 7);
  append_u8(&parameters, 0); /* no own roles */
  append_u32(&parameters, 2); /* shard group */
  append_u32(&parameters, 4); /* shard groups */
  append_u32(&parameters, 0); /* own services */
  append_u32(&parameters, 0); /* subscription pairings */
  append_u32(&parameters, 0); /* advertisement pairings */
  append_ip_prefix(&parameters, private6, 64);
  append_u8(&parameters, 0);
  append_u8(&parameters, 17);
  append_u32(&parameters, 0); /* flags */
  append_u8(&parameters, 0);  /* no credential bundle */
  append_u64(&parameters, 0); /* deployment id */
  append_u32(&parameters, 0); /* task attempt number */
  expect_true(pipe(bootstrap_pipe) == 0, "resize pipe failed");
  write_all(bootstrap_pipe[1], parameters.bytes, parameters.size);
  expect_true(close(bootstrap_pipe[1]) == 0, "close resize bootstrap pipe failed");
  snprintf(fd_text, sizeof(fd_text), "%d", bootstrap_pipe[0]);
  expect_true(setenv("PRODIGY_PARAMS_FD", fd_text, 1) == 0, "resize setenv failed");

  memset(&callbacks, 0, sizeof(callbacks));
  memset(&options, 0, sizeof(options));
  callbacks.resource_delta = resource_delta;
  options.abi_version = PRODIGY_NEURON_HUB_ABI_VERSION;
  options.argc = 1;
  options.argv = argv;
  options.neuron_fd_override = neuron_fd;
  options.preserve_neuron_fd = 1;
  hub = prodigy_neuron_hub_create(&callbacks, state, &options);
  expect_true(hub != NULL, "resize hub creation failed");
  expect_true(unsetenv("PRODIGY_PARAMS_FD") == 0, "resize unsetenv failed");
  return hub;
}

static void expect_parameters(
    const prodigy_neuron_hub *hub,
    uint16_t logical_cores,
    uint32_t memory_mb,
    uint32_t storage_mb,
    int32_t low_cpu,
    int32_t high_cpu,
    const char *message)
{
  const prodigy_container_parameters *parameters = prodigy_neuron_hub_parameters(hub);
  expect_true(
      parameters->logical_cores == logical_cores && parameters->memory_mb == memory_mb &&
          parameters->storage_mb == storage_mb && parameters->low_cpu == low_cpu && parameters->high_cpu == high_cpu,
      message);
}

static void test_resource_delta(void)
{
  static const char *const payload_fixtures[] = {
      "payload.resource_delta.request_dedicated.bin",
      "payload.resource_delta.request_shared.bin",
      "payload.resource_delta.adopted.bin",
      "payload.resource_delta.rejected_unspecified.bin",
      "payload.resource_delta.rejected_relaunch_required.bin",
      "payload.resource_delta.rejected_below_allocated.bin",
      "payload.resource_delta.deferred.bin",
  };
  static const char *const frame_fixtures[] = {
      "frame.resource_delta.request_dedicated.bin",
      "frame.resource_delta.adopted.bin",
      "frame.resource_delta.rejected_below_allocated.bin",
      "frame.resource_delta.deferred.bin",
  };
  static const uint8_t not_now[] = {'n', 'o', 't', ' ', 'n', 'o', 'w'};
  static const uint8_t caches[] = "caches sized at start";
  static const uint8_t below[] = "storage below allocated";
  static const uint8_t quiescing[] = "workers quiescing";
  uint8_t long_reason[PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES + 1u];
  prodigy_resource_delta delta;
  prodigy_resource_delta request;
  prodigy_resize_adoption_declaration declaration;
  prodigy_message_frame parsed;
  prodigy_message_frame automatic_response;
  prodigy_bytes built = {0};
  callback_state state;
  prodigy_neuron_hub *hub = NULL;
  uint8_t *fixture = NULL;
  uint8_t *mutated = NULL;
  size_t fixture_size = 0;
  size_t index = 0;
  int sockets[2] = {-1, -1};

  expect_true(PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA == 8 && PRODIGY_CONTAINER_TOPIC_HEALTHY == 6, "unexpected resize topics");

  /* Every payload fixture decodes and re-encodes to the same bytes. */
  for (index = 0; index < sizeof(payload_fixtures) / sizeof(payload_fixtures[0]); ++index)
  {
    fixture = read_fixture_named(payload_fixtures[index], &fixture_size);
    expect_true(
        prodigy_decode_resource_delta_payload(fixture, fixture_size, &delta) == PRODIGY_RESULT_OK,
        payload_fixtures[index]);
    expect_true(prodigy_encode_resource_delta_payload(&delta, &built) == PRODIGY_RESULT_OK, payload_fixtures[index]);
    expect_bytes_equal(built.data, built.size, fixture, fixture_size, payload_fixtures[index]);
    prodigy_bytes_free(&built);
    free(fixture);
  }
  for (index = 0; index < sizeof(frame_fixtures) / sizeof(frame_fixtures[0]); ++index)
  {
    fixture = read_fixture_named(frame_fixtures[index], &fixture_size);
    memset(&parsed, 0, sizeof(parsed));
    expect_true(prodigy_parse_message_frame(fixture, fixture_size, &parsed) == PRODIGY_RESULT_OK, frame_fixtures[index]);
    expect_true(parsed.topic == PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, frame_fixtures[index]);
    expect_true(
        prodigy_decode_resource_delta_payload(parsed.payload.data, parsed.payload.size, &delta) == PRODIGY_RESULT_OK,
        frame_fixtures[index]);
    expect_true(prodigy_build_resource_delta_frame(&delta, &built) == PRODIGY_RESULT_OK, frame_fixtures[index]);
    expect_bytes_equal(built.data, built.size, fixture, fixture_size, frame_fixtures[index]);
    prodigy_bytes_free(&built);
    prodigy_message_frame_free(&parsed);
    free(fixture);
  }

  fixture = read_fixture_named("payload.resource_delta.request_dedicated.bin", &fixture_size);
  expect_true(fixture_size == PRODIGY_RESOURCE_DELTA_FIXED_BYTES, "request fixture is not 37 bytes");
  expect_true(prodigy_decode_resource_delta_payload(fixture, fixture_size, &request) == PRODIGY_RESULT_OK, "request decode");
  expect_true(
      request.phase == PRODIGY_RESOURCE_DELTA_PHASE_REQUEST && request.delta_id == 41u &&
          request.cpu_mode == PRODIGY_RESOURCE_DELTA_CPU_MODE_DEDICATED && request.logical_cores == 6u &&
          request.cpu_millis == 6000u && request.memory_mb == 2048u && request.storage_mb == 8192u &&
          request.low_cpu == 2u && request.high_cpu == 7u && request.is_downscale == 0u &&
          request.grace_seconds == 45u && request.reason_code == PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED &&
          request.reason_length == 0u,
      "unexpected dedicated request fields");

  /* Malformed requests: old version, zero delta_id, a reason code on a
   * request, a shared CPU range, an inverted dedicated range, a trailing
   * byte, a missing byte. */
  mutated = (uint8_t *)malloc(fixture_size + 1u);
  expect_true(mutated != NULL, "malloc mutated request failed");
  for (index = 0; index < 7u; ++index)
  {
    size_t size = fixture_size;
    memcpy(mutated, fixture, fixture_size);
    switch (index)
    {
      case 0: mutated[0] = 1u; break;
      case 1: memset(mutated + 2, 0, 8u); break;
      case 2: mutated[34] = 1u; break;
      case 3: mutated[10] = 1u; break;
      case 4: mutated[25] = 9u; break;
      case 5: mutated[size] = 0u; size += 1u; break;
      default: size -= 1u; break;
    }
    expect_true(
        prodigy_decode_resource_delta_payload(mutated, size, &delta) == PRODIGY_RESULT_PROTOCOL,
        "malformed resource delta accepted");
  }
  free(mutated);
  free(fixture);
  delta = request;
  delta.phase = PRODIGY_RESOURCE_DELTA_PHASE_REJECTED;
  delta.reason_length = PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES + 1u;
  expect_true(prodigy_encode_resource_delta_payload(&delta, &built) == PRODIGY_RESULT_ARGUMENT, "oversized reason encoded");

  fixture = read_fixture_named("payload.resource_delta.request_shared.bin", &fixture_size);
  expect_true(prodigy_decode_resource_delta_payload(fixture, fixture_size, &delta) == PRODIGY_RESULT_OK, "shared decode");
  expect_true(
      delta.delta_id == 42u && delta.cpu_mode == PRODIGY_RESOURCE_DELTA_CPU_MODE_SHARED && delta.logical_cores == 2u &&
          delta.cpu_millis == 1500u && delta.memory_mb == 1024u && delta.storage_mb == 4096u && delta.low_cpu == 0u &&
          delta.high_cpu == 0u && delta.is_downscale == 1u && delta.grace_seconds == 30u,
      "unexpected shared request fields");
  free(fixture);

  /* Declarations. */
  fixture = read_fixture_named("payload.healthy.declared.bin", &fixture_size);
  expect_true(
      prodigy_decode_resize_adoption_declaration(fixture, fixture_size, &declaration) == PRODIGY_RESULT_OK &&
          declaration.acknowledges_resize == 1u && declaration.adoption_timeout_seconds == 45u,
      "declared declaration fixture");
  expect_true(prodigy_encode_resize_adoption_declaration(&declaration, &built) == PRODIGY_RESULT_OK, "encode declared");
  expect_bytes_equal(built.data, built.size, fixture, fixture_size, "declared declaration bytes");
  prodigy_bytes_free(&built);
  free(fixture);
  fixture = read_fixture_named("payload.healthy.undeclared.bin", &fixture_size);
  expect_true(
      prodigy_decode_resize_adoption_declaration(fixture, fixture_size, &declaration) == PRODIGY_RESULT_OK &&
          declaration.acknowledges_resize == 0u && declaration.adoption_timeout_seconds == 30u,
      "undeclared declaration fixture");
  free(fixture);
  fixture = read_fixture_named("frame.healthy.declared.bin", &fixture_size);
  declaration.acknowledges_resize = 1u;
  declaration.adoption_timeout_seconds = 45u;
  expect_true(prodigy_build_ready_frame(&declaration, &built) == PRODIGY_RESULT_OK, "build declared ready frame");
  expect_bytes_equal(built.data, built.size, fixture, fixture_size, "declared ready frame bytes");
  prodigy_bytes_free(&built);
  free(fixture);
  fixture = read_fixture_named("frame.healthy.undeclared.bin", &fixture_size);
  expect_true(prodigy_build_ready_frame(NULL, &built) == PRODIGY_RESULT_OK, "build undeclared ready frame");
  expect_bytes_equal(built.data, built.size, fixture, fixture_size, "undeclared ready frame bytes");
  prodigy_bytes_free(&built);
  free(fixture);
  declaration.adoption_timeout_seconds = 601u;
  expect_true(prodigy_build_ready_frame(&declaration, &built) == PRODIGY_RESULT_ARGUMENT, "601 s timeout accepted");

  /* Topic 11 carried the retired resource delta ack and is rejected. */
  {
    test_buffer topic11 = {{0}, 0};
    append_frame(&topic11, 11u, NULL, 0);
    memset(&parsed, 0, sizeof(parsed));
    expect_true(
        prodigy_parse_message_frame(topic11.bytes, topic11.size, &parsed) == PRODIGY_RESULT_PROTOCOL,
        "retired topic 11 accepted");
  }

  /* Declared hub: the handler answers; each answer goes out once and comes
   * back after every ready frame and on a repeated request. */
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "resize socketpair failed");
  memset(&state, 0, sizeof(state));
  hub = create_resize_hub(&state, sockets[0]);
  expect_true(prodigy_neuron_hub_declare_resize_adoption(hub, 0u) == PRODIGY_RESULT_ARGUMENT, "0 s timeout accepted");
  expect_true(prodigy_neuron_hub_declare_resize_adoption(hub, 601u) == PRODIGY_RESULT_ARGUMENT, "601 s timeout accepted");
  expect_true(prodigy_neuron_hub_declare_resize_adoption(hub, 45u) == PRODIGY_RESULT_OK, "declare resize adoption");
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "declared signal_ready");
  expect_frame_fixture(sockets[1], "frame.healthy.declared.bin", "declared ready frame");
  expect_no_frame(sockets[1], "ready frame without a pending answer sent more");
  expect_true(prodigy_neuron_hub_pending_resource_delta(hub) == NULL, "pending resize before any request");
  expect_true(
      prodigy_neuron_hub_adopt_resource_delta(hub, 41u, 6u, 6000u, 2048u, 8192u) == PRODIGY_RESULT_ARGUMENT,
      "answer without a pending request accepted");

  expect_true(
      handle_resource_delta_fixture(hub, "payload.resource_delta.request_dedicated.bin", &automatic_response) ==
          PRODIGY_RESULT_OK,
      "declared request rejected");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE, "first request answered automatically");
  expect_true(state.resource_delta_count == 1, "request not dispatched");
  expect_true(memcmp(&state.last_resource_delta, &request, sizeof(request)) == 0, "dispatched request differs");
  expect_parameters(hub, 3u, 1024u, 2048u, 1, 3, "declared request changed the parameters");
  expect_true(prodigy_neuron_hub_pending_resource_delta(hub)->delta_id == 41u, "pending resize id");
  expect_true(
      prodigy_neuron_hub_adopt_resource_delta(hub, 40u, 6u, 6000u, 2048u, 8192u) == PRODIGY_RESULT_ARGUMENT,
      "answer for another delta_id accepted");

  expect_true(
      prodigy_neuron_hub_reject_resource_delta(
          hub, 41u, not_now, sizeof(not_now), PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED) == PRODIGY_RESULT_OK,
      "reject unspecified");
  expect_payload_frame(
      sockets[1], PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, "payload.resource_delta.rejected_unspecified.bin", "rejected unspecified");
  expect_true(
      prodigy_neuron_hub_reject_resource_delta(
          hub, 41u, caches, sizeof(caches) - 1u, PRODIGY_RESOURCE_DELTA_REASON_RELAUNCH_REQUIRED) == PRODIGY_RESULT_OK,
      "reject relaunch required");
  expect_payload_frame(
      sockets[1],
      PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA,
      "payload.resource_delta.rejected_relaunch_required.bin",
      "rejected relaunch required");
  expect_true(
      prodigy_neuron_hub_reject_resource_delta(
          hub, 41u, below, sizeof(below) - 1u, PRODIGY_RESOURCE_DELTA_REASON_BELOW_ALLOCATED) == PRODIGY_RESULT_OK,
      "reject below allocated");
  expect_frame_fixture(sockets[1], "frame.resource_delta.rejected_below_allocated.bin", "rejected below allocated");
  memset(long_reason, 'x', sizeof(long_reason));
  expect_true(
      prodigy_neuron_hub_reject_resource_delta(
          hub, 41u, long_reason, sizeof(long_reason), PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED) == PRODIGY_RESULT_ARGUMENT,
      "oversized reason accepted");
  expect_true(
      prodigy_neuron_hub_defer_resource_delta(
          hub, 41u, quiescing, sizeof(quiescing) - 1u, PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED) == PRODIGY_RESULT_OK,
      "defer");
  expect_frame_fixture(sockets[1], "frame.resource_delta.deferred.bin", "deferred");
  expect_parameters(hub, 3u, 1024u, 2048u, 1, 3, "non-adopted answers changed the parameters");
  expect_true(prodigy_neuron_hub_adopt_resource_delta(hub, 41u, 5u, 5000u, 2048u, 8192u) == PRODIGY_RESULT_OK, "adopt");
  expect_frame_fixture(sockets[1], "frame.resource_delta.adopted.bin", "adopted");
  expect_parameters(hub, 5u, 2048u, 8192u, 2, 7, "adoption did not update the parameters");
  expect_no_frame(sockets[1], "answers sent more than once");

  /* A new connection: the ready frame, then the latest answer. */
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "second signal_ready");
  expect_frame_fixture(sockets[1], "frame.healthy.declared.bin", "ready frame before the re-sent answer");
  expect_frame_fixture(sockets[1], "frame.resource_delta.adopted.bin", "answer re-sent after ready");
  expect_no_frame(sockets[1], "ready frames sent more");

  /* The Neuron re-sends the pending request: same delta_id, same resize. */
  expect_true(
      handle_resource_delta_fixture(hub, "payload.resource_delta.request_dedicated.bin", &automatic_response) ==
          PRODIGY_RESULT_OK,
      "repeated request rejected");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, "repeated request not answered");
  fixture = read_fixture_named("payload.resource_delta.adopted.bin", &fixture_size);
  expect_bytes_equal(
      automatic_response.payload.data, automatic_response.payload.size, fixture, fixture_size, "repeated request answer");
  free(fixture);
  prodigy_message_frame_free(&automatic_response);
  expect_true(state.resource_delta_count == 1, "repeated request dispatched again");

  /* A reply-phase frame from the Neuron is ignored. */
  expect_true(
      handle_resource_delta_fixture(hub, "payload.resource_delta.deferred.bin", &automatic_response) == PRODIGY_RESULT_OK &&
          automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE && state.resource_delta_count == 1,
      "reply-phase frame from the Neuron not ignored");

  /* A new delta_id replaces the pending one and clears the old answer. */
  expect_true(
      handle_resource_delta_fixture(hub, "payload.resource_delta.request_shared.bin", &automatic_response) ==
              PRODIGY_RESULT_OK &&
          automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE,
      "new request");
  expect_true(state.resource_delta_count == 2 && state.last_resource_delta.delta_id == 42u, "new request not dispatched");
  expect_true(
      prodigy_neuron_hub_adopt_resource_delta(hub, 41u, 5u, 5000u, 2048u, 8192u) == PRODIGY_RESULT_ARGUMENT,
      "answer for the replaced delta_id accepted");
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "third signal_ready");
  expect_frame_fixture(sockets[1], "frame.healthy.declared.bin", "ready frame after a new request");
  expect_no_frame(sockets[1], "old answer re-sent for a new request");
  expect_true(prodigy_neuron_hub_adopt_resource_delta(hub, 42u, 2u, 1500u, 1024u, 4096u) == PRODIGY_RESULT_OK, "adopt shared");
  {
    test_buffer frame = {{0}, 0};
    prodigy_resource_delta expected;
    read_frame_bytes(sockets[1], &frame);
    memset(&parsed, 0, sizeof(parsed));
    expect_true(prodigy_parse_message_frame(frame.bytes, frame.size, &parsed) == PRODIGY_RESULT_OK, "parse shared answer");
    expect_true(
        prodigy_decode_resource_delta_payload(parsed.payload.data, parsed.payload.size, &delta) == PRODIGY_RESULT_OK,
        "decode shared answer");
    fixture = read_fixture_named("payload.resource_delta.request_shared.bin", &fixture_size);
    expect_true(prodigy_decode_resource_delta_payload(fixture, fixture_size, &expected) == PRODIGY_RESULT_OK, "shared fixture");
    expected.phase = PRODIGY_RESOURCE_DELTA_PHASE_ADOPTED;
    expect_true(memcmp(&delta, &expected, sizeof(delta)) == 0, "shared answer does not echo the request");
    free(fixture);
    prodigy_message_frame_free(&parsed);
  }
  expect_parameters(hub, 2u, 1024u, 4096u, 2, 7, "shared adoption changed the CPU range");
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(sockets[0]) == 0 && close(sockets[1]) == 0, "close resize sockets failed");

  /* Undeclared: the ready frame says so, the Neuron's step completes the
   * resize and the parameters follow the request. */
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "undeclared socketpair failed");
  memset(&state, 0, sizeof(state));
  hub = create_resize_hub(&state, sockets[0]);
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "undeclared signal_ready");
  expect_frame_fixture(sockets[1], "frame.healthy.undeclared.bin", "undeclared ready frame");
  expect_true(
      handle_resource_delta_fixture(hub, "payload.resource_delta.request_dedicated.bin", &automatic_response) ==
              PRODIGY_RESULT_OK &&
          automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE,
      "undeclared request");
  expect_true(state.resource_delta_count == 1, "undeclared request not dispatched");
  expect_parameters(hub, 6u, 2048u, 8192u, 2, 7, "undeclared request did not update the parameters");
  expect_no_frame(sockets[1], "undeclared request answered");
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(sockets[0]) == 0 && close(sockets[1]) == 0, "close undeclared sockets failed");
}

static void expect_single_holder_state(
    const prodigy_neuron_hub *hub,
    prodigy_service_role role,
    uint32_t shard_group,
    uint8_t known,
    uint64_t generation,
    uint8_t is_holder,
    const char *message)
{
  prodigy_single_holder_state state = prodigy_neuron_hub_single_holder_state(hub, role, shard_group);
  expect_true(state.known == known && state.generation == generation && state.is_holder == is_holder, message);
}

static void handle_single_holder_payload(
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size,
    prodigy_result expected,
    const char *message)
{
  prodigy_message_frame frame;

  memset(&frame, 0, sizeof(frame));
  frame.topic = PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER;
  frame.payload.data = (uint8_t *)payload;
  frame.payload.size = payload_size;
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == expected, message);
}

/* The single-holder notice: fixture decode, the callback and getter, latest
 * wins, an unlisted service, and strict rejection with no callback or state
 * change. */
static void test_single_holder(void)
{
  static const prodigy_service_role clients = PRODIGY_SERVICE_ROLE_CLIENTS;
  static const prodigy_service_role siblings = PRODIGY_SERVICE_ROLE_SIBLINGS;
  static const uint8_t private6[16] = {0xfdu};
  size_t fixture_payload_size = 0;
  size_t fixture_frame_size = 0;
  uint8_t *fixture_payload = read_fixture_named("payload.single_holder.holder.bin", &fixture_payload_size);
  uint8_t *fixture_frame = read_fixture_named("frame.single_holder.holder.bin", &fixture_frame_size);
  test_buffer parameters = {{0}, 0};
  test_buffer bad = {{0}, 0};
  prodigy_single_holder_notice notice;
  prodigy_message_frame frame;
  prodigy_bytes built = {0};
  prodigy_neuron_hub_callbacks callbacks;
  prodigy_neuron_hub_options options;
  callback_state state;
  prodigy_neuron_hub *hub = NULL;
  int bootstrap_pipe[2] = {-1, -1};
  int neuron_fd = -1;
  char fd_text[32];
  char *argv[] = {(char *)"prodigy_neuron_hub_selftest", NULL};
  size_t index = 0;

  expect_true(fixture_payload_size == PRODIGY_SINGLE_HOLDER_NOTICE_BYTES, "single holder payload fixture size");
  expect_true(
      prodigy_decode_single_holder_notice(fixture_payload, fixture_payload_size, &notice) == PRODIGY_RESULT_OK,
      "single holder payload fixture rejected");
  expect_true(
      notice.role == clients && notice.shard_group == 2u && notice.generation == 7u && notice.is_holder == 1u,
      "unexpected single holder fixture notice");
  expect_true(
      prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER, fixture_payload, fixture_payload_size, &built) ==
          PRODIGY_RESULT_OK,
      "build single holder frame failed");
  expect_bytes_equal(built.data, built.size, fixture_frame, fixture_frame_size, "built single holder frame fixture mismatch");
  prodigy_bytes_free(&built);
  memset(&frame, 0, sizeof(frame));
  expect_true(
      prodigy_parse_message_frame(fixture_frame, fixture_frame_size, &frame) == PRODIGY_RESULT_OK,
      "single holder frame fixture rejected");
  expect_true(frame.topic == PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER && frame.topic == 38, "unexpected single holder topic");
  expect_bytes_equal(
      frame.payload.data,
      frame.payload.size,
      fixture_payload,
      fixture_payload_size,
      "single holder frame payload mismatch");

  /* PRDPAR03 startup parameters advertising group 2's `clients` and
   * `siblings`. */
  append_magic(&parameters, "PRDPAR03");
  append_sequence(&parameters, 0);
  append_u32(&parameters, 1024);
  append_u32(&parameters, 2048);
  append_u16(&parameters, 3);
  append_u8(&parameters, 0); /* isolated child cgroups */
  append_i32(&parameters, -1); /* no background child */
  append_i32(&parameters, 9);
  append_i32(&parameters, 1);
  append_i32(&parameters, 3);
  append_u8(&parameters, 9);
  append_bytes(&parameters, (const uint8_t *)"Inventory", 9);
  append_u8(&parameters, 0x06u); /* clients, siblings */
  append_u32(&parameters, 2); /* shard group */
  append_u32(&parameters, 4); /* shard groups */
  append_u32(&parameters, 2); /* own services */
  append_u8(&parameters, (uint8_t)clients);
  append_u32(&parameters, 2);
  append_u16(&parameters, 19111);
  append_u8(&parameters, (uint8_t)siblings);
  append_u32(&parameters, 2);
  append_u16(&parameters, 19112);
  append_u32(&parameters, 0); /* subscription pairings */
  append_u32(&parameters, 0); /* advertisement pairings */
  append_ip_prefix(&parameters, private6, 64);
  append_u8(&parameters, 0);
  append_u8(&parameters, 17);
  append_u32(&parameters, 0); /* flags */
  append_u8(&parameters, 0); /* no credential bundle */
  append_u64(&parameters, 0); /* deployment id */
  append_u32(&parameters, 0); /* task attempt number */
  expect_true(pipe(bootstrap_pipe) == 0, "single holder pipe failed");
  write_all(bootstrap_pipe[1], parameters.bytes, parameters.size);
  expect_true(close(bootstrap_pipe[1]) == 0, "close single holder bootstrap pipe failed");
  snprintf(fd_text, sizeof(fd_text), "%d", bootstrap_pipe[0]);
  expect_true(setenv("PRODIGY_PARAMS_FD", fd_text, 1) == 0, "single holder setenv failed");
  neuron_fd = open("/dev/null", O_RDWR);
  expect_true(neuron_fd >= 0, "open /dev/null failed");

  memset(&callbacks, 0, sizeof(callbacks));
  memset(&options, 0, sizeof(options));
  memset(&state, 0, sizeof(state));
  callbacks.single_holder = single_holder;
  options.abi_version = PRODIGY_NEURON_HUB_ABI_VERSION;
  options.argc = 1;
  options.argv = argv;
  options.neuron_fd_override = neuron_fd;
  options.preserve_neuron_fd = 1;
  hub = prodigy_neuron_hub_create(&callbacks, &state, &options);
  expect_true(hub != NULL, "single holder hub creation failed");
  expect_true(unsetenv("PRODIGY_PARAMS_FD") == 0, "single holder unsetenv failed");

  expect_single_holder_state(hub, clients, 2u, 0u, 0u, 0u, "single holder state known before any notice");
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == PRODIGY_RESULT_OK, "single holder frame rejected");
  expect_true(state.single_holder_count == 1, "single holder callback missing");
  expect_true(state.last_single_holder_role == clients, "unexpected single holder role");
  expect_true(state.last_single_holder_shard_group == 2u, "unexpected single holder shard group");
  expect_true(state.last_single_holder_generation == 7u, "unexpected single holder generation");
  expect_true(state.last_single_holder_is_holder == 1u, "single holder should hold");
  expect_single_holder_state(hub, clients, 2u, 1u, 7u, 1u, "unexpected single holder state");
  expect_single_holder_state(hub, siblings, 2u, 0u, 0u, 0u, "siblings should have no single holder state");

  /* Wrong size (15, 17), version 1 or 3, role 0 or 6, is_holder 2,
   * reserved 1, generation 0. */
  for (index = 0; index < 9u; index += 1)
  {
    bad.size = 0;
    append_bytes(&bad, fixture_payload, fixture_payload_size);
    if (index == 0u)
    {
      bad.size = 15u;
    }
    else if (index == 1u)
    {
      append_u8(&bad, 0u);
    }
    else if (index == 2u)
    {
      bad.bytes[0] = 1u;
    }
    else if (index == 3u)
    {
      bad.bytes[0] = 3u;
    }
    else if (index == 4u)
    {
      bad.bytes[1] = 0u;
    }
    else if (index == 5u)
    {
      bad.bytes[1] = 6u;
    }
    else if (index == 6u)
    {
      bad.bytes[2] = 2u;
    }
    else if (index == 7u)
    {
      bad.bytes[3] = 1u;
    }
    else
    {
      memset(bad.bytes + 8u, 0, 8u);
    }
    expect_true(
        prodigy_decode_single_holder_notice(bad.bytes, bad.size, &notice) == PRODIGY_RESULT_PROTOCOL,
        "malformed single holder notice decoded");
    handle_single_holder_payload(hub, bad.bytes, bad.size, PRODIGY_RESULT_PROTOCOL, "malformed single holder frame accepted");
  }
  expect_true(state.single_holder_count == 1, "malformed single holder notice dispatched");
  expect_single_holder_state(hub, clients, 2u, 1u, 7u, 1u, "malformed single holder notice changed state");

  /* Latest wins: the ex-holder learns it lost the role. */
  bad.size = 0;
  append_bytes(&bad, fixture_payload, fixture_payload_size);
  bad.bytes[8] = 8u;
  bad.bytes[2] = 0u;
  handle_single_holder_payload(hub, bad.bytes, bad.size, PRODIGY_RESULT_OK, "lost single holder notice rejected");
  expect_single_holder_state(hub, clients, 2u, 1u, 8u, 0u, "latest single holder notice should win");

  /* A service missing from own_services still delivers. */
  bad.bytes[4] = 3u;
  handle_single_holder_payload(hub, bad.bytes, bad.size, PRODIGY_RESULT_OK, "unlisted single holder notice rejected");
  expect_true(state.single_holder_count == 3, "unlisted single holder notice not dispatched");
  expect_true(
      state.last_single_holder_role == clients && state.last_single_holder_shard_group == 3u,
      "unexpected unlisted single holder service");
  expect_single_holder_state(hub, clients, 2u, 1u, 8u, 0u, "unlisted notice changed the listed state");

  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron_fd) == 0, "close single holder neuron fd failed");
  prodigy_message_frame_free(&frame);
  free(fixture_payload);
  free(fixture_frame);
}

#if defined(__linux__)
/* The container CPU range helpers on the test's own cpuset: the range is
 * contiguous on a build host, a thread pins to its last index and reads back
 * exactly that core, and an index past the range is refused. Runs on its own
 * thread so the main thread's affinity is left alone. */
static void *cpu_range_checks(void *unused)
{
  (void)unused;
  int32_t low = -1, high = -1;
  const prodigy_result result = prodigy_container_current_cpu_range(&low, &high);
  if (result == PRODIGY_RESULT_PROTOCOL)
  {
    puts("cpu range checks skipped: this host's cpuset is not one contiguous range");
    return NULL;
  }
  expect_true(result == PRODIGY_RESULT_OK && low >= 0 && high >= low, "current cpu range unreadable");
  int32_t pinned = -1;
  expect_true(prodigy_pin_this_thread_to_container_cpu_index((uint32_t)(high - low), &pinned) == PRODIGY_RESULT_OK && pinned == high,
              "pinning to the last index did not pin to the last core");
  cpu_set_t set;
  CPU_ZERO(&set);
  expect_true(sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) == 1 && CPU_ISSET(high, &set),
              "the pinned thread is not on exactly its core");
  int32_t low_again = -1, high_again = -1;
  expect_true(prodigy_container_current_cpu_range(&low_again, &high_again) == PRODIGY_RESULT_OK && low_again == low && high_again == high,
              "a pinned thread no longer reads the whole range");
  expect_true(prodigy_pin_this_thread_to_container_cpu_index((uint32_t)(high - low) + 1u, NULL) == PRODIGY_RESULT_ARGUMENT,
              "an index past the range was not refused");
  return NULL;
}
#endif

static void expect_pairing_rejected(prodigy_neuron_hub *hub, const uint8_t *payload, size_t payload_size, const char *message)
{
  prodigy_pairing pairing;
  prodigy_message_frame frame;

  expect_true(prodigy_decode_pairing_payload(payload, payload_size, &pairing) == PRODIGY_RESULT_PROTOCOL, message);
  memset(&frame, 0, sizeof(frame));
  frame.payload.data = (uint8_t *)payload;
  frame.payload.size = payload_size;
  frame.topic = PRODIGY_CONTAINER_TOPIC_SUBSCRIPTION_PAIRING;
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == PRODIGY_RESULT_PROTOCOL, message);
  frame.topic = PRODIGY_CONTAINER_TOPIC_ADVERTISEMENT_PAIRING;
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == PRODIGY_RESULT_PROTOCOL, message);
}

/* Pairings (topics 4 and 5): the canonical fixtures decode and dispatch to
 * the matching callback, and every malformed body is rejected before any
 * callback. */
static void test_pairings(prodigy_neuron_hub *hub, callback_state *state)
{
  size_t subscription_size = 0;
  size_t advertisement_size = 0;
  size_t subscription_frame_size = 0;
  size_t advertisement_frame_size = 0;
  uint8_t *subscription = read_fixture_named("payload.subscription_pairing.activate.bin", &subscription_size);
  uint8_t *advertisement = read_fixture_named("payload.advertisement_pairing.activate.bin", &advertisement_size);
  uint8_t *subscription_frame = read_fixture_named("frame.subscription_pairing.activate.bin", &subscription_frame_size);
  uint8_t *advertisement_frame = read_fixture_named("frame.advertisement_pairing.activate.bin", &advertisement_frame_size);
  test_buffer bad = {{0}, 0};
  prodigy_pairing pairing;
  prodigy_message_frame frame;
  size_t index = 0;

  expect_true(subscription_size == PRODIGY_PAIRING_FRAME_FIXED_BYTES + 9u, "unexpected subscription pairing fixture size");
  expect_true(advertisement_size == PRODIGY_PAIRING_FRAME_FIXED_BYTES + 7u, "unexpected advertisement pairing fixture size");
  expect_true(
      prodigy_decode_pairing_payload(subscription, subscription_size, &pairing) == PRODIGY_RESULT_OK,
      "subscription pairing fixture rejected");
  expect_canonical_pairing(&pairing, 2u, "Inventory", "unexpected subscription pairing fixture");
  expect_true(prodigy_pairing_peer_is(&pairing, "Inventory", PRODIGY_SERVICE_ROLE_CLIENTS), "subscription peer mismatch");
  expect_true(!prodigy_pairing_peer_is(&pairing, "Inventor", PRODIGY_SERVICE_ROLE_CLIENTS), "subscription peer prefix matched");
  expect_true(!prodigy_pairing_peer_is(&pairing, "Inventory", PRODIGY_SERVICE_ROLE_SIBLINGS), "subscription peer role ignored");
  expect_true(
      prodigy_decode_pairing_payload(advertisement, advertisement_size, &pairing) == PRODIGY_RESULT_OK,
      "advertisement pairing fixture rejected");
  expect_canonical_pairing(&pairing, PRODIGY_NO_SHARD_GROUP, "Gateway", "unexpected advertisement pairing fixture");

  state->subscription_pairing_count = 0;
  state->advertisement_pairing_count = 0;
  memset(&frame, 0, sizeof(frame));
  expect_true(
      prodigy_parse_message_frame(subscription_frame, subscription_frame_size, &frame) == PRODIGY_RESULT_OK &&
          frame.topic == PRODIGY_CONTAINER_TOPIC_SUBSCRIPTION_PAIRING,
      "subscription pairing frame fixture rejected");
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == PRODIGY_RESULT_OK, "hub rejected subscription pairing");
  prodigy_message_frame_free(&frame);
  expect_true(state->subscription_pairing_count == 1 && state->advertisement_pairing_count == 0, "subscription pairing not dispatched");
  expect_canonical_pairing(&state->last_subscription_pairing, 2u, "Inventory", "unexpected dispatched subscription pairing");
  expect_true(
      prodigy_parse_message_frame(advertisement_frame, advertisement_frame_size, &frame) == PRODIGY_RESULT_OK &&
          frame.topic == PRODIGY_CONTAINER_TOPIC_ADVERTISEMENT_PAIRING,
      "advertisement pairing frame fixture rejected");
  expect_true(prodigy_neuron_hub_handle_message_frame(hub, &frame, NULL) == PRODIGY_RESULT_OK, "hub rejected advertisement pairing");
  prodigy_message_frame_free(&frame);
  expect_true(state->subscription_pairing_count == 1 && state->advertisement_pairing_count == 1, "advertisement pairing not dispatched");
  expect_canonical_pairing(
      &state->last_advertisement_pairing,
      PRODIGY_NO_SHARD_GROUP,
      "Gateway",
      "unexpected dispatched advertisement pairing");

  /* A revoke (activate 0) is valid. */
  memcpy(bad.bytes, subscription, subscription_size);
  bad.bytes[1] = 0u;
  expect_true(
      prodigy_decode_pairing_payload(bad.bytes, subscription_size, &pairing) == PRODIGY_RESULT_OK && pairing.activate == 0u,
      "revoking pairing rejected");

  /* Every truncation, a trailing byte, version 0 or 2, activate 2, reserved
   * 1, role 0, 6 or 255, name length 0, 97 or past the end, and a name byte
   * outside the alphabet. */
  for (index = 0; index < subscription_size; index += 1)
  {
    expect_pairing_rejected(hub, subscription, index, "truncated pairing accepted");
  }
  for (index = 0; index < 13u; index += 1)
  {
    size_t size = subscription_size;
    memcpy(bad.bytes, subscription, subscription_size);
    switch (index)
    {
      case 0:
        bad.bytes[size] = 0u;
        size += 1u;
        break;
      case 1:
        bad.bytes[0] = 0u;
        break;
      case 2:
        bad.bytes[0] = 2u;
        break;
      case 3:
        bad.bytes[1] = 2u;
        break;
      case 4:
        bad.bytes[3] = 1u;
        break;
      case 5:
        bad.bytes[2] = 0u;
        break;
      case 6:
        bad.bytes[2] = 6u;
        break;
      case 7:
        bad.bytes[2] = 255u;
        break;
      case 8:
        bad.bytes[54] = 0u;
        size = 55u;
        break;
      case 9:
        bad.bytes[54] = 97u;
        memset(bad.bytes + 55, 'a', 97u);
        size = 55u + 97u;
        break;
      case 10:
        bad.bytes[54] = 10u;
        break;
      case 11:
        bad.bytes[55] = ' ';
        break;
      default:
        bad.bytes[63] = '/';
        break;
    }
    expect_pairing_rejected(hub, bad.bytes, size, "malformed pairing accepted");
  }
  /* The longest name, 96 bytes, decodes. */
  memcpy(bad.bytes, subscription, 54u);
  bad.bytes[54] = 96u;
  memset(bad.bytes + 55, 'z', 96u);
  expect_true(
      prodigy_decode_pairing_payload(bad.bytes, 55u + 96u, &pairing) == PRODIGY_RESULT_OK &&
          pairing.peer_application_name_length == 96u && pairing.peer_application_name[96] == '\0',
      "96-byte peer name rejected");
  expect_true(
      state->subscription_pairing_count == 1 && state->advertisement_pairing_count == 1,
      "malformed pairing reached a callback");

  free(subscription);
  free(advertisement);
  free(subscription_frame);
  free(advertisement_frame);
}

int main(void)
{
  static const uint8_t private6[16] = {0xfdu};
  static const uint8_t message_payload[5] = {'h', 'e', 'l', 'l', 'o'};
  static const uint8_t aegis_secret[16] = {
      0x10,
      0x11,
      0x12,
      0x13,
      0x14,
      0x15,
      0x16,
      0x17,
      0x18,
      0x19,
      0x1a,
      0x1b,
      0x1c,
      0x1d,
      0x1e,
      0x1f,
  };
  static const uint8_t aegis_address[16] = {
      0xfd,
      0x42,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x01,
  };
  static const uint8_t aegis_nonce[16] = {
      0x80,
      0x81,
      0x82,
      0x83,
      0x84,
      0x85,
      0x86,
      0x87,
      0x88,
      0x89,
      0x8a,
      0x8b,
      0x8c,
      0x8d,
      0x8e,
      0x8f,
  };
  static const uint8_t aegis_plaintext[] = {'f', 'r', 'a', 'm', 'e', '-', 'o', 'n', 'e'};
  static const uint8_t aegis_aux[] = {'m', 'e', 's', 'h', '-', 'a', 'e', 'g', 'i', 's'};
  uint8_t *fixture_bundle = NULL;
  uint8_t *fixture_parameters = NULL;
  uint8_t *fixture_ping = NULL;
  uint8_t *fixture_ready = NULL;
  uint8_t *fixture_statistics = NULL;
  uint8_t *fixture_credentials_refresh_ack = NULL;
  uint8_t *fixture_aegis_hash = NULL;
  uint8_t *fixture_aegis_tfo = NULL;
  uint8_t *fixture_aegis_frame = NULL;
  size_t fixture_bundle_size = 0;
  size_t fixture_parameters_size = 0;
  size_t fixture_ping_size = 0;
  size_t fixture_ready_size = 0;
  size_t fixture_statistics_size = 0;
  size_t fixture_credentials_refresh_ack_size = 0;
  size_t fixture_aegis_hash_size = 0;
  size_t fixture_aegis_tfo_size = 0;
  size_t fixture_aegis_frame_size = 0;

  char fd_text[32];
  char *argv[] = {(char *)"selftest", NULL};
  int bootstrap_pipe[2] = {-1, -1};
  int sockets[2] = {-1, -1};
  test_buffer bootstrap = {{0}, 0};
  test_buffer credential_delta = {{0}, 0};
  test_buffer resumption_ack_payload = {{0}, 0};
  test_buffer frame = {{0}, 0};
  callback_state state;
  prodigy_neuron_hub_callbacks callbacks;
  prodigy_neuron_hub_options options;
  prodigy_neuron_hub *hub = NULL;
  prodigy_credential_bundle bundle;
  prodigy_container_parameters decoded;
  prodigy_bytes ping_bytes;
  prodigy_bytes ready_bytes;
  prodigy_bytes runtime_ready_bytes;
  prodigy_bytes statistics_bytes;
  prodigy_bytes credentials_refresh_ack_bytes;
  prodigy_bytes resumption_ack_frame_bytes;
  prodigy_frame_decoder decoder;
  prodigy_message_frame decoded_ping;
  prodigy_message_frame built_frame;
  prodigy_message_frame decoded_resumption_ack_frame;
  prodigy_message_frame automatic_response;
  prodigy_subscription_pairing aegis_pairing;
  prodigy_aegis_session aegis_session;
  prodigy_u128 nonce;
  prodigy_bytes tfo_data;
  prodigy_bytes encrypted_frame;
  prodigy_bytes decrypted_plaintext;
  prodigy_aegis_frame_header aegis_header;
  uint64_t pairing_hash = 0;

  memset(&state, 0, sizeof(state));
  memset(&callbacks, 0, sizeof(callbacks));
  memset(&options, 0, sizeof(options));
  memset(&bundle, 0, sizeof(bundle));
  memset(&decoded, 0, sizeof(decoded));
  memset(&ping_bytes, 0, sizeof(ping_bytes));
  memset(&ready_bytes, 0, sizeof(ready_bytes));
  memset(&runtime_ready_bytes, 0, sizeof(runtime_ready_bytes));
  memset(&statistics_bytes, 0, sizeof(statistics_bytes));
  memset(&credentials_refresh_ack_bytes, 0, sizeof(credentials_refresh_ack_bytes));
  memset(&resumption_ack_frame_bytes, 0, sizeof(resumption_ack_frame_bytes));
  memset(&decoder, 0, sizeof(decoder));
  memset(&decoded_ping, 0, sizeof(decoded_ping));
  memset(&built_frame, 0, sizeof(built_frame));
  memset(&decoded_resumption_ack_frame, 0, sizeof(decoded_resumption_ack_frame));
  memset(&automatic_response, 0, sizeof(automatic_response));
  memset(&aegis_pairing, 0, sizeof(aegis_pairing));
  memset(&tfo_data, 0, sizeof(tfo_data));
  memset(&encrypted_frame, 0, sizeof(encrypted_frame));
  memset(&decrypted_plaintext, 0, sizeof(decrypted_plaintext));
  memset(&aegis_header, 0, sizeof(aegis_header));

  fixture_bundle = read_fixture_named("startup.credential_bundle.full.bin", &fixture_bundle_size);
  fixture_parameters = read_fixture_named("startup.container_parameters.full.bin", &fixture_parameters_size);
  fixture_ping = read_fixture_named("frame.ping.empty.bin", &fixture_ping_size);
  fixture_ready = read_fixture_named("frame.healthy.undeclared.bin", &fixture_ready_size);
  fixture_statistics = read_fixture_named("frame.statistics.demo.bin", &fixture_statistics_size);
  fixture_credentials_refresh_ack = read_fixture_named("frame.credentials_refresh_ack.empty.bin", &fixture_credentials_refresh_ack_size);
  fixture_aegis_hash = read_fixture_named("aegis.hash.demo.bin", &fixture_aegis_hash_size);
  fixture_aegis_tfo = read_fixture_named("aegis.tfo.demo.bin", &fixture_aegis_tfo_size);
  fixture_aegis_frame = read_fixture_named("aegis.frame.demo.bin", &fixture_aegis_frame_size);

  expect_true(
      prodigy_decode_credential_bundle(
          fixture_bundle,
          fixture_bundle_size,
          &bundle) == PRODIGY_RESULT_OK,
      "credential bundle fixture decode failed");
  expect_true(bundle.bundle_generation == 101u, "unexpected fixture bundle generation");
  expect_true(bundle.tls_identity_count == 1u, "unexpected fixture tls identity count");
  expect_true(bundle.api_credential_count == 1u, "unexpected fixture api credential count");
  expect_true(bundle.tls_resumption_snapshot_count == 1u, "unexpected fixture resumption snapshot count");
  expect_true(bundle.tls_resumption_snapshots[0].generation == 103u, "unexpected fixture resumption generation");
  expect_bytes_equal(
      bundle.tls_resumption_snapshots[0].wormhole_name.data,
      bundle.tls_resumption_snapshots[0].wormhole_name.size,
      (const uint8_t *)"public-api-quic",
      strlen("public-api-quic"),
      "unexpected fixture resumption wormhole");
  expect_true(bundle.tls_resumption_snapshots[0].key_ring_count == 1u, "unexpected fixture resumption key count");
  prodigy_credential_bundle_free(&bundle);

  append_magic(&credential_delta, "PRDDEL01");
  append_u64(&credential_delta, 7);
  append_u32(&credential_delta, 0);
  append_u32(&credential_delta, 1);
  append_string(&credential_delta, "old-cert");
  append_u32(&credential_delta, 0);
  append_u32(&credential_delta, 1);
  append_string(&credential_delta, "old-token");
  append_string(&credential_delta, "rotation");
  append_u32(&credential_delta, 0);
  append_u32(&credential_delta, 0);

  /* A stateless member with one service and one pairing each way. */
  append_magic(&bootstrap, "PRDPAR03");
  append_sequence(&bootstrap, 0);
  append_u32(&bootstrap, 1024);
  append_u32(&bootstrap, 2048);
  append_u16(&bootstrap, 3);
  append_u8(&bootstrap, 2); /* isolated child cgroups */
  append_i32(&bootstrap, 10);
  append_i32(&bootstrap, 11);
  append_i32(&bootstrap, 12); /* background child cgroup */
  append_i32(&bootstrap, 9);
  append_i32(&bootstrap, 1);
  append_i32(&bootstrap, 3);
  append_u8(&bootstrap, 7);
  append_bytes(&bootstrap, (const uint8_t *)"Gateway", 7);
  append_u8(&bootstrap, 0x02u); /* clients */
  append_u32(&bootstrap, PRODIGY_NO_SHARD_GROUP);
  append_u32(&bootstrap, 0);
  append_u32(&bootstrap, 1); /* own services */
  append_u8(&bootstrap, (uint8_t)PRODIGY_SERVICE_ROLE_CLIENTS);
  append_u32(&bootstrap, PRODIGY_NO_SHARD_GROUP);
  append_u16(&bootstrap, 19111);
  append_u32(&bootstrap, 1);
  append_pairing_tail(&bootstrap, PRODIGY_SERVICE_ROLE_SHARDING, 1u, 1u, 3210u, 16u, 32u, 0x1234000000000001ULL, "Inventory");
  append_u32(&bootstrap, 1);
  append_pairing_tail(&bootstrap, PRODIGY_SERVICE_ROLE_CLIENTS, PRODIGY_NO_SHARD_GROUP, PRODIGY_NO_SHARD_GROUP, 19111u, 48u, 64u, 0x5678000000000002ULL, "Edge-1.a_b");
  append_ip_prefix(&bootstrap, private6, 64);
  append_u8(&bootstrap, 0);
  append_u8(&bootstrap, 17);
  append_u32(&bootstrap, 2);
  append_u64(&bootstrap, 44);
  append_u64(&bootstrap, 55);
  append_u8(&bootstrap, 0);
  append_u64(&bootstrap, 0x0007000000000003ULL);
  append_u32(&bootstrap, 2);

  expect_true(
      prodigy_decode_container_parameters(
          bootstrap.bytes,
          bootstrap.size,
          &decoded) == PRODIGY_RESULT_OK,
      "container parameters decode failed");
  expect_true(decoded.memory_mb == 1024, "unexpected memory");
  expect_true(
      decoded.isolated_child_cgroup_count == 2u && decoded.isolated_child_cgroups[0] == 10 && decoded.isolated_child_cgroups[1] == 11,
      "unexpected isolated child cgroups");
  expect_true(decoded.background_child_cgroup == 12, "unexpected background child cgroup");
  expect_true(decoded.neuron_fd == 9 && decoded.low_cpu == 1 && decoded.high_cpu == 3, "unexpected cpus after cgroups");
  expect_name(decoded.application_name, decoded.application_name_length, "Gateway", "unexpected application name");
  expect_true(
      prodigy_container_parameters_holds_role(&decoded, PRODIGY_SERVICE_ROLE_CLIENTS) &&
          !prodigy_container_parameters_holds_role(&decoded, PRODIGY_SERVICE_ROLE_SIBLINGS),
      "unexpected own roles");
  expect_true(decoded.shard_group == PRODIGY_NO_SHARD_GROUP && decoded.shard_groups == 0u, "unexpected stateless groups");
  expect_true(
      decoded.own_service_count == 1u && decoded.own_services[0].role == PRODIGY_SERVICE_ROLE_CLIENTS &&
          decoded.own_services[0].shard_group == PRODIGY_NO_SHARD_GROUP && decoded.own_services[0].port == 19111u,
      "unexpected own service");
  expect_true(
      decoded.subscription_pairing_count == 1u && decoded.subscription_pairings[0].activate == 1u &&
          decoded.subscription_pairings[0].role == PRODIGY_SERVICE_ROLE_SHARDING &&
          decoded.subscription_pairings[0].service_shard_group == 1u &&
          decoded.subscription_pairings[0].port == 3210u,
      "unexpected subscription pairing");
  expect_name(
      decoded.subscription_pairings[0].peer_application_name,
      decoded.subscription_pairings[0].peer_application_name_length,
      "Inventory",
      "unexpected subscription peer");
  expect_true(
      decoded.advertisement_pairing_count == 1u && decoded.advertisement_pairings[0].activate == 1u &&
          decoded.advertisement_pairings[0].peer_shard_group == PRODIGY_NO_SHARD_GROUP,
      "unexpected advertisement pairing");
  expect_name(
      decoded.advertisement_pairings[0].peer_application_name,
      decoded.advertisement_pairings[0].peer_application_name_length,
      "Edge-1.a_b",
      "unexpected advertisement peer");
  expect_true(decoded.task_attempt_number == 2u, "unexpected task identity");
  prodigy_container_parameters_free(&decoded);

  /* Reject trailing bytes and any retired or native startup header. */
  append_u8(&bootstrap, 0);
  expect_true(
      prodigy_decode_container_parameters(bootstrap.bytes, bootstrap.size, &decoded) == PRODIGY_RESULT_PROTOCOL,
      "container parameters with a trailing byte accepted");
  bootstrap.size -= 1u;
  {
    static const char *const rejected[] = {"PRDPAR01", "PRDPAR02", "PRDPBF01", "PRDPBF02", "PRDPBF03"};
    for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i)
    {
      memcpy(bootstrap.bytes, rejected[i], 8u);
      expect_true(
          prodigy_decode_container_parameters(bootstrap.bytes, bootstrap.size, &decoded) == PRODIGY_RESULT_PROTOCOL,
          "retired or native container parameters accepted");
    }
    memcpy(bootstrap.bytes, "PRDPAR03", 8u);
  }

  expect_true(
      prodigy_decode_container_parameters(
          fixture_parameters,
          fixture_parameters_size,
          &decoded) == PRODIGY_RESULT_OK,
      "container parameters fixture decode failed");
  expect_u128_sequence(&decoded.uuid, 0x80u, "unexpected fixture uuid");
  expect_true(decoded.memory_mb == 512u, "unexpected fixture memory");
  expect_true(decoded.storage_mb == 1024u, "unexpected fixture storage");
  expect_true(decoded.logical_cores == 2u, "unexpected fixture logical cores");
  expect_true(
      decoded.isolated_child_cgroup_count == 1u && decoded.isolated_child_cgroups[0] == 7,
      "unexpected fixture isolated child cgroups");
  expect_true(decoded.background_child_cgroup == 8, "unexpected fixture background child cgroup");
  expect_true(
      decoded.neuron_fd == 3 && decoded.low_cpu == 4 && decoded.high_cpu == 5,
      "unexpected fixture neuron fd and cpus");
  expect_name(decoded.application_name, decoded.application_name_length, "Inventory", "unexpected fixture application name");
  expect_true(decoded.own_roles == 0x16u, "unexpected fixture own roles");
  expect_true(decoded.shard_group == 2u && decoded.shard_groups == 4u, "unexpected fixture shard groups");
  expect_true(
      decoded.own_service_count == 2u &&
          decoded.own_services[0].role == PRODIGY_SERVICE_ROLE_CLIENTS &&
          decoded.own_services[0].shard_group == 2u &&
          decoded.own_services[0].port == 3210u &&
          decoded.own_services[1].role == PRODIGY_SERVICE_ROLE_SIBLINGS &&
          decoded.own_services[1].shard_group == 2u &&
          decoded.own_services[1].port == 3211u,
      "unexpected fixture own services");
  expect_true(decoded.subscription_pairing_count == 1u, "unexpected fixture subscription pairing count");
  expect_canonical_pairing(&decoded.subscription_pairings[0], 2u, "Inventory", "unexpected fixture subscription pairing");
  expect_true(decoded.advertisement_pairing_count == 1u, "unexpected fixture advertisement pairing count");
  expect_canonical_pairing(
      &decoded.advertisement_pairings[0],
      PRODIGY_NO_SHARD_GROUP,
      "Gateway",
      "unexpected fixture advertisement pairing");
  expect_true(decoded.private6.cidr == 64u && decoded.private6.address.is_ipv6 == 1u, "unexpected fixture private6");
  expect_true(decoded.just_crashed == 0u, "unexpected fixture just crashed");
  expect_true(decoded.datacenter_unique_tag == 23u, "unexpected fixture datacenter tag");
  expect_true(
      decoded.flag_count == 3u && decoded.flags[0] == 44u && decoded.flags[1] == 55u && decoded.flags[2] == 66u,
      "unexpected fixture flags");
  expect_true(
      decoded.task_attempt_number == 1u,
      "unexpected fixture task identity");
  expect_true(decoded.has_credential_bundle == 1u, "missing fixture credential bundle");
  expect_true(decoded.credential_bundle.bundle_generation == 101u, "unexpected embedded fixture bundle generation");
  expect_true(
      decoded.credential_bundle.tls_resumption_snapshot_count == 1u,
      "unexpected embedded fixture resumption snapshot count");
  prodigy_container_parameters_free(&decoded);

  /* A resumption-only credential apply ack: no TLS identity results. */
  append_magic(&resumption_ack_payload, "PRDCAC01");
  append_u32(&resumption_ack_payload, 0);
  append_u32(&resumption_ack_payload, 1);
  append_string(&resumption_ack_payload, "public-api-quic");
  append_u64(&resumption_ack_payload, 203u);
  append_bool(&resumption_ack_payload, 1);
  append_string(&resumption_ack_payload, "");
  expect_true(
      prodigy_build_credentials_refresh_ack_payload_frame(
          resumption_ack_payload.bytes,
          resumption_ack_payload.size,
          &resumption_ack_frame_bytes) == PRODIGY_RESULT_OK,
      "resumption apply ack frame build failed");
  expect_true(
      prodigy_parse_message_frame(
          resumption_ack_frame_bytes.data,
          resumption_ack_frame_bytes.size,
          &decoded_resumption_ack_frame) == PRODIGY_RESULT_OK,
      "resumption apply ack frame parse failed");
  expect_true(decoded_resumption_ack_frame.topic == PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, "unexpected resumption ack topic");
  expect_bytes_equal(
      decoded_resumption_ack_frame.payload.data,
      decoded_resumption_ack_frame.payload.size,
      resumption_ack_payload.bytes,
      resumption_ack_payload.size,
      "unexpected resumption ack payload");
  prodigy_message_frame_free(&decoded_resumption_ack_frame);
  prodigy_bytes_free(&resumption_ack_frame_bytes);

  memcpy(aegis_pairing.secret.bytes, aegis_secret, sizeof(aegis_secret));
  memcpy(aegis_pairing.address.bytes, aegis_address, sizeof(aegis_address));
  /* The Aegis vectors predate names: the hash covers the secret and the
   * transitional pairing token, which keeps the demo's value. */
  aegis_pairing.pairing_token = 0x2233000000001001ULL;
  aegis_pairing.port = 3210u;
  aegis_pairing.role = PRODIGY_SERVICE_ROLE_CLIENTS;
  aegis_pairing.service_shard_group = PRODIGY_NO_SHARD_GROUP;
  aegis_pairing.peer_shard_group = PRODIGY_NO_SHARD_GROUP;
  aegis_pairing.activate = 1u;
  aegis_session = prodigy_aegis_session_from_subscription(&aegis_pairing);

  pairing_hash = prodigy_aegis_pairing_hash(&aegis_session);
  append_u64(&frame, pairing_hash);
  expect_true(fixture_aegis_hash_size == sizeof(pairing_hash), "unexpected aegis hash fixture size");
  expect_bytes_equal(
      frame.bytes,
      sizeof(pairing_hash),
      fixture_aegis_hash,
      fixture_aegis_hash_size,
      "aegis pairing hash mismatch");
  frame.size = 0;

  expect_true(
      prodigy_aegis_build_tfo_data(&aegis_session, aegis_aux, sizeof(aegis_aux), &tfo_data) == PRODIGY_RESULT_OK,
      "aegis tfo build failed");
  expect_bytes_equal(
      tfo_data.data,
      tfo_data.size,
      fixture_aegis_tfo,
      fixture_aegis_tfo_size,
      "aegis tfo mismatch");
  prodigy_bytes_free(&tfo_data);

  memcpy(nonce.bytes, aegis_nonce, sizeof(aegis_nonce));
  expect_true(
      prodigy_aegis_encrypt_with_nonce(
          &aegis_session,
          aegis_plaintext,
          sizeof(aegis_plaintext),
          &nonce,
          &encrypted_frame) == PRODIGY_RESULT_OK,
      "aegis encrypt failed");
  expect_bytes_equal(
      encrypted_frame.data,
      encrypted_frame.size,
      fixture_aegis_frame,
      fixture_aegis_frame_size,
      "aegis frame mismatch");

  expect_true(
      prodigy_aegis_decrypt(
          &aegis_session,
          fixture_aegis_frame,
          fixture_aegis_frame_size,
          &decrypted_plaintext,
          &aegis_header) == PRODIGY_RESULT_OK,
      "aegis decrypt failed");
  expect_bytes_equal(
      decrypted_plaintext.data,
      decrypted_plaintext.size,
      aegis_plaintext,
      sizeof(aegis_plaintext),
      "aegis plaintext mismatch");
  expect_true(aegis_header.size == fixture_aegis_frame_size, "unexpected aegis frame size");
  expect_true(aegis_header.encrypted_data_size == sizeof(aegis_plaintext) + PRODIGY_AEGIS_TAG_BYTES, "unexpected aegis encrypted payload size");
  prodigy_bytes_free(&encrypted_frame);
  prodigy_bytes_free(&decrypted_plaintext);

  test_collection_limits();
  test_application_name_rule();
  test_malformed_fixtures();
  test_frame_size_limit();
  test_single_holder();

  expect_true(pipe(bootstrap_pipe) == 0, "pipe failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");

  write_all(bootstrap_pipe[1], fixture_parameters, fixture_parameters_size);
  expect_true(close(bootstrap_pipe[1]) == 0, "close bootstrap writer failed");
  bootstrap_pipe[1] = -1;

  snprintf(fd_text, sizeof(fd_text), "%d", bootstrap_pipe[0]);
  expect_true(setenv("PRODIGY_PARAMS_FD", fd_text, 1) == 0, "setenv failed");

  callbacks.begin_shutdown = begin_shutdown;
  callbacks.resource_delta = resource_delta;
  callbacks.credentials_refresh = credentials_refresh;
  callbacks.message_from_prodigy = message_from_prodigy;
  callbacks.wormholes_refresh = wormholes_refresh;
  callbacks.stateful_member_retired = stateful_member_retired;
  callbacks.advertisement_pairing = advertisement_pairing;
  callbacks.subscription_pairing = subscription_pairing;

  options.abi_version = PRODIGY_NEURON_HUB_ABI_VERSION;
  options.argc = 1;
  options.argv = argv;
  options.neuron_fd_override = sockets[0];
  options.preserve_neuron_fd = 1;

  hub = prodigy_neuron_hub_create(&callbacks, &state, &options);
  expect_true(hub != NULL, "hub creation failed");
  expect_true(unsetenv("PRODIGY_PARAMS_FD") == 0, "unsetenv failed");

  test_pairings(hub, &state);

  expect_true(
      prodigy_build_message_frame(
          PRODIGY_CONTAINER_TOPIC_PING,
          NULL,
          0,
          &ping_bytes) == PRODIGY_RESULT_OK,
      "build ping frame failed");
  expect_bytes_equal(
      ping_bytes.data,
      ping_bytes.size,
      fixture_ping,
      fixture_ping_size,
      "built ping frame fixture mismatch");
  prodigy_frame_decoder_init(&decoder);
  expect_true(
      prodigy_frame_decoder_feed(&decoder, ping_bytes.data, 5u) == PRODIGY_RESULT_OK,
      "feed partial ping failed");
  expect_true(
      prodigy_frame_decoder_next(&decoder, &decoded_ping) == PRODIGY_RESULT_AGAIN,
      "partial ping should not produce a frame");
  expect_true(
      prodigy_frame_decoder_feed(
          &decoder,
          ping_bytes.data + 5u,
          ping_bytes.size - 5u) == PRODIGY_RESULT_OK,
      "feed final ping failed");
  expect_true(
      prodigy_frame_decoder_next(&decoder, &decoded_ping) == PRODIGY_RESULT_OK,
      "final ping should produce a frame");
  expect_true(
      prodigy_neuron_hub_handle_message_frame(hub, &decoded_ping, &automatic_response) == PRODIGY_RESULT_OK,
      "handle message frame failed");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_PING, "unexpected automatic ping response topic");
  expect_true(automatic_response.payload.size == 0u, "automatic ping response payload should be empty");
  prodigy_message_frame_free(&decoded_ping);
  prodigy_message_frame_free(&automatic_response);
  prodigy_frame_decoder_free(&decoder);
  prodigy_bytes_free(&ping_bytes);

  expect_true(prodigy_build_ready_frame(NULL, &ready_bytes) == PRODIGY_RESULT_OK, "build ready frame failed");
  expect_bytes_equal(
      ready_bytes.data,
      ready_bytes.size,
      fixture_ready,
      fixture_ready_size,
      "built ready frame fixture mismatch");
  expect_true(
      prodigy_parse_message_frame(ready_bytes.data, ready_bytes.size, &built_frame) == PRODIGY_RESULT_OK,
      "parse ready frame failed");
  expect_true(built_frame.topic == PRODIGY_CONTAINER_TOPIC_HEALTHY, "unexpected ready frame topic");
  expect_true(
      built_frame.payload.size == PRODIGY_RESIZE_ADOPTION_DECLARATION_BYTES,
      "ready frame should carry the resize adoption declaration");
  prodigy_message_frame_free(&built_frame);
  prodigy_bytes_free(&ready_bytes);

  expect_true(
      prodigy_build_runtime_ready_frame(&runtime_ready_bytes) == PRODIGY_RESULT_OK,
      "build runtime ready frame failed");
  expect_true(
      prodigy_parse_message_frame(runtime_ready_bytes.data, runtime_ready_bytes.size, &built_frame) == PRODIGY_RESULT_OK,
      "parse runtime ready frame failed");
  expect_true(
      built_frame.topic == PRODIGY_CONTAINER_TOPIC_RUNTIME_READY,
      "unexpected runtime ready frame topic");
  expect_true(built_frame.payload.size == 0u, "runtime ready frame should have empty payload");
  expect_true(
      prodigy_neuron_hub_handle_message_frame(hub, &built_frame, &automatic_response) == PRODIGY_RESULT_OK,
      "handle runtime ready frame failed");
  expect_true(automatic_response.topic == PRODIGY_CONTAINER_TOPIC_NONE, "runtime ready should not auto-respond");
  prodigy_message_frame_free(&built_frame);
  prodigy_message_frame_free(&automatic_response);
  prodigy_bytes_free(&runtime_ready_bytes);

  {
    static const prodigy_metric_pair demo_metrics[2] = {
        {1u, 2u},
        {3u, 4u},
    };
    expect_true(
        prodigy_build_statistics_frame(demo_metrics, 2u, &statistics_bytes) == PRODIGY_RESULT_OK,
        "build statistics frame failed");
  }
  expect_bytes_equal(
      statistics_bytes.data,
      statistics_bytes.size,
      fixture_statistics,
      fixture_statistics_size,
      "built statistics frame fixture mismatch");
  expect_true(
      prodigy_parse_message_frame(statistics_bytes.data, statistics_bytes.size, &built_frame) == PRODIGY_RESULT_OK,
      "parse statistics frame failed");
  expect_true(built_frame.topic == PRODIGY_CONTAINER_TOPIC_STATISTICS, "unexpected statistics frame topic");
  expect_true(built_frame.payload.size == 32u, "statistics frame payload should be 32 bytes");
  expect_true(built_frame.payload.data[0] == 1u, "unexpected first statistics key byte");
  expect_true(built_frame.payload.data[8] == 2u, "unexpected first statistics value byte");
  expect_true(built_frame.payload.data[16] == 3u, "unexpected second statistics key byte");
  expect_true(built_frame.payload.data[24] == 4u, "unexpected second statistics value byte");
  prodigy_message_frame_free(&built_frame);
  prodigy_bytes_free(&statistics_bytes);

  expect_true(
      prodigy_build_credentials_refresh_ack_frame(&credentials_refresh_ack_bytes) == PRODIGY_RESULT_OK,
      "build credentials refresh ack frame failed");
  expect_bytes_equal(
      credentials_refresh_ack_bytes.data,
      credentials_refresh_ack_bytes.size,
      fixture_credentials_refresh_ack,
      fixture_credentials_refresh_ack_size,
      "built credentials refresh ack frame fixture mismatch");
  expect_true(
      prodigy_parse_message_frame(
          credentials_refresh_ack_bytes.data,
          credentials_refresh_ack_bytes.size,
          &built_frame) == PRODIGY_RESULT_OK,
      "parse credentials refresh ack frame failed");
  expect_true(
      built_frame.topic == PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH,
      "unexpected credentials refresh ack frame topic");
  expect_true(built_frame.payload.size == 0u, "credentials refresh ack payload should be empty");
  prodigy_message_frame_free(&built_frame);
  prodigy_bytes_free(&credentials_refresh_ack_bytes);

  frame.size = 0;
  append_frame(&frame, PRODIGY_CONTAINER_TOPIC_PING, NULL, 0);
  write_all(sockets[1], frame.bytes, frame.size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "ping run_once failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_PING, 0, 0);

  frame.size = 0;
  append_u8(&frame, 44);
  {
    test_buffer tag_frame = {{0}, 0};
    append_frame(&tag_frame, PRODIGY_CONTAINER_TOPIC_DATACENTER_UNIQUE_TAG, frame.bytes, frame.size);
    write_all(sockets[1], tag_frame.bytes, tag_frame.size);
  }
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "tag run_once failed");
  expect_true(prodigy_neuron_hub_parameters(hub)->datacenter_unique_tag == 44, "tag not updated");

  {
    size_t request_frame_size = 0;
    uint8_t *request_frame = read_fixture_named("frame.resource_delta.request_dedicated.bin", &request_frame_size);
    write_all(sockets[1], request_frame, request_frame_size);
    free(request_frame);
  }
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "resource delta run_once failed");
  expect_true(state.resource_delta_count == 1, "resource delta callback missing");
  expect_true(state.last_resource_delta.logical_cores == 6, "unexpected logical cores");
  expect_true(state.last_resource_delta.delta_id == 41u, "unexpected delta id");
  expect_true(prodigy_neuron_hub_parameters(hub)->memory_mb == 2048u, "undeclared resize did not update memory");

  frame.size = 0;
  append_frame(&frame, PRODIGY_CONTAINER_TOPIC_MESSAGE, message_payload, sizeof(message_payload));
  write_all(sockets[1], frame.bytes, frame.size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "message run_once failed");
  expect_true(state.message_count == 1, "message callback missing");
  expect_true(state.last_message_size == sizeof(message_payload), "unexpected message size");

  frame.size = 0;
  append_frame(&frame, PRODIGY_CONTAINER_TOPIC_WORMHOLES_REFRESH, message_payload, sizeof(message_payload));
  write_all(sockets[1], frame.bytes, frame.size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "wormholes refresh run_once failed");
  expect_true(state.wormholes_refresh_count == 1, "wormholes refresh callback missing");
  expect_true(state.last_wormholes_refresh_size == sizeof(message_payload), "unexpected wormholes refresh size");

  frame.size = 0;
  append_frame(&frame, PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, credential_delta.bytes, credential_delta.size);
  write_all(sockets[1], frame.bytes, frame.size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "credential refresh run_once failed");
  expect_true(state.credential_refresh_count == 1, "credential refresh callback missing");
  expect_true(state.last_credentials_refresh_size == credential_delta.size, "unexpected credential refresh payload size");
  expect_true(memcmp(state.last_credentials_refresh_magic, "PRDDEL01", 8u) == 0, "unexpected credential refresh payload magic");

  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "signal_ready failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_HEALTHY, PRODIGY_RESIZE_ADOPTION_DECLARATION_VERSION, 1);

  expect_true(prodigy_neuron_hub_signal_runtime_ready(hub) == PRODIGY_RESULT_OK, "signal_runtime_ready failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, 0, 0);

  expect_true(prodigy_neuron_hub_publish_statistic(hub, 1, 2) == PRODIGY_RESULT_OK, "publish_statistic failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_STATISTICS, 1, 1);

  expect_true(prodigy_neuron_hub_acknowledge_credentials_refresh(hub) == PRODIGY_RESULT_OK, "credentials refresh ack failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, 0, 0);

  expect_true(
      prodigy_neuron_hub_acknowledge_credentials_refresh_payload(hub, resumption_ack_payload.bytes, resumption_ack_payload.size) == PRODIGY_RESULT_OK,
      "credentials refresh payload ack failed");
  read_and_expect_topic(sockets[1], PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, (uint8_t)'P', 1);

  test_stateful_member_retired(hub, &state, sockets[1]);
  test_resource_delta();

  frame.size = 0;
  append_frame(&frame, PRODIGY_CONTAINER_TOPIC_STOP, NULL, 0);
  write_all(sockets[1], frame.bytes, frame.size);
  expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_OK, "stop run_once failed");
  expect_true(state.shutdown_count == 1, "shutdown callback missing");

  /* Blocking reads reject an oversized header before allocating the body: the
   * peer then closes, so a hub that tried to read the body would report EOF. */
  {
    uint8_t oversized[8];
    oversized_frame_header(oversized);
    write_all(sockets[1], oversized, sizeof(oversized));
    expect_true(shutdown(sockets[1], SHUT_WR) == 0, "shutdown peer socket failed");
    expect_true(prodigy_neuron_hub_run_once(hub) == PRODIGY_RESULT_PROTOCOL, "run_once accepted oversized frame header");
  }

  prodigy_neuron_hub_destroy(hub);
  hub = NULL;
  expect_true(close(sockets[0]) == 0, "close preserved hub socket failed");
  sockets[0] = -1;
  expect_true(close(sockets[1]) == 0, "close peer socket failed");
  sockets[1] = -1;
  free(fixture_bundle);
  free(fixture_parameters);
  free(fixture_ping);
  free(fixture_ready);
  free(fixture_statistics);
  free(fixture_credentials_refresh_ack);
  free(fixture_aegis_hash);
  free(fixture_aegis_tfo);
  free(fixture_aegis_frame);
#if defined(__linux__)
  pthread_t cpu_range_thread;
  expect_true(pthread_create(&cpu_range_thread, NULL, cpu_range_checks, NULL) == 0 && pthread_join(cpu_range_thread, NULL) == 0,
              "cpu range check thread failed");
#endif
  puts("c neuron_hub self-test passed");
  return 0;
}
