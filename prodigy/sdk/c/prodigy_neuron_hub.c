/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* sched_setaffinity and the CPU_* macros */
#endif

#include "prodigy_neuron_hub.h"

#include <aegis/aegis.h>
#include <aegis/aegis128l.h>

#include <errno.h>
#include <limits.h>
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

struct prodigy_neuron_hub {
  int fd;
  void *context;
  prodigy_neuron_hub_callbacks callbacks;
  prodigy_container_parameters parameters;
  /* The latest single-holder notice per own service, parallel to
   * parameters.own_services (allocated on the first notice). */
  prodigy_single_holder_state *single_holder_states;
  /* Set by prodigy_neuron_hub_declare_resize_adoption; 0 declares that this
   * container does not answer resizes. */
  uint16_t resize_adoption_timeout_seconds;
  /* The pending request and this container's latest answer to it (a payload,
   * empty until the first answer). The answer is re-sent after every ready
   * frame and on a repeated request, so an adoption finished while
   * disconnected is still heard. */
  uint8_t pending_resource_delta_valid;
  prodigy_resource_delta pending_resource_delta;
  prodigy_bytes pending_resource_delta_reply;
  uint8_t preserve_fd;
  uint8_t stop_requested;
};

typedef struct prodigy_reader {
  const uint8_t *cursor;
  const uint8_t *terminal;
} prodigy_reader;

static const uint8_t prodigy_container_parameters_magic[8] = {'P', 'R', 'D', 'P', 'A', 'R', '0', '3'};
static const uint8_t prodigy_credential_bundle_magic[8] = {'P', 'R', 'D', 'B', 'U', 'N', '0', '1'};

/* Smallest wire encoding of one element of each decoded collection. */
#define PRODIGY_WIRE_STRING_MIN_BYTES 4u                    /* u32 length */
#define PRODIGY_WIRE_STRING_PAIR_MIN_BYTES 8u               /* two strings */
#define PRODIGY_WIRE_IP_ADDRESS_MIN_BYTES 17u               /* 16 bytes + bool */
#define PRODIGY_WIRE_TLS_IDENTITY_MIN_BYTES 52u             /* 4 strings, u64, 2 i64, 3 arrays */
#define PRODIGY_WIRE_API_CREDENTIAL_MIN_BYTES 48u           /* 3 strings, u64, 3 i64, map */
#define PRODIGY_WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES 73u /* u64, u8, 16, 32, 2 i64 */
#define PRODIGY_WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES 16u  /* u64, string, array */
#define PRODIGY_WIRE_OWN_SERVICE_MIN_BYTES 7u              /* u8, u32, u16 */
#define PRODIGY_WIRE_PAIRING_TAIL_FIXED_BYTES 53u           /* pairing body from role */
#define PRODIGY_WIRE_PAIRING_TAIL_MIN_BYTES 54u             /* fixed tail, 1-byte name */
#define PRODIGY_WIRE_FLAG_MIN_BYTES 8u                      /* u64 */

extern uint64_t gxhash64(const void *buf, size_t len, int64_t seed);

static void *prodigy_calloc_array(size_t count, size_t item_size)
{
  if (count == 0 || item_size == 0)
  {
    return NULL;
  }

  if (count > (SIZE_MAX / item_size))
  {
    return NULL;
  }

  return calloc(count, item_size);
}

static prodigy_result prodigy_copy_bytes(prodigy_bytes *target, const uint8_t *data, size_t size)
{
  if (target == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  target->data = NULL;
  target->size = 0;

  if (size == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  target->data = (uint8_t *)malloc(size);
  if (target->data == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  memcpy(target->data, data, size);
  target->size = size;
  return PRODIGY_RESULT_OK;
}

static void prodigy_write_u32_le(uint8_t *data, uint32_t value)
{
  data[0] = (uint8_t)(value & 0xffu);
  data[1] = (uint8_t)((value >> 8) & 0xffu);
  data[2] = (uint8_t)((value >> 16) & 0xffu);
  data[3] = (uint8_t)((value >> 24) & 0xffu);
}

static void prodigy_write_u64_le(uint8_t *data, uint64_t value)
{
  size_t index = 0;
  for (index = 0; index < sizeof(uint64_t); index += 1)
  {
    data[index] = (uint8_t)((value >> (index * 8u)) & 0xffu);
  }
}

static uint32_t prodigy_read_u32_le(const uint8_t *data)
{
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static size_t prodigy_aegis_round_up_to_alignment(size_t size)
{
  return (size + (PRODIGY_AEGIS_ALIGNMENT - 1u)) & ~(PRODIGY_AEGIS_ALIGNMENT - 1u);
}

static prodigy_result prodigy_aegis_validate_frame_bytes(size_t frame_bytes)
{
  if (frame_bytes < PRODIGY_AEGIS_MIN_FRAME_BYTES || frame_bytes > PRODIGY_AEGIS_MAX_FRAME_BYTES)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if ((frame_bytes % PRODIGY_AEGIS_ALIGNMENT) != 0u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (frame_bytes > (size_t)UINT32_MAX)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_fill_random_bytes(uint8_t *data, size_t size)
{
  size_t offset = 0;

  while (offset < size)
  {
    ssize_t generated = getrandom(data + offset, size - offset, 0);
    if (generated < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      return PRODIGY_RESULT_IO;
    }

    offset += (size_t)generated;
  }

  return PRODIGY_RESULT_OK;
}

prodigy_aegis_session prodigy_aegis_session_from_advertisement(
    const prodigy_advertisement_pairing *pairing)
{
  prodigy_aegis_session session;
  memset(&session, 0, sizeof(session));

  if (pairing == NULL)
  {
    return session;
  }

  session.secret = pairing->secret;
  session.pairing_token = pairing->pairing_token;
  session.side = PRODIGY_PAIRING_SIDE_ADVERTISER;
  return session;
}

prodigy_aegis_session prodigy_aegis_session_from_subscription(
    const prodigy_subscription_pairing *pairing)
{
  prodigy_aegis_session session;
  memset(&session, 0, sizeof(session));

  if (pairing == NULL)
  {
    return session;
  }

  session.secret = pairing->secret;
  session.pairing_token = pairing->pairing_token;
  session.side = PRODIGY_PAIRING_SIDE_SUBSCRIBER;
  return session;
}

uint64_t prodigy_aegis_pairing_hash(const prodigy_aegis_session *session)
{
  uint8_t input[24];

  if (session == NULL)
  {
    return 0;
  }

  memcpy(input, session->secret.bytes, sizeof(session->secret.bytes));
  prodigy_write_u64_le(input + sizeof(session->secret.bytes), session->pairing_token);
  return gxhash64(input, sizeof(input), PRODIGY_AEGIS_PAIRING_HASH_SEED);
}

prodigy_result prodigy_aegis_build_tfo_data(
    const prodigy_aegis_session *session,
    const uint8_t *aux,
    size_t aux_size,
    prodigy_bytes *tfo_data)
{
  uint64_t pairing_hash = 0;

  if (session == NULL || tfo_data == NULL || (aux == NULL && aux_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  tfo_data->data = (uint8_t *)malloc(sizeof(uint64_t) + aux_size);
  if (tfo_data->data == NULL)
  {
    tfo_data->size = 0;
    return PRODIGY_RESULT_MEMORY;
  }

  pairing_hash = prodigy_aegis_pairing_hash(session);
  prodigy_write_u64_le(tfo_data->data, pairing_hash);
  if (aux_size > 0u)
  {
    memcpy(tfo_data->data + sizeof(uint64_t), aux, aux_size);
  }

  tfo_data->size = sizeof(uint64_t) + aux_size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_aegis_frame_bytes_for_plaintext(
    size_t plaintext_size,
    size_t *frame_size)
{
  size_t encrypted_data_size = 0;
  size_t computed_frame_size = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (frame_size == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (plaintext_size > (SIZE_MAX - PRODIGY_AEGIS_TAG_BYTES))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  encrypted_data_size = plaintext_size + PRODIGY_AEGIS_TAG_BYTES;
  if (encrypted_data_size > (SIZE_MAX - PRODIGY_AEGIS_HEADER_BYTES))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  computed_frame_size = prodigy_aegis_round_up_to_alignment(PRODIGY_AEGIS_HEADER_BYTES + encrypted_data_size);
  result = prodigy_aegis_validate_frame_bytes(computed_frame_size);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *frame_size = computed_frame_size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_aegis_encrypt(
    const prodigy_aegis_session *session,
    const uint8_t *plaintext,
    size_t plaintext_size,
    prodigy_bytes *frame,
    prodigy_u128 *nonce_out)
{
  prodigy_u128 nonce;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (session == NULL || frame == NULL || (plaintext == NULL && plaintext_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_fill_random_bytes(nonce.bytes, sizeof(nonce.bytes));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  if (nonce_out != NULL)
  {
    *nonce_out = nonce;
  }

  return prodigy_aegis_encrypt_with_nonce(session, plaintext, plaintext_size, &nonce, frame);
}

prodigy_result prodigy_aegis_encrypt_with_nonce(
    const prodigy_aegis_session *session,
    const uint8_t *plaintext,
    size_t plaintext_size,
    const prodigy_u128 *nonce,
    prodigy_bytes *frame)
{
  size_t frame_size = 0;
  size_t encrypted_data_size = 0;
  size_t padding_size = 0;
  uint8_t *plaintext_bytes = (uint8_t *)plaintext;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (session == NULL || nonce == NULL || frame == NULL || (plaintext == NULL && plaintext_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_aegis_frame_bytes_for_plaintext(plaintext_size, &frame_size);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  encrypted_data_size = plaintext_size + PRODIGY_AEGIS_TAG_BYTES;
  frame->data = (uint8_t *)malloc(frame_size);
  if (frame->data == NULL)
  {
    frame->size = 0;
    return PRODIGY_RESULT_MEMORY;
  }

  prodigy_write_u32_le(frame->data, (uint32_t)frame_size);
  memcpy(frame->data + 4u, nonce->bytes, sizeof(nonce->bytes));
  prodigy_write_u32_le(frame->data + 20u, (uint32_t)encrypted_data_size);
  aegis128l_encrypt(
      frame->data + PRODIGY_AEGIS_HEADER_BYTES,
      PRODIGY_AEGIS_TAG_BYTES,
      plaintext_size == 0u ? NULL : plaintext_bytes,
      plaintext_size,
      frame->data,
      sizeof(uint32_t),
      nonce->bytes,
      session->secret.bytes);

  padding_size = frame_size - (PRODIGY_AEGIS_HEADER_BYTES + encrypted_data_size);
  if (padding_size > 0u)
  {
    memset(
        frame->data + PRODIGY_AEGIS_HEADER_BYTES + encrypted_data_size,
        0,
        padding_size);
  }

  frame->size = frame_size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_aegis_decode_frame_header(
    const uint8_t *frame,
    size_t frame_size,
    prodigy_aegis_frame_header *header)
{
  size_t max_encrypted_data_size = 0;

  if (frame == NULL || header == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (frame_size < PRODIGY_AEGIS_HEADER_BYTES)
  {
    return PRODIGY_RESULT_AGAIN;
  }

  header->size = prodigy_read_u32_le(frame);
  if (prodigy_aegis_validate_frame_bytes((size_t)header->size) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (frame_size < (size_t)header->size)
  {
    return PRODIGY_RESULT_AGAIN;
  }

  if (frame_size != (size_t)header->size)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  memcpy(header->nonce.bytes, frame + 4u, sizeof(header->nonce.bytes));
  header->encrypted_data_size = prodigy_read_u32_le(frame + 20u);
  if (header->encrypted_data_size < PRODIGY_AEGIS_TAG_BYTES)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  max_encrypted_data_size = (size_t)header->size - PRODIGY_AEGIS_HEADER_BYTES;
  if ((size_t)header->encrypted_data_size > max_encrypted_data_size)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_aegis_decrypt(
    const prodigy_aegis_session *session,
    const uint8_t *frame,
    size_t frame_size,
    prodigy_bytes *plaintext,
    prodigy_aegis_frame_header *header_out)
{
  prodigy_aegis_frame_header header;
  size_t plaintext_size = 0;
  int decrypt_result = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (session == NULL || frame == NULL || plaintext == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_aegis_decode_frame_header(frame, frame_size, &header);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  plaintext_size = (size_t)header.encrypted_data_size - PRODIGY_AEGIS_TAG_BYTES;
  plaintext->data = (uint8_t *)malloc(plaintext_size == 0u ? 1u : plaintext_size);
  if (plaintext->data == NULL)
  {
    plaintext->size = 0;
    return PRODIGY_RESULT_MEMORY;
  }

  decrypt_result = aegis128l_decrypt(
      plaintext_size == 0u ? NULL : plaintext->data,
      frame + PRODIGY_AEGIS_HEADER_BYTES,
      header.encrypted_data_size,
      PRODIGY_AEGIS_TAG_BYTES,
      frame,
      sizeof(uint32_t),
      header.nonce.bytes,
      session->secret.bytes);
  if (decrypt_result != 0)
  {
    free(plaintext->data);
    plaintext->data = NULL;
    plaintext->size = 0;
    return PRODIGY_RESULT_PROTOCOL;
  }

  plaintext->size = plaintext_size;
  if (header_out != NULL)
  {
    *header_out = header;
  }

  return PRODIGY_RESULT_OK;
}

void prodigy_bytes_free(prodigy_bytes *value)
{
  if (value == NULL)
  {
    return;
  }

  free(value->data);
  value->data = NULL;
  value->size = 0;
}

void prodigy_message_frame_free(prodigy_message_frame *frame)
{
  if (frame == NULL)
  {
    return;
  }

  prodigy_bytes_free(&frame->payload);
  frame->topic = PRODIGY_CONTAINER_TOPIC_NONE;
}

static void prodigy_tls_identity_free(prodigy_tls_identity *identity)
{
  size_t index = 0;

  if (identity == NULL)
  {
    return;
  }

  prodigy_bytes_free(&identity->name);
  prodigy_bytes_free(&identity->cert_pem);
  prodigy_bytes_free(&identity->key_pem);
  prodigy_bytes_free(&identity->chain_pem);

  for (index = 0; index < identity->dns_san_count; index += 1)
  {
    prodigy_bytes_free(&identity->dns_sans[index]);
  }
  free(identity->dns_sans);
  identity->dns_sans = NULL;
  identity->dns_san_count = 0;

  free(identity->ip_sans);
  identity->ip_sans = NULL;
  identity->ip_san_count = 0;

  for (index = 0; index < identity->tag_count; index += 1)
  {
    prodigy_bytes_free(&identity->tags[index]);
  }
  free(identity->tags);
  identity->tags = NULL;
  identity->tag_count = 0;
}

static void prodigy_api_credential_free(prodigy_api_credential *credential)
{
  size_t index = 0;

  if (credential == NULL)
  {
    return;
  }

  prodigy_bytes_free(&credential->name);
  prodigy_bytes_free(&credential->provider);
  prodigy_bytes_free(&credential->material);

  for (index = 0; index < credential->metadata_count; index += 1)
  {
    prodigy_bytes_free(&credential->metadata[index].key);
    prodigy_bytes_free(&credential->metadata[index].value);
  }

  free(credential->metadata);
  credential->metadata = NULL;
  credential->metadata_count = 0;
}

static void prodigy_tls_resumption_snapshot_free(prodigy_tls_resumption_snapshot *snapshot)
{
  if (snapshot == NULL)
  {
    return;
  }

  prodigy_bytes_free(&snapshot->wormhole_name);
  free(snapshot->key_ring);
  memset(snapshot, 0, sizeof(*snapshot));
}

void prodigy_credential_bundle_free(prodigy_credential_bundle *bundle)
{
  size_t index = 0;

  if (bundle == NULL)
  {
    return;
  }

  for (index = 0; index < bundle->tls_identity_count; index += 1)
  {
    prodigy_tls_identity_free(&bundle->tls_identities[index]);
  }
  free(bundle->tls_identities);
  bundle->tls_identities = NULL;
  bundle->tls_identity_count = 0;

  for (index = 0; index < bundle->api_credential_count; index += 1)
  {
    prodigy_api_credential_free(&bundle->api_credentials[index]);
  }
  free(bundle->api_credentials);
  bundle->api_credentials = NULL;
  bundle->api_credential_count = 0;

  for (index = 0; index < bundle->tls_resumption_snapshot_count; index += 1)
  {
    prodigy_tls_resumption_snapshot_free(&bundle->tls_resumption_snapshots[index]);
  }
  free(bundle->tls_resumption_snapshots);
  bundle->tls_resumption_snapshots = NULL;
  bundle->tls_resumption_snapshot_count = 0;

  bundle->bundle_generation = 0;
}

void prodigy_container_parameters_free(prodigy_container_parameters *parameters)
{
  if (parameters == NULL)
  {
    return;
  }

  free(parameters->own_services);
  parameters->own_services = NULL;
  parameters->own_service_count = 0;

  free(parameters->subscription_pairings);
  parameters->subscription_pairings = NULL;
  parameters->subscription_pairing_count = 0;

  free(parameters->advertisement_pairings);
  parameters->advertisement_pairings = NULL;
  parameters->advertisement_pairing_count = 0;

  free(parameters->flags);
  parameters->flags = NULL;
  parameters->flag_count = 0;

  if (parameters->has_credential_bundle)
  {
    prodigy_credential_bundle_free(&parameters->credential_bundle);
  }
  memset(parameters, 0, sizeof(*parameters));
}

void prodigy_frame_decoder_init(prodigy_frame_decoder *decoder)
{
  if (decoder == NULL)
  {
    return;
  }

  memset(decoder, 0, sizeof(*decoder));
}

void prodigy_frame_decoder_free(prodigy_frame_decoder *decoder)
{
  if (decoder == NULL)
  {
    return;
  }

  free(decoder->data);
  decoder->data = NULL;
  decoder->size = 0;
  decoder->capacity = 0;
}

static void prodigy_reader_init(prodigy_reader *reader, const uint8_t *data, size_t size)
{
  reader->cursor = data;
  reader->terminal = data + size;
}

static size_t prodigy_reader_remaining(const prodigy_reader *reader)
{
  return (size_t)(reader->terminal - reader->cursor);
}

static prodigy_result prodigy_read_exact_bytes(prodigy_reader *reader, uint8_t *output, size_t size)
{
  if (prodigy_reader_remaining(reader) < size)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (size > 0)
  {
    memcpy(output, reader->cursor, size);
  }

  reader->cursor += size;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_u8(prodigy_reader *reader, uint8_t *value)
{
  return prodigy_read_exact_bytes(reader, value, 1);
}

static prodigy_result prodigy_read_bool(prodigy_reader *reader, uint8_t *value)
{
  prodigy_result result = prodigy_read_u8(reader, value);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  if (*value > 1)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_u16(prodigy_reader *reader, uint16_t *value)
{
  uint8_t bytes[2] = {0};
  prodigy_result result = prodigy_read_exact_bytes(reader, bytes, sizeof(bytes));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *value = (uint16_t)(bytes[0] | ((uint16_t)bytes[1] << 8));
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_u32(prodigy_reader *reader, uint32_t *value)
{
  uint8_t bytes[4] = {0};
  prodigy_result result = prodigy_read_exact_bytes(reader, bytes, sizeof(bytes));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *value = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
  return PRODIGY_RESULT_OK;
}

static int prodigy_valid_message_frame_size(uint32_t frame_size)
{
  return frame_size >= 8u && frame_size <= PRODIGY_MAX_MESSAGE_FRAME_BYTES && (frame_size & 15u) == 0u;
}

/* Reads a collection count and rejects it before any allocation when it exceeds
 * PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS or when the remaining payload is too short
 * to encode that many elements. */
static prodigy_result prodigy_read_collection_count(prodigy_reader *reader, size_t min_element_bytes, uint32_t *count)
{
  prodigy_result result = prodigy_read_u32(reader, count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  if (*count > PRODIGY_MAX_WIRE_COLLECTION_ELEMENTS ||
      (size_t)*count > prodigy_reader_remaining(reader) / min_element_bytes)
  {
    *count = 0;
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_i32(prodigy_reader *reader, int32_t *value)
{
  uint32_t raw = 0;
  prodigy_result result = prodigy_read_u32(reader, &raw);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *value = (int32_t)raw;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_u64(prodigy_reader *reader, uint64_t *value)
{
  uint8_t bytes[8] = {0};
  prodigy_result result = prodigy_read_exact_bytes(reader, bytes, sizeof(bytes));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *value = (uint64_t)bytes[0] | ((uint64_t)bytes[1] << 8) | ((uint64_t)bytes[2] << 16) | ((uint64_t)bytes[3] << 24) | ((uint64_t)bytes[4] << 32) | ((uint64_t)bytes[5] << 40) | ((uint64_t)bytes[6] << 48) | ((uint64_t)bytes[7] << 56);
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_i64(prodigy_reader *reader, int64_t *value)
{
  uint64_t raw = 0;
  prodigy_result result = prodigy_read_u64(reader, &raw);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *value = (int64_t)raw;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_u128(prodigy_reader *reader, prodigy_u128 *value)
{
  return prodigy_read_exact_bytes(reader, value->bytes, sizeof(value->bytes));
}

static prodigy_result prodigy_read_owned_bytes(prodigy_reader *reader, prodigy_bytes *value)
{
  uint32_t length = 0;
  prodigy_result result = prodigy_read_u32(reader, &length);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  if (prodigy_reader_remaining(reader) < length)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  result = prodigy_copy_bytes(value, reader->cursor, (size_t)length);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  reader->cursor += length;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_skip_bytes(prodigy_reader *reader)
{
  uint32_t length = 0;
  prodigy_result result = prodigy_read_u32(reader, &length);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  if (prodigy_reader_remaining(reader) < length)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  reader->cursor += length;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_skip_string_array(prodigy_reader *reader)
{
  uint32_t count = 0;
  uint32_t index = 0;
  prodigy_result result = prodigy_read_collection_count(reader, PRODIGY_WIRE_STRING_MIN_BYTES, &count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  for (index = 0; index < count; index += 1)
  {
    result = prodigy_skip_bytes(reader);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_magic(prodigy_reader *reader, const uint8_t magic[8])
{
  if (prodigy_reader_remaining(reader) < 8)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (memcmp(reader->cursor, magic, 8) != 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  reader->cursor += 8;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_ip_address(prodigy_reader *reader, prodigy_ip_address *address)
{
  prodigy_result result = prodigy_read_exact_bytes(reader, address->bytes, sizeof(address->bytes));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  return prodigy_read_bool(reader, &address->is_ipv6);
}

static prodigy_result prodigy_read_ip_prefix(prodigy_reader *reader, prodigy_ip_prefix *prefix)
{
  prodigy_result result = prodigy_read_ip_address(reader, &prefix->address);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  return prodigy_read_u8(reader, &prefix->cidr);
}

int prodigy_service_role_valid(uint32_t role)
{
  return role >= (uint32_t)PRODIGY_SERVICE_ROLE_CLIENTS && role <= (uint32_t)PRODIGY_SERVICE_ROLE_SHARDING;
}

int prodigy_application_name_valid(const uint8_t *name, size_t size)
{
  size_t index = 0;

  if (name == NULL || size == 0u || size > PRODIGY_MAX_APPLICATION_NAME_BYTES || (name[0] >= '0' && name[0] <= '9'))
  {
    return 0;
  }
  for (index = 0; index < size; index += 1)
  {
    const uint8_t c = name[index];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          c == '_' || c == '-' || c == '.'))
    {
      return 0;
    }
  }
  return 1;
}

/* Reads `name_length u8` then the name; rejects an invalid name. */
static prodigy_result prodigy_read_application_name(prodigy_reader *reader, uint8_t *length, char *name)
{
  prodigy_result result = prodigy_read_u8(reader, length);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  if (prodigy_reader_remaining(reader) < *length ||
      prodigy_application_name_valid(reader->cursor, *length) == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  memcpy(name, reader->cursor, *length);
  name[*length] = '\0';
  reader->cursor += *length;
  return PRODIGY_RESULT_OK;
}

/* The pairing body from `role` onward, as startup carries it. */
static prodigy_result prodigy_read_pairing_tail(prodigy_reader *reader, prodigy_pairing *pairing)
{
  uint8_t role = 0;
  uint8_t reserved = 0;

  if (prodigy_read_u8(reader, &role) != PRODIGY_RESULT_OK ||
      prodigy_read_u8(reader, &reserved) != PRODIGY_RESULT_OK ||
      prodigy_service_role_valid(role) == 0 ||
      reserved != 0u ||
      prodigy_read_u32(reader, &pairing->service_shard_group) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(reader, &pairing->peer_shard_group) != PRODIGY_RESULT_OK ||
      prodigy_read_u16(reader, &pairing->port) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(reader, &pairing->secret) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(reader, &pairing->address) != PRODIGY_RESULT_OK ||
      prodigy_read_u64(reader, &pairing->pairing_token) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  pairing->role = (prodigy_service_role)role;
  return prodigy_read_application_name(reader, &pairing->peer_application_name_length, pairing->peer_application_name);
}

prodigy_result prodigy_decode_pairing_payload(
    const uint8_t *data,
    size_t size,
    prodigy_pairing *pairing)
{
  prodigy_reader reader;
  prodigy_pairing decoded;
  uint8_t version = 0;

  if (pairing == NULL || (data == NULL && size > 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  memset(pairing, 0, sizeof(*pairing));
  if (size < PRODIGY_PAIRING_FRAME_FIXED_BYTES)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  memset(&decoded, 0, sizeof(decoded));
  prodigy_reader_init(&reader, data, size);
  if (prodigy_read_u8(&reader, &version) != PRODIGY_RESULT_OK ||
      version != PRODIGY_PAIRING_FRAME_VERSION ||
      prodigy_read_bool(&reader, &decoded.activate) != PRODIGY_RESULT_OK ||
      prodigy_read_pairing_tail(&reader, &decoded) != PRODIGY_RESULT_OK ||
      prodigy_reader_remaining(&reader) != 0u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  *pairing = decoded;
  return PRODIGY_RESULT_OK;
}

int prodigy_pairing_peer_is(
    const prodigy_pairing *pairing,
    const char *name,
    prodigy_service_role role)
{
  size_t length = 0;

  if (pairing == NULL || name == NULL || pairing->role != role)
  {
    return 0;
  }
  length = strlen(name);
  return length == pairing->peer_application_name_length &&
         memcmp(pairing->peer_application_name, name, length) == 0;
}

int prodigy_container_parameters_holds_role(
    const prodigy_container_parameters *parameters,
    prodigy_service_role role)
{
  return parameters != NULL && prodigy_service_role_valid((uint32_t)role) &&
         (parameters->own_roles & (uint8_t)(1u << (uint32_t)role)) != 0u;
}

static prodigy_result prodigy_read_pairing_array(prodigy_reader *reader, prodigy_pairing **values, size_t *count)
{
  uint32_t wire_count = 0;
  size_t index = 0;
  prodigy_result result = prodigy_read_collection_count(reader, PRODIGY_WIRE_PAIRING_TAIL_MIN_BYTES, &wire_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *count = (size_t)wire_count;
  if (*count == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  *values = (prodigy_pairing *)prodigy_calloc_array(*count, sizeof(**values));
  if (*values == NULL)
  {
    *count = 0;
    return PRODIGY_RESULT_MEMORY;
  }

  for (index = 0; index < *count; index += 1)
  {
    (*values)[index].activate = 1;
    result = prodigy_read_pairing_tail(reader, &(*values)[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_string_array(prodigy_reader *reader, prodigy_bytes **values, size_t *count)
{
  uint32_t raw_count = 0;
  size_t index = 0;
  prodigy_bytes *buffer = NULL;
  prodigy_result result = prodigy_read_collection_count(reader, PRODIGY_WIRE_STRING_MIN_BYTES, &raw_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *values = NULL;
  *count = (size_t)raw_count;
  if (*count == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  buffer = (prodigy_bytes *)prodigy_calloc_array(*count, sizeof(*buffer));
  if (buffer == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  for (index = 0; index < *count; index += 1)
  {
    result = prodigy_read_owned_bytes(reader, &buffer[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      for (index = 0; index < *count; index += 1)
      {
        prodigy_bytes_free(&buffer[index]);
      }
      free(buffer);
      return result;
    }
  }

  *values = buffer;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_ip_address_array(prodigy_reader *reader, prodigy_ip_address **values, size_t *count)
{
  uint32_t raw_count = 0;
  size_t index = 0;
  prodigy_result result = prodigy_read_collection_count(reader, PRODIGY_WIRE_IP_ADDRESS_MIN_BYTES, &raw_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  *values = NULL;
  *count = (size_t)raw_count;
  if (*count == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  *values = (prodigy_ip_address *)prodigy_calloc_array(*count, sizeof(**values));
  if (*values == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  for (index = 0; index < *count; index += 1)
  {
    result = prodigy_read_ip_address(reader, &(*values)[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      free(*values);
      *values = NULL;
      *count = 0;
      return result;
    }
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_tls_identity(prodigy_reader *reader, prodigy_tls_identity *identity)
{
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(identity, 0, sizeof(*identity));

  result = prodigy_read_owned_bytes(reader, &identity->name);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_u64(reader, &identity->generation);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &identity->not_before_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &identity->not_after_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &identity->cert_pem);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &identity->key_pem);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &identity->chain_pem);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_string_array(reader, &identity->dns_sans, &identity->dns_san_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_ip_address_array(reader, &identity->ip_sans, &identity->ip_san_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_string_array(reader, &identity->tags, &identity->tag_count);
  return result;
}

static prodigy_result prodigy_read_api_credential(prodigy_reader *reader, prodigy_api_credential *credential)
{
  uint32_t metadata_count = 0;
  size_t index = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(credential, 0, sizeof(*credential));

  result = prodigy_read_owned_bytes(reader, &credential->name);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &credential->provider);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_u64(reader, &credential->generation);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &credential->expires_at_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &credential->active_from_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &credential->sunset_at_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &credential->material);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_collection_count(reader, PRODIGY_WIRE_STRING_PAIR_MIN_BYTES, &metadata_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  credential->metadata_count = (size_t)metadata_count;
  if (credential->metadata_count == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  credential->metadata = (prodigy_string_pair *)prodigy_calloc_array(credential->metadata_count, sizeof(*credential->metadata));
  if (credential->metadata == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  for (index = 0; index < credential->metadata_count; index += 1)
  {
    result = prodigy_read_owned_bytes(reader, &credential->metadata[index].key);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
    result = prodigy_read_owned_bytes(reader, &credential->metadata[index].value);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_tls_resumption_key_epoch(prodigy_reader *reader, prodigy_tls_resumption_key_epoch *epoch)
{
  prodigy_result result = prodigy_read_u64(reader, &epoch->generation);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_u8(reader, &epoch->role);
  if (result != PRODIGY_RESULT_OK || epoch->role > 1u)
  {
    return result == PRODIGY_RESULT_OK ? PRODIGY_RESULT_PROTOCOL : result;
  }
  result = prodigy_read_exact_bytes(reader, epoch->key_id, sizeof(epoch->key_id));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_exact_bytes(reader, epoch->master_secret, sizeof(epoch->master_secret));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_i64(reader, &epoch->issue_until_ms);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_read_i64(reader, &epoch->accept_until_ms);
}

static prodigy_result prodigy_read_tls_resumption_snapshot(prodigy_reader *reader, prodigy_tls_resumption_snapshot *snapshot)
{
  uint32_t key_count = 0;
  uint32_t index = 0;
  prodigy_result result = prodigy_read_u64(reader, &snapshot->generation);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_owned_bytes(reader, &snapshot->wormhole_name);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_collection_count(reader, PRODIGY_WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES, &key_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  snapshot->key_ring_count = (size_t)key_count;
  if (snapshot->key_ring_count > 0)
  {
    snapshot->key_ring = (prodigy_tls_resumption_key_epoch *)prodigy_calloc_array(snapshot->key_ring_count, sizeof(*snapshot->key_ring));
    if (snapshot->key_ring == NULL)
    {
      return PRODIGY_RESULT_MEMORY;
    }
  }
  for (index = 0; index < key_count; index += 1)
  {
    result = prodigy_read_tls_resumption_key_epoch(reader, &snapshot->key_ring[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_read_tls_resumption_snapshot_array(
    prodigy_reader *reader,
    prodigy_tls_resumption_snapshot **snapshots,
    size_t *count)
{
  uint32_t raw_count = 0;
  uint32_t index = 0;
  prodigy_result result = prodigy_read_collection_count(reader, PRODIGY_WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES, &raw_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  *snapshots = NULL;
  *count = (size_t)raw_count;
  if (*count > 0)
  {
    *snapshots = (prodigy_tls_resumption_snapshot *)prodigy_calloc_array(*count, sizeof(**snapshots));
    if (*snapshots == NULL)
    {
      return PRODIGY_RESULT_MEMORY;
    }
  }
  for (index = 0; index < raw_count; index += 1)
  {
    result = prodigy_read_tls_resumption_snapshot(reader, &(*snapshots)[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_decode_credential_bundle_fields(
    prodigy_reader *reader,
    prodigy_credential_bundle *bundle)
{
  uint32_t tls_count = 0;
  uint32_t api_count = 0;
  size_t index = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(bundle, 0, sizeof(*bundle));

  result = prodigy_read_collection_count(reader, PRODIGY_WIRE_TLS_IDENTITY_MIN_BYTES, &tls_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  bundle->tls_identity_count = (size_t)tls_count;
  if (bundle->tls_identity_count > 0)
  {
    bundle->tls_identities = (prodigy_tls_identity *)prodigy_calloc_array(bundle->tls_identity_count, sizeof(*bundle->tls_identities));
    if (bundle->tls_identities == NULL)
    {
      return PRODIGY_RESULT_MEMORY;
    }

    for (index = 0; index < bundle->tls_identity_count; index += 1)
    {
      result = prodigy_read_tls_identity(reader, &bundle->tls_identities[index]);
      if (result != PRODIGY_RESULT_OK)
      {
        return result;
      }
    }
  }

  result = prodigy_read_collection_count(reader, PRODIGY_WIRE_API_CREDENTIAL_MIN_BYTES, &api_count);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  bundle->api_credential_count = (size_t)api_count;
  if (bundle->api_credential_count > 0)
  {
    bundle->api_credentials = (prodigy_api_credential *)prodigy_calloc_array(bundle->api_credential_count, sizeof(*bundle->api_credentials));
    if (bundle->api_credentials == NULL)
    {
      return PRODIGY_RESULT_MEMORY;
    }

    for (index = 0; index < bundle->api_credential_count; index += 1)
    {
      result = prodigy_read_api_credential(reader, &bundle->api_credentials[index]);
      if (result != PRODIGY_RESULT_OK)
      {
        return result;
      }
    }
  }

  result = prodigy_read_u64(reader, &bundle->bundle_generation);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  return prodigy_read_tls_resumption_snapshot_array(
      reader,
      &bundle->tls_resumption_snapshots,
      &bundle->tls_resumption_snapshot_count);
}

static prodigy_result prodigy_decode_credential_bundle_with_magic(
    const uint8_t *data,
    size_t size,
    const uint8_t magic[8],
    prodigy_credential_bundle *bundle)
{
  prodigy_reader reader;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (data == NULL || bundle == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  prodigy_reader_init(&reader, data, size);
  result = prodigy_read_magic(&reader, magic);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_decode_credential_bundle_fields(&reader, bundle);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_credential_bundle_free(bundle);
    return result;
  }

  if (prodigy_reader_remaining(&reader) != 0)
  {
    prodigy_credential_bundle_free(bundle);
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_decode_credential_bundle(
    const uint8_t *data,
    size_t size,
    prodigy_credential_bundle *bundle)
{
  prodigy_credential_bundle decoded;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (data == NULL || bundle == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&decoded, 0, sizeof(decoded));
  result = prodigy_decode_credential_bundle_with_magic(
      data,
      size,
      prodigy_credential_bundle_magic,
      &decoded);

  if (result == PRODIGY_RESULT_OK)
  {
    *bundle = decoded;
  }
  return result;
}

static prodigy_result prodigy_decode_container_parameters_with_magic(
    const uint8_t *data,
    size_t size,
    const uint8_t magic[8],
    prodigy_container_parameters *parameters)
{
  prodigy_reader reader;
  uint32_t count = 0;
  uint8_t cgroup_count = 0;
  size_t index = 0;
  uint64_t deployment_id = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (data == NULL || parameters == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(parameters, 0, sizeof(*parameters));
  prodigy_reader_init(&reader, data, size);

  result = prodigy_read_magic(&reader, magic);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  result = prodigy_read_u128(&reader, &parameters->uuid);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u32(&reader, &parameters->memory_mb);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u32(&reader, &parameters->storage_mb);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u16(&reader, &parameters->logical_cores);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u8(&reader, &cgroup_count);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  if (cgroup_count > PRODIGY_MAX_ISOLATED_CHILD_CGROUPS)
  {
    result = PRODIGY_RESULT_PROTOCOL;
    goto fail;
  }
  parameters->isolated_child_cgroup_count = (size_t)cgroup_count;
  for (index = 0; index < parameters->isolated_child_cgroup_count; index += 1)
  {
    result = prodigy_read_i32(&reader, &parameters->isolated_child_cgroups[index]);
    if (result != PRODIGY_RESULT_OK)
    {
      goto fail;
    }
    if (parameters->isolated_child_cgroups[index] < 3)
    {
      result = PRODIGY_RESULT_PROTOCOL;
      goto fail;
    }
  }
  result = prodigy_read_i32(&reader, &parameters->background_child_cgroup);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  if (parameters->background_child_cgroup != -1 && parameters->background_child_cgroup < 3)
  {
    result = PRODIGY_RESULT_PROTOCOL;
    goto fail;
  }
  result = prodigy_read_i32(&reader, &parameters->neuron_fd);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_i32(&reader, &parameters->low_cpu);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_i32(&reader, &parameters->high_cpu);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }

  result = prodigy_read_application_name(&reader, &parameters->application_name_length, parameters->application_name);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u8(&reader, &parameters->own_roles);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  if ((parameters->own_roles & 0xC1u) != 0u)
  {
    result = PRODIGY_RESULT_PROTOCOL;
    goto fail;
  }
  result = prodigy_read_u32(&reader, &parameters->shard_group);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u32(&reader, &parameters->shard_groups);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }

  result = prodigy_read_collection_count(&reader, PRODIGY_WIRE_OWN_SERVICE_MIN_BYTES, &count);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  parameters->own_service_count = (size_t)count;
  if (parameters->own_service_count > 0)
  {
    parameters->own_services = (prodigy_own_service *)prodigy_calloc_array(parameters->own_service_count, sizeof(*parameters->own_services));
    if (parameters->own_services == NULL)
    {
      parameters->own_service_count = 0;
      result = PRODIGY_RESULT_MEMORY;
      goto fail;
    }

    for (index = 0; index < parameters->own_service_count; index += 1)
    {
      uint8_t role = 0;
      result = prodigy_read_u8(&reader, &role);
      if (result != PRODIGY_RESULT_OK)
      {
        goto fail;
      }
      if (prodigy_service_role_valid(role) == 0)
      {
        result = PRODIGY_RESULT_PROTOCOL;
        goto fail;
      }
      parameters->own_services[index].role = (prodigy_service_role)role;
      result = prodigy_read_u32(&reader, &parameters->own_services[index].shard_group);
      if (result != PRODIGY_RESULT_OK)
      {
        goto fail;
      }
      result = prodigy_read_u16(&reader, &parameters->own_services[index].port);
      if (result != PRODIGY_RESULT_OK)
      {
        goto fail;
      }
    }
  }

  result = prodigy_read_pairing_array(&reader, &parameters->subscription_pairings, &parameters->subscription_pairing_count);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_pairing_array(&reader, &parameters->advertisement_pairings, &parameters->advertisement_pairing_count);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }

  result = prodigy_read_ip_prefix(&reader, &parameters->private6);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_bool(&reader, &parameters->just_crashed);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u8(&reader, &parameters->datacenter_unique_tag);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }

  result = prodigy_read_collection_count(&reader, PRODIGY_WIRE_FLAG_MIN_BYTES, &count);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  parameters->flag_count = (size_t)count;
  if (parameters->flag_count > 0)
  {
    parameters->flags = (uint64_t *)prodigy_calloc_array(parameters->flag_count, sizeof(*parameters->flags));
    if (parameters->flags == NULL)
    {
      result = PRODIGY_RESULT_MEMORY;
      goto fail;
    }

    for (index = 0; index < parameters->flag_count; index += 1)
    {
      result = prodigy_read_u64(&reader, &parameters->flags[index]);
      if (result != PRODIGY_RESULT_OK)
      {
        goto fail;
      }
    }
  }

  result = prodigy_read_bool(&reader, &parameters->has_credential_bundle);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  if (parameters->has_credential_bundle)
  {
    result = prodigy_decode_credential_bundle_fields(&reader, &parameters->credential_bundle);
    if (result != PRODIGY_RESULT_OK)
    {
      goto fail;
    }
  }

  /* deployment_id is carried on the wire but not exposed to applications. */
  result = prodigy_read_u64(&reader, &deployment_id);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }
  result = prodigy_read_u32(&reader, &parameters->task_attempt_number);
  if (result != PRODIGY_RESULT_OK)
  {
    goto fail;
  }

  if (prodigy_reader_remaining(&reader) != 0)
  {
    result = PRODIGY_RESULT_PROTOCOL;
    goto fail;
  }

  return PRODIGY_RESULT_OK;

fail:
  prodigy_container_parameters_free(parameters);
  return result;
}

prodigy_result prodigy_decode_container_parameters(
    const uint8_t *data,
    size_t size,
    prodigy_container_parameters *parameters)
{
  prodigy_container_parameters decoded;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (data == NULL || parameters == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&decoded, 0, sizeof(decoded));
  result = prodigy_decode_container_parameters_with_magic(
      data,
      size,
      prodigy_container_parameters_magic,
      &decoded);

  if (result == PRODIGY_RESULT_OK)
  {
    *parameters = decoded;
  }
  return result;
}

static prodigy_result prodigy_read_all_fd(int fd, uint8_t **data, size_t *size)
{
  uint8_t *buffer = NULL;
  size_t used = 0;
  size_t capacity = 4096;

  if (data == NULL || size == NULL || fd < 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  buffer = (uint8_t *)malloc(capacity);
  if (buffer == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  for (;;)
  {
    ssize_t rc = read(fd, buffer + used, capacity - used);
    if (rc == 0)
    {
      *data = buffer;
      *size = used;
      return PRODIGY_RESULT_OK;
    }

    if (rc < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      free(buffer);
      return PRODIGY_RESULT_IO;
    }

    used += (size_t)rc;
    if (used > PRODIGY_MAX_MESSAGE_FRAME_BYTES)
    {
      free(buffer);
      return PRODIGY_RESULT_PROTOCOL;
    }
    if (used == capacity)
    {
      uint8_t *next = NULL;

      /* Grow to at most one byte past the limit so an oversized payload is
       * detected without allocating beyond it. */
      capacity *= 2;
      if (capacity > (size_t)PRODIGY_MAX_MESSAGE_FRAME_BYTES + 1u)
      {
        capacity = (size_t)PRODIGY_MAX_MESSAGE_FRAME_BYTES + 1u;
      }
      next = (uint8_t *)realloc(buffer, capacity);
      if (next == NULL)
      {
        free(buffer);
        return PRODIGY_RESULT_MEMORY;
      }

      buffer = next;
    }
  }
}

static void prodigy_close_fd(int fd)
{
  if (fd < 0)
  {
    return;
  }

  while (close(fd) < 0)
  {
    if (errno != EINTR)
    {
      break;
    }
  }
}

static prodigy_result prodigy_load_container_parameters_from_process(
    int argc,
    char **argv,
    prodigy_container_parameters *parameters)
{
  const char *fd_env = getenv("PRODIGY_PARAMS_FD");
  uint8_t *buffer = NULL;
  size_t size = 0;
  prodigy_result result = PRODIGY_RESULT_PROTOCOL;

  if (parameters == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (fd_env != NULL && fd_env[0] != '\0')
  {
    long fd = strtol(fd_env, NULL, 10);
    int params_fd = -1;
    if (fd < 0 || fd > INT_MAX)
    {
      return PRODIGY_RESULT_ARGUMENT;
    }

    params_fd = (int)fd;
    if (lseek(params_fd, 0, SEEK_SET) < 0 && errno != ESPIPE && errno != EINVAL)
    {
      prodigy_close_fd(params_fd);
      return PRODIGY_RESULT_IO;
    }
    result = prodigy_read_all_fd(params_fd, &buffer, &size);
    prodigy_close_fd(params_fd);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }

    result = prodigy_decode_container_parameters(buffer, size, parameters);
    free(buffer);
    return result;
  }

  if (argc > 1 && argv != NULL && argv[1] != NULL)
  {
    size = strlen(argv[1]);
    return prodigy_decode_container_parameters((const uint8_t *)argv[1], size, parameters);
  }

  return PRODIGY_RESULT_ARGUMENT;
}

static prodigy_result prodigy_read_exact_fd(int fd, uint8_t *buffer, size_t size)
{
  size_t offset = 0;

  while (offset < size)
  {
    ssize_t rc = read(fd, buffer + offset, size - offset);
    if (rc == 0)
    {
      return (offset == 0) ? PRODIGY_RESULT_EOF : PRODIGY_RESULT_IO;
    }

    if (rc < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      return PRODIGY_RESULT_IO;
    }

    offset += (size_t)rc;
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_write_all_fd(int fd, const uint8_t *buffer, size_t size)
{
  size_t offset = 0;

  while (offset < size)
  {
    ssize_t rc = write(fd, buffer + offset, size - offset);
    if (rc < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      return PRODIGY_RESULT_IO;
    }

    offset += (size_t)rc;
  }

  return PRODIGY_RESULT_OK;
}

static void prodigy_write_u16_le(uint8_t *buffer, uint16_t value)
{
  buffer[0] = (uint8_t)(value & 0xffu);
  buffer[1] = (uint8_t)((value >> 8) & 0xffu);
}

static int prodigy_valid_topic(uint16_t topic)
{
  /* 11 carried the retired resource delta ack. */
  return (topic <= (uint16_t)PRODIGY_CONTAINER_TOPIC_RUNTIME_READY && topic != 11u) ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SEED_AUTHORITY ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SOURCE_CUT ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_PROOF_RECOVERY ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATEFUL_SHARD_GROUPS ||
         topic == (uint16_t)PRODIGY_CONTAINER_TOPIC_CONDITIONAL_HANDOFF;
}

prodigy_result prodigy_decode_single_holder_notice(
    const uint8_t *data,
    size_t size,
    prodigy_single_holder_notice *notice)
{
  size_t index = 0;
  uint64_t generation = 0;

  if (notice == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  memset(notice, 0, sizeof(*notice));
  if (data == NULL || size != PRODIGY_SINGLE_HOLDER_NOTICE_BYTES ||
      data[0] != PRODIGY_SINGLE_HOLDER_NOTICE_VERSION ||
      prodigy_service_role_valid(data[1]) == 0 ||
      data[2] > 1u || data[3] != 0u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  for (index = 0; index < 8u; index += 1)
  {
    generation |= (uint64_t)data[8u + index] << (8u * index);
  }
  if (generation == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  notice->role = (prodigy_service_role)data[1];
  notice->is_holder = data[2];
  notice->shard_group = prodigy_read_u32_le(data + 4);
  notice->generation = generation;
  return PRODIGY_RESULT_OK;
}

/* The first own_services index carrying (role, shard_group), or
 * own_service_count. */
static size_t prodigy_own_service_index(
    const prodigy_container_parameters *parameters,
    prodigy_service_role role,
    uint32_t shard_group)
{
  size_t index = 0;

  for (index = 0; index < parameters->own_service_count; index += 1)
  {
    if (parameters->own_services[index].role == role &&
        parameters->own_services[index].shard_group == shard_group)
    {
      break;
    }
  }
  return index;
}

prodigy_result prodigy_build_message_frame(
    prodigy_container_topic topic,
    const uint8_t *payload,
    size_t payload_size,
    prodigy_bytes *frame)
{
  uint8_t *encoded = NULL;
  size_t frame_size = 0;
  size_t padding = 0;

  if (frame == NULL || (payload == NULL && payload_size > 0))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  frame->data = NULL;
  frame->size = 0;

  if (payload_size > PRODIGY_MAX_MESSAGE_FRAME_BYTES - 8u)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  padding = (16u - ((8u + payload_size) & 15u)) & 15u;
  frame_size = 8u + payload_size + padding;
  if (frame_size > PRODIGY_MAX_MESSAGE_FRAME_BYTES)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  encoded = (uint8_t *)calloc(1, frame_size);
  if (encoded == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  prodigy_write_u32_le(encoded, (uint32_t)frame_size);
  prodigy_write_u16_le(encoded + 4, (uint16_t)topic);
  encoded[6] = (uint8_t)padding;
  encoded[7] = 8u;
  if (payload_size > 0)
  {
    memcpy(encoded + 8, payload, payload_size);
  }

  frame->data = encoded;
  frame->size = frame_size;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_encode_metric_pairs(
    const prodigy_metric_pair *metrics,
    size_t metric_count,
    prodigy_bytes *payload)
{
  uint8_t *encoded = NULL;
  size_t payload_size = metric_count * 16u;
  size_t index = 0;

  if (payload == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  payload->data = NULL;
  payload->size = 0;

  if (metric_count > 0 && metrics == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (metric_count > 0 && metric_count > (SIZE_MAX / 16u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (payload_size == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  encoded = (uint8_t *)malloc(payload_size);
  if (encoded == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  for (index = 0; index < metric_count; index += 1)
  {
    prodigy_write_u64_le(encoded + (index * 16u), metrics[index].key);
    prodigy_write_u64_le(encoded + (index * 16u) + 8u, metrics[index].value);
  }

  payload->data = encoded;
  payload->size = payload_size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_encode_resize_adoption_declaration(
    const prodigy_resize_adoption_declaration *declaration,
    prodigy_bytes *payload)
{
  uint8_t *encoded = NULL;
  uint8_t acknowledges = 0;

  if (payload == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  payload->data = NULL;
  payload->size = 0;

  acknowledges = (declaration != NULL && declaration->acknowledges_resize != 0) ? 1u : 0u;
  if (acknowledges &&
      (declaration->acknowledges_resize != 1u ||
       declaration->adoption_timeout_seconds == 0u ||
       declaration->adoption_timeout_seconds > PRODIGY_RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  encoded = (uint8_t *)malloc(PRODIGY_RESIZE_ADOPTION_DECLARATION_BYTES);
  if (encoded == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  encoded[0] = (uint8_t)PRODIGY_RESIZE_ADOPTION_DECLARATION_VERSION;
  encoded[1] = acknowledges;
  prodigy_write_u16_le(
      encoded + 2,
      acknowledges ? declaration->adoption_timeout_seconds : (uint16_t)PRODIGY_RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS);
  payload->data = encoded;
  payload->size = PRODIGY_RESIZE_ADOPTION_DECLARATION_BYTES;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_decode_resize_adoption_declaration(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_resize_adoption_declaration *declaration)
{
  prodigy_reader reader;
  uint8_t version = 0;
  uint8_t acknowledges = 0;
  uint16_t timeout_seconds = 0;

  if (declaration == NULL || (payload == NULL && payload_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(declaration, 0, sizeof(*declaration));
  prodigy_reader_init(&reader, payload, payload_size);
  if (prodigy_read_u8(&reader, &version) != PRODIGY_RESULT_OK ||
      version != PRODIGY_RESIZE_ADOPTION_DECLARATION_VERSION ||
      prodigy_read_bool(&reader, &acknowledges) != PRODIGY_RESULT_OK ||
      prodigy_read_u16(&reader, &timeout_seconds) != PRODIGY_RESULT_OK ||
      prodigy_reader_remaining(&reader) != 0u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (acknowledges == 0u)
  {
    declaration->adoption_timeout_seconds = (uint16_t)PRODIGY_RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS;
    return PRODIGY_RESULT_OK;
  }

  if (timeout_seconds == 0u || timeout_seconds > PRODIGY_RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  declaration->acknowledges_resize = 1u;
  declaration->adoption_timeout_seconds = timeout_seconds;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_build_ready_frame(
    const prodigy_resize_adoption_declaration *declaration,
    prodigy_bytes *frame)
{
  prodigy_bytes payload;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&payload, 0, sizeof(payload));
  result = prodigy_encode_resize_adoption_declaration(declaration, &payload);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_HEALTHY, payload.data, payload.size, frame);
  prodigy_bytes_free(&payload);
  return result;
}

static int prodigy_resource_delta_reasoned(prodigy_resource_delta_phase phase)
{
  return phase == PRODIGY_RESOURCE_DELTA_PHASE_REJECTED || phase == PRODIGY_RESOURCE_DELTA_PHASE_DEFERRED;
}

static int prodigy_resource_delta_cpu_range_valid(const prodigy_resource_delta *delta)
{
  return (delta->cpu_mode == PRODIGY_RESOURCE_DELTA_CPU_MODE_SHARED)
             ? (delta->low_cpu == 0u && delta->high_cpu == 0u)
             : (delta->low_cpu <= delta->high_cpu);
}

prodigy_result prodigy_encode_resource_delta_payload(
    const prodigy_resource_delta *delta,
    prodigy_bytes *payload)
{
  uint8_t *encoded = NULL;
  size_t size = 0;
  int reasoned = 0;

  if (payload == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  payload->data = NULL;
  payload->size = 0;

  if (delta == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  reasoned = prodigy_resource_delta_reasoned(delta->phase);
  if ((unsigned)delta->phase > (unsigned)PRODIGY_RESOURCE_DELTA_PHASE_DEFERRED ||
      (unsigned)delta->cpu_mode > (unsigned)PRODIGY_RESOURCE_DELTA_CPU_MODE_SHARED ||
      (unsigned)delta->reason_code > (unsigned)PRODIGY_RESOURCE_DELTA_REASON_BELOW_ALLOCATED ||
      delta->delta_id == 0u ||
      delta->is_downscale > 1u ||
      delta->reason_length > PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES ||
      (!reasoned && (delta->reason_length != 0u || delta->reason_code != PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED)) ||
      !prodigy_resource_delta_cpu_range_valid(delta))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  size = PRODIGY_RESOURCE_DELTA_FIXED_BYTES + (size_t)delta->reason_length;
  encoded = (uint8_t *)malloc(size);
  if (encoded == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  encoded[0] = (uint8_t)PRODIGY_RESOURCE_DELTA_VERSION;
  encoded[1] = (uint8_t)delta->phase;
  prodigy_write_u64_le(encoded + 2, delta->delta_id);
  encoded[10] = (uint8_t)delta->cpu_mode;
  prodigy_write_u16_le(encoded + 11, delta->logical_cores);
  prodigy_write_u32_le(encoded + 13, delta->cpu_millis);
  prodigy_write_u32_le(encoded + 17, delta->memory_mb);
  prodigy_write_u32_le(encoded + 21, delta->storage_mb);
  prodigy_write_u16_le(encoded + 25, delta->low_cpu);
  prodigy_write_u16_le(encoded + 27, delta->high_cpu);
  encoded[29] = delta->is_downscale;
  prodigy_write_u32_le(encoded + 30, delta->grace_seconds);
  encoded[34] = (uint8_t)delta->reason_code;
  prodigy_write_u16_le(encoded + 35, delta->reason_length);
  if (delta->reason_length != 0u)
  {
    memcpy(encoded + PRODIGY_RESOURCE_DELTA_FIXED_BYTES, delta->reason, delta->reason_length);
  }

  payload->data = encoded;
  payload->size = size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_decode_resource_delta_payload(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_resource_delta *delta)
{
  prodigy_reader reader;
  uint8_t version = 0;
  uint8_t phase = 0;
  uint8_t cpu_mode = 0;
  uint8_t reason_code = 0;

  if (delta == NULL || (payload == NULL && payload_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(delta, 0, sizeof(*delta));
  prodigy_reader_init(&reader, payload, payload_size);
  if (prodigy_read_u8(&reader, &version) != PRODIGY_RESULT_OK ||
      version != PRODIGY_RESOURCE_DELTA_VERSION ||
      prodigy_read_u8(&reader, &phase) != PRODIGY_RESULT_OK ||
      phase > (uint8_t)PRODIGY_RESOURCE_DELTA_PHASE_DEFERRED ||
      prodigy_read_u64(&reader, &delta->delta_id) != PRODIGY_RESULT_OK ||
      delta->delta_id == 0u ||
      prodigy_read_u8(&reader, &cpu_mode) != PRODIGY_RESULT_OK ||
      cpu_mode > (uint8_t)PRODIGY_RESOURCE_DELTA_CPU_MODE_SHARED ||
      prodigy_read_u16(&reader, &delta->logical_cores) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(&reader, &delta->cpu_millis) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(&reader, &delta->memory_mb) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(&reader, &delta->storage_mb) != PRODIGY_RESULT_OK ||
      prodigy_read_u16(&reader, &delta->low_cpu) != PRODIGY_RESULT_OK ||
      prodigy_read_u16(&reader, &delta->high_cpu) != PRODIGY_RESULT_OK ||
      prodigy_read_bool(&reader, &delta->is_downscale) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(&reader, &delta->grace_seconds) != PRODIGY_RESULT_OK ||
      prodigy_read_u8(&reader, &reason_code) != PRODIGY_RESULT_OK ||
      reason_code > (uint8_t)PRODIGY_RESOURCE_DELTA_REASON_BELOW_ALLOCATED ||
      prodigy_read_u16(&reader, &delta->reason_length) != PRODIGY_RESULT_OK ||
      delta->reason_length > PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES ||
      prodigy_read_exact_bytes(&reader, delta->reason, delta->reason_length) != PRODIGY_RESULT_OK ||
      prodigy_reader_remaining(&reader) != 0u)
  {
    memset(delta, 0, sizeof(*delta));
    return PRODIGY_RESULT_PROTOCOL;
  }

  delta->phase = (prodigy_resource_delta_phase)phase;
  delta->cpu_mode = (prodigy_resource_delta_cpu_mode)cpu_mode;
  delta->reason_code = (prodigy_resource_delta_reason_code)reason_code;
  if ((!prodigy_resource_delta_reasoned(delta->phase) &&
       (delta->reason_length != 0u || delta->reason_code != PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED)) ||
      !prodigy_resource_delta_cpu_range_valid(delta))
  {
    memset(delta, 0, sizeof(*delta));
    return PRODIGY_RESULT_PROTOCOL;
  }

  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_build_resource_delta_frame(
    const prodigy_resource_delta *delta,
    prodigy_bytes *frame)
{
  prodigy_bytes payload;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&payload, 0, sizeof(payload));
  result = prodigy_encode_resource_delta_payload(delta, &payload);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, payload.data, payload.size, frame);
  prodigy_bytes_free(&payload);
  return result;
}

prodigy_result prodigy_build_runtime_ready_frame(prodigy_bytes *frame)
{
  return prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, NULL, 0, frame);
}

prodigy_result prodigy_build_statistics_frame(
    const prodigy_metric_pair *metrics,
    size_t metric_count,
    prodigy_bytes *frame)
{
  prodigy_bytes payload;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&payload, 0, sizeof(payload));
  result = prodigy_encode_metric_pairs(metrics, metric_count, &payload);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_build_message_frame(
      PRODIGY_CONTAINER_TOPIC_STATISTICS,
      payload.data,
      payload.size,
      frame);
  prodigy_bytes_free(&payload);
  return result;
}

prodigy_result prodigy_build_credentials_refresh_ack_frame(prodigy_bytes *frame)
{
  return prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, NULL, 0, frame);
}

prodigy_result prodigy_build_credentials_refresh_ack_payload_frame(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_bytes *frame)
{
  if ((payload == NULL && payload_size != 0u) || frame == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  return prodigy_build_message_frame(
      PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH,
      payload,
      payload_size,
      frame);
}

#define PRODIGY_STATEFUL_MEMBER_RETIREMENT_VERSION 2u
#define PRODIGY_STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES (1u + 8u + 16u + 16u + 4u + 16u + 16u)
#define PRODIGY_STATEFUL_MEMBER_RETIREMENT_ACK_VERSION 1u
#define PRODIGY_STATEFUL_MEMBER_RETIREMENT_ACK_BYTES (1u + 8u + 16u)

static int prodigy_u128_is_zero(const prodigy_u128 *value)
{
  size_t index = 0;
  for (index = 0; index < sizeof(value->bytes); ++index)
  {
    if (value->bytes[index] != 0u)
    {
      return 0;
    }
  }
  return 1;
}

static int prodigy_u128_equal(const prodigy_u128 *left, const prodigy_u128 *right)
{
  return memcmp(left->bytes, right->bytes, sizeof(left->bytes)) == 0;
}

prodigy_result prodigy_decode_stateful_member_retirement_payload(
    const uint8_t *payload,
    size_t payload_size,
    prodigy_stateful_member_retirement *retirement)
{
  prodigy_reader reader;
  prodigy_stateful_member_retirement decoded;
  uint8_t version = 0;

  if (retirement == NULL || (payload == NULL && payload_size > 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (payload_size != PRODIGY_STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  memset(&decoded, 0, sizeof(decoded));
  prodigy_reader_init(&reader, payload, payload_size);
  if (prodigy_read_u8(&reader, &version) != PRODIGY_RESULT_OK ||
      version != PRODIGY_STATEFUL_MEMBER_RETIREMENT_VERSION ||
      prodigy_read_u64(&reader, &decoded.sequence) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(&reader, &decoded.container_uuid) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(&reader, &decoded.address) != PRODIGY_RESULT_OK ||
      prodigy_read_u32(&reader, &decoded.shard_group) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(&reader, &decoded.replacement_container_uuid) != PRODIGY_RESULT_OK ||
      prodigy_read_u128(&reader, &decoded.replacement_address) != PRODIGY_RESULT_OK ||
      prodigy_reader_remaining(&reader) != 0u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  if (decoded.sequence == 0u ||
      decoded.sequence == UINT64_MAX ||
      prodigy_u128_is_zero(&decoded.container_uuid) ||
      prodigy_u128_equal(&decoded.replacement_container_uuid, &decoded.container_uuid) ||
      (prodigy_u128_is_zero(&decoded.replacement_container_uuid) &&
       !prodigy_u128_is_zero(&decoded.replacement_address)))
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  *retirement = decoded;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_build_stateful_member_retired_ack_payload(
    const prodigy_stateful_member_retirement *retirement,
    prodigy_bytes *payload)
{
  uint8_t *encoded = NULL;

  if (payload == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  payload->data = NULL;
  payload->size = 0;

  if (retirement == NULL ||
      retirement->sequence == 0u ||
      retirement->sequence == UINT64_MAX ||
      prodigy_u128_is_zero(&retirement->container_uuid))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  encoded = (uint8_t *)malloc(PRODIGY_STATEFUL_MEMBER_RETIREMENT_ACK_BYTES);
  if (encoded == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  encoded[0] = (uint8_t)PRODIGY_STATEFUL_MEMBER_RETIREMENT_ACK_VERSION;
  prodigy_write_u64_le(encoded + 1, retirement->sequence);
  memcpy(encoded + 9, retirement->container_uuid.bytes, sizeof(retirement->container_uuid.bytes));

  payload->data = encoded;
  payload->size = PRODIGY_STATEFUL_MEMBER_RETIREMENT_ACK_BYTES;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_build_stateful_member_retired_ack_frame(
    const prodigy_stateful_member_retirement *retirement,
    prodigy_bytes *frame)
{
  prodigy_bytes payload;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (frame == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  frame->data = NULL;
  frame->size = 0;
  memset(&payload, 0, sizeof(payload));

  result = prodigy_build_stateful_member_retired_ack_payload(retirement, &payload);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_build_message_frame(
      PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED,
      payload.data,
      payload.size,
      frame);
  prodigy_bytes_free(&payload);
  return result;
}

prodigy_result prodigy_parse_message_frame(
    const uint8_t *data,
    size_t size,
    prodigy_message_frame *frame)
{
  uint32_t frame_size = 0;
  uint16_t topic = 0;
  uint8_t padding = 0;
  uint8_t header_size = 0;
  size_t payload_size = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (data == NULL || frame == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(frame, 0, sizeof(*frame));
  if (size < 8u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  frame_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  topic = (uint16_t)(data[4] | ((uint16_t)data[5] << 8));
  padding = data[6];
  header_size = data[7];

  if (header_size != 8u || frame_size != size || prodigy_valid_message_frame_size(frame_size) == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  if (prodigy_valid_topic(topic) == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  if ((size_t)padding > (size - 8u))
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  payload_size = size - 8u - (size_t)padding;
  frame->topic = (prodigy_container_topic)topic;
  result = prodigy_copy_bytes(&frame->payload, data + 8u, payload_size);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_message_frame_free(frame);
  }

  return result;
}

prodigy_result prodigy_frame_decoder_feed(
    prodigy_frame_decoder *decoder,
    const uint8_t *data,
    size_t size)
{
  uint8_t *next = NULL;
  size_t required = 0;

  if (decoder == NULL || (data == NULL && size > 0))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (size == 0)
  {
    return PRODIGY_RESULT_OK;
  }

  if (decoder->size > (SIZE_MAX - size))
  {
    return PRODIGY_RESULT_MEMORY;
  }

  /* Reject an oversized or malformed leading frame before buffering its body. */
  if (decoder->size + size >= 8u)
  {
    uint8_t header[8];
    size_t buffered = decoder->size < 8u ? decoder->size : 8u;
    uint32_t frame_size = 0;

    if (buffered > 0)
    {
      memcpy(header, decoder->data, buffered);
    }
    memcpy(header + buffered, data, 8u - buffered);
    frame_size = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
    if (header[7] != 8u || prodigy_valid_message_frame_size(frame_size) == 0)
    {
      return PRODIGY_RESULT_PROTOCOL;
    }
  }

  required = decoder->size + size;
  if (required > decoder->capacity)
  {
    size_t capacity = (decoder->capacity == 0) ? 1024u : decoder->capacity;
    while (capacity < required)
    {
      if (capacity > (SIZE_MAX / 2u))
      {
        return PRODIGY_RESULT_MEMORY;
      }
      capacity *= 2u;
    }

    next = (uint8_t *)realloc(decoder->data, capacity);
    if (next == NULL)
    {
      return PRODIGY_RESULT_MEMORY;
    }

    decoder->data = next;
    decoder->capacity = capacity;
  }

  memcpy(decoder->data + decoder->size, data, size);
  decoder->size += size;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_frame_decoder_next(
    prodigy_frame_decoder *decoder,
    prodigy_message_frame *frame)
{
  uint32_t frame_size = 0;

  if (decoder == NULL || frame == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(frame, 0, sizeof(*frame));
  if (decoder->size < 8u)
  {
    return PRODIGY_RESULT_AGAIN;
  }

  frame_size = (uint32_t)decoder->data[0] | ((uint32_t)decoder->data[1] << 8) | ((uint32_t)decoder->data[2] << 16) | ((uint32_t)decoder->data[3] << 24);
  if (decoder->data[7] != 8u || prodigy_valid_message_frame_size(frame_size) == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }
  if (frame_size > decoder->size)
  {
    return PRODIGY_RESULT_AGAIN;
  }

  if (prodigy_parse_message_frame(decoder->data, frame_size, frame) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  decoder->size -= frame_size;
  if (decoder->size > 0)
  {
    memmove(decoder->data, decoder->data + frame_size, decoder->size);
  }

  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_send_frame(
    prodigy_neuron_hub *hub,
    prodigy_container_topic topic,
    const uint8_t *payload,
    size_t payload_size)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&frame, 0, sizeof(frame));

  if (hub == NULL || hub->fd < 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_build_message_frame(topic, payload, payload_size, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

static prodigy_result prodigy_bytes_copy(prodigy_bytes *output, const uint8_t *data, size_t size)
{
  output->data = NULL;
  output->size = 0;
  if (size == 0u)
  {
    return PRODIGY_RESULT_OK;
  }

  output->data = (uint8_t *)malloc(size);
  if (output->data == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  memcpy(output->data, data, size);
  output->size = size;
  return PRODIGY_RESULT_OK;
}

/* Record a resize the container now runs at: an adopted answer, or an
 * undeclared request the Neuron's own step completed. */
static void prodigy_neuron_hub_apply_resource_delta(prodigy_neuron_hub *hub, const prodigy_resource_delta *delta)
{
  hub->parameters.logical_cores = delta->logical_cores;
  hub->parameters.memory_mb = delta->memory_mb;
  hub->parameters.storage_mb = delta->storage_mb;
  if (delta->cpu_mode == PRODIGY_RESOURCE_DELTA_CPU_MODE_DEDICATED)
  {
    hub->parameters.low_cpu = (int32_t)delta->low_cpu;
    hub->parameters.high_cpu = (int32_t)delta->high_cpu;
  }
}

prodigy_result prodigy_neuron_hub_handle_message_frame(
    prodigy_neuron_hub *hub,
    const prodigy_message_frame *frame,
    prodigy_message_frame *automatic_response)
{
  prodigy_reader reader;
  prodigy_result result = PRODIGY_RESULT_OK;
  const uint8_t *payload = NULL;
  size_t payload_size = 0;

  if (hub == NULL || frame == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  payload = frame->payload.data;
  payload_size = frame->payload.size;
  if (automatic_response != NULL)
  {
    memset(automatic_response, 0, sizeof(*automatic_response));
    automatic_response->topic = PRODIGY_CONTAINER_TOPIC_NONE;
  }

  prodigy_reader_init(&reader, payload, payload_size);

  switch (frame->topic)
  {
    case PRODIGY_CONTAINER_TOPIC_NONE:
      {
        if (payload_size != 0)
        {
          return PRODIGY_RESULT_PROTOCOL;
        }

        if (hub->callbacks.end_of_dynamic_args != NULL)
        {
          hub->callbacks.end_of_dynamic_args(hub->context, hub);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_PING:
      {
        if (payload_size != 0)
        {
          return PRODIGY_RESULT_PROTOCOL;
        }

        if (automatic_response != NULL)
        {
          automatic_response->topic = PRODIGY_CONTAINER_TOPIC_PING;
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_PONG:
    case PRODIGY_CONTAINER_TOPIC_HEALTHY:
    case PRODIGY_CONTAINER_TOPIC_RUNTIME_READY:
      {
        return (payload_size == 0) ? PRODIGY_RESULT_OK : PRODIGY_RESULT_PROTOCOL;
      }
    case PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SEED_AUTHORITY:
    case PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_SOURCE_CUT:
    case PRODIGY_CONTAINER_TOPIC_STATEFUL_STORE_PROOF_RECOVERY:
    case PRODIGY_CONTAINER_TOPIC_STATEFUL_SHARD_GROUPS:
    case PRODIGY_CONTAINER_TOPIC_CONDITIONAL_HANDOFF:
      {
        /* Stateful notices the SDK does not interpret yet. */
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_STOP:
      {
        if (payload_size != 0)
        {
          return PRODIGY_RESULT_PROTOCOL;
        }

        hub->stop_requested = 1;
        if (hub->callbacks.begin_shutdown != NULL)
        {
          hub->callbacks.begin_shutdown(hub->context, hub);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_ADVERTISEMENT_PAIRING:
      {
        prodigy_pairing pairing;
        result = prodigy_decode_pairing_payload(payload, payload_size, &pairing);
        if (result != PRODIGY_RESULT_OK)
        {
          return result;
        }
        if (hub->callbacks.advertisement_pairing != NULL)
        {
          hub->callbacks.advertisement_pairing(hub->context, hub, &pairing);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_SUBSCRIPTION_PAIRING:
      {
        prodigy_pairing pairing;
        result = prodigy_decode_pairing_payload(payload, payload_size, &pairing);
        if (result != PRODIGY_RESULT_OK)
        {
          return result;
        }
        if (hub->callbacks.subscription_pairing != NULL)
        {
          hub->callbacks.subscription_pairing(hub->context, hub, &pairing);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA:
      {
        prodigy_resource_delta request;
        result = prodigy_decode_resource_delta_payload(payload, payload_size, &request);
        if (result != PRODIGY_RESULT_OK)
        {
          return result;
        }
        if (request.phase != PRODIGY_RESOURCE_DELTA_PHASE_REQUEST)
        {
          return PRODIGY_RESULT_OK;
        }
        /* The Neuron re-sends a pending request on every connection. The
         * same delta_id is the same resize: repeat the latest answer. */
        if (hub->pending_resource_delta_valid && request.delta_id == hub->pending_resource_delta.delta_id)
        {
          if (automatic_response != NULL && hub->pending_resource_delta_reply.size != 0u)
          {
            result = prodigy_bytes_copy(
                &automatic_response->payload,
                hub->pending_resource_delta_reply.data,
                hub->pending_resource_delta_reply.size);
            if (result != PRODIGY_RESULT_OK)
            {
              return result;
            }
            automatic_response->topic = PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA;
          }
          return PRODIGY_RESULT_OK;
        }
        hub->pending_resource_delta = request;
        hub->pending_resource_delta_valid = 1;
        prodigy_bytes_free(&hub->pending_resource_delta_reply);
        if (hub->resize_adoption_timeout_seconds == 0u)
        {
          /* Undeclared: the Neuron's own step completed the resize. */
          prodigy_neuron_hub_apply_resource_delta(hub, &request);
        }
        if (hub->callbacks.resource_delta != NULL)
        {
          hub->callbacks.resource_delta(hub->context, hub, &request);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_DATACENTER_UNIQUE_TAG:
      {
        uint8_t tag = 0;
        result = prodigy_read_u8(&reader, &tag);
        if (result != PRODIGY_RESULT_OK)
        {
          return result;
        }
        if (prodigy_reader_remaining(&reader) != 0)
        {
          return PRODIGY_RESULT_PROTOCOL;
        }
        hub->parameters.datacenter_unique_tag = tag;
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_MESSAGE:
      {
        if (hub->callbacks.message_from_prodigy != NULL)
        {
          hub->callbacks.message_from_prodigy(hub->context, hub, payload, payload_size);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_STATISTICS:
      {
        return ((payload_size & 15u) == 0u) ? PRODIGY_RESULT_OK : PRODIGY_RESULT_PROTOCOL;
      }
    case PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH:
      {
        if (hub->callbacks.credentials_refresh != NULL)
        {
          hub->callbacks.credentials_refresh(hub->context, hub, payload, payload_size);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_WORMHOLES_REFRESH:
      {
        if (hub->callbacks.wormholes_refresh != NULL)
        {
          hub->callbacks.wormholes_refresh(hub->context, hub, payload, payload_size);
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED:
      {
        prodigy_stateful_member_retirement retirement;
        memset(&retirement, 0, sizeof(retirement));
        result = prodigy_decode_stateful_member_retirement_payload(payload, payload_size, &retirement);
        if (result != PRODIGY_RESULT_OK)
        {
          return PRODIGY_RESULT_PROTOCOL;
        }
        if (hub->callbacks.stateful_member_retired != NULL &&
            hub->callbacks.stateful_member_retired(hub->context, hub, &retirement) != 0u &&
            automatic_response != NULL)
        {
          result = prodigy_build_stateful_member_retired_ack_payload(&retirement, &automatic_response->payload);
          if (result != PRODIGY_RESULT_OK)
          {
            return result;
          }
          automatic_response->topic = PRODIGY_CONTAINER_TOPIC_STATEFUL_MEMBER_RETIRED;
        }
        return PRODIGY_RESULT_OK;
      }
    case PRODIGY_CONTAINER_TOPIC_SINGLE_HOLDER:
      {
        prodigy_single_holder_notice notice;
        size_t index = 0;

        result = prodigy_decode_single_holder_notice(payload, payload_size, &notice);
        if (result != PRODIGY_RESULT_OK)
        {
          return result;
        }
        index = prodigy_own_service_index(&hub->parameters, notice.role, notice.shard_group);
        if (index < hub->parameters.own_service_count)
        {
          if (hub->single_holder_states == NULL)
          {
            hub->single_holder_states = (prodigy_single_holder_state *)calloc(
                hub->parameters.own_service_count,
                sizeof(*hub->single_holder_states));
            if (hub->single_holder_states == NULL)
            {
              return PRODIGY_RESULT_MEMORY;
            }
          }
          hub->single_holder_states[index].known = 1u;
          hub->single_holder_states[index].generation = notice.generation;
          hub->single_holder_states[index].is_holder = notice.is_holder;
        }
        if (hub->callbacks.single_holder != NULL)
        {
          hub->callbacks.single_holder(
              hub->context,
              hub,
              notice.role,
              notice.shard_group,
              notice.generation,
              notice.is_holder);
        }
        return PRODIGY_RESULT_OK;
      }
    default:
      {
        return PRODIGY_RESULT_PROTOCOL;
      }
  }
}

prodigy_neuron_hub *prodigy_neuron_hub_create(
    const prodigy_neuron_hub_callbacks *callbacks,
    void *context,
    const prodigy_neuron_hub_options *options)
{
  prodigy_neuron_hub *hub = NULL;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (options == NULL || options->abi_version != PRODIGY_NEURON_HUB_ABI_VERSION)
  {
    return NULL;
  }

  hub = (prodigy_neuron_hub *)calloc(1, sizeof(*hub));
  if (hub == NULL)
  {
    return NULL;
  }
  hub->fd = -1;

  hub->context = context;
  hub->preserve_fd = options->preserve_neuron_fd;
  if (callbacks != NULL)
  {
    hub->callbacks = *callbacks;
  }

  result = prodigy_load_container_parameters_from_process(options->argc, options->argv, &hub->parameters);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_neuron_hub_destroy(hub);
    return NULL;
  }

  hub->fd = (options->neuron_fd_override >= 0) ? options->neuron_fd_override : hub->parameters.neuron_fd;
  if (hub->fd < 0)
  {
    prodigy_neuron_hub_destroy(hub);
    return NULL;
  }

  return hub;
}

prodigy_neuron_hub *prodigy_neuron_hub_create_from_process(
    const prodigy_neuron_hub_callbacks *callbacks,
    void *context,
    int argc,
    char **argv)
{
  prodigy_neuron_hub_options options;

  memset(&options, 0, sizeof(options));
  options.abi_version = PRODIGY_NEURON_HUB_ABI_VERSION;
  options.argc = argc;
  options.argv = argv;
  options.neuron_fd_override = -1;
  options.preserve_neuron_fd = 0;
  return prodigy_neuron_hub_create(callbacks, context, &options);
}

void prodigy_neuron_hub_destroy(prodigy_neuron_hub *hub)
{
  if (hub == NULL)
  {
    return;
  }

  if (hub->preserve_fd == 0)
  {
    prodigy_close_fd(hub->fd);
  }
  hub->fd = -1;
  free(hub->single_holder_states);
  hub->single_holder_states = NULL;
  prodigy_bytes_free(&hub->pending_resource_delta_reply);
  prodigy_container_parameters_free(&hub->parameters);
  free(hub);
}

int prodigy_neuron_hub_fd(const prodigy_neuron_hub *hub)
{
  return (hub == NULL) ? -1 : hub->fd;
}

const prodigy_container_parameters *prodigy_neuron_hub_parameters(const prodigy_neuron_hub *hub)
{
  return (hub == NULL) ? NULL : &hub->parameters;
}

prodigy_single_holder_state prodigy_neuron_hub_single_holder_state(
    const prodigy_neuron_hub *hub,
    prodigy_service_role role,
    uint32_t shard_group)
{
  prodigy_single_holder_state state;
  size_t index = 0;

  memset(&state, 0, sizeof(state));
  if (hub == NULL || hub->single_holder_states == NULL)
  {
    return state;
  }
  index = prodigy_own_service_index(&hub->parameters, role, shard_group);
  if (index < hub->parameters.own_service_count)
  {
    state = hub->single_holder_states[index];
  }
  return state;
}

prodigy_result prodigy_neuron_hub_run_once(prodigy_neuron_hub *hub)
{
  uint8_t header[8] = {0};
  uint8_t *frame_bytes = NULL;
  uint32_t frame_size = 0;
  uint8_t padding = 0;
  uint8_t header_size = 0;
  size_t payload_and_padding = 0;
  prodigy_message_frame frame;
  prodigy_message_frame automatic_response;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL || hub->fd < 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  memset(&automatic_response, 0, sizeof(automatic_response));

  result = prodigy_read_exact_fd(hub->fd, header, sizeof(header));
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  frame_size = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
  padding = header[6];
  header_size = header[7];

  if (header_size != 8u || prodigy_valid_message_frame_size(frame_size) == 0)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  payload_and_padding = (size_t)frame_size - 8u;
  if ((size_t)padding > payload_and_padding || padding > 15u)
  {
    return PRODIGY_RESULT_PROTOCOL;
  }

  frame_bytes = (uint8_t *)malloc(frame_size);
  if (frame_bytes == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  memcpy(frame_bytes, header, sizeof(header));

  result = prodigy_read_exact_fd(hub->fd, frame_bytes + 8u, payload_and_padding);
  if (result != PRODIGY_RESULT_OK)
  {
    free(frame_bytes);
    return result;
  }

  result = prodigy_parse_message_frame(frame_bytes, frame_size, &frame);
  free(frame_bytes);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_neuron_hub_handle_message_frame(hub, &frame, &automatic_response);
  prodigy_message_frame_free(&frame);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_message_frame_free(&automatic_response);
    return result;
  }

  if (automatic_response.topic != PRODIGY_CONTAINER_TOPIC_NONE)
  {
    result = prodigy_send_frame(
        hub,
        automatic_response.topic,
        automatic_response.payload.data,
        automatic_response.payload.size);
  }
  prodigy_message_frame_free(&automatic_response);
  return result;
}

prodigy_result prodigy_neuron_hub_run_forever(prodigy_neuron_hub *hub)
{
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  hub->stop_requested = 0;
  while (hub->stop_requested == 0)
  {
    result = prodigy_neuron_hub_run_once(hub);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }

  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_neuron_hub_declare_resize_adoption(
    prodigy_neuron_hub *hub,
    uint16_t timeout_seconds)
{
  if (hub == NULL || timeout_seconds == 0u || timeout_seconds > PRODIGY_RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  hub->resize_adoption_timeout_seconds = timeout_seconds;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_neuron_hub_build_ready_frames(
    const prodigy_neuron_hub *hub,
    prodigy_bytes *frames)
{
  prodigy_resize_adoption_declaration declaration;
  prodigy_bytes ready;
  prodigy_bytes reply;
  uint8_t *combined = NULL;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (frames == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  frames->data = NULL;
  frames->size = 0;
  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&declaration, 0, sizeof(declaration));
  declaration.acknowledges_resize = (hub->resize_adoption_timeout_seconds != 0u) ? 1u : 0u;
  declaration.adoption_timeout_seconds = hub->resize_adoption_timeout_seconds;
  memset(&ready, 0, sizeof(ready));
  memset(&reply, 0, sizeof(reply));
  result = prodigy_build_ready_frame(&declaration, &ready);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  if (hub->pending_resource_delta_valid == 0 || hub->pending_resource_delta_reply.size == 0u)
  {
    *frames = ready;
    return PRODIGY_RESULT_OK;
  }

  result = prodigy_build_message_frame(
      PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA,
      hub->pending_resource_delta_reply.data,
      hub->pending_resource_delta_reply.size,
      &reply);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_bytes_free(&ready);
    return result;
  }

  combined = (uint8_t *)malloc(ready.size + reply.size);
  if (combined == NULL)
  {
    prodigy_bytes_free(&ready);
    prodigy_bytes_free(&reply);
    return PRODIGY_RESULT_MEMORY;
  }

  memcpy(combined, ready.data, ready.size);
  memcpy(combined + ready.size, reply.data, reply.size);
  frames->data = combined;
  frames->size = ready.size + reply.size;
  prodigy_bytes_free(&ready);
  prodigy_bytes_free(&reply);
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_neuron_hub_signal_ready(prodigy_neuron_hub *hub)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  result = prodigy_neuron_hub_build_ready_frames(hub, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

prodigy_result prodigy_neuron_hub_signal_runtime_ready(prodigy_neuron_hub *hub)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  result = prodigy_build_runtime_ready_frame(&frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

prodigy_result prodigy_neuron_hub_publish_statistic(
    prodigy_neuron_hub *hub,
    uint64_t metric_key,
    uint64_t metric_value)
{
  prodigy_metric_pair pair;
  pair.key = metric_key;
  pair.value = metric_value;
  return prodigy_neuron_hub_publish_statistics(hub, &pair, 1);
}

prodigy_result prodigy_neuron_hub_publish_statistics(
    prodigy_neuron_hub *hub,
    const prodigy_metric_pair *metrics,
    size_t metric_count)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  result = prodigy_build_statistics_frame(metrics, metric_count, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

const prodigy_resource_delta *prodigy_neuron_hub_pending_resource_delta(
    const prodigy_neuron_hub *hub)
{
  return (hub == NULL || hub->pending_resource_delta_valid == 0) ? NULL : &hub->pending_resource_delta;
}

static prodigy_result prodigy_neuron_hub_answer_resource_delta(
    prodigy_neuron_hub *hub,
    const prodigy_resource_delta *answer)
{
  prodigy_bytes payload;
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&payload, 0, sizeof(payload));
  memset(&frame, 0, sizeof(frame));
  result = prodigy_encode_resource_delta_payload(answer, &payload);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_RESOURCE_DELTA, payload.data, payload.size, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_bytes_free(&payload);
    return result;
  }

  if (answer->phase == PRODIGY_RESOURCE_DELTA_PHASE_ADOPTED)
  {
    prodigy_neuron_hub_apply_resource_delta(hub, answer);
  }
  prodigy_bytes_free(&hub->pending_resource_delta_reply);
  hub->pending_resource_delta_reply = payload;
  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

/* The answer starts from the pending request, so it echoes its CPU mode, CPU
 * range, is_downscale and grace_seconds and, unless adopted, its targets. */
static prodigy_result prodigy_neuron_hub_begin_resource_delta_answer(
    const prodigy_neuron_hub *hub,
    uint64_t delta_id,
    prodigy_resource_delta_phase phase,
    prodigy_resource_delta *answer)
{
  if (hub == NULL || hub->pending_resource_delta_valid == 0 || delta_id != hub->pending_resource_delta.delta_id)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  *answer = hub->pending_resource_delta;
  answer->phase = phase;
  answer->reason_code = PRODIGY_RESOURCE_DELTA_REASON_UNSPECIFIED;
  answer->reason_length = 0;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_neuron_hub_adopt_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    uint16_t logical_cores,
    uint32_t cpu_millis,
    uint32_t memory_mb,
    uint32_t storage_mb)
{
  prodigy_resource_delta answer;
  prodigy_result result = prodigy_neuron_hub_begin_resource_delta_answer(
      hub,
      delta_id,
      PRODIGY_RESOURCE_DELTA_PHASE_ADOPTED,
      &answer);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  answer.logical_cores = logical_cores;
  answer.cpu_millis = cpu_millis;
  answer.memory_mb = memory_mb;
  answer.storage_mb = storage_mb;
  return prodigy_neuron_hub_answer_resource_delta(hub, &answer);
}

static prodigy_result prodigy_neuron_hub_reasoned_resource_delta_answer(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    prodigy_resource_delta_phase phase,
    const uint8_t *reason,
    size_t reason_length,
    prodigy_resource_delta_reason_code code)
{
  prodigy_resource_delta answer;
  prodigy_result result = PRODIGY_RESULT_OK;

  if ((reason == NULL && reason_length != 0u) || reason_length > PRODIGY_RESOURCE_DELTA_MAX_REASON_BYTES)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_neuron_hub_begin_resource_delta_answer(hub, delta_id, phase, &answer);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  answer.reason_code = code;
  answer.reason_length = (uint16_t)reason_length;
  if (reason_length != 0u)
  {
    memcpy(answer.reason, reason, reason_length);
  }
  return prodigy_neuron_hub_answer_resource_delta(hub, &answer);
}

prodigy_result prodigy_neuron_hub_reject_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    const uint8_t *reason,
    size_t reason_length,
    prodigy_resource_delta_reason_code code)
{
  return prodigy_neuron_hub_reasoned_resource_delta_answer(
      hub,
      delta_id,
      PRODIGY_RESOURCE_DELTA_PHASE_REJECTED,
      reason,
      reason_length,
      code);
}

prodigy_result prodigy_neuron_hub_defer_resource_delta(
    prodigy_neuron_hub *hub,
    uint64_t delta_id,
    const uint8_t *reason,
    size_t reason_length,
    prodigy_resource_delta_reason_code code)
{
  return prodigy_neuron_hub_reasoned_resource_delta_answer(
      hub,
      delta_id,
      PRODIGY_RESOURCE_DELTA_PHASE_DEFERRED,
      reason,
      reason_length,
      code);
}

prodigy_result prodigy_neuron_hub_acknowledge_credentials_refresh(
    prodigy_neuron_hub *hub)
{
  return prodigy_neuron_hub_acknowledge_credentials_refresh_payload(hub, NULL, 0);
}

prodigy_result prodigy_neuron_hub_acknowledge_credentials_refresh_payload(
    prodigy_neuron_hub *hub,
    const uint8_t *payload,
    size_t payload_size)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL || (payload == NULL && payload_size != 0u))
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  result = prodigy_build_credentials_refresh_ack_payload_frame(payload, payload_size, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

prodigy_result prodigy_neuron_hub_acknowledge_stateful_member_retired(
    prodigy_neuron_hub *hub,
    const prodigy_stateful_member_retirement *retirement)
{
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (hub == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(&frame, 0, sizeof(frame));
  result = prodigy_build_stateful_member_retired_ack_frame(retirement, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  result = prodigy_write_all_fd(hub->fd, frame.data, frame.size);
  prodigy_bytes_free(&frame);
  return result;
}

#if defined(__linux__)
static void *prodigy_cpu_range_probe(void *argument)
{
  cpu_set_t *set = (cpu_set_t *)argument;
  cpu_set_t every;
  CPU_ZERO(&every);
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) CPU_SET(cpu, &every);
  /* A shared-CPU container's seccomp policy refuses this; the read below then
   * returns the affinity the thread already has. */
  (void)sched_setaffinity(0, sizeof(every), &every);
  CPU_ZERO(set);
  if (sched_getaffinity(0, sizeof(*set), set) != 0) CPU_ZERO(set);
  return NULL;
}
#endif

prodigy_result prodigy_container_current_cpu_range(int32_t *low_cpu, int32_t *high_cpu)
{
  if (low_cpu == NULL || high_cpu == NULL) return PRODIGY_RESULT_ARGUMENT;
  *low_cpu = -1;
  *high_cpu = -1;
#if defined(__linux__)
  cpu_set_t set;
  CPU_ZERO(&set);
  pthread_t probe;
  int failed = pthread_create(&probe, NULL, prodigy_cpu_range_probe, &set);
  if (failed == 0) failed = pthread_join(probe, NULL);
  if (failed != 0)
  {
    errno = failed;
    return PRODIGY_RESULT_IO;
  }
  int32_t low = -1, high = -1;
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
  {
    if (CPU_ISSET(cpu, &set) == 0) continue;
    if (low < 0) low = cpu;
    else if (cpu != high + 1) return PRODIGY_RESULT_PROTOCOL;
    high = cpu;
  }
  if (low < 0) return PRODIGY_RESULT_PROTOCOL;
  *low_cpu = low;
  *high_cpu = high;
  return PRODIGY_RESULT_OK;
#else
  errno = ENOSYS;
  return PRODIGY_RESULT_IO;
#endif
}

prodigy_result prodigy_pin_this_thread_to_container_cpu_index(uint32_t index, int32_t *pinned_cpu)
{
#if defined(__linux__)
  for (int attempt = 0; attempt < 16; ++attempt)
  {
    int32_t low = -1, high = -1, low_after = -1, high_after = -1;
    prodigy_result result = prodigy_container_current_cpu_range(&low, &high);
    if (result != PRODIGY_RESULT_OK) return result;
    if (index > (uint32_t)(high - low)) return PRODIGY_RESULT_ARGUMENT;
    const int cpu = low + (int)index;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
    {
      /* EINVAL: the core left the container between the read and the pin. */
      if (errno == EINVAL) continue;
      return PRODIGY_RESULT_IO;
    }
    result = prodigy_container_current_cpu_range(&low_after, &high_after);
    if (result != PRODIGY_RESULT_OK) return result;
    if (low_after == low && high_after == high)
    {
      if (pinned_cpu != NULL) *pinned_cpu = cpu;
      return PRODIGY_RESULT_OK;
    }
  }
  return PRODIGY_RESULT_AGAIN;
#else
  (void)index;
  (void)pinned_cpu;
  errno = ENOSYS;
  return PRODIGY_RESULT_IO;
#endif
}
