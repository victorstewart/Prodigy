#pragma once

// Mothership -> master Brain management endpoint protocol.
//
// The record layer and its Noise handshake are prodigy/transport.aegis.h
// (Noise_NNpsk0 with fresh X25519 ephemerals, then AEGIS-128L records with
// per-direction keys and sequence nonces). This header adds no cipher: it
// only binds the pinned identities into that handshake.
//
// At createCluster Mothership pins three secrets per cluster: its own X25519
// static key, the cluster's X25519 static key and a 32-byte PSK. Each side
// holds its own static private key and the peer's static public key. The
// Noise PSK is HKDF-SHA256 over the static-static X25519 secret and the
// pinned PSK, so a peer completes the handshake only if it holds the pinned
// PSK and the private half of the pinned static key it claims (mutual
// authentication). The ephemerals give forward secrecy; the AEGIS sequence
// numbers and fresh per-connection keys reject replayed records, and the
// client's timestamp, bound into the handshake transcript, rejects a stale
// first message before any key work.
//
// Wire format, client (Mothership) first:
//   hello   = "PMME" | version(1)=1 | flags(1)=0 | reserved(2)=0 |
//             timestampMs(8 BE) | Noise message 1 (48)              = 64 bytes
//   reply   = Noise message 2 (48)
//   then each side sends one AEGIS confirmation record and afterwards only
//   AEGIS application/close records carrying the ordinary Mothership
//   control-socket byte stream.
// A non-master Brain relays a connection opaquely to the master Brain's
// listener and prefixes it with "PMMR". The master accepts that prefix only
// from a registered Brain peer address and never relays a relayed stream.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <prodigy/transport.aegis.h>

static constexpr uint8_t prodigyManagementHelloMagic[4] = {'P', 'M', 'M', 'E'};
static constexpr uint8_t prodigyManagementRelayMagic[4] = {'P', 'M', 'M', 'R'};
static constexpr uint8_t prodigyManagementProtocolVersion = 1;
static constexpr uint32_t prodigyManagementHelloBytes = 16 + PRODIGY_NOISE_HANDSHAKE_BYTES;
static constexpr uint32_t prodigyManagementReplyBytes = PRODIGY_NOISE_HANDSHAKE_BYTES;
static constexpr uint32_t prodigyManagementConfirmationBytes =
    ProdigyAegisSession::headerBytes + ProdigyAegisSession::tagBytes;
// A first message older or newer than this is stale. Clocks of Mothership
// and the cluster only need to agree to within this window.
static constexpr int64_t prodigyManagementHelloFreshnessMs = 60'000;
// An accepted connection that has not authenticated in this time is closed.
static constexpr int64_t prodigyManagementHandshakeTimeoutMs = 5'000;

struct ProdigyManagementStaticKey {
  std::array<uint8_t, 32> privateKey = {};
  std::array<uint8_t, 32> publicKey = {};

  void clear(void)
  {
    OPENSSL_cleanse(privateKey.data(), privateKey.size());
    publicKey.fill(0);
  }
};

static inline bool prodigyManagementNonZero(const uint8_t *bytes, uint32_t size)
{
  uint8_t bits = 0;
  for (uint32_t i = 0; i < size; ++i) bits |= bytes[i];
  return bits != 0;
}

static inline bool prodigyManagementPublicFromPrivate(const uint8_t privateKey[32], uint8_t publicKey[32])
{
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, privateKey, 32);
  size_t bytes = 32;
  const bool ok = key != nullptr && EVP_PKEY_get_raw_public_key(key, publicKey, &bytes) > 0 && bytes == 32;
  if (key != nullptr) EVP_PKEY_free(key);
  return ok && prodigyManagementNonZero(publicKey, 32);
}

static inline bool prodigyManagementGenerateStaticKey(ProdigyManagementStaticKey& key)
{
  key.clear();
  if (RAND_priv_bytes(key.privateKey.data(), int(key.privateKey.size())) != 1 ||
      !prodigyManagementPublicFromPrivate(key.privateKey.data(), key.publicKey.data()))
  {
    key.clear();
    return false;
  }
  return true;
}

static inline bool prodigyManagementGeneratePSK(std::array<uint8_t, 32>& psk)
{
  if (RAND_priv_bytes(psk.data(), int(psk.size())) == 1 && prodigyManagementNonZero(psk.data(), 32)) return true;
  OPENSSL_cleanse(psk.data(), psk.size());
  return false;
}

// One side's pinned view of a cluster's management channel.
struct ProdigyManagementBinding {
  uint128_t clusterUUID = 0;
  std::array<uint8_t, 32> localPrivateKey = {};
  std::array<uint8_t, 32> peerPublicKey = {};
  std::array<uint8_t, 32> psk = {};

  bool configured(void) const
  {
    return clusterUUID != 0 && prodigyManagementNonZero(localPrivateKey.data(), 32) &&
           prodigyManagementNonZero(peerPublicKey.data(), 32) && prodigyManagementNonZero(psk.data(), 32);
  }

  void clear(void)
  {
    clusterUUID = 0;
    OPENSSL_cleanse(localPrivateKey.data(), localPrivateKey.size());
    peerPublicKey.fill(0);
    OPENSSL_cleanse(psk.data(), psk.size());
  }
};

static inline void prodigyManagementPut64(uint8_t *out, uint64_t value)
{
  for (unsigned i = 0; i < 8; ++i) out[i] = uint8_t(value >> (56 - 8 * i));
}

static inline uint64_t prodigyManagementGet64(const uint8_t *in)
{
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value = (value << 8) | in[i];
  return value;
}

// X25519 agreement between a local static private key and a pinned peer
// static public key. Only the holder of either private half can compute it.
static inline bool prodigyManagementStaticAgreement(const uint8_t localPrivateKey[32], const uint8_t peerPublicKey[32],
                                                    std::array<uint8_t, 32>& shared)
{
  shared.fill(0);
  EVP_PKEY *local = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, localPrivateKey, 32);
  EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peerPublicKey, 32);
  EVP_PKEY_CTX *ctx = local != nullptr ? EVP_PKEY_CTX_new(local, nullptr) : nullptr;
  size_t bytes = shared.size();
  const bool ok = local != nullptr && peer != nullptr && ctx != nullptr && EVP_PKEY_derive_init(ctx) > 0 &&
                  EVP_PKEY_derive_set_peer(ctx, peer) > 0 && EVP_PKEY_derive(ctx, shared.data(), &bytes) > 0 &&
                  bytes == shared.size() && prodigyManagementNonZero(shared.data(), 32);
  if (ctx != nullptr) EVP_PKEY_CTX_free(ctx);
  if (peer != nullptr) EVP_PKEY_free(peer);
  if (local != nullptr) EVP_PKEY_free(local);
  if (!ok) OPENSSL_cleanse(shared.data(), shared.size());
  return ok;
}

// Derive the Noise PSK and canonical context from the static agreement, the
// pinned PSK and the public identities. The context orders the keys
// Mothership-then-cluster on both sides. The public keys alone never
// authenticate: without the static agreement a claimed key derives another
// PSK and the Noise read fails.
static inline bool prodigyManagementDeriveFromAgreement(uint128_t clusterUUID, const std::array<uint8_t, 32>& shared,
    const uint8_t psk[32], const uint8_t mothershipPublic[32], const uint8_t clusterPublic[32], uint64_t timestampMs,
    std::array<uint8_t, 32>& noisePSK, String& context)
{
  noisePSK.fill(0);
  context.clear();
  uint8_t cluster[16] = {};
  for (unsigned i = 0; i < 16; ++i) cluster[i] = uint8_t(clusterUUID >> (120 - 8 * i));
  uint8_t timestamp[8] = {};
  prodigyManagementPut64(timestamp, timestampMs);

  constexpr uint8_t salt[] = "prodigy/mothership-management/psk-v1";
  std::array<uint8_t, 64> ikm = {};
  std::memcpy(ikm.data(), shared.data(), 32);
  std::memcpy(ikm.data() + 32, psk, 32);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  size_t bytes = noisePSK.size();
  bool ok = ctx != nullptr && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
            EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) > 0 &&
            EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm.data(), int(ikm.size())) > 0 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx, cluster, sizeof(cluster)) > 0 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx, mothershipPublic, 32) > 0 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx, clusterPublic, 32) > 0 &&
            EVP_PKEY_derive(ctx, noisePSK.data(), &bytes) > 0 && bytes == noisePSK.size();
  if (ctx != nullptr) EVP_PKEY_CTX_free(ctx);
  OPENSSL_cleanse(ikm.data(), ikm.size());

  if (ok)
  {
    constexpr uint8_t label[] = "prodigy/mothership-management/v1";
    ok = context.reserve(sizeof(label) + 16 + 64 + 8);
    if (ok)
    {
      context.append(label, sizeof(label));
      context.append(cluster, sizeof(cluster));
      context.append(mothershipPublic, 32);
      context.append(clusterPublic, 32);
      context.append(timestamp, sizeof(timestamp));
    }
  }
  if (!ok)
  {
    OPENSSL_cleanse(noisePSK.data(), noisePSK.size());
    context.clear();
  }
  return ok;
}

// Derive the Noise PSK and canonical context for one connection from one
// side's pinned binding. `initiator` is true for Mothership.
static inline bool prodigyManagementDerive(const ProdigyManagementBinding& binding, bool initiator, uint64_t timestampMs,
                                           std::array<uint8_t, 32>& noisePSK, String& context)
{
  noisePSK.fill(0);
  context.clear();
  if (!binding.configured()) return false;
  std::array<uint8_t, 32> localPublic = {};
  std::array<uint8_t, 32> shared = {};
  if (!prodigyManagementPublicFromPrivate(binding.localPrivateKey.data(), localPublic.data()) ||
      !prodigyManagementStaticAgreement(binding.localPrivateKey.data(), binding.peerPublicKey.data(), shared)) return false;
  const uint8_t *mothershipPublic = initiator ? localPublic.data() : binding.peerPublicKey.data();
  const uint8_t *clusterPublic = initiator ? binding.peerPublicKey.data() : localPublic.data();
  const bool ok = prodigyManagementDeriveFromAgreement(binding.clusterUUID, shared, binding.psk.data(), mothershipPublic,
                                                       clusterPublic, timestampMs, noisePSK, context);
  OPENSSL_cleanse(shared.data(), shared.size());
  return ok;
}

enum class ProdigyManagementReject : uint8_t {
  none = 0,
  malformed,
  stale,
  authentication,
  internal
};

static inline const char *prodigyManagementRejectName(ProdigyManagementReject reject)
{
  switch (reject)
  {
    case ProdigyManagementReject::none: return "none";
    case ProdigyManagementReject::malformed: return "malformed";
    case ProdigyManagementReject::stale: return "stale";
    case ProdigyManagementReject::authentication: return "authentication";
    case ProdigyManagementReject::internal: return "internal";
  }
  return "unknown";
}

// Mothership: start a session from derived material and produce the hello.
static inline bool prodigyManagementClientHelloFromDerived(ProdigyAegisSession& session, const std::array<uint8_t, 32>& noisePSK,
    const String& context, uint64_t timestampMs, std::array<uint8_t, prodigyManagementHelloBytes>& hello)
{
  hello.fill(0);
  std::array<uint8_t, PRODIGY_NOISE_HANDSHAKE_BYTES> first = {};
  if (!session.begin(noisePSK.data(), context, true) || !session.writeHandshake(first)) return false;
  std::memcpy(hello.data(), prodigyManagementHelloMagic, 4);
  hello[4] = prodigyManagementProtocolVersion;
  prodigyManagementPut64(hello.data() + 8, timestampMs);
  std::memcpy(hello.data() + 16, first.data(), first.size());
  return true;
}

// Mothership: start a session and produce the 64-byte hello.
static inline bool prodigyManagementClientHello(ProdigyAegisSession& session, const ProdigyManagementBinding& binding,
                                                uint64_t nowMs, std::array<uint8_t, prodigyManagementHelloBytes>& hello)
{
  hello.fill(0);
  std::array<uint8_t, 32> noisePSK = {};
  String context = {};
  const bool ok = prodigyManagementDerive(binding, true, nowMs, noisePSK, context) &&
                  prodigyManagementClientHelloFromDerived(session, noisePSK, context, nowMs, hello);
  OPENSSL_cleanse(noisePSK.data(), noisePSK.size());
  return ok;
}

// Mothership: consume the cluster's Noise reply and produce the client
// confirmation record.
static inline bool prodigyManagementClientFinish(ProdigyAegisSession& session, const uint8_t *reply, uint32_t size,
                                                 String& confirmation)
{
  confirmation.clear();
  return size == prodigyManagementReplyBytes && session.readHandshake(reply, size) && session.handshakeComplete() &&
         session.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, confirmation);
}

// Cluster: validate a hello and produce the Noise reply. Rejects a malformed
// or stale hello before any key work, and a hello made without the pinned
// PSK or the pinned Mothership static key during the Noise read.
static inline ProdigyManagementReject prodigyManagementServerAccept(ProdigyAegisSession& session,
    const ProdigyManagementBinding& binding, const uint8_t *hello, uint32_t size, uint64_t nowMs,
    std::array<uint8_t, prodigyManagementReplyBytes>& reply)
{
  reply.fill(0);
  if (hello == nullptr || size != prodigyManagementHelloBytes || std::memcmp(hello, prodigyManagementHelloMagic, 4) != 0 ||
      hello[4] != prodigyManagementProtocolVersion || hello[5] != 0 || hello[6] != 0 || hello[7] != 0)
    return ProdigyManagementReject::malformed;
  const uint64_t timestampMs = prodigyManagementGet64(hello + 8);
  const uint64_t delta = timestampMs > nowMs ? timestampMs - nowMs : nowMs - timestampMs;
  if (delta > uint64_t(prodigyManagementHelloFreshnessMs)) return ProdigyManagementReject::stale;
  std::array<uint8_t, 32> noisePSK = {};
  String context = {};
  bool ok = prodigyManagementDerive(binding, false, timestampMs, noisePSK, context) &&
            session.begin(noisePSK.data(), context, false);
  OPENSSL_cleanse(noisePSK.data(), noisePSK.size());
  if (!ok) return ProdigyManagementReject::internal;
  if (!session.readHandshake(hello + 16, PRODIGY_NOISE_HANDSHAKE_BYTES)) return ProdigyManagementReject::authentication;
  if (!session.writeHandshake(reply) || !session.handshakeComplete()) return ProdigyManagementReject::internal;
  return ProdigyManagementReject::none;
}

// Either side: verify the peer's confirmation record. The cluster calls this
// with the client confirmation and then sends its own; Mothership verifies
// the cluster confirmation last. Only then is the session authenticated.
static inline bool prodigyManagementVerifyConfirmation(ProdigyAegisSession& session, const uint8_t *record, uint32_t size)
{
  ProdigyAegisSession::Record kind = ProdigyAegisSession::Record::close;
  String plaintext = {};
  return size == prodigyManagementConfirmationBytes && session.decrypt(record, size, kind, plaintext) &&
         kind == ProdigyAegisSession::Record::confirmation && plaintext.empty();
}

// A token bucket that bounds how many handshakes a listener starts.
class ProdigyManagementHandshakeLimiter {
public:
  uint32_t burst = 32;
  uint32_t perSecond = 16;

  bool admit(int64_t nowMs)
  {
    if (lastMs == 0) { tokensMilli = int64_t(burst) * 1000; lastMs = nowMs; }
    if (nowMs > lastMs)
    {
      tokensMilli = std::min<int64_t>(int64_t(burst) * 1000, tokensMilli + (nowMs - lastMs) * int64_t(perSecond));
      lastMs = nowMs;
    }
    if (tokensMilli < 1000) return false;
    tokensMilli -= 1000;
    return true;
  }

private:
  int64_t tokensMilli = 0;
  int64_t lastMs = 0;
};
