#pragma once

#include <limits.h>
#include <cstring>
#include <limits>

#include <networking/includes.h>
#include <services/bitsery.h>
#include <services/filesystem.h>
#include <networking/message.h>
#include <services/prodigy.h>
#include <prodigy/types.h>
#include <services/memfd.h>

namespace ProdigyWire {
// Startup 03 requires the background child descriptor in both forms.
constexpr static uint8_t containerParametersMagic[8] = {'P', 'R', 'D', 'P', 'A', 'R', '0', '3'};
// The full (Bitsery) startup parameters, for wormholes, whiteholes and
// stateful topology.  Each reader rejects the other's magic.
constexpr static uint8_t fullContainerParametersMagic[8] = {'P', 'R', 'D', 'P', 'B', 'F', '0', '3'};
constexpr static uint8_t credentialBundleMagic[8] = {'P', 'R', 'D', 'B', 'U', 'N', '0', '1'};
constexpr static uint8_t credentialDeltaMagic[8] = {'P', 'R', 'D', 'D', 'E', 'L', '0', '1'};
// The one container credential acknowledgement: TLS identity results, then
// TLS resumption results (either list may be empty).
constexpr static uint8_t credentialApplyAckMagic[8] = {'P', 'R', 'D', 'C', 'A', 'C', '0', '1'};
constexpr static uint32_t maxControlFrameBytes = 256u * 1024u * 1024u;
constexpr static uint32_t maxWireStringBytes = 16u * 1024u * 1024u;
constexpr static uint32_t maxWireCollectionElements = 16u * 1024u;
static_assert(maxWireCollectionElements == prodigyContainerPairingsMax);

// Every Prodigy Message frame, including each one that carries a container
// artifact (Mothership to Brain, Brain to Neuron, hot artifact staging), is
// parsed with maxControlFrameBytes as its ceiling. MessageBase::size is a
// uint32, so the frame code could never exceed 4294967295 bytes either.
static_assert(uint64_t(maxControlFrameBytes) <= uint64_t(std::numeric_limits<decltype(Message::size)>::max()));

// Bytes an artifact frame spends beside the artifact and the encoded plan or
// request it carries: the 8-byte header, an identifier of at most 8 bytes, two
// 4-byte length prefixes with their 4- and 8-byte alignment, and the 16-byte
// tail alignment.
constexpr static uint64_t artifactFrameFixedBytes = 64;

// An artifact travels in one frame: 256 MiB is Prodigy's permanent artifact
// limit, so Mothership refuses one that cannot fit before transferring anything.
static inline bool containerArtifactFitsWire(uint64_t artifactBytes, uint64_t companionBytes, String *failure = nullptr)
{
  const uint64_t envelopeBytes = companionBytes > UINT64_MAX - artifactFrameFixedBytes
                                     ? UINT64_MAX
                                     : artifactFrameFixedBytes + companionBytes;
  if (envelopeBytes <= maxControlFrameBytes && artifactBytes <= uint64_t(maxControlFrameBytes) - envelopeBytes)
  {
    return true;
  }
  if (failure)
  {
    failure->snprintf<"artifact is {itoa} bytes compressed; the Prodigy wire limit is {itoa} bytes (256 MiB) per message, {itoa} of which the deployment message itself needs"_ctv>(
        artifactBytes,
        uint64_t(maxControlFrameBytes),
        envelopeBytes);
  }
  return false;
}

static bool deserializeCredentialDelta(const String& input, CredentialDelta& delta);
static bool deserializeCredentialApplyAck(const String& input, CredentialApplyAck& ack);

class Writer {
public:

  explicit Writer(String& target)
      : out(target)
  {
  }

  void raw(const uint8_t *bytes, uint64_t count)
  {
    if (count == 0 || bytes == nullptr)
    {
      return;
    }

    out.append(bytes, count);
  }

  void header(const uint8_t (&magic)[8])
  {
    raw(magic, sizeof(magic));
  }

  void u8(uint8_t value)
  {
    raw(&value, sizeof(value));
  }

  void boolean(bool value)
  {
    u8(value ? uint8_t(1) : uint8_t(0));
  }

  void u16(uint16_t value)
  {
    uint8_t encoded[2] = {
        uint8_t(value & 0xffu),
        uint8_t((value >> 8) & 0xffu)};
    raw(encoded, sizeof(encoded));
  }

  void u32(uint32_t value)
  {
    uint8_t encoded[4] = {
        uint8_t(value & 0xffu),
        uint8_t((value >> 8) & 0xffu),
        uint8_t((value >> 16) & 0xffu),
        uint8_t((value >> 24) & 0xffu)};
    raw(encoded, sizeof(encoded));
  }

  void i32(int32_t value)
  {
    u32(static_cast<uint32_t>(value));
  }

  void u64(uint64_t value)
  {
    uint8_t encoded[8] = {
        uint8_t(value & 0xffu),
        uint8_t((value >> 8) & 0xffu),
        uint8_t((value >> 16) & 0xffu),
        uint8_t((value >> 24) & 0xffu),
        uint8_t((value >> 32) & 0xffu),
        uint8_t((value >> 40) & 0xffu),
        uint8_t((value >> 48) & 0xffu),
        uint8_t((value >> 56) & 0xffu)};
    raw(encoded, sizeof(encoded));
  }

  void i64(int64_t value)
  {
    u64(static_cast<uint64_t>(value));
  }

  void u128(uint128_t value)
  {
    uint8_t encoded[16] = {};

    for (uint32_t index = 0; index < 16; index += 1)
    {
      encoded[index] = uint8_t(value & uint128_t(0xffu));
      value >>= 8;
    }

    raw(encoded, sizeof(encoded));
  }

  bool sizedBytes(const uint8_t *bytes, uint64_t count)
  {
    if (count > std::numeric_limits<uint32_t>::max())
    {
      return false;
    }

    u32(static_cast<uint32_t>(count));
    raw(bytes, count);
    return true;
  }

  bool string(const String& value)
  {
    return sizedBytes(value.data(), value.size());
  }

private:

  String& out;
};

class Reader {
public:

  explicit Reader(const String& source)
      : cursor(source.data()),
        terminal(source.data() + source.size())
  {
  }

  Reader(const uint8_t *start, uint64_t size)
      : cursor(start),
        terminal(start + size)
  {
  }

  bool done(void) const
  {
    return cursor == terminal;
  }

  uint64_t remaining(void) const
  {
    return uint64_t(terminal - cursor);
  }

  bool header(const uint8_t (&magic)[8])
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, sizeof(magic)) == false)
    {
      return false;
    }

    return (memcmp(bytes, magic, sizeof(magic)) == 0);
  }

  bool raw(const uint8_t *& bytes, uint64_t count)
  {
    if (count > remaining())
    {
      return false;
    }

    bytes = cursor;
    cursor += count;
    return true;
  }

  bool rawTo(uint8_t *output, uint64_t count)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, count) == false)
    {
      return false;
    }

    if (count > 0 && output != nullptr)
    {
      memcpy(output, bytes, count);
    }

    return true;
  }

  bool u8(uint8_t& value)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, 1) == false)
    {
      return false;
    }

    value = bytes[0];
    return true;
  }

  bool boolean(bool& value)
  {
    uint8_t encoded = 0;
    if (u8(encoded) == false)
    {
      return false;
    }

    if (encoded > 1)
    {
      return false;
    }

    value = (encoded == 1);
    return true;
  }

  bool u16(uint16_t& value)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, 2) == false)
    {
      return false;
    }

    value = uint16_t(bytes[0]) |
            (uint16_t(bytes[1]) << 8);
    return true;
  }

  bool u32(uint32_t& value)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, 4) == false)
    {
      return false;
    }

    value = uint32_t(bytes[0]) |
            (uint32_t(bytes[1]) << 8) |
            (uint32_t(bytes[2]) << 16) |
            (uint32_t(bytes[3]) << 24);
    return true;
  }

  bool boundedU32(uint32_t& value, uint32_t maxValue)
  {
    return u32(value) && value <= maxValue;
  }

  bool i32(int32_t& value)
  {
    uint32_t encoded = 0;
    if (u32(encoded) == false)
    {
      return false;
    }

    value = static_cast<int32_t>(encoded);
    return true;
  }

  bool u64(uint64_t& value)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, 8) == false)
    {
      return false;
    }

    value = uint64_t(bytes[0]) |
            (uint64_t(bytes[1]) << 8) |
            (uint64_t(bytes[2]) << 16) |
            (uint64_t(bytes[3]) << 24) |
            (uint64_t(bytes[4]) << 32) |
            (uint64_t(bytes[5]) << 40) |
            (uint64_t(bytes[6]) << 48) |
            (uint64_t(bytes[7]) << 56);
    return true;
  }

  bool i64(int64_t& value)
  {
    uint64_t encoded = 0;
    if (u64(encoded) == false)
    {
      return false;
    }

    value = static_cast<int64_t>(encoded);
    return true;
  }

  bool u128(uint128_t& value)
  {
    const uint8_t *bytes = nullptr;
    if (raw(bytes, 16) == false)
    {
      return false;
    }

    value = 0;
    for (uint32_t index = 0; index < 16; index += 1)
    {
      value |= (uint128_t(bytes[index]) << (index * 8));
    }

    return true;
  }

  bool string(String& value)
  {
    uint32_t size = 0;
    if (boundedU32(size, maxWireStringBytes) == false || remaining() < size)
    {
      return false;
    }

    value.assign(const_cast<uint8_t *>(cursor), size);
    cursor += size;
    return true;
  }

private:

  const uint8_t *cursor = nullptr;
  const uint8_t *terminal = nullptr;
};

static bool appendIPAddress(Writer& writer, const IPAddress& address)
{
  writer.raw(address.v6, sizeof(address.v6));
  writer.boolean(address.is6);
  return true;
}

static bool extractIPAddress(Reader& reader, IPAddress& address)
{
  if (reader.rawTo(address.v6, sizeof(address.v6)) == false)
  {
    return false;
  }

  return reader.boolean(address.is6);
}

static bool appendIPPrefix(Writer& writer, const IPPrefix& prefix)
{
  appendIPAddress(writer, prefix.network);
  writer.u8(prefix.cidr);
  return true;
}

static bool extractIPPrefix(Reader& reader, IPPrefix& prefix)
{
  if (extractIPAddress(reader, prefix.network) == false)
  {
    return false;
  }

  return reader.u8(prefix.cidr);
}

template <typename T, typename AppendOne>
static bool appendBoundedVector(Writer& writer, const Vector<T>& values, AppendOne appendOne)
{
  if (values.size() > maxWireCollectionElements)
  {
    return false;
  }

  writer.u32(static_cast<uint32_t>(values.size()));
  for (const T& value : values)
  {
    if (appendOne(value) == false)
    {
      return false;
    }
  }

  return true;
}

template <typename T, typename ExtractOne>
static bool extractBoundedVector(Reader& reader, Vector<T>& values, ExtractOne extractOne)
{
  uint32_t count = 0;
  if (reader.boundedU32(count, maxWireCollectionElements) == false)
  {
    return false;
  }

  values.clear();
  values.reserve(count);
  for (uint32_t index = 0; index < count; index += 1)
  {
    T value;
    if (extractOne(value) == false)
    {
      return false;
    }

    values.push_back(std::move(value));
  }

  return true;
}

static bool appendStringVector(Writer& writer, const Vector<String>& values)
{
  return appendBoundedVector<String>(writer, values, [&](const String& value) {
    return writer.string(value);
  });
}

static bool extractStringVector(Reader& reader, Vector<String>& values)
{
  return extractBoundedVector<String>(reader, values, [&](String& value) {
    return reader.string(value);
  });
}

static bool appendIPAddressVector(Writer& writer, const Vector<IPAddress>& values)
{
  return appendBoundedVector<IPAddress>(writer, values, [&](const IPAddress& value) {
    return appendIPAddress(writer, value);
  });
}

static bool extractIPAddressVector(Reader& reader, Vector<IPAddress>& values)
{
  return extractBoundedVector<IPAddress>(reader, values, [&](IPAddress& value) {
    return extractIPAddress(reader, value);
  });
}

static bool appendTlsIdentityFields(Writer& writer, const TlsIdentity& identity)
{
  return writer.string(identity.name) &&
         (writer.u64(identity.generation), true) &&
         (writer.i64(identity.notBeforeMs), true) &&
         (writer.i64(identity.notAfterMs), true) &&
         writer.string(identity.certPem) &&
         writer.string(identity.keyPem) &&
         writer.string(identity.chainPem) &&
         appendStringVector(writer, identity.dnsSans) &&
         appendIPAddressVector(writer, identity.ipSans) &&
         appendStringVector(writer, identity.tags);
}

static bool extractTlsIdentityFields(Reader& reader, TlsIdentity& identity)
{
  return reader.string(identity.name) &&
         reader.u64(identity.generation) &&
         reader.i64(identity.notBeforeMs) &&
         reader.i64(identity.notAfterMs) &&
         reader.string(identity.certPem) &&
         reader.string(identity.keyPem) &&
         reader.string(identity.chainPem) &&
         extractStringVector(reader, identity.dnsSans) &&
         extractIPAddressVector(reader, identity.ipSans) &&
         extractStringVector(reader, identity.tags);
}

static bool appendApiCredentialFields(Writer& writer, const ApiCredential& credential)
{
  if (writer.string(credential.name) == false ||
      writer.string(credential.provider) == false)
  {
    return false;
  }

  writer.u64(credential.generation);
  writer.i64(credential.expiresAtMs);
  writer.i64(credential.activeFromMs);
  writer.i64(credential.sunsetAtMs);
  if (writer.string(credential.material) == false)
  {
    return false;
  }

  if (credential.metadata.size() > std::numeric_limits<uint32_t>::max())
  {
    return false;
  }

  writer.u32(static_cast<uint32_t>(credential.metadata.size()));
  for (const auto& [key, value] : credential.metadata)
  {
    if (writer.string(key) == false || writer.string(value) == false)
    {
      return false;
    }
  }

  return true;
}

static bool extractApiCredentialFields(Reader& reader, ApiCredential& credential)
{
  if (reader.string(credential.name) == false ||
      reader.string(credential.provider) == false ||
      reader.u64(credential.generation) == false ||
      reader.i64(credential.expiresAtMs) == false ||
      reader.i64(credential.activeFromMs) == false ||
      reader.i64(credential.sunsetAtMs) == false ||
      reader.string(credential.material) == false)
  {
    return false;
  }

  uint32_t metadataCount = 0;
  if (reader.boundedU32(metadataCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  credential.metadata.clear();
  for (uint32_t index = 0; index < metadataCount; index += 1)
  {
    String key;
    String value;
    if (reader.string(key) == false || reader.string(value) == false)
    {
      return false;
    }

    credential.metadata.insert_or_assign(std::move(key), std::move(value));
  }

  return true;
}

static bool tlsResumptionKeyRoleWireValueValid(uint8_t value)
{
  return value <= uint8_t(TlsResumptionKeyRole::acceptOnly);
}

static bool appendTlsResumptionKeyEpochFields(Writer& writer, const TlsResumptionKeyEpoch& epoch)
{
  if (tlsResumptionKeyRoleWireValueValid(uint8_t(epoch.role)) == false)
  {
    return false;
  }

  writer.u64(epoch.generation);
  writer.u8(uint8_t(epoch.role));
  writer.raw(epoch.keyID, sizeof(epoch.keyID));
  writer.raw(epoch.masterSecret, sizeof(epoch.masterSecret));
  writer.i64(epoch.issueUntilMs);
  writer.i64(epoch.acceptUntilMs);
  return true;
}

static bool extractTlsResumptionKeyEpochFields(Reader& reader, TlsResumptionKeyEpoch& epoch)
{
  uint8_t role = 0;
  if (reader.u64(epoch.generation) == false ||
      reader.u8(role) == false ||
      tlsResumptionKeyRoleWireValueValid(role) == false ||
      reader.rawTo(epoch.keyID, sizeof(epoch.keyID)) == false ||
      reader.rawTo(epoch.masterSecret, sizeof(epoch.masterSecret)) == false ||
      reader.i64(epoch.issueUntilMs) == false ||
      reader.i64(epoch.acceptUntilMs) == false)
  {
    return false;
  }

  epoch.role = TlsResumptionKeyRole(role);
  return true;
}

static bool appendTlsResumptionSnapshotFields(Writer& writer, const TlsResumptionSnapshot& snapshot)
{
  writer.u64(snapshot.generation);
  if (writer.string(snapshot.wormholeName) == false)
  {
    return false;
  }

  if (appendBoundedVector<TlsResumptionKeyEpoch>(
          writer,
          snapshot.keyRing,
          [&](const TlsResumptionKeyEpoch& epoch) {
            return appendTlsResumptionKeyEpochFields(writer, epoch);
          }) == false)
  {
    return false;
  }

  return true;
}

static bool extractTlsResumptionSnapshotFields(Reader& reader, TlsResumptionSnapshot& snapshot)
{
  if (reader.u64(snapshot.generation) == false ||
      reader.string(snapshot.wormholeName) == false)
  {
    return false;
  }

  return extractBoundedVector<TlsResumptionKeyEpoch>(
      reader,
      snapshot.keyRing,
      [&](TlsResumptionKeyEpoch& epoch) {
        return extractTlsResumptionKeyEpochFields(reader, epoch);
      });
}

static bool appendTlsResumptionSnapshots(Writer& writer, const Vector<TlsResumptionSnapshot>& snapshots)
{
  return appendBoundedVector<TlsResumptionSnapshot>(
      writer,
      snapshots,
      [&](const TlsResumptionSnapshot& snapshot) {
        return appendTlsResumptionSnapshotFields(writer, snapshot);
      });
}

static bool extractTlsResumptionSnapshots(Reader& reader, Vector<TlsResumptionSnapshot>& snapshots)
{
  return extractBoundedVector<TlsResumptionSnapshot>(
      reader,
      snapshots,
      [&](TlsResumptionSnapshot& snapshot) {
        return extractTlsResumptionSnapshotFields(reader, snapshot);
      });
}

static bool appendTlsResumptionApplyResults(Writer& writer, const Vector<TlsResumptionApplyResult>& results)
{
  return appendBoundedVector<TlsResumptionApplyResult>(writer, results, [&](const TlsResumptionApplyResult& result) {
    if (writer.string(result.wormholeName) == false)
    {
      return false;
    }

    writer.u64(result.generation);
    writer.boolean(result.success);
    if (writer.string(result.failureReason) == false)
    {
      return false;
    }

    return true;
  });
}

static bool extractTlsResumptionApplyResults(Reader& reader, Vector<TlsResumptionApplyResult>& results)
{
  return extractBoundedVector<TlsResumptionApplyResult>(reader, results, [&](TlsResumptionApplyResult& result) {
    if (reader.string(result.wormholeName) == false ||
        reader.u64(result.generation) == false ||
        reader.boolean(result.success) == false ||
        reader.string(result.failureReason) == false)
    {
      return false;
    }

    return true;
  });
}

static bool appendTlsIdentityApplyResults(Writer& writer, const Vector<TlsIdentityApplyResult>& results)
{
  return appendBoundedVector<TlsIdentityApplyResult>(writer, results, [&](const TlsIdentityApplyResult& result) {
    if (writer.string(result.identityName) == false)
    {
      return false;
    }
    writer.u64(result.generation);
    writer.boolean(result.success);
    return writer.string(result.failureReason);
  });
}

static bool extractTlsIdentityApplyResults(Reader& reader, Vector<TlsIdentityApplyResult>& results)
{
  return extractBoundedVector<TlsIdentityApplyResult>(reader, results, [&](TlsIdentityApplyResult& result) {
    return reader.string(result.identityName) &&
           reader.u64(result.generation) &&
           reader.boolean(result.success) &&
           reader.string(result.failureReason);
  });
}

static bool appendCredentialBundleFields(Writer& writer, const CredentialBundle& bundle)
{
  if (bundle.tlsIdentities.size() > std::numeric_limits<uint32_t>::max() ||
      bundle.apiCredentials.size() > std::numeric_limits<uint32_t>::max() ||
      bundle.tlsResumptionSnapshots.size() > std::numeric_limits<uint32_t>::max())
  {
    return false;
  }

  writer.u32(static_cast<uint32_t>(bundle.tlsIdentities.size()));
  for (const TlsIdentity& identity : bundle.tlsIdentities)
  {
    if (appendTlsIdentityFields(writer, identity) == false)
    {
      return false;
    }
  }

  writer.u32(static_cast<uint32_t>(bundle.apiCredentials.size()));
  for (const ApiCredential& credential : bundle.apiCredentials)
  {
    if (appendApiCredentialFields(writer, credential) == false)
    {
      return false;
    }
  }

  writer.u64(bundle.bundleGeneration);
  return appendTlsResumptionSnapshots(writer, bundle.tlsResumptionSnapshots);
}

static bool extractCredentialBundleBaseFields(Reader& reader, CredentialBundle& bundle)
{
  uint32_t tlsCount = 0;
  if (reader.boundedU32(tlsCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  bundle.tlsIdentities.clear();
  bundle.tlsIdentities.reserve(tlsCount);
  for (uint32_t index = 0; index < tlsCount; index += 1)
  {
    TlsIdentity identity;
    if (extractTlsIdentityFields(reader, identity) == false)
    {
      return false;
    }

    bundle.tlsIdentities.push_back(std::move(identity));
  }

  uint32_t apiCount = 0;
  if (reader.boundedU32(apiCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  bundle.apiCredentials.clear();
  bundle.apiCredentials.reserve(apiCount);
  for (uint32_t index = 0; index < apiCount; index += 1)
  {
    ApiCredential credential;
    if (extractApiCredentialFields(reader, credential) == false)
    {
      return false;
    }

    bundle.apiCredentials.push_back(std::move(credential));
  }

  bundle.tlsResumptionSnapshots.clear();
  return reader.u64(bundle.bundleGeneration);
}

static bool extractCredentialBundleFields(Reader& reader, CredentialBundle& bundle)
{
  return extractCredentialBundleBaseFields(reader, bundle) &&
         extractTlsResumptionSnapshots(reader, bundle.tlsResumptionSnapshots);
}

static bool appendCredentialDeltaFields(Writer& writer, const CredentialDelta& delta)
{
  writer.u64(delta.bundleGeneration);

  if (delta.updatedTls.size() > std::numeric_limits<uint32_t>::max() ||
      delta.updatedApi.size() > std::numeric_limits<uint32_t>::max() ||
      delta.updatedResumptionSnapshots.size() > std::numeric_limits<uint32_t>::max())
  {
    return false;
  }

  writer.u32(static_cast<uint32_t>(delta.updatedTls.size()));
  for (const TlsIdentity& identity : delta.updatedTls)
  {
    if (appendTlsIdentityFields(writer, identity) == false)
    {
      return false;
    }
  }

  if (appendStringVector(writer, delta.removedTlsNames) == false)
  {
    return false;
  }

  writer.u32(static_cast<uint32_t>(delta.updatedApi.size()));
  for (const ApiCredential& credential : delta.updatedApi)
  {
    if (appendApiCredentialFields(writer, credential) == false)
    {
      return false;
    }
  }

  return appendStringVector(writer, delta.removedApiNames) &&
         writer.string(delta.reason) &&
         appendTlsResumptionSnapshots(writer, delta.updatedResumptionSnapshots) &&
         appendStringVector(writer, delta.removedResumptionWormholeNames);
}

static bool extractCredentialDeltaBaseFields(Reader& reader, CredentialDelta& delta)
{
  if (reader.u64(delta.bundleGeneration) == false)
  {
    return false;
  }

  uint32_t updatedTlsCount = 0;
  if (reader.boundedU32(updatedTlsCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  delta.updatedTls.clear();
  delta.updatedTls.reserve(updatedTlsCount);
  for (uint32_t index = 0; index < updatedTlsCount; index += 1)
  {
    TlsIdentity identity;
    if (extractTlsIdentityFields(reader, identity) == false)
    {
      return false;
    }

    delta.updatedTls.push_back(std::move(identity));
  }

  if (extractStringVector(reader, delta.removedTlsNames) == false)
  {
    return false;
  }

  uint32_t updatedApiCount = 0;
  if (reader.boundedU32(updatedApiCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  delta.updatedApi.clear();
  delta.updatedApi.reserve(updatedApiCount);
  for (uint32_t index = 0; index < updatedApiCount; index += 1)
  {
    ApiCredential credential;
    if (extractApiCredentialFields(reader, credential) == false)
    {
      return false;
    }

    delta.updatedApi.push_back(std::move(credential));
  }

  delta.updatedResumptionSnapshots.clear();
  delta.removedResumptionWormholeNames.clear();
  return extractStringVector(reader, delta.removedApiNames) &&
         reader.string(delta.reason);
}

static bool extractCredentialDeltaFields(Reader& reader, CredentialDelta& delta)
{
  return extractCredentialDeltaBaseFields(reader, delta) &&
         extractTlsResumptionSnapshots(reader, delta.updatedResumptionSnapshots) &&
         extractStringVector(reader, delta.removedResumptionWormholeNames);
}

static bool appendCredentialApplyAckFields(Writer& writer, const CredentialApplyAck& ack)
{
  return appendTlsIdentityApplyResults(writer, ack.tlsResults) &&
         appendTlsResumptionApplyResults(writer, ack.resumptionResults);
}

static bool extractCredentialApplyAckFields(Reader& reader, CredentialApplyAck& ack)
{
  return extractTlsIdentityApplyResults(reader, ack.tlsResults) &&
         extractTlsResumptionApplyResults(reader, ack.resumptionResults);
}

template <typename TopicType>
static bool constructPackedFrame(StringDescendent auto& output, TopicType topic, const String& payload)
{
  if (payload.size() > std::numeric_limits<uint32_t>::max())
  {
    return false;
  }

  uint32_t headerOffset = Message::appendHeader(output, topic);
  if (payload.size() > 0)
  {
    Message::append<Alignment::one>(output, payload.data(), static_cast<uint32_t>(payload.size()));
  }

  uint8_t *paddingStart = output.pTail();
  Message::finish(output, headerOffset);

  if (output.pTail() > paddingStart)
  {
    std::memset(paddingStart, 0, size_t(output.pTail() - paddingStart));
  }

  return true;
}

// One resize operation on ContainerTopic::resourceDelta, both directions.
// The Neuron sends phase request with the target; the container answers with
// the same deltaID and adopted (what it now uses; it may answer more than
// once as adoption progresses), rejected, or deferred (grant fine, adoption
// pending). The Brain assigns deltaID with the resize, so it survives Neuron
// restarts and master takeover.
enum class ResourceDeltaPhase : uint8_t { request = 0, adopted = 1, rejected = 2, deferred = 3 };
enum class ResourceDeltaCPUMode : uint8_t { dedicated = 0, shared = 1 };
// Why a store rejected or deferred: unspecified; relaunchRequired (only a
// relaunch at the new size can do this); belowAllocated (the target is below
// what the store has allocated).
enum class ResourceDeltaReasonCode : uint8_t { unspecified = 0, relaunchRequired = 1, belowAllocated = 2 };

struct ResourceDelta {
  static constexpr uint8_t version = 2;
  static constexpr uint16_t maxReasonBytes = 256;

  ResourceDeltaPhase phase = ResourceDeltaPhase::request;
  uint64_t deltaID = 0;
  ResourceDeltaCPUMode cpuMode = ResourceDeltaCPUMode::dedicated;
  // Dedicated: whole cores. Shared: the core hint only; cpuMillis is the grant.
  uint16_t nLogicalCores = 0;
  uint32_t cpuMillis = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;
  // Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
  uint16_t lowCPU = 0;
  uint16_t highCPU = 0;
  bool isDownscale = false;
  uint32_t graceSeconds = 0;
  // Rejected and deferred only; unspecified otherwise.
  ResourceDeltaReasonCode reasonCode = ResourceDeltaReasonCode::unspecified;
  String reason = {};

  bool operator==(const ResourceDelta& other) const
  {
    return phase == other.phase && deltaID == other.deltaID && cpuMode == other.cpuMode &&
           nLogicalCores == other.nLogicalCores && cpuMillis == other.cpuMillis && memoryMB == other.memoryMB &&
           storageMB == other.storageMB && lowCPU == other.lowCPU && highCPU == other.highCPU &&
           isDownscale == other.isDownscale && graceSeconds == other.graceSeconds && reasonCode == other.reasonCode &&
           reason.equals(other.reason);
  }
};

static bool serializeResourceDelta(String& output, const ResourceDelta& delta)
{
  const bool reasoned = delta.phase == ResourceDeltaPhase::rejected || delta.phase == ResourceDeltaPhase::deferred;
  if (uint8_t(delta.phase) > uint8_t(ResourceDeltaPhase::deferred) || uint8_t(delta.cpuMode) > uint8_t(ResourceDeltaCPUMode::shared) ||
      delta.deltaID == 0 || delta.reason.size() > ResourceDelta::maxReasonBytes || (!reasoned && delta.reason.size()) ||
      uint8_t(delta.reasonCode) > uint8_t(ResourceDeltaReasonCode::belowAllocated) ||
      (!reasoned && delta.reasonCode != ResourceDeltaReasonCode::unspecified) ||
      (delta.cpuMode == ResourceDeltaCPUMode::shared ? (delta.lowCPU | delta.highCPU) != 0 : delta.lowCPU > delta.highCPU))
  {
    return false;
  }
  output.clear();
  Writer writer(output);
  writer.u8(ResourceDelta::version);
  writer.u8(uint8_t(delta.phase));
  writer.u64(delta.deltaID);
  writer.u8(uint8_t(delta.cpuMode));
  writer.u16(delta.nLogicalCores);
  writer.u32(delta.cpuMillis);
  writer.u32(delta.memoryMB);
  writer.u32(delta.storageMB);
  writer.u16(delta.lowCPU);
  writer.u16(delta.highCPU);
  writer.boolean(delta.isDownscale);
  writer.u32(delta.graceSeconds);
  writer.u8(uint8_t(delta.reasonCode));
  writer.u16(uint16_t(delta.reason.size()));
  writer.raw(delta.reason.data(), delta.reason.size());
  return true;
}

static bool deserializeResourceDelta(const uint8_t *input, uint64_t inputSize, ResourceDelta& delta)
{
  Reader reader(input, inputSize);
  uint8_t version = 0, phase = 0, cpuMode = 0, reasonCode = 0;
  uint16_t reasonBytes = 0;
  const uint8_t *reason = nullptr;
  if (!reader.u8(version) || version != ResourceDelta::version || !reader.u8(phase) ||
      phase > uint8_t(ResourceDeltaPhase::deferred) || !reader.u64(delta.deltaID) || delta.deltaID == 0 ||
      !reader.u8(cpuMode) || cpuMode > uint8_t(ResourceDeltaCPUMode::shared) || !reader.u16(delta.nLogicalCores) ||
      !reader.u32(delta.cpuMillis) || !reader.u32(delta.memoryMB) || !reader.u32(delta.storageMB) ||
      !reader.u16(delta.lowCPU) || !reader.u16(delta.highCPU) ||
      !reader.boolean(delta.isDownscale) || !reader.u32(delta.graceSeconds) || !reader.u8(reasonCode) ||
      reasonCode > uint8_t(ResourceDeltaReasonCode::belowAllocated) || !reader.u16(reasonBytes) ||
      reasonBytes > ResourceDelta::maxReasonBytes || !reader.raw(reason, reasonBytes) || !reader.done())
  {
    return false;
  }
  delta.phase = ResourceDeltaPhase(phase);
  delta.cpuMode = ResourceDeltaCPUMode(cpuMode);
  delta.reasonCode = ResourceDeltaReasonCode(reasonCode);
  const bool reasoned = delta.phase == ResourceDeltaPhase::rejected || delta.phase == ResourceDeltaPhase::deferred;
  if ((!reasoned && (reasonBytes || reasonCode)) ||
      (delta.cpuMode == ResourceDeltaCPUMode::shared ? (delta.lowCPU | delta.highCPU) != 0 : delta.lowCPU > delta.highCPU))
    return false;
  delta.reason.assign(const_cast<uint8_t *>(reason), reasonBytes);
  return true;
}

// Payload of every container ready frame (ContainerTopic::healthy): whether
// the container acknowledges resizes and, when it does, its adoption timeout.
// One format per frame: an empty ready frame is refused. With
// acknowledgesResize 0 the timeout is ignored and reads as the default.
struct ResizeAdoptionDeclaration {
  static constexpr uint8_t version = 1;
  static constexpr uint16_t defaultTimeoutSeconds = 30;
  static constexpr uint16_t maxTimeoutSeconds = 600;

  bool acknowledgesResize = false;
  uint16_t adoptionTimeoutSeconds = defaultTimeoutSeconds;
};

static bool serializeResizeAdoptionDeclaration(String& output, const ResizeAdoptionDeclaration& declaration)
{
  if (declaration.acknowledgesResize &&
      (declaration.adoptionTimeoutSeconds == 0 || declaration.adoptionTimeoutSeconds > ResizeAdoptionDeclaration::maxTimeoutSeconds))
  {
    return false;
  }
  output.clear();
  Writer writer(output);
  writer.u8(ResizeAdoptionDeclaration::version);
  writer.boolean(declaration.acknowledgesResize);
  writer.u16(declaration.acknowledgesResize ? declaration.adoptionTimeoutSeconds : ResizeAdoptionDeclaration::defaultTimeoutSeconds);
  return true;
}

static bool deserializeResizeAdoptionDeclaration(const uint8_t *input, uint64_t inputSize, ResizeAdoptionDeclaration& declaration)
{
  declaration = {};
  Reader reader(input, inputSize);
  uint8_t version = 0;
  uint16_t timeoutSeconds = 0;
  if (!reader.u8(version) || version != ResizeAdoptionDeclaration::version ||
      !reader.boolean(declaration.acknowledgesResize) || !reader.u16(timeoutSeconds) || !reader.done())
  {
    declaration = {};
    return false;
  }
  if (!declaration.acknowledgesResize) return true;
  if (timeoutSeconds == 0 || timeoutSeconds > ResizeAdoptionDeclaration::maxTimeoutSeconds)
  {
    declaration = {};
    return false;
  }
  declaration.adoptionTimeoutSeconds = timeoutSeconds;
  return true;
}

// Both directions of NeuronTopic::containerLaunched use the same fixed
// arguments. Zero denotes an absent operation ID and is never sent as a tail.
struct ContainerLaunched {
  uint128_t containerUUID = 0;
  uint64_t operationID = 0;
};

// Brain to Neuron, NeuronTopic::advertisementPairing and ::subscriptionPairing
// (after the containerUUID): one payload type, the topic supplies the
// direction.  It carries Prodigy's internal service number for the Neuron's
// plan and network policy, plus the peer identity the container is told.
//   secret u128, address u128, service u64, port u16 (the advertiser's port),
//   peerShardGroup u32, nameLength u8 (0-96), peerApplicationName,
//   activate u8, replayRuntime u8
// A withdrawal may leave the name empty; Neuron then names the peer from the
// pairing it holds.  replayRuntime re-notifies a live container even when its
// plan already holds the pairing, and never reaches the container.
// The service slot is the role a container is told.
static_assert(MeshStatefulRole::clients == uint8_t(ProdigySDK::ServiceRole::clients) &&
              MeshStatefulRole::siblings == uint8_t(ProdigySDK::ServiceRole::siblings) &&
              MeshStatefulRole::cousins == uint8_t(ProdigySDK::ServiceRole::cousins) &&
              MeshStatefulRole::seeding == uint8_t(ProdigySDK::ServiceRole::seeding) &&
              MeshStatefulRole::sharding == uint8_t(ProdigySDK::ServiceRole::sharding));

class NeuronPairingControl {
public:

  uint128_t secret = 0;
  uint128_t address = 0;
  uint64_t service = 0;
  uint16_t port = 0;
  uint32_t peerShardGroup = ProdigySDK::NoShardGroup;
  String peerApplicationName;
  bool activate = false;
  bool replayRuntime = false;
};

static bool serializeNeuronPairingControlPayload(String& output, const NeuronPairingControl& control)
{
  output.clear();
  if (control.peerApplicationName.size() > ProdigySDK::MaxApplicationNameBytes ||
      (control.peerApplicationName.size() > 0 &&
       !ProdigySDK::applicationNameValid(control.peerApplicationName.data(), control.peerApplicationName.size())))
  {
    return false;
  }
  Writer writer(output);
  writer.u128(control.secret);
  writer.u128(control.address);
  writer.u64(control.service);
  writer.u16(control.port);
  writer.u32(control.peerShardGroup);
  writer.u8(uint8_t(control.peerApplicationName.size()));
  writer.raw(control.peerApplicationName.data(), control.peerApplicationName.size());
  writer.boolean(control.activate);
  writer.boolean(control.replayRuntime);
  return true;
}

static bool deserializeNeuronPairingControlPayload(const uint8_t *input, uint64_t inputSize, NeuronPairingControl& control)
{
  Reader reader(input, inputSize);
  NeuronPairingControl decoded = {};
  uint8_t nameLength = 0;
  const uint8_t *name = nullptr;
  if (reader.u128(decoded.secret) == false ||
      reader.u128(decoded.address) == false ||
      reader.u64(decoded.service) == false ||
      reader.u16(decoded.port) == false ||
      reader.u32(decoded.peerShardGroup) == false ||
      reader.u8(nameLength) == false ||
      nameLength > ProdigySDK::MaxApplicationNameBytes ||
      reader.raw(name, nameLength) == false ||
      (nameLength > 0 && !ProdigySDK::applicationNameValid(name, nameLength)) ||
      reader.boolean(decoded.activate) == false ||
      reader.boolean(decoded.replayRuntime) == false ||
      reader.done() == false)
  {
    return false;
  }
  decoded.peerApplicationName.assign(name, nameLength);
  control = std::move(decoded);
  return true;
}

// What a container is told for one pairing.  Returns false when the pairing
// is never delivered: its service is not one of the five roles (for example
// topologyBridge), or the peer is unnamed.
static bool containerPairingFrameFor(uint64_t service, uint32_t peerShardGroup, uint16_t port, uint128_t secret,
                                     uint128_t address, const String& peerApplicationName, bool activate,
                                     ProdigyPairingFrame& frame)
{
  frame = {};
  frame.activate = activate;
  frame.role = prodigyPairingServiceRole(service);
  frame.serviceShardGroup = prodigyPairingServiceShardGroup(service);
  frame.peerShardGroup = peerShardGroup;
  frame.port = port;
  frame.secret = secret;
  frame.address = address;
  frame.pairingToken = service;
  return frame.role != 0 && frame.setPeerApplicationName(peerApplicationName.data(), peerApplicationName.size());
}

static bool containerPairingFrameFor(const SubscriptionPairing& pairing, bool activate, ProdigyPairingFrame& frame)
{
  return containerPairingFrameFor(pairing.service, pairing.peerShardGroup, pairing.port, pairing.secret, pairing.address,
                                  pairing.peerApplicationName, activate, frame);
}

static bool containerPairingFrameFor(const AdvertisementPairing& pairing, uint16_t advertisedPort, bool activate,
                                     ProdigyPairingFrame& frame)
{
  return containerPairingFrameFor(pairing.service, pairing.peerShardGroup, advertisedPort, pairing.secret, pairing.address,
                                  pairing.peerApplicationName, activate, frame);
}

static bool deserializeContainerPairingPayload(const uint8_t *input, uint64_t inputSize, ProdigyPairingFrame& frame)
{
  return prodigyDecodePairingFrame(input, inputSize, frame);
}

static bool deserializeCredentialDeltaFramePayload(const uint8_t *input, uint64_t inputSize, CredentialDelta& delta)
{
  String payload;
  payload.setInvariant(const_cast<uint8_t *>(input), inputSize);
  return deserializeCredentialDelta(payload, delta);
}

static bool deserializeCredentialApplyAckFramePayload(const uint8_t *input, uint64_t inputSize, CredentialApplyAck& ack)
{
  String payload;
  payload.setInvariant(const_cast<uint8_t *>(input), inputSize);
  return deserializeCredentialApplyAck(payload, ack);
}

static bool serializeCredentialBundle(String& output, const CredentialBundle& bundle)
{
  output.clear();
  Writer writer(output);
  writer.header(credentialBundleMagic);
  return appendCredentialBundleFields(writer, bundle);
}

static bool deserializeCredentialBundle(const String& input, CredentialBundle& bundle)
{
  Reader reader(input);
  CredentialBundle decoded;
  if (reader.header(credentialBundleMagic) == false ||
      extractCredentialBundleFields(reader, decoded) == false ||
      reader.done() == false)
  {
    return false;
  }

  bundle = std::move(decoded);
  return true;
}

static bool serializeCredentialDelta(String& output, const CredentialDelta& delta)
{
  output.clear();
  Writer writer(output);
  writer.header(credentialDeltaMagic);
  return appendCredentialDeltaFields(writer, delta);
}

static bool deserializeCredentialDelta(const String& input, CredentialDelta& delta)
{
  Reader reader(input);
  CredentialDelta decoded;
  if (reader.header(credentialDeltaMagic) == false ||
      extractCredentialDeltaFields(reader, decoded) == false ||
      reader.done() == false)
  {
    return false;
  }

  delta = std::move(decoded);
  return true;
}

static bool serializeCredentialApplyAck(String& output, const CredentialApplyAck& ack)
{
  output.clear();
  Writer writer(output);
  writer.header(credentialApplyAckMagic);
  return appendCredentialApplyAckFields(writer, ack);
}

static bool deserializeCredentialApplyAck(const String& input, CredentialApplyAck& ack)
{
  Reader reader(input);
  CredentialApplyAck decoded;
  if (reader.header(credentialApplyAckMagic) == false ||
      extractCredentialApplyAckFields(reader, decoded) == false ||
      reader.done() == false)
  {
    return false;
  }

  ack = std::move(decoded);
  return true;
}

static void appendStartupPairing(Writer& writer, const ProdigyPairingFrame& pairing)
{
  uint8_t tail[prodigyPairingFrameMaxBytes] = {};
  writer.raw(tail, prodigyEncodePairingTail(pairing, tail));
}

static bool extractStartupPairings(Reader& reader, Vector<ProdigyPairingFrame>& pairings)
{
  uint32_t count = 0;
  if (reader.boundedU32(count, maxWireCollectionElements) == false ||
      uint64_t(count) * prodigyStartupPairingFixedBytes > reader.remaining())
  {
    return false;
  }
  pairings.clear();
  pairings.reserve(count);
  for (uint32_t index = 0; index < count; index += 1)
  {
    const uint8_t *bytes = nullptr;
    if (reader.raw(bytes, 0) == false) return false;
    ProdigyPairingFrame pairing = {};
    uint64_t consumed = 0;
    if (prodigyDecodePairingTail(bytes, reader.remaining(), pairing, consumed, false) == false ||
        reader.raw(bytes, consumed) == false)
    {
      return false;
    }
    pairing.activate = true;
    pairings.push_back(pairing);
  }
  return true;
}

// PRDPAR03, field by field as the SDK contract (WIRE.md) lists it.
static bool serializeContainerParameters(String& output, const ContainerParameters& parameters)
{
  output.clear();
  if (parameters.statefulTopology.hasConditionalSlotExtension() ||
      parameters.ownServices.size() > maxWireCollectionElements ||
      parameters.subscriptionPairings.size() > maxWireCollectionElements ||
      parameters.advertisementPairings.size() > maxWireCollectionElements ||
      parameters.flags.size() > std::numeric_limits<uint32_t>::max() ||
      !prodigyContainerChildCgroupsValid(parameters) ||
      prodigyContainerParametersIdentityValid(parameters) == false)
  {
    return false;
  }

  Writer writer(output);
  writer.header(containerParametersMagic);
  writer.u128(parameters.uuid);
  writer.u32(parameters.memoryMB);
  writer.u32(parameters.storageMB);
  writer.u16(parameters.nLogicalCores);
  writer.u8(uint8_t(parameters.isolatedChildCgroups.size()));
  for (int32_t fd : parameters.isolatedChildCgroups)
  {
    writer.i32(fd);
  }
  writer.i32(parameters.backgroundChildCgroup);
  writer.i32(parameters.neuronFD);
  writer.i32(parameters.lowCPU);
  writer.i32(parameters.highCPU);

  writer.u8(uint8_t(parameters.applicationName.size()));
  writer.raw(parameters.applicationName.data(), parameters.applicationName.size());
  writer.u8(parameters.ownRoles);
  writer.u32(parameters.shardGroup);
  writer.u32(parameters.shardGroups);

  writer.u32(static_cast<uint32_t>(parameters.ownServices.size()));
  for (const ContainerOwnService& service : parameters.ownServices)
  {
    writer.u8(service.role);
    writer.u32(service.shardGroup);
    writer.u16(service.port);
  }

  writer.u32(static_cast<uint32_t>(parameters.subscriptionPairings.size()));
  for (const ProdigyPairingFrame& pairing : parameters.subscriptionPairings)
  {
    appendStartupPairing(writer, pairing);
  }

  writer.u32(static_cast<uint32_t>(parameters.advertisementPairings.size()));
  for (const ProdigyPairingFrame& pairing : parameters.advertisementPairings)
  {
    appendStartupPairing(writer, pairing);
  }

  appendIPPrefix(writer, parameters.private6);
  writer.boolean(parameters.justCrashed);
  writer.u8(parameters.datacenterUniqueTag);

  writer.u32(static_cast<uint32_t>(parameters.flags.size()));
  for (uint64_t flag : parameters.flags)
  {
    writer.u64(flag);
  }

  writer.boolean(parameters.hasCredentialBundle);
  if (parameters.hasCredentialBundle)
  {
    if (appendCredentialBundleFields(writer, parameters.credentialBundle) == false)
    {
      output.clear();
      return false;
    }
  }
  writer.u64(parameters.deploymentID);
  writer.u32(parameters.taskAttemptNumber);

  return true;
}

static bool deserializeContainerParameters(const String& input, ContainerParameters& parameters)
{
  Reader reader(input);
  ContainerParameters decoded;

  if (reader.header(containerParametersMagic) == false ||
      reader.u128(decoded.uuid) == false ||
      reader.u32(decoded.memoryMB) == false ||
      reader.u32(decoded.storageMB) == false ||
      reader.u16(decoded.nLogicalCores) == false ||
      [&]() {
        uint8_t count = 0;
        if (reader.u8(count) == false || count > 64)
        {
          return false;
        }
        decoded.isolatedChildCgroups.reserve(count);
        for (uint8_t index = 0; index < count; index += 1)
        {
          int32_t fd = -1;
          if (reader.i32(fd) == false || fd < 3)
          {
            return false;
          }
          decoded.isolatedChildCgroups.push_back(fd);
        }
        return true;
      }() == false ||
      reader.i32(decoded.backgroundChildCgroup) == false ||
      prodigyBackgroundChildCgroupValid(decoded.backgroundChildCgroup) == false ||
      reader.i32(decoded.neuronFD) == false ||
      reader.i32(decoded.lowCPU) == false ||
      reader.i32(decoded.highCPU) == false)
  {
    return false;
  }

  uint8_t nameLength = 0;
  const uint8_t *name = nullptr;
  if (reader.u8(nameLength) == false || reader.raw(name, nameLength) == false)
  {
    return false;
  }
  decoded.applicationName.assign(name, nameLength);

  uint32_t ownServiceCount = 0;
  if (reader.u8(decoded.ownRoles) == false ||
      reader.u32(decoded.shardGroup) == false ||
      reader.u32(decoded.shardGroups) == false ||
      reader.boundedU32(ownServiceCount, maxWireCollectionElements) == false ||
      uint64_t(ownServiceCount) * 7 > reader.remaining())
  {
    return false;
  }
  decoded.ownServices.reserve(ownServiceCount);
  for (uint32_t index = 0; index < ownServiceCount; index += 1)
  {
    ContainerOwnService service = {};
    if (reader.u8(service.role) == false || reader.u32(service.shardGroup) == false || reader.u16(service.port) == false)
    {
      return false;
    }
    decoded.ownServices.push_back(service);
  }

  if (extractStartupPairings(reader, decoded.subscriptionPairings) == false ||
      extractStartupPairings(reader, decoded.advertisementPairings) == false ||
      extractIPPrefix(reader, decoded.private6) == false ||
      reader.boolean(decoded.justCrashed) == false ||
      reader.u8(decoded.datacenterUniqueTag) == false)
  {
    return false;
  }

  uint32_t flagCount = 0;
  if (reader.boundedU32(flagCount, maxWireCollectionElements) == false)
  {
    return false;
  }

  decoded.flags.clear();
  decoded.flags.reserve(flagCount);
  for (uint32_t index = 0; index < flagCount; index += 1)
  {
    uint64_t flag = 0;
    if (reader.u64(flag) == false)
    {
      return false;
    }

    decoded.flags.push_back(flag);
  }

  if (reader.boolean(decoded.hasCredentialBundle) == false)
  {
    return false;
  }

  if (decoded.hasCredentialBundle)
  {
    if (extractCredentialBundleFields(reader, decoded.credentialBundle) == false)
    {
      return false;
    }
  }
  else
  {
    decoded.credentialBundle = CredentialBundle();
  }

  // A further tail (signature "PRDTRU01") was the retired global
  // single-writer membership. A payload carrying it must never launch.
  if (reader.u64(decoded.deploymentID) == false || reader.u32(decoded.taskAttemptNumber) == false ||
      reader.done() == false || prodigyContainerParametersIdentityValid(decoded) == false)
  {
    return false;
  }

  parameters = std::move(decoded);
  return true;
}

static bool containerParametersUsesWireHeader(const String& input)
{
  return input.size() >= sizeof(containerParametersMagic) &&
         std::memcmp(input.data(), containerParametersMagic, sizeof(containerParametersMagic)) == 0;
}

static bool containerParametersUsesFullHeader(const String& input)
{
  return input.size() >= sizeof(fullContainerParametersMagic) &&
         std::memcmp(input.data(), fullContainerParametersMagic, sizeof(fullContainerParametersMagic)) == 0;
}

static bool startupConditionalSlotValid(const ContainerParameters& parameters)
{
  const StatefulTopology& topology = parameters.statefulTopology;
  return !topology.hasConditionalSlotExtension() ||
      (topology.conditionalSlotValid() && parameters.shardGroup < parameters.shardGroups &&
       topology.shardGroup == parameters.shardGroup);
}

// PRDPBF03 then the Bitsery ContainerParameters.
static bool serializeFullContainerParameters(String& output, const ContainerParameters& parameters)
{
  output.clear();
  if (!startupConditionalSlotValid(parameters) ||
      parameters.ownServices.size() > prodigyContainerPairingsMax ||
      parameters.subscriptionPairings.size() > prodigyContainerPairingsMax ||
      parameters.advertisementPairings.size() > prodigyContainerPairingsMax ||
      !prodigyContainerChildCgroupsValid(parameters) ||
      prodigyContainerParametersIdentityValid(parameters) == false)
  {
    return false;
  }
  String body = {};
  BitseryEngine::serialize(body, const_cast<ContainerParameters&>(parameters));
  Writer writer(output);
  writer.header(fullContainerParametersMagic);
  writer.raw(body.data(), body.size());
  return true;
}

static bool deserializeFullContainerParameters(const String& input, ContainerParameters& parameters)
{
  if (containerParametersUsesFullHeader(input) == false)
  {
    return false;
  }
  String body = {};
  body.setInvariant(const_cast<uint8_t *>(input.data()) + sizeof(fullContainerParametersMagic),
                    input.size() - sizeof(fullContainerParametersMagic));
  ContainerParameters decoded = {};
  if (BitseryEngine::deserializeSafe(body, decoded) == false)
  {
    return false;
  }
  for (ProdigyPairingFrame& pairing : decoded.subscriptionPairings) pairing.activate = true;
  for (ProdigyPairingFrame& pairing : decoded.advertisementPairings) pairing.activate = true;
  if (!startupConditionalSlotValid(decoded) || prodigyContainerParametersIdentityValid(decoded) == false)
  {
    return false;
  }
  parameters = std::move(decoded);
  return true;
}

static bool deserializeStartupContainerParameters(const String& input, ContainerParameters& parameters)
{
  if (containerParametersUsesWireHeader(input))
  {
    return deserializeContainerParameters(input, parameters);
  }

  return deserializeFullContainerParameters(input, parameters);
}

static bool readContainerParametersFromProcessArgs(int argc, char *argv[], ContainerParameters& parameters)
{
  const char *fdEnv = getenv("PRODIGY_PARAMS_FD");
  if (fdEnv && *fdEnv)
  {
    int fd = atoi(fdEnv);
    String buffer;
    if (fd >= 0 && Memfd::readAll(fd, buffer))
    {
      return deserializeStartupContainerParameters(buffer, parameters);
    }
  }
  else if (argc > 1 && argv[1])
  {
    String serializedParameters;
    serializedParameters.setInvariant(argv[1]);
    return deserializeStartupContainerParameters(serializedParameters, parameters);
  }

  return false;
}

// Fixed little-endian layouts shared by Neuron and every SDK:
// notice: version(1)=2 sequence(8) containerUUID(16) address(16) shardGroup(4)
//         replacementContainerUUID(16) replacementAddress(16)
// ack:    version(1)=1 sequence(8) containerUUID(16)
static void appendStatefulMemberRetirementNotice(Writer& writer, const ProdigyStatefulMemberRetirementNotice& notice)
{
  writer.u8(notice.version);
  writer.u64(notice.sequence);
  writer.u128(notice.containerUUID);
  writer.u128(notice.address);
  writer.u32(notice.shardGroup);
  writer.u128(notice.replacementContainerUUID);
  writer.u128(notice.replacementAddress);
}

static bool extractStatefulMemberRetirementNotice(Reader& reader, ProdigyStatefulMemberRetirementNotice& notice)
{
  return reader.u8(notice.version) && reader.u64(notice.sequence) && reader.u128(notice.containerUUID) &&
         reader.u128(notice.address) && reader.u32(notice.shardGroup) && reader.u128(notice.replacementContainerUUID) &&
         reader.u128(notice.replacementAddress);
}

static bool serializeStatefulMemberRetirementNoticePayload(String& output, const ProdigyStatefulMemberRetirementNotice& notice)
{
  output.clear();
  if (!prodigyStatefulMemberRetirementNoticeValid(notice)) return false;
  Writer writer(output);
  appendStatefulMemberRetirementNotice(writer, notice);
  return output.size() == prodigyStatefulMemberRetirementNoticeBytes;
}

static bool deserializeStatefulMemberRetirementNoticePayload(const uint8_t *input, uint64_t inputSize,
                                                             ProdigyStatefulMemberRetirementNotice& notice)
{
  Reader reader(input, inputSize);
  return inputSize == prodigyStatefulMemberRetirementNoticeBytes && extractStatefulMemberRetirementNotice(reader, notice) &&
         reader.done() && prodigyStatefulMemberRetirementNoticeValid(notice);
}

// Brain to Neuron: applicationID(2) deploymentID(8), then the notice exactly
// as the container receives it.
static bool serializeStatefulMemberRetirementControlPayload(String& output, const ProdigyStatefulMemberRetirementControl& control)
{
  output.clear();
  if (!prodigyStatefulMemberRetirementControlValid(control)) return false;
  Writer writer(output);
  writer.u16(control.applicationID);
  writer.u64(control.deploymentID);
  appendStatefulMemberRetirementNotice(writer, control.notice);
  return output.size() == prodigyStatefulMemberRetirementControlBytes;
}

static bool deserializeStatefulMemberRetirementControlPayload(const uint8_t *input, uint64_t inputSize,
                                                              ProdigyStatefulMemberRetirementControl& control)
{
  Reader reader(input, inputSize);
  return inputSize == prodigyStatefulMemberRetirementControlBytes && reader.u16(control.applicationID) &&
         reader.u64(control.deploymentID) && extractStatefulMemberRetirementNotice(reader, control.notice) &&
         reader.done() && prodigyStatefulMemberRetirementControlValid(control);
}

// container -> Neuron: version(1) phase(1) value(8) total(8) reasonLength(2) reason
// Neuron -> Brain:     containerUUID(16) <the container's payload> lastAdvanceMs(8)
static bool serializeRecoveryProgressPayload(String& output, const ProdigyRecoveryProgress& progress)
{
  output.clear();
  if (!prodigyRecoveryProgressValid(progress)) return false;
  Writer writer(output);
  writer.u8(progress.version);
  writer.u8(uint8_t(progress.phase));
  writer.u64(progress.value);
  writer.u64(progress.total);
  writer.u16(uint16_t(progress.reason.size()));
  writer.raw(progress.reason.data(), progress.reason.size());
  return true;
}

static bool readRecoveryProgress(Reader& reader, ProdigyRecoveryProgress& progress)
{
  uint8_t phase = 0;
  uint16_t reasonLength = 0;
  const uint8_t *reason = nullptr;
  if (!reader.u8(progress.version) || !reader.u8(phase) || !reader.u64(progress.value) || !reader.u64(progress.total) ||
      !reader.u16(reasonLength) || reasonLength > prodigyRecoveryProgressReasonMaxBytes || !reader.raw(reason, reasonLength))
    return false;
  progress.phase = RecoveryPhase(phase);
  progress.reason.clear();
  if (reasonLength) progress.reason.assign(const_cast<uint8_t *>(reason), reasonLength);
  return prodigyRecoveryProgressValid(progress);
}

static bool deserializeRecoveryProgressPayload(const uint8_t *input, uint64_t inputSize, ProdigyRecoveryProgress& progress)
{
  Reader reader(input, inputSize);
  return readRecoveryProgress(reader, progress) && reader.done();
}

static bool serializeRecoveryProgressRelayPayload(String& output, uint128_t containerUUID,
                                                  const ProdigyRecoveryProgress& progress, int64_t lastAdvanceMs)
{
  String frame = {};
  if (containerUUID == 0 || !serializeRecoveryProgressPayload(frame, progress)) return false;
  output.clear();
  Writer writer(output);
  writer.u128(containerUUID);
  writer.raw(frame.data(), frame.size());
  writer.i64(lastAdvanceMs);
  return true;
}

static bool deserializeRecoveryProgressRelayPayload(const uint8_t *input, uint64_t inputSize, uint128_t& containerUUID,
                                                    ProdigyRecoveryProgress& progress, int64_t& lastAdvanceMs)
{
  Reader reader(input, inputSize);
  return reader.u128(containerUUID) && containerUUID != 0 && readRecoveryProgress(reader, progress) &&
      reader.i64(lastAdvanceMs) && lastAdvanceMs >= 0 && reader.done();
}

static bool serializeStatefulMemberRetirementAckPayload(String& output, const ProdigyStatefulMemberRetirementAck& ack)
{
  output.clear();
  if (!prodigyStatefulMemberRetirementAckValid(ack)) return false;
  Writer writer(output);
  writer.u8(ack.version);
  writer.u64(ack.sequence);
  writer.u128(ack.containerUUID);
  return output.size() == prodigyStatefulMemberRetirementAckBytes;
}

static bool deserializeStatefulMemberRetirementAckPayload(const uint8_t *input, uint64_t inputSize,
                                                          ProdigyStatefulMemberRetirementAck& ack)
{
  Reader reader(input, inputSize);
  return inputSize == prodigyStatefulMemberRetirementAckBytes &&
         reader.u8(ack.version) && reader.u64(ack.sequence) && reader.u128(ack.containerUUID) &&
         reader.done() && prodigyStatefulMemberRetirementAckValid(ack);
}
} // namespace ProdigyWire
