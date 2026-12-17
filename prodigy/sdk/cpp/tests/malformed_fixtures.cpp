// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// Every shared malformed fixture listed in fixtures/manifest.json must be
// rejected by the decoder it targets.

#include "../neuron_hub.h"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {
std::vector<std::uint8_t> readFixture(const std::string& name)
{
  const std::filesystem::path path = std::filesystem::path(PRODIGY_SDK_FIXTURES_DIR) / name;
  std::ifstream input(path, std::ios::binary);
  if (input.good() == false)
  {
    return {};
  }

  return std::vector<std::uint8_t>(
      std::istreambuf_iterator<char>(input),
      std::istreambuf_iterator<char>());
}

// Change only the header of a valid compact startup. An invalid body would
// also be rejected by a decoder that accepted a retired or native header.
bool compactStartupHeaders()
{
  using namespace ProdigySDK;
  Bytes bytes = readFixture("startup.container_parameters.full.bin");
  ContainerParameters parameters;
  if (bytes.size() < 8 || decodeContainerParameters(bytes, parameters) != Result::ok ||
      parameters.backgroundChildCgroup != 8)
    return false;
  for (const char *magic : {"PRDPAR01", "PRDPAR02", "PRDPAR03", "PRDPBF01", "PRDPBF02", "PRDPBF03", "PRDPBF04"})
  {
    std::memcpy(bytes.data(), magic, 8);
    if (decodeContainerParameters(bytes, parameters) != Result::protocol) return false;
  }
  return true;
}

// The string value of the next `"key": "value"` at or after `cursor`.
bool nextValue(const std::string& text, const std::string& key, std::size_t& cursor, std::string& value)
{
  const std::string pattern = "\"" + key + "\": \"";
  const std::size_t start = text.find(pattern, cursor);
  if (start == std::string::npos)
  {
    return false;
  }

  const std::size_t valueStart = start + pattern.size();
  const std::size_t valueEnd = text.find('"', valueStart);
  if (valueEnd == std::string::npos)
  {
    return false;
  }

  value = text.substr(valueStart, valueEnd - valueStart);
  cursor = valueEnd;
  return true;
}

ProdigySDK::Result decodeWith(const std::string& decoder, const ProdigySDK::Bytes& bytes, bool& known)
{
  known = true;
  if (decoder == "pairingPayload")
  {
    ProdigySDK::Pairing pairing;
    return ProdigySDK::decodePairingPayload(bytes, pairing);
  }
  if (decoder == "containerParameters")
  {
    ProdigySDK::ContainerParameters parameters;
    return ProdigySDK::decodeContainerParameters(bytes, parameters);
  }
  if (decoder == "singleHolderNotice")
  {
    ProdigySDK::SingleHolderNotice notice;
    return ProdigySDK::decodeSingleHolderNotice(bytes, notice);
  }
  if (decoder == "statefulMemberRetiredNotice")
  {
    ProdigySDK::StatefulMemberRetirement retirement;
    return ProdigySDK::decodeStatefulMemberRetirementPayload(bytes, retirement);
  }

  known = false;
  return ProdigySDK::Result::ok;
}
} // namespace

int main()
{
  if (!compactStartupHeaders())
  {
    std::cerr << "FAIL: compact startup header selection\n";
    return 1;
  }
  const std::vector<std::uint8_t> manifestBytes = readFixture("manifest.json");
  const std::string manifest(manifestBytes.begin(), manifestBytes.end());
  std::size_t cursor = manifest.find("\"malformed\"");
  if (cursor == std::string::npos)
  {
    std::cerr << "FAIL: fixture manifest has no malformed list\n";
    return 1;
  }

  int failures = 0;
  int count = 0;
  std::string decoder;
  std::string file;
  while (nextValue(manifest, "decoder", cursor, decoder))
  {
    if (nextValue(manifest, "file", cursor, file) == false)
    {
      std::cerr << "FAIL: malformed fixture has no file\n";
      return 1;
    }

    const ProdigySDK::Bytes bytes = readFixture(file);
    bool known = false;
    const ProdigySDK::Result result = decodeWith(decoder, bytes, known);
    if (bytes.empty() || known == false || result == ProdigySDK::Result::ok)
    {
      std::cerr << "FAIL: " << file << " (" << decoder << ") was not rejected\n";
      failures += 1;
    }
    count += 1;
  }

  if (count == 0)
  {
    std::cerr << "FAIL: fixture manifest lists no malformed fixtures\n";
    return 1;
  }

  if (failures != 0)
  {
    return 1;
  }

  std::cout << "cpp malformed fixtures test passed (" << count << ")\n";
  return 0;
}
