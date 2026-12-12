#pragma once

#include <prodigy/budget.notification.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>

// One resident owner per explicitly provisioned app topic and APNs environment.
// Serialize access and refresh outside the placement path. The provisioning
// owner must supply a fresh nonzero generation for each replacement so that
// the HTTP pool never reuses a connection across signing configurations.
class ProdigyBudgetNotificationAuthorization final
{
  using Clock = std::chrono::steady_clock;
  using Seconds = std::chrono::seconds;
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key {nullptr, EVP_PKEY_free};
  String topic;
  BudgetNotificationEnvironment environment;
  uint64_t identity;
  std::string header;
  std::string issuer;
  std::string bearer;
  Seconds issued {};
  Clock::time_point prepared {};

  static Seconds utc()
  {
    return std::chrono::duration_cast<Seconds>(std::chrono::system_clock::now().time_since_epoch());
  }

public:
  static bool validID(std::string_view value)
  {
    if (value.size() != 10) return false;
    for (char c : value)
      if (!prodigyBudgetNotificationAlphanumeric(c)) return false;
    return true;
  }

  static bool validSigningKey(EVP_PKEY *signingKey)
  {
    if (!signingKey || !EVP_PKEY_is_a(signingKey, "EC")) return false;
    char group[64] = {};
    if (EVP_PKEY_get_group_name(signingKey, group, sizeof(group), nullptr) != 1 ||
        std::string_view(group) != "prime256v1") return false;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> check(
        EVP_PKEY_CTX_new_from_pkey(nullptr, signingKey, nullptr), EVP_PKEY_CTX_free);
    return check && EVP_PKEY_pairwise_check(check.get()) == 1;
  }

private:
  // Only bounded JSON generated below and the 64-byte JOSE signature enter here.
  static std::string base64URL(std::string_view data)
  {
    std::string encoded(4 * ((data.size() + 2) / 3) + 1, '\0');
    const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(encoded.data()),
                                  reinterpret_cast<const unsigned char *>(data.data()), int(data.size()));
    if (n <= 0) return {};
    encoded.resize(n);
    while (encoded.ends_with('=')) encoded.pop_back();
    for (char& c : encoded)
      if (c == '+') c = '-';
      else if (c == '/') c = '_';
    return encoded;
  }

  std::string sign(std::string_view input) const
  {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned char der[72];
    size_t size = sizeof(der);
    if (!context || EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, key.get()) != 1 ||
        EVP_DigestSign(context.get(), der, &size, reinterpret_cast<const unsigned char *>(input.data()), input.size()) != 1)
      return {};

    // OpenSSL emits ASN.1 DER. ES256 transmits two fixed-width big-endian integers.
    const unsigned char *cursor = der;
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> signature(
        d2i_ECDSA_SIG(nullptr, &cursor, long(size)), ECDSA_SIG_free);
    unsigned char raw[64];
    if (!signature || cursor != der + size ||
        BN_bn2binpad(ECDSA_SIG_get0_r(signature.get()), raw, 32) != 32 ||
        BN_bn2binpad(ECDSA_SIG_get0_s(signature.get()), raw + 32, 32) != 32)
      return {};
    return base64URL({reinterpret_cast<const char *>(raw), sizeof(raw)});
  }

  bool refreshDue(Seconds now, Clock::time_point tick) const
  {
    constexpr auto renewal = std::chrono::minutes(45);
    return bearer.empty() || (now - issued >= renewal && tick - prepared >= renewal);
  }

  bool usable(Seconds now, Clock::time_point tick) const
  {
    constexpr auto cutoff = std::chrono::minutes(55);
    return now >= issued && tick >= prepared && now - issued < cutoff && tick - prepared < cutoff;
  }

  void clear()
  {
    OPENSSL_cleanse(bearer.data(), bearer.size());
    bearer.clear();
  }

public:
  ProdigyBudgetNotificationAuthorization(const String& approvedTopic, BudgetNotificationEnvironment approvedEnvironment,
                                         std::string_view teamID, std::string_view keyID, EVP_PKEY *signingKey,
                                         uint64_t generation)
      : environment(approvedEnvironment), identity(generation)
  {
    if (!identity || !prodigyValidBudgetNotificationTopic(approvedTopic) ||
        (environment != BudgetNotificationEnvironment::production && environment != BudgetNotificationEnvironment::sandbox) ||
        !validID(teamID) || !validID(keyID) ||
        !validSigningKey(signingKey) || EVP_PKEY_up_ref(signingKey) != 1) return;
    key.reset(signingKey);
    topic.assign(approvedTopic);
    header = base64URL(R"({"alg":"ES256","kid":")" + std::string(keyID) + R"("})");
    issuer = teamID;
  }

  ~ProdigyBudgetNotificationAuthorization() { clear(); }
  ProdigyBudgetNotificationAuthorization(const ProdigyBudgetNotificationAuthorization&) = delete;
  ProdigyBudgetNotificationAuthorization& operator=(const ProdigyBudgetNotificationAuthorization&) = delete;

  bool refreshDue() const { return refreshDue(utc(), Clock::now()); }

  // Call periodically. Use both clocks so a wall-clock step cannot force a
  // premature token change or keep an old credential available indefinitely.
  bool refresh()
  {
    if (!key || header.empty()) return false;
    const auto now = utc();
    const auto tick = Clock::now();
    if (now.count() <= 0 || now < issued || tick < prepared) return false;
    if (!refreshDue(now, tick))
      return usable(now, tick);

    const auto claims = base64URL(R"({"iss":")" + issuer + R"(","iat":)" + std::to_string(now.count()) + "}");
    if (claims.empty()) return false;
    const auto input = header + "." + claims;
    const auto signature = sign(input);
    if (signature.empty()) return false;
    clear();
    bearer = "bearer " + input + "." + signature;
    issued = now;
    prepared = tick;
    return true;
  }

  // Borrow until the next refresh or destruction. No signing or file access.
  std::string_view authorization(const BudgetNotificationDestination& destination) const
  {
    if (bearer.empty() || destination.environment != environment || !topic.equal(destination.topic) ||
        !prodigyValidBudgetNotificationDestination(destination)) return {};
    if (!usable(utc(), Clock::now())) return {};
    return bearer;
  }

  uint64_t generation(const BudgetNotificationDestination& destination) const
  {
    return authorization(destination).empty() ? 0 : identity;
  }
};
