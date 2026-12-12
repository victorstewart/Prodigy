#pragma once

#include <prodigy/budget.notification.authorization.h>
#include <types/types.containers.h>
#include <openssl/err.h>
#include <openssl/pem.h>

namespace ProdigyBudgetProvider
{
  using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

  // Consume one unencrypted PKCS#8 envelope in memory. Never prompt, use a
  // password callback, or pass material or OpenSSL diagnostics to a logger.
  inline Key decode(const BudgetNotificationProvider& provider)
  {
    Key key(nullptr, EVP_PKEY_free);
    const auto& text = provider.signingKeyPKCS8;
    if (!prodigyValidBudgetNotificationProviderMetadata(provider) || text.empty() ||
        text.size() > prodigyBudgetProviderSigningKeyLimit) return key;
    const std::string_view bytes(reinterpret_cast<const char *>(text.data()), text.size());
    if ((!bytes.starts_with("-----BEGIN PRIVATE KEY-----\n") &&
         !bytes.starts_with("-----BEGIN PRIVATE KEY-----\r\n")) ||
        bytes.find("-----BEGIN", 1) != std::string_view::npos ||
        bytes.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=- \r\n") !=
            std::string_view::npos) return key;
    const bool marked = ERR_set_mark() == 1;
    std::unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new_mem_buf(bytes.data(), int(bytes.size())), BIO_free);
    char *name = nullptr, *header = nullptr;
    unsigned char *der = nullptr;
    long size = 0;
    if (input && PEM_read_bio(input.get(), &name, &header, &der, &size) == 1 &&
        std::string_view(name) == PEM_STRING_PKCS8INF && !*header && BIO_ctrl_pending(input.get()) == 0)
    {
      const unsigned char *cursor = der;
      std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
          d2i_PKCS8_PRIV_KEY_INFO(nullptr, &cursor, size), PKCS8_PRIV_KEY_INFO_free);
      if (info && cursor == der + size) key.reset(EVP_PKCS82PKEY(info.get()));
    }
    OPENSSL_clear_free(der, size);
    OPENSSL_free(header);
    OPENSSL_free(name);
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return key;
  }
}

inline bool prodigyValidBudgetNotificationProvider(const BudgetNotificationProvider& provider)
{
  const auto key = ProdigyBudgetProvider::decode(provider);
  return ProdigyBudgetNotificationAuthorization::validSigningKey(key.get());
}

// Identity is the APNs environment and application topic. A retry after
// losing the durable reply must not rotate a key or resurrect a removal.
inline bool prodigyUpdateBudgetProvider(Vector<BudgetNotificationProvider>& entries,
                                        const BudgetNotificationProvider& provider, bool remove)
{
  if (remove)
  {
    if (!prodigyValidBudgetNotificationProviderIdentity(provider) || !provider.teamID.empty() ||
        !provider.keyID.empty() || !provider.signingKeyPKCS8.empty()) return false;
  }
  else if (!prodigyValidBudgetNotificationProvider(provider)) return false;

  auto it = std::lower_bound(entries.begin(), entries.end(), provider, prodigyBudgetProviderBefore);
  const bool found = it != entries.end() && !prodigyBudgetProviderBefore(provider, *it);
  if (!found && remove) return true;
  if (found && !remove && *it == provider) return true;
  if (!found && entries.size() >= prodigyBudgetProviderLimit) return false;

  // Build in order so vector shifts never overwrite another provider's
  // owned key bytes before its destructor can cleanse them.
  Vector<BudgetNotificationProvider> updated;
  updated.reserve(entries.size() + !found);
  updated.insert(updated.end(), entries.begin(), it);
  if (!remove) updated.push_back(provider);
  if (found) ++it;
  updated.insert(updated.end(), it, entries.end());
  entries.swap(updated);
  return true;
}
