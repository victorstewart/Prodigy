#pragma once

#include <prodigy/host.http.operation.h>
#include <prodigy/budget.notification.h>
#include <optional>
#include <string_view>

// One Ring-owned transport per registered Mothership destination. The caller
// owns the Master/shortfall transition and must cancel on loss of authority.
class ProdigyBudgetAlertAPNs final
{
public:
  enum class Submission { submitted, coalesced, resultPending, invalid, unavailable };
  enum class Outcome { accepted, inactive, authorizationRejected, throttled, unavailable, rejected, indeterminate };

private:
  using Http = MultiCurlClient;
  std::string_view host;
  String topic;
  String url;
  std::optional<ProdigyHostHttpOperation> operation;

  static bool validAuthorization(std::string_view value)
  {
    // The provider supplies the complete header value. Never sign, cache or log it here.
    constexpr auto prefix = std::string_view("bearer ").size();
    if (value.size() <= prefix || value.size() > Http::maximumHeaderLineBytes - std::string_view("authorization: ").size() ||
        !(value.starts_with("bearer ") || value.starts_with("Bearer ")))
      return false;
    for (char c : value.substr(prefix))
      if (!prodigyBudgetNotificationAlphanumeric(c) && c != '.' && c != '-' && c != '_')
        return false;
    return true;
  }

public:
  explicit ProdigyBudgetAlertAPNs(const BudgetNotificationDestination& destination)
  {
    if (!prodigyValidBudgetNotificationDestination(destination))
      return;
    host = destination.environment == BudgetNotificationEnvironment::production
               ? "api.push.apple.com" : "api.sandbox.push.apple.com";
    topic.assign(destination.topic);
    url.assign("https://"_ctv);
    url.append(host.data(), host.size());
    url.append("/3/device/"_ctv);
    url.append(destination.deviceToken);
  }

  bool valid() const { return !url.empty(); }

  Submission submitNewShortfall(ProdigyHostHttpSubmission http, CoroutineStack& stack,
                                std::string_view authorization, Http::TimePoint deadline,
                                uint64_t identityGeneration = 0)
  {
    if (operation)
      return operation->hasResult() ? Submission::resultPending : Submission::coalesced;
    if (!valid() || !validAuthorization(authorization))
      return Submission::invalid;
    if (!http || deadline <= Http::Clock::now() || deadline == Http::TimePoint::max())
      return Submission::unavailable;

    Http::Request request;
    request.method = Http::Method::post;
    request.identityGeneration = identityGeneration;
    request.url.assign(url);
    request.httpPolicy = Http::HttpPolicy::requireHttp2;
    request.requireTls = true;
    request.tlsMinimum = Http::TlsMinimum::tls12;
    request.originPolicy.requiredScheme.assign("https"_ctv);
    request.originPolicy.requiredHost.assign(host);
    request.originPolicy.requiredAuthority.assign(host);
    request.originPolicy.requiredResolveHost.assign(host);
    request.originPolicy.requiredService.assign("443"_ctv);
    request.overallDeadline = deadline;
    request.responseBytes = 4096;
    request.headers.push_back({"authorization"_ctv, String(authorization)});
    request.headers.push_back({"content-type"_ctv, "application/json"_ctv});
    request.headers.push_back({"apns-push-type"_ctv, "alert"_ctv});
    request.headers.push_back({"apns-priority"_ctv, "10"_ctv});
    request.headers.push_back({"apns-topic"_ctv, topic});
    request.headers.push_back({"apns-collapse-id"_ctv, "mothership-budget-approval"_ctv});
    request.body.assign(R"({"aps":{"alert":{"title":"Mothership","body":"Budget approval needed. Open Mothership to review."}}})"_ctv);

    operation.emplace(http, stack);
    if (operation->submit(std::move(request)))
      return Submission::submitted;
    operation.reset();
    return Submission::unavailable;
  }

  bool mustSuspend() { return operation && operation->mustSuspend(); }
  void cancel() { operation.reset(); }

  std::optional<Outcome> takeResult()
  {
    if (!operation || !operation->hasResult())
      return std::nullopt;
    const auto response = operation->takeResult();
    operation.reset();
    // APNs acceptance says nothing about delivery or the administrator's decision.
    // Basics rc.5 rejects overflow. Prefix-capable transports can report
    // success after a short write, so require a complete transfer as well.
    const auto complete = [](const auto& result) {
      if (result.curlCode != CURLE_OK) return false;
      if constexpr (requires { result.bodyTruncated; }) return !result.bodyTruncated;
      return true;
    };
    if (!response.succeeded() || response.httpVersion != CURL_HTTP_VERSION_2_0 || !complete(response))
      return Outcome::indeterminate;
    switch (response.statusCode)
    {
      case 200: return Outcome::accepted;
      case 403: return Outcome::authorizationRejected;
      case 410: return Outcome::inactive;
      case 429: return Outcome::throttled;
      case 500:
      case 503: return Outcome::unavailable;
      default: return Outcome::rejected;
    }
  }
};
