// Internal Prodigy container runtime hub for local/runtime probes.
// This is distinct from the public SDK NeuronHub surface.

#include <networking/includes.h>
#include <networking/multiplexer.h>
#include <services/prodigy.h>
#include <macros/bytes.h>
#include <prodigy/types.h>
#include <prodigy/wire.h>
#include <prodigy/container.root.files.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/statistics.h>
#include <prodigy/container.cpu.range.h>
#include <limits>

#pragma once

// A container that adopts resizes registers one of these with
// NeuronHub::registerResizeAdopter before signalReady. Registration is the
// declaration the ready frame carries: without it the Neuron completes a
// resize on its own cgroup and storage step. Answer each request, now or
// later, with adoptResourceDelta, rejectResourceDelta or deferResourceDelta
// and the request's deltaID.
class ResizeAdopter {
public:

  virtual ~ResizeAdopter() = default;
  virtual void resourceDelta(const ProdigyWire::ResourceDelta& request) = 0;
};

class NeuronHubDispatch {
public:

  virtual void endOfDynamicArgs(void) {}
  virtual void beginShutdown(void) = 0;
  virtual void advertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID, bool activate) {} // sent to advertiser
  virtual void subscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID, bool activate) {} // sent to subscriber
  virtual void credentialsRefresh(const CredentialDelta& delta) {}
  virtual void wormholesRefresh(const Vector<Wormhole>& wormholes) {}
  virtual bool nametagSourceBaseline(const ProdigyNametagSourceBaselineEnvelope&) { return false; }
  // Another member of this application is permanently retired. Return true
  // once it is durably applied and the hub acknowledges it; otherwise call
  // NeuronHub::acknowledgeStatefulMemberRetirement later.
  virtual bool statefulMemberRetired(const ProdigyStatefulMemberRetirementNotice&) { return false; }
  virtual void messageFromProdigy(Message *message) {}
  // This member's status for its shard group's single-holder `clients`
  // service.  Prodigy pairs subscribers of other applications only with the
  // holder; the generation grows on every holder change.
  virtual void singleHolder(uint64_t service, uint64_t generation, bool isHolder) {}
};

class NeuronHubSingleHolderState {
public:
  bool known = false;
  uint64_t generation = 0;
  bool isHolder = false;
};

static inline bool prodigyNeuronHubCanQueueToNeuron(bool isClosing, bool isFixedFile, int fslot)
{
  return isClosing == false && isFixedFile && fslot >= 0;
}

static inline bool prodigyNeuronHubShouldFlushBufferedNeuronFrames(bool canQueueToNeuron, bool pendingSend, uint32_t bufferedBytes)
{
  return canQueueToNeuron && pendingSend == false && bufferedBytes > 0;
}

static inline bool prodigyNeuronHubValidateListenerFD(int fd)
{
  if (fd < 0 || fcntl(fd, F_GETFD) < 0)
  {
    return false;
  }

  int domain = 0;
  int type = 0;
  int accepting = 0;
  socklen_t optionLength = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &optionLength) != 0 || optionLength != sizeof(int))
  {
    return false;
  }
  optionLength = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &optionLength) != 0 || optionLength != sizeof(int))
  {
    return false;
  }
  optionLength = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &optionLength) != 0 || optionLength != sizeof(int))
  {
    return false;
  }
  return domain == AF_UNIX && type == SOCK_STREAM && accepting == 1;
}

static inline int prodigyNeuronHubListenerFDFromEnvironment(void)
{
  const char *value = getenv("PRODIGY_NEURON_LISTENER_FD");
  if (value == nullptr || *value == '\0')
  {
    return -1;
  }

  uint64_t parsed = 0;
  for (const char *cursor = value; *cursor != '\0'; ++cursor)
  {
    if (*cursor < '0' || *cursor > '9')
    {
      return -1;
    }
    uint64_t digit = uint64_t(*cursor - '0');
    if (parsed > (uint64_t(std::numeric_limits<int>::max()) - digit) / 10)
    {
      return -1;
    }
    parsed = parsed * 10 + digit;
  }

  int fd = int(parsed);
  return prodigyNeuronHubValidateListenerFD(fd) ? fd : -1;
}

class NeuronHub : public RingMultiplexer {
private:

  NeuronHubDispatch *target;
  UnixSocket soc; // if the neuron crashes, it will connect to us
  bool ringLive = false;
  bool listenerInstalled = false;
  bool listenerMultiplexed = false;
  bool listenerAcceptPending = false;
  bool neuronInstalled = false;
  bool neuronMultiplexed = false;
  int pendingAcceptedNeuronSlot = -1;
  bool readyLatched = false;
  bool readySentOnCurrentNeuron = false;
  bool runtimeReadyLatched = false;
  bool runtimeReadySentOnCurrentNeuron = false;
  ResizeAdopter *resizeAdopter = nullptr;
  uint16_t resizeAdoptionTimeoutSeconds = ProdigyWire::ResizeAdoptionDeclaration::defaultTimeoutSeconds;
  // The pending request and this container's latest answer to it. The answer
  // is re-sent after the ready frame on every new Neuron connection, so an
  // adoption finished while disconnected is still heard.
  bool pendingResourceDeltaValid = false;
  ProdigyWire::ResourceDelta pendingResourceDelta = {};
  String pendingResourceDeltaReply = {};
  bool pendingInitialCredentialApplyAck = false;
  TlsResumptionApplyAck pendingInitialTlsResumptionApplyAck;

  bool queuePackedFrame(ContainerTopic topic, const String& payload)
  {
    if (ProdigyWire::constructPackedFrame(neuron.wBuffer, topic, payload) == false)
    {
      basics_log("NeuronHub::queuePackedFrame failed topic=%u payloadBytes=%u\n",
                 unsigned(topic),
                 unsigned(payload.size()));
      return false;
    }

    queueSendToNeuron();
    return true;
  }

  bool queueEmptyFrame(ContainerTopic topic)
  {
    String payload;
    return queuePackedFrame(topic, payload);
  }

  template <typename MetricPairs>
  bool queueStatisticsFrame(const MetricPairs& metricPairs)
  {
    String payload;
    ProdigyWire::Writer writer(payload);

    for (const auto& metric : metricPairs)
    {
      writer.u64(uint64_t(metric.first));
      writer.u64(uint64_t(metric.second));
    }

    return queuePackedFrame(ContainerTopic::statistics, payload);
  }

  static void writeNeuronStage(const char *stage)
  {
#if PRODIGY_DEBUG
    if (stage == nullptr || prodigyProcessIsInsideItsContainerRoot() == 0)
    {
      return;
    }

    int fd = open("/bootstage.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0)
    {
      (void)write(fd, stage, strlen(stage));
      (void)close(fd);
    }
#else
    (void)stage;
#endif
  }

  template <typename T>
  static bool extractFixedArgBounded(uint8_t *& cursor, uint8_t *terminal, T& value)
  {
    static_assert(std::is_trivially_copyable_v<T>);

    constexpr uintptr_t alignmentMask = uintptr_t(alignof(T) - 1);
    uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
    uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

    if (alignedCursor > terminal || (terminal - alignedCursor) < ptrdiff_t(sizeof(T)))
    {
      return false;
    }

    value = *reinterpret_cast<T *>(alignedCursor);
    cursor = alignedCursor + sizeof(T);
    return true;
  }

  void queueNeuronAcceptIfNeeded(void)
  {
    if (ringLive == false || listenerInstalled == false || listenerAcceptPending || pendingAcceptedNeuronSlot >= 0)
    {
      return;
    }

    Ring::queueAccept(&soc);
    listenerAcceptPending = true;
  }

  void installListenerIfReady(void)
  {
    if (ringLive == false)
    {
      return;
    }

    if (listenerInstalled == false)
    {
      Ring::installFDIntoFixedFileSlot(&soc);
      listenerInstalled = true;
    }

    if (listenerMultiplexed == false)
    {
      RingDispatcher::installMultiplexee(&soc, this);
      listenerMultiplexed = true;
    }

    queueNeuronAcceptIfNeeded();
  }

  void activateAcceptedNeuron(int fslot)
  {
    neuron.fslot = fslot;
    neuron.isFixedFile = true;
    neuronInstalled = false;
    readySentOnCurrentNeuron = false;
    runtimeReadySentOnCurrentNeuron = false;
    installNeuronIfReady();
  }

  void installNeuronIfReady(void)
  {
    if (ringLive == false)
    {
      return;
    }
    writeNeuronStage("worker:neuron:installNeuronIfReady-enter");

    if (neuron.isFixedFile == false)
    {
      // no connected neuron half yet
      if (neuron.fd < 0)
      {
        writeNeuronStage("worker:neuron:installNeuronIfReady-no-fd");
        return;
      }

      writeNeuronStage("worker:neuron:installNeuronIfReady-before-install-fd");
      Ring::installFDIntoFixedFileSlot(&neuron);
      writeNeuronStage("worker:neuron:installNeuronIfReady-after-install-fd");
    }

    neuronInstalled = true;

    if (neuronMultiplexed == false)
    {
      writeNeuronStage("worker:neuron:installNeuronIfReady-before-multiplex");
      RingDispatcher::installMultiplexee(&neuron, this);
      neuronMultiplexed = true;
      writeNeuronStage("worker:neuron:installNeuronIfReady-after-multiplex");
    }

    writeNeuronStage("worker:neuron:installNeuronIfReady-before-queueRecv");
    Ring::queueRecv(&neuron);
    writeNeuronStage("worker:neuron:installNeuronIfReady-after-queueRecv");

    if (readyLatched && readySentOnCurrentNeuron == false &&
        prodigyNeuronHubCanQueueToNeuron(Ring::socketIsClosing(&neuron), neuron.isFixedFile, neuron.fslot))
    {
      if (queueReadyFrame())
      {
        readySentOnCurrentNeuron = true;
        resendResourceDeltaReply();
      }
    }

    if (runtimeReadyLatched && runtimeReadySentOnCurrentNeuron == false &&
        prodigyNeuronHubCanQueueToNeuron(Ring::socketIsClosing(&neuron), neuron.isFixedFile, neuron.fslot))
    {
      if (queueEmptyFrame(ContainerTopic::runtimeReady))
      {
        runtimeReadySentOnCurrentNeuron = true;
      }
    }

    if (prodigyNeuronHubShouldFlushBufferedNeuronFrames(
            prodigyNeuronHubCanQueueToNeuron(Ring::socketIsClosing(&neuron), neuron.isFixedFile, neuron.fslot),
            neuron.pendingSend,
            uint32_t(neuron.wBuffer.outstandingBytes())))
    {
      writeNeuronStage("worker:neuron:installNeuronIfReady-before-queueSend");
      Ring::queueSend(&neuron);
      writeNeuronStage("worker:neuron:installNeuronIfReady-after-queueSend");
    }
  }

public:

  UnixStream neuron;
  // parameters.lowCPU and highCPU are the cores the container launched on.
  // The Neuron may move a dedicated container's cores while it runs; read
  // the current cores with currentCPURange and pin a new thread with
  // pinThisThreadToCPUIndex, never from these launch values.
  ContainerParameters parameters;

  static bool currentCPURange(ProdigyContainerCPURange& range)
  {
    return prodigyContainerCurrentCPURange(range);
  }

  static bool pinThisThreadToCPUIndex(unsigned index, int *pinnedCPU = nullptr)
  {
    return prodigyPinThisThreadToContainerCPUIndex(index, pinnedCPU);
  }
  Statistics statistics;
  ProdigyResumptionRegistry tlsResumptionRegistry;
  // The latest single-holder notice per advertised service.
  bytell_hash_map<uint64_t, NeuronHubSingleHolderState> singleHolderStates;

  // Status of one of this member's advertised services.  Before the first
  // notice it is unknown (and not the holder).
  NeuronHubSingleHolderState singleHolderState(uint64_t service) const
  {
    if (auto it = singleHolderStates.find(service); it != singleHolderStates.end()) return it->second;
    return {};
  }

  void queueSendToNeuron(void)
  {
    if (prodigyNeuronHubCanQueueToNeuron(Ring::socketIsClosing(&neuron), neuron.isFixedFile, neuron.fslot) == false)
    {
      // Disconnected until the next accepted fixed-file stream arrives.
      if (neuron.isFixedFile == false && neuron.fslot < 0)
      {
        return;
      }

      basics_log("NeuronHub::queueSendToNeuron requires fixed-file neuron fd=%d fslot=%d isFixed=%d\n",
                 neuron.fd, neuron.fslot, int(neuron.isFixedFile));
      std::abort();
    }

    Ring::queueSend(&neuron);
  }

  void fillFromMainArgs(int argc, char *argv[])
  {
    parameters = ContainerParameters {};
    bool loaded = ProdigyWire::readContainerParametersFromProcessArgs(argc, argv, parameters);

    if (loaded == false || parameters.neuronFD < 0)
    {
      basics_log("NeuronHub::fillFromMainArgs invalid parameters loaded=%d neuronFD=%d argc=%d\n",
                 int(loaded), parameters.neuronFD, argc);
      std::abort();
    }

#if PRODIGY_DEBUG
    basics_log("NeuronHub::fillFromMainArgs loaded=1 neuronFD=%d lowCPU=%d highCPU=%d nWormholes=%u nWhiteholes=%u nAdvertises=%u nSubPairings=%u nAdvPairings=%u\n",
               parameters.neuronFD,
               parameters.lowCPU,
               parameters.highCPU,
               unsigned(parameters.wormholes.size()),
               unsigned(parameters.whiteholes.size()),
               unsigned(parameters.advertisesOnPorts.size()),
               unsigned(parameters.subscriptionPairings.size()),
               unsigned(parameters.advertisementPairings.size()));

    int dumpFD = open("/params.dump", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dumpFD >= 0)
    {
      char header[256] = {0};
      int headerWritten = snprintf(
          header,
          sizeof(header),
          "loaded=1 neuronFD=%d lowCPU=%d highCPU=%d nWormholes=%u nWhiteholes=%u nAdvertises=%u nSubPairings=%u nAdvPairings=%u\n",
          parameters.neuronFD,
          parameters.lowCPU,
          parameters.highCPU,
          unsigned(parameters.wormholes.size()),
          unsigned(parameters.whiteholes.size()),
          unsigned(parameters.advertisesOnPorts.size()),
          unsigned(parameters.subscriptionPairings.size()),
          unsigned(parameters.advertisementPairings.size()));
      if (headerWritten > 0)
      {
        size_t headerSize = size_t(headerWritten);
        if (headerSize >= sizeof(header))
        {
          headerSize = sizeof(header) - 1;
        }
        (void)write(dumpFD, header, headerSize);
      }
    }

    for (const auto& [service, port] : parameters.advertisesOnPorts)
    {
      basics_log("NeuronHub::fillFromMainArgs advertise service=%llu port=%u\n",
                 (unsigned long long)service,
                 unsigned(port));

      if (dumpFD >= 0)
      {
        char line[128] = {0};
        int lineWritten = snprintf(
            line,
            sizeof(line),
            "advertise service=%llu port=%u\n",
            (unsigned long long)service,
            unsigned(port));
        if (lineWritten > 0)
        {
          size_t lineSize = size_t(lineWritten);
          if (lineSize >= sizeof(line))
          {
            lineSize = sizeof(line) - 1;
          }
          (void)write(dumpFD, line, lineSize);
        }
      }
    }

    for (const auto& [serviceKey, pairings] : parameters.subscriptionPairings)
    {
      for (const SubscriptionPairing& pairing : pairings)
      {
        basics_log("NeuronHub::fillFromMainArgs subpair serviceKey=%llu pairService=%llu port=%u\n",
                   (unsigned long long)serviceKey,
                   (unsigned long long)pairing.service,
                   unsigned(pairing.port));

        if (dumpFD >= 0)
        {
          char line[256] = {0};
          int lineWritten = snprintf(
              line,
              sizeof(line),
              "subpair serviceKey=%llu pairService=%llu port=%u\n",
              (unsigned long long)serviceKey,
              (unsigned long long)pairing.service,
              unsigned(pairing.port));
          if (lineWritten > 0)
          {
            size_t lineSize = size_t(lineWritten);
            if (lineSize >= sizeof(line))
            {
              lineSize = sizeof(line) - 1;
            }
            (void)write(dumpFD, line, lineSize);
          }
        }
      }
    }

    for (const auto& [serviceKey, pairings] : parameters.advertisementPairings)
    {
      for (const AdvertisementPairing& pairing : pairings)
      {
        basics_log("NeuronHub::fillFromMainArgs advpair serviceKey=%llu pairService=%llu\n",
                   (unsigned long long)serviceKey,
                   (unsigned long long)pairing.service);

        if (dumpFD >= 0)
        {
          char line[256] = {0};
          int lineWritten = snprintf(
              line,
              sizeof(line),
              "advpair serviceKey=%llu pairService=%llu\n",
              (unsigned long long)serviceKey,
              (unsigned long long)pairing.service);
          if (lineWritten > 0)
          {
            size_t lineSize = size_t(lineWritten);
            if (lineSize >= sizeof(line))
            {
              lineSize = sizeof(line) - 1;
            }
            (void)write(dumpFD, line, lineSize);
          }
        }
      }
    }

    if (dumpFD >= 0)
    {
      for (uint32_t index = 0; index < parameters.whiteholes.size(); ++index)
      {
        const Whitehole& whitehole = parameters.whiteholes[index];
        char addressText[INET6_ADDRSTRLEN] = {};
        if (whitehole.address.is6)
        {
          inet_ntop(AF_INET6, whitehole.address.v6, addressText, sizeof(addressText));
        }
        else
        {
          inet_ntop(AF_INET, &whitehole.address.v4, addressText, sizeof(addressText));
        }

        char line[256] = {};
        int lineWritten = snprintf(
            line,
            sizeof(line),
            "whitehole index=%u transport=%u family=%u source=%u hasAddress=%u address=%s port=%u nonce=%llu\n",
            unsigned(index),
            unsigned(whitehole.transport),
            unsigned(whitehole.family),
            unsigned(whitehole.source),
            unsigned(whitehole.hasAddress),
            addressText[0] ? addressText : "invalid",
            unsigned(whitehole.sourcePort),
            (unsigned long long)whitehole.bindingNonce);
        if (lineWritten > 0)
        {
          size_t lineSize = size_t(lineWritten);
          if (lineSize >= sizeof(line))
          {
            lineSize = sizeof(line) - 1;
          }
          (void)write(dumpFD, line, lineSize);
        }
      }
    }

    if (dumpFD >= 0)
    {
      (void)close(dumpFD);
    }
#endif

    applyInitialCredentialBundleLocally();
    takeNeuronUnixPairHalf(parameters.neuronFD); // already open
  }

  void afterRing(void)
  {
    writeNeuronStage("worker:neuron:afterRing-enter");
    ringLive = true;
    writeNeuronStage("worker:neuron:afterRing-install-listener");
    installListenerIfReady();
    writeNeuronStage("worker:neuron:afterRing-install-neuron");
    installNeuronIfReady();
    flushPendingInitialCredentialApplyAck();
    writeNeuronStage("worker:neuron:afterRing-done");
  }

  bool queueReadyFrame(void)
  {
    ProdigyWire::ResizeAdoptionDeclaration declaration = {};
    declaration.acknowledgesResize = resizeAdopter != nullptr;
    declaration.adoptionTimeoutSeconds = resizeAdoptionTimeoutSeconds;
    String payload;
    return ProdigyWire::serializeResizeAdoptionDeclaration(payload, declaration) &&
           queuePackedFrame(ContainerTopic::healthy, payload);
  }

  void resendResourceDeltaReply(void)
  {
    if (pendingResourceDeltaValid && pendingResourceDeltaReply.size())
    {
      (void)queuePackedFrame(ContainerTopic::resourceDelta, pendingResourceDeltaReply);
    }
  }

  void signalReady(void)
  {
    readyLatched = true;
    if (queueReadyFrame())
    {
      readySentOnCurrentNeuron = true;
      resendResourceDeltaReply();
    }
  }

  // Declare resize adoption. Call before signalReady; the timeout (1..600 s)
  // bounds how long the Neuron waits for an answer that is not deferred.
  bool registerResizeAdopter(ResizeAdopter *adopter,
                             uint16_t timeoutSeconds = ProdigyWire::ResizeAdoptionDeclaration::defaultTimeoutSeconds)
  {
    if (adopter == nullptr || timeoutSeconds == 0 || timeoutSeconds > ProdigyWire::ResizeAdoptionDeclaration::maxTimeoutSeconds)
    {
      return false;
    }
    resizeAdopter = adopter;
    resizeAdoptionTimeoutSeconds = timeoutSeconds;
    return true;
  }

  void signalReadyToNeuron(void)
  {
    signalReady();
  }

  void signalRuntimeReady(void)
  {
    runtimeReadyLatched = true;
    if (queueEmptyFrame(ContainerTopic::runtimeReady))
    {
      runtimeReadySentOnCurrentNeuron = true;
    }
  }

  void signalRuntimeReadyToNeuron(void)
  {
    signalRuntimeReady();
  }

  bool publishTaskResult(const String& result)
  {
    if (result.size() > prodigyTaskResultMaxBytes)
    {
      return false;
    }
    return queuePackedFrame(ContainerTopic::taskResult, result);
  }

  void pushStatisticsToNeuron(void)
  {
    String payload;
    ProdigyWire::Writer writer(payload);

    for (const auto& [key, stat] : statistics.stats)
    {
      if (!stat)
      {
        continue;
      }
      writer.u64(key);
      writer.u64(stat->consume());
    }

    (void)queuePackedFrame(ContainerTopic::statistics, payload);
  }

  void takeNeuronUnixPairHalf(int fd)
  {
    // if a previous fixed-file neuron is still bound, release that slot before replacing it
    if (neuron.isFixedFile && neuron.fslot >= 0)
    {
      Ring::uninstallFromFixedFileSlot(&neuron);
      neuronInstalled = false;
    }

    neuron.setUnixPairHalf(fd);
    neuronInstalled = false;
    readySentOnCurrentNeuron = false;
    runtimeReadySentOnCurrentNeuron = false;
    installNeuronIfReady();
  }

  void publishStatistic(uint64_t metricKey, uint64_t metricValue)
  {
    String payload;
    ProdigyWire::Writer writer(payload);
    writer.u64(metricKey);
    writer.u64(metricValue);
    (void)queuePackedFrame(ContainerTopic::statistics, payload);
  }

  // Answer the pending request. adopted carries what the container now uses
  // and may be sent more than once as adoption progresses; the latest wins.
  bool answerResourceDelta(ProdigyWire::ResourceDelta answer)
  {
    if (!pendingResourceDeltaValid || answer.deltaID != pendingResourceDelta.deltaID ||
        answer.phase == ProdigyWire::ResourceDeltaPhase::request)
    {
      return false;
    }
    answer.isDownscale = pendingResourceDelta.isDownscale;
    answer.graceSeconds = pendingResourceDelta.graceSeconds;
    String payload;
    if (!ProdigyWire::serializeResourceDelta(payload, answer)) return false;
    if (answer.phase == ProdigyWire::ResourceDeltaPhase::adopted)
    {
      parameters.nLogicalCores = answer.nLogicalCores;
      parameters.memoryMB = answer.memoryMB;
      parameters.storageMB = answer.storageMB;
      if (answer.cpuMode == ProdigyWire::ResourceDeltaCPUMode::dedicated)
      {
        parameters.lowCPU = answer.lowCPU;
        parameters.highCPU = answer.highCPU;
      }
    }
    pendingResourceDeltaReply = payload;
    return queuePackedFrame(ContainerTopic::resourceDelta, payload);
  }

  bool adoptResourceDelta(uint64_t deltaID, uint16_t nLogicalCores, uint32_t cpuMillis, uint32_t memoryMB, uint32_t storageMB)
  {
    ProdigyWire::ResourceDelta answer = pendingResourceDelta;
    answer.phase = ProdigyWire::ResourceDeltaPhase::adopted;
    answer.deltaID = deltaID;
    answer.nLogicalCores = nLogicalCores;
    answer.cpuMillis = cpuMillis;
    answer.memoryMB = memoryMB;
    answer.storageMB = storageMB;
    answer.reasonCode = ProdigyWire::ResourceDeltaReasonCode::unspecified;
    answer.reason.clear();
    return answerResourceDelta(std::move(answer));
  }

  // code says why in machine-readable form: relaunchRequired when only a
  // relaunch at the new size can do it, belowAllocated when the target is
  // below what the store has allocated.
  bool rejectResourceDelta(uint64_t deltaID, const String& reason,
                           ProdigyWire::ResourceDeltaReasonCode code = ProdigyWire::ResourceDeltaReasonCode::unspecified)
  {
    ProdigyWire::ResourceDelta answer = pendingResourceDelta;
    answer.phase = ProdigyWire::ResourceDeltaPhase::rejected;
    answer.deltaID = deltaID;
    answer.reasonCode = code;
    answer.reason.assign(reason);
    return answerResourceDelta(std::move(answer));
  }

  bool deferResourceDelta(uint64_t deltaID, const String& reason,
                          ProdigyWire::ResourceDeltaReasonCode code = ProdigyWire::ResourceDeltaReasonCode::unspecified)
  {
    ProdigyWire::ResourceDelta answer = pendingResourceDelta;
    answer.phase = ProdigyWire::ResourceDeltaPhase::deferred;
    answer.deltaID = deltaID;
    answer.reasonCode = code;
    answer.reason.assign(reason);
    return answerResourceDelta(std::move(answer));
  }

  void acknowledgeCredentialsRefresh(void)
  {
    (void)queueEmptyFrame(ContainerTopic::credentialsRefresh);
  }

  void acknowledgeCredentialsRefresh(const TlsResumptionApplyAck& result)
  {
    String payload;
    if (ProdigyWire::serializeTlsResumptionApplyAck(payload, result))
    {
      (void)queuePackedFrame(ContainerTopic::credentialsRefresh, payload);
    }
  }

  bool applyCredentialBundleLocally(const CredentialBundle& bundle, TlsResumptionApplyAck& result)
  {
    return applyCredentialBundleResumptionLocally(tlsResumptionRegistry, bundle, result);
  }

  bool applyCredentialDeltaLocally(const CredentialDelta& delta, TlsResumptionApplyAck& result)
  {
    parameters.hasCredentialBundle = true;
    return applyCredentialDeltaResumptionLocally(tlsResumptionRegistry, parameters.credentialBundle, delta, result);
  }

  bool applyInitialCredentialBundleLocally(void)
  {
    pendingInitialCredentialApplyAck = false;
    pendingInitialTlsResumptionApplyAck = {};
    if (parameters.hasCredentialBundle == false)
    {
      return false;
    }

    pendingInitialCredentialApplyAck = applyCredentialBundleLocally(parameters.credentialBundle, pendingInitialTlsResumptionApplyAck);
    return pendingInitialCredentialApplyAck;
  }

  void flushPendingInitialCredentialApplyAck(void)
  {
    if (pendingInitialCredentialApplyAck == false)
    {
      return;
    }

    acknowledgeCredentialsRefresh(pendingInitialTlsResumptionApplyAck);
    pendingInitialCredentialApplyAck = false;
    pendingInitialTlsResumptionApplyAck = {};
  }

  template <typename MetricPairs>
  void publishStatistics(const MetricPairs& metricPairs)
  {
    (void)queueStatisticsFrame(metricPairs);
  }

  bool publishNametagSourceBaselineReceipt(const ProdigyNametagSourceBaselineEnvelope& envelope)
  {
    if (!prodigyNametagSourceBaselineEnvelopeValid(envelope) ||
        envelope.direction != ProdigyNametagSourceBaselineDirection::receipt ||
        envelope.receipt.localContainerUUID != parameters.uuid ||
        envelope.receipt.probeDeploymentID != parameters.deploymentID) return false;
    String encoded = {};
    return BitseryEngine::serialize(encoded, envelope) && encoded.size() <= 4096 &&
        queuePackedFrame(ContainerTopic::nametagSourceBaseline, encoded);
  }

  // ContainerTopic::recoveryProgress: a forward-only recovery value. While it
  // advances, the health deadline bounds a lack of progress, not the total
  // recovery time. Send the first frame as soon as the phase and total are
  // known, on each advance, and repeat the current value at most every 5 s.
  bool reportRecoveryProgress(RecoveryPhase phase, uint64_t value, uint64_t total)
  {
    if (phase == RecoveryPhase::held) return false;
    ProdigyRecoveryProgress progress = {};
    progress.phase = phase;
    progress.value = value;
    progress.total = total;
    String payload = {};
    return ProdigyWire::serializeRecoveryProgressPayload(payload, progress) &&
        queuePackedFrame(ContainerTopic::recoveryProgress, payload);
  }

  // Held, needs an operator (at most 128 bytes of reason). Valid in any
  // state; a later progress frame before healthy, or healthy, clears it.
  bool reportRecoveryHeld(const String& reason)
  {
    ProdigyRecoveryProgress progress = {};
    progress.phase = RecoveryPhase::held;
    progress.reason = reason;
    String payload = {};
    return ProdigyWire::serializeRecoveryProgressPayload(payload, progress) &&
        queuePackedFrame(ContainerTopic::recoveryProgress, payload);
  }

  bool acknowledgeStatefulMemberRetirement(const ProdigyStatefulMemberRetirementNotice& notice)
  {
    ProdigyStatefulMemberRetirementAck ack = {};
    ack.sequence = notice.sequence;
    ack.containerUUID = notice.containerUUID;
    String payload = {};
    return ProdigyWire::serializeStatefulMemberRetirementAckPayload(payload, ack) &&
        queuePackedFrame(ContainerTopic::statefulMemberRetired, payload);
  }

  void neuronHandler(Message *message)
  {
    uint8_t *args = message->args;
    uint8_t *terminal = message->terminal();

    if (ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, args, terminal) == false)
    {
      return;
    }

    ContainerTopic topic = (ContainerTopic)message->topic;

    switch (topic)
    {
      case ContainerTopic::none:
        {
          target->endOfDynamicArgs();
          break;
        }
      case ContainerTopic::ping:
        {
          (void)queueEmptyFrame(ContainerTopic::ping);
          break;
        }
      case ContainerTopic::pong:
      case ContainerTopic::healthy:
      case ContainerTopic::runtimeReady:
        {
          // pong/healthy/runtimeReady are produced by containers toward neuron, not expected inbound here.
          break;
        }
      case ContainerTopic::stop:
        {
          Ring::shuttingDown = true;
          target->beginShutdown();
          break;
        }
      case ContainerTopic::resourceDelta:
        {
          ProdigyWire::ResourceDelta request = {};
          if (!ProdigyWire::deserializeResourceDelta(args, uint64_t(terminal - args), request) ||
              request.phase != ProdigyWire::ResourceDeltaPhase::request)
          {
            break;
          }
          // The Neuron re-sends a pending request on every connection. The
          // same deltaID is the same resize: repeat the latest answer.
          if (pendingResourceDeltaValid && request.deltaID == pendingResourceDelta.deltaID)
          {
            resendResourceDeltaReply();
            break;
          }
          pendingResourceDelta = request;
          pendingResourceDeltaReply.clear();
          pendingResourceDeltaValid = true;
          if (resizeAdopter) resizeAdopter->resourceDelta(pendingResourceDelta);
          else
          {
            // Undeclared: the Neuron's own step completed the resize.
            parameters.nLogicalCores = request.nLogicalCores;
            parameters.memoryMB = request.memoryMB;
            parameters.storageMB = request.storageMB;
            if (request.cpuMode == ProdigyWire::ResourceDeltaCPUMode::dedicated)
            {
              parameters.lowCPU = request.lowCPU;
              parameters.highCPU = request.highCPU;
            }
          }
          break;
        }
      case ContainerTopic::advertisementPairing:
        {
          uint128_t secret = 0;
          uint128_t address = 0;
          uint64_t service = 0;
          uint16_t applicationID = 0;
          bool activate = false;

          if (ProdigyWire::deserializeAdvertisementPairingPayload(
                  args,
                  uint64_t(terminal - args),
                  secret,
                  address,
                  service,
                  applicationID,
                  activate) == false)
          {
            break;
          }

          uint64_t hash = AegisStream::generateSecretServiceHash(secret, service);
          basics_log("NeuronHub::neuronHandler advertisementPairing service=%llu app=%u activate=%d hash=%llu\n",
                     (unsigned long long)service,
                     unsigned(applicationID),
                     int(activate),
                     (unsigned long long)hash);

          target->advertisementPairing(secret, address, service, applicationID, activate);
          break;
        }
      case ContainerTopic::subscriptionPairing:
        {
          uint128_t secret = 0;
          uint128_t address = 0;
          uint64_t service = 0;
          uint16_t port = 0;
          uint16_t applicationID = 0;
          bool activate = false;

          if (ProdigyWire::deserializeSubscriptionPairingPayload(
                  args,
                  uint64_t(terminal - args),
                  secret,
                  address,
                  service,
                  port,
                  applicationID,
                  activate) == false)
          {
            break;
          }

          uint64_t hash = AegisStream::generateSecretServiceHash(secret, service);
          basics_log("NeuronHub::neuronHandler subscriptionPairing service=%llu port=%u app=%u activate=%d hash=%llu\n",
                     (unsigned long long)service,
                     unsigned(port),
                     unsigned(applicationID),
                     int(activate),
                     (unsigned long long)hash);

          target->subscriptionPairing(secret, address, service, port, applicationID, activate);
          break;
        }
      case ContainerTopic::singleHolder:
        {
          ProdigySingleHolderNotice notice = {};
          if (prodigyDecodeSingleHolderNotice(args, uint64_t(terminal - args), notice) == false)
          {
            break;
          }
          NeuronHubSingleHolderState& state = singleHolderStates[notice.service];
          state.known = true;
          state.generation = notice.generation;
          state.isHolder = notice.isHolder;
          target->singleHolder(notice.service, notice.generation, notice.isHolder);
          break;
        }
      case ContainerTopic::datacenterUniqueTag:
        {
          if ((terminal - args) != 1)
          {
            break;
          }

          parameters.datacenterUniqueTag = *args;
          break;
        }
      case ContainerTopic::message:
        {
          target->messageFromProdigy(message);
          break;
        }
      case ContainerTopic::statistics:
        {
          // statistics is a container->neuron path and should not arrive from neuron.
          break;
        }
      case ContainerTopic::taskResult:
        {
          // taskResult is a container->neuron path and should not arrive from neuron.
          break;
        }
      case ContainerTopic::resourceDeltaAck:
        {
          // Retired; never reused.
          break;
        }
      case ContainerTopic::credentialsRefresh:
        {
          if (args >= terminal)
          {
            // Empty payload is ack semantics in the container->neuron direction;
            // inbound empty refresh from neuron is ignored.
            break;
          }

          CredentialDelta delta;
          if (ProdigyWire::deserializeCredentialDeltaFramePayload(args, uint64_t(terminal - args), delta))
          {
            TlsResumptionApplyAck result = {};
            bool hasTypedResumptionAck = applyCredentialDeltaLocally(delta, result);
            if (hasTypedResumptionAck)
            {
              acknowledgeCredentialsRefresh(result);
            }
            target->credentialsRefresh(delta);
          }

          break;
        }
      case ContainerTopic::nametagSourceBaseline:
        {
          String encoded = {}; Message::extractToStringView(args, encoded);
          ProdigyNametagSourceBaselineEnvelope envelope = {};
          if (args == terminal && BitseryEngine::deserializeSafe(encoded, envelope) &&
              prodigyNametagSourceBaselineEnvelopeValid(envelope) &&
              (envelope.direction == ProdigyNametagSourceBaselineDirection::execute ||
               envelope.direction == ProdigyNametagSourceBaselineDirection::query) &&
              envelope.command.probeDeploymentID == parameters.deploymentID)
            (void)target->nametagSourceBaseline(envelope);
          break;
        }
      case ContainerTopic::statefulMemberRetired:
        {
          ProdigyStatefulMemberRetirementNotice notice = {};
          if (ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(args, uint64_t(terminal - args), notice) &&
              target->statefulMemberRetired(notice))
            (void)acknowledgeStatefulMemberRetirement(notice);
          break;
        }
      case ContainerTopic::wormholesRefresh:
        {
          if (args >= terminal)
          {
            break;
          }

          String serializedWormholes = {};
          Message::extractToStringView(args, serializedWormholes);

          Vector<Wormhole> wormholes = {};
          if (BitseryEngine::deserializeSafe(serializedWormholes, wormholes))
          {
            parameters.wormholes = wormholes;
            target->wormholesRefresh(wormholes);
          }

          break;
        }
    }
  }

  void recvHandler(void *socket, int result)
  {
    neuron.pendingRecv = false;

    if (unlikely(result <= 0))
    {
      socketFailed(&neuron);
    }
    else
    {
      const uint64_t remaining = neuron.rBuffer.remainingCapacity();
      if (uint64_t(result) > remaining)
      {
        basics_log("NeuronHub::recv overflow result=%d remaining=%llu fd=%d fslot=%d\n",
                   result,
                   (unsigned long long)remaining,
                   neuron.fd,
                   neuron.fslot);
        neuron.rBuffer.clear();
        socketFailed(&neuron);
        return;
      }

      neuron.rBuffer.advance(result);

      neuron.extractMessagesUnsafe<Message>([&](Message *message) -> void {
        neuronHandler(message);
      });

      if (neuron.wBuffer.outstandingBytes() > 0)
      {
        queueSendToNeuron();
      }

      Ring::queueRecv(&neuron);
    }
  }

  void sendHandler(void *socket, int result)
  {
    if (socket != static_cast<void *>(&neuron))
    {
      return;
    }

    if (neuron.pendingSend == false)
    {
      // Ignore stale/duplicate send completions from prior socket generations.
      return;
    }

    neuron.pendingSend = false;
    uint32_t submittedBytes = neuron.pendingSendBytes;
    neuron.pendingSendBytes = 0;

    if (unlikely(result <= 0))
    {
      neuron.wBuffer.noteSendCompleted();
      // Failed sends can leave a partial frame at head. Drop it before reconnect.
      neuron.wBuffer.clear();
      socketFailed(&neuron);
      return;
    }

    if (submittedBytes == 0 || uint32_t(result) > submittedBytes)
    {
      const uint64_t outstanding = neuron.wBuffer.outstandingBytes();
      basics_log("NeuronHub::send overflow result=%d outstanding=%llu fd=%d fslot=%d\n",
                 result,
                 (unsigned long long)outstanding,
                 neuron.fd,
                 neuron.fslot);
      neuron.wBuffer.noteSendCompleted();
      neuron.wBuffer.clear();
      socketFailed(&neuron);
      return;
    }

    neuron.wBuffer.consume(result, false);
    neuron.wBuffer.noteSendCompleted();
    if (neuron.wBuffer.outstandingBytes() > 0)
    {
      queueSendToNeuron();
    }
  }

  void acceptHandler(void *socket, int fslot)
  {
    if (socket != static_cast<void *>(&soc))
    {
      if (fslot >= 0)
      {
        Ring::queueCloseRaw(fslot);
      }
      return;
    }

    listenerAcceptPending = false;
    if (fslot >= 0)
    {
      if (Ring::socketIsClosing(&neuron))
      {
        if (pendingAcceptedNeuronSlot >= 0)
        {
          Ring::queueCloseRaw(fslot);
        }
        else
        {
          pendingAcceptedNeuronSlot = fslot;
        }
        return;
      }

      if (neuron.isFixedFile && neuron.fslot >= 0)
      {
        Ring::queueCloseRaw(fslot);
        return;
      }

      activateAcceptedNeuron(fslot);
    }
    else
    {
      queueNeuronAcceptIfNeeded();
    }
  }

  void closeHandler(void *socket) override
  {
    if (socket != static_cast<void *>(&neuron))
    {
      return;
    }

    neuron.reset();
    neuron.fslot = -1;
    neuron.isFixedFile = false;
    neuronInstalled = false;

    if (pendingAcceptedNeuronSlot >= 0)
    {
      const int fslot = pendingAcceptedNeuronSlot;
      pendingAcceptedNeuronSlot = -1;
      activateAcceptedNeuron(fslot);
    }
    else
    {
      queueNeuronAcceptIfNeeded();
    }
  }

  void shutdown(void)
  {
    Guardian::signalHandler(SIGINT, NULL, NULL);
  }

  void socketFailed(void *socket)
  {
    if (socket != static_cast<void *>(&neuron))
    {
      return;
    }

    if (Ring::socketIsClosing(&neuron))
    {
      return;
    }

    if (neuron.isFixedFile)
    {
      if (neuron.fslot >= 0)
      {
        Ring::queueClose(&neuron);
      }
    }
    else if (neuron.fd >= 0)
    {
      basics_log("NeuronHub::socketFailed expected fixed-file neuron fd=%d fslot=%d isFixed=%d\n",
                 neuron.fd, neuron.fslot, int(neuron.isFixedFile));
      std::abort();
    }

    neuronInstalled = false;
    queueNeuronAcceptIfNeeded();
  }

  NeuronHub(NeuronHubDispatch *_target)
      : target(_target)
  {
    RingDispatcher::installMultiplexer(this);

    soc.fd = prodigyNeuronHubListenerFDFromEnvironment();
    if (soc.fd < 0)
    {
      basics_log("NeuronHub missing or invalid PRODIGY_NEURON_LISTENER_FD\n");
      std::abort();
    }
    soc.isPair = false;
    soc.isFixedFile = false;
    neuron.rBuffer.reserve(8_KB);
    neuron.wBuffer.reserve(16_KB);
  }
};
