#include <networking/includes.h>
#include <services/debug.h>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/pool.h>
#include <networking/ring.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/sdk/cpp/opinionated/aegis_stream.h>
#include <prodigy/neuron.hub.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <sys/un.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/eventfd.h>
#include <prodigy/dev/tests/test_scratch.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

class TestNeuronHubDispatch final : public NeuronHubDispatch {
public:

  void beginShutdown(void) override
  {}
};

class NeuronHubReconnectTimeout final : public TimeoutDispatcher {
public:

  void dispatchTimeout(TimeoutPacket *) override
  {
    Ring::exit = true;
  }
};

static bool neuronHubReplayContainsReadyTopics(const uint8_t *bytes, size_t size)
{
  bool healthy = false;
  bool runtimeReady = false;
  size_t offset = 0;
  while (offset + Message::headerBytes <= size)
  {
    Message frame = {};
    std::memcpy(&frame, bytes + offset, Message::headerBytes);
    if (frame.size < Message::headerBytes || (frame.size & 15) != 0 || frame.size > size - offset)
    {
      return false;
    }

    healthy |= ContainerTopic(frame.topic) == ContainerTopic::healthy;
    runtimeReady |= ContainerTopic(frame.topic) == ContainerTopic::runtimeReady;
    offset += frame.size;
  }

  return offset == size && healthy && runtimeReady;
}

class TestNeuronControlRuntime final : public Neuron {
public:

  using Neuron::queueNeuronStateUpload;

  uint32_t rawPollCompletions = 0;
  uint32_t closeCompletions = 0;
  uint32_t stopAfterCloseCompletions = 0;

  void closeHandler(void *socket) override
  {
    Neuron::closeHandler(socket);
    closeCompletions += 1;
    if (stopAfterCloseCompletions != 0 && closeCompletions >= stopAfterCloseCompletions)
    {
      Ring::exit = true;
    }
  }

  void rawFDPollHandler(void *owner, uint64_t generation, uint64_t ticket, int result) override
  {
    Neuron::rawFDPollHandler(owner, generation, ticket, result);
    rawPollCompletions += 1;
    Ring::exit = true;
  }

  bool inventoryComplete = false;

  bool liveContainerInventoryComplete(String& failure) const override
  {
    return inventoryComplete || Neuron::liveContainerInventoryComplete(failure);
  }

  void pushContainer(Container *container) override
  {
    (void)container;
  }

  void popContainer(Container *container) override
  {
    (void)container;
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    return true;
  }

  void testRetireBrainControlStream(NeuronBrainControlStream *stream)
  {
    retireBrainControlStream(stream, "unit-test");
  }

  bool testHasClosingBrainControl(NeuronBrainControlStream *stream) const
  {
    return closingBrainControls.contains(stream);
  }

  bool testRawStreamIsActive(Container *container) const
  {
    return rawStreamIsActive(container);
  }

  void testCloseHandler(void *socket)
  {
    closeHandler(socket);
  }

  void testRecvHandler(void *socket, int result)
  {
    recvHandler(socket, result);
  }

  void testConnectHandler(void *socket, int result)
  {
    connectHandler(socket, result);
  }

  void testHoldStartupPairing(uint128_t container, bool held)
  {
    if (held) pendingAdvertisementPairings[container].push_back(String("pairing"_ctv));
    else pendingAdvertisementPairings.erase(container);
  }

  bool testRetireContainerControlBeforeRestart(Container *container)
  {
    return retireContainerControlBeforeRestart(container);
  }
};

class ScopedRing final {
public:

  bool created = false;

  ScopedRing()
  {
    if (Ring::getRingFD() <= 0)
    {
      Ring::createRing(8, 8, 32, 32, -1, -1, 0);
      created = true;
    }
  }

  ~ScopedRing()
  {
    if (created)
    {
      Ring::shutdownForExec();
    }
  }
};

// A process writes the container root files only while "/" is the root the
// container child recorded after pivot_root. This unit runs on the host, so
// the shared test guard has also kept Guardian off the host's /crashreport.txt.
static void testContainerRootFilesNeedTheRecordedRoot(TestSuite& suite)
{
  const char *guardian = getenv("BASICS_DISABLE_GUARDIAN_TERMINATE_SIGNALS");
  suite.expect(guardian != nullptr && strcmp(guardian, "1") == 0, "container_root_files_test_guard_keeps_guardian_off_host_root");

  const char *inherited = getenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT);
  std::string saved = inherited ? inherited : "";
  const bool hadInherited = inherited != nullptr;

  unsetenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT);
  suite.expect(prodigyProcessIsInsideItsContainerRoot() == 0, "container_root_files_refused_without_record");

  setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT, "", 1);
  suite.expect(prodigyProcessIsInsideItsContainerRoot() == 0, "container_root_files_refused_with_empty_record");

  char identity[64] = {};
  suite.expect(prodigyFormatContainerRootIdentity(identity, sizeof(identity)) != 0, "container_root_files_identity_formats");

  std::string other = std::string(identity) + "0";
  setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT, other.c_str(), 1);
  suite.expect(prodigyProcessIsInsideItsContainerRoot() == 0, "container_root_files_refused_for_another_root");

  setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT, identity, 1);
  suite.expect(prodigyProcessIsInsideItsContainerRoot() != 0, "container_root_files_allowed_for_recorded_root");

  if (hadInherited) setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT, saved.c_str(), 1);
  else unsetenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT);
}

static void testNeuronHubCanQueueToNeuron(TestSuite& suite)
{
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, true, 7), "neuron_hub_can_queue_when_fixed_file_is_live");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(true, true, 7) == false, "neuron_hub_rejects_closing_stream");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, false, 7) == false, "neuron_hub_rejects_non_fixed_stream");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, true, -1) == false, "neuron_hub_rejects_missing_fixed_slot");
}

static void testNeuronHubFlushesBufferedFramesWhenNeuronBecomesSendable(TestSuite& suite)
{
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 1),
      "neuron_hub_flushes_buffered_frame_once_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 128),
      "neuron_hub_flushes_multiple_buffered_bytes_once_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(false, false, 128) == false,
      "neuron_hub_does_not_flush_before_stream_is_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, true, 128) == false,
      "neuron_hub_does_not_double_queue_while_send_is_pending");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 0) == false,
      "neuron_hub_does_not_flush_empty_buffer");
}

static void testNeuronHubAcceptedReconnectReplaysLatchedReadiness(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  suite.expect(listener >= 0, "neuron_hub_accepted_reconnect_creates_listener");
  if (listener < 0)
  {
    return;
  }

  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  char name[96] = {};
  const int nameLength = snprintf(name, sizeof(name), "prodigy-neuron-hub-unit-%d", int(getpid()));
  suite.expect(nameLength > 0 && size_t(nameLength) + 1 < sizeof(address.sun_path), "neuron_hub_accepted_reconnect_abstract_name_fits");
  if (nameLength <= 0 || size_t(nameLength) + 1 >= sizeof(address.sun_path))
  {
    ::close(listener);
    return;
  }
  address.sun_path[0] = '\0';
  std::memcpy(address.sun_path + 1, name, size_t(nameLength));
  const socklen_t addressLength = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + nameLength);
  const bool listening = ::bind(listener, reinterpret_cast<sockaddr *>(&address), addressLength) == 0 && ::listen(listener, 1) == 0;
  suite.expect(listening, "neuron_hub_accepted_reconnect_binds_listener");
  if (listening == false)
  {
    ::close(listener);
    return;
  }

  char listenerText[32] = {};
  snprintf(listenerText, sizeof(listenerText), "%d", listener);
  const char *existingListenerText = getenv("PRODIGY_NEURON_LISTENER_FD");
  const bool hadListenerText = existingListenerText != nullptr;
  const std::string savedListenerText = existingListenerText ? existingListenerText : "";
  setenv("PRODIGY_NEURON_LISTENER_FD", listenerText, 1);

  RingDispatcher *savedDispatcher = RingDispatcher::dispatcher;
  RingInterface *savedInterfacer = Ring::interfacer;
  RingLifecycle *savedLifecycler = Ring::lifecycler;
  const bool savedExit = Ring::exit;
  const bool savedShuttingDown = Ring::shuttingDown;
  {
    RingDispatcher dispatcher(false);
    RingDispatcher::dispatcher = &dispatcher;
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(64, 64, 8, 4, -1, -1, 8);

    struct Adopter final : ResizeAdopter
    {
      unsigned calls = 0;
      uint64_t pending = 0;
      void resourceDelta(const ProdigyWire::ResourceDelta& request) override
      {
        ++calls;
        pending = request.deltaID;
      }
    } adopter;
    TestNeuronHubDispatch dispatch = {};
    NeuronHub hub(&dispatch);
    hub.afterRing();
    auto frameFor = [](const ProdigyWire::ResourceDelta& delta) {
      String payload, frame;
      if (ProdigyWire::serializeResourceDelta(payload, delta))
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::resourceDelta, payload);
      return frame;
    };
    auto sent = [&](const String& expected) {
      const bool matches = expected.size() && hub.neuron.wBuffer.size() == expected.size() &&
          std::memcmp(hub.neuron.wBuffer.data(), expected.data(), expected.size()) == 0;
      hub.neuron.wBuffer.clear();
      return matches;
    };

    // Before an adopter registers, a request changes the grant without a reply.
    ProdigyWire::ResourceDelta request = {};
    request.deltaID = 40;
    request.nLogicalCores = 2;
    request.cpuMillis = 2000;
    request.lowCPU = 2;
    request.highCPU = 3;
    request.memoryMB = 1024;
    request.storageMB = 4096;
    String first = frameFor(request);
    if (first.size()) hub.neuronHandler(reinterpret_cast<Message *>(first.data()));
    suite.expect(first.size() && hub.parameters.nLogicalCores == 2 && hub.parameters.memoryMB == 1024 &&
                     hub.parameters.storageMB == 4096 && hub.neuron.wBuffer.size() == 0,
                 "neuron_hub_undeclared_resize_applies_without_answer");

    suite.expect(hub.registerResizeAdopter(&adopter, 45), "neuron_hub_registers_resize_adopter");
    hub.signalReady();
    hub.signalRuntimeReady();
    hub.neuron.wBuffer.clear();
    request.deltaID = 41;
    request.nLogicalCores = 6;
    request.cpuMillis = 6000;
    request.highCPU = 7;
    request.memoryMB = 2048;
    request.storageMB = 8192;
    String frame = frameFor(request);
    auto deliver = [&] {
      if (frame.size()) hub.neuronHandler(reinterpret_cast<Message *>(frame.data()));
    };
    deliver();
    auto reply = request;
    reply.phase = ProdigyWire::ResourceDeltaPhase::deferred;
    reply.reason.assign("workers quiescing"_ctv);
    const String deferred = frameFor(reply);
    suite.expect(adopter.calls == 1 && adopter.pending == request.deltaID &&
                     !hub.adoptResourceDelta(40, 5, 5000, 2048, 8192) &&
                     hub.deferResourceDelta(adopter.pending, reply.reason) && sent(deferred) &&
                     hub.parameters.memoryMB == 1024 && hub.parameters.nLogicalCores == 2,
                 "neuron_hub_deferred_resize_preserves_grant_and_refuses_stale_adoption");
    deliver();
    suite.expect(adopter.calls == 1 && sent(deferred), "neuron_hub_duplicate_replays_deferred_without_dispatch");
    reply.phase = ProdigyWire::ResourceDeltaPhase::adopted;
    reply.reason.clear();
    reply.nLogicalCores = 5;
    reply.cpuMillis = 5000;
    const String adopted = frameFor(reply);
    suite.expect(hub.adoptResourceDelta(adopter.pending, 5, 5000, 2048, 8192) && sent(adopted) &&
                     hub.parameters.nLogicalCores == 5 && hub.parameters.memoryMB == 2048 &&
                     hub.parameters.storageMB == 8192 && hub.parameters.lowCPU == 2 && hub.parameters.highCPU == 7,
                 "neuron_hub_late_adoption_installs_reported_grant");
    deliver();
    suite.expect(adopter.calls == 1 && sent(adopted), "neuron_hub_duplicate_replays_latest_adoption");

    int client = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const bool connected = client >= 0 &&
        ::connect(client, reinterpret_cast<sockaddr *>(&address), addressLength) == 0;
    suite.expect(connected, "neuron_hub_accepted_reconnect_connects_new_control_stream");
    if (connected)
    {
      NeuronHubReconnectTimeout timeout;
      TimeoutPacket deadline = {};
      deadline.dispatcher = &timeout;
      deadline.setTimeoutMs(500);
      Ring::queueTimeout(&deadline);
      Ring::start();

      uint8_t replay[256] = {};
      size_t replaySize = 0;
      while (replaySize < sizeof(replay))
      {
        const ssize_t received = ::recv(client, replay + replaySize, sizeof(replay) - replaySize, MSG_DONTWAIT);
        if (received <= 0)
        {
          break;
        }
        replaySize += size_t(received);
      }
      suite.expect(neuronHubReplayContainsReadyTopics(replay, replaySize),
                   "neuron_hub_accepted_reconnect_replays_latched_healthy_and_runtime_ready");
      String declaration, expected;
      const bool encoded = ProdigyWire::serializeResizeAdoptionDeclaration(declaration, {true, 45}) &&
          ProdigyWire::constructPackedFrame(expected, ContainerTopic::healthy, declaration);
      expected.append(adopted);
      suite.expect(encoded && ProdigyWire::constructPackedFrame(expected, ContainerTopic::runtimeReady, String{}) &&
                       replaySize == expected.size() && std::memcmp(replay, expected.data(), replaySize) == 0,
                   "neuron_hub_reconnect_replays_only_latest_adoption_after_declared_ready");
      ::close(client);
    }
    else if (client >= 0)
    {
      ::close(client);
    }

    Ring::shutdownForExec();
  }

  RingDispatcher::dispatcher = savedDispatcher;
  Ring::interfacer = savedInterfacer;
  Ring::lifecycler = savedLifecycler;
  Ring::exit = savedExit;
  Ring::shuttingDown = savedShuttingDown;
  if (hadListenerText)
  {
    setenv("PRODIGY_NEURON_LISTENER_FD", savedListenerText.c_str(), 1);
  }
  else
  {
    unsetenv("PRODIGY_NEURON_LISTENER_FD");
  }
}

static void testNeuronHubRetainsBuffersUntilCloseRetirement(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-neuron-hub-retirement-XXXXXX");
  char *path = pathTemplate.data();
  int pathFD = ::mkstemp(path);
  if (pathFD >= 0)
  {
    ::close(pathFD);
    ::unlink(path);
  }
  strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
  const bool listenerReady = listener >= 0 &&
      ::bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 4) == 0;
  suite.expect(listenerReady, "neuron_hub_retirement_creates_listener");
  if (listenerReady == false)
  {
    if (listener >= 0)
    {
      ::close(listener);
    }
    ::unlink(path);
    return;
  }

  String listenerText = {};
  listenerText.assignItoa(listener);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);

  TestNeuronHubDispatch dispatch = {};
  NeuronHub hub(&dispatch);
  int sockets[2] = {-1, -1};
  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "neuron_hub_retirement_creates_control_pair");
  if (sockets[0] >= 0)
  {
    hub.neuron.setUnixPairHalf(sockets[0]);
    Ring::installFDIntoFixedFileSlot(&hub.neuron);
    hub.neuron.rBuffer.reserve(64);
    hub.neuron.wBuffer.append("pending", 7);
    Ring::queueRecv(&hub.neuron);
    Ring::queueSend(&hub.neuron);
    const uint64_t activeGeneration = hub.neuron.ioGeneration;
    const uint64_t receiveCapacity = hub.neuron.rBuffer.remainingCapacity();

    hub.socketFailed(&hub.neuron);

    suite.expect(Ring::socketIsClosing(&hub.neuron), "neuron_hub_retirement_queues_identity_close");
    suite.expect(hub.neuron.ioGeneration == activeGeneration + 1, "neuron_hub_retirement_does_not_reset_before_close");
    suite.expect(hub.neuron.wBuffer.outstandingBytes() == 7, "neuron_hub_retirement_preserves_send_storage_until_cqe");
    suite.expect(hub.neuron.rBuffer.remainingCapacity() == receiveCapacity, "neuron_hub_retirement_preserves_recv_storage_until_cqe");
  }

  if (sockets[1] >= 0)
  {
    ::close(sockets[1]);
  }
  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  ::unlink(path);
  ::close(listener);
}

static void testNeuronResourceObservationReply(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &runtime;

  NeuronBrainControlStream control = {};
  control.connected = true;
  control.isFixedFile = true;
  control.fslot = 0;
  control.pendingSend = true; // Capture frames without scheduling host I/O.
  runtime.brain = &control;

  Container container = {};
  container.plan.uuid = 0x7a590001;
  container.plan.config.nLogicalCores = 1;
  container.plan.config.memoryMB = 512;
  container.plan.config.storageMB = 0;
  // The container sent its ready frame without declaring resize adoption:
  // the Neuron's own step answers. (A resize sent before the first ready
  // frame waits for it.)
  container.resizeDeclarationSeen = true;
  runtime.containers.insert_or_assign(container.plan.uuid, &container);

  auto sendCommand = [&](uint8_t observationVersion) -> void {
    String command = {};
    if (observationVersion == 0)
      Message::construct(command, NeuronTopic::adjustContainerResources, container.plan.uuid,
                         uint16_t(1), uint32_t(512), uint32_t(0), false, uint32_t(0));
    else
      Message::construct(command, NeuronTopic::adjustContainerResources, container.plan.uuid,
                         uint16_t(1), uint32_t(512), uint32_t(0), false, uint32_t(0),
                         observationVersion);
    runtime.neuronHandler(reinterpret_cast<Message *>(command.data()));
  };
  auto replies = [&]() -> uint32_t {
    uint32_t count = 0;
    size_t offset = 0;
    while (offset + Message::headerBytes <= control.wBuffer.size())
    {
      Message *message = reinterpret_cast<Message *>(control.wBuffer.data() + offset);
      if (message->size < Message::headerBytes || message->size > control.wBuffer.size() - offset)
        return UINT32_MAX;
      count += NeuronTopic(message->topic) == NeuronTopic::adjustContainerResources;
      offset += message->size;
    }
    return offset == control.wBuffer.size() ? count : UINT32_MAX;
  };

  sendCommand(0);
  suite.expect(control.wBuffer.empty() && container.plan.config.storageMB == 0,
               "neuron_resource_legacy_zero_storage_failure_has_no_reply_or_runtime_effect");

  sendCommand(1);
  bool replyValid = replies() == 1;
  if (replyValid)
  {
    Message *message = reinterpret_cast<Message *>(control.wBuffer.data());
    replyValid &= ProdigyIngressValidation::validateNeuronPayloadForBrain(
        message->topic, message->args, message->terminal());
    uint8_t *args = message->args;
    uint8_t version = 0, success = 1;
    uint128_t uuid = 0;
    uint16_t cores = 0;
    uint32_t memoryMB = 0, storageMB = UINT32_MAX;
    Message::extractArg<ArgumentNature::fixed>(args, version);
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    Message::extractArg<ArgumentNature::fixed>(args, cores);
    Message::extractArg<ArgumentNature::fixed>(args, memoryMB);
    Message::extractArg<ArgumentNature::fixed>(args, storageMB);
    Message::extractArg<ArgumentNature::fixed>(args, success);
    replyValid &= args == message->terminal() && version == 1 && uuid == container.plan.uuid &&
                  cores == uint16_t(applicationSharedCPUCoreHint(container.plan.config)) &&
                  memoryMB == 512 && storageMB == 0 && success == 0;
  }
  suite.expect(replyValid && container.wBuffer.empty(),
               "neuron_resource_observation_reply_reports_failed_zero_storage_without_container_effect");

  control.wBuffer.clear();
  sendCommand(2);
  suite.expect(control.wBuffer.empty() && container.plan.config.storageMB == 0,
               "neuron_resource_unknown_observation_flag_has_no_action_or_reply");

  // Neither stack fixture is owned by Neuron after this point.
  runtime.containers.erase(container.plan.uuid);
  runtime.brain = nullptr;
  thisNeuron = previousNeuron;
}

static void testNeuronRetiredBrainCloseDoesNotDeleteReplacement(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};

  NeuronBrainControlStream *retired = new NeuronBrainControlStream();
  retired->connected = false;
  retired->isFixedFile = true;
  retired->fslot = -1;
  retired->pendingRecv = true;
  runtime.brain = retired;

  runtime.testRetireBrainControlStream(retired);
  suite.expect(runtime.brain == nullptr, "neuron_control_retires_replaced_brain_stream");
  suite.expect(runtime.testHasClosingBrainControl(retired), "neuron_control_tracks_retired_brain_stream_until_close");

  NeuronBrainControlStream *replacement = new NeuronBrainControlStream();
  replacement->connected = true;
  runtime.brain = replacement;

  runtime.testCloseHandler(retired);
  suite.expect(runtime.brain == replacement, "neuron_control_retired_close_does_not_delete_replacement");
  suite.expect(runtime.testHasClosingBrainControl(retired) == false, "neuron_control_drops_retired_stream_after_close");

  replacement->isFixedFile = false;
  replacement->fd = -1;
  replacement->fslot = -1;
  runtime.testCloseHandler(replacement);
  suite.expect(runtime.brain == nullptr, "neuron_control_current_close_still_clears_current_stream");
}

static void testNeuronActiveBrainCloseRetainsPendingStreamUntilRecvDrain(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};

  NeuronBrainControlStream *active = new NeuronBrainControlStream();
  active->connected = true;
  active->pendingRecv = true;
  runtime.brain = active;

  runtime.testCloseHandler(active);
  suite.expect(runtime.brain == nullptr, "neuron_control_active_close_clears_current_stream");
  bool retained = runtime.testHasClosingBrainControl(active);
  suite.expect(retained, "neuron_control_active_close_retains_pending_stream");

  NeuronBrainControlStream *replacement = new NeuronBrainControlStream();
  replacement->connected = true;
  runtime.brain = replacement;

  if (retained)
  {
    runtime.testRecvHandler(active, -ECONNRESET);
    suite.expect(runtime.brain == replacement, "neuron_control_stale_recv_does_not_close_replacement");
    suite.expect(runtime.testHasClosingBrainControl(active) == false, "neuron_control_stale_recv_releases_retained_stream");
  }

  replacement->isFixedFile = false;
  replacement->fd = -1;
  replacement->fslot = -1;
  runtime.testCloseHandler(replacement);
  suite.expect(runtime.brain == nullptr, "neuron_control_replacement_close_clears_current_stream");
}

static void testContainerRestartWaitsForControlRetirement(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  Container container = {};
  int sockets[2] = {-1, -1};

  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "container_restart_retirement_creates_socket_pair");
  if (sockets[0] < 0)
  {
    return;
  }

  container.setUnixPairHalf(sockets[0]);
  Ring::installFDIntoFixedFileSlot(&container);
  container.rBuffer.reserve(64);
  container.wBuffer.append("pending", 7);
  Ring::queueRecv(&container);
  Ring::queueSend(&container);

  suite.expect(runtime.testRetireContainerControlBeforeRestart(&container), "container_restart_retirement_defers_live_control_stream");
  suite.expect(container.restartAfterClose, "container_restart_retirement_records_deferred_restart");
  suite.expect(Ring::socketIsClosing(&container), "container_restart_retirement_queues_identity_close");
  suite.expect(container.wBuffer.outstandingBytes() == 7, "container_restart_retirement_preserves_send_storage_until_cqe");
  suite.expect(container.rBuffer.remainingCapacity() == 64, "container_restart_retirement_preserves_recv_storage_until_cqe");

  ::close(sockets[1]);
}

static void testContainerUnixSocketRecreate(TestSuite& suite)
{
  Container container = {};
  suite.expect(container.fd == -1,
               "container_default_does_not_eagerly_allocate_control_socket");

  container.setSocketPath("/tmp/prodigy-neuron-hub-unit.sock");
  container.recreateSocket();
  int actualDomain = AF_UNSPEC;
  int actualType = 0;
  socklen_t actualDomainLength = sizeof(actualDomain);
  socklen_t actualTypeLength = sizeof(actualType);
  const bool validUnixStream = container.fd >= 0 &&
                               ::getsockopt(container.fd, SOL_SOCKET, SO_DOMAIN, &actualDomain, &actualDomainLength) == 0 &&
                               actualDomainLength == sizeof(actualDomain) && actualDomain == AF_UNIX &&
                               ::getsockopt(container.fd, SOL_SOCKET, SO_TYPE, &actualType, &actualTypeLength) == 0 &&
                               actualTypeLength == sizeof(actualType) && actualType == SOCK_STREAM;
  suite.expect(validUnixStream,
               "container_recreate_socket_opens_unix_stream_after_control_close");
  if (container.fd >= 0)
  {
    ::close(container.fd);
    container.fd = -1;
  }
}

static void testContainerControlExecQuiesce(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  RingInterface *previousInterfacer = Ring::interfacer;
  thisNeuron = &runtime;
  Ring::interfacer = &runtime;

  int socketPair[2] = {-1, -1};
  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, socketPair) == 0,
               "container_control_exec_quiesce_creates_socketpair");
  if (socketPair[0] < 0)
  {
    Ring::interfacer = previousInterfacer;
    thisNeuron = previousNeuron;
    return;
  }

  Container retained = {};
  retained.plan.uuid = 993;
  retained.pid = ::getpid();
  retained.neuronListenerPath.assign("/tmp/prodigy-neuron-control-reconnect-unit"_ctv);
  runtime.containers.insert_or_assign(retained.plan.uuid, &retained);

  // An ordinary live close still recreates and queues the addressful control
  // stream. Bundle exec must suppress only this rearm, not normal recovery.
  runtime.testCloseHandler(&retained);
  suite.expect(runtime.testRawStreamIsActive(&retained) && retained.pendingConnectUserData != 0,
               "container_control_exec_quiesce_normal_close_rearms_connect");
  runtime.closeCompletions = 0;

  Container draining = {};
  draining.plan.uuid = 994;
  draining.pid = ::getpid();
  draining.fd = socketPair[0];
  Ring::installFDIntoFixedFileSlot(&draining);
  runtime.containers.insert_or_assign(draining.plan.uuid, &draining);
  Ring::queueRecv(&draining);
  suite.expect(runtime.testRawStreamIsActive(&draining) && draining.pendingRecv,
               "container_control_exec_quiesce_arms_real_control_recv");

  NeuronBase *bundleExecNeuron = &runtime;
  suite.expect(bundleExecNeuron->quiesceContainerControlSocketsForBundleExec() == false,
               "container_control_exec_quiesce_base_dispatch_starts_latch_and_waits_for_close_cqe");
  const int closingFD = retained.fd;
  const uint64_t closingConnectUserData = retained.pendingConnectUserData;
  const bool closing = Ring::socketIsClosing(&retained);
  runtime.testConnectHandler(&retained, -ECONNREFUSED);
  suite.expect(closing && Ring::socketIsClosing(&retained) && retained.fd == closingFD &&
                   retained.pendingConnectUserData == closingConnectUserData,
               "container_control_exec_quiesce_blocks_connect_failure_rearm_after_close_queued");

  suite.expect(runtime.quiesceContainerControlSocketsForBundleExec() == false,
               "container_control_exec_quiesce_waits_for_control_close_cqe");
  suite.expect(Ring::socketIsClosing(&retained) && Ring::socketIsClosing(&draining) &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end() &&
                   runtime.containers.find(draining.plan.uuid) != runtime.containers.end() &&
                   retained.pid == ::getpid() && draining.pid == ::getpid(),
               "container_control_exec_quiesce_preserves_live_container_owner");

  runtime.stopAfterCloseCompletions = 2;
  Ring::exit = false;
  Ring::start();
  Ring::exit = false;
  suite.expect(runtime.closeCompletions == 2 && runtime.testRawStreamIsActive(&retained) == false &&
                   runtime.testRawStreamIsActive(&draining) == false && retained.pendingConnectUserData == 0 &&
                   draining.pendingRecv == false,
               "container_control_exec_quiesce_drains_cancelled_control_operations");
  suite.expect(runtime.quiesceContainerControlSocketsForBundleExec() &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end() &&
                   runtime.containers.find(draining.plan.uuid) != runtime.containers.end() &&
                   retained.pid == ::getpid() && draining.pid == ::getpid(),
               "container_control_exec_quiesce_finishes_without_reopening_or_destroying");

  Container pendingDestroy = {};
  pendingDestroy.plan.uuid = 995;
  pendingDestroy.pendingDestroy = true;
  pendingDestroy.waitidPending = true;
  runtime.containers.insert_or_assign(pendingDestroy.plan.uuid, &pendingDestroy);
  runtime.testCloseHandler(&pendingDestroy);
  suite.expect(pendingDestroy.destroyCloseCompleted &&
                   runtime.containers.find(pendingDestroy.plan.uuid) != runtime.containers.end(),
               "container_control_exec_quiesce_preserves_pending_destroy_close_ack");

  runtime.testCloseHandler(&retained);
  suite.expect(runtime.testRawStreamIsActive(&retained) == false,
               "container_control_exec_quiesce_blocks_close_reconnect_after_drain");

  runtime.containers.erase(retained.plan.uuid);
  runtime.containers.erase(draining.plan.uuid);
  runtime.containers.erase(pendingDestroy.plan.uuid);
  ::close(socketPair[1]);
  Ring::interfacer = previousInterfacer;
  thisNeuron = previousNeuron;
}

static void testRetainedNonChildPidfdExecQuiesce(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &runtime;

  Container retained = {};
  retained.plan.uuid = 991;
  int retainedPidfd[2] = {-1, -1};
  suite.expect(::pipe2(retainedPidfd, O_CLOEXEC) == 0,
               "retained_pidfd_exec_quiesce_creates_liveness_pipe");
  if (retainedPidfd[0] < 0)
  {
    thisNeuron = previousNeuron;
    return;
  }

  retained.pid = 9911;
  retained.pidfd = retainedPidfd[0];
  retained.waitidPending = true;
  retained.nonChildPidfdLiveness = true;
  runtime.containers.insert_or_assign(retained.plan.uuid, &retained);

  RingInterface *previousInterfacer = Ring::interfacer;
  Ring::interfacer = &runtime;
  retained.nonChildPidfdTicket = Ring::queueRawFDPoll(
      &retained, uint64_t(retained.pid), retained.pidfd, POLLIN);
  suite.expect(retained.nonChildPidfdTicket != Ring::invalidRawPollTicket,
               "retained_pidfd_exec_quiesce_arms_real_raw_poll");
  const Ring::RawPollTicket firstTicket = retained.nonChildPidfdTicket;
  if (retained.nonChildPidfdTicket == Ring::invalidRawPollTicket)
  {
    Ring::interfacer = previousInterfacer;
    runtime.containers.erase(retained.plan.uuid);
    ::close(retainedPidfd[0]);
    ::close(retainedPidfd[1]);
    thisNeuron = previousNeuron;
    return;
  }

  Container directChild = {};
  directChild.plan.uuid = 992;
  directChild.pid = 9912;
  directChild.waitidPending = true;
  directChild.nonChildPidfdLiveness = false;
  directChild.nonChildPidfdTicket = Ring::invalidRawPollTicket;
  runtime.containers.insert_or_assign(directChild.plan.uuid, &directChild);

  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec() == false,
               "retained_pidfd_exec_quiesce_waits_for_terminal_cqe");
  suite.expect(retained.nonChildPidfdCancellationRequested && retained.nonChildPidfdTicket == firstTicket &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end(),
               "retained_pidfd_exec_quiesce_preserves_live_container_owner");
  suite.expect(directChild.waitidPending && directChild.nonChildPidfdTicket == Ring::invalidRawPollTicket,
               "retained_pidfd_exec_quiesce_leaves_direct_child_waitid_untouched");

  Ring::exit = false;
  Ring::start();
  Ring::exit = false;
  suite.expect(runtime.rawPollCompletions == 1,
               "retained_pidfd_exec_quiesce_dispatches_real_cancel_terminal_cqe");
  suite.expect(retained.nonChildPidfdLiveness == false && retained.waitidPending == false &&
                   retained.pid == 9911 && runtime.containers.find(retained.plan.uuid) != runtime.containers.end(),
               "retained_pidfd_exec_quiesce_cancel_preserves_live_process_plan_and_owner");
  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec(),
               "retained_pidfd_exec_quiesce_completes_after_terminal_cqe");

  retained.nonChildPidfdLiveness = true;
  retained.waitidPending = true;
  retained.nonChildPidfdTicket = 92;
  retained.nonChildPidfdCancellationRequested = false;
  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec() == false &&
                   retained.nonChildPidfdCancellationRequested,
               "retained_pidfd_exec_quiesce_fences_ticket_rearmed_during_retry");
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&retained, uint64_t(retained.pid), firstTicket, -ECANCELED) == false &&
                   retained.nonChildPidfdTicket == 92 && retained.nonChildPidfdLiveness,
               "retained_pidfd_exec_quiesce_ignores_stale_cancel_completion_after_rearm");
  (void)ContainerManager::completeNonChildPidfdPoll(&retained, uint64_t(retained.pid), 92, -ECANCELED);

  runtime.containers.erase(retained.plan.uuid);
  runtime.containers.erase(directChild.plan.uuid);
  Ring::interfacer = previousInterfacer;
  ::close(retainedPidfd[1]);
  thisNeuron = previousNeuron;
}

static void testRetainedNonChildPidfdLiveness(TestSuite& suite)
{
  int childPIDPipe[2] = {-1, -1};
  suite.expect(::pipe2(childPIDPipe, O_CLOEXEC) == 0, "retained_pidfd_creates_pid_pipe");
  if (childPIDPipe[0] < 0)
  {
    return;
  }

  pid_t helper = ::fork();
  suite.expect(helper >= 0, "retained_pidfd_forks_helper");
  if (helper == 0)
  {
    ::close(childPIDPipe[0]);
    pid_t retained = ::fork();
    if (retained == 0)
    {
      ::sleep(1);
      _exit(37);
    }
    (void)::write(childPIDPipe[1], &retained, sizeof(retained));
    _exit(retained > 0 ? 0 : 1);
  }
  ::close(childPIDPipe[1]);
  pid_t retained = -1;
  const ssize_t received = ::read(childPIDPipe[0], &retained, sizeof(retained));
  ::close(childPIDPipe[0]);
  int helperStatus = 0;
  if (helper > 0)
  {
    (void)::waitpid(helper, &helperStatus, 0);
  }
  suite.expect(received == ssize_t(sizeof(retained)) && retained > 0 && WIFEXITED(helperStatus), "retained_pidfd_receives_nonchild_pid");
  if (retained <= 0)
  {
    return;
  }

  int pidfd = int(::syscall(SYS_pidfd_open, retained, 0));
  suite.expect(pidfd >= 0, "retained_pidfd_opens_nonchild_pidfd");
  if (pidfd < 0)
  {
    return;
  }
  siginfo_t unavailable = {};
  suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(pidfd), &unavailable, WEXITED | WNOHANG) < 0 && errno == ECHILD, "retained_pidfd_nonchild_waitid_is_echild");

  struct pollfd poller = {.fd = pidfd, .events = POLLIN, .revents = 0};
  suite.expect(::poll(&poller, 1, 0) == 0, "retained_pidfd_is_pending_while_process_lives");
  poller.revents = 0;
  suite.expect(::poll(&poller, 1, 5000) == 1 && (poller.revents & POLLIN), "retained_pidfd_signals_exit");

  Container observed = {};
  observed.pid = retained;
  observed.pidfd = pidfd;
  observed.waitidPending = true;
  observed.nonChildPidfdLiveness = true;
  observed.nonChildPidfdTicket = 77;
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&observed, uint64_t(retained), 77, POLLIN), "retained_pidfd_marks_exit_without_waitid");
  suite.expect(observed.waitidPending && observed.pidfdExitStatusUnknown && observed.infop.si_pid == retained && observed.infop.si_code == 0 && observed.infop.si_status == 0, "retained_pidfd_exit_status_remains_unknown");
  int cancellationPidfd = ::dup(observed.pidfd);
  ::close(observed.pidfd);

  Container cancelled = {};
  cancelled.pid = retained;
  cancelled.pidfd = cancellationPidfd;
  cancelled.waitidPending = true;
  cancelled.nonChildPidfdLiveness = true;
  cancelled.nonChildPidfdTicket = 78;
  int invalidPidfd = ::dup(cancelled.pidfd);
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&cancelled, uint64_t(retained), 78, -ECANCELED) == false, "retained_pidfd_cancellation_is_not_exit");
  suite.expect(cancelled.waitidPending == false && cancelled.nonChildPidfdTicket == Ring::invalidRawPollTicket && cancelled.pidfd == -1, "retained_pidfd_cancellation_releases_after_terminal_callback");

  Container invalidReadiness = {};
  invalidReadiness.pid = retained;
  invalidReadiness.pidfd = invalidPidfd;
  invalidReadiness.waitidPending = true;
  invalidReadiness.nonChildPidfdLiveness = true;
  invalidReadiness.nonChildPidfdTicket = 79;
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&invalidReadiness, uint64_t(retained), 79, POLLERR) == false, "retained_pidfd_nonreadiness_is_not_exit");
  suite.expect(invalidReadiness.waitidPending && invalidReadiness.nonChildPidfdLiveness && invalidReadiness.nonChildPidfdTicket == Ring::invalidRawPollTicket && invalidReadiness.pidfdExitStatusUnknown == false, "retained_pidfd_nonreadiness_retains_owner");
  ::close(invalidPidfd);

  pid_t directChild = ::fork();
  suite.expect(directChild >= 0, "retained_pidfd_forks_direct_child");
  if (directChild == 0)
  {
    _exit(19);
  }
  if (directChild > 0)
  {
    int directPidfd = int(::syscall(SYS_pidfd_open, directChild, 0));
    suite.expect(directPidfd >= 0, "retained_pidfd_opens_direct_child_pidfd");
    if (directPidfd >= 0)
    {
      siginfo_t observedChild = {};
      suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(directPidfd), &observedChild, WEXITED | WNOWAIT) == 0 && observedChild.si_pid == directChild, "retained_pidfd_direct_child_is_waitable");
      siginfo_t reapedChild = {};
      suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(directPidfd), &reapedChild, WEXITED) == 0 && reapedChild.si_code == CLD_EXITED && reapedChild.si_status == 19, "retained_pidfd_direct_child_reaps_with_status");
      ::close(directPidfd);
    }
    else
    {
      (void)::waitpid(directChild, nullptr, 0);
    }
  }
}

static void testIsolatedCoreDefragOwnerIgnoresSharedAndRequester(TestSuite& suite)
{
  // Defragmentation moves the owner of an occupied core. A shared-CPU
  // container's lcores[] is never assigned, and the requester may hold a
  // partial probe; neither may be mistaken for the owner and moved.
  Container isolated = {};
  isolated.plan.uuid = 0x7a5d0001;
  isolated.plan.config.nLogicalCores = 2;
  isolated.lcores[0] = 4;
  isolated.lcores[1] = 5;
  isolated.isolatedCoresHeld = true;

  Container shared = {};
  shared.plan.uuid = 0x7a5d0002;
  shared.plan.config.nLogicalCores = 1;
  shared.plan.config.cpuMode = ApplicationCPUMode::shared;
  shared.lcores[0] = 6;

  Container requester = {};
  requester.plan.uuid = 0x7a5d0003;
  requester.plan.config.nLogicalCores = 3;
  requester.lcores[0] = 7;

  bytell_hash_map<uint128_t, Container *> containers;
  containers.insert_or_assign(isolated.plan.uuid, &isolated);
  containers.insert_or_assign(shared.plan.uuid, &shared);
  containers.insert_or_assign(requester.plan.uuid, &requester);

  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 4, &requester) == &isolated,
               "isolated_core_defrag_finds_isolated_span_owner");
  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 6, &requester) == nullptr,
               "isolated_core_defrag_ignores_shared_cpu_container");
  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 7, &requester) == nullptr,
               "isolated_core_defrag_ignores_requester_probe");
  Container released = {};
  released.plan.uuid = 0x7a5d0004;
  released.plan.config.nLogicalCores = 1;
  released.lcores[0] = 4;
  containers.insert_or_assign(released.plan.uuid, &released);
  isolated.isolatedCoresHeld = false;
  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 4, &requester) == nullptr,
               "isolated_core_defrag_ignores_released_spans_stale_lcores");
  Container fresh = {};
  suite.expect(fresh.lcores[0] == 0 && fresh.lcores[255] == 0, "container_lcores_start_zeroed");
}

// The defrag picks one move at a time on Ring and books it around the
// worker's freeze-and-move, so the table always names every core in use.
static void testIsolatedCoreDefragSteps(TestSuite& suite)
{
  auto isolated = [](Container& c, uint128_t uuid, uint16_t low, uint16_t count) {
    c.plan.uuid = uuid;
    c.plan.config.nLogicalCores = count;
    for (uint16_t i = 0; i < count; i++) c.lcores[i] = uint16_t(low + i);
    c.isolatedCoresHeld = true;
  };
  // cores 0-1 reserved; A on 3-4, B on 7-9, C (fixed) on 12, D on 14.
  Container a = {}, b = {}, c = {}, d = {}, requester = {};
  isolated(a, 0x7a5e0001, 3, 2);
  isolated(b, 0x7a5e0002, 7, 3);
  isolated(c, 0x7a5e0003, 12, 1);
  isolated(d, 0x7a5e0004, 14, 1);
  requester.plan.uuid = 0x7a5e0005;
  requester.plan.config.nLogicalCores = 4;
  bytell_hash_map<uint128_t, Container *> containers;
  for (Container *each : {&a, &b, &c, &d, &requester}) containers.insert_or_assign(each->plan.uuid, each);
  uint16_t table[16] = {};
  for (Container *each : {&a, &b, &c, &d})
    for (uint32_t i = 0; i < each->plan.logicalCores(); i++) table[each->lcores[i]] = uint16_t(each->plan.logicalCores());
  auto none = [](const Container *) { return false; };

  ProdigyIsolatedCoreDefragStep step = prodigyNextIsolatedCoreDefragStep(table, 16, 2, containers, &requester, none);
  suite.expect(step.owner == &a && step.from == 3 && step.to == 2 && step.count == 2, "isolated_core_defrag_moves_first_gap");
  prodigyBeginIsolatedCoreMove(table, step);
  suite.expect(table[2] == 2 && table[3] == 2 && table[4] == 2 && a.lcores[0] == 3,
               "isolated_core_defrag_holds_old_and_new_cores_during_a_move");
  prodigyFinishIsolatedCoreMove(table, step, true);
  suite.expect(table[2] == 2 && table[3] == 2 && table[4] == 0 && a.lcores[0] == 2 && a.lcores[1] == 3,
               "isolated_core_defrag_books_an_accepted_move");

  step = prodigyNextIsolatedCoreDefragStep(table, 16, 2, containers, &requester, none);
  suite.expect(step.owner == &b && step.from == 7 && step.to == 4 && step.count == 3, "isolated_core_defrag_moves_next_span");
  prodigyBeginIsolatedCoreMove(table, step);
  suite.expect(table[4] == 3 && table[5] == 3 && table[6] == 3 && table[7] == 3, "isolated_core_defrag_reserves_the_gap");
  prodigyFinishIsolatedCoreMove(table, step, false);
  suite.expect(table[4] == 0 && table[5] == 0 && table[6] == 0 && table[7] == 3 && b.lcores[0] == 7,
               "isolated_core_defrag_frees_the_gap_after_a_refused_move");

  // B refused: it keeps its place; packing resumes after it and C is fixed.
  auto refused = [&](const Container *owner) { return owner == &b || owner == &c; };
  step = prodigyNextIsolatedCoreDefragStep(table, 16, 2, containers, &requester, refused);
  suite.expect(step.owner == &d && step.from == 14 && step.to == 13, "isolated_core_defrag_packs_past_fixed_owners");
  table[13] = 9; // a core in use without an owner span start
  step = prodigyNextIsolatedCoreDefragStep(table, 16, 2, containers, &requester, refused);
  suite.expect(step.owner == nullptr, "isolated_core_defrag_never_moves_over_an_occupied_core");
}

static void testContainerProcessIdentityTracking(TestSuite& suite)
{
  // A restart replaces the process. The old PID entry must not survive, or a
  // reused PID would dereference the container after it is freed.
  TestNeuronControlRuntime runtime = {};
  Container container = {};
  Container other = {};
  runtime.bindContainerProcessID(&container, 4101);
  runtime.bindContainerProcessID(&other, 4201);
  runtime.bindContainerProcessID(&container, 4102);
  auto ownerOf = [&](pid_t pid) -> Container * {
    auto it = runtime.containerByPid.find(pid);
    return it == runtime.containerByPid.end() ? nullptr : it->second;
  };
  suite.expect(runtime.containerByPid.contains(4101) == false && ownerOf(4102) == &container && ownerOf(4201) == &other,
               "neuron_container_pid_rebind_drops_previous_process");
  runtime.bindContainerProcessID(&container, -1);
  suite.expect(runtime.containerByPid.contains(4102) == false && runtime.containerByPid.size() == 1,
               "neuron_container_pid_reset_drops_entry");
  runtime.forgetContainerProcessIDs(&other);
  suite.expect(runtime.containerByPid.empty(), "neuron_container_pid_forget_drops_every_entry");
}

static void testSignalLiveContainerProcessRequiresOwnedProcess(TestSuite& suite)
{
  // Once a container's process is reaped, its raw PID may already name an
  // unrelated process. Signals must go through the pidfd or not at all.
  pid_t child = fork();
  if (child == 0)
  {
    pause();
    _exit(0);
  }
  suite.expect(child > 0, "signal_live_container_process_fixture_forks");
  if (child <= 0)
  {
    return;
  }

  Container container = {};
  container.pid = child;
  container.pidfd = -1;
  container.waitidPending = false;
  suite.expect(ContainerManager::signalLiveContainerProcess(&container, SIGKILL) == false,
               "signal_live_container_process_refuses_reaped_raw_pid");
  int status = 0;
  suite.expect(waitpid(child, &status, WNOHANG) == 0, "signal_live_container_process_leaves_unrelated_pid_alive");

  int pidfd = int(syscall(SYS_pidfd_open, child, 0));
  container.pidfd = pidfd;
  suite.expect(pidfd > 0 && ContainerManager::signalLiveContainerProcess(&container, SIGKILL),
               "signal_live_container_process_signals_through_pidfd");
  suite.expect(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
               "signal_live_container_process_delivers_signal");
  if (pidfd >= 0)
  {
    close(pidfd);
  }
  container.pidfd = -1;
  container.pid = -1;
}

static void testReleaseUnpublishedContainerSocketClosesDescriptor(TestSuite& suite)
{
  // A launch that fails after pushContainer() must not leave the container
  // naming a descriptor (or, through the fd/fslot union, a fixed-file slot).
  int pipeFDs[2] = {-1, -1};
  suite.expect(pipe2(pipeFDs, O_CLOEXEC) == 0, "release_unpublished_socket_fixture_pipe");
  Container container = {};
  container.isFixedFile = false;
  container.fd = pipeFDs[0];
  container.isPair = true;
  ContainerManager::releaseUnpublishedContainerSocket(&container);
  suite.expect(container.fd == -1 && container.isFixedFile == false && container.isPair == false,
               "release_unpublished_socket_clears_descriptor_state");
  suite.expect(fcntl(pipeFDs[0], F_GETFD) == -1 && errno == EBADF, "release_unpublished_socket_closes_descriptor");
  if (pipeFDs[1] >= 0)
  {
    close(pipeFDs[1]);
  }
}

static uint32_t countFrames(String& buffer, uint16_t topic, String *lastPayload = nullptr)
{
  uint32_t count = 0;
  uint8_t *cursor = buffer.data();
  uint8_t *terminal = cursor + buffer.size();
  while (cursor < terminal)
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    if (message->size == 0) break;
    if (message->topic == topic)
    {
      ++count;
      if (lastPayload) lastPayload->assign(reinterpret_cast<const char *>(message->args), uint64_t(message->terminal() - message->args));
    }
    cursor += message->size;
  }
  buffer.clear();
  return count;
}

// The in-tree container hub decodes a retirement notice, hands it to the
// application and acknowledges it only when the application returns true;
// otherwise the application acknowledges it later. A malformed notice never
// reaches the application.
class RetirementHubDispatch final : public NeuronHubDispatch {
public:

  bool acknowledge = false;
  Vector<ProdigyStatefulMemberRetirementNotice> notices;

  void beginShutdown(void) override
  {}

  bool statefulMemberRetired(const ProdigyStatefulMemberRetirementNotice& notice) override
  {
    notices.push_back(notice);
    return acknowledge;
  }
};

static void testNeuronHubStatefulMemberRetired(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-neuron-hub-retired-XXXXXX");
  char *path = pathTemplate.data();
  int pathFD = ::mkstemp(path);
  if (pathFD >= 0)
  {
    ::close(pathFD);
    ::unlink(path);
  }
  strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
  const bool listenerReady = listener >= 0 &&
      ::bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 4) == 0;
  suite.expect(listenerReady, "neuron_hub_retired_creates_listener");
  if (!listenerReady)
  {
    if (listener >= 0) ::close(listener);
    ::unlink(path);
    return;
  }
  String listenerText = {};
  listenerText.assignItoa(listener);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);

  RetirementHubDispatch dispatch = {};
  NeuronHub hub(&dispatch);
  hub.neuron.wBuffer.clear();

  ProdigyStatefulMemberRetirementNotice notice = {};
  notice.sequence = 7;
  notice.containerUUID = uint128_t(0x9801);
  notice.address = (uint128_t(0xFD00) << 112) | 1;
  notice.shardGroup = 2;
  notice.replacementContainerUUID = uint128_t(0x9802);
  notice.replacementAddress = (uint128_t(0xFD00) << 112) | 2;
  String payload = {};
  suite.expect(ProdigyWire::serializeStatefulMemberRetirementNoticePayload(payload, notice), "neuron_hub_retired_fixture");
  ProdigyStatefulMemberRetirementAck ack = {};
  ack.sequence = notice.sequence;
  ack.containerUUID = notice.containerUUID;
  String ackPayload = {}, expectedAckFrame = {};
  ProdigyWire::serializeStatefulMemberRetirementAckPayload(ackPayload, ack);
  ProdigyWire::constructPackedFrame(expectedAckFrame, ContainerTopic::statefulMemberRetired, ackPayload);
  auto deliver = [&](const String& body) {
    String frame = {};
    ProdigyWire::constructPackedFrame(frame, ContainerTopic::statefulMemberRetired, body);
    hub.neuronHandler(reinterpret_cast<Message *>(frame.data()));
  };
  auto sent = [&]() {
    String bytes = {};
    bytes.assign(reinterpret_cast<const char *>(hub.neuron.wBuffer.data()), hub.neuron.wBuffer.size());
    hub.neuron.wBuffer.clear();
    return bytes;
  };

  dispatch.acknowledge = true;
  deliver(payload);
  String acked = sent();
  suite.expect(dispatch.notices.size() == 1 && dispatch.notices[0] == notice,
               "neuron_hub_retired_decodes_the_notice_for_the_application");
  suite.expect(acked.equals(expectedAckFrame), "neuron_hub_retired_acknowledges_when_the_application_applied_it");

  dispatch.acknowledge = false;
  deliver(payload);
  String deferred = sent();
  suite.expect(dispatch.notices.size() == 2 && deferred.size() == 0,
               "neuron_hub_retired_does_not_acknowledge_before_the_application_applied_it");
  suite.expect(hub.acknowledgeStatefulMemberRetirement(dispatch.notices[1]) && sent().equals(expectedAckFrame),
               "neuron_hub_retired_explicit_acknowledgement_matches_the_automatic_one");

  dispatch.acknowledge = true;
  String truncated = payload;
  truncated.resize(truncated.size() - 1);
  deliver(truncated);
  ProdigyStatefulMemberRetirementNotice reversed = notice;
  reversed.replacementContainerUUID = notice.containerUUID;
  String invalid = {};
  ProdigyWire::serializeStatefulMemberRetirementNoticePayload(invalid, reversed);
  if (invalid.size() == 0)
  {
    invalid.assign(payload);
    // Replacement UUID (offset 45) names the retired member itself.
    memcpy(reinterpret_cast<uint8_t *>(invalid.data()) + 45, reinterpret_cast<const uint8_t *>(payload.data()) + 9, 16);
  }
  deliver(invalid);
  suite.expect(dispatch.notices.size() == 2 && sent().size() == 0, "neuron_hub_retired_never_delivers_a_malformed_notice");

  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  ::unlink(path);
  ::close(listener);
}

// The in-tree hub hands a pairing to the application by peer name, role and
// shard groups. Single-holder status is kept per (role, shard group).
class PairingHubDispatch final : public NeuronHubDispatch {
public:

  Vector<ProdigyPairingFrame> advertisements;
  Vector<ProdigyPairingFrame> subscriptions;
  uint32_t singleHolderCalls = 0;
  uint8_t lastRole = 0;
  uint32_t lastShardGroup = 0;
  uint64_t lastGeneration = 0;
  bool lastHolder = false;

  void beginShutdown(void) override
  {}

  void advertisementPairing(const ProdigyPairingFrame& pairing) override
  {
    advertisements.push_back(pairing);
  }

  void subscriptionPairing(const ProdigyPairingFrame& pairing) override
  {
    subscriptions.push_back(pairing);
  }

  void singleHolder(uint8_t role, uint32_t shardGroup, uint64_t generation, bool isHolder) override
  {
    singleHolderCalls += 1;
    lastRole = role;
    lastShardGroup = shardGroup;
    lastGeneration = generation;
    lastHolder = isHolder;
  }
};

static void testNeuronHubDispatchesPairingsByNameAndRole(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-neuron-hub-pairing-XXXXXX");
  char *path = pathTemplate.data();
  int pathFD = ::mkstemp(path);
  if (pathFD >= 0)
  {
    ::close(pathFD);
    ::unlink(path);
  }
  strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
  const bool listenerReady = listener >= 0 &&
      ::bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 4) == 0;
  suite.expect(listenerReady, "neuron_hub_pairing_creates_listener");
  if (!listenerReady)
  {
    if (listener >= 0) ::close(listener);
    ::unlink(path);
    return;
  }
  String listenerText = {};
  listenerText.assignItoa(listener);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);

  PairingHubDispatch dispatch = {};
  NeuronHub hub(&dispatch);
  auto deliver = [&](ContainerTopic topic, const String& body) {
    String frame = {};
    ProdigyWire::constructPackedFrame(frame, topic, body);
    hub.neuronHandler(reinterpret_cast<Message *>(frame.data()));
  };

  // A stateless subscriber paired with group 2 of Inventory's clients.
  const uint64_t inventoryClients = (uint64_t(0x2BCD) << 48) | (uint64_t(1) << 40) | 3;
  ProdigyPairingFrame frame = {};
  String payload = {};
  suite.expect(ProdigyWire::containerPairingFrameFor(SubscriptionPairing(7, 8, inventoryClients, 3210, 2, "Inventory"_ctv), true, frame) &&
                   prodigyEncodePairingFrame(frame, payload),
               "neuron_hub_pairing_subscription_fixture");
  deliver(ContainerTopic::subscriptionPairing, payload);
  suite.expect(dispatch.subscriptions.size() == 1 && dispatch.subscriptions[0] == frame &&
                   dispatch.subscriptions[0].role == uint8_t(ProdigySDK::ServiceRole::clients) &&
                   dispatch.subscriptions[0].serviceShardGroup == 2 && dispatch.subscriptions[0].peerShardGroup == 2 &&
                   dispatch.subscriptions[0].nameLength == 9 &&
                   memcmp(dispatch.subscriptions[0].peerApplicationName.data(), "Inventory", 9) == 0,
               "neuron_hub_subscription_dispatches_by_name_role_and_group");
  suite.expect(payload.size() == 47 + 9 && payload[0] == 2 && dispatch.advertisements.empty(),
               "neuron_hub_subscription_uses_only_the_named_v2_frame");
  String retired = payload;
  retired[0] = char(1);
  deliver(ContainerTopic::subscriptionPairing, retired);
  suite.expect(dispatch.subscriptions.size() == 1, "neuron_hub_rejects_retired_pairing_version");

  suite.expect(ProdigyWire::containerPairingFrameFor(AdvertisementPairing(7, 9, inventoryClients, ProdigySDK::NoShardGroup, "Gateway"_ctv),
                                                     3210, false, frame) &&
                   prodigyEncodePairingFrame(frame, payload),
               "neuron_hub_pairing_advertisement_fixture");
  deliver(ContainerTopic::advertisementPairing, payload);
  suite.expect(dispatch.advertisements.size() == 1 && dispatch.advertisements[0] == frame &&
                   dispatch.advertisements[0].activate == false &&
                   dispatch.advertisements[0].peerShardGroup == ProdigySDK::NoShardGroup &&
                   memcmp(dispatch.advertisements[0].peerApplicationName.data(), "Gateway", 7) == 0 &&
                   dispatch.advertisements[0].role == uint8_t(ProdigySDK::ServiceRole::clients) &&
                   dispatch.advertisements[0].serviceShardGroup == 2 && dispatch.advertisements[0].port == 3210 &&
                   dispatch.subscriptions.size() == 1,
               "neuron_hub_advertisement_dispatches_the_subscribers_name");

  String malformed = payload;
  malformed[2] = char(6);
  deliver(ContainerTopic::advertisementPairing, malformed);
  suite.expect(dispatch.advertisements.size() == 1 && dispatch.subscriptions.size() == 1,
               "neuron_hub_never_dispatches_a_slot_6_pairing");

  ProdigySingleHolderNotice notice = {};
  notice.role = uint8_t(ProdigySDK::ServiceRole::clients);
  notice.shardGroup = 2;
  notice.generation = 5;
  notice.isHolder = true;
  String noticePayload = {};
  prodigyEncodeSingleHolderNotice(notice, noticePayload);
  deliver(ContainerTopic::singleHolder, noticePayload);
  const NeuronHubSingleHolderState state = hub.singleHolderState(notice.role, 2);
  suite.expect(dispatch.singleHolderCalls == 1 && dispatch.lastRole == notice.role && dispatch.lastShardGroup == 2 &&
                   dispatch.lastGeneration == 5 && dispatch.lastHolder &&
                   state.known && state.isHolder && state.generation == 5 &&
                   hub.singleHolderState(notice.role, 3).known == false,
               "neuron_hub_single_holder_is_keyed_by_role_and_group");

  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  ::unlink(path);
  ::close(listener);
}

// The Neuron frames each pairing for its container by peer name, role and
// shard groups: the advertiser hears its subscriber's application, a
// withdrawal repeats the held peer, and a slot-6 pairing is never framed.
static void testNeuronFramesPairingsByName(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  auto ownedBrain = std::make_unique<NeuronBrainControlStream>();
  NeuronBrainControlStream& brain = *ownedBrain;
  brain.isFixedFile = false;
  brain.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  brain.connected = true;
  brain.pendingSend = true;
  runtime.brain = &brain;

  constexpr uint16_t inventoryID = 0x2BC1;
  constexpr uint64_t inventoryClients = (uint64_t(inventoryID) << 48) | (uint64_t(1) << 40) | 3; // group 2
  constexpr uint64_t bridge = (uint64_t(inventoryID) << 48) | (uint64_t(6) << 40) | 3;
  constexpr uint8_t clients = uint8_t(ProdigySDK::ServiceRole::clients);

  auto ownedMember = std::make_unique<Container>();
  Container& member = *ownedMember;
  member.isFixedFile = false;
  member.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  member.pendingSend = true;
  member.pid = 4311;
  member.plan.uuid = uint128_t(0x9711);
  member.plan.config.applicationID = inventoryID;
  member.plan.config.versionID = 1;
  member.plan.applicationName.assign("Inventory"_ctv);
  member.plan.isStateful = true;
  member.plan.shardGroup = 2;
  member.plan.nShardGroups = 3;
  member.plan.runtimeReady = true;
  member.plan.advertisements.emplace(inventoryClients,
      Advertisement(inventoryClients, ContainerState::scheduled, ContainerState::destroying, 3210));
  member.plan.advertisements.emplace(bridge, Advertisement(bridge, ContainerState::scheduled, ContainerState::destroying, 3299));
  runtime.containers.insert_or_assign(member.plan.uuid, &member);

  auto fromBrain = [&](NeuronTopic topic, const ProdigyWire::NeuronPairingControl& control) {
    String payload = {};
    if (ProdigyWire::serializeNeuronPairingControlPayload(payload, control) == false) return false;
    String frame = {};
    const uint32_t offset = Message::appendHeader(frame, topic);
    Message::append(frame, member.plan.uuid);
    Message::append<Alignment::one>(frame, payload.data(), uint32_t(payload.size()));
    Message::finish(frame, offset);
    Message *message = reinterpret_cast<Message *>(frame.data());
    if (ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) == false)
      return false;
    runtime.neuronHandler(message);
    return true;
  };
  auto told = [&](ContainerTopic topic, ProdigyPairingFrame& frame) {
    String payload = {};
    const uint32_t frames = countFrames(member.wBuffer, uint16_t(topic), &payload);
    return frames == 1 && prodigyDecodePairingFrame(reinterpret_cast<const uint8_t *>(payload.data()), payload.size(), frame);
  };
  auto named = [](const ProdigyPairingFrame& frame, const char *peer) {
    return frame.nameLength == std::strlen(peer) && std::memcmp(frame.peerApplicationName.data(), peer, frame.nameLength) == 0;
  };

  // A stateless Gateway subscriber was paired with this group-2 member.
  ProdigyWire::NeuronPairingControl advertisement = {};
  advertisement.secret = 0x51;
  advertisement.address = 0x61;
  advertisement.service = inventoryClients;
  advertisement.port = 3210;
  advertisement.peerShardGroup = ProdigySDK::NoShardGroup;
  advertisement.peerApplicationName.assign("Gateway"_ctv);
  advertisement.activate = true;
  ProdigyPairingFrame frame = {};
  suite.expect(fromBrain(NeuronTopic::advertisementPairing, advertisement) &&
                   told(ContainerTopic::advertisementPairing, frame) && frame.activate && named(frame, "Gateway") &&
                   frame.role == clients && frame.serviceShardGroup == 2 && frame.peerShardGroup == ProdigySDK::NoShardGroup &&
                   frame.port == 3210 && frame.secret == advertisement.secret && frame.address == advertisement.address,
               "neuron_advertiser_is_told_the_subscribers_application");

  // The same pairing at a reseed names the subscriber too, never the member.
  ContainerParameters parameters = {};
  suite.expect(prodigyFillContainerStartupIdentity(member.plan, true, parameters) &&
                   parameters.advertisementPairings.size() == 1 && parameters.advertisementPairings[0] == frame,
               "neuron_startup_advertiser_frame_names_the_subscriber");

  // The Brain's unnamed withdrawal repeats the held peer.
  ProdigyPairingFrame expectedWithdrawal = frame;
  expectedWithdrawal.activate = false;
  ProdigyWire::NeuronPairingControl withdrawal = advertisement;
  withdrawal.activate = false;
  withdrawal.peerApplicationName.clear();
  withdrawal.peerShardGroup = ProdigySDK::NoShardGroup;
  suite.expect(fromBrain(NeuronTopic::advertisementPairing, withdrawal) &&
                   told(ContainerTopic::advertisementPairing, frame) && frame == expectedWithdrawal &&
                   ContainerPlan::findPairing(member.plan.advertisementPairings,
                                              AdvertisementPairing(advertisement.secret, advertisement.address, inventoryClients)) == nullptr,
               "neuron_withdrawal_repeats_the_held_peer_name");

  // A subscriber half: ("Inventory", clients, 2, 2).
  ProdigyWire::NeuronPairingControl subscription = advertisement;
  subscription.secret = 0x52;
  subscription.address = 0x62;
  subscription.peerShardGroup = 2;
  subscription.peerApplicationName.assign("Inventory"_ctv);
  suite.expect(fromBrain(NeuronTopic::subscriptionPairing, subscription) &&
                   told(ContainerTopic::subscriptionPairing, frame) && named(frame, "Inventory") &&
                   frame.role == clients && frame.serviceShardGroup == 2 && frame.peerShardGroup == 2 && frame.port == 3210,
               "neuron_subscriber_is_told_inventory_clients_group_2_of_group_2");
  suite.expect(prodigyFillContainerStartupIdentity(member.plan, true, parameters) &&
                   parameters.advertisementPairings.empty() && parameters.subscriptionPairings.size() == 1 &&
                   parameters.subscriptionPairings[0] == frame,
               "neuron_startup_matches_the_live_subscription_after_advertisement_withdrawal");

  // An activation the container cannot be told is refused as a whole: no
  // plan change, no frame. The handler is reached directly, past ingress.
  auto handled = [&](NeuronTopic topic, const ProdigyWire::NeuronPairingControl& control) {
    String payload = {};
    if (ProdigyWire::serializeNeuronPairingControlPayload(payload, control) == false) return false;
    String frame = {};
    const uint32_t offset = Message::appendHeader(frame, topic);
    Message::append(frame, member.plan.uuid);
    Message::append<Alignment::one>(frame, payload.data(), uint32_t(payload.size()));
    Message::finish(frame, offset);
    runtime.neuronHandler(reinterpret_cast<Message *>(frame.data()));
    return true;
  };
  uint32_t refusalsSent = 0;
  for (const char *bad : {"", "9lives", "in ventory"})
  {
    ProdigyWire::NeuronPairingControl unnamed = subscription;
    unnamed.secret = 0x5A;
    unnamed.address = 0x6A;
    unnamed.peerApplicationName.assign(bad);
    const bool sent = handled(NeuronTopic::subscriptionPairing, unnamed);
    suite.expect(!sent || (countFrames(member.wBuffer, uint16_t(ContainerTopic::subscriptionPairing)) == 0 &&
                           ContainerPlan::findPairing(member.plan.subscriptionPairings,
                                                      SubscriptionPairing(unnamed.secret, unnamed.address, inventoryClients, 3210)) == nullptr),
                 "neuron_refuses_an_activation_whose_peer_it_cannot_name");
    uint128_t reportedUUID = 0;
    uint64_t reportedService = 0;
    uint8_t reportedAdvertisement = 0xFF;
    uint32_t reports = 0;
    for (uint8_t *cursor = brain.wBuffer.data(), *end = cursor + brain.wBuffer.size(); cursor < end;)
    {
      Message *message = reinterpret_cast<Message *>(cursor);
      if (message->size == 0) break;
      if (NeuronTopic(message->topic) == NeuronTopic::pairingActivationRefused)
      {
        // The Brain admits the frame; a Neuron never accepts it inbound.
        if (!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) ||
            ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal() - 1) ||
            ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()))
        {
          reports += 100;
        }
        uint8_t *args = message->args;
        Message::extractArg<ArgumentNature::fixed>(args, reportedUUID);
        Message::extractArg<ArgumentNature::fixed>(args, reportedService);
        Message::extractArg<ArgumentNature::fixed>(args, reportedAdvertisement);
        reports += 1;
      }
      cursor += message->size;
    }
    brain.wBuffer.clear();
    // A name the Brain-side serializer already refuses never reaches the Neuron.
    refusalsSent += sent ? 1 : 0;
    suite.expect(!sent || (reports == 1 && reportedUUID == member.plan.uuid && reportedService == inventoryClients &&
                           reportedAdvertisement == 0),
                 "neuron_reports_the_refused_activation_to_the_brain");
  }

  // A new master rebuilds the record: the state upload it requests is
  // followed by every refusal still held for a present container, once each.
  runtime.inventoryComplete = true;
  brain.wBuffer.clear();
  runtime.queueNeuronStateUpload();
  uint32_t uploads = 0, resent = 0;
  bool afterUpload = true;
  for (uint8_t *cursor = brain.wBuffer.data(), *end = cursor + brain.wBuffer.size(); cursor < end;)
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    if (message->size == 0) break;
    if (NeuronTopic(message->topic) == NeuronTopic::stateUpload) uploads += 1;
    if (NeuronTopic(message->topic) == NeuronTopic::pairingActivationRefused)
    {
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      uint64_t service = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      Message::extractArg<ArgumentNature::fixed>(args, service);
      afterUpload = afterUpload && uploads == 1 && uuid == member.plan.uuid && service == inventoryClients;
      resent += 1;
    }
    cursor += message->size;
  }
  brain.wBuffer.clear();
  runtime.inventoryComplete = false;
  suite.expect(refusalsSent > 0 && uploads == 1 && resent == 1 && afterUpload,
               "neuron_resends_held_refusals_after_its_state_upload");

  // A container holds at most prodigyContainerPairingsMax pairings in each
  // direction, the most its startup parameters carry. At the limit a new
  // activation is refused as a whole and reported; a held endpoint whose
  // secret rotates is still the same pairing and is applied.
  {
    member.wBuffer.clear();
    brain.wBuffer.clear();
    uint32_t alreadyHeld = 0;
    for (const auto& [service, entries] : member.plan.subscriptionPairings.map) alreadyHeld += uint32_t(entries.size());
    String fillerName = {};
    fillerName.assign("Inventory"_ctv);
    for (uint32_t index = alreadyHeld; index < prodigyContainerPairingsMax; ++index)
    {
      SubscriptionPairing filler(uint128_t(0xF000000) + index, uint128_t(0xE000000) + index, inventoryClients, 3210,
                                 2, fillerName);
      member.plan.subscriptionPairings.insert(inventoryClients, filler);
    }
    ContainerParameters atLimit = {};
    String compactAtLimit = {}, fullAtLimit = {};
    suite.expect(prodigyFillContainerStartupIdentity(member.plan, true, atLimit) &&
                     atLimit.subscriptionPairings.size() == prodigyContainerPairingsMax &&
                     ProdigyWire::serializeContainerParameters(compactAtLimit, atLimit) &&
                     ProdigyWire::serializeFullContainerParameters(fullAtLimit, atLimit),
                 "neuron_container_at_the_pairing_limit_still_starts");

    ProdigyWire::NeuronPairingControl beyond = subscription;
    beyond.secret = 0x5B;
    beyond.address = 0x6B;
    handled(NeuronTopic::subscriptionPairing, beyond);
    uint32_t reports = 0;
    for (uint8_t *cursor = brain.wBuffer.data(), *end = cursor + brain.wBuffer.size(); cursor < end;)
    {
      Message *message = reinterpret_cast<Message *>(cursor);
      if (message->size == 0) break;
      if (NeuronTopic(message->topic) == NeuronTopic::pairingActivationRefused) reports += 1;
      cursor += message->size;
    }
    suite.expect(reports == 1 && countFrames(member.wBuffer, uint16_t(ContainerTopic::subscriptionPairing)) == 0 &&
                     ContainerPlan::findPairing(member.plan.subscriptionPairings,
                                                SubscriptionPairing(beyond.secret, beyond.address, inventoryClients, 3210)) == nullptr,
                 "neuron_refuses_a_pairing_past_the_container_limit");

    ProdigyWire::NeuronPairingControl rotated = subscription;
    rotated.secret = 0x5C;
    rotated.address = uint128_t(0xE000000) + 7;
    brain.wBuffer.clear();
    handled(NeuronTopic::subscriptionPairing, rotated);
    suite.expect(countFrames(member.wBuffer, uint16_t(ContainerTopic::subscriptionPairing)) == 1 &&
                     ContainerPlan::findPairing(member.plan.subscriptionPairings,
                                                SubscriptionPairing(rotated.secret, rotated.address, inventoryClients, 3210)) != nullptr,
                 "neuron_applies_a_rotated_secret_for_a_held_pairing_at_the_limit");
    member.plan.subscriptionPairings.map.erase(inventoryClients);
    member.wBuffer.clear();
    brain.wBuffer.clear();
  }

  // topologyBridge (slot 6) stays internal: applied to the plan, never told.
  ProdigyWire::NeuronPairingControl bridged = subscription;
  bridged.secret = 0x53;
  bridged.service = bridge;
  bridged.port = 3299;
  suite.expect(fromBrain(NeuronTopic::subscriptionPairing, bridged) &&
                   countFrames(member.wBuffer, uint16_t(ContainerTopic::subscriptionPairing)) == 0 &&
                   ContainerPlan::findPairing(member.plan.subscriptionPairings,
                                              SubscriptionPairing(bridged.secret, bridged.address, bridge, 3299)) != nullptr,
               "neuron_never_frames_a_slot_6_pairing");
  bridged.service = (uint64_t(inventoryID) << 48) | (uint64_t(6) << 40) | 4;
  bridged.secret = 0x54;
  fromBrain(NeuronTopic::advertisementPairing, bridged);
  suite.expect(countFrames(member.wBuffer, uint16_t(ContainerTopic::advertisementPairing)) == 0,
               "neuron_never_frames_a_slot_6_advertisement");

  runtime.containers.erase(member.plan.uuid);
  runtime.brain = nullptr;
  ::close(member.fd); member.fd = -1;
  ::close(brain.fd); brain.fd = -1;
}

// Neuron delivers a retirement notice to a local member once per process
// incarnation, only after that member's startup pairings, and relays the
// member's acknowledgement. A resent notice the member already acknowledged
// is answered from that record without a second delivery; a restarted
// process receives it again.
static void testNeuronStatefulMemberRetirementRelay(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  // Heap streams: earlier tests in this ring leave closed stack addresses in
  // Ring's closing set, which would make a reused stack address look closed.
  auto ownedBrain = std::make_unique<NeuronBrainControlStream>();
  NeuronBrainControlStream& brain = *ownedBrain;
  brain.isFixedFile = false;
  brain.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  brain.connected = true;
  brain.pendingSend = true;
  runtime.brain = &brain;

  auto ownedMember = std::make_unique<Container>();
  Container& member = *ownedMember;
  member.isFixedFile = false;
  member.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  member.pendingSend = true;
  member.pid = 4301;
  member.plan.uuid = uint128_t(0x9701);
  member.plan.config.applicationID = 0x2BCD;
  member.plan.config.versionID = 1;
  member.plan.isStateful = true;
  member.plan.runtimeReady = true;
  runtime.containers.insert_or_assign(member.plan.uuid, &member);

  ProdigyStatefulMemberRetirementNotice notice = {};
  notice.sequence = 11;
  notice.containerUUID = uint128_t(0x9702);
  notice.address = uint128_t(0xFD00) << 112;
  // The Brain names the application and deployment ahead of the notice; the
  // member receives the 77-byte notice alone.
  ProdigyStatefulMemberRetirementControl control = {};
  control.applicationID = 0x2BCD;
  control.deploymentID = (uint64_t(0x2BCD) << 48) | 1;
  control.notice = notice;
  String payload = {};
  suite.expect(ProdigyWire::serializeStatefulMemberRetirementControlPayload(payload, control), "neuron_retirement_fixture");
  auto fromBrain = [&](uint128_t recipient) {
    String frame = {};
    Message::construct(frame, NeuronTopic::statefulMemberRetired, recipient, payload);
    Message *message = reinterpret_cast<Message *>(frame.data());
    if (ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()))
      runtime.neuronHandler(message);
  };
  auto ackFromMember = [&](uint128_t retired) {
    ProdigyStatefulMemberRetirementAck ack = {};
    ack.sequence = notice.sequence;
    ack.containerUUID = retired;
    String ackPayload = {}, frame = {};
    ProdigyWire::serializeStatefulMemberRetirementAckPayload(ackPayload, ack);
    ProdigyWire::constructPackedFrame(frame, ContainerTopic::statefulMemberRetired, ackPayload);
    runtime.containerHandler(&member, reinterpret_cast<Message *>(frame.data()));
  };
  const uint16_t containerTopic = uint16_t(ContainerTopic::statefulMemberRetired);
  const uint16_t brainTopic = uint16_t(NeuronTopic::statefulMemberRetired);

  // Startup pairings not yet delivered: hold, so a replacement's pairing
  // always reaches the member before the retirement.
  runtime.testHoldStartupPairing(member.plan.uuid, true);
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0 && countFrames(brain.wBuffer, brainTopic) == 0,
               "neuron_retirement_waits_for_startup_pairings");
  runtime.testHoldStartupPairing(member.plan.uuid, false);

  String delivered = {};
  fromBrain(member.plan.uuid);
  ProdigyStatefulMemberRetirementNotice decoded = {};
  suite.expect(countFrames(member.wBuffer, containerTopic, &delivered) == 1 &&
                   ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(
                       reinterpret_cast<const uint8_t *>(delivered.data()), delivered.size(), decoded) &&
                   delivered.size() == prodigyStatefulMemberRetirementNoticeBytes && decoded == notice,
               "neuron_retirement_delivers_the_notice_to_the_member");
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0 && countFrames(brain.wBuffer, brainTopic) == 0,
               "neuron_retirement_does_not_redeliver_an_unacknowledged_notice_on_the_same_stream");

  ackFromMember(uint128_t(0x9799));
  suite.expect(countFrames(brain.wBuffer, brainTopic) == 0, "neuron_retirement_ignores_ack_for_another_member");
  String relayed = {};
  ackFromMember(notice.containerUUID);
  suite.expect(countFrames(brain.wBuffer, brainTopic, &relayed) == 1, "neuron_retirement_relays_member_ack_to_brain");

  // A new master resends: the recorded acknowledgement answers it.
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0 && countFrames(brain.wBuffer, brainTopic) == 1,
               "neuron_retirement_answers_resend_from_record_without_redelivery");

  // A restarted process has not applied it: deliver again.
  member.pid = 4302;
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 1 && countFrames(brain.wBuffer, brainTopic) == 0,
               "neuron_retirement_redelivers_to_a_new_process_incarnation");

  // Only members of the retired member's application receive it.
  member.plan.config.applicationID = 0x2BCE;
  member.pid = 4303;
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0, "neuron_retirement_refuses_another_applications_member");
  member.plan.config.applicationID = 0x2BCD;
  member.plan.isStateful = false;
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0, "neuron_retirement_refuses_a_stateless_container");
  member.plan.isStateful = true;
  member.pendingDestroy = true;
  fromBrain(member.plan.uuid);
  suite.expect(countFrames(member.wBuffer, containerTopic) == 0, "neuron_retirement_refuses_a_member_being_destroyed");
  member.pendingDestroy = false;

  runtime.containers.erase(member.plan.uuid);
  runtime.brain = nullptr;
  ::close(member.fd); member.fd = -1;
  ::close(brain.fd); brain.fd = -1;
}

// lo is never touched: every netlink and address-list step is a hook.
class TestManagementEndpointNeuron final : public Neuron {
public:
  bool deleteAcknowledged = false;
  bool addressPresent = true;
  bool hookSyncRemoval = false;
  bool syncRemovalSucceeds = false;
  uint32_t deleteCalls = 0;
  uint32_t removeCalls = 0;
  uint32_t installCalls = 0;

  bool deleteManagementEndpointLoopbackAddress(const IPPrefix&) override
  {
    deleteCalls += 1;
    return deleteAcknowledged;
  }

  bool managementEndpointLoopbackAddressPresent(const IPPrefix&) override
  {
    return addressPresent;
  }

  bool installManagementEndpointLoopbackAddress(const IPPrefix&) override
  {
    installCalls += 1;
    return true;
  }

  using Neuron::installedManagementEndpointAddress;
  using Neuron::managementEndpointDelivery;
  using Neuron::removeManagementEndpointLoopbackAddress;
  using Neuron::syncManagementEndpointDelivery;
};

static void testNeuronManagementEndpointLoopbackRemovalIsChecked(TestSuite& suite)
{
  IPPrefix prefix = {};
  prefix.network.is6 = true;
  prefix.network.v6[0] = 0x20; prefix.network.v6[1] = 0x01; prefix.network.v6[2] = 0x0d; prefix.network.v6[3] = 0xb8;
  prefix.network.v6[15] = 0x01;
  prefix.cidr = 128;

  {
    TestManagementEndpointNeuron neuron = {};
    neuron.deleteAcknowledged = true;
    suite.expect(neuron.removeManagementEndpointLoopbackAddress(prefix), "neuron_management_endpoint_acknowledged_delete_is_done");
    neuron.deleteAcknowledged = false;
    neuron.addressPresent = false;
    suite.expect(neuron.removeManagementEndpointLoopbackAddress(prefix), "neuron_management_endpoint_refused_delete_of_absent_address_is_done");
    neuron.addressPresent = true;
    suite.expect(neuron.removeManagementEndpointLoopbackAddress(prefix) == false,
                 "neuron_management_endpoint_failed_delete_with_address_present_is_not_done");
  }

  // A non-master told to drop its former address: a failed delete must leave
  // the delivery unapplied so the next sync retries it.
  TestManagementEndpointNeuron neuron = {};
  std::memcpy(neuron.managementEndpointDelivery.address.data(), prefix.network.v6, 16);
  neuron.managementEndpointDelivery.port = 0;
  neuron.deleteAcknowledged = false;
  neuron.addressPresent = true;
  (void)neuron.syncManagementEndpointDelivery();
  suite.expect((neuron.installedManagementEndpointAddress == neuron.managementEndpointDelivery) == false,
               "neuron_management_endpoint_failed_delete_leaves_delivery_unapplied");
  (void)neuron.syncManagementEndpointDelivery();
  suite.expect(neuron.deleteCalls == 2, "neuron_management_endpoint_failed_delete_retries_on_next_sync");
  neuron.deleteAcknowledged = true;
  (void)neuron.syncManagementEndpointDelivery();
  suite.expect(neuron.installedManagementEndpointAddress == neuron.managementEndpointDelivery && neuron.deleteCalls == 3,
               "neuron_management_endpoint_retried_delete_marks_delivery_applied");
  (void)neuron.syncManagementEndpointDelivery();
  suite.expect(neuron.deleteCalls == 3, "neuron_management_endpoint_applied_delivery_is_not_redone");

  // A former master moving to another address must not install the new one
  // while the old /128 is still on lo.
  TestManagementEndpointNeuron mover = {};
  std::memcpy(mover.installedManagementEndpointAddress.address.data(), prefix.network.v6, 16);
  mover.installedManagementEndpointAddress.port = 7443;
  mover.managementEndpointDelivery = mover.installedManagementEndpointAddress;
  mover.managementEndpointDelivery.address[15] = 0x02;
  mover.deleteAcknowledged = false;
  mover.addressPresent = true;
  (void)mover.syncManagementEndpointDelivery();
  suite.expect(mover.installCalls == 0 && mover.installedManagementEndpointAddress.address[15] == 0x01,
               "neuron_management_endpoint_failed_delete_blocks_new_address_install");
}

static void testStatisticsSampledIntervals(TestSuite& suite)
{
  Statistics statistics;
  statistics.installMetric<StatisticType::single>(1);
  statistics.installMetric<StatisticType::average>(2, 1);
  statistics.installMetric<StatisticType::sampled>(3);

  using Measurements = std::multimap<uint64_t, uint64_t>;
  auto consume = [&]() {
    Measurements values;
    statistics.consumeEach([&](uint64_t key, uint64_t value) {
      values.emplace(key, value);
    });
    return values;
  };

  suite.expect(consume() == Measurements {{1, 0}, {2, 0}}, "statistics_omit_unset_sample");
  statistics.collectMeasurement(1, 7);
  statistics.collectMeasurement(2, 8);
  statistics.collectMeasurement(3, 9);
  statistics.collectMeasurement(3, 0);
  suite.expect(consume() == Measurements {{1, 7}, {2, 0}, {3, 0}}, "statistics_preserve_last_sample_even_when_zero");

  statistics.collectMeasurement(2, 6);
  statistics.collectMeasurement(2, 4);
  suite.expect(consume() == Measurements {{1, 0}, {2, 5}}, "statistics_omit_consumed_sample_and_reset_other_metrics");
  suite.expect(consume() == Measurements {{1, 0}, {2, 0}}, "statistics_omit_sample_across_idle_intervals");

  statistics.collectMeasurement(3, UINT64_MAX);
  suite.expect(consume() == Measurements {{1, 0}, {2, 0}, {3, UINT64_MAX}}, "statistics_sample_accepts_full_range_after_idle");
}

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};
  testStatisticsSampledIntervals(suite);
  testContainerUnixSocketRecreate(suite);
  testIsolatedCoreDefragOwnerIgnoresSharedAndRequester(suite);
  testIsolatedCoreDefragSteps(suite);
  testContainerProcessIdentityTracking(suite);
  testSignalLiveContainerProcessRequiresOwnedProcess(suite);
  testReleaseUnpublishedContainerSocketClosesDescriptor(suite);
  testRetainedNonChildPidfdLiveness(suite);
  testNeuronManagementEndpointLoopbackRemovalIsChecked(suite);
  testContainerRootFilesNeedTheRecordedRoot(suite);

  {
    ScopedRing ring = {};
    testContainerControlExecQuiesce(suite);
    testRetainedNonChildPidfdExecQuiesce(suite);
    testNeuronHubCanQueueToNeuron(suite);
    testNeuronHubFlushesBufferedFramesWhenNeuronBecomesSendable(suite);
    testNeuronHubRetainsBuffersUntilCloseRetirement(suite);
    testNeuronResourceObservationReply(suite);
    testNeuronRetiredBrainCloseDoesNotDeleteReplacement(suite);
    testNeuronActiveBrainCloseRetainsPendingStreamUntilRecvDrain(suite);
    testContainerRestartWaitsForControlRetirement(suite);
    testNeuronStatefulMemberRetirementRelay(suite);
    testNeuronHubStatefulMemberRetired(suite);
    testNeuronHubDispatchesPairingsByNameAndRole(suite);
    testNeuronFramesPairingsByName(suite);
  }
  testNeuronHubAcceptedReconnectReplaysLatchedReadiness(suite);

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
