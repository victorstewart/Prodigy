if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Every application drains the same way. Whether a container's TCP flows are
# drained, how it is told to stop and how long Prodigy waits for it depend only
# on the container's shape (stateless, TCP wormhole, successor), never on which
# application it is. Reject any application number, MeshRegistry application
# or App6-specific name in the drain and stop paths, and pin the bound.
set(_violations "")

function(_drain_region _file _begin _end _out)
   file(READ "${PRODIGY_ROOT}/${_file}" _body)
   string(FIND "${_body}" "${_begin}" _start)
   if(_start EQUAL -1)
      set(${_out} "" PARENT_SCOPE)
      set(_violations "${_violations}\n  ${_file}: drain path marker not found: ${_begin}" PARENT_SCOPE)
      return()
   endif()
   string(SUBSTRING "${_body}" ${_start} -1 _tail)
   string(LENGTH "${_begin}" _skip)
   string(SUBSTRING "${_tail}" ${_skip} -1 _after)
   string(FIND "${_after}" "${_end}" _stop)
   if(_stop EQUAL -1)
      set(${_out} "" PARENT_SCOPE)
      set(_violations "${_violations}\n  ${_file}: drain path end marker not found after ${_begin}" PARENT_SCOPE)
      return()
   endif()
   math(EXPR _length "${_stop} + ${_skip}")
   string(SUBSTRING "${_tail}" 0 ${_length} _region)
   set(${_out} "${_region}" PARENT_SCOPE)
endfunction()

macro(_check_drain_region _file _begin _end)
   _drain_region("${_file}" "${_begin}" "${_end}" _region)
   if(_region MATCHES "applicationID[ \t]*[!=<>]=?[ \t]*[0-9]"
      OR _region MATCHES "[0-9][ \t]*[!=<>]=?[ \t]*[A-Za-z_.>()-]*applicationID"
      OR _region MATCHES "MeshRegistry::[A-Za-z]+::applicationID"
      OR _region MATCHES "[Aa]pp6"
      OR _region MATCHES "GracefulDrain"
      OR _region MATCHES "Nametag")
      string(APPEND _violations "\n  ${_file}: an application-specific check in the drain path starting at: ${_begin}")
   endif()
endmacro()

_check_drain_region("prodigy/brain/deployments.h" "static bool statelessReplacementDrainsTCP(" "private:")
_check_drain_region("prodigy/brain/deployments.h" "        case LifecycleOp::destruct:\n          {\n            // we get 1 container to destroy" "        case LifecycleOp::none:")
_check_drain_region("prodigy/brain/brain.h" "  bool replacementTCPHasSuccessor(ContainerView *source)" "  ContainerView *findContainerForDestructionReceipt(")
_check_drain_region("prodigy/brain/brain.h" "      if (replicatedDesired.replacementTCPDrain)" "      if (!prodigyEncodeWormholeDesiredState(protectedDesired")
_check_drain_region("prodigy/brain/brain.h" "      case NeuronTopic::stopDrainedReplacement:" "      case NeuronTopic::updateContainerInPlace:")
_check_drain_region("prodigy/neuron/neuron.h" "  void queueDrainedReplacementAck(Container *container)" "  void rawFDPollHandler(")
_check_drain_region("prodigy/neuron/neuron.h" "    // The replacement receipt is deliberately later than the routing ACK" "    int64_t failureTimeMs")
_check_drain_region("prodigy/neuron/neuron.h" "      case NeuronTopic::stopDrainedReplacement:" "      case NeuronTopic::updateContainerInPlace:")
_check_drain_region("prodigy/neuron/neuron.h" "              const bool retiring = desired.protocolVersion == 2" "          if (valid == false)")
_check_drain_region("prodigy/neuron/neuron.h" "      case NeuronTimeoutFlags::killContainer:\n        {" "      case NeuronTimeoutFlags::restartContainer:\n        {")
_check_drain_region("prodigy/neuron/containers.h" "  void enableKillSwitch(void)" "  void disableKillSwitch(void)")
_check_drain_region("prodigy/types.h" "  uint32_t stopTimeoutSeconds(void) const" "\n  }\n")

# The retired single-application topic carries nothing: no runtime sends or accepts it.
file(GLOB_RECURSE _runtime "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/switchboard/*.h" "${PRODIGY_ROOT}/enums/*.h")
foreach(_source IN LISTS _runtime)
   if(_source MATCHES "/dev/tests/")
      continue()
   endif()
   file(READ "${_source}" _body)
   if(_body MATCHES "GracefulDrain")
      string(APPEND _violations "\n  ${_source}: names the retired App6 graceful-drain topic or flags")
   endif()
   if(_body MATCHES "Message::construct\\([^;]*ContainerTopic::reserved36")
      string(APPEND _violations "\n  ${_source}: sends the retired topic 36")
   endif()
endforeach()

# One named 15 s bound; the drain uses the ordinary stop and kill switch; the
# kill at the deadline kills the whole cgroup tree.
file(READ "${PRODIGY_ROOT}/prodigy/types.h" _types)
if(NOT _types MATCHES "constexpr static uint32_t prodigyStatelessStopTimeoutSeconds = 15;")
   string(APPEND _violations "\n  prodigy/types.h: prodigyStatelessStopTimeoutSeconds must be the named 15 s bound")
endif()
_drain_region("prodigy/types.h" "  uint32_t stopTimeoutSeconds(void) const" "\n  }\n" _stopTimeout)
if(NOT _stopTimeout MATCHES "prodigyStatelessStopTimeoutSeconds")
   string(APPEND _violations "\n  prodigy/types.h: stopTimeoutSeconds must bound stateless stops")
endif()
_drain_region("prodigy/neuron/containers.h" "  void stopDrainedReplacement(void)" "  void disableKillSwitch(void)" _drainStop)
if(NOT _drainStop MATCHES "stop\\(\\);")
   string(APPEND _violations "\n  prodigy/neuron/containers.h: the drain must use the ordinary bounded stop")
endif()
_drain_region("prodigy/neuron/neuron.h" "      case NeuronTimeoutFlags::killContainer:\n        {" "      case NeuronTimeoutFlags::restartContainer:\n        {" _killExpiry)
if(NOT _killExpiry MATCHES "ContainerManager::killContainer\\(container\\)")
   string(APPEND _violations "\n  prodigy/neuron/neuron.h: the stop deadline must kill the container's whole cgroup tree")
endif()
# Linux 7.1 SIGKILLs every process later cloned (CLONE_INTO_CGROUP) into a
# cgroup that cgroup.kill was ever written to, and an in-place update restarts
# its member in the same cgroup after the stop deadline. The kill signals each
# process in the tree instead. The region ends at the next function's name,
# not its return type, which changed when cold restarts moved to a task.
_drain_region("prodigy/neuron/containers.h" "  struct ContainerCgroupSignalOps\n" " prepareColdRestartContainer(" _treeKill)
if(_treeKill MATCHES "cgroup\\.kill\"" OR NOT _treeKill MATCHES "signalContainerCgroupTreeProcesses\\(tree, SIGKILL\\)")
   string(APPEND _violations "\n  prodigy/neuron/containers.h: killContainer must signal each process and never write cgroup.kill to a reusable cgroup")
endif()
# A pid read from cgroup.procs may be reaped and reused outside the tree, so
# the kill signals through a pidfd and never by bare pid.
if(_treeKill MATCHES "::kill\\(" OR NOT _treeKill MATCHES "SYS_pidfd_send_signal" OR
   NOT _treeKill MATCHES "readContainerCgroupProcs\\(directoryFD, stillListed\\)")
   string(APPEND _violations "\n  prodigy/neuron/containers.h: killContainer must signal through a pidfd whose pid cgroup.procs still lists")
endif()

if(_violations)
   message(FATAL_ERROR "graceful drain contract violations:${_violations}")
endif()
message(STATUS "graceful drain contract holds")
