foreach(_file IN ITEMS
   "${PRODIGY_ROOT}/ebpf/common/structs.h"
   "${PRODIGY_ROOT}/ebpf/kernel/services.h"
   "${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c"
   "${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c"
   "${PRODIGY_ROOT}/switchboard/kernel/container.ingress.policy.h"
   "${PRODIGY_ROOT}/switchboard/kernel/container.egress.policy.h"
   "${PRODIGY_ROOT}/switchboard/kernel/container.tcp.flow.h"
   "${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c"
   "${PRODIGY_ROOT}/switchboard/kernel/whitehole.maps.h"
   "${PRODIGY_ROOT}/switchboard/kernel/whitehole.routing.h"
   "${PRODIGY_ROOT}/prodigy/declared.network.policy.h"
   "${PRODIGY_ROOT}/prodigy/neuron/containers.h"
   "${PRODIGY_ROOT}/prodigy/neuron/neuron.h")
   file(READ "${_file}" _text)
   string(APPEND _all "\n${_text}")
endforeach()

foreach(_required IN ITEMS
   "ContainerNetworkAccess::declaredOnly"
   "CONTAINER_NETWORK_DECLARED_ONLY"
   "containerNetworkAddressMatches"
   "containerWhiteholePublicEgressIPv4"
   "containerWhiteholePublicEgressIPv6"
   "containerDeclaredInternalEgressIPv6"
   "containerLearnOrAuthorizeInboundTCP"
   "ct_sub_targets"
   "ct_adv_sources"
   "ct_tcp_flows"
   "containerAuthorizeTCPFlow"
   "CONTAINER_SERVICE_PAIRINGS_MAP_ENTRIES"
   "CONTAINER_TCP_FLOWS_MAP_ENTRIES"
   "#if PRODIGY_DECLARED_NETWORK_MAPS"
   "syncDeclaredNetworkPolicy"
   "syncDeclaredNetworkPairingPolicy"
   "denyDeclaredNetwork"
   "container.egress.router.declared.ebpf.o"
   "container.ingress.router.declared.ebpf.o"
   "whitehole_reply_binding_lookup"
   "expiresAtNs <= now"
   "whitehole_binding_matches(current, &reply->binding)")
   string(FIND "${_all}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "declared network contract missing: ${_required}")
   endif()
endforeach()

file(READ "${PRODIGY_ROOT}/prodigy/dev/CMakeLists.txt" _dev_cmake)
foreach(_required IN ITEMS
   "OUTPUT container.ingress.router.declared.ebpf.o"
   "OUTPUT container.egress.router.declared.ebpf.o"
   "-DPRODIGY_DECLARED_NETWORK_MAPS=1"
   "container_ingress_declared_router"
   "container_egress_declared_router")
   string(FIND "${_dev_cmake}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "declared network BPF object contract missing: ${_required}")
   endif()
endforeach()

foreach(_legacy IN ITEMS
   "egressWhiteholesOnly"
   "CONTAINER_EGRESS_WHITEHOLES_ONLY"
   "ct_reverse_flows"
   "ct_advertisements"
   "container_reverse_flow")
   string(FIND "${_all}" "${_legacy}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "declared network contract retains legacy concept: ${_legacy}")
   endif()
endforeach()

foreach(_map_name IN ITEMS "ct_sub_targets" "ct_adv_sources" "ct_tcp_flows")
   string(LENGTH "${_map_name}" _map_name_length)
   if(_map_name_length GREATER 15)
      message(FATAL_ERROR "BPF map name exceeds Linux visible-name limit: ${_map_name}")
   endif()
endforeach()

file(READ "${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c" _container_egress)
file(READ "${PRODIGY_ROOT}/prodigy/neuron/containers.h" _containers)
file(READ "${PRODIGY_ROOT}/prodigy/neuron/neuron.h" _neuron)
if(NOT _containers MATCHES "syncDeclaredNetworkPairingPolicy\\(bool invalidateAuthorizedFlows," OR
   NOT _containers MATCHES "declaredNetworkReferencesEndpoint" OR
   NOT _containers MATCHES "bpf_map_update_elem\\(mapFD, &entry, &value, BPF_ANY\\)" OR
   NOT _containers MATCHES "bpf_map_delete_elem\\(mapFD, &entry\\)" OR
   NOT _containers MATCHES "authorizedTCPFlowMatchesRevokedPairing" OR
   NOT _containers MATCHES "revokeAuthorizedTCPFlows" OR
   NOT _containers MATCHES "denyDeclaredNetwork\\(\\)" OR
   NOT _neuron MATCHES "syncDeclaredNetworkPairingPolicy\\(activate == false, address")
   message(FATAL_ERROR "declared-network live pairing refresh must update one shared-aware tuple, fail closed, preserve activation flows, and selectively revoke deactivated flows")
endif()
string(FIND "${_container_egress}" "if (localSubnetContainsDaddr(daddr6))" _local_route_action)
string(FIND "${_containers}" "host.addDirectRoute(address, 128, AF_INET6);" _local_route_install)
string(FIND "${_all}" "writeProcSysctlValue(\"/proc/sys/net/ipv4/conf/all/rp_filter\", \"0\")" _per_interface_ipv4_source_validation)
string(FIND "${_all}" "writeProcSysctlValue(\"/proc/sys/net/ipv4/ip_forward\", \"1\")" _public_ingress_forwarding)
string(FIND "${_containers}" "bool applyHostNetkitIPv4SourceValidationValues" _container_ipv4_source_validation_owner)
string(FIND "${_containers}" "{\"rp_filter\", \"0\", '0'}" _container_ipv4_rpf_policy)
string(FIND "${_containers}" "{\"accept_local\", \"1\", '1'}" _container_ipv4_accept_local_policy)
string(FIND "${_containers}" "ProdigyHostTask<bool> waitForHostNetkitUdevInitializationAsync(" _container_udev_wait_owner)
string(FIND "${_containers}" "udevadm wait --initialized=yes --timeout=5" _container_udev_wait_initialized)
string(FIND "${_containers}" "--timeout=5 /sys/class/net/{}" _container_udev_wait_timeout)
string(FIND "${_containers}" "udevInitialized = co_await waitForHostNetkitUdevInitializationAsync(coro, failureReport);" _container_udev_wait_applied)
string(FIND "${_containers}" "host.bringUp();\n    peer.bringUp();\n\n    const std::weak_ptr<uint8_t> lifetime = storageLifetime;\n    bool udevInitialized = co_await" _container_ipv4_source_validation_setup)
string(FIND "${_all}" "writeProcSysctlValue(\"/proc/sys/net/ipv6/conf/all/forwarding\", \"1\")" _local_route_forwarding)
string(REGEX MATCHALL "primary_program->setArrayElement\\(\"lc_subnet\"_ctv, 0, thisNeuron->lcsubnet6\\);" _primary_subnet_sync "${_containers}")
list(LENGTH _primary_subnet_sync _primary_subnet_sync_count)
if(_local_route_action EQUAL -1 OR _local_route_install EQUAL -1 OR
   _per_interface_ipv4_source_validation EQUAL -1 OR _public_ingress_forwarding EQUAL -1 OR
   _container_ipv4_source_validation_owner EQUAL -1 OR _container_ipv4_rpf_policy EQUAL -1 OR
   _container_ipv4_accept_local_policy EQUAL -1 OR _container_udev_wait_owner EQUAL -1 OR
   _container_udev_wait_initialized EQUAL -1 OR _container_udev_wait_timeout EQUAL -1 OR
   _container_udev_wait_applied EQUAL -1 OR
   _container_ipv4_source_validation_setup EQUAL -1 OR
   _local_route_forwarding EQUAL -1 OR
   _primary_subnet_sync_count LESS 2)
   message(FATAL_ERROR "same-machine L3 netkit traffic must use host /128 routing")
endif()

# Restore uses the asynchronous netlink owner. Check its ordering independently
# from initial setup so an obsolete synchronous spelling cannot hide a missing
# acknowledgement, source-validation step, or readiness barrier.
string(FIND "${_containers}" "ProdigyHostTask<bool> restoreNetworkAsync(" _restore_start)
string(FIND "${_containers}" "  ProdigyHostTask<bool> setupNetworkAsync(" _restore_end)
if(_restore_start EQUAL -1 OR _restore_end LESS_EQUAL _restore_start)
   message(FATAL_ERROR "retained network restoration must have one asynchronous owner")
endif()
math(EXPR _restore_length "${_restore_end} - ${_restore_start}")
string(SUBSTRING "${_containers}" ${_restore_start} ${_restore_length} _restore)
foreach(_required IN ITEMS
   "netdevs.getInfoAsync(complete)"
   "netdevs.peer.flushAsync(complete)"
   "netdevs.host.flushAsync(complete)"
   "if (configured < 0)"
   "if (!isCurrent()) co_return false;"
   "if (applyHostNetkitIPv4SourceValidationValues(failureReport) == false) co_return false;")
   string(FIND "${_restore}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "retained network restoration contract missing: ${_required}")
   endif()
endforeach()
string(FIND "${_restore}" "const int configured = co_await" _restore_configured)
string(FIND "${_restore}" "co_await waitForHostNetkitUdevInitializationAsync(coro, failureReport)" _restore_udev)
string(FIND "${_restore}" "applyHostNetkitIPv4SourceValidationValues(failureReport)" _restore_policy)
string(FIND "${_restore}" "co_return finishNetworkRestore(failureReport);" _restore_publish)
if(_restore_configured EQUAL -1 OR _restore_udev LESS_EQUAL _restore_configured OR
   _restore_policy LESS_EQUAL _restore_udev OR _restore_publish LESS_EQUAL _restore_policy)
   message(FATAL_ERROR "retained network restoration must await netlink and udev, apply IPv4 source validation, then publish readiness")
endif()

# Initial setup waits for udev on the Ring (it can take up to 5 s), never on
# the event thread: the Ring path awaits the shared command owner, checks the
# container still exists, then applies IPv4 source validation.
string(FIND "${_containers}" "  ProdigyHostTask<bool> setupNetworkAsync(" _setup_start)
string(FIND "${_containers}" "  bool removeVerifiedResidualColdRestartNetkit(" _setup_end)
if(_setup_start EQUAL -1 OR _setup_end LESS_EQUAL _setup_start)
   message(FATAL_ERROR "initial container network setup must have one asynchronous owner")
endif()
math(EXPR _setup_length "${_setup_end} - ${_setup_start}")
string(SUBSTRING "${_containers}" ${_setup_start} ${_setup_length} _setup)
string(FIND "${_setup}" "udevInitialized = co_await waitForHostNetkitUdevInitializationAsync(coro, failureReport);" _setup_udev)
string(FIND "${_setup}" "if (lifetime.expired())" _setup_lifetime)
string(FIND "${_setup}" "applyHostNetkitIPv4SourceValidationValues(failureReport)" _setup_policy)
string(FIND "${_containers}" "co_await container->setupNetworkAsync(" _start_awaits_setup)
if(_setup_udev EQUAL -1 OR _setup_lifetime LESS_EQUAL _setup_udev OR _setup_policy LESS_EQUAL _setup_lifetime OR
   _start_awaits_setup EQUAL -1)
   message(FATAL_ERROR "initial container network setup must await udev on the Ring, recheck the container, then apply IPv4 source validation")
endif()

# A stale preattached netkit program can be discovered by attach type before
# its wormhole map contract is known.  Retained recovery must reject that
# program pair before touching any of its maps or publishing peer bindings.
string(FIND "${_containers}" "  bool finishNetworkRestore(String *failureReport)" _finish_restore_start)
string(FIND "${_containers}" "  static void retireRestoreDescriptor" _finish_restore_end)
if(_finish_restore_start EQUAL -1 OR _finish_restore_end LESS_EQUAL _finish_restore_start)
   message(FATAL_ERROR "retained network restoration finalization boundary missing")
endif()
math(EXPR _finish_restore_length "${_finish_restore_end} - ${_finish_restore_start}")
string(SUBSTRING "${_containers}" ${_finish_restore_start} ${_finish_restore_length} _finish_restore)
string(FIND "${_finish_restore}" "primary_program = netdevs.host.loadPreattachedProgram" _finish_primary_load)
string(FIND "${_finish_restore}" "containerPreattachedProgramState" _finish_primary_query)
string(FIND "${_finish_restore}" "primaryState != ContainerPreattachedProgramState::absent" _finish_absent_only)
string(FIND "${_finish_restore}" "attachContainerIngressProgram(netdevs.host, path, tcpFlowMapReused, true)" _finish_primary_repair)
string(FIND "${_finish_restore}" "switchboardProgramUsesPinnedWormholeFlowMaps(peer_program" _finish_peer_maps)
string(FIND "${_finish_restore}" "peerPolicyRead" _finish_retained_isolation)
string(FIND "${_finish_restore}" "if (peer_program == nullptr || primary_program == nullptr || wormholeFlowMapsShared() == false ||" _finish_wormhole_gate)
string(FIND "${_finish_restore}" "peer_program->setArrayElement(\"lc_subnet\"_ctv" _finish_peer_write)
string(FIND "${_finish_restore}" "thisNeuron->syncWhiteholeBindingsForContainerPeer(this);" _finish_whitehole_sync)
if(_finish_primary_load EQUAL -1 OR _finish_primary_query GREATER_EQUAL _finish_primary_load OR
   _finish_absent_only LESS_EQUAL _finish_primary_query OR _finish_primary_repair LESS_EQUAL _finish_absent_only OR
   _finish_peer_maps LESS_EQUAL _finish_absent_only OR _finish_retained_isolation LESS_EQUAL _finish_peer_maps OR
   _finish_wormhole_gate LESS_EQUAL _finish_primary_repair OR
   _finish_peer_write LESS_EQUAL _finish_wormhole_gate OR _finish_whitehole_sync LESS_EQUAL _finish_wormhole_gate)
   message(FATAL_ERROR "retained network restoration must repair only an absent primary after validating peer pins and isolation")
endif()

file(GLOB_RECURSE _ebpf_sources
   "${PRODIGY_ROOT}/ebpf/*.c"
   "${PRODIGY_ROOT}/ebpf/*.h"
   "${PRODIGY_ROOT}/prodigy/dev/*.c"
   "${PRODIGY_ROOT}/prodigy/dev/*.h"
   "${PRODIGY_ROOT}/switchboard/kernel/*.c"
   "${PRODIGY_ROOT}/switchboard/kernel/*.h")
foreach(_source IN LISTS _ebpf_sources)
   file(STRINGS "${_source}" _lines)
   set(_previous "")
   foreach(_line IN LISTS _lines)
      if((_line MATCHES "setCheckpoint\\(" AND NOT _line MATCHES "void[ \t]+setCheckpoint") OR
         (_line MATCHES "logSKB\\(" AND NOT _line MATCHES "void[ \t]+logSKB") OR
         (_line MATCHES "logPacketRedirectIfIdx\\(" AND NOT _line MATCHES "void[ \t]+logPacketRedirectIfIdx") OR
         (_line MATCHES "bumpPacketCounter\\(" AND NOT _line MATCHES "void[ \t]+bumpPacketCounter") OR
         (_line MATCHES "setInstruction\\(" AND NOT _line MATCHES "int[ \t]+setInstruction"))
         if(NOT _previous MATCHES "^[ \t]*#if[ \t]+PRODIGY_DEBUG[ \t]*$")
            message(FATAL_ERROR "${_source}: eBPF diagnostics must be guarded by PRODIGY_DEBUG")
         endif()
      endif()
      set(_previous "${_line}")
   endforeach()
endforeach()

file(READ "${PRODIGY_ROOT}/prodigy/debug.h" _debug_logging)
if(NOT _debug_logging MATCHES "#if PRODIGY_DEBUG[^#]*#define PRODIGY_DEBUG_LOG")
   message(FATAL_ERROR "production diagnostics must be compiled out unless PRODIGY_DEBUG is enabled")
endif()

foreach(_source IN ITEMS
   "${PRODIGY_ROOT}/prodigy/brain/base.h"
   "${PRODIGY_ROOT}/prodigy/brain/brain.h"
   "${PRODIGY_ROOT}/prodigy/brain/containerviews.h"
   "${PRODIGY_ROOT}/prodigy/brain/deployments.h"
   "${PRODIGY_ROOT}/prodigy/brain/mesh.h"
   "${PRODIGY_ROOT}/prodigy/neuron/neuron.h")
   file(READ "${_source}" _contents)
   # Operational failures must remain visible in release builds. Only debug
   # tracing belongs behind the compile-time gate; banning every stderr call
   # also rejects the bounded artifact/recovery failure diagnostics.
   if(_contents MATCHES "std::fprintf\\([ \t\r\n]*stderr,[ \t\r\n]*\"prodigy debug")
      message(FATAL_ERROR "${_source}: debug tracing must use the PRODIGY_DEBUG compile-time gate")
   endif()
endforeach()

string(REGEX MATCH "applicationID[ \t]*==[ \t]*11" _application_specific_trace "${_containers}")
if(_application_specific_trace)
   message(FATAL_ERROR "container runtime retains application-specific debug tracing")
endif()

file(READ "${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp" _mothership)
file(READ "${PRODIGY_ROOT}/prodigy/mothership/mothership.deployment.plan.helpers.h" _deployment_helpers)
foreach(_required IN ITEMS
   "subkey.equal(\"count\"_ctv)"
   "mothershipParseWhiteholeCount"
   "mothershipAppendWhiteholeDeclaration"
   "key.equal(\"networkAccess\"_ctv)"
   "mothershipParseDeploymentPlanNetworkAccess"
   "mothershipValidateDeploymentPlanNetworkAccess"
   "MAX_WHITEHOLE_BINDINGS")
   string(FIND "${_mothership}\n${_deployment_helpers}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "declared network deployment contract missing: ${_required}")
   endif()
endforeach()

file(READ "${PRODIGY_ROOT}/switchboard/kernel/whitehole.maps.h" _maps)
if(NOT _maps MATCHES "__type\\(value, struct switchboard_whitehole_binding\\);[^}]*} whiteholes SEC" OR
   NOT _maps MATCHES "__type\\(value, struct switchboard_whitehole_reply\\);[^}]*} white_replies SEC")
   message(FATAL_ERROR "whitehole reply map value contracts are reversed or missing")
endif()

file(READ "${PRODIGY_ROOT}/switchboard/kernel/container.ingress.policy.h" _ingress_policy)
file(READ "${PRODIGY_ROOT}/switchboard/kernel/container.egress.policy.h" _egress_policy)
string(FIND "${_ingress_policy}" "whitehole.routing.h" _ingress_whiteholes)
string(FIND "${_ingress_policy}" "ct_sub_targets" _ingress_subscriptions)
string(FIND "${_egress_policy}" "ct_adv_sources" _egress_advertisements)
if(NOT _ingress_whiteholes EQUAL -1 OR NOT _ingress_subscriptions EQUAL -1 OR NOT _egress_advertisements EQUAL -1)
   message(FATAL_ERROR "declared network ingress/egress policy maps are not directionally isolated")
endif()
