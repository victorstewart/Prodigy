if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

file(READ "${PRODIGY_ROOT}/switchboard/common/structs.h" COMMON)
file(READ "${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c" HOST_INGRESS)

foreach(REQUIRED IN ITEMS
   "switchboardHostIngressOverlayMinimumLinearBytes(__be16 wire_protocol, __u8 inner_protocol, __u8 transport_protocol)"
   "switchboardPacketBudgetTransportHeaderBytes(transport_protocol)")
   string(FIND "${COMMON}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay sizing contract is missing: ${REQUIRED}")
   endif()
endforeach()

foreach(REQUIRED IN ITEMS
   "overlay_inner_ipv4_matches_declared_endpoint"
   "overlay_inner_ipv6_matches_declared_endpoint"
   "whitehole_binding_lookup(portal.proto, false, &portal.addr4, portal.port, &binding)"
   "whitehole_binding_lookup(portal.proto, true, portal.addr6, portal.port, &binding)"
   "inner_protocol != IPPROTO_IPIP && inner_protocol != IPPROTO_IPV6"
   "overlay_minimum_linear_bytes(skb, eth->h_proto, &minimum_linear_bytes)"
   "bpf_skb_pull_data(skb, minimum_linear_bytes)")
   string(FIND "${HOST_INGRESS}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay dispatch contract is missing: ${REQUIRED}")
   endif()
endforeach()

foreach(FORBIDDEN IN ITEMS
   "overlay_inner_ipv4_matches_external_portal"
   "overlay_inner_ipv6_matches_external_portal"
   "switchboardHostIngressOverlayMinimumLinearBytes(eth->h_proto)")
   string(FIND "${HOST_INGRESS}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay retains incomplete dispatch: ${FORBIDDEN}")
   endif()
endforeach()

string(FIND "${HOST_INGRESS}" "bool decapped =" DECAP_OFFSET)
if (DECAP_OFFSET EQUAL -1)
   message(FATAL_ERROR "host-ingress overlay decapsulation is missing")
endif()
string(SUBSTRING "${HOST_INGRESS}" ${DECAP_OFFSET} -1 POST_DECAP)
string(FIND "${POST_DECAP}" "bool handledDecappedIPv6Portal" IPV6_PORTAL_OFFSET)
string(FIND "${POST_DECAP}" "if (localSubnetContainsDaddr(daddr6))" IPV6_ROUTE_OFFSET)
if (IPV6_PORTAL_OFFSET EQUAL -1 OR
    IPV6_ROUTE_OFFSET LESS IPV6_PORTAL_OFFSET)
   message(FATAL_ERROR "decapped IPv6 portals must be dispatched before private IPv6 routing")
endif()

# The Mothership management endpoint is the one host-stack destination the
# overlay decapsulates: TCP only, to an exact (address, port) the master's
# Neuron lists in a four-entry map. Every other public destination stays
# refused.
file(READ "${PRODIGY_ROOT}/switchboard/kernel/overlay.ingress.auth.h" INGRESS_AUTH)
foreach(REQUIRED IN ITEMS
   "__type(key, struct switchboard_host_management6_key);\n  __type(value, __u8);\n  __uint(max_entries, 4);\n} host_mgmt6 SEC(\".maps\");")
   string(FIND "${INGRESS_AUTH}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress management endpoint map contract is missing: ${REQUIRED}")
   endif()
endforeach()
string(FIND "${HOST_INGRESS}" "portal.proto == IPPROTO_TCP && hostManagementEndpointIPv6(inner6->daddr.s6_addr, l4.dest)" MGMT_OFFSET)
string(FIND "${HOST_INGRESS}" "hostManagementEndpointIPv6(" MGMT_FIRST)
string(FIND "${HOST_INGRESS}" "hostManagementEndpointIPv6(" MGMT_LAST REVERSE)
if (MGMT_OFFSET EQUAL -1 OR NOT MGMT_FIRST EQUAL MGMT_LAST)
   message(FATAL_ERROR "host-ingress management endpoint admission must be the single TCP-only IPv6 check")
endif()
string(FIND "${COMMON}" "struct switchboard_host_management6_key {\n  __u8 address[16];\n  __be16 port;\n  __u8 pad[2];\n};" MGMT_KEY_OFFSET)
if (MGMT_KEY_OFFSET EQUAL -1)
   message(FATAL_ERROR "host-ingress management endpoint key layout changed")
endif()
