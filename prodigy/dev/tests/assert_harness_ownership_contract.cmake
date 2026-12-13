if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

set(_harness "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_netns_harness.sh")
set(_launcher "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_test_cluster.sh")
set(_provider "${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh")
set(_mothership "${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp")
set(_mothership_cluster_test "${PRODIGY_ROOT}/prodigy/mothership/mothership.cluster.test.h")
set(_virtual_datacenter "${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.h")
file(READ "${_harness}" _source)
file(READ "${_launcher}" _launcher_source)
file(READ "${_provider}" _provider_source)
file(READ "${_mothership}" _mothership_source)
file(READ "${_mothership_cluster_test}" _mothership_cluster_test_source)
file(READ "${_virtual_datacenter}" _virtual_datacenter_source)

file(READ "${PRODIGY_ROOT}/tools/evaluation/session.py" _evaluation_source)
foreach(_forbidden IN ITEMS "ip netns" "bpftool" "iptables" "mkfs" "mount --" "container exec" "unshare" "os.kill" "tar --zstd")
   string(FIND "${_evaluation_source}" "${_forbidden}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "evaluation client assumes infrastructure ownership: ${_forbidden}")
   endif()
endforeach()

foreach(_required IN ITEMS
   "mothershipProvisionVirtualDatacenterSeed"
   "mothershipProvisionVirtualDatacenterMembers"
   "prodigyBuildRemoteBootstrapBootMaterial"
   "mothershipVirtualDatacenterMembersProvisionedFilename")
   string(FIND "${_virtual_datacenter_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "Mothership must own canonical virtual-datacenter bootstrap material and phase receipts: ${_required}")
   endif()
endforeach()
foreach(_required IN ITEMS [[client.command("createCluster"]] [[client.command("removeCluster"]] [[client.command("reserveApplicationID"]] [[self.command("deploy"]])
   string(FIND "${_evaluation_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "evaluation must use Mothership's ordinary lifecycle operations: ${_required}")
   endif()
endforeach()

foreach(_forbidden IN ITEMS
   "configureTestCluster"
   "ip netns"
   "unshare"
   "mkfs.btrfs"
   "/sys/fs/cgroup"
   "cgroup.procs"
   "mount -"
   "mount --"
   "tc filter"
   "tar --zstd -xf"
   "PRODIGY_DEV_PREATTACH_SWITCHBOARD_BALANCER"
   "SWITCHBOARD_USE_PREATTACHED_XDP"
   "configure_dev_switchboard_balancer"
   "attach_dev_switchboard_balancer"
   "bpftool map update"
   "bpftool map delete"
   "rootfs/logs/stdout.log"
   "rootfs/logs/stderr.log"
   "container exec"
   "container run")
   if(_forbidden STREQUAL "configureTestCluster")
      # A whole command name only: Mothership's configureTestCluster*
      # subcommands (e.g. configureTestClusterPublicIngressSource) are
      # ordinary client operations the harness may request.
      if(_source MATCHES "(^|[^A-Za-z0-9_])configureTestCluster([^A-Za-z0-9_]|$)")
         message(FATAL_ERROR "Prodigy harness assumes a runtime-owned responsibility: ${_forbidden}")
      endif()
      continue()
   endif()
   string(FIND "${_source}" "${_forbidden}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "Prodigy harness assumes a runtime-owned responsibility: ${_forbidden}")
   endif()
endforeach()

set(_virtual_datacenter_test_helper [=[static inline bool mothershipClusterUsesVirtualDatacenter(const MothershipProdigyCluster& cluster)
{
  return cluster.deploymentMode == MothershipClusterDeploymentMode::test;
}]=])
string(FIND "${_mothership_cluster_test_source}" "${_virtual_datacenter_test_helper}" _virtual_datacenter_test_helper_position)
if(_virtual_datacenter_test_helper_position EQUAL -1)
   message(FATAL_ERROR "the virtual-datacenter ownership helper must select deploymentMode=test exactly")
endif()

string(FIND "${_mothership_source}" "bool startVirtualDatacenter" _virtual_datacenter_start)
string(FIND "${_mothership_source}" "if (mothershipClusterUsesVirtualDatacenter(cluster) == false)" _virtual_datacenter_start_gate)
string(FIND "${_mothership_source}" "mothershipStartVirtualDatacenterProvider(cluster, &failure)" _virtual_datacenter_start_provider)
string(FIND "${_mothership_source}" "bool stopVirtualDatacenter" _virtual_datacenter_stop)
if(_virtual_datacenter_start EQUAL -1 OR _virtual_datacenter_start_gate LESS _virtual_datacenter_start OR
   _virtual_datacenter_start_provider LESS _virtual_datacenter_start_gate OR
   _virtual_datacenter_start_provider GREATER _virtual_datacenter_stop)
   message(FATAL_ERROR "starting the synthetic virtual-datacenter provider must remain limited to test clusters")
endif()

string(SUBSTRING "${_mothership_source}" ${_virtual_datacenter_stop} -1 _virtual_datacenter_stop_source)
string(FIND "${_virtual_datacenter_stop_source}" "if (mothershipClusterUsesVirtualDatacenter(cluster) == false)" _virtual_datacenter_stop_gate)
string(FIND "${_virtual_datacenter_stop_source}" "mothershipStopVirtualDatacenterProvider(cluster, &failure)" _virtual_datacenter_stop_provider)
if(_virtual_datacenter_stop_gate EQUAL -1 OR _virtual_datacenter_stop_provider LESS _virtual_datacenter_stop_gate)
   message(FATAL_ERROR "stopping the synthetic virtual-datacenter provider must remain limited to test clusters")
endif()

foreach(_required IN ITEMS
   "\${machine_root}/var/log/prodigy"
   "mount --bind \"\${machine_root}/var/log/prodigy\" /var/log/prodigy")
   string(FIND "${_provider_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter machines must isolate Prodigy logs: ${_required}")
   endif()
endforeach()

foreach(_required IN ITEMS
   "mount --bind \"\${containers_root}\" /containers"
   "local transport_tls_path=\"\${workspace}/transport-tls/\${index}.json\""
   "--transport-tls-json-path=\${transport_tls_path}"
   "members_provisioned_path=\"\${workspace}/virtual-datacenter.members-provisioned\""
   "start_machine 1"
   "while [[ ! -r \"\${members_provisioned_path}\" ]]")
   string(FIND "${_provider_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter canonical two-phase bootstrap contract missing: ${_required}")
   endif()
endforeach()

foreach(_required IN ITEMS
   "machine_bpffs_root=\"\${filesystem_root}/machine-bpffs\""
   "mount -t bpf bpf \"\${machine_bpffs}\""
   "mount --bind \"\${PRODIGY_VDC_MACHINE_BPFFS}\" /sys/fs/bpf"
   "valid_machine_bpffs \"\${index}\" || failed 1 \"\$LINENO\"")
   string(FIND "${_provider_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter must retain a provider-owned bpffs per fake machine: ${_required}")
   endif()
endforeach()

foreach(_forbidden IN ITEMS
   "PRODIGY_DEV_SHARED_TRANSPORT_TLS_DIR="
   "shared-transport-tls"
   "/containers/store/prodigy-transport-tls")
   string(FIND "${_provider_source}" "${_forbidden}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter must receive Mothership-issued transport TLS material, not shared development TLS: ${_forbidden}")
   endif()
endforeach()

file(STRINGS "${_provider}" _provider_lines)
foreach(_provider_line IN LISTS _provider_lines)
   string(STRIP "${_provider_line}" _provider_line)
   if(_provider_line MATCHES "^mount --bind .+ /containers/store$")
      message(FATAL_ERROR "virtual datacenter must not bind over the machine-local /containers/store")
   endif()
endforeach()

foreach(_required IN ITEMS
   "public_ingress_mtu=1500"
   "ip route replace 198.18.0.0/16 via 172.31.0.2 dev \"\${host_edge}\" mtu \"\${public_ingress_mtu}\""
   "ip netns exec \"\${parent_ns}\" ip route replace 198.18.0.0/16 via \"\${private4_prefix}.10\" dev vdcbr0 src \"\${private4_prefix}.1\" mtu \"\${public_ingress_mtu}\""
   "ip route del 198.18.0.0/16 via 172.31.0.2 dev \"\${host_edge}\""
   "iptables -t nat -A POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o \"\${host_edge}\" -j SNAT --to-source 172.31.0.1"
   "iptables -t nat -D POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o \"\${host_edge}\" -j SNAT --to-source 172.31.0.1")
   string(FIND "${_provider_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter external boundary contract missing: ${_required}")
   endif()
endforeach()

# The provider, not a harness, supplies what a site's routers and a machine's
# provisioning would: routable addresses are off-link at every machine and the
# VDC router carries them to the cluster; machine public addresses stay direct
# routes; a machine's own IPv4 stack can leave the site; and each fake machine
# is provisioned for low-port binds and a wide client port range.
foreach(_required IN ITEMS
   "ip netns exec \"\${child_ns}\" ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via \"\${private6_prefix}::1\" dev bond0"
   "\"2602:fac0:0:12ab:34cd::\$(printf '%x' \"\${host_octet}\")/128\" via \"\${private6_prefix}::\$(printf '%x' \"\${host_octet}\")\" dev vdcbr0"
   "ip netns exec \"\${parent_ns}\" iptables -t nat -A POSTROUTING -s \"\${private4_subnet}\" -o \"\${parent_edge}\" -p \"\${protocol}\" -j SNAT --to-source 172.31.0.2:61000-65535"
   "ip netns exec \"\${parent_ns}\" iptables -t nat -A POSTROUTING -s \"\${private4_subnet}\" -o \"\${parent_edge}\" -p icmp -j SNAT --to-source 172.31.0.2"
   "ip netns exec \"\${child_ns}\" sysctl -q -w net.ipv4.ip_unprivileged_port_start=0"
   "ip netns exec \"\${child_ns}\" sysctl -q -w net.ipv4.ip_local_port_range=\"1024 65535\"")
   string(FIND "${_provider_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "virtual datacenter machine provisioning contract missing: ${_required}")
   endif()
endforeach()
# Socket buffer ceilings are not per network namespace: writing them from a
# fake machine would change the host.
if(_provider_source MATCHES "sysctl (-q )?-w[^\n]*net\\.core\\.[rw]mem_max")
   message(FATAL_ERROR "virtual datacenter must not write host-wide net.core socket buffer ceilings")
endif()
# A harness never writes addresses, routes, links or sysctls into fake machines
# or the VDC parent; the provider owns that plumbing.
if(_source MATCHES "(nsenter|ip netns exec)[^\n]*(ip (-[46] )?(addr|address|route|link|neigh|rule) (add|replace|change|del|delete|flush|set)|sysctl -[a-z]*w)")
   message(FATAL_ERROR "the harness writes fake-machine networking that belongs to the provider")
endif()

foreach(_required IN ITEMS
   "Darwin)"
   "container exec"
   [["${launcher}" exec "${instance}" -- env -C "${guest_repo}"]]
   [[exec "${launcher}" run "${instance}" -- "${self}"]]
   [["${launcher}" verify "${instance}"]]
   [[/usr/bin/sudo /sbin/route -n add -net "${apple_route_prefix}" "${apple_guest_ipv4}" -mtu "${apple_route_mtu}"]]
   [[/usr/bin/sudo /sbin/route -n delete -net "${apple_route_prefix}" "${apple_guest_ipv4}"]]
   "PRODIGY_DEV_TEST_BOUNDARY=apple-container"
   "prodigy-disposable-linux-v1")
   string(FIND "${_launcher_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "Prodigy test-cluster host launcher contract missing: ${_required}")
   endif()
endforeach()

string(FIND "${_launcher_source}" "   Darwin)" _darwin_branch)
string(FIND "${_launcher_source}" "/usr/bin/sudo /sbin/route -n add -net \"\${apple_route_prefix}\" \"\${apple_guest_ipv4}\" -mtu \"\${apple_route_mtu}\"" _darwin_route_add)
string(FIND "${_launcher_source}" "/usr/bin/sudo /sbin/route -n delete -net \"\${apple_route_prefix}\" \"\${apple_guest_ipv4}\"" _darwin_route_delete)
string(FIND "${_launcher_source}" "trap cleanup_apple_container EXIT" _darwin_cleanup_trap)
string(FIND "${_launcher_source}" "exec \"\${launcher}\" run \"\${instance}\"" _darwin_container_run)
string(FIND "${_launcher_source}" "   Linux)" _linux_branch)
if(_darwin_branch EQUAL -1 OR _linux_branch EQUAL -1 OR
   _darwin_cleanup_trap EQUAL -1 OR
   _darwin_route_add LESS _darwin_branch OR _darwin_route_add GREATER _linux_branch OR
   _darwin_route_delete LESS _darwin_branch OR _darwin_route_delete GREATER _linux_branch OR
   _darwin_cleanup_trap GREATER _darwin_route_add OR
   _darwin_container_run LESS _darwin_branch OR _darwin_container_run GREATER _darwin_cleanup_trap)
   message(FATAL_ERROR "Apple host route setup and teardown must remain confined to the Darwin launcher branch")
endif()

set(_two_cluster_coexistence "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_two_cluster_coexistence.sh")
file(READ "${_two_cluster_coexistence}" _two_cluster_source)
foreach(_required IN ITEMS
   "createCluster"
   "clusterReport"
   "faultTestCluster"
   "removeCluster"
   "enableFakeIpv4Boundary:false"
   "TWO_CLUSTER_COEXISTENCE_EVIDENCE")
   string(FIND "${_two_cluster_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "two-cluster coexistence client missing required Mothership lifecycle assertion: ${_required}")
   endif()
endforeach()
foreach(_forbidden IN ITEMS "ip netns" "unshare" "mount --" "bpftool")
   string(FIND "${_two_cluster_source}" "${_forbidden}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "two-cluster coexistence client assumes a forbidden runtime or infrastructure owner: ${_forbidden}")
   endif()
endforeach()
if(_two_cluster_source MATCHES "mship[^\n]*[[:space:]](deploy|reserveApplicationID|reserveServiceID|probeTestCluster)([[:space:]]|$)")
   message(FATAL_ERROR "two-cluster coexistence client must use only the declared lifecycle/report/fault Mothership operations")
endif()
string(FIND "${_source}" "--two-cluster-coexistence=*)" _two_cluster_option)
string(FIND "${_source}" "prodigy_dev_two_cluster_coexistence.sh" _two_cluster_dispatch)
if(_two_cluster_option EQUAL -1 OR _two_cluster_dispatch EQUAL -1)
   message(FATAL_ERROR "netns harness must dispatch the bounded two-cluster coexistence client")
endif()

foreach(_transport_client IN ITEMS prodigy_dev_transport_lifecycle_qualification.sh prodigy_dev_transport_offline_add_qualification.sh)
   file(READ "${PRODIGY_ROOT}/prodigy/dev/tests/${_transport_client}" _transport_source)
   foreach(_required IN ITEMS "createCluster" "faultTestCluster" "removeCluster" "--check-boundary")
      string(FIND "${_transport_source}" "${_required}" _position)
      if(_position EQUAL -1)
         message(FATAL_ERROR "${_transport_client} is missing the Mothership lifecycle/boundary contract: ${_required}")
      endif()
   endforeach()
   foreach(_forbidden IN ITEMS "ip netns" "unshare" "mount --" "bpftool" "iptables" "systemctl" "sshd " "tar --zstd -xf" "cgroup.procs")
      string(FIND "${_transport_source}" "${_forbidden}" _position)
      if(NOT _position EQUAL -1)
         message(FATAL_ERROR "${_transport_client} assumes provider/runtime ownership: ${_forbidden}")
      endif()
   endforeach()
endforeach()

# Returns the first provider-owned operation a test-cluster scenario performs,
# or an empty string. configureTestCluster is matched as a whole command name:
# Mothership's own configureTestCluster* subcommands (for example
# configureTestClusterPublicIngressSource) are ordinary client operations.
function(_scenario_provider_violation _out _scenario_source)
   set(_violation "")
   if(_scenario_source MATCHES "(^|[^A-Za-z0-9_])configureTestCluster([^A-Za-z0-9_]|$)")
      set(_violation "configureTestCluster")
   else()
      foreach(_forbidden IN ITEMS
         "PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS="
         "mkfs.ext4"
         "losetup"
         "ip netns add"
         "nft -f"
         "nft add"
         "nft create"
         "nft delete"
         "bpftool map update"
         "bpftool map delete")
         string(FIND "${_scenario_source}" "${_forbidden}" _position)
         if(NOT _position EQUAL -1)
            set(_violation "${_forbidden}")
            break()
         endif()
      endforeach()
   endif()
   set(${_out} "${_violation}" PARENT_SCOPE)
endfunction()

# Self-check of the matcher: the bare command is provider ownership; a longer
# Mothership subcommand that merely starts with the same name is not.
_scenario_provider_violation(_probe "configureTestCluster --keep\n")
if(NOT _probe STREQUAL "configureTestCluster")
   message(FATAL_ERROR "Scenario ownership matcher missed a bare configureTestCluster")
endif()
_scenario_provider_violation(_probe "\"$mothership_bin\" configureTestClusterPublicIngressSource absent --keep\n")
if(NOT _probe STREQUAL "")
   message(FATAL_ERROR "Scenario ownership matcher rejected the Mothership subcommand configureTestClusterPublicIngressSource")
endif()

file(GLOB _scenario_scripts "${PRODIGY_ROOT}/prodigy/dev/tests/*.sh")
foreach(_scenario IN LISTS _scenario_scripts)
   file(READ "${_scenario}" _scenario_source)
   if(_scenario_source MATCHES "createCluster|prodigy_dev_netns_harness\\.sh|faultTestCluster")
      _scenario_provider_violation(_violation "${_scenario_source}")
      if(NOT _violation STREQUAL "")
         message(FATAL_ERROR "${_scenario}: test-cluster scenario assumes provider ownership: ${_violation}")
      endif()
   endif()
endforeach()

if(_source MATCHES "ip link set[^\n]*bond0[^\n]*(xdp|xdpgeneric)[^\n]*obj" OR
   _source MATCHES "ip link set[^\n]*bond0[^\n]*xdp off")
   message(FATAL_ERROR "Prodigy harness must not attach, replace, or detach the runtime switchboard program")
endif()

foreach(_required IN ITEMS
   "\${mothership_bin}\" createCluster"
   "\${mothership_bin}\" removeCluster"
   "\${mothership_bin}\" reserveApplicationID"
   "\${mothership_bin}\" reserveServiceID"
   "\${mothership_bin}\" deploy"
   "\${mothership_bin}\" clusterReport"
   "\${mothership_bin}\" applicationReport"
   "\${mothership_bin}\" containerLogs")
   string(FIND "${_source}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "Prodigy harness Mothership-only control contract missing: ${_required}")
   endif()
endforeach()

# faultTestCluster kill is pure disruption. The provider body may only read
# the machine's cgroup and /proc views and send one signal through a pidfd;
# it must never write Prodigy-owned runtime state or repair anything.
string(FIND "${_provider_source}" "fault_kill_container()\n{\n" _kill_begin)
string(FIND "${_provider_source}" "\ncase \"\${1:-}\" in" _kill_end)
if(_kill_begin EQUAL -1 OR _kill_end LESS _kill_begin)
   message(FATAL_ERROR "the test-cluster container kill fault must live in the Mothership provider")
endif()
math(EXPR _kill_length "${_kill_end} - ${_kill_begin}")
string(SUBSTRING "${_provider_source}" ${_kill_begin} ${_kill_length} _kill_body)
foreach(_forbidden IN ITEMS
   "cgroup.freeze" "cgroup.kill" "write_text" "os.write" "os.rename" "os.unlink" "os.remove"
   "os.mkdir" "rmtree" "mount" "btrfs" "bpftool" "ip link" "ip netns" "nsenter" "unshare" "tc " "iptables"
   "rm -" "mv -" "/containers/storage" "prodigy.state" "fault-machine" "start_machine" "reset_machine_cgroup"
   "kill -" "os.kill" "signal.SIGSTOP" "signal.SIGCONT" "subprocess")
   string(FIND "${_kill_body}" "${_forbidden}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "the container kill fault may not mutate or repair runtime state: ${_forbidden}")
   endif()
endforeach()
foreach(_required IN ITEMS
   "pidfd_send_signal(pidfd, signal.SIGKILL if signal_name == \"KILL\" else signal.SIGTERM)"
   "[[ \"\${signal_name}\" == KILL || \"\${signal_name}\" == TERM ]] || return 2"
   ">> \"\${workspace}/fault-events.log\"")
   string(FIND "${_kill_body}" "${_required}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "the container kill fault must signal exactly one validated container: ${_required}")
   endif()
endforeach()
# Its only file write is the provider's own fault-event journal.
string(REGEX MATCHALL ">>? \"[^\"]*\"" _kill_writes "${_kill_body}")
foreach(_write IN LISTS _kill_writes)
   if(NOT _write STREQUAL ">> \"\${workspace}/fault-events.log\"")
      message(FATAL_ERROR "the container kill fault may only append its provider fault-event record: ${_write}")
   endif()
endforeach()
# Mothership's typed code validates and proves placement before it authorizes
# the provider.
string(FIND "${_mothership_source}" "void runFaultTestClusterContainerKill(" _kill_command)
string(FIND "${_mothership_source}" "mothershipParseTestContainerKillRequest(argv[2]" _kill_parse)
string(FIND "${_mothership_source}" "mothershipTestContainerKillUUIDOnMachine(status" _kill_placed)
string(FIND "${_mothership_source}" "mothershipResolveTestContainerKillSelector(view" _kill_selected)
string(FIND "${_mothership_source}" "mothershipBuildTestContainerKillProviderArguments(" _kill_provider)
if(_kill_command EQUAL -1 OR _kill_parse LESS _kill_command OR _kill_placed LESS _kill_parse OR
   _kill_selected LESS _kill_parse OR _kill_provider LESS _kill_placed OR _kill_provider LESS _kill_selected)
   message(FATAL_ERROR "Mothership must validate the kill request and prove placement before authorizing the provider")
endif()

# The manifest's parentPid is the virtual-datacenter provider, which runs in
# the host network namespace. A harness client or observation entering its
# network namespace runs on the host, not on the virtual datacenter's public
# side; prodigy_dev_vdc_parent_netns enters pvd-p-<identity> instead.
file(GLOB _harness_scripts "${PRODIGY_ROOT}/prodigy/dev/tests/*.sh")
foreach(_script IN LISTS _harness_scripts)
   file(STRINGS "${_script}" _parent_net_entries REGEX
      [[nsenter.*-t[ ]+"?\$[{]?(parent|provider)[A-Za-z_]*[}]?"?[ ]+(-n|--net)]])
   if(_parent_net_entries)
      message(FATAL_ERROR "harness enters the manifest parent's network namespace (the host's) in ${_script}: ${_parent_net_entries}")
   endif()
endforeach()
