file(READ "${PRODIGY_ROOT}/prodigy/neuron/containers.h" CONTAINERS)
file(READ "${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh" VIRTUAL_DATACENTER_PROVIDER)

foreach(REQUIRED IN ITEMS
   "static int create_cgroupv2(Container *container, String *failureReport = nullptr)"
   "requireCgroupSetting(\"cgroup.max.descendants\"_ctv, cgroupBound)"
   "requireCgroupSetting(\"cgroup.max.depth\"_ctv, \"1\"_ctv)"
   "pidsMax.assignItoa(prodigyContainerRuntimeLimits.maxPids);"
   "requireCgroupSetting(\"pids.max\"_ctv, pidsMax)"
   "? prodigyApplySharedCPUQuotaAt(middirfd, applicationRequestedCPUMillis(container->plan.config))"
   "container->cgroup = create_cgroupv2(container, &cgroupFailure)")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "container cgroup bounds must fail closed: missing ${REQUIRED}")
   endif()
endforeach()

foreach(REQUIRED IN ITEMS
   "const char *overcommit = getenv(\"PRODIGY_DEV_TEST_OVERCOMMIT_CPUS\")")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "test-cluster CPU overcommit must preserve production cpuset partitions: missing ${REQUIRED}")
   endif()
endforeach()

foreach(REQUIRED IN ITEMS
   "(prodigyTestClusterOvercommitsCPUs() == false &&"
   "if (container->plan.usesIsolatedCPUs() && prodigyTestClusterOvercommitsCPUs() == false)")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "cpuset partition roots must preserve production isolation and shared CPU semantics: missing ${REQUIRED}")
   endif()
endforeach()

# containers.slice is a root partition: an isolated one has no load balancing
# and makes every child root partition invalid. A dedicated container's
# partition is read back, and a shared slice never lists the container set.
foreach(REQUIRED IN ITEMS
   "prodigyArrangeContainerCPUPartitions(containersFD, partitionFailure, childPartitionFailures) == false"
   "prodigyRequireRootPartitionAt(middirfd, partition)"
   "if (container->plan.usesSharedCPUs() == false)")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "container cpuset partitions must be load balanced and verified: missing ${REQUIRED}")
   endif()
endforeach()
foreach(FORBIDDEN IN ITEMS
   "\"isolated\"_ctv) == false"
   "prodigyFormatLinuxCPUList(containerCPUSet, path)")
   string(FIND "${CONTAINERS}" "${FORBIDDEN}" POSITION)
   if(NOT POSITION EQUAL -1)
      message(FATAL_ERROR "container cpuset layout regressed: found ${FORBIDDEN}")
   endif()
endforeach()

# Every rewrite of a dedicated container's cores reads its partition back and
# restores the previous range when the kernel reports it invalid: the defrag
# in allocateCores and the in-place step in applyContainerCPUCoreTarget. A new
# cpuset.cpus write site must join this list with the same guard.
foreach(FUNCTION IN ITEMS "static bool allocateCores(" "static bool applyContainerCPUCoreTarget(")
   string(FIND "${CONTAINERS}" "${FUNCTION}" START)
   if(START EQUAL -1)
      message(FATAL_ERROR "dedicated cpuset rewrite owner is missing: ${FUNCTION}")
   endif()
   string(SUBSTRING "${CONTAINERS}" ${START} -1 BODY)
   string(FIND "${BODY}" "\n  }\n" END)
   string(SUBSTRING "${BODY}" 0 ${END} BODY)
   foreach(REQUIRED IN ITEMS "\"cpuset.cpus\"_ctv, previous)" "prodigyRequireRootPartitionAt(")
      string(FIND "${BODY}" "${REQUIRED}" POSITION)
      if(POSITION EQUAL -1)
         message(FATAL_ERROR "${FUNCTION} rewrites cpuset.cpus without the invalid-partition restore: missing ${REQUIRED}")
      endif()
   endforeach()
endforeach()
string(REGEX MATCHALL "openWriteAtClose\\([A-Za-z]+, \"cpuset\\.cpus\"_ctv" CPUSET_WRITES "${CONTAINERS}")
list(LENGTH CPUSET_WRITES CPUSET_WRITE_COUNT)
if(NOT CPUSET_WRITE_COUNT EQUAL 4)
   message(FATAL_ERROR "containers.h has ${CPUSET_WRITE_COUNT} direct cpuset.cpus writes; each must read the partition back and restore on failure")
endif()

# Every shared-CPU grant (creation above, an in-place core step, adoption
# after a Neuron restart) goes through the one owner of cpu.max and cpu.weight.
file(READ "${PRODIGY_ROOT}/prodigy/neuron/neuron.h" NEURON)
foreach(REQUIRED IN ITEMS
   "prodigyApplySharedCPUQuotaAt(sliceFD, applicationRequestedCPUMillis(target))")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "an in-place shared CPU step must apply the whole grant: missing ${REQUIRED}")
   endif()
endforeach()
string(FIND "${NEURON}" "prodigyApplySharedCPUQuotaAt(sliceFD, applicationRequestedCPUMillis(container->plan.config))" POSITION)
if(POSITION EQUAL -1)
   message(FATAL_ERROR "adoption after a Neuron restart must reapply the shared CPU grant")
endif()

string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" "PRODIGY_DEV_TEST_OVERCOMMIT_CPUS=1" POSITION)
if(POSITION EQUAL -1)
   message(FATAL_ERROR "virtual datacenter provider must opt fake machines into test-only CPU overcommit")
endif()

foreach(REQUIRED IN ITEMS
   [[printf '1\n' > "${machine_cgroup}/cgroup.kill"]]
   [[find "${machine_cgroup}" -mindepth 1 -depth -type d -exec rmdir {} \;]]
   [[child="$(find "${machine_cgroup}" -mindepth 1 -maxdepth 1 -type d -print -quit)"]]
   [=[if [[ -z "${child}" && ! -s "${machine_cgroup}/cgroup.procs" ]]]=]
   [[for controller in cpuset cpu memory pids]]
   [[printf -- '-%s\n' "${controller}" > "${machine_cgroup}/cgroup.subtree_control"]])
   string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "empty fake-machine restart must fully reset its cgroup: missing ${REQUIRED}")
   endif()
endforeach()

string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" [[   reset_machine_cgroup "${index}"
   start_machine "${index}"
   publish_runtime]] RESET_THEN_START_POSITION)
if(RESET_THEN_START_POSITION EQUAL -1)
   message(FATAL_ERROR "established-empty fake-machine restart must reset its cgroup before starting the replacement process")
endif()

string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" [[machine_application_container_state()]] MACHINE_CGROUP_POLICY)
string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" [[handle_machine_exit()]] EXIT_POLICY_OWNER)
string(FIND "${VIRTUAL_DATACENTER_PROVIDER}" [[MOTHERSHIP_RUNTIME_EXIT_HOLD]] LIVE_CONTAINER_HOLD)
if(MACHINE_CGROUP_POLICY EQUAL -1 OR EXIT_POLICY_OWNER EQUAL -1 OR LIVE_CONTAINER_HOLD EQUAL -1)
   message(FATAL_ERROR "unexpected runtime exit must retain a fail-closed application-cgroup policy owner")
endif()
