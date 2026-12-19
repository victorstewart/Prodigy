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

# A container with a background or isolated child delegates cpu, memory and
# pids to them, so each child has its own memory.peak and limits; launch
# fails if the slice refuses the controllers. Adoption after a Neuron
# restart reopens the same children, whose controllers the kernel keeps.
foreach(REQUIRED IN ITEMS
   "if (isolatedChildren > 0 || backgroundChild)"
   "const String controllers = \"+cpu +memory +pids\"_ctv;"
   "middirfd, \"cgroup.subtree_control\"_ctv, controllers) != int(controllers.size()))")
   string(FIND "${CONTAINERS}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "container child cgroups must get the memory controller: missing ${REQUIRED}")
   endif()
endforeach()

# The application resets its own peak descriptor for each job. The limits
# remain owned by the Neuron.
string(REGEX REPLACE "[ \t\r\n]+" " " CGROUP_SOURCE "${CONTAINERS}")
foreach(REQUIRED IN ITEMS
   "fchownat(child, \".\", uid_t(-1), container->executionHostID, 0) != 0"
   "fchmodat(child, \".\", 0710, 0) != 0")
   string(FIND "${CGROUP_SOURCE}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "isolated worker directory needs search-only group access: missing ${REQUIRED}")
   endif()
endforeach()
foreach(FILE IN ITEMS cgroup.procs memory.peak)
   string(FIND "${CGROUP_SOURCE}"
      "fchownat(child, \"${FILE}\", container->executionHostID, container->executionHostID, 0) != 0"
      POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "isolated child must delegate ${FILE} to its execution identity")
   endif()
endforeach()
if(CGROUP_SOURCE MATCHES "fchownat\\(child, \"(memory\\.(high|max|swap\\.max)|cpu\\.max|pids\\.max)\"")
   message(FATAL_ERROR "isolated child resource limits must stay root-owned")
endif()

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
   "prodigyRequireDedicatedCoresAt(middirfd, container->lcores[0], uint16_t(container->plan.logicalCores()), partition)"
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
# restores the previous range when the kernel reports it invalid. The defrag
# behind allocateCores moves cores only through prodigyMoveDedicatedCoresAt,
# which also re-pins the container's pinned threads, and runs it on the
# artifact worker: the freeze waits up to a second for the kernel, which Ring
# must never do. applyContainerCPUCoreTarget
# writes and restores itself. A new cpuset.cpus write site must join this
# list with the same guard.
function(prodigy_function_body FUNCTION OUT)
   string(FIND "${CONTAINERS}" "${FUNCTION}" START)
   if(START EQUAL -1)
      message(FATAL_ERROR "dedicated cpuset rewrite owner is missing: ${FUNCTION}")
   endif()
   string(SUBSTRING "${CONTAINERS}" ${START} -1 BODY)
   string(FIND "${BODY}" "\n  }\n" END)
   string(SUBSTRING "${BODY}" 0 ${END} BODY)
   set(${OUT} "${BODY}" PARENT_SCOPE)
endfunction()
prodigy_function_body("static ProdigyHostTask<bool> defragIsolatedCores(" DEFRAG)
foreach(REQUIRED IN ITEMS "co_await runStorageStepOnWorker("
                          "prodigyMoveDedicatedCoresAt(slicefd, index, holeIndex, ownerCores, requirePartition, reason)")
   string(FIND "${DEFRAG}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "the isolated-core defrag must move cores through prodigyMoveDedicatedCoresAt on the artifact worker: missing ${REQUIRED}")
   endif()
endforeach()
foreach(FORBIDDEN IN ITEMS "sched_setaffinity" "sched_getaffinity" "\"cpuset.cpus\"_ctv")
   string(FIND "${DEFRAG}" "${FORBIDDEN}" POSITION)
   if(NOT POSITION EQUAL -1)
      message(FATAL_ERROR "allocateCores rewrites cores or pins outside prodigyMoveDedicatedCoresAt: found ${FORBIDDEN}")
   endif()
endforeach()
prodigy_function_body("static bool applyContainerCPUCoreTarget(" STEP)
foreach(REQUIRED IN ITEMS "\"cpuset.cpus\"_ctv, previous)" "prodigyRequireDedicatedCoresAt(sliceFD, lowCore, targetCores, partition)"
                          "prodigyRequireDedicatedCoresAt(sliceFD, lowCore, currentCores, restored)")
   string(FIND "${STEP}" "${REQUIRED}" POSITION)
   if(POSITION EQUAL -1)
      message(FATAL_ERROR "applyContainerCPUCoreTarget rewrites cpuset.cpus without the invalid-partition restore: missing ${REQUIRED}")
   endif()
endforeach()
string(REGEX MATCHALL "openWriteAtClose\\([A-Za-z]+, \"cpuset\\.cpus\"_ctv" CPUSET_WRITES "${CONTAINERS}")
list(LENGTH CPUSET_WRITES CPUSET_WRITE_COUNT)
if(NOT CPUSET_WRITE_COUNT EQUAL 2)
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
