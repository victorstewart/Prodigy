if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# The container store root has one definition.  Every product path into the
# containers root, the app store or the system store derives from
# ContainerStoreRoot, which defaults to the production layout; unit tests
# point it at a private directory.
set(_definition "${PRODIGY_ROOT}/prodigy/container.store.root.h")
set(_failures "")

file(GLOB_RECURSE _product_sources
   LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.hpp" "${PRODIGY_ROOT}/prodigy/*.c"
   "${PRODIGY_ROOT}/prodigy/*.cc" "${PRODIGY_ROOT}/prodigy/*.cpp"
   "${PRODIGY_ROOT}/switchboard/*.h" "${PRODIGY_ROOT}/switchboard/*.cpp" "${PRODIGY_ROOT}/switchboard/*.c"
   "${PRODIGY_ROOT}/networking/*.h" "${PRODIGY_ROOT}/networking/*.cpp"
   "${PRODIGY_ROOT}/services/*.h" "${PRODIGY_ROOT}/services/*.cpp"
   "${PRODIGY_ROOT}/enums/*.h" "${PRODIGY_ROOT}/macros/*.h" "${PRODIGY_ROOT}/ebpf/*.h" "${PRODIGY_ROOT}/ebpf/*.c"
   "${PRODIGY_ROOT}/*.h")
set(_scanned 0)
foreach(_source IN LISTS _product_sources)
   if(_source STREQUAL _definition OR _source MATCHES "/prodigy/dev/")
      continue()
   endif()
   math(EXPR _scanned "${_scanned} + 1")
   file(READ "${_source}" _text)
   foreach(_literal IN ITEMS "/containers/store" "/containers/system-store")
      string(FIND "${_text}" "${_literal}" _position)
      if(NOT _position EQUAL -1)
         string(APPEND _failures "\n  ${_source} names ${_literal}; derive it from ContainerStoreRoot")
      endif()
   endforeach()
endforeach()
if(_scanned LESS 100)
   message(FATAL_ERROR "container store root contract scanned only ${_scanned} product sources")
endif()

file(READ "${_definition}" _definition_text)
foreach(_required IN ITEMS
   "productionContainers = \"/containers\"_ctv"
   "productionApp = \"/containers/store\"_ctv"
   "productionSystem = \"/containers/system-store\"_ctv")
   string(FIND "${_definition_text}" "${_required}" _position)
   if(_position EQUAL -1)
      string(APPEND _failures "\n  ${_definition} lost its production default: ${_required}")
   endif()
endforeach()

# The Neuron operates on the containers root only through the owner: no
# Neuron source opens, derives or removes a literal /containers path.  (Remote
# install and removal scripts describe a target machine and stay outside this
# rule; so do messages that merely mention the directory.)
set(_operational_containers_literal "[(<=,{][ ]*\"/containers[/\"]")
file(GLOB_RECURSE _neuron_sources LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/neuron/*.h" "${PRODIGY_ROOT}/prodigy/neuron/*.cpp")
list(LENGTH _neuron_sources _neuron_count)
if(_neuron_count LESS 10)
   message(FATAL_ERROR "container store root contract found only ${_neuron_count} Neuron sources")
endif()
foreach(_source IN LISTS _neuron_sources)
   file(STRINGS "${_source}" _lines REGEX "${_operational_containers_literal}")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _line)
      string(APPEND _failures "\n  ${_source} operates on a literal /containers path; derive it from ContainerStoreRoot: ${_line}")
   endforeach()
endforeach()

# Names and removals have one validating owner in the definition.
foreach(_required IN ITEMS "static bool validEntryName(" "static bool containersEntry(" "static bool storageEntry(" "static bool removable(")
   string(FIND "${_definition_text}" "${_required}" _position)
   if(_position EQUAL -1)
      string(APPEND _failures "\n  ${_definition} lost its validating owner: ${_required}")
   endif()
endforeach()

# One mechanism: no per-instance or per-call store root overrides.
file(GLOB_RECURSE _all_sources LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.cpp")
foreach(_source IN LISTS _all_sources)
   file(READ "${_source}" _text)
   foreach(_forbidden IN ITEMS "containerArtifactStoreRoot" "debugSystemStoreRoot" "AtRoot(")
      string(FIND "${_text}" "${_forbidden}" _position)
      if(NOT _position EQUAL -1)
         string(APPEND _failures "\n  ${_source} reintroduces a store root override: ${_forbidden}")
      endif()
   endforeach()
endforeach()

# A unit test that links the Brain, Neuron, Mothership, or the store itself
# moves the roots to a private directory before anything touches the store.
file(GLOB _unit_sources LIST_DIRECTORIES false "${PRODIGY_ROOT}/prodigy/dev/tests/*_unit.cpp")
foreach(_source IN LISTS _unit_sources)
   file(READ "${_source}" _text)
   if(_text MATCHES "#include <prodigy/(brain/brain\\.h|neuron/neuron\\.h|neuron/containers\\.h|containerstore\\.h|mothership/mothership\\.cpp)>")
      string(FIND "${_text}" "ContainerStoreTestRoot::install()" _position)
      if(_position EQUAL -1)
         string(APPEND _failures "\n  ${_source} reaches the container store without ContainerStoreTestRoot::install()")
      endif()
   endif()
endforeach()

# A unit test never operates on the host's /containers: it may assert about
# the string, or lstat/stat it to prove it was left alone, but never hand a
# literal /containers path to a call that opens, creates, removes, mounts,
# reads or stores it as a path.  Fixtures take
# their paths from ContainerStoreRoot (pointed at a private directory by
# ContainerStoreTestRoot) or from their own temporary trees.
set(_test_operation_on_containers
   "(open|openat|mkdir|mkdirat|rmdir|unlink|unlinkat|rename|renameat|opendir|chmod|chown|mount|umount|umount2|truncate|remove|remove_all|create_directory|create_directories|directory_iterator|recursive_directory_iterator|is_directory|exists|path|artifactRootPath\\.assign|rootfsPath\\.assign|storageRootPath\\.assign|storagePayloadPath\\.assign|backingFilePath\\.assign|nocow|destroySubvolume|readBtrfsImage|pathAbsent|startForArtifactTest)[ ]*\\([^\"]*\"/containers[/\"]")
file(GLOB _test_sources LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/dev/tests/*_unit.cpp" "${PRODIGY_ROOT}/prodigy/dev/tests/*.h")
list(LENGTH _test_sources _test_count)
if(_test_count LESS 50)
   message(FATAL_ERROR "container store root contract found only ${_test_count} unit test sources")
endif()
foreach(_source IN LISTS _test_sources)
   file(STRINGS "${_source}" _lines REGEX "${_test_operation_on_containers}")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _line)
      string(APPEND _failures "\n  ${_source} operates on the host's /containers: ${_line}")
   endforeach()
endforeach()

# The Neuron's runtime state (each container's runtime directory and the
# ingress admission records) lives below ContainerStoreRoot's runtime parent,
# /run in production.  Neither Neuron nor unit sources name those directories
# literally; unit tests get a private tmpfs parent from ContainerStoreTestRoot.
string(FIND "${_definition_text}" "productionRuntimeParent = \"/run\"_ctv" _position)
if(_position EQUAL -1)
   string(APPEND _failures "\n  ${_definition} lost its production runtime parent")
endif()
foreach(_source IN LISTS _neuron_sources _test_sources)
   file(STRINGS "${_source}" _lines REGEX "\"/run/prodigy/(containers|ingress-admission)|open[ ]*\\(\"/run\"")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _line)
      string(APPEND _failures "\n  ${_source} names the Neuron runtime root literally; derive it from ContainerStoreRoot: ${_line}")
   endforeach()
endforeach()

# Test scripts and unit sources never delete, create or mount a fixed host
# path outside a proven private boundary.
#  - A shell rm -r whose operand starts with a variable uses ${VAR:?}, so an
#    empty variable cannot collapse the path onto the host's root.
#  - A shell script that runs rm -r, rmdir, mkdir, mount or umount on a literal
#    host path (/containers, /etc, /var, /run, /mnt, /sys/fs, /proc/sys, /root,
#    /usr, /opt, /srv, /home) first proves a private mount namespace (it
#    compares ns/mnt) or a disposable Linux boundary (prodigy-disposable-linux-v1).
#  - A unit source never hands such a literal path to a call that removes,
#    creates or mounts it, and never runs rm -r or rmdir on one through a shell,
#    except inside removalSandboxCommand(), whose read-only sandbox the
#    cluster-removal unit proves before it runs anything.
set(_host_paths "/(containers|etc|var|run|mnt|sys/fs|proc/sys|root|usr|opt|srv|home)([/\" ')]|$)")
file(GLOB _host_scripts LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/dev/tests/*.sh" "${PRODIGY_ROOT}/prodigy/mothership/*.sh")
list(LENGTH _host_scripts _host_script_count)
if(_host_script_count LESS 50)
   message(FATAL_ERROR "container store root contract found only ${_host_script_count} test scripts")
endif()
foreach(_source IN LISTS _host_scripts)
   file(STRINGS "${_source}" _lines REGEX "rm[ ]+-[a-zA-Z]*[rR]")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _stripped)
      if(_stripped MATCHES "^#")
         continue()
      endif()
      if(_line MATCHES "rm[ ]+-[a-zA-Z]*[rR][^|;&]*\"?\\$\\{?[A-Za-z_][A-Za-z0-9_]*\\}?\"?/")
         string(APPEND _failures "\n  ${_source} removes below a variable that may be empty; use \${VAR:?}: ${_stripped}")
      endif()
   endforeach()
   file(STRINGS "${_source}" _lines REGEX "(^|[ ;&|(\"'])(rm[ ]+-[a-zA-Z]*[rR][a-zA-Z]*|rmdir|mkdir|mount|umount)[ ]([^#]*[ ])?${_host_paths}")
   set(_host_lines "")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _stripped)
      if(NOT _stripped MATCHES "^#")
         list(APPEND _host_lines "${_stripped}")
      endif()
   endforeach()
   if(NOT _host_lines STREQUAL "")
      file(READ "${_source}" _text)
      string(FIND "${_text}" "ns/mnt" _mntns)
      string(FIND "${_text}" "prodigy-disposable-linux-v1" _marker)
      if(_mntns EQUAL -1 AND _marker EQUAL -1)
         foreach(_line IN LISTS _host_lines)
            string(APPEND _failures "\n  ${_source} operates on a host path without proving a private mount namespace or disposable boundary: ${_line}")
         endforeach()
      endif()
   endif()
endforeach()
file(GLOB _host_units LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/dev/tests/*.cpp" "${PRODIGY_ROOT}/prodigy/dev/tests/*.h" "${PRODIGY_ROOT}/prodigy/dev/tests/*.c")
foreach(_source IN LISTS _host_units)
   file(STRINGS "${_source}" _lines REGEX "(remove_all|remove|rmdir|unlink|unlinkat|mkdir|mkdirat|mount|umount|umount2|create_directory|create_directories)[ ]*\\([^\"]*\"${_host_paths}")
   foreach(_line IN LISTS _lines)
      string(STRIP "${_line}" _line)
      string(APPEND _failures "\n  ${_source} removes, creates or mounts a fixed host path: ${_line}")
   endforeach()
   file(STRINGS "${_source}" _lines REGEX "(rm[ ]+-[a-zA-Z]*[rR][a-zA-Z]*|rmdir)[ ]+${_host_paths}")
   foreach(_line IN LISTS _lines)
      if(_line MATCHES "(system|popen|exec[lv]p?e?|Command)[ ]*\\(" AND NOT _line MATCHES "removalSandboxCommand\\(")
         string(STRIP "${_line}" _line)
         string(APPEND _failures "\n  ${_source} runs a shell removal of a fixed host path: ${_line}")
      endif()
   endforeach()
endforeach()

# A container keeps /crashreport.txt, /bootstage.txt and /readytrace.log at
# the root of its own filesystem.  Only code that has proved it is inside its
# container root writes them by absolute name: the container child after
# pivot_root, and workloads that pass prodigy/container.root.files.h.  A unit
# test on the host must not reach the host's real root through them, nor
# through a listener at /neuron.soc.
set(_root_file_names "(crashreport\\.txt|bootstage\\.txt|readytrace\\.log|neuron\\.soc)")
set(_root_file_write "((open|openat|creat|openWriteAtClose|openFileAt|setSocketPath)[ ]*\\([^\"]*|=[ ]*)\"/${_root_file_names}\"")
set(_root_file_writers
   "prodigy/neuron/containers.h=insideContainerRoot"
   "prodigy/neuron.hub.h=prodigyProcessIsInsideItsContainerRoot() == 0"
   "prodigy/dev/tests/public_tls_probe_container.cpp=prodigyProcessIsInsideItsContainerRoot() == 0")
file(GLOB_RECURSE _root_file_sources LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.hpp" "${PRODIGY_ROOT}/prodigy/*.c"
   "${PRODIGY_ROOT}/prodigy/*.cc" "${PRODIGY_ROOT}/prodigy/*.cpp")
foreach(_source IN LISTS _root_file_sources)
   file(STRINGS "${_source}" _lines REGEX "${_root_file_write}")
   if(_lines STREQUAL "")
      continue()
   endif()
   file(RELATIVE_PATH _relative "${PRODIGY_ROOT}" "${_source}")
   set(_guard "")
   foreach(_writer IN LISTS _root_file_writers)
      string(REPLACE "=" ";" _pair "${_writer}")
      list(GET _pair 0 _writer_path)
      if(_writer_path STREQUAL _relative)
         string(LENGTH "${_writer_path}=" _prefix)
         string(SUBSTRING "${_writer}" ${_prefix} -1 _guard)
      endif()
   endforeach()
   if(_guard STREQUAL "")
      foreach(_line IN LISTS _lines)
         string(STRIP "${_line}" _line)
         string(APPEND _failures "\n  ${_source} writes a container root file by absolute name outside a proven container root: ${_line}")
      endforeach()
   else()
      file(READ "${_source}" _text)
      string(FIND "${_text}" "${_guard}" _position)
      if(_position EQUAL -1)
         string(APPEND _failures "\n  ${_source} lost its container root guard: ${_guard}")
      endif()
   endif()
endforeach()
file(READ "${PRODIGY_ROOT}/prodigy/neuron/containers.h" _containers_text)
string(FIND "${_containers_text}" "setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT" _position)
if(_position EQUAL -1)
   string(APPEND _failures "\n  prodigy/neuron/containers.h no longer records the container root identity")
endif()
file(READ "${PRODIGY_ROOT}/prodigy/dev/tests/test_pid_namespace_guard.c" _guard_text)
string(FIND "${_guard_text}" "setenv(\"BASICS_DISABLE_GUARDIAN_TERMINATE_SIGNALS\"" _position)
if(_position EQUAL -1)
   string(APPEND _failures "\n  test_pid_namespace_guard.c no longer keeps Guardian off the host's /crashreport.txt")
endif()

# The real cgroup probes can write to a shared hierarchy even under a
# private PID namespace. Disabled probes skip before the path-specific guard.
file(GLOB _cgroup_tests "${PRODIGY_ROOT}/prodigy/dev/tests/*_cgroup.cpp")
foreach(_source IN LISTS _cgroup_tests)
   file(READ "${_source}" _text)
   string(FIND "${_text}" "return skipped;" _skip)
   string(FIND "${_text}" "prodigyTestRequireCgroupBoundary(" _proof)
   if(_skip EQUAL -1 OR _proof LESS_EQUAL _skip)
      string(APPEND _failures "\n  ${_source} must guard cgroup writes after the opt-in check")
   endif()
endforeach()
foreach(_fixture IN ITEMS prodigy_container_storage_layout_unit prodigy_neuron_artifact_unit)
   file(READ "${PRODIGY_ROOT}/prodigy/dev/tests/${_fixture}.cpp" _text)
   string(FIND "${_text}" "prodigyTestOpenBtrfsFixture(" _proof)
   if(_proof EQUAL -1)
      string(APPEND _failures "\n  ${_fixture} lost the loop image ownership check")
   endif()
endforeach()

# A test names a file under the machine's /containers or /run/prodigy only
# through ContainerStoreRoot or its fixture's root, never as a literal it then
# opens, creates or unlinks.
file(GLOB _literal_tests "${PRODIGY_ROOT}/prodigy/dev/tests/*.cpp")
foreach(_literal_test IN LISTS _literal_tests)
   file(READ "${_literal_test}" _literal_text)
   if(_literal_text MATCHES "const char \\*[A-Za-z_]+ = \"/(containers|run/prodigy)/" OR
      _literal_text MATCHES "(open|creat|unlink|rename|truncate|fopen)\\(\"/(containers|run/prodigy)/")
      string(APPEND _failures "\n  ${_literal_test} opens or names a file under the machine's /containers or /run/prodigy")
   endif()
endforeach()

# Mothership, CPU quota and memory limit units get TMPDIR under the build tree, so their scratch never
# fills /tmp. A mkdtemp template under a literal /tmp bypasses that; only a
# short Unix socket directory, or the two units CMake keeps on /tmp for their
# sockets (unix_connect, daemon), may use one.
file(GLOB _tmpdir_tests "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_mothership_*_unit.cpp")
list(APPEND _tmpdir_tests "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_container_cpu_quota_unit.cpp"
                          "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_container_memory_limit_unit.cpp")
foreach(_tmpdir_test IN LISTS _tmpdir_tests)
   if(_tmpdir_test MATCHES "prodigy_mothership_(unix_connect|daemon)_unit\\.cpp$")
      continue()
   endif()
   file(STRINGS "${_tmpdir_test}" _tmp_lines REGEX "\"/tmp/[^\"]*XXXXXX\"")
   foreach(_tmp_line IN LISTS _tmp_lines)
      if(NOT _tmp_line MATCHES "[Ss]ocket")
         string(APPEND _failures "\n  ${_tmpdir_test} makes scratch under a literal /tmp instead of TMPDIR: ${_tmp_line}")
      endif()
   endforeach()
endforeach()

# A test that builds a Unix socket path at run time checks it against
# sun_path, so an overlong path fails with its real cause instead of a
# fallback (tests/test_scratch.h).
file(GLOB _socket_tests "${PRODIGY_ROOT}/prodigy/dev/tests/*.cpp")
foreach(_socket_test IN LISTS _socket_tests)
   file(READ "${_socket_test}" _socket_text)
   if(_socket_text MATCHES "append\\(\"[^\"]*\\.sock\"" AND NOT _socket_text MATCHES "prodigyTestRequireSocketPathFits")
      string(APPEND _failures "\n  ${_socket_test} builds a Unix socket path without prodigyTestRequireSocketPathFits")
   endif()
endforeach()

if(NOT _failures STREQUAL "")
   message(FATAL_ERROR "container store root contract failed:${_failures}")
endif()
message(STATUS "container store root contract passed (${_scanned} product sources)")
