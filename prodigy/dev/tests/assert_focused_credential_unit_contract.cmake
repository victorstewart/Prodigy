if (NOT DEFINED PRODIGY_ROOT OR PRODIGY_ROOT STREQUAL "")
   message(FATAL_ERROR "PRODIGY_ROOT is required.")
endif()

file(READ "${PRODIGY_ROOT}/prodigy/dev/CMakeLists.txt" _prodigy_cmake)
foreach(_prodigy_forbidden_dependency IN ITEMS
   host_ingress_router
   host_egress_router
   prodigy_pingpong_container_artifact
)
   if (_prodigy_cmake MATCHES
      "add_dependencies\\(prodigy_brain_replication_credentials_unit[^)]*${_prodigy_forbidden_dependency}")
      message(FATAL_ERROR
         "prodigy_brain_replication_credentials_unit must not depend on ${_prodigy_forbidden_dependency}.")
   endif()
endforeach()
# The generated upgrade admission tests read PRODIGY_TEST_UPGRADE_BUNDLE and its
# .sha256 sidecar at runtime. The unit must rebuild both together, or a stale
# pair makes those tests check the wrong release.
if (NOT _prodigy_cmake MATCHES
   "add_dependencies\\(prodigy_brain_replication_credentials_unit prodigy_bundle prodigy_bundle_sha256\\)")
   message(FATAL_ERROR
      "prodigy_brain_replication_credentials_unit must depend on prodigy_bundle and prodigy_bundle_sha256.")
endif()
# The Mothership tunnel provider is retired: no build target may produce its
# artifact or fixture again.
if (_prodigy_cmake MATCHES "mothership_tunnel_provider")
   message(FATAL_ERROR "The retired Mothership tunnel-provider artifact must not be built.")
endif()
string(FIND "${_prodigy_cmake}"
   "PRODIGY_TEST_ONLY=async-recovery" _prodigy_async_recovery_ctest_index)
if (_prodigy_async_recovery_ctest_index EQUAL -1)
   message(FATAL_ERROR
      "The three-Neuron durable recovery composition must be registered with CTest.")
endif()

# Prodigy tracks Depos main: configure builds the fetched branch commit, never
# a pinned crates.io release, and refuses a tracked .depos.cmake that differs
# from that commit's helper. build-evaluation consumes the tracked helper
# instead of downloading one.
if (NOT EXISTS "${PRODIGY_ROOT}/.depos.cmake")
   message(FATAL_ERROR "Prodigy must track its Depos helper in .depos.cmake.")
endif()
file(READ "${PRODIGY_ROOT}/depos.project.cmake" _prodigy_depos_project)
if (_prodigy_depos_project MATCHES "DEPOS_BOOTSTRAP_VERSION \"[0-9]")
   message(FATAL_ERROR "Prodigy must not pin DEPOS_BOOTSTRAP_VERSION; it builds Depos from its tracked branch.")
endif()
foreach(_prodigy_depos_contract IN ITEMS
   [[set(PRODIGY_DEPOS_GIT_URL "https://github.com/victorstewart/depos.git"]]
   [[set(PRODIGY_DEPOS_GIT_BRANCH "main"]]
   [[set(DEPOS_ALLOW_CARGO_BOOTSTRAP OFF CACHE BOOL "Prodigy builds Depos from its default branch" FORCE)]]
   [[hash-object --no-filters "${_prodigy_checked_in_interface}"]]
   [[status --porcelain --untracked-files=all --ignored]]
   [[cargo}" build --locked --release]]
   [[if (NOT CMAKE_SCRIPT_MODE_FILE AND COMMAND _depos_host_runtime AND NOT PRODIGY_VALIDATE_DEPOS_STATE_PATHS_ONLY)]]
   [["-DBASICS_DEPOS_GIT_URL=${PRODIGY_DEPOS_GIT_URL}"]]
)
   string(FIND "${_prodigy_depos_project}" "${_prodigy_depos_contract}" _prodigy_depos_contract_index)
   if (_prodigy_depos_contract_index EQUAL -1)
      message(FATAL_ERROR "depos.project.cmake lost its Depos track-main contract: ${_prodigy_depos_contract}")
   endif()
endforeach()

file(READ "${PRODIGY_ROOT}/tools/build-evaluation.sh" _prodigy_build_evaluation)
if (_prodigy_build_evaluation MATCHES "raw\\.githubusercontent\\.com/victorstewart/depos|cargo install")
   message(FATAL_ERROR "build-evaluation must not download a Depos release helper or runtime.")
endif()
foreach(_prodigy_build_evaluation_contract IN ITEMS
   [=[if [[ ! -f "${repo_root}/.depos.cmake" ]]; then]=]
   [["-DPRODIGY_DEPOS_GIT_URL=${PRODIGY_DEPOS_GIT_URL}"]]
)
   string(FIND "${_prodigy_build_evaluation}" "${_prodigy_build_evaluation_contract}" _prodigy_build_evaluation_index)
   if (_prodigy_build_evaluation_index EQUAL -1)
      message(FATAL_ERROR "build-evaluation lost its Depos track-main contract: ${_prodigy_build_evaluation_contract}")
   endif()
endforeach()

file(READ "${PRODIGY_ROOT}/depofiles/rust-toolchain.DepoFile" _prodigy_rust_toolchain)
if (_prodigy_rust_toolchain MATCHES "ARTIFACT lib(\\r?\\n|$)")
   message(FATAL_ERROR "Rust's lib directory must not be declared as a file ARTIFACT.")
endif()
if (NOT _prodigy_rust_toolchain MATCHES
   "TARGET rust_toolchain::sysroot INTERFACE lib")
   message(FATAL_ERROR "Rust's lib directory must be exported as an interface tree.")
endif()
