cmake_minimum_required(VERSION 3.21)

include(CheckCXXCompilerFlag)

project(prodigy LANGUAGES C CXX)

get_filename_component(PRODIGY_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
if (NOT DEFINED DEPOS_ROOT OR "${DEPOS_ROOT}" STREQUAL "")
   if (DEFINED ENV{DEPOS_ROOT} AND NOT "$ENV{DEPOS_ROOT}" STREQUAL "")
      set(
         DEPOS_ROOT
         "$ENV{DEPOS_ROOT}"
         CACHE PATH
         "Prodigy Depos root inherited from ENV{DEPOS_ROOT}"
      )
   else()
      set(
         DEPOS_ROOT
         "${CMAKE_BINARY_DIR}/depos-root"
         CACHE PATH
         "Prodigy build-local Depos root"
      )
   endif()
endif()
if (NOT DEFINED DEPOS_BOOTSTRAP_DIR OR "${DEPOS_BOOTSTRAP_DIR}" STREQUAL "")
   set(
      DEPOS_BOOTSTRAP_DIR
      "${CMAKE_BINARY_DIR}/depos-bootstrap"
      CACHE PATH
      "Prodigy build-local Depos bootstrap state"
   )
endif()
include("${PRODIGY_ROOT}/.depos.cmake")

option(
   PRODIGY_VALIDATE_DEPOS_STATE_PATHS_ONLY
   "Configure only far enough to validate Prodigy's Depos state-path defaults"
   OFF
)
if (PRODIGY_VALIDATE_DEPOS_STATE_PATHS_ONLY)
   return()
endif()

if (NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
   message(FATAL_ERROR "Prodigy dev requires Clang for C builds.")
endif()
if (NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
   message(FATAL_ERROR "Prodigy dev requires Clang for C++ builds.")
endif()

if (NOT DEFINED CMAKE_CXX_STANDARD)
   set(_prodigy_detected_cxx_standard "")
   foreach(_prodigy_candidate_standard IN ITEMS 26 23 20)
      set(_prodigy_support_var "PRODIGY_SUPPORTS_GNUXX${_prodigy_candidate_standard}")
      check_cxx_compiler_flag("-std=gnu++${_prodigy_candidate_standard}" ${_prodigy_support_var})
      if (${_prodigy_support_var})
         set(_prodigy_detected_cxx_standard "${_prodigy_candidate_standard}")
         break()
      endif()
   endforeach()

   if (_prodigy_detected_cxx_standard STREQUAL "")
      message(FATAL_ERROR "Unable to detect a supported C++ dialect for this Clang toolchain.")
   endif()

   set(CMAKE_CXX_STANDARD ${_prodigy_detected_cxx_standard})
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

option(PROJECT_ENABLE_TESTS "Build Prodigy dev tests" ON)
set(PRODIGY_MESH_PRESET_MANIFEST "" CACHE FILEPATH
    "Application mesh preset include. Empty names no application beyond DNS")
if (NOT "${PRODIGY_MESH_PRESET_MANIFEST}" STREQUAL "")
   get_filename_component(PRODIGY_MESH_PRESET_MANIFEST "${PRODIGY_MESH_PRESET_MANIFEST}" ABSOLUTE)
   if (NOT EXISTS "${PRODIGY_MESH_PRESET_MANIFEST}" OR IS_DIRECTORY "${PRODIGY_MESH_PRESET_MANIFEST}")
      message(FATAL_ERROR "Missing mesh preset manifest: ${PRODIGY_MESH_PRESET_MANIFEST}")
   endif()
endif()
# The preset owner may supply one extension to the shared admission driver.
# Keep discovery out of the cache so switching presets also switches tests.
set(PRODIGY_PLAN_ADMISSION_TEST_SOURCE "" CACHE FILEPATH
    "Optional product plan admission C++ extension. Its filename stem names the target and test.")
set(PRODIGY_PLAN_ADMISSION_TARGET prodigy_plan_admission_unit)
if (NOT "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" STREQUAL "")
   get_filename_component(PRODIGY_PLAN_ADMISSION_TEST_SOURCE "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" ABSOLUTE)
elseif (NOT "${PRODIGY_MESH_PRESET_MANIFEST}" STREQUAL "")
   get_filename_component(_preset_dir "${PRODIGY_MESH_PRESET_MANIFEST}" DIRECTORY)
   file(GLOB _admission_sources CONFIGURE_DEPENDS LIST_DIRECTORIES false
        "${_preset_dir}/plan_admission/*_plan_admission_unit.cpp")
   if (EXISTS "${_preset_dir}/plan_admission")
      list(LENGTH _admission_sources _admission_count)
      if (NOT _admission_count EQUAL 1)
         message(FATAL_ERROR "Expected one *_plan_admission_unit.cpp in ${_preset_dir}/plan_admission")
      endif()
      list(GET _admission_sources 0 PRODIGY_PLAN_ADMISSION_TEST_SOURCE)
   endif()
endif()
if (NOT "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" STREQUAL "")
   if (NOT EXISTS "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" OR IS_DIRECTORY "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}")
      message(FATAL_ERROR "Missing plan admission test source: ${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}")
   endif()
   get_filename_component(PRODIGY_PLAN_ADMISSION_TARGET "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" NAME_WLE)
   get_filename_component(_admission_dir "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" DIRECTORY)
endif()
option(PRODIGY_ENABLE_DEBUG_LOGGING "Compile diagnostic logging and eBPF tracing into Prodigy production targets" OFF)
set(
   PRODIGY_UPGRADE_RELEASE_POLICY
   ""
   CACHE FILEPATH
   "Explicit qualified upgrade-release policy JSON; empty keeps local bundle contracts unsupported"
)
if (PRODIGY_ENABLE_DEBUG_LOGGING)
   set(PRODIGY_DEBUG_VALUE 1)
else()
   set(PRODIGY_DEBUG_VALUE 0)
endif()
set(
   PRODIGY_DEV_BASICS_SOURCE_MODE
   "LOCAL"
   CACHE STRING
   "How Prodigy dev resolves Basics: LOCAL for /root/basics workspace state, RELEASE for the published GitHub release asset, or AUTO to prefer local when present"
)
set_property(CACHE PRODIGY_DEV_BASICS_SOURCE_MODE PROPERTY STRINGS LOCAL RELEASE AUTO)

function(_prodigy_resolve_target_arch out_var)
   string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _prodigy_processor)
   if (_prodigy_processor STREQUAL "")
      string(TOLOWER "${CMAKE_HOST_SYSTEM_PROCESSOR}" _prodigy_processor)
   endif()
   if (_prodigy_processor STREQUAL "")
      execute_process(
         COMMAND uname -m
         OUTPUT_VARIABLE _prodigy_processor
         OUTPUT_STRIP_TRAILING_WHITESPACE
         ERROR_QUIET
      )
      string(TOLOWER "${_prodigy_processor}" _prodigy_processor)
   endif()

   if (_prodigy_processor STREQUAL "amd64")
      set(_prodigy_processor "x86_64")
   elseif (_prodigy_processor STREQUAL "arm64")
      set(_prodigy_processor "aarch64")
   endif()

   if (NOT (_prodigy_processor STREQUAL "x86_64"
      OR _prodigy_processor STREQUAL "aarch64"
      OR _prodigy_processor STREQUAL "riscv64"))
      message(FATAL_ERROR "Unsupported Prodigy target architecture '${_prodigy_processor}'.")
   endif()

   set(${out_var} "${_prodigy_processor}" PARENT_SCOPE)
endfunction()

function(_prodigy_collect_imported_library_dirs out_var)
   set(_prodigy_dirs "")
   foreach(_prodigy_target IN LISTS ARGN)
      if (NOT TARGET "${_prodigy_target}")
         continue()
      endif()

      foreach(_prodigy_property IN ITEMS
         IMPORTED_LOCATION
         IMPORTED_LOCATION_NOCONFIG
         IMPORTED_LOCATION_RELEASE
         IMPORTED_LOCATION_DEBUG
         IMPORTED_LOCATION_RELWITHDEBINFO
         IMPORTED_LOCATION_MINSIZEREL
         IMPORTED_IMPLIB
         IMPORTED_IMPLIB_NOCONFIG
         IMPORTED_IMPLIB_RELEASE
         IMPORTED_IMPLIB_DEBUG
         IMPORTED_IMPLIB_RELWITHDEBINFO
         IMPORTED_IMPLIB_MINSIZEREL
      )
         get_target_property(_prodigy_location "${_prodigy_target}" ${_prodigy_property})
         if (NOT _prodigy_location OR _prodigy_location MATCHES "-NOTFOUND$")
            continue()
         endif()

         get_filename_component(_prodigy_dir "${_prodigy_location}" DIRECTORY)
         if (IS_DIRECTORY "${_prodigy_dir}")
            list(APPEND _prodigy_dirs "${_prodigy_dir}")
         endif()
      endforeach()
   endforeach()

   if (_prodigy_dirs)
      list(REMOVE_DUPLICATES _prodigy_dirs)
   endif()
   set(${out_var} "${_prodigy_dirs}" PARENT_SCOPE)
endfunction()

function(_prodigy_collect_interface_include_flags out_var)
   set(_prodigy_flags "")
   foreach(_prodigy_target IN LISTS ARGN)
      if (NOT TARGET "${_prodigy_target}")
         continue()
      endif()

      get_target_property(_prodigy_include_dirs "${_prodigy_target}" INTERFACE_INCLUDE_DIRECTORIES)
      foreach(_prodigy_include_dir IN LISTS _prodigy_include_dirs)
         if (_prodigy_include_dir AND NOT _prodigy_include_dir MATCHES "^\\$<")
            list(APPEND _prodigy_flags "-I${_prodigy_include_dir}")
         endif()
      endforeach()
   endforeach()

   if (_prodigy_flags)
      list(REMOVE_DUPLICATES _prodigy_flags)
   endif()
   set(${out_var} "${_prodigy_flags}" PARENT_SCOPE)
endfunction()

_prodigy_resolve_target_arch(PRODIGY_RESOLVED_TARGET_ARCH)

set(PRODIGY_DEPOFILES_DIR "${PRODIGY_ROOT}/depofiles")
prodigy_resolve_basics_depofile(
   PRODIGY_BASICS_DEPOFILE
   ENABLE_TIDESDB
   SOURCE_MODE "${PRODIGY_DEV_BASICS_SOURCE_MODE}"
)
set(PRODIGY_DEPOFILES
   "${PRODIGY_BASICS_DEPOFILE}"
   "${PRODIGY_DEPOFILES_DIR}/SG14.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/aegis.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/bitsery.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/cares.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/cppsort.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/gxhash.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/rust-toolchain.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/itoa.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libbpf.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libcap.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libcurl.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libelf.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libseccomp.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/libssh2.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/liburing.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/lz4.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/mimalloc.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/nghttp2.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/openssl.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/picotls.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/picoquic.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/simdjson.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/snappy.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/static_type_info.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/tidesdb.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/tidesdb9.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/zlib.DepoFile"
   "${PRODIGY_DEPOFILES_DIR}/zstd.DepoFile"
)

depos_depend(FILES ${PRODIGY_DEPOFILES})
_depos_ensure_registry_ready()

# Depos currently imports library targets only.  Executables staged by Depos
# packages (the pinned Rust toolchain) are resolved from the materialized
# store path below rather than through a Depos library target.
_depos_resolve_runtime(_prodigy_depos_executable PRODIGY_DEPOS_ROOT _prodigy_depos_local_mode _prodigy_depos_namespace)
depos_default_variant(PRODIGY_DEPOS_VARIANT)
_depos_internal_namespace(_prodigy_depos_store_namespace ${_prodigy_depos_local_mode})

set(PRODIGY_SDK_ENABLE_TESTS OFF CACHE BOOL "Disable standalone SDK tests when embedding the SDK into the Prodigy dev build" FORCE)
add_subdirectory("${PRODIGY_ROOT}/prodigy/sdk" "${CMAKE_BINARY_DIR}/sdk")

find_program(PRODIGY_CLANG_EXECUTABLE clang REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_program(PRODIGY_TAR_EXECUTABLE tar REQUIRED)

set(PRODIGY_BUNDLED_FIO_BIN "" CACHE FILEPATH "Path to fio binary bundled with Prodigy")
set(PRODIGY_BUNDLED_IPERF3_BIN "" CACHE FILEPATH "Path to iperf3 binary bundled with Prodigy")
set(PRODIGY_BUNDLED_SYSBENCH_BIN "" CACHE FILEPATH "Path to sysbench binary bundled with Prodigy")
set(PRODIGY_BUNDLED_LAT_MEM_RD_BIN "" CACHE FILEPATH "Path to lmbench lat_mem_rd binary bundled with Prodigy")
set(PRODIGY_BUNDLED_BW_MEM_BIN "" CACHE FILEPATH "Path to lmbench bw_mem binary bundled with Prodigy")
set(PRODIGY_BUNDLED_SPEEDTEST_BIN "" CACHE FILEPATH "Path to official Ookla speedtest binary bundled with Prodigy")
set(PRODIGY_BUNDLED_SPEEDTEST_VERSION "1.2.0" CACHE STRING "Pinned official Ookla Speedtest CLI version used for bundle auto-download")
set(PRODIGY_BUNDLED_SPEEDTEST_DOWNLOAD_URL "" CACHE STRING "Override URL for the official Ookla Speedtest CLI archive")
set(PRODIGY_BUNDLED_CERTBOT_VERSION "5.6.0" CACHE STRING "Certbot version bundled with Prodigy")
set(PRODIGY_BUNDLED_CERTBOT_WHEELHOUSE "" CACHE FILEPATH "Optional prebuilt Certbot wheelhouse tar.zst")

function(prodigy_resolve_bundled_program output_var command_name cache_help)
   if (${output_var} STREQUAL "")
      execute_process(
         COMMAND bash -lc "command -v ${command_name}"
         RESULT_VARIABLE _prodigy_program_rc
         OUTPUT_VARIABLE _prodigy_program_out
         ERROR_VARIABLE _prodigy_program_err
         OUTPUT_STRIP_TRAILING_WHITESPACE
      )

      if (NOT _prodigy_program_rc EQUAL 0 OR _prodigy_program_out STREQUAL "")
         set(_prodigy_probe_stub "${CMAKE_CURRENT_SOURCE_DIR}/tests/assets/probes/${command_name}")
         if (EXISTS "${_prodigy_probe_stub}")
            set(_prodigy_program_out "${_prodigy_probe_stub}")
         else()
            message(FATAL_ERROR "Unable to locate ${command_name} for Prodigy bundle: ${_prodigy_program_err}")
         endif()
      endif()
      set(${output_var} "${_prodigy_program_out}" CACHE FILEPATH "${cache_help}" FORCE)
   endif()
endfunction()

function(prodigy_validate_official_speedtest candidate_path result_var)
   if (NOT EXISTS "${candidate_path}")
      set(${result_var} FALSE PARENT_SCOPE)
      return()
   endif()

   string(TOLOWER "${CMAKE_HOST_SYSTEM_PROCESSOR}" _prodigy_speedtest_host_processor)
   set(_prodigy_speedtest_host_arch "")
   if (_prodigy_speedtest_host_processor STREQUAL "x86_64" OR _prodigy_speedtest_host_processor STREQUAL "amd64")
      set(_prodigy_speedtest_host_arch "x86_64")
   elseif (_prodigy_speedtest_host_processor STREQUAL "aarch64" OR _prodigy_speedtest_host_processor STREQUAL "arm64")
      set(_prodigy_speedtest_host_arch "aarch64")
   endif()

   if (NOT _prodigy_speedtest_host_arch STREQUAL "" AND NOT _prodigy_speedtest_host_arch STREQUAL PRODIGY_RESOLVED_TARGET_ARCH)
      execute_process(
         COMMAND file -b "${candidate_path}"
         RESULT_VARIABLE _prodigy_speedtest_file_rc
         OUTPUT_VARIABLE _prodigy_speedtest_file_out
         ERROR_VARIABLE _prodigy_speedtest_file_err
         OUTPUT_STRIP_TRAILING_WHITESPACE
      )

      if (_prodigy_speedtest_file_rc EQUAL 0)
         if (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "x86_64" AND _prodigy_speedtest_file_out MATCHES "ELF .* x86-64")
            set(${result_var} TRUE PARENT_SCOPE)
            return()
         elseif (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "aarch64" AND _prodigy_speedtest_file_out MATCHES "ELF .* ARM aarch64")
            set(${result_var} TRUE PARENT_SCOPE)
            return()
         endif()
      endif()

      set(${result_var} FALSE PARENT_SCOPE)
      return()
   endif()

   execute_process(
      COMMAND "${candidate_path}" --version
      RESULT_VARIABLE _prodigy_speedtest_version_rc
      OUTPUT_VARIABLE _prodigy_speedtest_version_out
      ERROR_VARIABLE _prodigy_speedtest_version_err
      OUTPUT_STRIP_TRAILING_WHITESPACE
   )

   if (_prodigy_speedtest_version_rc EQUAL 0 AND _prodigy_speedtest_version_out MATCHES "Speedtest by Ookla")
      set(${result_var} TRUE PARENT_SCOPE)
   else()
      set(${result_var} FALSE PARENT_SCOPE)
   endif()
endfunction()

function(prodigy_resolve_speedtest_archive_arch output_var)
   if (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "x86_64")
      set(${output_var} "x86_64" PARENT_SCOPE)
   elseif (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "aarch64")
      set(${output_var} "aarch64" PARENT_SCOPE)
   else()
      message(FATAL_ERROR "Unsupported architecture for official Ookla Speedtest CLI auto-download: ${PRODIGY_RESOLVED_TARGET_ARCH}. Set PRODIGY_BUNDLED_SPEEDTEST_BIN explicitly.")
   endif()
endfunction()

function(prodigy_resolve_official_speedtest output_var cache_help)
   if (NOT ${output_var} STREQUAL "")
      prodigy_validate_official_speedtest("${${output_var}}" _prodigy_configured_speedtest_valid)
      if (NOT _prodigy_configured_speedtest_valid)
         message(FATAL_ERROR "${output_var} must point to the official Ookla Speedtest CLI binary.")
      endif()
      return()
   endif()

   execute_process(
      COMMAND bash -lc "command -v speedtest"
      RESULT_VARIABLE _prodigy_speedtest_lookup_rc
      OUTPUT_VARIABLE _prodigy_speedtest_lookup_out
      ERROR_VARIABLE _prodigy_speedtest_lookup_err
      OUTPUT_STRIP_TRAILING_WHITESPACE
   )

   if (_prodigy_speedtest_lookup_rc EQUAL 0 AND NOT _prodigy_speedtest_lookup_out STREQUAL "")
      prodigy_validate_official_speedtest("${_prodigy_speedtest_lookup_out}" _prodigy_system_speedtest_valid)
      if (_prodigy_system_speedtest_valid)
         set(${output_var} "${_prodigy_speedtest_lookup_out}" CACHE FILEPATH "${cache_help}" FORCE)
         return()
      endif()
   endif()

   if (NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
      message(FATAL_ERROR "Official Ookla Speedtest CLI auto-download is only implemented for Linux. Set ${output_var} explicitly.")
   endif()

   prodigy_resolve_speedtest_archive_arch(_prodigy_speedtest_archive_arch)

   if (PRODIGY_BUNDLED_SPEEDTEST_DOWNLOAD_URL STREQUAL "")
      set(_prodigy_speedtest_download_url "https://install.speedtest.net/app/cli/ookla-speedtest-${PRODIGY_BUNDLED_SPEEDTEST_VERSION}-linux-${_prodigy_speedtest_archive_arch}.tgz")
   else()
      set(_prodigy_speedtest_download_url "${PRODIGY_BUNDLED_SPEEDTEST_DOWNLOAD_URL}")
   endif()

   set(_prodigy_speedtest_root "${CMAKE_CURRENT_BINARY_DIR}/third_party/speedtest")
   set(_prodigy_speedtest_archive "${_prodigy_speedtest_root}/ookla-speedtest.tgz")
   set(_prodigy_speedtest_extract_dir "${_prodigy_speedtest_root}/extract")
   set(_prodigy_speedtest_binary "${_prodigy_speedtest_extract_dir}/speedtest")

   file(MAKE_DIRECTORY "${_prodigy_speedtest_root}")
   file(MAKE_DIRECTORY "${_prodigy_speedtest_extract_dir}")

   file(
      DOWNLOAD
      "${_prodigy_speedtest_download_url}"
      "${_prodigy_speedtest_archive}"
      STATUS _prodigy_speedtest_download_status
      TLS_VERIFY ON
   )

   list(GET _prodigy_speedtest_download_status 0 _prodigy_speedtest_download_rc)
   list(GET _prodigy_speedtest_download_status 1 _prodigy_speedtest_download_msg)
   if (NOT _prodigy_speedtest_download_rc EQUAL 0)
      message(FATAL_ERROR "Failed to download official Ookla Speedtest CLI from ${_prodigy_speedtest_download_url}: ${_prodigy_speedtest_download_msg}")
   endif()

   execute_process(
      COMMAND "${CMAKE_COMMAND}" -E tar xzf "${_prodigy_speedtest_archive}"
      WORKING_DIRECTORY "${_prodigy_speedtest_extract_dir}"
      RESULT_VARIABLE _prodigy_speedtest_extract_rc
      OUTPUT_VARIABLE _prodigy_speedtest_extract_out
      ERROR_VARIABLE _prodigy_speedtest_extract_err
   )

   if (NOT _prodigy_speedtest_extract_rc EQUAL 0)
      message(FATAL_ERROR "Failed to extract official Ookla Speedtest CLI archive: ${_prodigy_speedtest_extract_err}")
   endif()

   if (NOT EXISTS "${_prodigy_speedtest_binary}")
      message(FATAL_ERROR "Official Ookla Speedtest CLI archive did not contain a speedtest binary: ${_prodigy_speedtest_download_url}")
   endif()

   file(CHMOD "${_prodigy_speedtest_binary}"
      PERMISSIONS
         OWNER_READ OWNER_WRITE OWNER_EXECUTE
         GROUP_READ GROUP_EXECUTE
         WORLD_READ WORLD_EXECUTE
   )

   prodigy_validate_official_speedtest("${_prodigy_speedtest_binary}" _prodigy_downloaded_speedtest_valid)
   if (NOT _prodigy_downloaded_speedtest_valid)
      message(FATAL_ERROR "Downloaded speedtest binary is not the official Ookla Speedtest CLI: ${_prodigy_speedtest_binary}")
   endif()

   set(${output_var} "${_prodigy_speedtest_binary}" CACHE FILEPATH "${cache_help}" FORCE)
endfunction()

prodigy_resolve_bundled_program(PRODIGY_BUNDLED_FIO_BIN fio "Path to fio binary bundled with Prodigy")
prodigy_resolve_bundled_program(PRODIGY_BUNDLED_IPERF3_BIN iperf3 "Path to iperf3 binary bundled with Prodigy")
prodigy_resolve_bundled_program(PRODIGY_BUNDLED_SYSBENCH_BIN sysbench "Path to sysbench binary bundled with Prodigy")
prodigy_resolve_bundled_program(PRODIGY_BUNDLED_LAT_MEM_RD_BIN lat_mem_rd "Path to lmbench lat_mem_rd binary bundled with Prodigy")
prodigy_resolve_bundled_program(PRODIGY_BUNDLED_BW_MEM_BIN bw_mem "Path to lmbench bw_mem binary bundled with Prodigy")
prodigy_resolve_official_speedtest(PRODIGY_BUNDLED_SPEEDTEST_BIN "Path to official Ookla speedtest binary bundled with Prodigy")

set(PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT "${CMAKE_BINARY_DIR}/prodigy.certbot-${PRODIGY_BUNDLED_CERTBOT_VERSION}.wheelhouse.tar.zst")
set(PRODIGY_CERTBOT_WHEELHOUSE_DIR "${CMAKE_BINARY_DIR}/certbot-wheelhouse")
set(PRODIGY_CERTBOT_WHEELHOUSE_VENV "${CMAKE_BINARY_DIR}/certbot-wheelhouse-venv")
if (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "x86_64")
   set(PRODIGY_CERTBOT_WHEELHOUSE_PLATFORM_ARGS "--platform manylinux_2_34_x86_64 --platform manylinux2014_x86_64")
elseif (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "aarch64")
   set(PRODIGY_CERTBOT_WHEELHOUSE_PLATFORM_ARGS "--platform manylinux_2_34_aarch64 --platform manylinux2014_aarch64")
else()
   message(FATAL_ERROR "Unsupported architecture for Certbot wheelhouse: ${PRODIGY_RESOLVED_TARGET_ARCH}. Set PRODIGY_BUNDLED_CERTBOT_WHEELHOUSE explicitly.")
endif()
if (PRODIGY_BUNDLED_CERTBOT_WHEELHOUSE STREQUAL "")
   add_custom_command(
      OUTPUT "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}"
      COMMAND "${CMAKE_COMMAND}" -E rm -rf "${PRODIGY_CERTBOT_WHEELHOUSE_DIR}" "${PRODIGY_CERTBOT_WHEELHOUSE_VENV}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory "${PRODIGY_CERTBOT_WHEELHOUSE_DIR}"
      COMMAND "${Python3_EXECUTABLE}" -m venv "${PRODIGY_CERTBOT_WHEELHOUSE_VENV}"
      COMMAND "${PRODIGY_CERTBOT_WHEELHOUSE_VENV}/bin/python" -m ensurepip --upgrade
      COMMAND "${PRODIGY_CERTBOT_WHEELHOUSE_VENV}/bin/python" -m pip install --upgrade pip
      COMMAND /bin/sh -c "for py in 310 311 312 313 314; do '${PRODIGY_CERTBOT_WHEELHOUSE_VENV}/bin/python' -m pip download --only-binary=:all: ${PRODIGY_CERTBOT_WHEELHOUSE_PLATFORM_ARGS} --implementation cp --python-version $py --abi cp$py --abi abi3 --abi none --dest '${PRODIGY_CERTBOT_WHEELHOUSE_DIR}' 'certbot==${PRODIGY_BUNDLED_CERTBOT_VERSION}' 'typing-extensions>=4.9'; done"
      COMMAND "${PRODIGY_TAR_EXECUTABLE}" --zstd -cf "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}" -C "${PRODIGY_CERTBOT_WHEELHOUSE_DIR}" .
      COMMENT "Building Certbot ${PRODIGY_BUNDLED_CERTBOT_VERSION} wheelhouse"
      VERBATIM
   )
else()
   add_custom_command(
      OUTPUT "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}"
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${PRODIGY_BUNDLED_CERTBOT_WHEELHOUSE}" "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}"
      DEPENDS "${PRODIGY_BUNDLED_CERTBOT_WHEELHOUSE}"
      COMMENT "Using configured Certbot wheelhouse"
      VERBATIM
   )
endif()

set(PRODIGY_BUNDLED_TOOL_BINARIES
   "${PRODIGY_BUNDLED_FIO_BIN}"
   "${PRODIGY_BUNDLED_IPERF3_BIN}"
   "${PRODIGY_BUNDLED_SYSBENCH_BIN}"
   "${PRODIGY_BUNDLED_LAT_MEM_RD_BIN}"
   "${PRODIGY_BUNDLED_BW_MEM_BIN}"
   "${PRODIGY_BUNDLED_SPEEDTEST_BIN}"
)

set(DISCOMBOBULATOR_MANIFEST "${PRODIGY_ROOT}/prodigy/discombobulator/Cargo.toml")
set(DISCOMBOBULATOR_CARGO_LOCK "${PRODIGY_ROOT}/prodigy/discombobulator/Cargo.lock")
set(DISCOMBOBULATOR_CARGO_TARGET_DIR "${CMAKE_BINARY_DIR}/discombobulator-target")
file(GLOB DISCOMBOBULATOR_SOURCE_FILES CONFIGURE_DEPENDS
   "${PRODIGY_ROOT}/prodigy/discombobulator/src/*.rs")
set(PRODIGY_DNS_RESOLVER_DISCOMBOBUFILE "${CMAKE_BINARY_DIR}/prodigy-dns-resolver.DiscombobuFile")
set(PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT "${CMAKE_BINARY_DIR}/prodigy-dns-resolver.${PRODIGY_RESOLVED_TARGET_ARCH}.container.zst")
set(PRODIGY_DNS_RESOLVER_DEPLOYMENT_PLAN "${CMAKE_BINARY_DIR}/prodigy-dns-resolver.deployment.plan.v1.json")
set(PRODIGY_DNS_RESOLVER_CONTEXT_DIR "${CMAKE_BINARY_DIR}/prodigy-dns-resolver-context")
set(PRODIGY_DNS_RESOLVER_CONTEXT_STAMP "${PRODIGY_DNS_RESOLVER_CONTEXT_DIR}/.prepared")
set(PRODIGY_PINGPONG_DISCOMBOBUFILE "${CMAKE_BINARY_DIR}/prodigy-pingpong.DiscombobuFile")
set(PRODIGY_PINGPONG_CONTAINER_ARTIFACT "${CMAKE_BINARY_DIR}/prodigy-pingpong.${PRODIGY_RESOLVED_TARGET_ARCH}.container.zst")
set(PRODIGY_PINGPONG_ISOLATION_DISCOMBOBUFILE "${CMAKE_BINARY_DIR}/prodigy-pingpong-isolation.DiscombobuFile")
set(PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT "${CMAKE_BINARY_DIR}/prodigy-pingpong-isolation.${PRODIGY_RESOLVED_TARGET_ARCH}.container.zst")
# The ping-pong probe is dynamically linked, so its app artifact layers it on a
# digest-pinned runtime base that supplies the loader and shared libraries.
set(PRODIGY_TEST_APP_RUNTIME_BASE "" CACHE STRING "Pinned Discombobulator FROM source for a non-x86_64 ping-pong test app runtime")
if (PRODIGY_RESOLVED_TARGET_ARCH STREQUAL "x86_64")
   set(PRODIGY_TEST_APP_RUNTIME_BASE "remote dockerhub library/archlinux@sha256:5b0bb8064e4fcb1b2092fdee45e959c3c2d18dc7fb986a046aaddaae4d731993 for x86_64")
endif()
set(PRODIGY_PINGPONG_UNREADY_DISCOMBOBUFILE "${CMAKE_BINARY_DIR}/prodigy-pingpong-unready.DiscombobuFile")
set(PRODIGY_PINGPONG_UNREADY_CONTAINER_ARTIFACT "${CMAKE_BINARY_DIR}/prodigy-pingpong-unready.${PRODIGY_RESOLVED_TARGET_ARCH}.container.zst")
set(PRODIGY_G6_BYO_PROBE_DISCOMBOBUFILE "${CMAKE_BINARY_DIR}/prodigy-g6-byo-probe.DiscombobuFile")
set(PRODIGY_G6_BYO_PROBE_CONTAINER_ARTIFACT "${CMAKE_BINARY_DIR}/prodigy-g6-byo-probe.${PRODIGY_RESOLVED_TARGET_ARCH}.container.zst")
set(PRODIGY_G6_BYO_PROBE_CONTEXT_DIR "${CMAKE_BINARY_DIR}/prodigy-g6-byo-probe-context")
set(PRODIGY_G6_BYO_PROBE_CONTEXT_STAMP "${PRODIGY_G6_BYO_PROBE_CONTEXT_DIR}/.prepared")
set(PRODIGY_G6_BYO_PROBE_BINDING_FILE "${CMAKE_BINARY_DIR}/prodigy-g6-byo-probe.binding")
set(PRODIGY_G6_BYO_CHALLENGE "" CACHE STRING "One-time SHA-256-shaped challenge bound into the G6 BYO probe artifact")
set(PRODIGY_G6_BYO_CANDIDATE_COMMIT "" CACHE STRING "Exact Git commit bound into the G6 BYO probe artifact")
set(PRODIGY_G6_BYO_ROLLOUT_ROW "" CACHE STRING "Rollout evidence row bound into the G6 BYO probe artifact")
file(CONFIGURE
   OUTPUT "${PRODIGY_G6_BYO_PROBE_BINDING_FILE}"
   CONTENT "challenge=${PRODIGY_G6_BYO_CHALLENGE}\ncommit=${PRODIGY_G6_BYO_CANDIDATE_COMMIT}\nrow=${PRODIGY_G6_BYO_ROLLOUT_ROW}\n"
   @ONLY
)
configure_file(
   "${PRODIGY_ROOT}/prodigy/dns/DiscombobuFile.in"
   "${PRODIGY_DNS_RESOLVER_DISCOMBOBUFILE}"
   @ONLY
)
set(PRODIGY_PINGPONG_PROBE_BINARY prodigy_pingpong_container)
configure_file(
   "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
   "${PRODIGY_PINGPONG_DISCOMBOBUFILE}"
   @ONLY
)
set(PRODIGY_PINGPONG_PROBE_BINARY prodigy_pingpong_container_isolation)
configure_file(
   "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
   "${PRODIGY_PINGPONG_ISOLATION_DISCOMBOBUFILE}"
   @ONLY
)
set(PRODIGY_PINGPONG_PROBE_BINARY prodigy_pingpong_container_unready)
configure_file(
   "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
   "${PRODIGY_PINGPONG_UNREADY_DISCOMBOBUFILE}"
   @ONLY
)
configure_file(
   "${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_byo_probe.DiscombobuFile.in"
   "${PRODIGY_G6_BYO_PROBE_DISCOMBOBUFILE}"
   @ONLY
)
configure_file(
   "${PRODIGY_ROOT}/prodigy/dns/prodigy-dns-resolver.deployment.plan.v1.json.in"
   "${PRODIGY_DNS_RESOLVER_DEPLOYMENT_PLAN}"
   @ONLY
)
set(PRODIGY_ACME_HOOK_SCRIPTS
   "${PRODIGY_ROOT}/prodigy/acme/acme-present-dns-01"
   "${PRODIGY_ROOT}/prodigy/acme/acme-cleanup-dns-01"
   "${PRODIGY_ROOT}/prodigy/acme/acme-import-lineage"
)
install(PROGRAMS ${PRODIGY_ACME_HOOK_SCRIPTS} DESTINATION lib/prodigy)

set(PRODIGY_IAAS_AWS_HTTP_SOURCES
   "${PRODIGY_ROOT}/prodigy/iaas/aws/aws.http.cpp"
   "${PRODIGY_ROOT}/prodigy/iaas/aws/aws.transport.cpp")
set(PRODIGY_IAAS_AWS_SOURCE
   "${PRODIGY_ROOT}/prodigy/iaas/aws/aws.cpp"
   ${PRODIGY_IAAS_AWS_HTTP_SOURCES})
set(PRODIGY_IAAS_AZURE_SOURCE "${PRODIGY_ROOT}/prodigy/iaas/azure/azure.cpp")
set(PRODIGY_IAAS_GCP_SOURCE "${PRODIGY_ROOT}/prodigy/iaas/gcp/gcp.cpp")
set(PRODIGY_IAAS_VULTR_SOURCE "${PRODIGY_ROOT}/prodigy/iaas/vultr/vultr.cpp")
set(PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES ${PRODIGY_IAAS_AWS_SOURCE} ${PRODIGY_IAAS_AZURE_SOURCE} ${PRODIGY_IAAS_GCP_SOURCE} ${PRODIGY_IAAS_VULTR_SOURCE})
set(PRODIGY_IAAS_PRICING_PROVIDER_SOURCES ${PRODIGY_IAAS_AWS_SOURCE} ${PRODIGY_IAAS_AZURE_SOURCE} ${PRODIGY_IAAS_GCP_SOURCE})

set(PRODIGY_VIRTUAL_DATACENTER_PROVIDER_SOURCE "${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh")
set(PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER "${CMAKE_BINARY_DIR}/generated/mothership.virtual.datacenter.provider.inc")
set(PRODIGY_LOCAL_VM_BOUNDARY_SOURCE "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_kvm_boundary.py")
set(PRODIGY_LOCAL_VM_BOUNDARY_HEADER "${CMAKE_BINARY_DIR}/generated/mothership.local.vm.boundary.inc")
set(PRODIGY_EMBED_FILE_BYTES_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/embed_file_bytes.cmake")
add_custom_command(
   OUTPUT "${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER}"
   COMMAND "${CMAKE_COMMAND}"
      -DINPUT=${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_SOURCE}
      -DOUTPUT=${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER}
      -DSYMBOL=mothershipVirtualDatacenterProviderSource
      -P "${PRODIGY_EMBED_FILE_BYTES_SCRIPT}"
   DEPENDS "${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_SOURCE}" "${PRODIGY_EMBED_FILE_BYTES_SCRIPT}"
   VERBATIM
)
set_source_files_properties("${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER}" PROPERTIES GENERATED TRUE)
add_custom_command(
   OUTPUT "${PRODIGY_LOCAL_VM_BOUNDARY_HEADER}"
   COMMAND "${CMAKE_COMMAND}"
      -DINPUT=${PRODIGY_LOCAL_VM_BOUNDARY_SOURCE}
      -DOUTPUT=${PRODIGY_LOCAL_VM_BOUNDARY_HEADER}
      -DSYMBOL=mothershipLocalVMBoundarySource
      -P "${PRODIGY_EMBED_FILE_BYTES_SCRIPT}"
   DEPENDS "${PRODIGY_LOCAL_VM_BOUNDARY_SOURCE}" "${PRODIGY_EMBED_FILE_BYTES_SCRIPT}"
   VERBATIM
)
set_source_files_properties(
   "${PRODIGY_LOCAL_VM_BOUNDARY_HEADER}"
   PROPERTIES GENERATED TRUE
)

add_executable(prodigy ${PRODIGY_ROOT}/prodigy/prodigy.cpp ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(mothership
   ${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp
   ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER}
   ${PRODIGY_LOCAL_VM_BOUNDARY_HEADER}
   ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES}
)
target_include_directories(mothership PRIVATE "${CMAKE_BINARY_DIR}/generated")
add_executable(prodigy_dns_resolver ${PRODIGY_ROOT}/prodigy/dns/resolver.cpp)
add_executable(prodigy_tidesdb9_export ${CMAKE_CURRENT_SOURCE_DIR}/tidesdb9_export.c)
add_executable(prodigy_tidesdb10_import ${CMAKE_CURRENT_SOURCE_DIR}/tidesdb10_import.c)
add_executable(prodigy_tidesdb9_fixture ${CMAKE_CURRENT_SOURCE_DIR}/tidesdb9_fixture.c)
add_executable(prodigy_tidesdb9_lock_compat_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_tidesdb9_lock_compat_unit.c)
set_target_properties(prodigy_tidesdb9_export prodigy_tidesdb10_import prodigy_tidesdb9_fixture prodigy_tidesdb9_lock_compat_unit PROPERTIES
   C_STANDARD 11
   C_STANDARD_REQUIRED YES
)
target_link_libraries(prodigy_tidesdb9_export PRIVATE tidesdb9::tidesdb9 openssl openssl::crypto)
target_link_libraries(prodigy_tidesdb10_import PRIVATE tidesdb::tidesdb openssl openssl::crypto)
target_link_libraries(prodigy_tidesdb9_fixture PRIVATE tidesdb9::tidesdb9)
target_link_libraries(prodigy_tidesdb9_lock_compat_unit PRIVATE tidesdb9::tidesdb9)
set_target_properties(prodigy_dns_resolver PROPERTIES OUTPUT_NAME prodigy-dns-resolver)
add_executable(prodigy_ready_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/ready_container.cpp)
add_executable(prodigy_task_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/task_probe_container.cpp)
add_executable(prodigy_pingpong_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_isolation ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_unready ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
# Runs under any container identity and never reports healthy or runtime ready.
add_executable(prodigy_pingpong_container_never_healthy ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_alt ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_noport ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_crash ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_pingpong_container_google_egress ${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong_container.cpp)
add_executable(prodigy_whitehole_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/whitehole_probe_container.cpp)
add_executable(prodigy_quic_wormhole_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/quic_wormhole_probe_container.cpp)
add_executable(prodigy_wormhole_matrix_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/wormhole_matrix_probe_container.cpp)
add_executable(prodigy_resumption_readiness_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/resumption_readiness_probe_container.cpp)
add_executable(prodigy_public_tls_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/public_tls_probe_container.cpp)
add_executable(prodigy_g6_physical_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_physical_probe_container.cpp)
add_executable(prodigy_g6_byo_probe_container ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_byo_probe_container.cpp)
set(
   PRODIGY_RUNTIME_CONTAINER_PROBE_TARGETS
   prodigy_task_probe_container
   prodigy_pingpong_container
   prodigy_pingpong_container_isolation
   prodigy_pingpong_container_unready
   prodigy_pingpong_container_never_healthy
   prodigy_pingpong_container_alt
   prodigy_pingpong_container_noport
   prodigy_pingpong_container_crash
   prodigy_pingpong_container_google_egress
   prodigy_whitehole_probe_container
   prodigy_quic_wormhole_probe_container
   prodigy_wormhole_matrix_probe_container
   prodigy_resumption_readiness_probe_container
   prodigy_public_tls_probe_container
   prodigy_g6_physical_probe_container
   prodigy_g6_byo_probe_container
)
# Every executable Prodigy runs as a container's application. Prodigy may run
# it as root and as pid 1 of the container's PID namespace, which the test PID
# namespace guard refuses, so these never carry the guard. A test that packages
# a new workload adds it here; prodigy_container_workload_guard_contract.py
# fails the configure otherwise.
set(
   PRODIGY_CONTAINER_WORKLOAD_TARGETS
   prodigy_ready_container
   ${PRODIGY_RUNTIME_CONTAINER_PROBE_TARGETS}
)
set_target_properties(${PRODIGY_CONTAINER_WORKLOAD_TARGETS} PROPERTIES PRODIGY_CONTAINER_WORKLOAD TRUE)
add_executable(prodigy_gpu_device_mount_smoke ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gpu_device_mount_smoke.cpp)
add_executable(prodigy_shared_cpu_affinity_seccomp_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_shared_cpu_affinity_seccomp_unit.cpp)
add_executable(prodigy_metrics_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_metrics_unit.cpp)
add_executable(prodigy_wire_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_wire_unit.cpp)
add_executable(prodigy_sdk_c_selftest ${PRODIGY_ROOT}/prodigy/sdk/c/prodigy_neuron_hub_selftest.c)
add_executable(prodigy_sdk_cpp_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_sdk_cpp_unit.cpp)
add_executable(prodigy_mesh_presets_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mesh_presets_unit.cpp)
add_executable(prodigy_mesh_presets_empty_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mesh_presets_unit.cpp)
add_executable(prodigy_mesh_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mesh_unit.cpp)
add_executable(prodigy_deployments_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_deployments_unit.cpp ${PRODIGY_IAAS_AWS_SOURCE})
add_executable(prodigy_initial_replication_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_initial_replication_unit.cpp)
add_executable(prodigy_brain_config_ssh_replication_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_config_ssh_replication_unit.cpp)
add_executable(prodigy_brain_replication_credentials_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_replication_credentials_unit.cpp)
add_executable(prodigy_brain_spot_async_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_spot_async_unit.cpp)
add_executable(prodigy_pairing_parser_adversarial_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_pairing_parser_adversarial_unit.cpp)
add_executable(prodigy_bootstrap_config_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_bootstrap_config_unit.cpp)
add_executable(prodigy_persistent_state_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_persistent_state_unit.cpp)
add_executable(prodigy_private_state_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_private_state_unit.cpp)
add_executable(prodigy_startup_inputs_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_startup_inputs_unit.cpp)
add_executable(prodigy_stateful_serving_authority_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_stateful_serving_authority_unit.cpp)
add_executable(prodigy_async_persistence_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_async_persistence_unit.cpp)
add_executable(prodigy_brain_async_authority_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_async_authority_unit.cpp)
add_executable(prodigy_brain_retirement_authority_ack_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_retirement_authority_ack_unit.cpp)
add_executable(prodigy_runtime_persistence_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_persistence_unit.cpp ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_runtime_environment_bgp_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_environment_bgp_unit.cpp ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_transport_tls_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_transport_tls_unit.cpp)
add_executable(prodigy_transport_bulk_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_transport_bulk_unit.cpp)
add_executable(prodigy_artifact_io_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_artifact_io_unit.cpp)
add_executable(prodigy_mothership_artifact_responsiveness_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_artifact_responsiveness_unit.cpp)
add_executable(prodigy_cluster_topology_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_cluster_topology_unit.cpp)
add_executable(prodigy_neuron_hub_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_neuron_hub_unit.cpp)
add_executable(prodigy_pairing_by_name_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_pairing_by_name_unit.cpp)
add_executable(prodigy_neuron_artifact_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_neuron_artifact_unit.cpp)
add_executable(prodigy_ring_recvmsg_multishot_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_ring_recvmsg_multishot_unit.cpp)
add_executable(prodigy_machine_pinger_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_machine_pinger_unit.cpp)
add_executable(prodigy_switchboard_routable_prefix_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_routable_prefix_unit.cpp)
add_executable(prodigy_switchboard_balancer_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_balancer_unit.cpp)
add_executable(prodigy_switchboard_maglev_async_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_maglev_async_unit.cpp)
add_executable(prodigy_switchboard_ring_publication_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_ring_publication_unit.cpp)
add_executable(prodigy_container_storage_layout_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_storage_layout_unit.cpp)
add_executable(prodigy_switchboard_overlay_route_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_overlay_route_unit.cpp)
add_executable(prodigy_container_overlay_sync_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_overlay_sync_unit.cpp)
add_executable(prodigy_container_device_map_transaction_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_device_map_transaction_unit.cpp)
add_executable(prodigy_brain_overlay_hosted_ingress_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_overlay_hosted_ingress_unit.cpp)
add_executable(prodigy_switchboard_whitehole_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_whitehole_unit.cpp)
add_executable(prodigy_container_whitehole_source_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_whitehole_source_unit.cpp)
# Explicit guest-only kernel target; it is not registered in ordinary CTest.
add_executable(prodigy_switchboard_host_tcx_retention_unit EXCLUDE_FROM_ALL ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_host_tcx_retention_unit.cpp)
add_executable(prodigy_runtime_bpf_attach_unit EXCLUDE_FROM_ALL ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_bpf_attach_unit.cpp)
add_executable(prodigy_runtime_bpf_map_layout_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_bpf_map_layout_unit.cpp)
add_executable(prodigy_runtime_bpf_delta_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_bpf_delta_unit.cpp)
add_executable(prodigy_quic_cid_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_quic_cid_unit.cpp)
add_executable(prodigy_cluster_bootstrap_concurrency_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_cluster_bootstrap_concurrency_unit.cpp)
add_executable(prodigy_brain_reachability_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_reachability_unit.cpp)
add_executable(prodigy_brain_master_uuid_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_master_uuid_unit.cpp)
add_executable(prodigy_brain_ipv6_topology_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_ipv6_topology_unit.cpp)
add_executable(prodigy_private4_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_private4_unit.cpp)
add_executable(prodigy_aws_http_unit
   ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_aws_http_unit.cpp
   ${PRODIGY_IAAS_AWS_SOURCE})
add_executable(prodigy_host_async_task_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_async_task_unit.cpp)
add_executable(prodigy_azure_http_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_azure_http_unit.cpp)
add_executable(prodigy_vultr_http_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_vultr_http_unit.cpp)
add_executable(prodigy_gcp_provider_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_provider_unit.cpp ${PRODIGY_IAAS_GCP_SOURCE})
add_executable(prodigy_gcp_managed_template_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_managed_template_unit.cpp)
add_executable(prodigy_gcp_provisioning_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_provisioning_unit.cpp)
add_executable(prodigy_gcp_lifecycle_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_lifecycle_unit.cpp)
add_executable(prodigy_gcp_labels_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_labels_unit.cpp)
add_executable(prodigy_gcp_cluster_destroy_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_cluster_destroy_unit.cpp)
add_executable(prodigy_gcp_elastic_address_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_gcp_elastic_address_unit.cpp)
add_executable(prodigy_brain_machine_lifecycle_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_machine_lifecycle_unit.cpp)
add_executable(prodigy_brain_elastic_address_operations_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_elastic_address_operations_unit.cpp)
add_executable(prodigy_command_capture_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_command_capture_unit.cpp)
add_executable(prodigy_mothership_pricing_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_pricing_unit.cpp ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER} ${PRODIGY_LOCAL_VM_BOUNDARY_HEADER} ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_provider_rack_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_provider_rack_unit.cpp ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_provider_elastic_address_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_provider_elastic_address_unit.cpp ${PRODIGY_IAAS_PRICING_PROVIDER_SOURCES})
add_executable(prodigy_machine_hardware_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_machine_hardware_unit.cpp)
add_executable(prodigy_machine_fragment_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_machine_fragment_unit.cpp)
add_executable(prodigy_test_cluster_boot_json ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_cluster_boot_json.cpp)
add_executable(prodigy_bundle_artifact_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_bundle_artifact_unit.cpp)
add_executable(prodigy_dns_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dns_registry_unit.cpp)
add_executable(prodigy_dns_resolver_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dns_resolver_unit.cpp)
add_executable(prodigy_host_http_operation_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_http_operation_unit.cpp)
add_executable(prodigy_host_control_network_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_control_network_unit.cpp)
add_executable(prodigy_host_delay_operation_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_delay_operation_unit.cpp)
add_executable(prodigy_mothership_host_runtime_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_host_runtime_unit.cpp ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_remote_bootstrap_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_remote_bootstrap_unit.cpp)
add_executable(prodigy_local_secret_files_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_local_secret_files_unit.cpp)
add_executable(prodigy_remote_bootstrap_smoke ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_remote_bootstrap_smoke.cpp)
add_executable(prodigy_mothership_cluster_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_cluster_registry_unit.cpp)
add_executable(prodigy_mothership_registry_store_format_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_registry_store_format_unit.cpp)
add_executable(prodigy_mothership_daemon_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_daemon_unit.cpp)
add_executable(prodigy_mothership_file_limits_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_file_limits_unit.cpp)
target_include_directories(prodigy_mothership_file_limits_unit PRIVATE "${PRODIGY_ROOT}")
depos_link(prodigy_mothership_file_limits_unit PRIVATE tidesdb::tidesdb)
add_dependencies(prodigy_mothership_file_limits_unit mothership)
add_executable(prodigy_mothership_cluster_report_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_cluster_report_unit.cpp)
add_executable(prodigy_mothership_restart_persistence_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_restart_persistence_unit.cpp)
add_executable(prodigy_retained_container_recovery_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_retained_container_recovery_unit.cpp)
target_compile_options(prodigy_retained_container_recovery_unit PRIVATE -UNDEBUG)
add_executable(prodigy_retained_cgroup_adoption_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_retained_cgroup_adoption_unit.cpp)
target_compile_options(prodigy_retained_cgroup_adoption_unit PRIVATE -UNDEBUG)
add_executable(prodigy_runtime_bpf_handoff_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_runtime_bpf_handoff_unit.cpp)
add_executable(prodigy_mothership_retained_recovery_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_retained_recovery_unit.cpp)
target_compile_options(prodigy_mothership_retained_recovery_unit PRIVATE -UNDEBUG)
add_executable(prodigy_container_retirement_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_retirement_unit.cpp)
target_compile_options(prodigy_container_retirement_unit PRIVATE -O0 -fno-lto -UNDEBUG)
add_executable(prodigy_mothership_upgrade_contract_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_upgrade_contract_unit.cpp)
add_executable(prodigy_upgrade_release_gate_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_upgrade_release_gate_unit.cpp)
target_compile_options(prodigy_upgrade_release_gate_unit PRIVATE -UNDEBUG)
add_executable(prodigy_mothership_upgrade_admission_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_upgrade_admission_registry_unit.cpp)
target_compile_options(prodigy_mothership_upgrade_admission_registry_unit PRIVATE -UNDEBUG)
add_executable(prodigy_transport_aegis_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_transport_aegis_unit.cpp)
add_executable(prodigy_mothership_management_endpoint_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_management_endpoint_unit.cpp)
add_executable(prodigy_transport_crypto_benchmark ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_transport_crypto_benchmark.cpp)
add_executable(prodigy_mothership_tidesdb_migration_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_tidesdb_migration_unit.cpp)
add_executable(prodigy_mothership_tidesdb_migration_command_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_tidesdb_migration_command_unit.cpp)
target_compile_options(prodigy_mothership_tidesdb_migration_command_unit PRIVATE -UNDEBUG)
add_dependencies(prodigy_mothership_tidesdb_migration_command_unit prodigy_tidesdb9_export prodigy_tidesdb10_import prodigy_tidesdb9_fixture)
add_executable(prodigy_mothership_cluster_reconcile_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_cluster_reconcile_unit.cpp)
add_executable(prodigy_mothership_cluster_remove_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_cluster_remove_unit.cpp)
add_executable(prodigy_mothership_cluster_create_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_cluster_create_unit.cpp)
add_executable(prodigy_mothership_physical_fault_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_physical_fault_unit.cpp)
add_executable(prodigy_stateful_reseed_encode EXCLUDE_FROM_ALL ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_stateful_reseed_encode.cpp)
add_executable(prodigy_mothership_stateful_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_stateful_registry_unit.cpp)
add_executable(prodigy_mothership_g6_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_g6_registry_unit.cpp)
add_executable(prodigy_mothership_addmachines_progress_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_addmachines_progress_unit.cpp)
add_executable(prodigy_mothership_unix_connect_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_unix_connect_unit.cpp ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER} ${PRODIGY_LOCAL_VM_BOUNDARY_HEADER} ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
add_executable(prodigy_mothership_provider_capture_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_provider_capture_unit.cpp ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER} ${PRODIGY_LOCAL_VM_BOUNDARY_HEADER} ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
target_include_directories(prodigy_mothership_provider_capture_unit PRIVATE "${CMAKE_BINARY_DIR}/generated")
target_include_directories(prodigy_mothership_pricing_unit PRIVATE "${CMAKE_BINARY_DIR}/generated")
add_executable(${PRODIGY_PLAN_ADMISSION_TARGET}
   ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_plan_admission_unit.cpp
   ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_HEADER} ${PRODIGY_LOCAL_VM_BOUNDARY_HEADER} ${PRODIGY_IAAS_RUNTIME_PROVIDER_SOURCES})
target_include_directories(${PRODIGY_PLAN_ADMISSION_TARGET} PRIVATE "${CMAKE_BINARY_DIR}/generated")
if (NOT "${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}" STREQUAL "")
   target_compile_definitions(${PRODIGY_PLAN_ADMISSION_TARGET} PRIVATE
      PRODIGY_PLAN_ADMISSION_TEST_SOURCE="${PRODIGY_PLAN_ADMISSION_TEST_SOURCE}"
      PRODIGY_PLAN_ADMISSION_FIXTURES="${_admission_dir}/fixtures")
endif()
target_include_directories(prodigy_mothership_unix_connect_unit PRIVATE "${CMAKE_BINARY_DIR}/generated")
add_executable(prodigy_mothership_virtual_datacenter_unit
   ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_virtual_datacenter_unit.cpp)
add_executable(prodigy_mothership_neuron_checkpoint_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_neuron_checkpoint_unit.cpp)
add_executable(prodigy_mothership_provider_credential_registry_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_provider_credential_registry_unit.cpp)
add_executable(prodigy_mothership_provider_machine_destroy_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_provider_machine_destroy_unit.cpp)

set(PRODIGY_ALL_BUILD_TARGETS
   ${PRODIGY_PLAN_ADMISSION_TARGET}
   prodigy
   mothership
   prodigy_dns_resolver
   prodigy_ready_container
   ${PRODIGY_RUNTIME_CONTAINER_PROBE_TARGETS}
   prodigy_gpu_device_mount_smoke
   prodigy_shared_cpu_affinity_seccomp_unit
   prodigy_metrics_unit
   prodigy_wire_unit
   prodigy_sdk_cpp_unit
   prodigy_mesh_unit
   prodigy_mesh_presets_unit
   prodigy_mesh_presets_empty_unit
   prodigy_deployments_unit
   prodigy_initial_replication_unit
   prodigy_brain_config_ssh_replication_unit
   prodigy_brain_replication_credentials_unit
   prodigy_brain_spot_async_unit
   prodigy_pairing_parser_adversarial_unit
   prodigy_bootstrap_config_unit
   prodigy_persistent_state_unit
   prodigy_private_state_unit
   prodigy_startup_inputs_unit
   prodigy_stateful_serving_authority_unit
   prodigy_async_persistence_unit
   prodigy_brain_async_authority_unit
   prodigy_brain_retirement_authority_ack_unit
   prodigy_runtime_environment_bgp_unit
   prodigy_runtime_persistence_unit
   prodigy_transport_tls_unit
   prodigy_transport_bulk_unit
   prodigy_artifact_io_unit
   prodigy_mothership_artifact_responsiveness_unit
   prodigy_cluster_topology_unit
   prodigy_neuron_hub_unit
   prodigy_pairing_by_name_unit
   prodigy_neuron_artifact_unit
   prodigy_ring_recvmsg_multishot_unit
   prodigy_machine_pinger_unit
   prodigy_switchboard_routable_prefix_unit
   prodigy_switchboard_balancer_unit
   prodigy_switchboard_maglev_async_unit
   prodigy_switchboard_ring_publication_unit
   prodigy_container_storage_layout_unit
   prodigy_switchboard_overlay_route_unit
   prodigy_container_overlay_sync_unit
   prodigy_container_device_map_transaction_unit
   prodigy_brain_overlay_hosted_ingress_unit
   prodigy_switchboard_whitehole_unit
   prodigy_container_whitehole_source_unit
   prodigy_switchboard_host_tcx_retention_unit
   prodigy_runtime_bpf_attach_unit
   prodigy_runtime_bpf_map_layout_unit
   prodigy_runtime_bpf_delta_unit
   prodigy_quic_cid_unit
   prodigy_cluster_bootstrap_concurrency_unit
   prodigy_brain_reachability_unit
   prodigy_brain_master_uuid_unit
   prodigy_brain_ipv6_topology_unit
   prodigy_private4_unit
   prodigy_aws_http_unit
   prodigy_host_async_task_unit
   prodigy_azure_http_unit
   prodigy_vultr_http_unit
   prodigy_gcp_provider_unit
   prodigy_gcp_managed_template_unit
   prodigy_gcp_provisioning_unit
   prodigy_gcp_lifecycle_unit
   prodigy_gcp_labels_unit
   prodigy_gcp_cluster_destroy_unit
   prodigy_gcp_elastic_address_unit
   prodigy_brain_machine_lifecycle_unit
   prodigy_brain_elastic_address_operations_unit
   prodigy_command_capture_unit
   prodigy_mothership_pricing_unit
   prodigy_provider_rack_unit
   prodigy_provider_elastic_address_unit
   prodigy_machine_hardware_unit
   prodigy_machine_fragment_unit
   prodigy_test_cluster_boot_json
   prodigy_bundle_artifact_unit
   prodigy_dns_registry_unit
   prodigy_dns_resolver_unit
   prodigy_host_http_operation_unit
   prodigy_host_control_network_unit
   prodigy_host_delay_operation_unit
   prodigy_mothership_host_runtime_unit
   prodigy_remote_bootstrap_unit
   prodigy_local_secret_files_unit
   prodigy_remote_bootstrap_smoke
   prodigy_mothership_cluster_registry_unit
   prodigy_mothership_registry_store_format_unit
   prodigy_mothership_daemon_unit
   prodigy_mothership_cluster_report_unit
   prodigy_mothership_restart_persistence_unit
   prodigy_retained_container_recovery_unit
   prodigy_retained_cgroup_adoption_unit
   prodigy_runtime_bpf_handoff_unit
   prodigy_mothership_retained_recovery_unit
   prodigy_container_retirement_unit
   prodigy_mothership_upgrade_contract_unit
   prodigy_upgrade_release_gate_unit
   prodigy_mothership_upgrade_admission_registry_unit
   prodigy_transport_aegis_unit
   prodigy_mothership_management_endpoint_unit
   prodigy_transport_crypto_benchmark
   prodigy_mothership_tidesdb_migration_unit
   prodigy_mothership_tidesdb_migration_command_unit
   prodigy_mothership_cluster_reconcile_unit
   prodigy_mothership_cluster_remove_unit
   prodigy_mothership_cluster_create_unit
   prodigy_mothership_physical_fault_unit
   prodigy_mothership_stateful_registry_unit
   prodigy_stateful_reseed_encode
   prodigy_mothership_g6_registry_unit
   prodigy_mothership_addmachines_progress_unit
   prodigy_mothership_unix_connect_unit
   prodigy_mothership_provider_capture_unit
   prodigy_mothership_virtual_datacenter_unit
   prodigy_mothership_neuron_checkpoint_unit
   prodigy_mothership_provider_credential_registry_unit
   prodigy_mothership_provider_machine_destroy_unit
)

set(PRODIGY_COMMON_DEPO_TARGETS
   basics::basics
   cppsort::cppsort
   libbpf::libbpf
   libcap::libcap
   libcurl::libcurl
   libseccomp::libseccomp
   simdjson::simdjson
)

set(PRODIGY_BUNDLE_OUTPUT "${CMAKE_BINARY_DIR}/prodigy.${PRODIGY_RESOLVED_TARGET_ARCH}.bundle.tar.zst")
set(PRODIGY_BUNDLE_SHA256_OUTPUT "${PRODIGY_BUNDLE_OUTPUT}.sha256")
set(PRODIGY_UPGRADE_COMPATIBILITY_CONTRACT "${CMAKE_BINARY_DIR}/upgrade-compatibility.json")
set(PRODIGY_UPGRADE_COMPATIBILITY_POLICY_ARGS)
set(PRODIGY_UPGRADE_COMPATIBILITY_POLICY_DEPENDS)
if (NOT PRODIGY_UPGRADE_RELEASE_POLICY STREQUAL "")
   get_filename_component(PRODIGY_UPGRADE_RELEASE_POLICY "${PRODIGY_UPGRADE_RELEASE_POLICY}" ABSOLUTE)
   if (NOT EXISTS "${PRODIGY_UPGRADE_RELEASE_POLICY}")
      message(FATAL_ERROR "PRODIGY_UPGRADE_RELEASE_POLICY does not exist: ${PRODIGY_UPGRADE_RELEASE_POLICY}")
   endif()
   list(APPEND PRODIGY_UPGRADE_COMPATIBILITY_POLICY_ARGS "-DRELEASE_POLICY=${PRODIGY_UPGRADE_RELEASE_POLICY}")
   list(APPEND PRODIGY_UPGRADE_COMPATIBILITY_POLICY_DEPENDS "${PRODIGY_UPGRADE_RELEASE_POLICY}")
endif()
set(PRODIGY_BUNDLE_LIBRARY_SEARCH_DIRS
   ${CMAKE_C_IMPLICIT_LINK_DIRECTORIES}
   ${CMAKE_CXX_IMPLICIT_LINK_DIRECTORIES}
)
_prodigy_collect_imported_library_dirs(_prodigy_depos_library_dirs
   aegis::aegis
   libbpf::libbpf
   libcap::libcap
   libcurl::libcurl
   libseccomp::libseccomp
   libssh2::libssh2
   liburing::liburing::static
   nghttp2::nghttp2
   openssl::crypto
   openssl::ssl
   simdjson::simdjson
   tidesdb::tidesdb
)
list(APPEND PRODIGY_BUNDLE_LIBRARY_SEARCH_DIRS ${_prodigy_depos_library_dirs})
list(REMOVE_DUPLICATES PRODIGY_BUNDLE_LIBRARY_SEARCH_DIRS)
set(PRODIGY_BUNDLE_LIBRARY_SEARCH_ARGS)
foreach(_prodigy_bundle_library_search_dir IN LISTS PRODIGY_BUNDLE_LIBRARY_SEARCH_DIRS)
   if (IS_DIRECTORY "${_prodigy_bundle_library_search_dir}")
      list(APPEND PRODIGY_BUNDLE_LIBRARY_SEARCH_ARGS
         --library-search-dir "${_prodigy_bundle_library_search_dir}")
   endif()
endforeach()

_prodigy_collect_interface_include_flags(PRODIGY_EBPF_INCLUDE_ARGS libbpf::libbpf)
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_LIBRARY_ARCHITECTURE
    AND IS_DIRECTORY "/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
   list(APPEND PRODIGY_EBPF_INCLUDE_ARGS -I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE})
endif()





option(PRODIGY_ENABLE_FUZZ_TESTS "Build Prodigy fuzz smoke targets" ON)
if (PRODIGY_ENABLE_FUZZ_TESTS)
   add_executable(prodigy_pairing_parser_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_pairing_parser_fuzz.cpp)
   add_executable(prodigy_mothership_topic_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_topic_fuzz.cpp)
   add_executable(prodigy_brain_topic_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_topic_fuzz.cpp)
   add_executable(prodigy_neuron_topic_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_neuron_topic_fuzz.cpp)
   add_executable(prodigy_container_topic_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_topic_fuzz.cpp)
   add_executable(prodigy_dns_wire_fuzz ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dns_wire_fuzz.cpp)
   list(APPEND PRODIGY_ALL_BUILD_TARGETS
      prodigy_pairing_parser_fuzz
      prodigy_mothership_topic_fuzz
      prodigy_brain_topic_fuzz
      prodigy_neuron_topic_fuzz
      prodigy_container_topic_fuzz
      prodigy_dns_wire_fuzz
   )
endif()

foreach(prodigy_target IN LISTS PRODIGY_ALL_BUILD_TARGETS)
   target_include_directories(${prodigy_target} PRIVATE "${PRODIGY_ROOT}")
   if (NOT "${PRODIGY_MESH_PRESET_MANIFEST}" STREQUAL "")
      target_compile_definitions(${prodigy_target} PRIVATE PRODIGY_MESH_PRESET_MANIFEST="${PRODIGY_MESH_PRESET_MANIFEST}")
   endif()
endforeach()
# Prodigy names no application beyond DNS. Without an owner's manifest the
# presets unit proves the manifest hook against a neutral fixture, and the
# empty unit proves the default names nothing else.
if ("${PRODIGY_MESH_PRESET_MANIFEST}" STREQUAL "")
   target_compile_definitions(prodigy_mesh_presets_unit PRIVATE
      PRODIGY_MESH_PRESET_MANIFEST="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/mesh.presets.fixture.inc")
endif()

# The authenticated stream owns this pinned handshake implementation; Cargo
# only builds the static backend, while the existing C++ owner runs all I/O.
set(PRODIGY_RUST_TOOLCHAIN_BIN
   "${PRODIGY_DEPOS_ROOT}/store/${PRODIGY_DEPOS_VARIANT}/rust_toolchain/${_prodigy_depos_store_namespace}/1.97.1/bin")
set(PRODIGY_NOISE_CARGO_EXECUTABLE "${PRODIGY_RUST_TOOLCHAIN_BIN}/cargo")
set(PRODIGY_NOISE_RUSTC_EXECUTABLE "${PRODIGY_RUST_TOOLCHAIN_BIN}/rustc")
if (NOT EXISTS "${PRODIGY_NOISE_CARGO_EXECUTABLE}" OR NOT EXISTS "${PRODIGY_NOISE_RUSTC_EXECUTABLE}")
   message(FATAL_ERROR "Pinned Depos Rust toolchain is missing from ${PRODIGY_RUST_TOOLCHAIN_BIN}")
endif()
set(PRODIGY_NOISE_MANIFEST "${PRODIGY_ROOT}/prodigy/crypto/noise/Cargo.toml")
set(PRODIGY_NOISE_TARGET_DIR "${CMAKE_BINARY_DIR}/noise-target")
set(PRODIGY_NOISE_ARCHIVE "${PRODIGY_NOISE_TARGET_DIR}/release/libprodigy_noise.a")
file(GLOB_RECURSE PRODIGY_NOISE_SOURCES CONFIGURE_DEPENDS
   "${PRODIGY_ROOT}/prodigy/crypto/noise/*.rs"
   "${PRODIGY_ROOT}/prodigy/crypto/noise/*.toml")
add_custom_command(
   OUTPUT "${PRODIGY_NOISE_ARCHIVE}"
   COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${PRODIGY_NOISE_TARGET_DIR}"
           "RUSTC=${PRODIGY_NOISE_RUSTC_EXECUTABLE}"
           "${PRODIGY_NOISE_CARGO_EXECUTABLE}" build --locked --release --manifest-path "${PRODIGY_NOISE_MANIFEST}"
   DEPENDS ${PRODIGY_NOISE_SOURCES} "${PRODIGY_ROOT}/prodigy/crypto/noise/Cargo.lock"
           "${PRODIGY_NOISE_CARGO_EXECUTABLE}" "${PRODIGY_NOISE_RUSTC_EXECUTABLE}"
   VERBATIM)
add_custom_target(prodigy_noise_backend DEPENDS "${PRODIGY_NOISE_ARCHIVE}")
add_library(prodigy_noise STATIC IMPORTED GLOBAL)
set_target_properties(prodigy_noise PROPERTIES IMPORTED_LOCATION "${PRODIGY_NOISE_ARCHIVE}")
add_dependencies(prodigy_noise prodigy_noise_backend)
foreach(prodigy_target IN LISTS PRODIGY_ALL_BUILD_TARGETS)
   target_link_libraries(${prodigy_target} PRIVATE prodigy_noise ${CMAKE_DL_LIBS})
endforeach()

set(PRODIGY_COMMON_LINK_TARGETS ${PRODIGY_ALL_BUILD_TARGETS})
list(REMOVE_ITEM PRODIGY_COMMON_LINK_TARGETS prodigy_dns_resolver prodigy_dns_resolver_unit)
foreach(prodigy_target IN LISTS PRODIGY_COMMON_LINK_TARGETS)
   depos_link(${prodigy_target} PRIVATE ${PRODIGY_COMMON_DEPO_TARGETS})
endforeach()
depos_link(prodigy_dns_resolver PRIVATE basics::basics)
depos_link(prodigy_dns_resolver_unit PRIVATE basics::basics)
set(PRODIGY_CARES_TARGETS
   prodigy
   mothership
   prodigy_dns_resolver
   prodigy_dns_resolver_unit
   prodigy_host_control_network_unit
   prodigy_mothership_host_runtime_unit
   prodigy_mothership_pricing_unit
   prodigy_mothership_unix_connect_unit
   prodigy_mothership_provider_capture_unit
   ${PRODIGY_PLAN_ADMISSION_TARGET}
)
foreach(prodigy_target IN LISTS PRODIGY_CARES_TARGETS)
   depos_link(${prodigy_target} PRIVATE cares::cares)
endforeach()
depos_link(mothership PRIVATE pthread)

if (NOT TARGET Prodigy::SdkCppOpinionated)
   message(FATAL_ERROR "Prodigy dev requires Prodigy::SdkCppOpinionated for the SDK-owned neuron hub fixture coverage.")
endif()
target_link_libraries(prodigy_sdk_c_selftest PRIVATE Prodigy::SdkC)
target_link_libraries(prodigy_sdk_cpp_unit PRIVATE Prodigy::SdkCppOpinionated)
target_link_libraries(prodigy_resumption_readiness_probe_container PRIVATE picoquic::picoquic)
target_link_libraries(prodigy_public_tls_probe_container PRIVATE openssl::ssl openssl::crypto)
target_link_libraries(prodigy_g6_physical_probe_container PRIVATE openssl::ssl openssl::crypto)
target_compile_options(prodigy_g6_physical_probe_container PRIVATE -O2)
target_compile_options(prodigy_g6_byo_probe_container PRIVATE -O2)

set(PRODIGY_PTHREAD_TARGETS ${PRODIGY_ALL_BUILD_TARGETS})
list(REMOVE_ITEM PRODIGY_PTHREAD_TARGETS prodigy mothership prodigy_sdk_cpp_unit)
foreach(prodigy_target IN LISTS PRODIGY_PTHREAD_TARGETS)
   depos_link(${prodigy_target} PRIVATE pthread)
endforeach()

target_compile_definitions(prodigy PUBLIC PRODIGY_DEBUG=${PRODIGY_DEBUG_VALUE})
target_compile_definitions(prodigy PUBLIC PRODIGY_DEV_FAKE_IPV4_ROUTE=1)
target_compile_definitions(mothership PUBLIC PRODIGY_DEBUG=${PRODIGY_DEBUG_VALUE})
target_compile_definitions(prodigy_ready_container PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_bundle_artifact_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}")
target_compile_definitions(prodigy_mothership_cluster_report_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}" PRODIGY_ROOT_DIR="${PRODIGY_ROOT}")
target_compile_definitions(prodigy_mothership_file_limits_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}")
target_compile_definitions(prodigy_mothership_restart_persistence_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}")
target_compile_definitions(prodigy_mothership_unix_connect_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}")
target_compile_definitions(prodigy_pingpong_container PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_pingpong_container_isolation PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION=1)
target_compile_definitions(prodigy_pingpong_container_unready PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION=1 PRODIGY_PINGPONG_SUPPRESS_READY=1 PRODIGY_PINGPONG_IGNORE_SHUTDOWN=1)
target_compile_definitions(prodigy_pingpong_container_never_healthy PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_SUPPRESS_READY=1)
target_compile_definitions(prodigy_pingpong_container_alt PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_DEFAULT_PORT=19091)
target_compile_definitions(prodigy_pingpong_container_noport PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_DISABLE_SERVER=1)
target_compile_definitions(prodigy_pingpong_container_crash PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_CRASH_ON_START=1)
target_compile_definitions(prodigy_pingpong_container_google_egress PUBLIC PRODIGY_DEBUG=1 PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS=1)
target_compile_definitions(prodigy_gpu_device_mount_smoke PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_shared_cpu_affinity_seccomp_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_metrics_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_wire_unit PUBLIC PRODIGY_DEBUG=1 PRODIGY_SDK_FIXTURE_DIR="${PRODIGY_ROOT}/prodigy/sdk/fixtures")
target_compile_definitions(prodigy_sdk_c_selftest PUBLIC PRODIGY_SDK_FIXTURES_DIR="${PRODIGY_ROOT}/prodigy/sdk/fixtures")
target_compile_definitions(prodigy_sdk_cpp_unit PUBLIC PRODIGY_DEBUG=1 PRODIGY_SDK_FIXTURE_DIR="${PRODIGY_ROOT}/prodigy/sdk/fixtures")
target_compile_definitions(prodigy_mesh_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_deployments_unit PUBLIC PRODIGY_DEBUG=1 PRODIGY_ACME_HOOKS_DIR="${PRODIGY_ROOT}/prodigy/acme")
target_compile_definitions(prodigy_ring_recvmsg_multishot_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_machine_pinger_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_brain_config_ssh_replication_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_brain_replication_credentials_unit PUBLIC
   PRODIGY_DEBUG=1
   PRODIGY_TEST_APP_ARTIFACT="${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}"
   PRODIGY_TEST_CLUSTER_BOUNDARY_CHECKER="${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster.sh"
   PRODIGY_TEST_UPGRADE_BUNDLE="${PRODIGY_BUNDLE_OUTPUT}"
)
target_compile_definitions(prodigy_pairing_parser_adversarial_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_definitions(prodigy_container_overlay_sync_unit PUBLIC PRODIGY_DEBUG=1 PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}")
target_compile_definitions(prodigy_switchboard_whitehole_unit PUBLIC PRODIGY_TEST_BINARY_DIR="${CMAKE_BINARY_DIR}" PRIVATE BASICS_DEBUG=1)
if (PRODIGY_ENABLE_FUZZ_TESTS)
   target_compile_definitions(prodigy_pairing_parser_fuzz PUBLIC PRODIGY_DEBUG=1)
   target_compile_definitions(prodigy_mothership_topic_fuzz PUBLIC PRODIGY_DEBUG=1)
   target_compile_definitions(prodigy_brain_topic_fuzz PUBLIC PRODIGY_DEBUG=1)
   target_compile_definitions(prodigy_neuron_topic_fuzz PUBLIC PRODIGY_DEBUG=1)
   target_compile_definitions(prodigy_container_topic_fuzz PUBLIC PRODIGY_DEBUG=1)
   target_compile_definitions(prodigy_dns_wire_fuzz PUBLIC PRODIGY_DEBUG=1)
endif()

target_compile_options(prodigy PUBLIC -O2) # -g -flto
target_compile_options(mothership PUBLIC -O2) # -g -flto
target_compile_options(prodigy_ready_container PUBLIC -O2)
target_compile_options(prodigy_dns_resolver PUBLIC -O2)
target_compile_options(prodigy_task_probe_container PUBLIC -O2)
target_compile_options(prodigy_pingpong_container PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_isolation PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_unready PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_never_healthy PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_alt PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_noport PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_crash PUBLIC -O2)
target_compile_options(prodigy_pingpong_container_google_egress PUBLIC -O2)
target_compile_options(prodigy_whitehole_probe_container PUBLIC -O2)
target_compile_options(prodigy_quic_wormhole_probe_container PUBLIC -O2)
target_compile_options(prodigy_wormhole_matrix_probe_container PUBLIC -O2)
target_compile_options(prodigy_resumption_readiness_probe_container PUBLIC -O2)
target_compile_options(prodigy_public_tls_probe_container PUBLIC -O2)
target_compile_options(prodigy_gpu_device_mount_smoke PUBLIC -O2)
target_compile_options(prodigy_shared_cpu_affinity_seccomp_unit PUBLIC -O2)
target_compile_options(prodigy_metrics_unit PUBLIC -O2)
target_compile_options(prodigy_wire_unit PUBLIC -O2)
target_compile_options(prodigy_sdk_c_selftest PUBLIC -O2)
target_compile_options(prodigy_sdk_cpp_unit PUBLIC -O2)
target_compile_options(prodigy_mesh_unit PUBLIC -O2)
target_compile_options(prodigy_deployments_unit PUBLIC -O2)
target_compile_options(prodigy_initial_replication_unit PUBLIC -O2)
target_compile_options(prodigy_brain_config_ssh_replication_unit PUBLIC -O2)
target_compile_options(prodigy_brain_replication_credentials_unit PUBLIC -O2)
target_compile_options(prodigy_brain_spot_async_unit PUBLIC -O2)
target_compile_options(prodigy_pairing_parser_adversarial_unit PUBLIC -O2)
target_compile_options(prodigy_bootstrap_config_unit PUBLIC -O2)
target_compile_options(prodigy_persistent_state_unit PUBLIC -O2)
target_compile_options(prodigy_async_persistence_unit PUBLIC -O2)
target_compile_options(prodigy_brain_async_authority_unit PUBLIC -O2)
target_compile_options(prodigy_brain_retirement_authority_ack_unit PUBLIC -O2)
target_compile_options(prodigy_runtime_environment_bgp_unit PUBLIC -O2)
target_compile_options(prodigy_runtime_persistence_unit PUBLIC -O2)
target_compile_options(prodigy_transport_tls_unit PUBLIC -O2)
target_compile_options(prodigy_transport_bulk_unit PUBLIC -O2)
target_compile_options(prodigy_artifact_io_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_artifact_responsiveness_unit PUBLIC -O2)
target_compile_options(prodigy_cluster_topology_unit PUBLIC -O2)
target_compile_options(prodigy_neuron_hub_unit PUBLIC -O2)
target_compile_options(prodigy_pairing_by_name_unit PUBLIC -O2)
target_compile_definitions(prodigy_pairing_by_name_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_options(prodigy_neuron_artifact_unit PUBLIC -O2)
target_compile_definitions(prodigy_neuron_artifact_unit PUBLIC PRODIGY_DEBUG=1)
target_compile_options(prodigy_ring_recvmsg_multishot_unit PUBLIC -O2)
target_compile_options(prodigy_machine_pinger_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_routable_prefix_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_balancer_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_maglev_async_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_ring_publication_unit PUBLIC -O2)
target_link_options(prodigy_switchboard_ring_publication_unit PRIVATE "-Wl,--wrap=bpf_map_create" "-Wl,--wrap=bpf_map_update_elem" "-Wl,--wrap=bpf_map_delete_elem" "-Wl,--wrap=bpf_map_get_next_key" "-Wl,--wrap=bpf_map_get_info_by_fd" "-Wl,--wrap=bpf_map_lookup_elem" "-Wl,--wrap=bpf_object__find_map_by_name" "-Wl,--wrap=bpf_map__fd")
target_compile_options(prodigy_container_storage_layout_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_overlay_route_unit PUBLIC -O2)
target_compile_options(prodigy_container_overlay_sync_unit PUBLIC -O2)
target_compile_options(prodigy_container_device_map_transaction_unit PUBLIC -O2)
target_compile_options(prodigy_brain_overlay_hosted_ingress_unit PUBLIC -O2)
target_compile_options(prodigy_switchboard_whitehole_unit PUBLIC -O2)
target_compile_options(prodigy_quic_cid_unit PUBLIC -O2)
target_compile_options(prodigy_cluster_bootstrap_concurrency_unit PUBLIC -O2)
target_compile_options(prodigy_brain_reachability_unit PUBLIC -O2)
target_compile_options(prodigy_brain_master_uuid_unit PUBLIC -O2)
target_compile_options(prodigy_brain_ipv6_topology_unit PUBLIC -O2)
target_compile_options(prodigy_private4_unit PUBLIC -O2)
target_compile_options(prodigy_aws_http_unit PUBLIC -O2)
target_compile_options(prodigy_azure_http_unit PUBLIC -O2)
target_compile_options(prodigy_vultr_http_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_provider_unit PUBLIC -O0 -fno-lto)
target_compile_options(prodigy_gcp_managed_template_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_provisioning_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_lifecycle_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_labels_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_cluster_destroy_unit PUBLIC -O2)
target_compile_options(prodigy_gcp_elastic_address_unit PUBLIC -O2)
target_compile_options(prodigy_brain_machine_lifecycle_unit PUBLIC -O2)
target_compile_options(prodigy_brain_elastic_address_operations_unit PUBLIC -O2)
target_compile_options(prodigy_command_capture_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_pricing_unit PUBLIC -O0 -fno-lto)
target_compile_options(${PRODIGY_PLAN_ADMISSION_TARGET} PRIVATE -O0 -fno-lto)
target_compile_options(prodigy_mothership_provider_capture_unit PRIVATE -O0 -fno-lto)
target_compile_options(prodigy_provider_rack_unit PUBLIC -O0 -fno-lto)
target_compile_options(prodigy_provider_elastic_address_unit PUBLIC -O0 -fno-lto)
target_compile_options(prodigy_machine_hardware_unit PUBLIC -O2)
target_compile_options(prodigy_machine_fragment_unit PUBLIC -O2)
target_compile_options(prodigy_persistent_state_unit PUBLIC -O0 -fno-lto)
target_compile_options(prodigy_test_cluster_boot_json PUBLIC -O2)
target_compile_options(prodigy_bundle_artifact_unit PUBLIC -O2)
target_compile_options(prodigy_remote_bootstrap_unit PUBLIC -O2)
target_compile_options(prodigy_local_secret_files_unit PUBLIC -O2)
target_compile_options(prodigy_private_state_unit PUBLIC -O2)
target_compile_options(prodigy_startup_inputs_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_host_runtime_unit PUBLIC -O2)
target_compile_options(prodigy_remote_bootstrap_smoke PUBLIC -O2)
target_compile_options(prodigy_mothership_cluster_registry_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_registry_store_format_unit PRIVATE -O2 -UNDEBUG)
target_compile_options(prodigy_mothership_daemon_unit PRIVATE -O2 -UNDEBUG)
target_compile_options(prodigy_mothership_cluster_report_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_restart_persistence_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_tidesdb_migration_unit PRIVATE -UNDEBUG)
target_compile_options(prodigy_mothership_cluster_reconcile_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_cluster_remove_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_cluster_create_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_physical_fault_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_stateful_registry_unit PUBLIC -O2 -UNDEBUG)
target_compile_options(prodigy_mothership_g6_registry_unit PRIVATE -O2 -UNDEBUG)
target_compile_options(prodigy_mothership_addmachines_progress_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_unix_connect_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_virtual_datacenter_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_neuron_checkpoint_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_provider_credential_registry_unit PUBLIC -O2)
target_compile_options(prodigy_mothership_provider_machine_destroy_unit PUBLIC -O2)
if (PRODIGY_ENABLE_FUZZ_TESTS)
   set(PRODIGY_FUZZ_SANITIZER fuzzer,address)
   if (DEFINED PRODIGY_BASICS_TIDESDB_PACKAGE_NAME AND PRODIGY_BASICS_TIDESDB_PACKAGE_NAME MATCHES "mimalloc_object")
      set(PRODIGY_FUZZ_SANITIZER fuzzer)
   endif()
   foreach(prodigy_fuzz_target IN ITEMS
      prodigy_pairing_parser_fuzz
      prodigy_mothership_topic_fuzz
      prodigy_brain_topic_fuzz
      prodigy_neuron_topic_fuzz
      prodigy_container_topic_fuzz
      prodigy_dns_wire_fuzz)
      target_compile_options(${prodigy_fuzz_target} PRIVATE -O1 -g -fno-omit-frame-pointer -fsanitize=${PRODIGY_FUZZ_SANITIZER})
      target_link_options(${prodigy_fuzz_target} PRIVATE -fsanitize=${PRODIGY_FUZZ_SANITIZER})
   endforeach()
endif()


target_link_options(prodigy_gcp_provider_unit PRIVATE -fno-lto)
target_link_options(prodigy_mothership_pricing_unit PRIVATE -fno-lto)
target_link_options(${PRODIGY_PLAN_ADMISSION_TARGET} PRIVATE -fno-lto)
target_link_options(prodigy_mothership_provider_capture_unit PRIVATE -fno-lto)
target_link_options(prodigy_provider_rack_unit PRIVATE -fno-lto)
target_link_options(prodigy_provider_elastic_address_unit PRIVATE -fno-lto)

# -g adds BTF information, which we need to access the maps
# The rollout manifest compares exact packet objects across independent builds.
# Keep checkout and build directory names out of their DWARF and BTF metadata.
set(PRODIGY_EBPF_COMPILE_FLAGS -g -O2 -target bpf -Werror
    "-ffile-prefix-map=${PRODIGY_ROOT}=." -fdebug-compilation-dir=.
    -I${PRODIGY_ROOT} ${PRODIGY_EBPF_INCLUDE_ARGS} -DPRODIGY_DEBUG=${PRODIGY_DEBUG_VALUE})
set(TCX_HANDOFF_FIXTURE "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures/tcx_handoff_fixture.ebpf.o")
add_custom_command(OUTPUT "${TCX_HANDOFF_FIXTURE}"
                   COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures"
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -c
                           ${CMAKE_CURRENT_SOURCE_DIR}/tests/tcx_handoff_fixture.ebpf.c -o "${TCX_HANDOFF_FIXTURE}"
                   DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/tcx_handoff_fixture.ebpf.c)
add_custom_target(tcx_handoff_fixture DEPENDS "${TCX_HANDOFF_FIXTURE}")
set(TCX_NEXT_FIXTURE "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures/tcx_handoff_fixture.next.ebpf.o")
add_custom_command(OUTPUT "${TCX_NEXT_FIXTURE}"
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DHANDOFF_NEXT=1 -c
                           ${CMAKE_CURRENT_SOURCE_DIR}/tests/tcx_handoff_fixture.ebpf.c -o "${TCX_NEXT_FIXTURE}"
                   DEPENDS "${TCX_HANDOFF_FIXTURE}" ${CMAKE_CURRENT_SOURCE_DIR}/tests/tcx_handoff_fixture.ebpf.c)
add_custom_target(tcx_next_fixture DEPENDS "${TCX_NEXT_FIXTURE}")
add_dependencies(prodigy_switchboard_host_tcx_retention_unit tcx_handoff_fixture)

set(RUNTIME_BPF_LAYOUT_FIXTURES)
foreach(LAYOUT_VARIANT 0 1 2 3)
   set(LAYOUT_FIXTURE "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures/runtime_bpf_layout_fixture.v${LAYOUT_VARIANT}.ebpf.o")
   add_custom_command(OUTPUT "${LAYOUT_FIXTURE}"
                      COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures"
                      COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DLAYOUT_VARIANT=${LAYOUT_VARIANT} -c
                              ${CMAKE_CURRENT_SOURCE_DIR}/tests/runtime_bpf_layout_fixture.ebpf.c -o "${LAYOUT_FIXTURE}"
                      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/runtime_bpf_layout_fixture.ebpf.c)
   list(APPEND RUNTIME_BPF_LAYOUT_FIXTURES "${LAYOUT_FIXTURE}")
endforeach()
add_custom_target(runtime_bpf_layout_fixtures DEPENDS ${RUNTIME_BPF_LAYOUT_FIXTURES})
add_dependencies(prodigy_runtime_bpf_map_layout_unit runtime_bpf_layout_fixtures)
add_dependencies(prodigy_runtime_bpf_delta_unit runtime_bpf_layout_fixtures)
# Reproduce a live change in the real ingress program and its debug maps.
math(EXPR NEXT_INGRESS_DEBUG "1 - ${PRODIGY_DEBUG_VALUE}")
set(NEXT_INGRESS "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures/container.ingress.router.ebpf.o")
add_custom_command(OUTPUT "${NEXT_INGRESS}"
                   COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures"
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS}
                           -UPRODIGY_DEBUG -DPRODIGY_DEBUG=${NEXT_INGRESS_DEBUG}
                           -MMD -MF "${NEXT_INGRESS}.d" -c ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c -o "${NEXT_INGRESS}"
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c
                   DEPFILE "${NEXT_INGRESS}.d")
add_custom_target(runtime_bpf_next_ingress DEPENDS "${NEXT_INGRESS}")
add_dependencies(prodigy_runtime_bpf_attach_unit tcx_next_fixture runtime_bpf_layout_fixtures runtime_bpf_next_ingress
   balancer_router host_ingress_router host_egress_router host_ingress_router_dev
   container_ingress_router container_ingress_declared_router container_egress_router container_egress_declared_router)
if(PROJECT_ENABLE_TESTS)
   add_test(NAME prodigy_runtime_bpf_map_layout_unit COMMAND prodigy_runtime_bpf_map_layout_unit ${RUNTIME_BPF_LAYOUT_FIXTURES})
   add_test(NAME prodigy_runtime_bpf_delta_unit COMMAND prodigy_runtime_bpf_delta_unit ${RUNTIME_BPF_LAYOUT_FIXTURES})
endif()


# Build the switchboard balancer object used by the neuron-owned switchboard runtime.
add_custom_command(OUTPUT balancer.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF balancer.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/balancer.ebpf.c -o balancer.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/balancer.ebpf.c
                   DEPFILE balancer.ebpf.o.d)

add_custom_target(balancer_router ALL DEPENDS balancer.ebpf.o)

# Build the host ingress router object required by the isolated netns harness.
add_custom_command(OUTPUT host.ingress.router.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF host.ingress.router.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c -o host.ingress.router.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c
                   DEPFILE host.ingress.router.ebpf.o.d)

add_custom_target(host_ingress_router ALL DEPENDS host.ingress.router.ebpf.o)

# Chains a sibling's hosted-ingress encapsulation, the owner's decapsulation and
# the owner's portal relay in one program run, so the skb keeps the kernel
# encapsulation state a single BPF_PROG_TEST_RUN of host_ingress cannot have.
add_custom_command(OUTPUT test-fixtures/overlay_relay_reencap_fixture.ebpf.o
                   COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/test-fixtures"
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF test-fixtures/overlay_relay_reencap_fixture.ebpf.o.d -c ${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_relay_reencap_fixture.ebpf.c -o test-fixtures/overlay_relay_reencap_fixture.ebpf.o
                   DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_relay_reencap_fixture.ebpf.c
                   DEPFILE test-fixtures/overlay_relay_reencap_fixture.ebpf.o.d)
add_custom_target(overlay_relay_reencap_fixture DEPENDS test-fixtures/overlay_relay_reencap_fixture.ebpf.o)

add_custom_command(OUTPUT host.ingress.router.dev.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DSWITCHBOARD_DEV_FAKE_IPV4_ROUTE=1 -MMD -MF host.ingress.router.dev.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c -o host.ingress.router.dev.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c
                   DEPFILE host.ingress.router.dev.ebpf.o.d)

add_custom_target(host_ingress_router_dev DEPENDS host.ingress.router.dev.ebpf.o)

add_custom_command(OUTPUT host.egress.router.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF host.egress.router.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/host.egress.router.ebpf.c -o host.egress.router.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/host.egress.router.ebpf.c
                   DEPFILE host.egress.router.ebpf.o.d)

add_custom_target(host_egress_router ALL DEPENDS host.egress.router.ebpf.o)

add_custom_command(OUTPUT container.ingress.router.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF container.ingress.router.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c -o container.ingress.router.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c
                   DEPFILE container.ingress.router.ebpf.o.d)

# A relative dependency can match the earlier test-fixtures/ output by
# suffix, leaving Ninja without a rule for the object shipped in the bundle.
set(CONTAINER_INGRESS_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/container.ingress.router.ebpf.o")
add_custom_target(container_ingress_router ALL DEPENDS "${CONTAINER_INGRESS_OBJECT}")

if(PROJECT_ENABLE_TESTS)
   # Exercise both same-named outputs without loading either program.
   add_test(NAME prodigy_ingress_build_unit
            COMMAND "${CMAKE_COMMAND}" --build "${CMAKE_BINARY_DIR}" --target container_ingress_router runtime_bpf_next_ingress)
   set_tests_properties(prodigy_ingress_build_unit PROPERTIES RUN_SERIAL TRUE)
endif()

add_custom_command(OUTPUT container.ingress.router.wormhole-full.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DWORMHOLE_FLOW_MAX_ENTRIES=1 -DWORMHOLE_PENDING_FLOW_MAX_ENTRIES=8 -MMD -MF container.ingress.router.wormhole-full.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c -o container.ingress.router.wormhole-full.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c
                   DEPFILE container.ingress.router.wormhole-full.ebpf.o.d)

add_custom_target(container_ingress_wormhole_full_router DEPENDS container.ingress.router.wormhole-full.ebpf.o)

add_custom_command(OUTPUT container.ingress.router.declared.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DPRODIGY_DECLARED_NETWORK_MAPS=1 -MMD -MF container.ingress.router.declared.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c -o container.ingress.router.declared.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.ingress.router.ebpf.c
                   DEPFILE container.ingress.router.declared.ebpf.o.d)

add_custom_target(container_ingress_declared_router ALL DEPENDS container.ingress.router.declared.ebpf.o)

add_custom_command(OUTPUT container.egress.router.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF container.egress.router.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c -o container.egress.router.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c
                   DEPFILE container.egress.router.ebpf.o.d)

add_custom_target(container_egress_router ALL DEPENDS container.egress.router.ebpf.o)

add_custom_command(OUTPUT container.egress.router.declared.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -DPRODIGY_DECLARED_NETWORK_MAPS=1 -MMD -MF container.egress.router.declared.ebpf.o.d -c ${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c -o container.egress.router.declared.ebpf.o
                   DEPENDS ${PRODIGY_ROOT}/switchboard/kernel/container.egress.router.ebpf.c
                   DEPFILE container.egress.router.declared.ebpf.o.d)

add_custom_target(container_egress_declared_router ALL DEPENDS container.egress.router.declared.ebpf.o)

add_dependencies(prodigy_container_overlay_sync_unit
   container_egress_router
   container_ingress_router
   host_ingress_router)

# The overlay route unit exercises the userspace route-key contract; compile
# the matching egress BPF lookup whenever that focused target is built.
add_dependencies(prodigy_switchboard_overlay_route_unit host_egress_router)

add_dependencies(prodigy_switchboard_whitehole_unit
   balancer_router
   overlay_relay_reencap_fixture
   container_egress_router
   container_ingress_router
   container_ingress_wormhole_full_router
   host_ingress_router
   host_ingress_router_dev
   host_egress_router)

add_dependencies(prodigy_mothership_artifact_responsiveness_unit host_ingress_router host_egress_router)

# Build the boundary fake-ipv4 NAT object used by netns ingress/egress testing.
add_custom_command(OUTPUT fake_ipv4_boundary_nat.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF fake_ipv4_boundary_nat.ebpf.o.d -c ${CMAKE_CURRENT_SOURCE_DIR}/fake_ipv4_boundary_nat.ebpf.c -o fake_ipv4_boundary_nat.ebpf.o
                   DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/fake_ipv4_boundary_nat.ebpf.c
                   DEPFILE fake_ipv4_boundary_nat.ebpf.o.d)

add_custom_target(fake_ipv4_boundary_nat ALL DEPENDS fake_ipv4_boundary_nat.ebpf.o)

add_custom_command(OUTPUT vdc_peer_pass.ebpf.o
                   COMMAND "${PRODIGY_CLANG_EXECUTABLE}" ${PRODIGY_EBPF_COMPILE_FLAGS} -MMD -MF vdc_peer_pass.ebpf.o.d -c ${CMAKE_CURRENT_SOURCE_DIR}/vdc_peer_pass.ebpf.c -o vdc_peer_pass.ebpf.o
                   DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/vdc_peer_pass.ebpf.c
                   DEPFILE vdc_peer_pass.ebpf.o.d)
add_custom_target(vdc_peer_pass DEPENDS vdc_peer_pass.ebpf.o)
add_dependencies(mothership vdc_peer_pass)

add_dependencies(prodigy
   balancer_router
   host_ingress_router
   host_egress_router
   container_ingress_router
   container_ingress_declared_router
   container_egress_router
   container_egress_declared_router
   fake_ipv4_boundary_nat)

# Prepare native ELF inputs only; Discombobulator remains the app artifact owner.
add_custom_command(
   OUTPUT "${PRODIGY_DNS_RESOLVER_CONTEXT_STAMP}"
   COMMAND "${Python3_EXECUTABLE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_native_elf_context.py"
           --binary "$<TARGET_FILE:prodigy_dns_resolver>"
           --output "${PRODIGY_DNS_RESOLVER_CONTEXT_DIR}"
           --architecture "${PRODIGY_RESOLVED_TARGET_ARCH}"
           --destination /app/prodigy-dns-resolver
   DEPENDS prodigy_dns_resolver
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_native_elf_context.py"
   COMMENT "Preparing the native DNS resolver runtime closure"
   VERBATIM
)

add_custom_command(
   OUTPUT "${PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT}"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           build
           --file "${PRODIGY_DNS_RESOLVER_DISCOMBOBUFILE}"
           --context "resolver=${PRODIGY_DNS_RESOLVER_CONTEXT_DIR}"
           --output "${PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT}"
           --kind app
   DEPENDS "${PRODIGY_DNS_RESOLVER_CONTEXT_STAMP}"
           "${PRODIGY_ROOT}/prodigy/dns/DiscombobuFile.in"
           "${PRODIGY_DNS_RESOLVER_DISCOMBOBUFILE}"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Building Prodigy DNS resolver app container"
   WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
   VERBATIM
)
add_custom_target(prodigy_dns_resolver_container DEPENDS "${PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT}")

# The context target is intentionally separate from app packaging.  It is safe
# to run on the native Linux x86 target build host: it only copies the
# already-linked probe and its runtime closure.  The resulting context can then
# be moved into the verified Linux artifact-builder boundary before
# Discombobulator creates the app blob on any host architecture.
add_custom_command(
   OUTPUT "${PRODIGY_G6_BYO_PROBE_CONTEXT_STAMP}"
   COMMAND "${Python3_EXECUTABLE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_g6_byo_probe_context.py"
           --binary "$<TARGET_FILE:prodigy_g6_byo_probe_container>"
           --output "${PRODIGY_G6_BYO_PROBE_CONTEXT_DIR}"
           --architecture "${PRODIGY_RESOLVED_TARGET_ARCH}"
           --challenge "${PRODIGY_G6_BYO_CHALLENGE}"
           --commit "${PRODIGY_G6_BYO_CANDIDATE_COMMIT}"
           --row "${PRODIGY_G6_BYO_ROLLOUT_ROW}"
   DEPENDS prodigy_g6_byo_probe_container
           "${PRODIGY_G6_BYO_PROBE_BINDING_FILE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_g6_byo_probe_context.py"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_native_elf_context.py"
   COMMENT "Preparing the rollout-bound G6 BYO probe app context"
   VERBATIM
)
add_custom_target(prodigy_g6_byo_probe_context DEPENDS "${PRODIGY_G6_BYO_PROBE_CONTEXT_STAMP}")

add_custom_command(
   OUTPUT "${PRODIGY_G6_BYO_PROBE_CONTAINER_ARTIFACT}"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           build
           --file "${PRODIGY_G6_BYO_PROBE_DISCOMBOBUFILE}"
           --context "rootfs=${PRODIGY_G6_BYO_PROBE_CONTEXT_DIR}"
           --output "${PRODIGY_G6_BYO_PROBE_CONTAINER_ARTIFACT}"
           --kind app
   DEPENDS prodigy_g6_byo_probe_context
           "${PRODIGY_G6_BYO_PROBE_CONTEXT_STAMP}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_byo_probe.DiscombobuFile.in"
           "${PRODIGY_G6_BYO_PROBE_DISCOMBOBUFILE}"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Building the rollout-bound G6 BYO probe app container"
   VERBATIM
)
add_custom_target(prodigy_g6_byo_probe_container_artifact DEPENDS "${PRODIGY_G6_BYO_PROBE_CONTAINER_ARTIFACT}")

add_custom_command(
   OUTPUT "${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}"
   COMMAND "${CMAKE_COMMAND}"
           "-DPRODIGY_TEST_APP_RUNTIME_BASE=${PRODIGY_TEST_APP_RUNTIME_BASE}"
           "-DPRODIGY_RESOLVED_TARGET_ARCH=${PRODIGY_RESOLVED_TARGET_ARCH}"
           -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           remote add dockerhub docker.io
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           build
           --file "${PRODIGY_PINGPONG_DISCOMBOBUFILE}"
           --context "probe=$<TARGET_FILE_DIR:prodigy_pingpong_container>"
           --context "ebpf=${CMAKE_BINARY_DIR}"
           --output "${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}"
           --kind app
   DEPENDS prodigy_pingpong_container
           container_egress_router
           container_ingress_router
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
           "${PRODIGY_PINGPONG_DISCOMBOBUFILE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Building Prodigy ping-pong app container"
   WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
   VERBATIM
)
add_custom_target(prodigy_pingpong_container_artifact ALL DEPENDS "${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}")

add_custom_command(
   OUTPUT "${PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT}"
   COMMAND "${CMAKE_COMMAND}"
           "-DPRODIGY_TEST_APP_RUNTIME_BASE=${PRODIGY_TEST_APP_RUNTIME_BASE}"
           "-DPRODIGY_RESOLVED_TARGET_ARCH=${PRODIGY_RESOLVED_TARGET_ARCH}"
           -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           remote add dockerhub docker.io
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           build
           --file "${PRODIGY_PINGPONG_ISOLATION_DISCOMBOBUFILE}"
           --context "probe=$<TARGET_FILE_DIR:prodigy_pingpong_container_isolation>"
           --context "ebpf=${CMAKE_BINARY_DIR}"
           --output "${PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT}"
           --kind app
   DEPENDS prodigy_pingpong_container_isolation
           container_egress_router
           container_ingress_router
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
           "${PRODIGY_PINGPONG_ISOLATION_DISCOMBOBUFILE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Building Prodigy runtime-isolation ping-pong app container"
   WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
   VERBATIM
)
add_custom_target(prodigy_pingpong_isolation_container_artifact ALL DEPENDS "${PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT}")

add_custom_command(
   OUTPUT "${PRODIGY_PINGPONG_UNREADY_CONTAINER_ARTIFACT}"
   COMMAND "${CMAKE_COMMAND}"
           "-DPRODIGY_TEST_APP_RUNTIME_BASE=${PRODIGY_TEST_APP_RUNTIME_BASE}"
           "-DPRODIGY_RESOLVED_TARGET_ARCH=${PRODIGY_RESOLVED_TARGET_ARCH}"
           -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           remote add dockerhub docker.io
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           build
           --file "${PRODIGY_PINGPONG_UNREADY_DISCOMBOBUFILE}"
           --context "probe=$<TARGET_FILE_DIR:prodigy_pingpong_container_unready>"
           --context "ebpf=${CMAKE_BINARY_DIR}"
           --output "${PRODIGY_PINGPONG_UNREADY_CONTAINER_ARTIFACT}"
           --kind app
   DEPENDS prodigy_pingpong_container_unready
           container_egress_router
           container_ingress_router
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/pingpong.DiscombobuFile.in"
           "${PRODIGY_PINGPONG_UNREADY_DISCOMBOBUFILE}"
           "${CMAKE_CURRENT_SOURCE_DIR}/tests/require_test_app_runtime_base.cmake"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Building Prodigy deliberately-unready ping-pong app container"
   WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
   VERBATIM
)
add_custom_target(prodigy_pingpong_unready_container_artifact ALL DEPENDS "${PRODIGY_PINGPONG_UNREADY_CONTAINER_ARTIFACT}")

add_custom_command(
   OUTPUT "${PRODIGY_UPGRADE_COMPATIBILITY_CONTRACT}"
   COMMAND "${CMAKE_COMMAND}"
           -DPRODIGY_BINARY=$<TARGET_FILE:prodigy>
           -DMOTHERSHIP_BINARY=$<TARGET_FILE:mothership>
           -DARCHITECTURE=${PRODIGY_RESOLVED_TARGET_ARCH}
           -DOUTPUT=${PRODIGY_UPGRADE_COMPATIBILITY_CONTRACT}
           ${PRODIGY_UPGRADE_COMPATIBILITY_POLICY_ARGS}
           -P "${CMAKE_CURRENT_SOURCE_DIR}/write_upgrade_compatibility_contract.cmake"
   DEPENDS prodigy
           mothership
           "${CMAKE_CURRENT_SOURCE_DIR}/write_upgrade_compatibility_contract.cmake"
           "${CMAKE_CURRENT_SOURCE_DIR}/../container.retirement.version.h"
           ${PRODIGY_UPGRADE_COMPATIBILITY_POLICY_DEPENDS}
   COMMENT "Generating release upgrade compatibility contract"
   VERBATIM
)

set(PRODIGY_BUNDLE_EBPF_DIRECTORY "${CMAKE_BINARY_DIR}" CACHE PATH "Directory of the eBPF objects for the flat release bundle")
if (NOT PRODIGY_BUNDLE_EBPF_DIRECTORY STREQUAL CMAKE_BINARY_DIR)
   file(GLOB _prodigy_retained_bundle_ebpf CONFIGURE_DEPENDS "${PRODIGY_BUNDLE_EBPF_DIRECTORY}/*.ebpf.o")
   if (NOT _prodigy_retained_bundle_ebpf)
      message(FATAL_ERROR "No eBPF objects in ${PRODIGY_BUNDLE_EBPF_DIRECTORY}")
   endif()
endif()

add_custom_command(
   OUTPUT "${PRODIGY_BUNDLE_OUTPUT}"
   COMMAND "${CMAKE_COMMAND}" -E env
           CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
           cargo run --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --
           bundle flat
           --binary "$<TARGET_FILE:prodigy>"
           --build-dir "${PRODIGY_BUNDLE_EBPF_DIRECTORY}"
           --output "${PRODIGY_BUNDLE_OUTPUT}"
           ${PRODIGY_BUNDLE_LIBRARY_SEARCH_ARGS}
           --tool-binary "${PRODIGY_BUNDLED_FIO_BIN}"
           --tool-binary "${PRODIGY_BUNDLED_IPERF3_BIN}"
           --tool-binary "${PRODIGY_BUNDLED_SYSBENCH_BIN}"
           --tool-binary "${PRODIGY_BUNDLED_LAT_MEM_RD_BIN}"
           --tool-binary "${PRODIGY_BUNDLED_BW_MEM_BIN}"
           --tool-binary "${PRODIGY_BUNDLED_SPEEDTEST_BIN}"
           --tool-binary "$<TARGET_FILE:mothership>"
           --tool-binary "$<TARGET_FILE:prodigy_tidesdb9_export>"
           --tool-binary "$<TARGET_FILE:prodigy_tidesdb10_import>"
           --tool-binary "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}"
           --tool-binary "${PRODIGY_ROOT}/prodigy/acme/acme-present-dns-01"
           --tool-binary "${PRODIGY_ROOT}/prodigy/acme/acme-cleanup-dns-01"
           --tool-binary "${PRODIGY_ROOT}/prodigy/acme/acme-import-lineage"
           --container-artifact "${PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT}"
           --container-plan "${PRODIGY_DNS_RESOLVER_DEPLOYMENT_PLAN}"
           --container-plan "${PRODIGY_UPGRADE_COMPATIBILITY_CONTRACT}"
   DEPENDS prodigy
           mothership
           prodigy_tidesdb9_export
           prodigy_tidesdb10_import
           balancer.ebpf.o
           host.ingress.router.ebpf.o
           host.ingress.router.dev.ebpf.o
           host.egress.router.ebpf.o
           "${CONTAINER_INGRESS_OBJECT}"
           container.ingress.router.declared.ebpf.o
           container.egress.router.ebpf.o
           container.egress.router.declared.ebpf.o
           fake_ipv4_boundary_nat.ebpf.o
           ${_prodigy_retained_bundle_ebpf}
           "${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_SOURCE}"
           "${DISCOMBOBULATOR_MANIFEST}"
           "${DISCOMBOBULATOR_CARGO_LOCK}"
           "${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}"
           "${PRODIGY_DNS_RESOLVER_CONTAINER_ARTIFACT}"
           "${PRODIGY_DNS_RESOLVER_DEPLOYMENT_PLAN}"
           "${PRODIGY_UPGRADE_COMPATIBILITY_CONTRACT}"
           "${PRODIGY_ROOT}/prodigy/dns/prodigy-dns-resolver.deployment.plan.v1.json.in"
           ${PRODIGY_ACME_HOOK_SCRIPTS}
           ${DISCOMBOBULATOR_SOURCE_FILES}
   COMMENT "Packaging ${PRODIGY_BUNDLE_OUTPUT}"
   COMMAND_EXPAND_LISTS
   VERBATIM
)

add_custom_target(prodigy_bundle DEPENDS "${PRODIGY_BUNDLE_OUTPUT}")

add_custom_command(
   OUTPUT "${PRODIGY_BUNDLE_SHA256_OUTPUT}"
   COMMAND "${CMAKE_COMMAND}"
           -DINPUT_BUNDLE=${PRODIGY_BUNDLE_OUTPUT}
           -DOUTPUT_SHA256=${PRODIGY_BUNDLE_SHA256_OUTPUT}
           -P "${CMAKE_CURRENT_SOURCE_DIR}/write_prodigy_bundle_sha256_file.cmake"
   DEPENDS "${PRODIGY_BUNDLE_OUTPUT}" "${CMAKE_CURRENT_SOURCE_DIR}/write_prodigy_bundle_sha256_file.cmake"
   COMMENT "Generating ${PRODIGY_BUNDLE_SHA256_OUTPUT}"
   VERBATIM
)

add_custom_target(prodigy_bundle_sha256 DEPENDS "${PRODIGY_BUNDLE_SHA256_OUTPUT}")
add_dependencies(prodigy_bundle prodigy_bundle_sha256)
add_dependencies(prodigy_bundle_artifact_unit prodigy_bundle prodigy_bundle_sha256)
add_dependencies(prodigy_pingpong_container_artifact prodigy_bundle)
add_dependencies(prodigy_pingpong_isolation_container_artifact prodigy_bundle)
add_dependencies(prodigy_pingpong_unready_container_artifact prodigy_bundle)
foreach(_prodigy_artifact_test IN ITEMS
   prodigy_artifact_io_unit
   prodigy_mothership_artifact_responsiveness_unit
   prodigy_neuron_artifact_unit)
   add_dependencies(${_prodigy_artifact_test} prodigy_pingpong_container_artifact)
endforeach()
add_dependencies(prodigy_mothership_cluster_report_unit mothership prodigy_bundle prodigy_bundle_sha256)
add_dependencies(prodigy_mothership_restart_persistence_unit mothership prodigy_bundle prodigy_bundle_sha256)
# PRODIGY_TEST_UPGRADE_BUNDLE is read at runtime with its sidecar digest; a
# stale pair makes the upgrade admission tests check the wrong release.
add_dependencies(prodigy_brain_replication_credentials_unit prodigy_bundle prodigy_bundle_sha256)
add_dependencies(prodigy_remote_bootstrap_smoke prodigy_bundle)

# The public evaluation ships real Discombobulator-built workloads.
add_subdirectory("${PRODIGY_ROOT}/examples/hello-prodigy" "${CMAKE_BINARY_DIR}/examples/hello-prodigy")





find_program(RUSTC_EXECUTABLE rustc)
if (RUSTC_EXECUTABLE)
   set(PRODIGY_CI_RS "${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_ci.rs")
   set(PRODIGY_CI_BIN "${CMAKE_BINARY_DIR}/prodigy_ci")
   set(PRODIGY_CI_STAMP "${CMAKE_BINARY_DIR}/prodigy_ci.rust.stamp")

   add_custom_command(
      OUTPUT "${PRODIGY_CI_STAMP}"
      COMMAND "${RUSTC_EXECUTABLE}" --edition=2021 -C opt-level=2 "${PRODIGY_CI_RS}" -o "${PRODIGY_CI_BIN}"
      COMMAND "${CMAKE_COMMAND}" -E touch "${PRODIGY_CI_STAMP}"
      DEPENDS "${PRODIGY_CI_RS}"
      BYPRODUCTS "${PRODIGY_CI_BIN}"
      COMMENT "Building Rust Prodigy CI runner"
      VERBATIM
   )




   add_custom_target(prodigy_ci_runner ALL DEPENDS "${PRODIGY_CI_STAMP}")
else()
endif()

if (PROJECT_ENABLE_TESTS)
   # Runtime harness tests (the _prodigy_runtime_harness_test_candidates list
   # below) run through this launcher: it gives each one a cgroup of its own,
   # below the delegated cgroup the PID-namespace wrapper provides, with the
   # cpuset controller the virtual-datacenter provider needs. See
   # prodigy_dev_delegated_scope.sh.
   # Inside that scope, prodigy_dev_test_deadline.sh holds the test to an
   # internal deadline below its CTest TIMEOUT, so its traps can still ask
   # Mothership to remove its cluster (see _prodigy_privileged_harness_tests).
   set(_prodigy_test_deadline_runner bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_deadline.sh)
   set(_prodigy_harness_launcher bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_delegated_scope.sh ${_prodigy_test_deadline_runner})
   include(CTest)

   add_test(
      NAME prodigy_upgrade_compatibility_contract_producer_unit
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/upgrade_compatibility_contract_producer_unit.cmake
   )

   add_test(
      NAME prodigy_tidesdb_9_to_10_migration
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_tidesdb_9_to_10_migration.py
              --fixture $<TARGET_FILE:prodigy_tidesdb9_fixture>
              --exporter $<TARGET_FILE:prodigy_tidesdb9_export>
              --importer $<TARGET_FILE:prodigy_tidesdb10_import>
   )

   add_test(
      NAME prodigy_tidesdb10_compact
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_tidesdb10_compact.py
              --fixture $<TARGET_FILE:prodigy_tidesdb9_fixture>
              --exporter $<TARGET_FILE:prodigy_tidesdb9_export>
              --importer $<TARGET_FILE:prodigy_tidesdb10_import>
   )

   add_test(
      NAME prodigy_tidesdb9_lock_compat_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_tidesdb9_lock_compat_unit
   )

   add_test(
      NAME prodigy_mothership_json_argument_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_json_argument_unit.sh ${CMAKE_BINARY_DIR}/mothership
   )
   set_tests_properties(prodigy_mothership_json_argument_unit PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_dev_kvm_boundary_unit
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_kvm_boundary_unit.py
   )
   set_tests_properties(prodigy_dev_kvm_boundary_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_dev_native_elf_context_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prepare_native_elf_context_unit.py
   )

   add_test(
      NAME prodigy_dev_scratch_runtime_closure_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/stage_scratch_runtime_closure_unit.py
   )
   set_tests_properties(prodigy_dev_scratch_runtime_closure_unit PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_dev_plan_credential_declaration_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_plan_credential_declaration_unit.py
   )
   set_tests_properties(prodigy_dev_plan_credential_declaration_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_g6_physical_observe_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_physical_observe_unit.py
   )
   set_tests_properties(prodigy_g6_physical_observe_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_g6_physical_probe_container_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_physical_probe_container_unit.py
              $<TARGET_FILE:prodigy_g6_physical_probe_container>
   )
   set_tests_properties(prodigy_g6_physical_probe_container_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_mothership_local_vm_boundary_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_local_vm_boundary_contract.py
   )
   set_tests_properties(prodigy_mothership_local_vm_boundary_contract PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_source_regression_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_source_regression_contract.py
   )
   set_tests_properties(prodigy_source_regression_contract PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_sdk_topic_table_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_sdk_topic_table_contract.py
   )
   set_tests_properties(prodigy_sdk_topic_table_contract PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_wire_single_version_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_wire_single_version_contract.py
   )
   set_tests_properties(prodigy_wire_single_version_contract PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_application_neutrality_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_application_neutrality_contract.py
   )
   set_tests_properties(prodigy_application_neutrality_contract PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_stateful_member_identity_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_stateful_member_identity_contract.py
   )
   set_tests_properties(prodigy_stateful_member_identity_contract PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_dev_serial_upgrade_runtime_qualification_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_serial_upgrade_runtime_qualification_unit.sh
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_serial_upgrade_runtime_qualification.sh
   )
   set_tests_properties(prodigy_dev_serial_upgrade_runtime_qualification_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_dev_public_endpoint_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_public_endpoint_unit.sh
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )
   set_tests_properties(prodigy_dev_public_endpoint_unit PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_placement_runtime_qualification_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_placement_runtime_qualification_unit.sh
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_placement_runtime_qualification.sh
   )
   set_tests_properties(prodigy_dev_placement_runtime_qualification_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_dev_hostns_fail_closed
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_hostns_fail_closed.sh ${CMAKE_BINARY_DIR}/prodigy
   )

   add_test(
      NAME prodigy_dev_single_ns_safety
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_single_ns_safety.sh ${CMAKE_BINARY_DIR}/prodigy
   )

   add_test(
      NAME prodigy_dev_bpffs_mount_unit
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_bpffs_mount_unit.sh ${CMAKE_BINARY_DIR}/prodigy
   )

   add_test(
      NAME prodigy_dev_overlay_link_mtu_unit
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_overlay_link_mtu_unit.sh ${CMAKE_BINARY_DIR}/prodigy
   )

   add_test(
      NAME prodigy_dev_host_tcp_unit
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_host_tcp_unit.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_ready_container
   )

   add_test(
      NAME prodigy_dev_container_netkit_mtu_unit
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_container_netkit_mtu_unit.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_ready_container
   )

   add_test(
      NAME prodigy_dev_accepted_fixed_file_sender_unit
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_accepted_fixed_file_sender_unit.sh ${CMAKE_BINARY_DIR}/prodigy_transport_tls_unit
   )

   add_test(
      NAME prodigy_dev_accepted_fixed_file_sender_host_isolation_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_accepted_fixed_file_sender_host_isolation_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_accepted_fixed_file_sender_unit.sh ${CMAKE_BINARY_DIR}/prodigy_transport_tls_unit
   )

   add_test(
      NAME prodigy_dev_acme_staging_smoke
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_acme_staging_smoke.sh ${CMAKE_BINARY_DIR}/mothership ${PRODIGY_ROOT} ${PRODIGY_CERTBOT_WHEELHOUSE_OUTPUT}
   )

   add_test(
      NAME prodigy_dev_single_ns_mothership_boot
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_single_ns_mothership_boot.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership
   )

   set_tests_properties(prodigy_dev_bpffs_mount_unit PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_dev_overlay_link_mtu_unit PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_dev_host_tcp_unit PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_dev_container_netkit_mtu_unit PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_dev_accepted_fixed_file_sender_unit PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_dev_accepted_fixed_file_sender_host_isolation_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
   set_tests_properties(prodigy_dev_acme_staging_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 1800)

   add_test(
      NAME prodigy_dev_test_cluster_membership_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster_membership_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership
   )

   add_test(
      NAME prodigy_dev_three_ns_boot
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_three_ns_boot.sh ${CMAKE_BINARY_DIR}/prodigy
   )

   add_test(
      NAME prodigy_dev_master_failure_matrix_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_master_failure_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership --mode=smoke
   )

   add_test(
      NAME prodigy_dev_master_failure_matrix_full
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_master_failure_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership --mode=full
   )
   set_tests_properties(prodigy_dev_master_failure_matrix_full PROPERTIES TIMEOUT 3600)

   add_test(
      NAME prodigy_dev_test_cluster_create_failure_cleanup
      COMMAND ${_prodigy_test_deadline_runner} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster_create_failure_cleanup.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership
   )
   set_tests_properties(prodigy_dev_test_cluster_create_failure_cleanup PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 900 RUN_SERIAL TRUE)

   add_test(
      NAME prodigy_dev_pingpong_deploy_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_pingpong_deploy_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}
   )

   add_test(
      NAME prodigy_dev_cancel_deployment_integration
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_cancel_deployment_integration.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT} ${PRODIGY_PINGPONG_UNREADY_CONTAINER_ARTIFACT}
   )
   set_tests_properties(prodigy_dev_cancel_deployment_integration PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 1800 RUN_SERIAL TRUE)

   add_test(
      NAME prodigy_dev_runtime_isolation_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_pingpong_deploy_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${PRODIGY_PINGPONG_ISOLATION_CONTAINER_ARTIFACT} runtime-isolation
   )

   add_test(
      NAME prodigy_dev_sdk_mesh_e2e_matrix_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_sdk_mesh_e2e_matrix.sh
              ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership
              "--depos-root=${PRODIGY_DEPOS_ROOT}"
              --languages=rust,python,typescript,cpp
   )
   set_tests_properties(prodigy_dev_sdk_mesh_e2e_matrix_smoke PROPERTIES SKIP_RETURN_CODE 77)





   add_test(
      NAME prodigy_dev_whitehole_fake_ipv4_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_whitehole_fake_ipv4_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_whitehole_probe_container
   )
   set_tests_properties(prodigy_dev_whitehole_fake_ipv4_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_whitehole_host_ipv4_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_whitehole_host_ipv4_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_whitehole_probe_container
   )
   set_tests_properties(prodigy_dev_whitehole_host_ipv4_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_whitehole_host_ipv4_tcp_smoke
      COMMAND ${_prodigy_harness_launcher} ${CMAKE_COMMAND} -E env PRODIGY_DEV_WHITEHOLE_TRANSPORT=tcp bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_whitehole_host_ipv4_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_whitehole_probe_container
   )
   set_tests_properties(prodigy_dev_whitehole_host_ipv4_tcp_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_autoscale_metrics_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_autoscale_metrics_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container
   )

   add_test(
      NAME prodigy_dev_storage_multidrive_resize_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_storage_multidrive_resize_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container
   )

   add_test(
      NAME prodigy_dev_autoscale_ingress_composite_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_autoscale_ingress_composite_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container
   )

   add_test(
      NAME prodigy_dev_autoscale_schema_contract
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_autoscale_schema_contract.sh ${CMAKE_BINARY_DIR}/mothership
   )

   add_test(
      NAME prodigy_dev_application_report_hold_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_application_report_hold_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )
   add_test(
      NAME prodigy_dev_mothership_lock_retry_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_mothership_lock_retry_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )
   add_test(
      NAME prodigy_dev_probe_other_fault_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_probe_other_fault_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )
   add_test(
      NAME prodigy_dev_scaler_report_parser_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_scaler_report_parser_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )

   add_test(
      NAME prodigy_dev_autoscale_runtime_matrix
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_autoscale_runtime_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container
   )

   add_test(
      NAME prodigy_dev_container_migration_matrix
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_container_migration_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container
   )

add_test(
   NAME prodigy_dev_stateful_topology_upgrade_matrix
   COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_stateful_topology_upgrade_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_noport
)
set_tests_properties(prodigy_dev_stateful_topology_upgrade_matrix PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 1600)

   add_test(
      NAME prodigy_dev_os_update_reimage_matrix
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_os_update_reimage_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership
   )
   set_tests_properties(prodigy_dev_os_update_reimage_matrix PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 1200)

   add_test(
      NAME prodigy_dev_quic_wormhole_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_quic_wormhole_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_quic_wormhole_probe_container
   )
   set_tests_properties(prodigy_dev_quic_wormhole_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_matrix_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_matrix_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container
   )
   set_tests_properties(prodigy_dev_wormhole_matrix_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container
   )
   set_tests_properties(prodigy_dev_wormhole_handover_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_tcp_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container tcp
   )
   set_tests_properties(prodigy_dev_wormhole_handover_tcp_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_kill_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container kill
   )
   set_tests_properties(prodigy_dev_wormhole_handover_kill_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_tcpkill_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container tcpkill
   )
   set_tests_properties(prodigy_dev_wormhole_handover_tcpkill_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_widereplace_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container widereplace
   )
   set_tests_properties(prodigy_dev_wormhole_handover_widereplace_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_wormhole_handover_scale_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_wormhole_handover_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_wormhole_matrix_probe_container scale
   )
   set_tests_properties(prodigy_dev_wormhole_handover_scale_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_g6_byo_probe_container_unit
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_g6_byo_probe_container_unit.py ${CMAKE_BINARY_DIR}/prodigy_g6_byo_probe_container
   )
   set_tests_properties(prodigy_g6_byo_probe_container_unit PROPERTIES TIMEOUT 10)

   add_test(
      NAME prodigy_dev_resumption_readiness_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_resumption_readiness_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_resumption_readiness_probe_container
   )
   set_tests_properties(prodigy_dev_resumption_readiness_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_task_container_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_task_container_smoke.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_task_probe_container
   )
   set_tests_properties(prodigy_dev_task_container_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 600)

   add_test(
      NAME prodigy_dev_deployments_matrix_smoke
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_deployments_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_alt ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_noport ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_crash --mode=smoke
   )

   add_test(
      NAME prodigy_dev_single_holder_matrix
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_deployments_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_alt ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_noport ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_crash --mode=smoke --only-case=stateful_single_holder_kill_and_in_place
   )

   add_test(
      NAME prodigy_dev_deployments_matrix_ci
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_deployments_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_alt ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_noport ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_crash --mode=ci
   )

   # The deployments matrix's runOnce task case alone: a fresh test cluster
   # (one fake machine) must run a Discombobulator-built task to succeeded.
   add_test(
      NAME prodigy_dev_deployments_matrix_task_run_once
      COMMAND ${_prodigy_harness_launcher} bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_deployments_matrix.sh ${CMAKE_BINARY_DIR}/prodigy ${CMAKE_BINARY_DIR}/mothership ${CMAKE_BINARY_DIR}/prodigy_pingpong_container ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_alt ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_noport ${CMAKE_BINARY_DIR}/prodigy_pingpong_container_crash --mode=smoke --only-case=task_run_once_fresh_machine
   )
   set_tests_properties(prodigy_dev_deployments_matrix_task_run_once PROPERTIES TIMEOUT 900)

   add_test(
      NAME prodigy_shared_cpu_affinity_seccomp_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_shared_cpu_affinity_seccomp_unit
   )

   add_test(NAME prodigy_dev_mesh_presets_unit COMMAND prodigy_mesh_presets_unit)
   if ("${PRODIGY_MESH_PRESET_MANIFEST}" STREQUAL "")
      add_test(NAME prodigy_dev_mesh_presets_empty_unit COMMAND prodigy_mesh_presets_empty_unit)
   endif()

   add_test(
      NAME prodigy_dev_metrics_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_metrics_unit
   )

   add_test(
      NAME prodigy_dev_wire_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_wire_unit
   )

   add_test(
      NAME prodigy_dev_sdk_cpp_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_sdk_cpp_unit
   )

   add_test(
      NAME prodigy_dev_sdk_c_selftest
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_sdk_c_selftest
   )

   add_test(
      NAME prodigy_private4_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_private4_unit
   )

   add_test(
      NAME prodigy_pairing_parser_adversarial_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_pairing_parser_adversarial_unit
   )

   add_test(
      NAME prodigy_cargo_workspace_root_contract
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_cargo_workspace_root_contract.sh ${PRODIGY_ROOT} ${PRODIGY_NOISE_CARGO_EXECUTABLE}
   )

   add_test(
      NAME prodigy_dev_sdk_compatibility_matrix
      # The matrix configures the SDK on its own; it must fetch Depos from the
      # same source and keep release DepoFiles where this configure does.
      COMMAND ${CMAKE_COMMAND} -E env
              "PRODIGY_DEPOS_GIT_URL=${PRODIGY_DEPOS_GIT_URL}"
              "PRODIGY_DEPOS_GIT_BRANCH=${PRODIGY_DEPOS_GIT_BRANCH}"
              "PRODIGY_RELEASE_DEPOFILE_CACHE_DIR=${PRODIGY_RELEASE_DEPOFILE_CACHE_DIR}"
              bash ${PRODIGY_ROOT}/prodigy/sdk/compatibility_matrix.sh ${CMAKE_BINARY_DIR}/sdk-compatibility-matrix
   )
   set_tests_properties(prodigy_dev_sdk_compatibility_matrix PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_discombobulator_parser
      COMMAND ${CMAKE_COMMAND} -E env
              CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
              cargo test --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --test parser
   )

   add_test(
      NAME prodigy_discombobulator_registry
      COMMAND ${CMAKE_COMMAND} -E env
              CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
              cargo test --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --test registry
   )

   add_test(
      NAME prodigy_discombobulator_bundle
      COMMAND ${CMAKE_COMMAND} -E env
              CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR}
              cargo test --quiet --manifest-path "${DISCOMBOBULATOR_MANIFEST}" --test bundle
   )

   add_test(
      NAME prodigy_discombobulator_build_smoke
      COMMAND bash -lc "command -v mkfs.btrfs >/dev/null 2>&1 || exit 77; exec env CARGO_TARGET_DIR=${DISCOMBOBULATOR_CARGO_TARGET_DIR} cargo test --quiet --manifest-path '${DISCOMBOBULATOR_MANIFEST}' --test build_smoke"
   )

   set_tests_properties(
      prodigy_discombobulator_parser
      prodigy_discombobulator_registry
      prodigy_discombobulator_bundle
      prodigy_discombobulator_build_smoke
      PROPERTIES
      RUN_SERIAL TRUE
   )
   set_tests_properties(prodigy_discombobulator_build_smoke PROPERTIES SKIP_RETURN_CODE 77)
   set_tests_properties(prodigy_discombobulator_build_smoke PROPERTIES TIMEOUT 1800)
   set(_prodigy_optional_skip_test_candidates
      prodigy_dev_pingpong_deploy_smoke
      prodigy_dev_cancel_deployment_integration
      prodigy_dev_runtime_isolation_smoke
      prodigy_dev_whitehole_fake_ipv4_smoke
      prodigy_dev_whitehole_host_ipv4_smoke
      prodigy_dev_whitehole_host_ipv4_tcp_smoke
      prodigy_dev_autoscale_metrics_smoke
      prodigy_dev_storage_multidrive_resize_smoke
      prodigy_dev_autoscale_ingress_composite_smoke
      prodigy_dev_autoscale_schema_contract
      prodigy_dev_autoscale_runtime_matrix
      prodigy_dev_container_migration_matrix
      prodigy_dev_quic_wormhole_smoke
      prodigy_dev_wormhole_matrix_smoke
      prodigy_dev_wormhole_handover_smoke
      prodigy_dev_wormhole_handover_tcp_smoke
      prodigy_dev_wormhole_handover_kill_smoke
      prodigy_dev_wormhole_handover_tcpkill_smoke
      prodigy_dev_wormhole_handover_widereplace_smoke
      prodigy_dev_wormhole_handover_scale_smoke
      prodigy_dev_resumption_readiness_smoke
      prodigy_dev_task_container_smoke
      prodigy_dev_deployments_matrix_smoke
      prodigy_dev_deployments_matrix_ci
      prodigy_dev_deployments_matrix_task_run_once
      prodigy_dev_single_holder_matrix
   )
   set(_prodigy_optional_skip_tests)
   foreach(_prodigy_test_name IN LISTS _prodigy_optional_skip_test_candidates)
      if (TEST ${_prodigy_test_name})
         list(APPEND _prodigy_optional_skip_tests ${_prodigy_test_name})
      endif()
   endforeach()
   if (_prodigy_optional_skip_tests)
      set_tests_properties(
         ${_prodigy_optional_skip_tests}
         PROPERTIES
         SKIP_RETURN_CODE 77
      )
   endif()

   set(_prodigy_runtime_harness_test_candidates
      prodigy_dev_hostns_fail_closed
      prodigy_dev_single_ns_safety
      prodigy_dev_bpffs_mount_unit
      prodigy_dev_overlay_link_mtu_unit
      prodigy_dev_host_tcp_unit
      prodigy_dev_container_netkit_mtu_unit
      prodigy_dev_accepted_fixed_file_sender_unit
      prodigy_dev_single_ns_mothership_boot
      prodigy_dev_test_cluster_membership_smoke
      prodigy_dev_three_ns_boot
      prodigy_dev_master_failure_matrix_smoke
      prodigy_dev_master_failure_matrix_full
      prodigy_dev_pingpong_deploy_smoke
      prodigy_dev_cancel_deployment_integration
      prodigy_dev_runtime_isolation_smoke
      prodigy_dev_sdk_mesh_e2e_matrix_smoke
      prodigy_dev_whitehole_fake_ipv4_smoke
      prodigy_dev_whitehole_host_ipv4_smoke
      prodigy_dev_whitehole_host_ipv4_tcp_smoke
      prodigy_dev_autoscale_metrics_smoke
      prodigy_dev_storage_multidrive_resize_smoke
      prodigy_dev_autoscale_ingress_composite_smoke
      prodigy_dev_autoscale_runtime_matrix
      prodigy_dev_container_migration_matrix
      prodigy_dev_stateful_topology_upgrade_matrix
      prodigy_dev_os_update_reimage_matrix
      prodigy_dev_quic_wormhole_smoke
      prodigy_dev_wormhole_matrix_smoke
      prodigy_dev_wormhole_handover_smoke
      prodigy_dev_wormhole_handover_tcp_smoke
      prodigy_dev_wormhole_handover_kill_smoke
      prodigy_dev_wormhole_handover_tcpkill_smoke
      prodigy_dev_wormhole_handover_widereplace_smoke
      prodigy_dev_wormhole_handover_scale_smoke
      prodigy_dev_resumption_readiness_smoke
      prodigy_dev_task_container_smoke
      prodigy_dev_deployments_matrix_smoke
      prodigy_dev_deployments_matrix_ci
      prodigy_dev_deployments_matrix_task_run_once
      prodigy_dev_single_holder_matrix
      prodigy_host_egress_bpf_load_smoke
   )
   set(_prodigy_runtime_harness_tests)
   foreach(_prodigy_test_name IN LISTS _prodigy_runtime_harness_test_candidates)
      if (TEST ${_prodigy_test_name})
         list(APPEND _prodigy_runtime_harness_tests ${_prodigy_test_name})
      endif()
   endforeach()
   # These tests create test clusters or attach BPF programs. The
   # virtual-datacenter provider needs cpuset in the cgroup Mothership starts
   # in, and takes that whole cgroup. _prodigy_harness_launcher gives each
   # test a fresh child of the delegated cgroup that the PID-namespace wrapper
   # (tests/prodigy_test_pid_namespace.sh) creates outside the namespace.
   if (_prodigy_runtime_harness_tests)
      set_tests_properties(
         ${_prodigy_runtime_harness_tests}
         PROPERTIES
         RUN_SERIAL TRUE
      )
   endif()
   add_test(
      NAME prodigy_dev_delegated_scope_selftest
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_delegated_scope.sh selftest
   )
   set_tests_properties(prodigy_dev_delegated_scope_selftest PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_dev_mesh_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mesh_unit
   )

   add_test(
      NAME prodigy_dev_deployments_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_deployments_unit
   )
   add_test(NAME prodigy_dev_stateful_rollout_guard_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=routine-stateful-rollout $<TARGET_FILE:prodigy_deployments_unit>)
   add_test(NAME prodigy_dev_single_holder_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=single-holder $<TARGET_FILE:prodigy_deployments_unit>)

   add_test(
      NAME prodigy_brain_config_ssh_replication_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_config_ssh_replication_unit
   )

   add_test(
      NAME prodigy_persistent_state_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_persistent_state_unit
   )

   add_test(
      NAME prodigy_private_state_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_private_state_unit
   )

   add_test(
      NAME prodigy_startup_inputs_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_startup_inputs_unit
   )

   add_test(
      NAME prodigy_runtime_environment_bgp_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_runtime_environment_bgp_unit
   )

   add_test(
      NAME prodigy_transport_tls_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_transport_tls_unit
   )

   add_test(NAME prodigy_transport_bulk_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_transport_bulk_unit)
   add_test(NAME prodigy_artifact_io_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_artifact_io_unit)
   add_test(NAME prodigy_mothership_artifact_responsiveness_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_artifact_responsiveness_unit)

   add_test(
      NAME prodigy_cluster_topology_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_cluster_topology_unit
   )

   add_test(
      NAME prodigy_neuron_hub_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_neuron_hub_unit
   )
   add_test(NAME prodigy_pairing_by_name_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_pairing_by_name_unit)
   add_test(NAME prodigy_neuron_artifact_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_neuron_artifact_unit)
   add_test(NAME prodigy_container_artifact_verification_async
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=container-artifact-verification-async $<TARGET_FILE:prodigy_neuron_artifact_unit>)
   add_test(NAME prodigy_post_exec_digest_fault
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=post-exec-digest-fault $<TARGET_FILE:prodigy_neuron_artifact_unit>)
   add_executable(prodigy_container_memory_limit_unit tests/prodigy_container_memory_limit_unit.cpp)
   target_include_directories(prodigy_container_memory_limit_unit PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_container_memory_limit_unit COMMAND prodigy_container_memory_limit_unit)
   add_executable(prodigy_container_cpu_quota_unit tests/prodigy_container_cpu_quota_unit.cpp)
   target_include_directories(prodigy_container_cpu_quota_unit PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_container_cpu_quota_unit COMMAND prodigy_container_cpu_quota_unit)
   # Needs a delegated cgroup scope and PRODIGY_SHARED_CPU_FLOOR_CGROUP=1; skips otherwise.
   add_executable(prodigy_shared_cpu_floor_cgroup tests/prodigy_shared_cpu_floor_cgroup.cpp)
   target_include_directories(prodigy_shared_cpu_floor_cgroup PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_shared_cpu_floor_cgroup COMMAND prodigy_shared_cpu_floor_cgroup)
   set_tests_properties(prodigy_shared_cpu_floor_cgroup PROPERTIES SKIP_RETURN_CODE 77)
   # Writes at the cgroup root: a sacrificial host under its cluster lock, with
   # PRODIGY_CONTAINER_PARTITION_CGROUP=1; skips otherwise.
   add_executable(prodigy_container_partition_cgroup tests/prodigy_container_partition_cgroup.cpp)
   target_include_directories(prodigy_container_partition_cgroup PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_container_partition_cgroup COMMAND prodigy_container_partition_cgroup)
   set_tests_properties(prodigy_container_partition_cgroup PROPERTIES SKIP_RETURN_CODE 77)
   # Needs a delegated cgroup scope (or a disposable guest's root with
   # PRODIGY_DEDICATED_CORE_MOVE_PARTITIONS=1) and
   # PRODIGY_DEDICATED_CORE_MOVE_CGROUP=1; skips otherwise.
   add_executable(prodigy_dedicated_core_move_cgroup tests/prodigy_dedicated_core_move_cgroup.cpp)
   target_include_directories(prodigy_dedicated_core_move_cgroup PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_dedicated_core_move_cgroup COMMAND prodigy_dedicated_core_move_cgroup)
   set_tests_properties(prodigy_dedicated_core_move_cgroup PROPERTIES SKIP_RETURN_CODE 77)
   # The background child cgroup on a real cgroup v2 hierarchy. Runs only inside
   # a delegated scope (systemd-run --scope -p Delegate=yes) with
   # PRODIGY_BACKGROUND_CHILD_CGROUP=1; skips otherwise.
   add_executable(prodigy_background_child_cgroup tests/prodigy_background_child_cgroup.cpp)
   target_include_directories(prodigy_background_child_cgroup PRIVATE "${PRODIGY_ROOT}")
   add_test(NAME prodigy_background_child_cgroup COMMAND prodigy_background_child_cgroup)
   set_tests_properties(prodigy_background_child_cgroup PROPERTIES SKIP_RETURN_CODE 77)
   add_test(NAME prodigy_storage_telemetry
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=storage-telemetry $<TARGET_FILE:prodigy_neuron_artifact_unit>)
   set_tests_properties(
      prodigy_artifact_io_unit
      prodigy_mothership_artifact_responsiveness_unit
      prodigy_neuron_artifact_unit
      prodigy_container_artifact_verification_async
      PROPERTIES ENVIRONMENT "PRODIGY_TEST_APP_ARTIFACT=${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}"
   )

   add_test(
      NAME prodigy_ring_recvmsg_multishot_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_ring_recvmsg_multishot_unit
   )

   add_test(
      NAME prodigy_machine_pinger_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_machine_pinger_unit
   )

   add_test(
      NAME prodigy_switchboard_routable_prefix_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_routable_prefix_unit
   )
   add_test(
      NAME prodigy_switchboard_balancer_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_balancer_unit
   )
   set_tests_properties(prodigy_switchboard_balancer_unit PROPERTIES TIMEOUT 10)
   add_test(
      NAME prodigy_switchboard_maglev_async_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_maglev_async_unit
   )
   set_tests_properties(prodigy_switchboard_maglev_async_unit PROPERTIES TIMEOUT 10)
   add_test(
      NAME prodigy_switchboard_ring_publication_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_ring_publication_unit
   )
   # The serial 30-workload slow-map and QUIC batches need more than 15s once
   # pending relative timers are submitted before blocking routing calls.
   # Their per-callback, control-P95, and control-max deadlines remain asserted.
   set_tests_properties(prodigy_switchboard_ring_publication_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_container_storage_layout_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_container_storage_layout_unit
   )
   add_test(
      NAME prodigy_container_storage_btrfs_fixture
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_storage_btrfs_fixture.sh ${CMAKE_BINARY_DIR}/prodigy_container_storage_layout_unit --split-receive
   )
   set_tests_properties(prodigy_container_storage_btrfs_fixture PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
   add_test(
      NAME prodigy_container_image_install_btrfs_fixture
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_storage_btrfs_fixture.sh $<TARGET_FILE:prodigy_neuron_artifact_unit> --containers
   )
   set_tests_properties(prodigy_container_image_install_btrfs_fixture PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77
      ENVIRONMENT "PRODIGY_TEST_APP_ARTIFACT=${PRODIGY_PINGPONG_CONTAINER_ARTIFACT}")
   # In-place update journal on real Btrfs subvolume roots (every subvolume
   # root is inode 256), on the same private loop-mounted fixture.
   add_test(
      NAME prodigy_inplace_artifact_root_btrfs_fixture
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_storage_btrfs_fixture.sh ${CMAKE_BINARY_DIR}/prodigy_wire_unit
   )
   set_tests_properties(prodigy_inplace_artifact_root_btrfs_fixture PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_switchboard_overlay_route_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_overlay_route_unit
   )
   add_test(
      NAME prodigy_host_ingress_overlay_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_host_ingress_overlay_contract.cmake
   )
   add_test(
      NAME prodigy_container_overlay_sync_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_container_overlay_sync_unit
   )
   set_tests_properties(prodigy_container_overlay_sync_unit PROPERTIES SKIP_RETURN_CODE 77)
   add_test(NAME prodigy_declared_shared_pairing_plan
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=declared-network-shared-pairing-plan $<TARGET_FILE:prodigy_container_overlay_sync_unit>)
   add_test(
      NAME prodigy_container_device_map_transaction_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_container_device_map_transaction_unit
   )
   add_test(
      NAME prodigy_declared_network_policy_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_declared_network_policy_contract.cmake
   )
   add_test(
      NAME prodigy_container_store_root_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_container_store_root_contract.cmake
   )
   add_test(
      NAME prodigy_harness_ownership_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_harness_ownership_contract.cmake
   )
   add_test(
      NAME prodigy_harness_application_id_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_harness_application_id_contract.cmake
   )
   add_test(
      NAME prodigy_graceful_drain_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_graceful_drain_contract.cmake
   )
   add_test(
      NAME prodigy_deployments_matrix_case_selection_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_deployments_matrix_case_selection_contract.cmake
   )
   add_test(
      NAME prodigy_single_holder_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_single_holder_contract.cmake
   )
   add_test(
      NAME prodigy_stateful_role_prefix_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_stateful_role_prefix_contract.cmake
   )
   add_test(
      NAME prodigy_application_network_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_application_network_contract.cmake
   )
   add_test(
      NAME prodigy_test_cluster_launcher_syntax
      COMMAND bash -n ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster.sh
   )
   add_test(
      NAME prodigy_test_cluster_darwin_route_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster_darwin_route_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster.sh
   )
   set_tests_properties(prodigy_test_cluster_darwin_route_unit PROPERTIES TIMEOUT 15)
   add_test(
      NAME prodigy_dev_netns_harness_cleanup_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness_cleanup_unit.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_netns_harness.sh
   )
   set_tests_properties(prodigy_dev_netns_harness_cleanup_unit PROPERTIES TIMEOUT 60)
   add_test(
      NAME prodigy_dev_test_deadline_contract
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_deadline_contract.py
              ${CMAKE_CTEST_COMMAND} ${CMAKE_BINARY_DIR}
   )
   set_tests_properties(prodigy_dev_test_deadline_contract PROPERTIES TIMEOUT 60)
   add_test(
      NAME prodigy_virtual_datacenter_cgroup_root_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_virtual_datacenter_cgroup_root_unit.sh ${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh
   )
   set_tests_properties(prodigy_virtual_datacenter_cgroup_root_unit PROPERTIES TIMEOUT 15)
   add_test(
      NAME prodigy_virtual_datacenter_run_machine_mount_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_virtual_datacenter_run_machine_mount_unit.sh ${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_test_cluster.sh
   )
   set_tests_properties(prodigy_virtual_datacenter_run_machine_mount_unit PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
   add_test(
      NAME prodigy_virtual_datacenter_boundary_contention_unit
      COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_virtual_datacenter_boundary_contention_unit.py ${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh
   )
   set_tests_properties(prodigy_virtual_datacenter_boundary_contention_unit PROPERTIES TIMEOUT 15)
   add_test(
      NAME prodigy_virtual_datacenter_bounded_log_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_virtual_datacenter_bounded_log_unit.sh ${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh
   )
   add_test(
      NAME prodigy_dependency_materialization_contract
      COMMAND ${CMAKE_COMMAND}
              -DPRODIGY_ROOT=${PRODIGY_ROOT}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_dependency_materialization_contract.cmake
   )
   add_test(
      NAME prodigy_depos_state_path_contract
      COMMAND ${CMAKE_COMMAND}
              -DPRODIGY_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
              -DPRODIGY_STATE_PATH_TEST_ROOT=${CMAKE_BINARY_DIR}/depos-state-path-contract
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_depos_state_paths.cmake
   )
   add_test(
      NAME prodigy_public_header_basics_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_public_header_basics_contract.cmake
   )
   add_test(
      NAME prodigy_focused_credential_unit_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_focused_credential_unit_contract.cmake
   )
   add_test(
      NAME prodigy_basics_security_dependency_override_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT}
              -DPRODIGY_TEST_WORK_DIR=${CMAKE_BINARY_DIR}/basics-security-dependency-override-contract
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_basics_security_dependency_override_contract.cmake
   )
   add_test(
      NAME prodigy_source_dependency_release_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_source_dependency_release_contract.cmake
   )
   add_test(
      NAME prodigy_container_cgroup_bounds_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_container_cgroup_bounds_contract.cmake
   )
   add_test(
      NAME prodigy_dns_resolver_artifact_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_dns_resolver_artifact_contract.cmake
   )
   add_test(
      NAME prodigy_dead_smtp_reporter_hard_cut
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_dead_smtp_reporter_hard_cut.cmake
   )
   add_test(
      NAME prodigy_host_control_network_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_host_control_network_contract.cmake
   )
   add_test(
      NAME prodigy_mothership_host_inventory_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_mothership_host_inventory_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_validation_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_validation_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_managed_template_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_managed_template_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_provisioning_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_provisioning_async_contract.cmake
   )
   add_test(
      NAME prodigy_host_delay_operation_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_host_delay_operation_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_spot_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_spot_async_contract.cmake
   )
   add_test(
      NAME prodigy_brain_spot_async_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_spot_async_unit
   )
   add_test(NAME prodigy_runtime_persistence_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_runtime_persistence_unit)
   add_test(NAME prodigy_runtime_reservation_profile_snapshot
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=reservation-profile-snapshot ${CMAKE_BINARY_DIR}/prodigy_runtime_persistence_unit)
   # An authority commit refused by a full snapshot writer waits for capacity;
   # only a writer stalled past the bound reports it failed.
   add_test(NAME prodigy_runtime_authority_commit_backpressure
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=authority-commit-backpressure ${CMAKE_BINARY_DIR}/prodigy_runtime_persistence_unit)
   set_tests_properties(prodigy_runtime_authority_commit_backpressure PROPERTIES TIMEOUT 60)
   add_test(NAME prodigy_async_persistence_callers
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=async-persistence-callers ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   add_test(NAME prodigy_brain_async_recovery_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=async-recovery ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   add_test(NAME prodigy_brain_deployment_version_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=deployment-version ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_brain_deployment_version_unit PROPERTIES TIMEOUT 60)
   set_tests_properties(prodigy_brain_async_recovery_unit PROPERTIES TIMEOUT 60)
   add_test(NAME prodigy_container_store_root_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=container-store-root ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_container_store_root_unit PROPERTIES TIMEOUT 120)
   add_test(NAME prodigy_brain_reservation_profile
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=hardware-reservation-profile ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   add_test(NAME prodigy_machine_schema_persistence_backpressure
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=machine-schema-persistence ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   add_test(NAME prodigy_brain_graceful_drain
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=graceful-drain ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_brain_graceful_drain PROPERTIES TIMEOUT 120)
   add_test(NAME prodigy_routable_fleet_mothership_authorization
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=routable-fleet-mothership ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   add_test(NAME prodigy_worker_bundle_transition_control
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=legacy-controller-bootstrap ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_worker_bundle_transition_control PROPERTIES TIMEOUT 60)
   add_test(NAME prodigy_primary_balancer_handoff_journal_path
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=primary-balancer-journal-path ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_primary_balancer_handoff_journal_path PROPERTIES TIMEOUT 30)
   # All-masters seed bootstrap and `any` pairing across whole shard groups.
   add_test(NAME prodigy_all_masters_seed_bootstrap_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=all-masters-seed-bootstrap ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_all_masters_seed_bootstrap_unit PROPERTIES TIMEOUT 60)
   # Neuron container metrics sampled from the real slice/leaf cgroup layout
   # through the Brain's autoscaler, stateful resize and shard growth included.
   add_test(NAME prodigy_neuron_runtime_metrics_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=neuron-runtime-metrics ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_neuron_runtime_metrics_unit PROPERTIES TIMEOUT 60)
   # The unit must stage bundles and failed-container records only below its
   # private temp root, never under /root or /var/log/prodigy.
   add_test(NAME prodigy_brain_replication_unit_host_path_isolation
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=host-path-isolation ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_brain_replication_unit_host_path_isolation PROPERTIES TIMEOUT 60)
   # NeuronTopic 91 across a master failover: the Neuron's held refusal
   # follows its state upload to the new master, which then reports it.
   add_test(NAME prodigy_pairing_refusal_failover_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=pairing-refusal-failover ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_pairing_refusal_failover_unit PROPERTIES TIMEOUT 60)
   add_test(NAME prodigy_brain_routable_prefix_registry
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=routable-prefix-registry ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit)
   set_tests_properties(prodigy_brain_routable_prefix_registry PROPERTIES TIMEOUT 60)
   # The Neuron wormhole checks attach XDP to their boundary netdev: they run
   # only in the runner's private netns against a dummy it creates, and the
   # guard probe proves they refuse anywhere else.
   add_test(
      NAME prodigy_brain_neuron_wormholes_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit
   )
   set_tests_properties(prodigy_brain_neuron_wormholes_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180)
   add_test(
      NAME prodigy_brain_neuron_wormholes_guard_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_brain_neuron_wormholes_guard_unit.sh ${CMAKE_BINARY_DIR}/prodigy_brain_replication_credentials_unit
   )
   set_tests_properties(prodigy_brain_neuron_wormholes_guard_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 240)
   add_test(
      NAME prodigy_async_persistence_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_async_persistence_unit
   )
   add_test(NAME prodigy_initial_replication_unit COMMAND prodigy_initial_replication_unit)
   add_test(NAME prodigy_brain_retirement_authority_ack_unit
      COMMAND $<TARGET_FILE:prodigy_brain_retirement_authority_ack_unit>)
   set_tests_properties(prodigy_brain_retirement_authority_ack_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_brain_async_authority_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_async_authority_unit
   )
   foreach(transport IN ITEMS fragmented-artifact tls-fragmented-artifact)
      add_test(
         NAME prodigy_brain_${transport}_heartbeat
         COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=${transport}-heartbeat-ring ${CMAKE_BINARY_DIR}/prodigy_brain_master_uuid_unit
      )
   endforeach()
   add_test(
      NAME prodigy_brain_initial_connect_failure_retry
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=initial-connect-failure-retry ${CMAKE_BINARY_DIR}/prodigy_brain_master_uuid_unit
   )
   add_test(
      NAME prodigy_gcp_neuron_startup_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_neuron_startup_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_pricing_ring_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_pricing_ring_contract.cmake
   )
   add_test(
      NAME prodigy_dns_resolver_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_dns_resolver_unit
   )
   add_test(
      NAME prodigy_host_http_operation_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_host_http_operation_unit
   )
   add_test(
      NAME prodigy_host_control_network_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_host_control_network_unit
   )
   set_tests_properties(prodigy_host_control_network_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 10)
   add_test(
      NAME prodigy_host_delay_operation_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_host_delay_operation_unit
   )
   add_test(
      NAME prodigy_mothership_host_runtime_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_host_runtime_unit
   )
   set_tests_properties(prodigy_mothership_host_runtime_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 15)
   add_test(
      NAME prodigy_brain_overlay_hosted_ingress_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_overlay_hosted_ingress_unit
   )
   add_test(
      NAME prodigy_switchboard_whitehole_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_whitehole_isolated_unit.sh ${CMAKE_BINARY_DIR}/prodigy_switchboard_whitehole_unit
   )
   # Exclusive guest ownership: serialize with the test-cluster harnesses.
   set_tests_properties(prodigy_switchboard_whitehole_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180
      RESOURCE_LOCK prodigy_runtime_harness)
   add_test(
      NAME prodigy_container_whitehole_source_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_whitehole_source_isolated_unit.sh ${CMAKE_BINARY_DIR}/prodigy_container_whitehole_source_unit
   )
   set_tests_properties(prodigy_container_whitehole_source_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
   add_test(
      NAME prodigy_switchboard_whitehole_busy_host_skip_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_whitehole_busy_host_skip_unit.sh
   )
   set_tests_properties(prodigy_switchboard_whitehole_busy_host_skip_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
   add_test(
      NAME prodigy_switchboard_whitehole_runner_guard_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_switchboard_whitehole_runner_guard_unit.sh ${CMAKE_BINARY_DIR}/prodigy_switchboard_whitehole_unit
   )
   set_tests_properties(prodigy_switchboard_whitehole_runner_guard_unit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 150)
   add_test(
      NAME prodigy_switchboard_development_map_allocation_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_switchboard_whitehole_unit --development-map-allocation-only
   )
   add_test(
      NAME prodigy_host_egress_bpf_load_smoke
      COMMAND ${_prodigy_harness_launcher}
         bash
         ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_egress_bpf_load_smoke.sh
         ${CMAKE_BINARY_DIR}/host.egress.router.ebpf.o
   )
   set_tests_properties(prodigy_host_egress_bpf_load_smoke PROPERTIES SKIP_RETURN_CODE 77)

   add_test(
      NAME prodigy_quic_cid_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_quic_cid_unit
   )

   add_test(
      NAME prodigy_cluster_bootstrap_concurrency_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_cluster_bootstrap_concurrency_unit
   )

   add_test(
      NAME prodigy_aws_http_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_aws_http_unit
   )
   add_test(
      NAME prodigy_host_async_task_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_host_async_task_unit
   )
   add_test(
      NAME prodigy_aws_async_http_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_aws_async_http_contract.cmake
   )
   add_test(
      NAME prodigy_azure_http_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_azure_http_unit
   )
   add_test(
      NAME prodigy_azure_async_http_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_azure_async_http_contract.cmake
   )
   add_test(
      NAME prodigy_vultr_http_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_vultr_http_unit
   )
   add_test(
      NAME prodigy_vultr_async_http_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_vultr_async_http_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_provider_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_provider_unit
   )
   add_test(
      NAME prodigy_gcp_managed_template_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_managed_template_unit
   )
   add_test(
      NAME prodigy_gcp_provisioning_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_provisioning_unit
   )
   add_test(
      NAME prodigy_gcp_lifecycle_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_lifecycle_unit
   )
   add_test(
      NAME prodigy_gcp_lifecycle_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_lifecycle_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_labels_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_labels_unit
   )
   add_test(
      NAME prodigy_gcp_labels_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_labels_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_cluster_destroy_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_cluster_destroy_unit
   )
   add_test(
      NAME prodigy_gcp_cluster_destroy_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_cluster_destroy_async_contract.cmake
   )
   add_test(
      NAME prodigy_gcp_elastic_address_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_gcp_elastic_address_unit
   )
   add_test(
      NAME prodigy_gcp_elastic_address_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_gcp_elastic_address_async_contract.cmake
   )
   add_test(
      NAME prodigy_brain_machine_lifecycle_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_machine_lifecycle_unit
   )
   add_test(
      NAME prodigy_brain_elastic_address_operations_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_elastic_address_operations_unit
   )
   add_test(
      NAME prodigy_brain_elastic_address_async_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_brain_elastic_address_async_contract.cmake
   )
   add_test(
      NAME prodigy_command_capture_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_command_capture_unit
   )

   add_test(
      NAME prodigy_mothership_pricing_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_pricing_unit
   )

   add_test(NAME ${PRODIGY_PLAN_ADMISSION_TARGET} COMMAND ${PRODIGY_PLAN_ADMISSION_TARGET})
   set_tests_properties(${PRODIGY_PLAN_ADMISSION_TARGET} PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_provider_rack_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_provider_rack_unit
   )

   add_test(
      NAME prodigy_provider_elastic_address_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_provider_elastic_address_unit
   )

   add_test(
      NAME prodigy_machine_hardware_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_machine_hardware_unit
   )

   add_test(
      NAME prodigy_machine_fragment_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_machine_fragment_unit
   )

   add_test(
      NAME prodigy_bundle_artifact_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_bundle_artifact_unit
   )

   add_test(
      NAME prodigy_dns_registry_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_dns_registry_unit
   )

   add_test(
      NAME prodigy_brain_reachability_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_reachability_unit
   )

   add_test(
      NAME prodigy_brain_master_uuid_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_master_uuid_unit
   )
   set_tests_properties(prodigy_brain_master_uuid_unit PROPERTIES TIMEOUT 120)
   add_test(
      NAME prodigy_machine_decommission_suspended_drain_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=machine-decommission-suspended-drain
              $<TARGET_FILE:prodigy_brain_master_uuid_unit>
   )
   set_tests_properties(prodigy_machine_decommission_suspended_drain_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_machine_decommission_evacuation_receipt_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=machine-decommission-evacuation-receipt
              $<TARGET_FILE:prodigy_brain_master_uuid_unit>
   )
   set_tests_properties(prodigy_machine_decommission_evacuation_receipt_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_brain_ipv6_topology_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_brain_ipv6_topology_unit
   )
   add_test(
      NAME prodigy_addmachines_bootstrap_completion_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=addmachines-bootstrap-completion
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_addmachines_bootstrap_completion_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_pending_addmachines_provisioning_intent_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=pending-addmachines-provisioning-intent
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_pending_addmachines_provisioning_intent_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_neuron_internet_benchmark_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=neuron-internet-benchmark
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_neuron_internet_benchmark_unit PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_update_self_concurrency_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=update-self-concurrency
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_update_self_concurrency_unit PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_authority_persistence_retry_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=authority-persistence-retry
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_authority_persistence_retry_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_async_retirement_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=async-retirement
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_async_retirement_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_brain_configuration_replication_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=credential-fixture-repairs
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_brain_configuration_replication_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_brain_acme_account_contact_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=acme-account-contact
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_brain_acme_account_contact_unit PROPERTIES TIMEOUT 60)
   add_test(
      NAME prodigy_async_tls_publication_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=async-tls
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   add_test(
      NAME prodigy_tls_resumption_ack_stability_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_TLS_RESUMPTION_ACK_STABILITY=1
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_async_tls_publication_unit prodigy_tls_resumption_ack_stability_unit
      PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_container_crash_recovery_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=crash-recovery
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_container_crash_recovery_unit PROPERTIES TIMEOUT 30)
   foreach(scenario IN ITEMS api-credential-policy api-credential-expiry-notification
      durable-container-launch duplicate-inventory-recovery persisted-inventory-runtime)
      string(REPLACE "-" "_" scenario_name "${scenario}")
      add_test(
         NAME prodigy_${scenario_name}_unit
         COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=${scenario}
                 $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
      )
      set_tests_properties(prodigy_${scenario_name}_unit PROPERTIES TIMEOUT 30)
   endforeach()
   add_test(
      NAME prodigy_completed_witness_supersession_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=completed-witness-supersession
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>
   )
   set_tests_properties(prodigy_completed_witness_supersession_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_predecessor_cgroup_drain_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_CGROUP_DRAIN_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   # A hang guard, not a deadline: the focused run's drain waits take
   # milliseconds, but rewriting, truncating and unlinking its fixture files
   # and fsyncing a sparse one each took 1-4 s under another workload's
   # filesystem load (strace), so it needs well over 10 s there.
   set_tests_properties(prodigy_predecessor_cgroup_drain_unit PROPERTIES TIMEOUT 300)
   add_test(
      NAME prodigy_container_storage_quota_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_STORAGE_QUOTA_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   set_tests_properties(prodigy_container_storage_quota_unit PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
   add_test(
      NAME prodigy_residual_netkit_classifier_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_RESIDUAL_NETKIT_CLASSIFIER_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   set_tests_properties(prodigy_residual_netkit_classifier_unit PROPERTIES TIMEOUT 10)
   add_test(
      NAME prodigy_durable_replacement_pairing_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_INPLACE_PAIRING_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   set_tests_properties(prodigy_durable_replacement_pairing_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_recovered_stateful_target_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_RECOVERED_STATEFUL_TARGET_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   set_tests_properties(prodigy_recovered_stateful_target_unit PROPERTIES TIMEOUT 30)
   add_test(
      NAME prodigy_recovered_stateful_master_advertisement_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_RECOVERED_STATEFUL_MASTER_ADVERTISEMENT_ONLY=1
              $<TARGET_FILE:prodigy_deployments_unit>
   )
   set_tests_properties(prodigy_recovered_stateful_master_advertisement_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_remote_bootstrap_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_remote_bootstrap_unit
   )

   add_test(
      NAME prodigy_local_secret_files_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_local_secret_files_unit
   )

   add_test(
      NAME prodigy_bootstrap_config_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_bootstrap_config_unit
   )

   add_test(
      NAME prodigy_mothership_cluster_registry_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_cluster_registry_unit
   )

   add_test(
      NAME prodigy_mothership_registry_store_format_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_registry_store_format_unit
   )
   set_tests_properties(prodigy_mothership_registry_store_format_unit PROPERTIES TIMEOUT 600)

   add_test(
      NAME prodigy_mothership_daemon_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_daemon_unit
   )
   set_tests_properties(prodigy_mothership_daemon_unit PROPERTIES TIMEOUT 300)

   add_test(
      NAME prodigy_mothership_daemon_cli_unit
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_daemon_cli_unit.sh ${CMAKE_BINARY_DIR}/mothership
   )
   set_tests_properties(prodigy_mothership_daemon_cli_unit PROPERTIES TIMEOUT 300)

   add_test(
      NAME prodigy_mothership_store_owner_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_mothership_store_owner_contract.cmake
   )

   add_test(
      NAME prodigy_tidesdb_inline_owner_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_tidesdb_inline_owner_contract.cmake
   )

   add_test(
      NAME prodigy_mothership_file_limits_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_file_limits_unit
   )
   set_tests_properties(prodigy_mothership_file_limits_unit PROPERTIES TIMEOUT 180)

   add_test(
      NAME prodigy_mothership_cluster_report_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_cluster_report_unit
   )

   add_test(
      NAME prodigy_mothership_restart_persistence_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_restart_persistence_unit
   )

   add_test(
      NAME prodigy_mothership_tidesdb_migration_command_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_tidesdb_migration_command_unit
              $<TARGET_FILE:prodigy_tidesdb9_fixture> $<TARGET_FILE:prodigy_tidesdb9_export> $<TARGET_FILE:prodigy_tidesdb10_import>
   )
   add_test(NAME prodigy_retained_container_recovery_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_retained_container_recovery_unit)
   add_test(NAME prodigy_retained_cgroup_adoption_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_retained_cgroup_adoption_unit)
   add_test(NAME prodigy_runtime_bpf_handoff_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_runtime_bpf_handoff_unit)
   add_test(NAME prodigy_mothership_retained_recovery_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_retained_recovery_unit)
   add_test(NAME prodigy_retained_quorum_observer_unit
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_dev_retained_quorum_observer_unit.py)
   add_test(NAME prodigy_container_retirement_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_container_retirement_unit)
   add_test(NAME prodigy_stateful_serving_authority_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_stateful_serving_authority_unit)
   add_test(NAME prodigy_stateful_serving_authority_replication_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_STATEFUL_SERVING_AUTHORITY_ONLY=1
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>)
   set_tests_properties(prodigy_stateful_serving_authority_replication_unit PROPERTIES TIMEOUT 30)
   add_test(NAME prodigy_container_retirement_authority_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_CONTAINER_RETIREMENT_ONLY=1
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>)
   set_tests_properties(prodigy_container_retirement_authority_unit PROPERTIES TIMEOUT 30)
   add_test(NAME prodigy_mothership_upgrade_contract_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_upgrade_contract_unit)
   add_test(NAME prodigy_upgrade_release_gate_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_upgrade_release_gate_unit)
   add_test(
      NAME prodigy_upgrade_release_gate_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_upgrade_release_gate_contract.cmake
   )
   add_test(
      NAME prodigy_version_gates_contract
      COMMAND ${CMAKE_COMMAND} -DPRODIGY_ROOT=${PRODIGY_ROOT} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/assert_version_gates_contract.cmake
   )
   add_test(NAME prodigy_mothership_upgrade_admission_registry_unit COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_upgrade_admission_registry_unit)
   add_test(NAME prodigy_upgrade_admission_inventory_owner_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_ONLY=upgrade-admission-inventory
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>)
   set_tests_properties(prodigy_upgrade_admission_inventory_owner_unit PROPERTIES TIMEOUT 30)
   add_test(NAME prodigy_transport_credential_authority_unit
      COMMAND ${CMAKE_COMMAND} -E env PRODIGY_TEST_TRANSPORT_CREDENTIALS_ONLY=1
              $<TARGET_FILE:prodigy_brain_replication_credentials_unit>)
   set_tests_properties(prodigy_transport_credential_authority_unit PROPERTIES TIMEOUT 30)
   add_test(NAME prodigy_transport_aegis_unit COMMAND $<TARGET_FILE:prodigy_transport_aegis_unit>)
   set_tests_properties(prodigy_transport_aegis_unit PROPERTIES TIMEOUT 30)
   add_test(NAME prodigy_mothership_management_endpoint_unit COMMAND $<TARGET_FILE:prodigy_mothership_management_endpoint_unit>)
   set_tests_properties(prodigy_mothership_management_endpoint_unit PROPERTIES TIMEOUT 60)
   add_test(NAME prodigy_noise_backend_unit
      COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${PRODIGY_NOISE_TARGET_DIR}"
              "RUSTC=${PRODIGY_NOISE_RUSTC_EXECUTABLE}"
              "${PRODIGY_NOISE_CARGO_EXECUTABLE}" test --locked --offline --release --manifest-path "${PRODIGY_NOISE_MANIFEST}")
   set_tests_properties(prodigy_noise_backend_unit PROPERTIES TIMEOUT 180)

   add_test(
      NAME prodigy_mothership_tidesdb_migration_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_tidesdb_migration_unit
   )

   add_test(
      NAME prodigy_mothership_cluster_reconcile_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_cluster_reconcile_unit
   )

   add_test(
      NAME prodigy_mothership_cluster_remove_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_cluster_remove_unit
   )

   add_test(
      NAME prodigy_mothership_cluster_create_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_cluster_create_unit
   )

   add_test(
      NAME prodigy_mothership_physical_fault_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_physical_fault_unit
   )

   add_test(
      NAME prodigy_mothership_stateful_reseed_unit
      COMMAND prodigy_mothership_stateful_registry_unit --stateful-reseed-only
   )

   add_test(
      NAME prodigy_mothership_stateful_reseed_handoff_unit
      COMMAND prodigy_mothership_stateful_registry_unit --stateful-reseed-only $<TARGET_FILE:mothership>
   )
   set_tests_properties(prodigy_mothership_stateful_reseed_handoff_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_mothership_g6_registry_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_g6_registry_unit
   )

   add_test(
      NAME prodigy_mothership_addmachines_progress_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_addmachines_progress_unit
   )

   add_test(
      NAME prodigy_mothership_provider_capture_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_provider_capture_unit
   )
   set_tests_properties(prodigy_mothership_provider_capture_unit PROPERTIES TIMEOUT 10)
   add_test(
      NAME prodigy_mothership_probe_traffic_unit
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_mothership_probe_traffic_unit.py
   )
   set_tests_properties(prodigy_mothership_probe_traffic_unit PROPERTIES TIMEOUT 15)

   add_test(
      NAME prodigy_mothership_unix_connect_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_unix_connect_unit
   )
   # Its silent- and wedged-Brain checks hang on a regression; fail instead.
   set_tests_properties(prodigy_mothership_unix_connect_unit PROPERTIES TIMEOUT 60)

   add_test(
      NAME prodigy_mothership_virtual_datacenter_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_virtual_datacenter_unit
   )
   set_tests_properties(prodigy_mothership_virtual_datacenter_unit PROPERTIES TIMEOUT 30)

   add_test(
      NAME prodigy_mothership_neuron_checkpoint_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_neuron_checkpoint_unit
   )

   add_test(
      NAME prodigy_mothership_virtual_datacenter_provider_syntax
      COMMAND bash -n ${PRODIGY_VIRTUAL_DATACENTER_PROVIDER_SOURCE}
   )

   add_test(
      NAME prodigy_mothership_provider_credential_registry_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_provider_credential_registry_unit
   )

   add_test(
      NAME prodigy_mothership_provider_machine_destroy_unit
      COMMAND ${CMAKE_BINARY_DIR}/prodigy_mothership_provider_machine_destroy_unit
   )
















































   if (RUSTC_EXECUTABLE)
      add_test(
         NAME prodigy_ci_runner_help
         COMMAND ${CMAKE_BINARY_DIR}/prodigy_ci --help
      )
      add_test(
         NAME prodigy_ci_runner_unit
         COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_ci_runner_unit.py
                 ${RUSTC_EXECUTABLE} ${PRODIGY_CI_RS} ${CMAKE_COMMAND}
      )
      set_tests_properties(prodigy_ci_runner_unit PROPERTIES TIMEOUT 240)
   endif()

   # CTest kills a timed-out test with SIGKILL, so no trap in it runs and a
   # test cluster it created leaks. Every privileged harness test therefore
   # runs under prodigy_dev_test_deadline.sh, and this is the one place its
   # internal deadline is derived: the test's TIMEOUT less a margin for the
   # harness traps to run Mothership removeCluster. A test without its own
   # TIMEOUT gets CTest's default explicitly, so `ctest --timeout` cannot move
   # the kill past the deadline. This runs after every test is registered,
   # since some runtime harness tests come after the RUN_SERIAL block above.
   # prodigy_dev_test_deadline_contract checks the registered result.
   set(_prodigy_privileged_harness_tests)
   foreach(_prodigy_test_name IN LISTS _prodigy_runtime_harness_test_candidates ITEMS prodigy_dev_test_cluster_create_failure_cleanup)
      if (TEST ${_prodigy_test_name})
         list(APPEND _prodigy_privileged_harness_tests ${_prodigy_test_name})
      endif()
   endforeach()
   if (DEFINED DART_TESTING_TIMEOUT AND DART_TESTING_TIMEOUT GREATER 0)
      set(_prodigy_harness_default_timeout ${DART_TESTING_TIMEOUT})
   else()
      set(_prodigy_harness_default_timeout 1500)
   endif()
   foreach(_prodigy_test_name IN LISTS _prodigy_privileged_harness_tests)
      # A harness test skips (77) and says why when the PID-namespace wrapper
      # provided no delegated cgroup (prodigy_dev_delegated_scope.sh).
      set_tests_properties(${_prodigy_test_name} PROPERTIES SKIP_RETURN_CODE 77)
      get_test_property(${_prodigy_test_name} TIMEOUT _prodigy_test_timeout)
      if (NOT _prodigy_test_timeout)
         set(_prodigy_test_timeout ${_prodigy_harness_default_timeout})
         set_tests_properties(${_prodigy_test_name} PROPERTIES TIMEOUT ${_prodigy_test_timeout})
      endif()
      # Ten percent, at least 60 s and at most 300 s. removeCluster of a test
      # cluster measures in seconds.
      math(EXPR _prodigy_cleanup_margin "${_prodigy_test_timeout} / 10")
      if (_prodigy_cleanup_margin LESS 60)
         set(_prodigy_cleanup_margin 60)
      elseif (_prodigy_cleanup_margin GREATER 300)
         set(_prodigy_cleanup_margin 300)
      endif()
      math(EXPR _prodigy_test_deadline "${_prodigy_test_timeout} - ${_prodigy_cleanup_margin}")
      if (_prodigy_test_deadline LESS 1)
         message(FATAL_ERROR "${_prodigy_test_name}: TIMEOUT ${_prodigy_test_timeout} leaves no time before its ${_prodigy_cleanup_margin}s cleanup margin")
      endif()
      set_property(TEST ${_prodigy_test_name} APPEND PROPERTY ENVIRONMENT
         "PRODIGY_DEV_TEST_DEADLINE_SECONDS=${_prodigy_test_deadline}")
   endforeach()

   # No test may write the host's staged update bundle path. Every test in this
   # directory requires the guard fixture, so ctest snapshots /root before the
   # first test and fails the run if any test left or changed an entry there.
   add_test(
      NAME prodigy_host_write_guard_snapshot
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_write_guard.py
              snapshot ${CMAKE_CURRENT_BINARY_DIR}/prodigy_host_write_guard.json
   )
   add_test(
      NAME prodigy_host_write_guard_verify
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_write_guard.py
              verify ${CMAKE_CURRENT_BINARY_DIR}/prodigy_host_write_guard.json
   )
   add_test(
      NAME prodigy_host_write_guard_selftest
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_host_write_guard.py selftest
   )
   set_tests_properties(prodigy_host_write_guard_snapshot PROPERTIES
      FIXTURES_SETUP prodigy_host_write_guard TIMEOUT 60)
   set_tests_properties(prodigy_host_write_guard_verify PROPERTIES
      FIXTURES_CLEANUP prodigy_host_write_guard TIMEOUT 60)
   set_tests_properties(prodigy_host_write_guard_selftest PROPERTIES TIMEOUT 60)
   get_property(prodigy_guarded_tests DIRECTORY PROPERTY TESTS)
   foreach(prodigy_guarded_test IN LISTS prodigy_guarded_tests)
      if (NOT prodigy_guarded_test MATCHES "^prodigy_host_write_guard_(snapshot|verify)$")
         set_property(TEST ${prodigy_guarded_test} APPEND PROPERTY FIXTURES_REQUIRED prodigy_host_write_guard)
      endif()
   endforeach()
endif()

# Unit scratch lives under TMPDIR (tests/test_scratch.h), /tmp by default.
# Mothership registries stay there: on a loaded host's disk their synced
# writes ran ten times slower or timed out, and deeper paths overflowed
# sockaddr_un. The file-limits unit's multi-gigabyte owned scratch refuses a
# defaulted TMPDIR, so it and the CPU and memory fixtures get this build tree.
# A runner short of /tmp space sets TMPDIR for the whole ctest invocation.
set(PRODIGY_TEST_SCRATCH_ROOT ${CMAKE_BINARY_DIR}/test-scratch)
file(MAKE_DIRECTORY ${PRODIGY_TEST_SCRATCH_ROOT})
foreach(prodigy_scratch_test IN ITEMS prodigy_mothership_file_limits_unit prodigy_container_cpu_quota_unit
                                      prodigy_container_memory_limit_unit)
   if (TEST ${prodigy_scratch_test})
      set_property(TEST ${prodigy_scratch_test} APPEND PROPERTY ENVIRONMENT "TMPDIR=${PRODIGY_TEST_SCRATCH_ROOT}")
   endif()
endforeach()

# A Prodigy test that signals a computed pid of -1 as root kills every process
# on the machine. Tests therefore run as root only inside a private PID
# namespace whose init reaps orphans (tests/prodigy_test_pid_namespace.sh).
# CTest checks that before it starts any test, and every test executable checks
# it again when run directly.
if (PROJECT_ENABLE_TESTS)
   add_executable(prodigy_test_host_path_guard_unit tests/prodigy_test_host_path_guard_unit.cpp)
   add_test(NAME prodigy_test_host_path_guard_unit COMMAND prodigy_test_host_path_guard_unit)
   add_test(
      NAME prodigy_test_signal_contract
      COMMAND python3 -I ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_signal_contract.py ${PRODIGY_ROOT}
   )
   set_tests_properties(prodigy_test_signal_contract PROPERTIES TIMEOUT 60)
   file(WRITE ${CMAKE_BINARY_DIR}/CTestCustom.cmake
        "set(CTEST_CUSTOM_PRE_TEST \"bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_pid_namespace_check.sh\")\n")
   function(prodigy_collect_test_executables directory out)
      set(found)
      get_property(targets DIRECTORY ${directory} PROPERTY BUILDSYSTEM_TARGETS)
      get_property(tests DIRECTORY ${directory} PROPERTY TESTS)
      foreach(target IN LISTS targets)
         get_target_property(type ${target} TYPE)
         if (NOT type STREQUAL "EXECUTABLE")
            continue()
         endif()
         get_target_property(container_workload ${target} PRODIGY_CONTAINER_WORKLOAD)
         if (container_workload)
            continue()
         endif()
         get_target_property(sources ${target} SOURCES)
         if (target IN_LIST tests OR sources MATCHES "/prodigy/dev/tests/")
            list(APPEND found ${target})
         endif()
      endforeach()
      get_property(children DIRECTORY ${directory} PROPERTY SUBDIRECTORIES)
      foreach(child IN LISTS children)
         prodigy_collect_test_executables(${child} child_found)
         list(APPEND found ${child_found})
      endforeach()
      set(${out} ${found} PARENT_SCOPE)
   endfunction()
   prodigy_collect_test_executables(${CMAKE_CURRENT_SOURCE_DIR} prodigy_test_executables)
   # Product binaries run as root in the host namespace by design.
   foreach(prodigy_product_executable IN ITEMS prodigy mothership prodigy_dns_resolver)
      if (prodigy_product_executable IN_LIST prodigy_test_executables)
         message(FATAL_ERROR "the test PID namespace guard must not be linked into ${prodigy_product_executable}")
      endif()
   endforeach()
   foreach(prodigy_test_executable IN LISTS prodigy_test_executables)
      target_sources(${prodigy_test_executable} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_pid_namespace_guard.c)
   endforeach()
   execute_process(
      COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_container_workload_guard_contract.py"
              "${CMAKE_CURRENT_LIST_FILE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests" ${prodigy_test_executables}
      RESULT_VARIABLE prodigy_container_workload_guard_result
      OUTPUT_VARIABLE prodigy_container_workload_guard_output
      ERROR_VARIABLE prodigy_container_workload_guard_output
   )
   if (NOT prodigy_container_workload_guard_result EQUAL 0)
      message(FATAL_ERROR "${prodigy_container_workload_guard_output}")
   endif()
   list(LENGTH prodigy_test_executables prodigy_test_executable_count)
   message(STATUS "PID namespace guard linked into ${prodigy_test_executable_count} test executables")
endif()

# A unit given a test selector it does not know refuses to run instead of
# falling through to its full suite (tests/test_selector.h). The contract keeps
# every unit's list equal to the selectors its source compares against, and
# each unit with selectors proves the refusal: exit non-zero, no test run.
if (PROJECT_ENABLE_TESTS)
   add_test(
      NAME prodigy_test_selector_contract
      COMMAND python3 -I ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_selector_contract.py ${PRODIGY_ROOT}
   )
   set_tests_properties(prodigy_test_selector_contract PROPERTIES TIMEOUT 60)
   foreach(prodigy_selector_unit IN ITEMS
         prodigy_async_persistence_unit
         prodigy_brain_async_authority_unit
         prodigy_brain_master_uuid_unit
         prodigy_brain_replication_credentials_unit
         prodigy_container_overlay_sync_unit
         prodigy_deployments_unit
         prodigy_mothership_daemon_unit
         prodigy_mothership_pricing_unit
         prodigy_mothership_retained_recovery_unit
         prodigy_mothership_unix_connect_unit
         prodigy_mothership_virtual_datacenter_unit
         prodigy_neuron_artifact_unit
         prodigy_persistent_state_unit
         prodigy_provider_elastic_address_unit
         prodigy_provider_rack_unit
         prodigy_runtime_persistence_unit
         prodigy_switchboard_ring_publication_unit)
      if (NOT TARGET ${prodigy_selector_unit})
         continue()
      endif()
      set(prodigy_selector_variable PRODIGY_TEST_ONLY)
      if (prodigy_selector_unit STREQUAL "prodigy_mothership_daemon_unit")
         set(prodigy_selector_variable PRODIGY_MOTHERSHIP_DAEMON_UNIT_ONLY)
      endif()
      add_test(
         NAME ${prodigy_selector_unit}_unknown_selector
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_selector_refusal.sh
                 $<TARGET_FILE:${prodigy_selector_unit}> ${prodigy_selector_variable}
      )
      set_tests_properties(${prodigy_selector_unit}_unknown_selector PROPERTIES TIMEOUT 60)
   endforeach()
endif()

# ProdigyTestOwnedScratch refuses a scratch root it cannot prove is this
# user's own real directory, and deletes nothing when it refuses.
if (PROJECT_ENABLE_TESTS)
   add_executable(prodigy_test_owned_scratch_unit ${CMAKE_CURRENT_SOURCE_DIR}/tests/prodigy_test_owned_scratch_unit.cpp)
   target_include_directories(prodigy_test_owned_scratch_unit PRIVATE "${PRODIGY_ROOT}")
   target_sources(prodigy_test_owned_scratch_unit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_pid_namespace_guard.c)
   add_test(NAME prodigy_test_owned_scratch_unit COMMAND prodigy_test_owned_scratch_unit)
   set_tests_properties(prodigy_test_owned_scratch_unit PROPERTIES TIMEOUT 60)
endif()
