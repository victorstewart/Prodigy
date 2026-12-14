if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Every TidesDB store Prodigy writes keeps its values inline in the klog, and
# prodigy/tidesdb.inline.store.h is the one owner of that rule.  TidesDB 10.2
# value-log reclaim races a concurrent flush and unlinks segments that
# acknowledged writes still name, so no production column family may be opened
# with value separation on.  The Basics wrapper creates a missing family with
# the default (separating) config, so every production handle goes through an
# owner that declares its families and prepares them inline first.

set(_owner_relative "prodigy/tidesdb.inline.store.h")
set(_owner "${PRODIGY_ROOT}/${_owner_relative}")
file(READ "${_owner}" _owner_text)
file(READ "${PRODIGY_ROOT}/prodigy/private.tidesdb.h" _private)
file(READ "${PRODIGY_ROOT}/prodigy/persistent.state.h" _persistent)

function(_require text needle why)
   string(FIND "${text}" "${needle}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "${why}: missing `${needle}`")
   endif()
endfunction()

function(_forbid text needle why)
   string(FIND "${text}" "${needle}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "${why}: found `${needle}`")
   endif()
endfunction()

_require("${_owner_text}" "config.keep_values_inline = 1;" "the owner's family config must keep values inline")
_require("${_owner_text}" "int rc = openStore(path, true, &db);" "an in-place conversion must open with value-log reclaim disabled")

# Production sources: everything outside the dev tree.
file(GLOB_RECURSE _sources
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.hpp" "${PRODIGY_ROOT}/prodigy/*.c" "${PRODIGY_ROOT}/prodigy/*.cpp"
   "${PRODIGY_ROOT}/switchboard/*.h" "${PRODIGY_ROOT}/switchboard/*.cpp"
   "${PRODIGY_ROOT}/services/*.h" "${PRODIGY_ROOT}/services/*.cpp"
   "${PRODIGY_ROOT}/networking/*.h" "${PRODIGY_ROOT}/networking/*.cpp")
foreach(_source IN LISTS _sources)
   file(RELATIVE_PATH _name "${PRODIGY_ROOT}" "${_source}")
   if(_name MATCHES "^prodigy/dev/")
      continue()
   endif()
   file(READ "${_source}" _text)
   if(NOT _name STREQUAL _owner_relative)
      foreach(_call IN ITEMS "tidesdb_open(" "tidesdb_create_column_family(" "tidesdb_default_column_family_config(" "tidesdb_cf_update_runtime_config(")
         _forbid("${_text}" "${_call}" "${_name} must create and configure TidesDB families only through ${_owner_relative}")
      endforeach()
   endif()
   if(NOT _name STREQUAL "prodigy/private.tidesdb.h" AND NOT _name STREQUAL "prodigy/mothership/mothership.tidesdb.inline.store.h")
      _forbid("${_text}" "public TidesDB" "${_name} must hold a TidesDB store through ProdigyPrivateTidesDB or MothershipInlineTidesDB")
   endif()
   # One read-only exception: the offline DNS recovery reader opens a removed
   # Brain's public state to read one record and never writes a value.
   if(NOT _name STREQUAL "prodigy/mothership/mothership.cluster.remove.h")
      string(REGEX MATCH "(^|[^A-Za-z0-9_:])TidesDB [A-Za-z_][A-Za-z0-9_]*[({]" _direct "${_text}")
      if(_direct)
         message(FATAL_ERROR "${_name} must not hold a bare Basics TidesDB handle, whose families separate values: ${_direct}")
      endif()
   endif()
endforeach()

# The Brain's private stores declare their families and prepare them inline.
_forbid("${_private}" "using TidesDB::TidesDB;" "ProdigyPrivateTidesDB must take its declared families")
_require("${_private}" "ProdigyInlineTidesDBStore::prepare(" "ProdigyPrivateTidesDB must prepare its families inline")
_require("${_private}" "declared(columnFamilyName, failure) && preparePrivateDirectory(failure) && TidesDB::write("
         "ProdigyPrivateTidesDB must refuse an undeclared family")
_require("${_persistent}" "snapshotFlushBytes, {bootColumnFamily, brainColumnFamily}};" "the persistent state stores must declare their families")

message(STATUS "tidesdb inline owner contract ok")
