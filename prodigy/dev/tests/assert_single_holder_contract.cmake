if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# The single holder is derived from stateful.writerMode alone (allMasters, or
# not): there is no plan key for it.  The controller names no database role
# beyond that mode (no writer or master vocabulary: the holder is whoever
# Prodigy pairs other applications with) and never selects behaviour by an
# application number; it only tells a subscriber of another application from
# one of the member's own application.
set(_files
   "prodigy/single.holder.wire.h"
   "prodigy/brain/single.holder.h")
set(_violations "")
foreach(_relative IN LISTS _files)
   set(_path "${PRODIGY_ROOT}/${_relative}")
   if(NOT EXISTS "${_path}")
      list(APPEND _violations "${_relative}: missing")
      continue()
   endif()
   file(STRINGS "${_path}" _lines)
   set(_number 0)
   foreach(_line IN LISTS _lines)
      math(EXPR _number "${_number} + 1")
      string(REGEX REPLACE "StatefulWriterMode|writerMode|localSingleWriter|allMasters" "" _stripped "${_line}")
      string(TOLOWER "${_stripped}" _lower)
      if(_lower MATCHES "writer|master")
         list(APPEND _violations "${_relative}:${_number}: database-role vocabulary: ${_line}")
      endif()
      if(_line MATCHES "applicationID *[!=<>]=? *[0-9]|applicationOf|>> *48|applicationName")
         list(APPEND _violations "${_relative}:${_number}: application number in single-holder code: ${_line}")
      endif()
   endforeach()
endforeach()

# Mesh activation goes through the one gate, and the holder is chosen at
# random among the eligible members.
file(READ "${PRODIGY_ROOT}/prodigy/brain/mesh.h" _mesh)
foreach(_method IN ITEMS advertise logAdvertisement createPairing)
   if(NOT _mesh MATCHES "void ${_method}\\([^)]*\\)[ \r\n]*\\{[^{}]*advertiser->advertisementGated\\(service\\)")
      list(APPEND _violations "prodigy/brain/mesh.h: ${_method} must consult advertisementGated before activation")
   endif()
endforeach()
if(NOT _mesh MATCHES "advertiser->advertisementGatedTo\\(subscriber\\)")
   list(APPEND _violations "prodigy/brain/mesh.h: every pairing must consult the advertiser's advertisementGatedTo(subscriber)")
endif()
file(READ "${PRODIGY_ROOT}/prodigy/brain/single.holder.h" _controller)
if(NOT _controller MATCHES "subscriber->applicationID == advertiser->applicationID")
   list(APPEND _violations "prodigy/brain/single.holder.h: the gate must exempt subscribers of the member's own application")
endif()
if(NOT _controller MATCHES "singleHolderRandom\\(\\) % candidates.size\\(\\)")
   list(APPEND _violations "prodigy/brain/single.holder.h: the holder must be chosen at random among the candidates")
endif()

# No plan key: the writer mode is the only signal.
foreach(_relative IN ITEMS "prodigy/types.h" "prodigy/mothership/mothership.cpp"
        "prodigy/mothership/mothership.deployment.plan.helpers.h" "prodigy/deployment.plan.admission.h"
        "prodigy/brain/brain.h" "prodigy/brain/deployments.h")
   file(READ "${PRODIGY_ROOT}/${_relative}" _text)
   if(_text MATCHES "singleHolderAdvertisements|singleHolderServices")
      list(APPEND _violations "${_relative}: the retired singleHolderAdvertisements plan surface is back")
   endif()
endforeach()

if(_violations)
   list(JOIN _violations "\n" _report)
   message(FATAL_ERROR "single-holder contract violations:\n${_report}")
endif()
message(STATUS "single-holder contract holds")
