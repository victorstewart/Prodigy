if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Dev harness fixtures deploy generic workloads. A test cluster may also hold
# an operator's own reservations in the low IDs, so every fixture takes its ID
# and its name from the shared helper and never names an application
# literally. A line that deliberately runs a real binary marks itself with
# "# production ".
set(_tests "${PRODIGY_ROOT}/prodigy/dev/tests")
file(READ "${_tests}/prodigy_dev_discombobulator_artifact_helpers.sh" _helpers)
string(REGEX MATCH "\nPRODIGY_DEV_HARNESS_APPLICATION_ID_BASE=([0-9]+)\n" _base_line "${_helpers}")
if(NOT _base_line OR CMAKE_MATCH_1 LESS 11)
   message(FATAL_ERROR "the harness application ID base must sit above the low IDs 1-10 an operator may reserve")
endif()

file(GLOB _scripts "${_tests}/prodigy_dev_*.sh")
set(_violations "")
foreach(_script IN LISTS _scripts)
   file(STRINGS "${_script}" _lines)
   get_filename_component(_name "${_script}" NAME)
   foreach(_line IN LISTS _lines)
      if(_line MATCHES "# production ")
         continue()
      endif()
      if(_line MATCHES "^[ \t]*(local[ \t]+)?[A-Za-z_]*app(lication)?_id=[0-9]"
         OR _line MATCHES "applicationReport [^ ]+ \"?[A-Za-z]"
         OR _line MATCHES "--deploy-report-application=\"?[A-Za-z]"
         OR _line MATCHES "appID=6 ")
         string(APPEND _violations "\n  ${_name}: ${_line}")
      endif()
      # A plan names its own application with its top-level "name";
      # Mothership derives the numeric ID and rejects config.applicationID and
      # tls.applicationID in every form. Quoted JSON/Python keys never carry an
      # application ID, a symbolic application value never names one, and no
      # jq config or tls object binds one. Reservation, placement, and cancel
      # requests use unquoted jq keys bound to reserved numeric IDs.
      if(_line MATCHES "[\"']applicationID[\"'][ \t]*:[ \t]*(\\$|[0-9])"
         OR _line MATCHES "applicationID[\"']?[ \t]*:[ \t]*\\(?[\"']\\\\?\\$[{(]app"
         OR _line MATCHES "config\\.applicationID[ \t]*[=|]"
         OR _line MATCHES "(config|tls):{[^}]*applicationID")
         string(APPEND _violations "\n  ${_name}: config.applicationID or tls.applicationID in a plan: ${_line}")
      endif()
   endforeach()
endforeach()

# A script that deploys a harness ID directly through Mothership, rather than
# through the netns harness, must reserve it first.
foreach(_script IN LISTS _scripts)
   file(READ "${_script}" _body)
   get_filename_component(_name "${_script}" NAME)
   if(_body MATCHES "prodigy_dev_harness_application_id" AND _body MATCHES "\"[ \t]+deploy[ \t]+\""
      AND NOT _body MATCHES "\nif ! prodigy_dev_reserve_harness_application ")
      string(APPEND _violations "\n  ${_name}: deploys a harness application ID without prodigy_dev_reserve_harness_application")
   endif()
endforeach()

# Mothership assigns every version; the netns harness reports the one it
# assigned rather than predicting it.
file(READ "${_tests}/prodigy_dev_netns_harness.sh" _harness)
if(NOT _harness MATCHES "deploy assigned applicationID=\\[0-9\\]\\+ versionID=\\[0-9\\]\\+"
   OR NOT _harness MATCHES "MOTHERSHIP_DEPLOY label=[^\n]* version=\\\${assigned_version}")
   string(APPEND _violations "\n  prodigy_dev_netns_harness.sh: does not report the version Mothership assigned")
endif()

if(NOT _violations STREQUAL "")
   message(FATAL_ERROR "dev harness fixtures must use prodigy_dev_harness_application_id/name, not production MeshRegistry applications:${_violations}")
endif()
