// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

#include <networking/includes.h>
#include <services/debug.h>
#include <services/prodigy.h>
#include <prodigy/sdk/cpp/prodigy_service_role.h>

int main()
{
  using namespace MeshRegistry;
  auto matchesApplication = [](const String& name, uint16_t id) {
    const auto reverse = applicationNameMappings.find(id);
    return presetApplicationID(name) == id &&
           reverse != applicationNameMappings.end() && reverse->second.equals(name);
  };
  auto matchesService = [](const String& name, uint64_t value) {
    const auto entry = serviceMappings.find(name);
    return entry != serviceMappings.end() && entry->second == value;
  };
  if (!matchesApplication("DNS"_ctv, 1) || !matchesService("MeshRegistry::DNS::resolver"_ctv, MeshRegistry::DNS::resolver))
    return 1;

  if (presetApplicationID("missing.preset"_ctv).has_value()) return 5;

  unsigned applications = 1;
  unsigned services = 1;
#define PRODIGY_MESH_APPLICATION(app, id) \
  static_assert(MeshRegistry::app::applicationID == id); \
  if (!matchesApplication(#app, id)) return 2; \
  ++applications;
#define PRODIGY_MESH_ROLE(app, role) \
  static_assert(MeshRegistry::app::role == MeshServices::generateStatefulService( \
      MeshRegistry::app::applicationID, std::uint8_t(ProdigySDK::ServiceRole::role))); \
  if (!matchesService("MeshRegistry::" #app "::" #role, MeshRegistry::app::role)) return 3; \
  ++services;
// The probe selects an identity without adding a public application or
// service. The mapping counts below must still cover only the mesh rows.
#define PRODIGY_BASELINE_PROBE(id) static_assert(MeshRegistry::sourceBaselineProbeID == (id));
#ifdef PRODIGY_MESH_PRESET_MANIFEST
#include PRODIGY_MESH_PRESET_MANIFEST
#else
#include <services/mesh.presets.compat.inc>
#endif
#ifdef PRODIGY_BASELINE_PROBE_PRESENT
  static_assert(sourceBaselineProbeDeclared);
  static_assert(sizeof(ReservedApplicationID<sourceBaselineProbeID>) > 0);
  if (applicationNameMappings.find(sourceBaselineProbeID) != applicationNameMappings.end()) return 6;
#else
  static_assert(!sourceBaselineProbeDeclared);
#endif
#if !defined(PRODIGY_MESH_PRESET_MANIFEST) || !defined(PRODIGY_BASELINE_PROBE_PRESENT)
  static_assert(MeshRegistry::sourceBaselineProbeID == 11);
#endif
#undef PRODIGY_BASELINE_PROBE_PRESENT
#undef PRODIGY_BASELINE_PROBE
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
  return applicationIDMappings.size() == applications && applicationNameMappings.size() == applications &&
         serviceMappings.size() == services ? 0 : 4;
}
