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
    const auto forward = applicationIDMappings.find(name);
    const auto reverse = applicationNameMappings.find(id);
    return forward != applicationIDMappings.end() && forward->second == id &&
           reverse != applicationNameMappings.end() && reverse->second.equals(name);
  };
  auto matchesService = [](const String& name, uint64_t value) {
    const auto entry = serviceMappings.find(name);
    return entry != serviceMappings.end() && entry->second == value;
  };
  if (!matchesApplication("DNS"_ctv, 1) || !matchesService("MeshRegistry::DNS::resolver"_ctv, MeshRegistry::DNS::resolver))
    return 1;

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
#ifdef PRODIGY_MESH_PRESET_MANIFEST
#include PRODIGY_MESH_PRESET_MANIFEST
#else
#include <services/mesh.presets.compat.inc>
#endif
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
  return applicationIDMappings.size() == applications && applicationNameMappings.size() == applications &&
         serviceMappings.size() == services ? 0 : 4;
}
