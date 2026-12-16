PRODIGY_MESH_APPLICATION(Pulse, 2)
PRODIGY_MESH_ROLE(Pulse, clients)
PRODIGY_MESH_ROLE(Pulse, siblings)
PRODIGY_MESH_ROLE(Pulse, seeding)

PRODIGY_MESH_APPLICATION(Truth, 10)
PRODIGY_MESH_ROLE(Truth, clients)
PRODIGY_MESH_ROLE(Truth, siblings)
PRODIGY_MESH_ROLE(Truth, cousins)
PRODIGY_MESH_ROLE(Truth, seeding)

PRODIGY_MESH_APPLICATION(Hot, 3)
PRODIGY_MESH_ROLE(Hot, clients)
PRODIGY_MESH_ROLE(Hot, siblings)
PRODIGY_MESH_ROLE(Hot, cousins)
PRODIGY_MESH_ROLE(Hot, seeding)
PRODIGY_MESH_ROLE(Hot, sharding)

PRODIGY_MESH_APPLICATION(Cold, 4)
PRODIGY_MESH_ROLE(Cold, clients)
PRODIGY_MESH_ROLE(Cold, siblings)
PRODIGY_MESH_ROLE(Cold, cousins)
PRODIGY_MESH_ROLE(Cold, seeding)
PRODIGY_MESH_ROLE(Cold, sharding)

PRODIGY_MESH_APPLICATION(Radar, 5)
PRODIGY_MESH_ROLE(Radar, clients)
PRODIGY_MESH_ROLE(Radar, siblings)
PRODIGY_MESH_ROLE(Radar, seeding)

PRODIGY_MESH_APPLICATION(Nametag, 6)

PRODIGY_MESH_APPLICATION(Telnyx, 7)
PRODIGY_MESH_ROLE(Telnyx, clients)

PRODIGY_MESH_APPLICATION(AppleNotifs, 8)
PRODIGY_MESH_ROLE(AppleNotifs, clients)

PRODIGY_MESH_APPLICATION(Timezone, 9)
PRODIGY_MESH_ROLE(Timezone, clients)

// The source baseline qualifies these deployments together. Only the
// Mothership report reader expands the site and store requirements.
#if defined(PRODIGY_BASELINE_SITE) && defined(PRODIGY_BASELINE_STORE)
#define PRODIGY_BASELINE_PRESENT
PRODIGY_BASELINE_SITE(remote, vultr, "ewr", 3)
PRODIGY_BASELINE_STORE(pulse, graph, 1, allMasters)
PRODIGY_BASELINE_STORE(hot, kv, declaredGroups, allMasters)
PRODIGY_BASELINE_STORE(cold, kv, declaredGroups, allMasters)
PRODIGY_BASELINE_STORE(radar, graph, 1, allMasters)
PRODIGY_BASELINE_STORE(truth, truth, 1, singleWriter)
#endif

// Bind the fixed command fields to this product's application names.
// A mesh-only manifest inherits these names but resolves its own IDs.
#ifdef PRODIGY_BASELINE_APPLICATION
#define PRODIGY_BASELINE_APPLICATIONS_PRESENT
PRODIGY_BASELINE_APPLICATION(hot, Hot)
PRODIGY_BASELINE_APPLICATION(cold, Cold)
PRODIGY_BASELINE_APPLICATION(radar, Radar)
PRODIGY_BASELINE_APPLICATION(pulse, Pulse)
PRODIGY_BASELINE_APPLICATION(truth, Truth)
#endif

// The source probe has an identity but publishes no mesh service.
#ifdef PRODIGY_BASELINE_PROBE
#define PRODIGY_BASELINE_PROBE_PRESENT
PRODIGY_BASELINE_PROBE(11)
#endif
