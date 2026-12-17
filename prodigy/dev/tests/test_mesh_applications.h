#pragma once

// Neutral stand-ins for applications a test cluster might reserve. Prodigy
// itself names no application beyond DNS; these identities exist only in
// tests, which reserve or plan them like any operator would.

#include <services/prodigy.h>

namespace TestMesh {
#define PRODIGY_TEST_MESH_ROLE(role) \
  constexpr uint64_t role = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::role);

// A sharded all-masters store with every stateful role.
namespace ShardedA {
constexpr uint16_t applicationID = 3;
PRODIGY_TEST_MESH_ROLE(clients) PRODIGY_TEST_MESH_ROLE(siblings) PRODIGY_TEST_MESH_ROLE(cousins)
PRODIGY_TEST_MESH_ROLE(seeding) PRODIGY_TEST_MESH_ROLE(sharding)
} // namespace ShardedA

namespace ShardedB {
constexpr uint16_t applicationID = 4;
PRODIGY_TEST_MESH_ROLE(clients) PRODIGY_TEST_MESH_ROLE(siblings) PRODIGY_TEST_MESH_ROLE(cousins)
PRODIGY_TEST_MESH_ROLE(seeding) PRODIGY_TEST_MESH_ROLE(sharding)
} // namespace ShardedB

// Never-shard replicated stores.
namespace ReplicatedA {
constexpr uint16_t applicationID = 5;
PRODIGY_TEST_MESH_ROLE(clients) PRODIGY_TEST_MESH_ROLE(siblings) PRODIGY_TEST_MESH_ROLE(seeding)
} // namespace ReplicatedA

namespace ReplicatedB {
constexpr uint16_t applicationID = 2;
PRODIGY_TEST_MESH_ROLE(clients) PRODIGY_TEST_MESH_ROLE(siblings) PRODIGY_TEST_MESH_ROLE(seeding)
} // namespace ReplicatedB

// A store with a single client holder.
namespace SingleWriter {
constexpr uint16_t applicationID = 10;
PRODIGY_TEST_MESH_ROLE(clients) PRODIGY_TEST_MESH_ROLE(siblings) PRODIGY_TEST_MESH_ROLE(cousins)
PRODIGY_TEST_MESH_ROLE(seeding)
} // namespace SingleWriter

// A stateless client of the stores above.
namespace Frontend {
constexpr uint16_t applicationID = 6;
} // namespace Frontend

#undef PRODIGY_TEST_MESH_ROLE
} // namespace TestMesh
