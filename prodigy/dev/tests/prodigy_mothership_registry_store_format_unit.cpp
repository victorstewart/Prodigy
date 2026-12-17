// The Mothership daemon opens each TidesDB control store once.  These tests
// prove the stores no longer gain a value-log segment per open (which locked a
// production registry out at TidesDB's 4096-segment cap) and that existing
// separated stores, including one already at the cap, are repaired exactly.
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.provider.credentials.h>
#include <prodigy/mothership/mothership.acme.accounts.h>
#include <services/debug.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

namespace {

struct TestSuite {
  int failed = 0;
  void expect(bool condition, const char *name)
  {
    std::fprintf(condition ? stdout : stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) failed += 1;
  }
};

using Records = std::map<std::string, std::map<std::string, std::string>>;

uint64_t segments(const std::string& path)
{
  std::vector<MothershipInlineTidesDBStore::Segment> list;
  std::string why;
  return MothershipInlineTidesDBStore::listSegments(path, list, why) ? MothershipInlineTidesDBStore::occupiedSegmentCount(list) : UINT64_MAX;
}

int openRaw(const std::string& path, tidesdb_t **db)
{
  return MothershipInlineTidesDBStore::openStore(path, false, db);
}

bool put(tidesdb_t *db, const char *family, const std::string& key, const std::string& value)
{
  tidesdb_column_family_t *cf = tidesdb_get_column_family(db, family);
  if (cf == nullptr)
  {
    tidesdb_column_family_config_t config = tidesdb_default_column_family_config();
    if (tidesdb_create_column_family(db, family, &config) != TDB_SUCCESS) return false;
    cf = tidesdb_get_column_family(db, family);
  }
  tidesdb_txn_t *txn = nullptr;
  if (cf == nullptr || tidesdb_txn_begin(db, &txn) != TDB_SUCCESS) return false;
  int rc = tidesdb_txn_put(txn, cf, reinterpret_cast<const uint8_t *>(key.data()), key.size(),
                           reinterpret_cast<const uint8_t *>(value.data()), value.size(), 0);
  rc = rc == TDB_SUCCESS ? tidesdb_txn_commit(txn) : rc;
  tidesdb_txn_free(txn);
  return rc == TDB_SUCCESS;
}

bool erase(tidesdb_t *db, const char *family, const std::string& key)
{
  tidesdb_column_family_t *cf = tidesdb_get_column_family(db, family);
  tidesdb_txn_t *txn = nullptr;
  if (cf == nullptr || tidesdb_txn_begin(db, &txn) != TDB_SUCCESS) return false;
  int rc = tidesdb_txn_delete(txn, cf, reinterpret_cast<const uint8_t *>(key.data()), key.size());
  rc = rc == TDB_SUCCESS ? tidesdb_txn_commit(txn) : rc;
  tidesdb_txn_free(txn);
  return rc == TDB_SUCCESS;
}

bool snapshot(const std::string& path, Records& records, bool *allInline = nullptr)
{
  records.clear();
  tidesdb_t *db = nullptr;
  if (openRaw(path, &db) != TDB_SUCCESS) return false;
  std::vector<std::string> families;
  std::string why;
  bool ok = MothershipInlineTidesDBStore::listFamilies(db, families, why);
  if (allInline) *allInline = true;
  for (const std::string& family : families)
  {
    tidesdb_column_family_t *cf = tidesdb_get_column_family(db, family.c_str());
    bool keepsInline = false;
    if (allInline && (MothershipInlineTidesDBStore::familyInline(cf, keepsInline) != TDB_SUCCESS || !keepsInline)) *allInline = false;
    tidesdb_txn_t *txn = nullptr;
    tidesdb_iter_t *iter = nullptr;
    auto& out = records[family];
    if (!ok || tidesdb_txn_begin(db, &txn) != TDB_SUCCESS || tidesdb_iter_new(txn, cf, &iter) != TDB_SUCCESS) { ok = false; break; }
    (void)tidesdb_iter_seek_to_first(iter);
    while (tidesdb_iter_valid(iter))
    {
      uint8_t *key = nullptr, *value = nullptr;
      size_t keySize = 0, valueSize = 0;
      if (tidesdb_iter_key_value(iter, &key, &keySize, &value, &valueSize) != TDB_SUCCESS) { ok = false; break; }
      out[std::string(reinterpret_cast<char *>(key), keySize)] = std::string(reinterpret_cast<char *>(value), valueSize);
      tidesdb_free(key);
      tidesdb_free(value);
      if (tidesdb_iter_next(iter) != TDB_SUCCESS) break;
    }
    tidesdb_iter_free(iter);
    (void)tidesdb_txn_rollback(txn);
    tidesdb_txn_free(txn);
  }
  (void)tidesdb_close(db);
  return ok;
}

std::string filled(size_t size, uint64_t seed)
{
  std::string value(size, '\0');
  uint64_t state = seed * 0x9e3779b97f4a7c15ull + 1;
  for (char& byte : value) { state ^= state << 13; state ^= state >> 7; state ^= state << 17; byte = char('a' + state % 26); }
  return value;
}

std::vector<std::string> backups(const std::string& path)
{
  std::vector<std::string> found;
  const std::filesystem::path store(path);
  const std::string prefix = store.filename().string() + ".pre-inline-";
  for (const auto& entry : std::filesystem::directory_iterator(store.parent_path()))
    if (entry.path().filename().string().rfind(prefix, 0) == 0) found.push_back(entry.path().string());
  return found;
}

// One Mothership-style command against a legacy (value-separating) store:
// open, overwrite a hot 8 KiB record, add one more 2 KiB record, close.
bool legacyCycle(const std::string& path, uint32_t cycle)
{
  tidesdb_t *db = nullptr;
  if (openRaw(path, &db) != TDB_SUCCESS) return false;
  bool ok = put(db, "clusters", "hot", filled(8192, cycle)) &&
      put(db, "clusters_by_uuid", "k" + std::to_string(cycle), filled(2048, 100000 + cycle)) &&
      put(db, "legacy_undeclared", "small" + std::to_string(cycle % 7), filled(64, cycle));
  if (cycle == 0) ok = ok && put(db, "clusters", "pinned", filled(8192, 424242)) && put(db, "clusters", "tiny", "x");
  if (cycle > 0 && cycle % 10 == 0) ok = ok && erase(db, "clusters_by_uuid", "k" + std::to_string(cycle - 5));
  (void)tidesdb_close(db);
  return ok;
}

MothershipProdigyCluster largeCluster(uint32_t cycle)
{
  MothershipProdigyCluster cluster = {};
  cluster.name = "store-format"_ctv;
  cluster.deploymentMode = MothershipClusterDeploymentMode::local;
  cluster.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/tmp/prodigy-store-format.sock"_ctv});
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = "local-dev"_ctv;
  schema.kind = MachineConfig::MachineKind::bareMetal;
  cluster.machineSchemas.push_back(schema);
  cluster.bgp.specified = true;
  cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  cluster.lastRefreshMs = cycle;
  // A refresh failure is persisted verbatim on status reports; 8 KiB makes the
  // record several times the 1 KiB value-separation threshold.
  const std::string failure = filled(8192, cycle);
  cluster.lastRefreshFailure.assign(failure.c_str());
  return cluster;
}

void testRegistryManyOpensStayBounded(TestSuite& suite, const std::string& root, uint32_t cycles)
{
  const std::string path = root + "/clusters";
  String dbPath; dbPath.assign(path.c_str());
  bool created = false, bounded = true, persisted = true;
  uint64_t worst = 0;
  String failure;
  for (uint32_t cycle = 0; cycle < cycles; ++cycle)
  {
    // One command: a fresh registry object opens, persists, and closes the store.
    MothershipClusterRegistry registry(dbPath);
    MothershipProdigyCluster cluster = largeCluster(cycle);
    if (!created)
    {
      created = registry.createCluster(cluster, nullptr, &failure);
      persisted = persisted && created;
    }
    else
    {
      MothershipProdigyCluster stored = {};
      persisted = persisted && registry.getCluster(cluster.name, stored, &failure);
      stored.lastRefreshMs = cluster.lastRefreshMs;
      stored.lastRefreshFailure = cluster.lastRefreshFailure;
      persisted = persisted && registry.upsertCluster(stored, nullptr, &failure);
    }
    if (!persisted) { std::fprintf(stderr, "cycle %u: %s\n", cycle, failure.c_str()); break; }
    if ((cycle + 1) % 50 == 0 || cycle + 1 == cycles)
    {
      const uint64_t count = segments(path);
      worst = std::max(worst, count);
      if (count > 2) { bounded = false; std::fprintf(stderr, "cycle %u: %llu value-log segments\n", cycle, (unsigned long long)count); break; }
    }
  }
  suite.expect(persisted, "registry persists an 8 KiB cluster record on every simulated command");
  suite.expect(bounded && worst <= 2, "registry value-log segment count stays bounded across many opens");

  MothershipProdigyCluster stored = {};
  {
    MothershipClusterRegistry registry(dbPath);
    const std::string expected = filled(8192, cycles - 1);
    suite.expect(registry.getCluster("store-format"_ctv, stored, &failure) &&
                     std::string(stored.lastRefreshFailure.c_str(), stored.lastRefreshFailure.size()) == expected,
                 "registry still opens and returns the last record");
  }
  Records records;
  bool allInline = false;
  suite.expect(snapshot(path, records, &allInline) && allInline &&
                   records.size() == MothershipClusterRegistry::registryColumnFamilies().size(),
               "every registry column family is created inline");
}

void testProviderCredentialsStayBounded(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/provider_credentials";
  String dbPath; dbPath.assign(path.c_str());
  bool ok = true;
  String failure;
  for (uint32_t cycle = 0; cycle < 120 && ok; ++cycle)
  {
    MothershipProviderCredentialRegistry registry(dbPath);
    MothershipProviderCredential credential = {};
    credential.name = "gcp-service-account"_ctv;
    credential.provider = MothershipClusterProvider::aws;
    const std::string material = filled(4096, cycle);
    credential.material.assign(material.c_str());
    ok = registry.upsertCredential(credential, nullptr, &failure);
    if (!ok) std::fprintf(stderr, "credential cycle %u: %s\n", cycle, failure.c_str());
  }
  suite.expect(ok && segments(path) <= 2, "provider credential store stays bounded across many opens");
}

void testLegacyStoreRewrite(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/legacy";
  bool built = true;
  for (uint32_t cycle = 0; cycle < 300 && built; ++cycle) built = legacyCycle(path, cycle);
  const uint64_t before = segments(path);
  Records expected;
  suite.expect(built && before >= 250 && snapshot(path, expected), "legacy separated store accumulates one segment per open");

  String dbPath; dbPath.assign(path.c_str());
  std::vector<std::string> declared = MothershipClusterRegistry::registryColumnFamilies();
  MothershipInlineTidesDBReport report = {};
  String failure;
  {
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, declared);
    const bool prepared = db.prepare(&failure, false, &report);
    if (!prepared) std::fprintf(stderr, "rewrite: %s\n", failure.c_str());
    String pinned;
    suite.expect(prepared && report.rewritten && !report.mergedAtCap, "legacy store with value-log history is rewritten");
    suite.expect(db.read("clusters"_ctv, "pinned"_ctv, pinned, &failure) &&
                     std::string(pinned.c_str(), pinned.size()) == filled(8192, 424242),
                 "record written by the first open survives the rewrite");
  }
  Records actual;
  bool allInline = false;
  suite.expect(snapshot(path, actual, &allInline), "rewritten store opens");
  // The rewrite adds the declared families, empty; every legacy family keeps its exact records.
  bool identical = true;
  for (const auto& [family, rows] : expected) identical = identical && actual.count(family) && actual[family] == rows;
  for (const auto& [family, rows] : actual) identical = identical && (expected.count(family) || rows.empty());
  suite.expect(identical && actual.count("legacy_undeclared") && expected["clusters_by_uuid"].size() > 250,
               "every family and record is identical after the rewrite");
  suite.expect(allInline, "every rewritten family keeps values inline");
  suite.expect(segments(path) <= 2 && report.segmentsAfter <= 2, "rewritten store has a bounded value log");
  const std::vector<std::string> kept = backups(path);
  Records backup;
  suite.expect(kept.size() == 1 && segments(kept[0]) == before && snapshot(kept[0], backup) && backup == expected,
               "old store is kept intact as a timestamped backup");

  bool bounded = true;
  for (uint32_t cycle = 0; cycle < 200 && bounded; ++cycle)
  {
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, declared);
    bounded = db.write("clusters"_ctv, "hot"_ctv, String(filled(8192, cycle + 7).c_str()), &failure);
  }
  suite.expect(bounded && segments(path) <= 2 && backups(path).size() == 1, "repaired store stays bounded and is not rewritten again");
}

void testSmallLegacyStoreConvertedInPlace(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/small-legacy";
  bool built = true;
  for (uint32_t cycle = 0; cycle < 5 && built; ++cycle) built = legacyCycle(path, cycle);
  const uint64_t before = segments(path);
  Records expected;
  suite.expect(built && before >= 4 && before <= mothershipInlineTidesDBRewriteSegmentThreshold && snapshot(path, expected),
               "small legacy store has a few separated segments");
  String dbPath; dbPath.assign(path.c_str());
  std::vector<std::string> declared = MothershipClusterRegistry::registryColumnFamilies();
  MothershipInlineTidesDBReport report = {};
  String failure;
  bool ok = true;
  {
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, declared);
    ok = db.prepare(&failure, false, &report);
  }
  Records actual;
  bool allInline = false;
  suite.expect(ok && !report.rewritten && report.familiesConverted == 3 && backups(path).empty() &&
                   snapshot(path, actual, &allInline) && allInline,
               "small legacy store is switched to inline in place without a rewrite");
  bool identical = true;
  for (const auto& [family, rows] : expected) identical = identical && actual[family] == rows;
  suite.expect(identical, "in-place conversion preserves every record");
  for (uint32_t cycle = 0; cycle < 150 && ok; ++cycle)
  {
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, declared);
    ok = db.write("clusters"_ctv, "hot"_ctv, String(filled(8192, cycle + 11).c_str()), &failure);
  }
  suite.expect(ok && segments(path) <= before + 1, "converted store stops gaining a segment per open");
}

// Reproduces the production lockout: a store whose sealed segments fill every
// slot cannot be opened by TidesDB at all.  Older segments are padded with
// copies of the newest one (identical ids and bytes) to reach the cap quickly.
void testStoreAtSegmentCapRepaired(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/at-cap";
  bool built = true;
  for (uint32_t cycle = 0; cycle < 40 && built; ++cycle) built = legacyCycle(path, cycle);
  Records expected;
  built = built && snapshot(path, expected);
  std::vector<MothershipInlineTidesDBStore::Segment> list;
  std::string why;
  built = built && MothershipInlineTidesDBStore::listSegments(path, list, why);
  // Drop the empty active segment the last open left behind.
  for (const auto& segment : list) if (segment.size <= 8) std::filesystem::remove(path + "/" + segment.name);
  built = built && MothershipInlineTidesDBStore::listSegments(path, list, why) && !list.empty();
  const MothershipInlineTidesDBStore::Segment newest = built ? list.back() : MothershipInlineTidesDBStore::Segment {};
  for (uint64_t number = newest.number + 1; built && segments(path) < mothershipTidesDBValueLogSegmentCap; ++number)
  {
    char name[64];
    std::snprintf(name, sizeof(name), "%012llu.vlog", (unsigned long long)number);
    std::error_code error;
    built = std::filesystem::copy_file(path + "/" + newest.name, path + "/" + name, error);
  }
  tidesdb_t *db = nullptr;
  const int lockedOut = built ? openRaw(path, &db) : TDB_SUCCESS;
  if (db) (void)tidesdb_close(db);
  suite.expect(built && segments(path) == mothershipTidesDBValueLogSegmentCap && lockedOut != TDB_SUCCESS,
               "store at the 4096-segment cap cannot be opened by TidesDB");

  String dbPath; dbPath.assign(path.c_str());
  MothershipInlineTidesDBReport report = {};
  String failure;
  bool prepared = false;
  {
    MothershipInlineTidesDB store(dbPath, TidesDB::Durability::full, MothershipClusterRegistry::registryColumnFamilies());
    prepared = store.prepare(&failure, false, &report);
    if (!prepared) std::fprintf(stderr, "at cap: %s\n", failure.c_str());
  }
  Records actual;
  bool allInline = false;
  suite.expect(prepared && report.rewritten && report.mergedAtCap && snapshot(path, actual, &allInline) && allInline,
               "locked-out store is repaired automatically on the next open");
  bool identical = true;
  for (const auto& [family, rows] : expected) identical = identical && actual[family] == rows;
  suite.expect(identical && segments(path) <= 2, "locked-out store keeps every record and a bounded value log");
  const std::vector<std::string> kept = backups(path);
  suite.expect(kept.size() == 1 && segments(kept[0]) == mothershipTidesDBValueLogSegmentCap, "locked-out store is kept byte-for-byte as a backup");
}

// The ACME account store is opened on every account and cluster command, so
// it is an inline Mothership store like the others: its family is created
// inline, an older value-separating store is converted in place, and the
// explicit repair (repairRegistryStore --rewrite) rewrites it with a backup.
void testACMEAccountStoreInline(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/acme_accounts";
  String dbPath; dbPath.assign(path.c_str());
  String failure;
  bool ok = true;
  for (uint32_t cycle = 0; cycle < 120 && ok; ++cycle)
  {
    MothershipACMEAccountRegistry registry(dbPath);
    MothershipACMEAccount account = {};
    account.name = "letsencrypt-ops"_ctv;
    account.accountEmail.assign((cycle % 2 == 0) ? "ops@example.com" : "security@example.com");
    account.termsAgreed = true;
    ok = cycle == 0 ? registry.createAccount(account, nullptr, nullptr, &failure)
                    : registry.updateAccount(account, nullptr, nullptr, &failure);
    if (!ok) std::fprintf(stderr, "acme account cycle %u: %s\n", cycle, failure.c_str());
  }
  Records records;
  bool allInline = false;
  suite.expect(ok && segments(path) <= 2 && snapshot(path, records, &allInline) && allInline &&
                   records.size() == 1 && records["acme_accounts"].size() == 1,
               "ACME account store is created inline and stays bounded across many opens");

  // A store whose family was created by the plain wrapper separates values.
  const std::string legacyPath = root + "/acme_accounts-legacy";
  MothershipACMEAccount legacyAccount = {};
  legacyAccount.name = "legacy-ops"_ctv;
  legacyAccount.accountEmail = "ops@example.com"_ctv;
  legacyAccount.termsAgreed = true;
  String legacyValue = {};
  BitseryEngine::serialize(legacyValue, legacyAccount);
  bool built = true;
  for (uint32_t cycle = 0; cycle < 4 && built; ++cycle)
  {
    tidesdb_t *db = nullptr;
    built = openRaw(legacyPath, &db) == TDB_SUCCESS &&
        put(db, "acme_accounts", "legacy-ops", std::string(reinterpret_cast<const char *>(legacyValue.data()), legacyValue.size())) &&
        put(db, "acme_accounts", "padding", filled(4096, cycle));
    if (db) (void)tidesdb_close(db);
  }
  Records expected;
  bool legacyInline = true;
  suite.expect(built && snapshot(legacyPath, expected, &legacyInline) && !legacyInline,
               "legacy ACME account store separates values");

  String legacyDBPath; legacyDBPath.assign(legacyPath.c_str());
  MothershipInlineTidesDBReport report = {};
  MothershipACMEAccount loaded = {};
  {
    MothershipACMEAccountRegistry registry(legacyDBPath);
    ok = registry.prepareStore(report, false, &failure) && registry.getAccount("legacy-ops"_ctv, loaded, &failure);
  }
  Records actual;
  allInline = false;
  suite.expect(ok && !report.rewritten && report.familiesConverted == 1 && loaded.sameContact(legacyAccount) &&
                   snapshot(legacyPath, actual, &allInline) && allInline && actual == expected,
               "legacy ACME account store is converted to inline in place");

  report = {};
  {
    MothershipACMEAccountRegistry registry(legacyDBPath);
    ok = registry.prepareStore(report, true, &failure) && registry.getAccount("legacy-ops"_ctv, loaded, &failure);
  }
  suite.expect(ok && report.rewritten && backups(legacyPath).size() == 1 && loaded.sameContact(legacyAccount) &&
                   snapshot(legacyPath, actual, &allInline) && allInline && actual == expected,
               "forced ACME account store repair rewrites it and keeps a backup");
}

// Digests measured with the original V5 and nested V15 serializers. The
// first is persisted in pending membership cleanup operations. The second
// covers the storage layout, including both fields appended after V13.
void testClusterRecordDigests(TestSuite& suite)
{
  MothershipProdigyCluster desired = {};
  desired.name.assign("digest-shape"_ctv);
  desired.clusterUUID = (uint128_t(0x1234) << 64) | 0x5678;
  desired.deploymentMode = MothershipClusterDeploymentMode::local;
  desired.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
  desired.lastRefreshMs = 99;
  desired.lastRefreshFailure.assign("observation"_ctv);
  for (uint32_t index = 0; index < 2; ++index)
  {
    MothershipProdigyClusterMachine& machine = desired.machines.emplace_back();
    machine.uuid = uint128_t(0xa0 + index);
    machine.rackUUID = 7 + index;
  }
  String digest = {}, failure = {};
  const bool hashed = mothershipLocalMembershipDesiredSpecDigest(desired, digest, failure);
  suite.expect(hashed && digest.equals("d42fd02bae6c6778bb9fd9d7d29356e0e9f5c328102d26fa5a4043b6806d4cbb"_ctv),
               "local_membership_digest_shape_hashes_as_the_v5_record");

  MothershipProdigyClusterRecordV15 record = {};
  record.cluster = desired;
  record.internalTransportProfile = desired.internalTransportProfile;
  record.spareMachineCount = 3;
  record.acmeAccountName.assign("test-account"_ctv);
  record.osUpdate.osID.assign("ubuntu"_ctv);
  record.osUpdate.osVersionID.assign("26.04"_ctv);
  record.osUpdate.cadenceMs = 2'000;
  record.osUpdate.commandRebootDeadlineMs = 90'000;
  for (const auto& machine : desired.machines)
  {
    record.adoptedMachineUUIDs.push_back(machine.uuid);
    record.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
  }
  String bytes = {}, payloadDigest = {};
  suite.expect(BitseryEngine::serialize(bytes, record) &&
                   prodigyComputeSHA256Hex(bytes.data(), bytes.size(), payloadDigest) &&
                   payloadDigest.equals("e3ab09d2fe9e974ce092e6b19d856e246f673e623d4032957d38a543c490ba9e"_ctv),
               "cluster_record_v15_preserves_existing_bytes");
}

// Mothership reads only version 15 cluster records. A record of any older
// version, from before named ACME accounts (V2 through V10) or from the
// retired cross-cluster mode (V10 through V12), fails closed and names its
// version rather than being misread.
void testRetiredClusterRecordVersionsRefused(TestSuite& suite, const std::string& root)
{
  MothershipProdigyCluster cluster = largeCluster(7);
  cluster.clusterUUID = uint128_t(0xACC0);
  String current = {};
  {
    String dbPath; dbPath.assign((root + "/retired-record-source").c_str());
    String failure = {};
    if (!MothershipClusterRegistry(dbPath).upsertCluster(cluster, nullptr, &failure))
      std::fprintf(stderr, "retired-record source upsert: %s\n", failure.c_str());
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, MothershipClusterRegistry::registryColumnFamilies());
    (void)db.read("clusters"_ctv, cluster.name, current, &failure);
  }
  const std::string v15Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n";
  if (current.size() <= v15Header.size() || std::memcmp(current.data(), v15Header.data(), v15Header.size()) != 0)
  {
    suite.expect(false, "retired version test has a V15 source payload");
    return;
  }
  bool allRefused = true;
  for (uint32_t version = 2; version <= 14; ++version)
  {
    String dbPath; dbPath.assign((root + "/retired-record-v" + std::to_string(version)).c_str());
    String encoded = {};
    encoded.snprintf<"PRODIGY-MOTHERSHIP-CLUSTER\nversion={itoa}\n\n"_ctv>(uint64_t(version));
    encoded.append(current.data() + v15Header.size(), current.size() - v15Header.size());
    String failure = {}, expected = {};
    expected.snprintf<"cluster record version {itoa} is unsupported. Mothership reads version 15 only. Recreate the cluster"_ctv>(uint64_t(version));
    bool written = false;
    {
      MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, MothershipClusterRegistry::registryColumnFamilies());
      written = db.write("clusters"_ctv, cluster.name, encoded, &failure);
    }
    MothershipProdigyCluster loaded = {};
    failure.clear();
    const bool refused = written && !MothershipClusterRegistry(dbPath).getCluster(cluster.name, loaded, &failure) &&
        failure.equals(expected);
    if (!refused) std::fprintf(stderr, "v%u record: written=%d failure=%s\n", version, int(written), failure.c_str());
    allRefused = allRefused && refused;
  }
  suite.expect(allRefused, "cluster records of versions 2 through 14 fail closed naming their version");
}

// The V15 record carries the test cluster's fake-machine OS update
// configuration. A configured value round-trips only on a test cluster and
// only when valid; an unknown future version is refused rather than misread.
void testOSUpdateClusterRecordVersions(TestSuite& suite, const std::string& root)
{
  auto encode = [](const char *header, auto& record) {
    String payload = {};
    BitseryEngine::serialize(payload, record);
    String encoded = {};
    encoded.assign(header);
    encoded.append(payload);
    return encoded;
  };
  auto store = [&](const std::string& label, const MothershipProdigyCluster& cluster, const String& encoded) {
    String dbPath; dbPath.assign((root + "/os-update-" + label).c_str());
    String failure = {};
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, MothershipClusterRegistry::registryColumnFamilies());
    if (!db.write("clusters"_ctv, cluster.name, encoded, &failure))
      std::fprintf(stderr, "os-update %s write: %s\n", label.c_str(), failure.c_str());
    return dbPath;
  };
  MothershipTestOSUpdateConfig osUpdate = {};
  osUpdate.osID.assign("ubuntu"_ctv);
  osUpdate.osVersionID.assign("26.04"_ctv);
  osUpdate.cadenceMs = 2'000;
  osUpdate.commandRebootDeadlineMs = 90'000;
  MothershipProdigyCluster testCluster = {};
  testCluster.name = "os-update-test"_ctv;
  testCluster.architecture = prodigyCurrentBuildMachineArchitecture();
  testCluster.deploymentMode = MothershipClusterDeploymentMode::test;
  testCluster.test.specified = true;
  testCluster.test.machineCount = 3;
  {
    // Exercise the production encoder separately from the handwritten wire fixtures below.
    String dbPath; dbPath.assign((root + "/os-update-writer").c_str());
    String failure = {};
    MothershipProdigyCluster configured = testCluster;
    configured.test.osUpdate = osUpdate;
    const bool written = MothershipClusterRegistry(dbPath).upsertCluster(configured, nullptr, &failure);
    MothershipProdigyCluster loaded = {};
    const bool reopened = written && MothershipClusterRegistry(dbPath).getCluster(configured.name, loaded, &failure);
    if (!reopened) std::fprintf(stderr, "os-update writer reopen: %s\n", failure.c_str());
    suite.expect(reopened && loaded.test.osUpdate == osUpdate, "production V15 writer preserves osUpdate after reopen");
  }
  auto v15 = [&](const MothershipProdigyCluster& cluster, const MothershipTestOSUpdateConfig& config) {
    MothershipProdigyClusterRecordV15 record = {};
    record.cluster = cluster;
    record.internalTransportProfile = cluster.internalTransportProfile;
    record.osUpdate = config;
    return encode("PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n", record);
  };
  {
    String dbPath = store("v15-test", testCluster, v15(testCluster, osUpdate));
    String failure = {};
    MothershipProdigyCluster loaded = {};
    const bool decoded = MothershipClusterRegistry(dbPath).getCluster(testCluster.name, loaded, &failure);
    if (!decoded) std::fprintf(stderr, "os-update v15-test decode: %s\n", failure.c_str());
    suite.expect(decoded && loaded.test.osUpdate == osUpdate, "a V15 test cluster record round-trips its osUpdate");
  }
  {
    MothershipProdigyCluster local = largeCluster(16);
    String dbPath = store("v15-local", local, v15(local, osUpdate));
    MothershipProdigyCluster loaded = {};
    suite.expect(!MothershipClusterRegistry(dbPath).getCluster(local.name, loaded),
                 "a V15 record carrying osUpdate on a non-test cluster fails closed");
  }
  {
    std::vector<MothershipTestOSUpdateConfig> invalid(5, osUpdate);
    invalid[0].osID.assign("Ubuntu"_ctv);           // ID is lowercase
    invalid[1].osVersionID.assign("-26.04"_ctv);    // must start alphanumeric
    invalid[2].osVersionID.assign("26 04"_ctv);     // no spaces: one provider token
    invalid[3].cadenceMs = 3'600'001;
    invalid[4] = MothershipTestOSUpdateConfig{};
    invalid[4].cadenceMs = 5;                       // unconfigured must be empty
    bool allRefused = true;
    for (size_t index = 0; index < invalid.size(); ++index)
    {
      String dbPath = store("v15-invalid-" + std::to_string(index), testCluster, v15(testCluster, invalid[index]));
      MothershipProdigyCluster loaded = {};
      if (mothershipTestOSUpdateConfigValid(invalid[index]) || MothershipClusterRegistry(dbPath).getCluster(testCluster.name, loaded))
      {
        std::fprintf(stderr, "os-update invalid case %zu was accepted\n", index);
        allRefused = false;
      }
    }
    suite.expect(allRefused && mothershipTestOSUpdateConfigValid(osUpdate) && mothershipTestOSUpdateConfigValid(MothershipTestOSUpdateConfig{}),
                 "a V15 record with an invalid osUpdate fails closed");
  }
  {
    MothershipProdigyClusterRecordV15 record = {};
    record.cluster = testCluster;
    record.internalTransportProfile = testCluster.internalTransportProfile;
    String dbPath = store("v16", testCluster, encode("PRODIGY-MOTHERSHIP-CLUSTER\nversion=16\n\n", record));
    MothershipProdigyCluster loaded = {};
    suite.expect(!MothershipClusterRegistry(dbPath).getCluster(testCluster.name, loaded),
                 "an unknown future cluster record version is refused");
  }
  {
    String dbPath; dbPath.assign((root + "/os-update-upsert-local").c_str());
    MothershipProdigyCluster local = largeCluster(17);
    local.test.osUpdate = osUpdate;
    String failure = {};
    const bool upserted = MothershipClusterRegistry(dbPath).upsertCluster(local, nullptr, &failure);
    suite.expect(!upserted && failure.equals("non-test clusters must not include test.osUpdate"_ctv),
                 "a non-test cluster cannot be stored with test.osUpdate");
  }
}

// A registry written before the single-cluster cleanup holds column families
// that are no longer declared, such as "production_pairs" or the cross-cluster
// COUSIN, pair, MASQUE gateway, path-fault and application-placement families.
// The current declared list must still open that store, serve and persist
// cluster records, and leave every retired family and its record untouched.
void testRetiredFamilyStoreOpens(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/retired-family";
  String dbPath; dbPath.assign(path.c_str());
  const std::vector<std::string> declared = MothershipClusterRegistry::registryColumnFamilies();
  const std::vector<std::string> retiredFamilies = {
      "production_pairs", "test_pair_boundaries", "cousin_routes", "cousin_route_receipts",
      "cluster_pair_enrollments", "cross_cluster_masque_gateways", "cross_cluster_path_fault_lifecycles",
      "cross_cluster_path_fault_lifecycle_history", "application_placements"};
  bool noneDeclared = true;
  for (const auto& family : retiredFamilies)
    noneDeclared = noneDeclared && std::find(declared.begin(), declared.end(), family) == declared.end();
  suite.expect(noneDeclared, "retired multi-cluster families are no longer declared");
  std::vector<std::string> previous = declared;
  for (const auto& family : retiredFamilies) previous.push_back(family);
  String failure;
  bool written = true;
  {
    MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, previous);
    for (const auto& family : retiredFamilies)
      written = written && db.write(String(family.c_str()), "operation"_ctv, String(filled(512, 99).c_str()), &failure);
  }
  bool created = false;
  {
    MothershipClusterRegistry registry(dbPath);
    created = written && registry.createCluster(largeCluster(1), nullptr, &failure);
    if (!created) std::fprintf(stderr, "retired family: %s\n", failure.c_str());
  }
  MothershipProdigyCluster stored = {};
  bool reopened = false;
  {
    MothershipClusterRegistry registry(dbPath);
    reopened = registry.getCluster("store-format"_ctv, stored, &failure);
  }
  Records records;
  suite.expect(created && reopened, "registry with a retired family opens with the current declared list");
  bool intact = snapshot(path, records);
  for (const auto& family : retiredFamilies)
    intact = intact && records.count(family) && records[family].size() == 1 && records[family]["operation"] == filled(512, 99);
  suite.expect(intact, "retired families and their records are left intact");
}

void testUndeclaredFamilyRefused(TestSuite& suite, const std::string& root)
{
  String dbPath; dbPath.assign((root + "/undeclared").c_str());
  MothershipInlineTidesDB db(dbPath, TidesDB::Durability::full, {"declared"});
  String failure;
  suite.expect(db.write("declared"_ctv, "k"_ctv, "v"_ctv, &failure), "declared family is writable");
  suite.expect(!db.write("other"_ctv, "k"_ctv, "v"_ctv, &failure) && std::strstr(failure.c_str(), "not declared") != nullptr,
               "undeclared family is refused instead of being created with value separation");
}


// A process that holds the registry open, as the Mothership daemon does,
// until the marker it was given disappears.
int runHoldCommand(const char *path, const char *ready)
{
  String dbPath; dbPath.assign(path);
  MothershipClusterRegistry registry(dbPath);
  MothershipProdigyCluster cluster = {};
  String failure;
  (void)registry.getCluster("absent"_ctv, cluster, &failure);
  if (std::strstr(failure.c_str(), "locked") != nullptr) return 3;
  FILE *marker = std::fopen(ready, "w");
  if (marker == nullptr) return 4;
  std::fclose(marker);
  while (std::filesystem::exists(ready)) ::usleep(10'000);
  return 0;
}

double elapsedMs(std::chrono::steady_clock::time_point since)
{
  return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - since).count();
}

// The Mothership daemon is the single opener of the control stores; commands
// reach them through it and never queue on the store lock themselves.  Any
// other opener therefore fails closed at once instead of waiting its turn.
void testSecondOpenerFailsClosed(TestSuite& suite, const std::string& root)
{
  const std::string path = root + "/single-opener";
  const std::string ready = root + "/single-opener.ready";
  String dbPath; dbPath.assign(path.c_str());
  {
    MothershipClusterRegistry registry(dbPath);
    MothershipProdigyCluster cluster = {};
    String failure;
    (void)registry.getCluster("absent"_ctv, cluster, &failure);
  }
  char self[] = "/proc/self/exe";
  char mode[] = "hold-registry";
  char *argv[] = {self, mode, const_cast<char *>(path.c_str()), const_cast<char *>(ready.c_str()), nullptr};
  pid_t holder = -1;
  const bool spawned = ::posix_spawn(&holder, self, nullptr, nullptr, argv, environ) == 0;
  for (int wait = 0; spawned && wait < 1'000 && !std::filesystem::exists(ready); ++wait) ::usleep(10'000);
  const bool holding = spawned && std::filesystem::exists(ready);

  const auto started = std::chrono::steady_clock::now();
  bool refused = false;
  double waitedMs = 0;
  {
    MothershipClusterRegistry registry(dbPath);
    MothershipProdigyCluster cluster = {};
    String failure;
    (void)registry.getCluster("absent"_ctv, cluster, &failure);
    waitedMs = elapsedMs(started);
    refused = std::strstr(failure.c_str(), "locked (-12)") != nullptr;
    if (!refused) std::fprintf(stderr, "second opener failure: %s\n", failure.c_str());
  }
  std::error_code ignored;
  std::filesystem::remove(ready, ignored);
  int status = 0;
  const bool holderOk = spawned && ::waitpid(holder, &status, 0) == holder && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  std::fprintf(stdout, "INFO: second opener refused after %.1f ms\n", waitedMs);
  suite.expect(holding && refused && waitedMs < 1'000,
               "a second process opening a held control store fails closed at once instead of queueing");
  suite.expect(holderOk, "the holding process kept the store throughout");

  // Once the holder has gone the store opens normally.
  {
    MothershipClusterRegistry registry(dbPath);
    MothershipProdigyCluster cluster = {};
    String failure;
    (void)registry.getCluster("absent"_ctv, cluster, &failure);
    suite.expect(std::strstr(failure.c_str(), "locked") == nullptr, "the store opens once its holder has exited");
  }

  // A second handle in the same process can never be granted by waiting.
  MothershipClusterRegistry first(dbPath);
  MothershipProdigyCluster cluster = {};
  String failure;
  (void)first.getCluster("absent"_ctv, cluster, &failure);
  const auto again = std::chrono::steady_clock::now();
  MothershipClusterRegistry second(dbPath);
  failure.clear();
  (void)second.getCluster("absent"_ctv, cluster, &failure);
  suite.expect(std::strstr(failure.c_str(), "locked (-12)") != nullptr && elapsedMs(again) < 1'000,
               "a second handle on a store this process holds fails at once");
}

} // namespace

int main(int argc, char **argv)
{
  if (argc == 4 && std::strcmp(argv[1], "hold-registry") == 0) return runHoldCommand(argv[2], argv[3]);
  const bool recordsOnly = argc == 2 && std::strcmp(argv[1], "--cluster-records-only") == 0;
  if (argc != 1 && !recordsOnly) return EXIT_FAILURE;
  TestSuite suite;
  (void)tidesdb_raise_open_file_limit(16'384);
  std::string scratchPath = prodigyTestScratchTemplate("prodigy-registry-store-format-XXXXXX"); char *scratch = scratchPath.data();
  if (mkdtemp(scratch) == nullptr) return EXIT_FAILURE;
  const std::string root = scratch;
  uint32_t cycles = 400;
  if (const char *override = std::getenv("PRODIGY_REGISTRY_STORE_FORMAT_CYCLES")) cycles = uint32_t(std::strtoul(override, nullptr, 10));

  testClusterRecordDigests(suite);
  testRetiredClusterRecordVersionsRefused(suite, root);
  testOSUpdateClusterRecordVersions(suite, root);
  if (!recordsOnly)
  {
    testRegistryManyOpensStayBounded(suite, root, cycles);
    testProviderCredentialsStayBounded(suite, root);
    testACMEAccountStoreInline(suite, root);
    testUndeclaredFamilyRefused(suite, root);
    testRetiredFamilyStoreOpens(suite, root);
    testSmallLegacyStoreConvertedInPlace(suite, root);
    testLegacyStoreRewrite(suite, root);
    testStoreAtSegmentCapRepaired(suite, root);
    testSecondOpenerFailsClosed(suite, root);
  }

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  std::fprintf(stdout, "%s\n", suite.failed == 0 ? "ALL PASS" : "FAILURES");
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
