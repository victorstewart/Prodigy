#include <services/debug.h>
#include <chrono>
#include <cstring>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define main mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main

static bool writeAll(int fd, const uint8_t *bytes, size_t size)
{
  size_t offset = 0;
  while (offset != size)
  {
    const ssize_t written = ::write(fd, bytes + offset, size - offset);
    if (written > 0) { offset += size_t(written); continue; }
    if (written < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

int main()
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  int failed = 0;
  auto expect = [&](bool condition, const char *name) {
    basics_log("%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  };

  {
    MothershipRuntimeRecoveryPreparedSeal seal={};
    seal.requestSHA256.assign(std::string(64,'a').c_str());
    seal.witnessesSHA256.assign(std::string(64,'b').c_str());
    seal.preparedSnapshotSHA256.assign(std::string(64,'c').c_str());
    seal.stateSHA256.assign(std::string(64,'d').c_str());
    seal.secretsSHA256.assign(std::string(64,'e').c_str());
    expect(mothershipRuntimeRecoveryPreparedSealMatches(seal,seal.requestSHA256,seal.witnessesSHA256),
           "activation successor accepts exact prepared witness seal");
    String alteredWitnesses={}; alteredWitnesses.assign(std::string(64,'f').c_str());
    expect(!mothershipRuntimeRecoveryPreparedSealMatches(seal,seal.requestSHA256,alteredWitnesses),
           "activation successor rejects altered bootstrap bytes through exact witness seal");
    expect(!mothershipRuntimeRecoveryPreparedSealMatches(seal,alteredWitnesses,seal.witnessesSHA256),
           "activation successor rejects foreign startup request seal");
    seal.preparedSnapshotSHA256.clear();
    expect(!mothershipRuntimeRecoveryPreparedSealMatches(seal,seal.requestSHA256,seal.witnessesSHA256),
           "activation successor rejects incomplete prepared authority seal");
  }

  {
    const String diagnostic = "stage=setns-mount errno=1\n"_ctv;
    String failure = {};
    expect(mothershipVDCAdopterDiagnosticValid(diagnostic),
           "provider adopter accepts bounded preexec stage diagnostic");
    mothershipVDCAdopterReadinessFailure(false, true, 125 << 8, 0, diagnostic, failure);
    expect(failure == "retained provider adopter did not become ready outcome=exit=125 preexec=stage=setns-mount errno=1\n"_ctv,
           "provider adopter preserves preexec exit and errno diagnostic");
    mothershipVDCAdopterReadinessFailure(false, true, SIGTERM, 0, {}, failure);
    expect(failure == "retained provider adopter did not become ready outcome=signal=15"_ctv,
           "provider adopter preserves signal outcome");
    mothershipVDCAdopterReadinessFailure(true, false, SIGKILL, 0, {}, failure);
    expect(failure == "retained provider adopter did not become ready outcome=timeout"_ctv,
           "provider adopter preserves readiness timeout outcome");
    expect(!mothershipVDCAdopterDiagnosticValid("stage=unsafe/path errno=1\n"_ctv),
           "provider adopter rejects unbounded diagnostic text");
  }

  // Exercise the exact predicate used by both the bounded capture receipt and
  // stopped-proof validation.  An absent pair remains interface-bound; a
  // wholly zero wire record is never recovery authority.
  {
    struct WitnessPair { MothershipVDCRetainedTCX links[2] = {}; };
    WitnessPair absent = {};
    expect(!mothershipTCXWitnessLinksAdmissible(absent.links),
           "TCX recovery rejects unbound zero witness");
    absent.links[0].ifindex = absent.links[1].ifindex = 17;
    absent.links[0].attachType = uint32_t(BPF_TCX_INGRESS);
    absent.links[1].attachType = uint32_t(BPF_TCX_EGRESS);
    expect(mothershipTCXWitnessLinksAdmissible(absent.links),
           "TCX recovery capture accepts exact interface-bound absence witness");
    expect(mothershipTCXWitnessLinksStageValid(absent.links,
                                               MothershipTCXWitnessVerificationStage::frozenEvidence, true, false),
           "TCX recovery frozen evidence preserves clean absence");
    expect(!mothershipTCXWitnessLinksStageValid(absent.links,
                                                MothershipTCXWitnessVerificationStage::frozenEvidence, false, true),
           "TCX recovery frozen evidence rejects reappeared target TCX");
    expect(!mothershipTCXWitnessLinksStageValid(absent.links,
                                                MothershipTCXWitnessVerificationStage::activeTarget, true, false),
           "TCX recovery active target rejects still-absent source witness");
    expect(mothershipTCXWitnessLinksStageValid(absent.links,
                                               MothershipTCXWitnessVerificationStage::activeTarget, false, true),
           "TCX recovery active target accepts canonical replacement pair");
    auto altered = absent;
    altered.links[0].programID = 1;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness program identity");
    altered = absent;
    altered.links[1].linkID = 1;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness link identity");
    altered = absent;
    altered.links[0].wormholeFlowMapID = 1;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness flow map identity");
    altered = absent;
    altered.links[1].wormholePendingFlowMapID = 1;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness pending map identity");
    altered = absent;
    altered.links[0].programTag[0] = 1;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness program tag");
    altered = absent;
    altered.links[1].ifindex = 18;
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness interface drift");
    altered = absent;
    altered.links[1].attachType = uint32_t(BPF_TCX_INGRESS);
    expect(!mothershipTCXWitnessLinksAdmissible(altered.links),
           "TCX recovery rejects absent witness direction drift");

    WitnessPair complete = {};
    for (uint32_t index = 0; index != 2; ++index)
    {
      complete.links[index].ifindex = 17;
      complete.links[index].attachType = index == 0 ? uint32_t(BPF_TCX_INGRESS) : uint32_t(BPF_TCX_EGRESS);
      complete.links[index].programID = 10 + index;
      complete.links[index].linkID = 20 + index;
      complete.links[index].wormholeFlowMapID = 30 + index;
      complete.links[index].wormholePendingFlowMapID = 40 + index;
      complete.links[index].programTag[0] = uint8_t(50 + index);
    }
    expect(mothershipTCXWitnessLinksAdmissible(complete.links),
           "TCX recovery capture accepts complete retained witness");
    expect(mothershipTCXWitnessLinksStageValid(complete.links,
                                               MothershipTCXWitnessVerificationStage::activeTarget, false, false),
           "TCX recovery active target preserves exact retained source pair");

    MothershipFrozenServiceTCXWitness privateOverlay = {};
    privateOverlay.primaryInterface.assign("enp8s0"_ctv);
    for (uint32_t index = 0; index != 2; ++index)
    {
      privateOverlay.links[index] = complete.links[index];
      privateOverlay.links[index].ifindex = 31;
    }
    expect(!mothershipPrivateOverlayTCXWitnessMatchesPolicy(
                "enp8s0"_ctv, "enp1s0"_ctv, false, privateOverlay),
           "TCX recovery rejects configured private overlay without its witness");
    expect(mothershipPrivateOverlayTCXWitnessMatchesPolicy(
               "enp8s0"_ctv, "enp1s0"_ctv, true, privateOverlay),
           "TCX recovery accepts exact distinct private overlay witness");
    MothershipFrozenServiceTCXWitness wrongPrivateOverlay = privateOverlay;
    wrongPrivateOverlay.primaryInterface.assign("enp7s0"_ctv);
    expect(!mothershipPrivateOverlayTCXWitnessMatchesPolicy(
                "enp8s0"_ctv, "enp1s0"_ctv, true, wrongPrivateOverlay),
           "TCX recovery rejects private overlay device identity drift");
    expect(!mothershipPrivateOverlayTCXWitnessMatchesPolicy(
                "enp8s0"_ctv, "enp8s0"_ctv, true, privateOverlay),
           "TCX recovery rejects private overlay aliasing primary device");
    privateOverlay.links[1].wormholePendingFlowMapID = 0;
    expect(!mothershipPrivateOverlayTCXWitnessMatchesPolicy(
                "enp8s0"_ctv, "enp1s0"_ctv, true, privateOverlay),
           "TCX recovery rejects incomplete private overlay map witness");

    MothershipRemoteRuntimeRecoveryProof legacyProof = {};
    legacyProof.version = 1;
    String encodedLegacy = {};
    MothershipRemoteRuntimeRecoveryProof decodedLegacy = {};
    expect(BitseryEngine::serialize(encodedLegacy, legacyProof) &&
               BitseryEngine::deserializeSafe(encodedLegacy, decodedLegacy) &&
               decodedLegacy.version == 1 && !decodedLegacy.privateOverlayTCXPresent,
           "TCX recovery decodes legacy stopped proof without private overlay field");

    MothershipRemoteRuntimeRecoveryProof privateProof = {};
    privateProof.privateOverlayTCXPresent = true;
    privateProof.privateOverlayNetwork.primaryInterface.assign("enp8s0"_ctv);
    for (uint32_t index = 0; index != 2; ++index)
      privateProof.privateOverlayNetwork.links[index] = complete.links[index];
    String encodedPrivate = {};
    MothershipRemoteRuntimeRecoveryProof decodedPrivate = {};
    expect(BitseryEngine::serialize(encodedPrivate, privateProof) &&
               BitseryEngine::deserializeSafe(encodedPrivate, decodedPrivate) &&
               decodedPrivate.version == 2 && decodedPrivate.privateOverlayTCXPresent &&
               decodedPrivate.privateOverlayNetwork.primaryInterface == "enp8s0"_ctv &&
               mothershipTCXWitnessLinksAdmissible(decodedPrivate.privateOverlayNetwork.links),
           "TCX recovery persists versioned private overlay witness");
  }

  // The low-level provider collector appends chunks. The recovery inspector
  // owns a fresh observation even if its caller reuses an earlier SHA buffer.
  {
    String output = {}, failure = {};
    output.assign("earlier observation"_ctv);
    expect(mothershipRecoveryInspectLocal("printf fresh",output,&failure) && output=="fresh"_ctv,
           "recovery inspection replaces prior output");
    expect(!mothershipRecoveryInspectLocal("exit 7",output,&failure) && output.empty(),
           "failed recovery inspection cannot retain an earlier observation");
    char root[] = "./mothership-recovery-digest-unit.XXXXXX";
    const char *created=::mkdtemp(root);
    expect(created!=nullptr,"create private recovery digest fixture");
    if(created) {
      String path={}; path.assign(created);
      String first={}; first.assign(std::string(64,'a').c_str());
      expect(mothershipRecoveryTreeDigest(path,first,&failure),"first recovery digest replaces earlier SHA");
      const String saved=first;
      expect(mothershipRecoveryTreeDigest(path,first,&failure) && first==saved,
             "repeated recovery digest is stable with a reused buffer");
      const std::string file=std::string(created)+"/changed";
      { std::ofstream stream(file); stream << "changed bytes"; }
      expect(mothershipRecoveryTreeDigest(path,first,&failure) && first!=saved,
             "recovery digest still detects changed store bytes");
      ::unlink(file.c_str()); ::rmdir(created);
    }
  }

  MothershipProdigyClusterMachineSchemaPatch sourceSchema = {};
  sourceSchema.schema = "replacement-vm"_ctv;
  sourceSchema.hasKind = true;
  sourceSchema.kind = MachineConfig::MachineKind::vm;
  sourceSchema.hasLifetime = true;
  sourceSchema.lifetime = MachineLifetime::ondemand;
  sourceSchema.hasIpxeScriptURL = true;
  sourceSchema.ipxeScriptURL = "https://boot.example/ipxe"_ctv;
  sourceSchema.hasVmImageURI = true;
  sourceSchema.vmImageURI = "os:2760"_ctv;
  sourceSchema.hasGcpInstanceTemplate = true;
  sourceSchema.gcpInstanceTemplate = "replacement-template"_ctv;
  sourceSchema.hasGcpInstanceTemplateSpot = true;
  sourceSchema.gcpInstanceTemplateSpot = "replacement-template-spot"_ctv;
  sourceSchema.hasProviderMachineType = true;
  sourceSchema.providerMachineType = "vhp-4c-8gb-intel"_ctv;
  sourceSchema.hasProviderReservationID = true;
  sourceSchema.providerReservationID = "reservation"_ctv;
  sourceSchema.hasRegion = true;
  sourceSchema.region = "ord"_ctv;
  sourceSchema.hasZone = true;
  sourceSchema.zone = "ord-1"_ctv;
  sourceSchema.hasBudget = true;
  sourceSchema.budget = 1;
  ProdigyManagedMachineSchemaPatch runtimeSchema = {};
  convertClusterMachineSchemaPatch(sourceSchema, runtimeSchema);
  expect(runtimeSchema.schema == sourceSchema.schema &&
             runtimeSchema.hasKind && runtimeSchema.kind == sourceSchema.kind &&
             runtimeSchema.hasLifetime && runtimeSchema.lifetime == sourceSchema.lifetime &&
             runtimeSchema.hasIpxeScriptURL && runtimeSchema.ipxeScriptURL == sourceSchema.ipxeScriptURL &&
             runtimeSchema.hasVmImageURI && runtimeSchema.vmImageURI == sourceSchema.vmImageURI &&
             runtimeSchema.hasGcpInstanceTemplate &&
             runtimeSchema.gcpInstanceTemplate == sourceSchema.gcpInstanceTemplate &&
             runtimeSchema.hasGcpInstanceTemplateSpot &&
             runtimeSchema.gcpInstanceTemplateSpot == sourceSchema.gcpInstanceTemplateSpot &&
             runtimeSchema.hasProviderMachineType &&
             runtimeSchema.providerMachineType == sourceSchema.providerMachineType &&
             runtimeSchema.hasProviderReservationID &&
             runtimeSchema.providerReservationID == sourceSchema.providerReservationID &&
             runtimeSchema.hasRegion && runtimeSchema.region == sourceSchema.region &&
             runtimeSchema.hasZone && runtimeSchema.zone == sourceSchema.zone &&
             runtimeSchema.hasBudget && runtimeSchema.budget == sourceSchema.budget,
         "machine schema conversion preserves every launch field");

  int pipeFD[2] = {-1, -1};
  expect(::pipe2(pipeFD, O_CLOEXEC) == 0, "create overflow capture pipe");
  pid_t writer = failed ? -1 : ::fork();
  if (writer == 0)
  {
    (void)::setpgid(0, 0);
    ::close(pipeFD[0]);
    uint8_t bytes[4096]; std::memset(bytes, 'x', sizeof(bytes));
    bool wrote = true;
    for (uint32_t count = 0; count != 17; ++count)
      wrote = writeAll(pipeFD[1], bytes, sizeof(bytes)) && wrote;
    _exit(wrote ? 0 : 1); // 69,632 bytes: exceeds the legacy 64 KiB cap.
  }
  expect(writer > 0, "fork overflow writer");
  if (writer > 0)
  {
    ::close(pipeFD[1]);
    String output = {}, failure = {}; int status = 0;
    const bool captured = mothershipCaptureVirtualDatacenterProviderOutput(
        pipeFD[0], writer, output, &failure, 64 * 1024, 1000, true, status);
    expect(!captured, "real post-wait overflow is rejected");
    expect(output.size() == 64 * 1024 && output.data()[0] == 'x' && output.data()[output.size() - 1] == 'x',
           "real post-wait overflow retains 64 KiB prefix");
    expect(failure.equals("virtual datacenter provider capture failed; retained output prefix is bounded"_ctv),
           "overflow reports retained-prefix capture failure");
  }

  expect(::prctl(PR_SET_CHILD_SUBREAPER, 1) == 0,
         "become a subreaper for deterministic descendant cleanup");
  pipeFD[0] = pipeFD[1] = -1;
  expect(::pipe2(pipeFD, O_CLOEXEC) == 0, "create descendant timeout pipe");
  pid_t groupLeader = failed ? -1 : ::fork();
  if (groupLeader == 0)
  {
    (void)::setpgid(0, 0);
    ::close(pipeFD[0]);
    if (::fork() == 0) { for (;;) ::pause(); }
    _exit(0); // Descendant retains the write end after the direct child exits.
  }
  expect(groupLeader > 0, "fork process-group leader");
  if (groupLeader > 0)
  {
    ::close(pipeFD[1]);
    String output = {}, failure = {}; int status = 0;
    const auto started = std::chrono::steady_clock::now();
    const bool captured = mothershipCaptureVirtualDatacenterProviderOutput(
        pipeFD[0], groupLeader, output, &failure, 64 * 1024, 100, true, status);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    expect(!captured && elapsed < 1000, "timeout bounds a descendant-held output pipe");
    int descendantStatus = 0;
    const pid_t descendant = ::waitpid(-1, &descendantStatus, 0);
    expect(descendant > 0 && WIFSIGNALED(descendantStatus) && WTERMSIG(descendantStatus) == SIGKILL,
           "timeout kills and reaps the descendant process group after direct child exit");
  }
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
