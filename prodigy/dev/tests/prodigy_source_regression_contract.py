#!/usr/bin/env python3
"""Source regression contracts for bugs that are cheapest to pin at the source level.

Integers must not reach a raw `{}` format placeholder.

Basics' compile-time `String::snprintf` copies the bytes of an integer passed
to `{}` verbatim, so `"errno={}"` renders as `errno=\\x02\\0\\0\\0`. Text that
people or other programs read must use `{itoa}`, and 128-bit identities
`{itoh}`. Keys and digest inputs are text too: raw integer bytes can contain
NUL, which truncates any tag later read back through `c_str()`, and they
silently change meaning when a field's width changes.

A mutable String must not be initialized from a `_ctv` literal.

`String x = "text"_ctv;` makes `x` a read-only view of the literal. Basics then
refuses every write to it without reporting an error: `append` drops its bytes
and `assign` leaves `x` empty. Keys and digest inputs built this way silently
lose everything after the literal. Declare read-only text `const String`, which
the compiler then protects, and build mutable text with `String x = {};
x.assign("text"_ctv);`.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
SCANNED_DIRECTORIES = ("prodigy", "switchboard")
EXCLUDED_PARTS = ("/dev/tests/", "/.run/")

CALL = re.compile(r'(?:snprintf|snprintf_add|append_snprintf)<"((?:[^"\\]|\\.)*)"_ctv>\(')
TOKEN = re.compile(r'\{itoa\}|\{itoh\}|\{dtoa:\d+\}|\{\}')
INTEGRAL_CAST = r'(?:u?int(?:8|16|32|64|128)_t|unsigned|int|long|size_t|ssize_t|pid_t|uid_t|gid_t)'
INTEGRAL_ARGUMENT = re.compile(
    r'^(?:'
    r'errno|\w*Errno'
    r'|' + INTEGRAL_CAST + r'\(.*\)'
    r'|static_cast<' + INTEGRAL_CAST + r'>\(.*\)'
    r'|sizeof\(.*\)'
    r'|[-+]?\d+[uUlL]*'
    r'|.*\.size\(\)'
    r'|(?:[\w.\->]+(?:\.|->))?(?:exitCode|signal|argc|ifidx)'
    r'|(?:[\w.\->]+(?:\.|->))?\w*(?:Errno|Bytes|Count|Index|index|Code|Pid|pid|Generation|generation)'
    r'|.*\s[-+*/%]\s*\d+'
    r')$')


def split_arguments(text, start):
    depth = 0
    arguments = []
    current = ""
    quote = None
    index = start
    while index < len(text):
        character = text[index]
        if quote:
            current += character
            if character == "\\":
                current += text[index + 1]
                index += 2
                continue
            if character == quote:
                quote = None
        elif character in "\"'":
            quote = character
            current += character
        elif character in "([{":
            depth += 1
            current += character
        elif character in ")]}":
            if depth == 0:
                if current.strip():
                    arguments.append(current.strip())
                return arguments
            depth -= 1
            current += character
        elif character == "," and depth == 0:
            arguments.append(current.strip())
            current = ""
        else:
            current += character
        index += 1
    return None


def raw_integer_format_findings(text, label="<text>"):
    findings = []
    for match in CALL.finditer(text):
        tokens = TOKEN.findall(match.group(1))
        arguments = split_arguments(text, match.end())
        if arguments is None or len(arguments) != len(tokens):
            continue
        line_number = text.count("\n", 0, match.start()) + 1
        for token, argument in zip(tokens, arguments):
            if token == "{}" and not argument.startswith("String(") and INTEGRAL_ARGUMENT.match(argument):
                findings.append(f"{label}:{line_number}: '{{}}' formats integral argument '{argument}' as raw bytes; use {{itoa}}")
    return findings


def scanned_sources():
    for directory in SCANNED_DIRECTORIES:
        for path in sorted((ROOT / directory).rglob("*")):
            if path.suffix not in (".h", ".cpp"):
                continue
            text_path = "/" + str(path.relative_to(ROOT))
            if any(part in text_path for part in EXCLUDED_PARTS):
                continue
            yield path


LITERAL_STRING_DECLARATION = re.compile(
    r'(?<![\w:])String\s+([A-Za-z_]\w*)\s*(?:=|\(|\{)\s*"(?:[^"\\\n]|\\.)*"_ctv')


def mutable_literal_string_findings(text, label="<text>"):
    findings = []
    for match in LITERAL_STRING_DECLARATION.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start:match.start()]
        if re.search(r'\b(?:const|constexpr)\b', prefix) or prefix.lstrip().startswith("//"):
            continue
        line = text.count("\n", 0, match.start()) + 1
        findings.append(f"{label}:{line}: mutable String {match.group(1)} initialized from a _ctv literal")
    return findings


LITERAL_STRING_ASSIGNMENT = re.compile(r'^\s*([A-Za-z_][\w.\->\[\]]*)\s*=\s*"(?:[^"\\\n]|\\.)*"_ctv\s*;', re.M)
IN_PLACE_STRING_WRITE = (r'\s*\.\s*(?:append\w*|alignedAppend|assign\w*|need|reserve|resize|snprintf\w*|writeBytes|setTail|'
                         r'addNullTerminator|shiftAppend)\s*[<(]')


def literal_view_write_findings(text, label="<text>", window=200):
    """A String assigned a literal is a read-only view until it is reset or reassigned."""
    findings = []
    lines = text.split("\n")
    for match in LITERAL_STRING_ASSIGNMENT.finditer(text):
        name = re.escape(match.group(1))
        root = re.escape(re.split(r'\.|->|\[', match.group(1))[0])
        first = text.count("\n", 0, match.start())
        for index in range(first + 1, min(len(lines), first + window)):
            line = lines[index]
            if line.startswith("}") or re.search(r'[\w>]\s+' + root + r'\s*(?:=(?!=)|;|\{|\()', line):
                break
            if re.search(r'(?<![\w.>])' + name + r'\s*(?:=(?!=)|\.\s*(?:reset|secureReset)\s*\()', line):
                break
            if re.search(r'(?<![\w.>])' + name + IN_PLACE_STRING_WRITE, line):
                findings.append(f"{label}:{index + 1}: {match.group(1)} is written in place while it views a _ctv literal")
                break
    return findings


def literal_string_sources():
    for directory in SCANNED_DIRECTORIES:
        for path in sorted((ROOT / directory).rglob("*")):
            if path.suffix in (".h", ".cpp") and "/.run/" not in "/" + str(path.relative_to(ROOT)):
                yield path


class MutableLiteralStringContract(unittest.TestCase):
    def test_scanner_rejects_mutable_literal_strings(self):
        for sample in (
            'String binding = "prefix-v1"_ctv;\nbinding.append(parentBytes);',
            '    String key = "stateful-reseed:"_ctv, identity, encoded;',
            'String path("/var/lib/"_ctv);',
            'static String failure{"failed \\"quoted\\""_ctv};',
        ):
            self.assertEqual(len(mutable_literal_string_findings(sample)), 1, sample)

    def test_scanner_accepts_const_and_owned_strings(self):
        for sample in (
            'const String prefix = "projects/"_ctv;',
            'static inline const String failurePrefix = "[mothership-final] "_ctv;',
            'String binding = {};\nbinding.assign("prefix-v1"_ctv);',
            'constexpr auto header = "PRODIGY"_ctv;',
            '// String example = "text"_ctv;',
            'std::vector<String> names = {String("a"_ctv)};',
        ):
            self.assertEqual(mutable_literal_string_findings(sample), [], sample)

    def test_scanner_rejects_in_place_writes_to_literal_views(self):
        sample = 'plan.configPath = "/opt/guest.json"_ctv;\nrun(plan);\nplan.configPath.assign("relative.json"_ctv);'
        self.assertEqual(len(literal_view_write_findings(sample)), 1)
        self.assertEqual(len(literal_view_write_findings('key = "a"_ctv;\nkey.append(identity);')), 1)

    def test_scanner_accepts_reset_or_reassigned_literal_views(self):
        for sample in (
            'type = "c3"_ctv;\nuse(type);\ntype.reset();\ntype.append("x"_ctv);',
            'path = "a"_ctv;\npath = "b"_ctv;\nother.append(path);',
            'value = "a"_ctv;\nvalueCopy.assign(value);',
            'op.request.user = "root"_ctv;\n}\n\nstatic void next()\n{\n  op.request.user.assign("root"_ctv);',
            'op.request.user = "root"_ctv;\nPendingOperation op = {};\nop.request.user.assign("root"_ctv);',
        ):
            self.assertEqual(literal_view_write_findings(sample), [], sample)

    def test_sources_never_write_literal_views_in_place(self):
        findings = []
        for path in literal_string_sources():
            text = path.read_text(errors="replace")
            findings.extend(literal_view_write_findings(text, str(path.relative_to(ROOT))))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_sources_never_declare_mutable_literal_strings(self):
        findings = []
        for path in literal_string_sources():
            text = path.read_text(errors="replace")
            findings.extend(mutable_literal_string_findings(text, str(path.relative_to(ROOT))))
        self.assertEqual(findings, [], "\n".join(findings))


class SnprintfIntegerFormatContract(unittest.TestCase):
    def test_scanner_rejects_raw_integer_placeholders(self):
        bad = 'failure.snprintf<"open failed errno={}({})"_ctv>(errno, String(strerror(errno)));\n'
        self.assertEqual(len(raw_integer_format_findings(bad)), 1)
        for sample in (
            'summary.snprintf<"exited with code {}"_ctv>(termination.exitCode);',
            'key.snprintf<"InstanceId.{}"_ctv>(index + 1);',
            'failure.snprintf<"size {} > {}"_ctv>(uint64_t(stat.st_size), maxLaunchMetadataBytes);',
            'failure->snprintf<"frame {}"_ctv>(unsigned(responseCode));',
        ):
            self.assertTrue(raw_integer_format_findings(sample), sample)

    def test_scanner_accepts_decimal_and_string_placeholders(self):
        for sample in (
            'failure.snprintf<"open failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));',
            'failure.snprintf<"path {} missing"_ctv>(path);',
        ):
            self.assertEqual(raw_integer_format_findings(sample), [], sample)

    def test_scanner_rejects_raw_key_and_digest_placeholders(self):
        for sample in (
            '// binary key\nkey.snprintf<"membership/grant/{}/{}"_ctv>(grant.membershipUUID, uint32_t(grant.memberID));',
            'counters.snprintf<"{}:{}"_ctv>(before.sourceConnections, before.generation);',
            'indexText.snprintf<"{}"_ctv>(credentialIndex);',
        ):
            self.assertTrue(raw_integer_format_findings(sample), sample)

    def test_sources_never_format_integers_as_raw_bytes(self):
        findings = []
        for path in scanned_sources():
            text = path.read_text(errors="replace")
            findings.extend(raw_integer_format_findings(text, str(path.relative_to(ROOT))))
        self.assertEqual(findings, [], "\n".join(findings))


class BrainStateHandoffContract(unittest.TestCase):
    def test_brain_restores_only_an_explicit_versioned_state_descriptor(self):
        brain = (ROOT / "prodigy/brain/brain.h").read_text()
        begin = brain.index("Fast-restore brain state from memfd")
        block = brain[begin:begin + 2000]
        self.assertNotIn("fcntl(4", block, "Brain must not adopt an arbitrary inherited fd 4")
        self.assertIn('getenv("PRODIGY_BRAIN_STATE_FD")', block)
        self.assertIn("header.version == ProdigyBinaryVersion", block)


class BootStateArgumentContract(unittest.TestCase):
    INLINE_BOOT_JSON = re.compile(r'--boot-json=(?:"_ctv|\$\{)')

    def test_no_launcher_passes_boot_state_in_process_arguments(self):
        # Boot state carries bootstrap SSH keys; /proc/<pid>/cmdline is world-readable.
        findings = []
        for directory in SCANNED_DIRECTORIES:
            for path in sorted((ROOT / directory).rglob("*")):
                if path.suffix not in (".h", ".cpp", ".sh", ".py") or path == Path(__file__).resolve():
                    continue
                for line_number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    if self.INLINE_BOOT_JSON.search(line):
                        findings.append(f"{path.relative_to(ROOT)}:{line_number}: {line.strip()}")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_scanner_rejects_inline_boot_json(self):
        for sample in (
            'persistCommand.append(" --persist-only --reset-brain-snapshot --boot-json="_ctv);',
            '/root/prodigy/prodigy --isolated "--boot-json=${boot_json}"',
        ):
            self.assertTrue(self.INLINE_BOOT_JSON.search(sample), sample)
        self.assertIsNone(self.INLINE_BOOT_JSON.search('" --boot-json-path="_ctv'))


class RetiredDatabaseMechanismContract(unittest.TestCase):
    """Prodigy only creates pairings; the databases own all database logic.

    The database-specific mechanisms removed from Prodigy must not return under
    their old names, in any non-test source or as a header of their own.
    """

    RETIRED_SOURCE_FILES = (
        "prodigy/hot.retained.control.h",
        "prodigy/mothership/mothership.hot.retained.h",
        "prodigy/neuron/hot.readback.exec.h",
        "prodigy/neuron/hot.readback.receipt.h",
    )
    RETIRED_TOKENS = re.compile(
        r'hot\.retained|hot\.readback|HotRetained|hotRetained|HotReadback|hotReadback|hotSourceRestartFenced')

    def retired_token_findings(self, pattern):
        findings = []
        for directory in SCANNED_DIRECTORIES + ("enums",):
            for path in sorted((ROOT / directory).rglob("*")):
                text_path = "/" + str(path.relative_to(ROOT))
                if path.suffix not in (".h", ".cpp", ".cmake", ".txt") or any(
                        part in text_path for part in EXCLUDED_PARTS):
                    continue
                for line_number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    if pattern.search(line):
                        findings.append(f"{path.relative_to(ROOT)}:{line_number}: {line.strip()}")
        return findings

    def test_hot_retained_handoff_stays_removed(self):
        present = [name for name in self.RETIRED_SOURCE_FILES if (ROOT / name).exists()]
        self.assertEqual(present, [], "retired kv retained handoff sources returned")
        findings = self.retired_token_findings(self.RETIRED_TOKENS)
        self.assertEqual(findings, [], "\n".join(findings))

    def test_hot_retained_handoff_topics_stay_reserved(self):
        enums = (ROOT / "enums/datacenter.h").read_text()
        self.assertIn("case MothershipTopic::reserved54:", enums)
        self.assertIn("reserved80 = 80,", enums)
        validation = (ROOT / "prodigy/ingress.validation.h").read_text()
        self.assertIn("case MothershipTopic::reserved54:", validation)
        self.assertEqual(validation.count("case NeuronTopic::reserved80:"), 2)

    NATIVE_REPLAY_TOKENS = re.compile(
        r'useStatefulLocalTopologySiblingReplay|UsesNativeSiblingReplay|nativeGreenExactSeed|nativeReplay\b|'
        r'localTopologySiblingReplayMarkers|statefulLocalTopologyHandoffs|driveLocalTopologySeeds|'
        r'StatefulLocalTopologyHandoff\(|LocalTopologyHandoffs\(|prodigyStatefulServingCompletesHandoff|'
        r'ProdigyLocalTopologyHandoffCapability|localTopologyHandoffCapabilityAcknowledged|'
        r'NeuronTopic::statefulLocalTopologyHandoff|prodigyStatefulLocalTopologySourceFenceAuthority|'
        r'prodigyStatefulLocalTopologyTargetAuthority|PlanMayForwardRequest')

    def test_native_sibling_replay_and_local_topology_handoff_stay_removed(self):
        findings = self.retired_token_findings(self.NATIVE_REPLAY_TOKENS)
        self.assertEqual(findings, [], "\n".join(findings))
        for runtime in ("prodigy/brain", "prodigy/neuron"):
            for path in sorted((ROOT / runtime).rglob("*.h")):
                self.assertNotIn("stateful.local.topology.handoff.h", path.read_text(errors="replace"),
                                 f"{path.relative_to(ROOT)} runs the retired local topology handoff")
        # Native replay keyed on compiled application numbers.
        for name in ("prodigy/container.services.h", "prodigy/stateful.serving.authority.h"):
            text = (ROOT / name).read_text()
            self.assertIsNone(re.search(r'applicationID\s*==\s*[34]\b', text), name)

    def test_local_topology_handoff_topics_stay_rejected(self):
        self.assertIn("reserved78 = 78,", (ROOT / "enums/datacenter.h").read_text())
        validation = (ROOT / "prodigy/ingress.validation.h").read_text()
        self.assertEqual(validation.count("case NeuronTopic::reserved78:"), 2)
        rejected = re.findall(r'case ContainerTopic::statefulLocalTopologyHandoff:\s*return false;', validation)
        self.assertEqual(len(rejected), 2, "container topic 35 must be rejected by both container validators")

    APP6_KEY = re.compile(r'applicationID(?:\(\))?\s*==\s*6\b')
    NAMETAG_TOKENS = re.compile(r'PULSEPAQ|PULSE_BATTERY|pulseBatteryPassMetricKey|0x50554C5345504151|/root/nametag')

    def test_no_application_six_or_nametag_host_keys(self):
        self.assertFalse((ROOT / "prodigy/vault.test.cpp").exists(), "vault.test.cpp wrote into a Nametag checkout")
        findings = self.retired_token_findings(self.NAMETAG_TOKENS)
        # The stateless App6 graceful drain is the only remaining application-6
        # key; the generic drain removes it. Nothing else may key on app 6.
        for directory in SCANNED_DIRECTORIES:
            for path in sorted((ROOT / directory).rglob("*")):
                text_path = "/" + str(path.relative_to(ROOT))
                if path.suffix not in (".h", ".cpp") or any(part in text_path for part in EXCLUDED_PARTS):
                    continue
                lines = path.read_text(errors="replace").splitlines()
                for index, line in enumerate(lines):
                    if not self.APP6_KEY.search(line):
                        continue
                    window = "\n".join(lines[max(0, index - 3):index + 4])
                    if "ApplicationType::stateless" not in window:
                        findings.append(f"{path.relative_to(ROOT)}:{index + 1}: {line.strip()}")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_member_storage_fault_is_not_cold_only(self):
        mothership = (ROOT / "prodigy/mothership/mothership.cpp").read_text()
        begin = mothership.index("void runFaultTestClusterMemberStorage")
        body = mothership[begin:mothership.index("\n  }\n", begin)]
        for token in ("MeshRegistry::", "DeploymentIdentityStoreKind", "allMasters", "Cold"):
            self.assertNotIn(token, body)

    def test_retirement_journal_reader_stops_before_hot_layouts(self):
        version = (ROOT / "prodigy/container.retirement.version.h").read_text()
        match = re.search(r'prodigyContainerRetirementJournalReaderVersion\s*=\s*(\d+)\s*;', version)
        self.assertIsNotNone(match)
        self.assertLess(int(match.group(1)), 6, "journal layouts six to eight carried the retired Hot handoff")

    RETIRED_RECOVERY_SOURCE_FILES = ("prodigy/docs/retained-fleet-recovery.md",)
    MATERIALIZED_RECOVERY_TOKENS = re.compile(
        r'materializedStatefulRecovery|ProdigyMaterializedStatefulRecoveryOperation|'
        r'ProdigyMaterializedStatefulRecoveryRetry|RecoverMaterializedStatefulDeployment|'
        r'recoverMaterializedStatefulDeployment|MaterializedStatefulInitialHealth|'
        r'RetainedStatefulRearm|retainedStatefulRearm|RearmRetainedStatefulDeployment|'
        r'rearmRetainedStatefulDeployment|RetainedContainerStorageSource|validateRetainedStorageCapture|'
        r'RetainedStorageRecovery|retainedStorageRecovery|recoverRetainedFleet|prepareRetainedRecovery|'
        r'verifyRetiredConflictingClient|Schema[4-9]Request|Schema[4-9]Snapshot|RetainedRecoveryMixedProof|'
        r'RetainedRecoveryPartialHandoff|OrphanedStatefulPredecessor|ColdCanonical|retainedRecoveryMode|'
        r'sealedRetainedRecovery')

    def test_materialized_recovery_and_retained_rearm_stay_removed(self):
        present = [name for name in self.RETIRED_RECOVERY_SOURCE_FILES if (ROOT / name).exists()]
        self.assertEqual(present, [], "retired retained-fleet recovery runbook returned")
        findings = self.retired_token_findings(self.MATERIALIZED_RECOVERY_TOKENS)
        self.assertEqual(findings, [], "\n".join(findings))
        # The ordinary TidesDB migration reads only its uniform schema-one plan.
        migration = (ROOT / "prodigy/mothership/mothership.tidesdb.migration.command.h").read_text()
        self.assertIsNotNone(re.search(r'schemaVersion"\]\.get_uint64\(\)\.get\(version\) == simdjson::SUCCESS && version == 1,',
                                       migration), "the TidesDB migration admits a retired retained-recovery schema")
        # A Neuron launch carries no retained storage source.
        validation = (ROOT / "prodigy/ingress.validation.h").read_text()
        # Brain and Neuron share one decoder: replacement UUID, bootstrap, then
        # an optional operation ID that must end the frame.
        case = validation[validation.index("case NeuronTopic::spinContainer:"):]
        case = case[:case.index("case NeuronTopic::", len("case NeuronTopic::spinContainer:"))]
        self.assertIn("return decodeSpinContainer(", case, "spinContainer bypasses its shared decoder")
        spin = validation[validation.index("static bool decodeSpinContainer("):]
        spin = spin[:spin.index("\n}\n") + 3]
        reads = len(re.findall(r'(?:extract|consume)Variable\w*\(', spin))
        self.assertEqual(reads, 1, "spinContainer admits a trailing retained storage source")
        self.assertIn("decodeLaunchOperationID(cursor, terminal, operationID)", spin)
        operation = validation[validation.index("static bool decodeLaunchOperationID("):]
        operation = operation[:operation.index("\n}\n")]
        self.assertIn("cursor != terminal))", operation, "a launch operation ID no longer ends the frame")

    def test_materialized_recovery_and_retained_rearm_topics_stay_reserved(self):
        enums = (ROOT / "enums/datacenter.h").read_text()
        for slot in (31, 68):
            self.assertIn(f"  reserved{slot},", enums)
            self.assertIn(f"case MothershipTopic::reserved{slot}:", enums)
        validation = (ROOT / "prodigy/ingress.validation.h").read_text()
        rejected = re.search(r'case MothershipTopic::reserved31:\s*case MothershipTopic::reserved68:(?:\s*//[^\n]*|'
                             r'\s*case MothershipTopic::\w+:)*\s*\{\s*return false;', validation)
        self.assertIsNotNone(rejected, "Brain ingress must reject Mothership topics 31 and 68")


if __name__ == "__main__":
    unittest.main()
