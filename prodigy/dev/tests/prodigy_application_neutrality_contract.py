#!/usr/bin/env python3
"""Prodigy carries no application's names, fixed IDs or files.

Prodigy is general infrastructure; any application reaches it through what
its deployment plan declares. No product code, test, script, fixture or
document in this repository may name a particular application (Nametag, its
services or its stores), compare against a fixed application ID, or carry a
file named for one.

The allow-list below is what remains of the removal (lane P-H stages C and D):
each entry is the most findings a file may still hold. The list only shrinks:
a file not listed fails, a file with more findings than its allowance fails,
and a listed file that no longer has any finding fails until its entry is
removed. Lower an entry whenever a change removes findings from its file.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
SELF = Path(__file__).resolve()
SKIPPED_DIRECTORIES = {".git", ".run", "node_modules", "target", "__pycache__"}

APPLICATION_TOKENS = re.compile(
    r'nametag'
    r'|\bapp ?6\b'
    r'|\bapp ?11\b'
    r'|MeshRegistry::(?:Pulse|Hot|Cold|Radar|Truth|Nametag|Telnyx|AppleNotifs|Timezone)\b',
    re.IGNORECASE)
# Product code may not single out an application by number. Tests may use
# any number they like for their own fixtures.
FIXED_APPLICATION_ID = re.compile(
    r'(?:applicationID|appID)\s*[!=]=\s*(?:[2-9]|1[01])\b'
    r'|extractApplicationID\([^)]*\)\s*[!=]=\s*\d')

# path -> findings still allowed (stages C and D of the removal plan).
ALLOWED = {
    "AGENTS.md": 1,
    "enums/datacenter.h": 8,
    "prodigy/brain/brain.h": 63,
    "prodigy/dev/CMakeLists.txt": 13,
    "prodigy/dev/tests/assert_graceful_drain_contract.cmake": 3,
    "prodigy/dev/tests/assert_harness_application_id_contract.cmake": 4,
    "prodigy/dev/tests/fixtures/nametag_database_plans": 1,
    "prodigy/dev/tests/prodigy_brain_replication_credentials_unit.cpp": 89,
    "prodigy/dev/tests/prodigy_deployments_unit.cpp": 37,
    "prodigy/dev/tests/prodigy_dev_stateful_reseed_qualification.sh": 7,
    "prodigy/dev/tests/prodigy_dev_stateful_topology_upgrade_matrix.sh": 2,
    "prodigy/dev/tests/prodigy_dev_test_cluster.sh": 1,
    "prodigy/dev/tests/prodigy_dev_test_cluster_darwin_route_unit.sh": 3,
    "prodigy/dev/tests/prodigy_mothership_cluster_remove_unit.cpp": 1,
    "prodigy/dev/tests/prodigy_mothership_json_argument_unit.sh": 5,
    "prodigy/dev/tests/prodigy_mothership_stateful_registry_unit.cpp": 102,
    "prodigy/dev/tests/prodigy_nametag_database_plan_admission_unit.cpp": 58,
    "prodigy/dev/tests/prodigy_source_regression_contract.py": 7,
    "prodigy/dev/tests/prodigy_stateful_member_identity_contract.py": 1,
    "prodigy/dev/tests/prodigy_wire_unit.cpp": 3,
    "prodigy/dev/tests/stateful_serving_resource_tests.h": 6,
    "prodigy/ingress.validation.h": 5,
    "prodigy/mothership/mothership.cluster.registry.h": 50,
    "prodigy/mothership/mothership.cpp": 40,
    "prodigy/mothership/mothership.machine.resize.h": 1,
    "prodigy/mothership/mothership.nametag.all.masters.h": 25,
    "prodigy/mothership/mothership.nametag.qualification.h": 38,
    "prodigy/neuron.hub.h": 13,
    "prodigy/neuron/neuron.h": 13,
    "prodigy/retained.container.recovery.h": 2,
    "prodigy/sdk/cpp/neuron_hub.h": 2,
    "prodigy/sdk/rust/neuron_hub.rs": 3,
    "prodigy/stateful.serving.authority.h": 2,
    "prodigy/types.h": 77,
    "services/prodigy.h": 29,
}


def scanned_files():
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if any(part in SKIPPED_DIRECTORIES for part in relative.parts) or path.resolve() == SELF:
            continue
        yield path, relative.as_posix()


def is_product_code(relative):
    return (relative.endswith((".h", ".hpp", ".c", ".cpp", ".cc"))
            and "/dev/tests/" not in "/" + relative and not relative.startswith("prodigy/dev/"))


def findings_by_path():
    findings = {}
    for path, relative in scanned_files():
        hits = []
        if "nametag" in path.name.lower():
            hits.append(f"{relative}: application-named path")
        if path.is_file():
            try:
                text = path.read_text()
            except (UnicodeDecodeError, OSError):
                text = ""
            product = is_product_code(relative)
            for number, line in enumerate(text.splitlines(), 1):
                count = len(APPLICATION_TOKENS.findall(line))
                if product:
                    count += len(FIXED_APPLICATION_ID.findall(line))
                hits.extend([f"{relative}:{number}: {line.strip()[:160]}"] * count)
        if hits:
            findings[relative] = hits
    return findings


class ApplicationNeutralityContract(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.findings = findings_by_path()

    def test_patterns_catch_application_names_and_ids(self):
        self.assertTrue(APPLICATION_TOKENS.search("ProdigyNametagSourceBaseline"))
        self.assertTrue(APPLICATION_TOKENS.search("MeshRegistry::Hot::clients"))
        self.assertTrue(APPLICATION_TOKENS.search("App6's routable prefix"))
        self.assertFalse(APPLICATION_TOKENS.search("app60016-api-public"))
        self.assertFalse(APPLICATION_TOKENS.search("MeshRegistry::DNS::resolver"))
        self.assertTrue(FIXED_APPLICATION_ID.search("container->applicationID != 11 ||"))
        self.assertTrue(FIXED_APPLICATION_ID.search("extractApplicationID(value.probeDeploymentID) == 11"))
        self.assertFalse(FIXED_APPLICATION_ID.search("applicationID == 0"))

    def test_no_unlisted_file_names_an_application(self):
        unlisted = [hit for path, hits in sorted(self.findings.items()) if path not in ALLOWED for hit in hits]
        self.assertEqual(unlisted, [], "\n".join(unlisted))

    def test_no_listed_file_grows(self):
        grown = [f"{path}: {len(hits)} > {ALLOWED[path]}\n  " + "\n  ".join(hits)
                 for path, hits in sorted(self.findings.items())
                 if path in ALLOWED and len(hits) > ALLOWED[path]]
        self.assertEqual(grown, [], "\n".join(grown))

    def test_cleared_files_leave_the_allow_list(self):
        stale = [f"{path}: no findings remain; remove its entry"
                 for path in sorted(ALLOWED) if path not in self.findings]
        self.assertEqual(stale, [], "\n".join(stale))


if __name__ == "__main__":
    unittest.main()
