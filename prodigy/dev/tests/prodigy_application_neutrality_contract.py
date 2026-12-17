#!/usr/bin/env python3
"""Prodigy carries no application's names, fixed IDs or files.

Prodigy is general infrastructure; any application reaches it through what
its deployment plan declares, and pairings arrive by application name and
role. No product code, test, script, fixture or document in this repository
may name a particular application (its product, services or stores), declare
a mesh application of its own beyond DNS, compare against a fixed application
ID, or carry a file named for one.

The only exception is the operator instruction file AGENTS.md, which is not
Prodigy source; it may hold at most the one line counted below. Tests reach
applications through prodigy/dev/tests/test_mesh_applications.h and the
fixture manifest prodigy/dev/tests/fixtures/mesh.presets.fixture.inc.
"""

from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[3]
SELF = Path(__file__).resolve()
SKIPPED_DIRECTORIES = {".git", ".run", "node_modules", "target", "__pycache__"}

# The product word is spelled with a character class so this file does not
# itself match a plain repository search for it.
PRODUCT = r'nam[e]tag'
APPLICATION_TOKENS = re.compile(
    PRODUCT +
    r'|\bapp ?6\b'
    r'|\bapp ?11\b'
    r'|\b(?:hot|cold|radar|pulse|truth)DeploymentID\b',
    re.IGNORECASE)
# Product and service names, and mesh applications other than DNS and the
# test fixtures, matched with their own capitalization so that ordinary words
# ("hot path", "cold start") and macro parameters stay usable.
PRODUCT_NAMES = re.compile(
    r'\b(?:Pulse|Radar|Telnyx|AppleNotifs|Timezone|App6)\b'
    r'|MeshRegistry::(?!DNS\b)[A-Z]\w*::'
    r'|PRODIGY_MESH_APPLICATION\(\s*(?!Fixture)[A-Z]')
# Product code may not single out an application by number. Tests may use
# any number they like for their own fixtures.
FIXED_APPLICATION_ID = re.compile(
    r'(?:applicationID|appID)\s*[!=]=\s*(?:[2-9]|1[01])\b'
    r'|extractApplicationID\([^)]*\)\s*[!=]=\s*\d')

# path -> findings allowed. Only the operator instruction file is listed.
ALLOWED = {
    "AGENTS.md": 1,
}

# Mothership learns every application ID from the cluster's reservations and
# compiles none: it may not look a name up in a compiled name-to-ID table.
COMPILED_ID_TABLE = re.compile(r'MeshRegistry::(?:applicationIDMappings|serviceMappings)\b')
# Mentions still allowed, per path, until plans that name services by
# "MeshRegistry::App::role" strings move to ${service:App/role}. This count
# may only shrink.
COMPILED_ID_TABLE_ALLOWED = {
    "prodigy/mothership/mothership.cpp": 4,  # two lookups in resolveServiceName
}


def is_mothership_code(relative):
    return relative.startswith(("prodigy/mothership/", "tools/")) and relative.endswith((".h", ".hpp", ".cpp", ".cc"))


def candidate_paths():
    # In a checkout, scan what git tracks plus untracked files it does not
    # ignore: a configure may write ignored state (.depos, build trees) into
    # the clone, and that is not Prodigy source. A source tree without git
    # falls back to every file.
    try:
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "-co", "--exclude-standard"],
                                check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return sorted(ROOT.rglob("*"))
    return sorted(ROOT / name for name in listed.decode("utf-8", "surrogateescape").split("\0") if name)


def scanned_files():
    for path in candidate_paths():
        relative = path.relative_to(ROOT)
        if (any(part in SKIPPED_DIRECTORIES for part in relative.parts) or not path.is_file() or
                path.resolve() == SELF):
            continue
        yield path, relative.as_posix()


def is_product_code(relative):
    return (relative.endswith((".h", ".hpp", ".c", ".cpp", ".cc"))
            and "/dev/tests/" not in "/" + relative and not relative.startswith("prodigy/dev/"))


def line_findings(line, product):
    count = len(APPLICATION_TOKENS.findall(line)) + len(PRODUCT_NAMES.findall(line))
    if product:
        count += len(FIXED_APPLICATION_ID.findall(line))
    return count


def findings_by_path():
    findings = {}
    for path, relative in scanned_files():
        hits = []
        if re.search(PRODUCT, path.name, re.IGNORECASE):
            hits.append(f"{relative}: application-named path")
        if path.is_file():
            try:
                text = path.read_text()
            except (UnicodeDecodeError, OSError):
                text = ""
            product = is_product_code(relative)
            for number, line in enumerate(text.splitlines(), 1):
                hits.extend([f"{relative}:{number}: {line.strip()[:160]}"] * line_findings(line, product))
        if hits:
            findings[relative] = hits
    return findings


class ApplicationNeutralityContract(unittest.TestCase):

    def test_mothership_compiles_no_application_id(self):
        counts = {}
        for path, relative in scanned_files():
            if not is_mothership_code(relative):
                continue
            hits = len(COMPILED_ID_TABLE.findall(path.read_text(errors="replace")))
            if hits:
                counts[relative] = hits
        over = [f"{path}: {count} > {COMPILED_ID_TABLE_ALLOWED.get(path, 0)}"
                for path, count in sorted(counts.items()) if count > COMPILED_ID_TABLE_ALLOWED.get(path, 0)]
        self.assertEqual(over, [], "\n".join(over))
        self.assertTrue(COMPILED_ID_TABLE.search("MeshRegistry::applicationIDMappings.find(name)"))
        self.assertFalse(COMPILED_ID_TABLE.search("MeshRegistry::DNS::applicationID"))

    @classmethod
    def setUpClass(cls):
        cls.findings = findings_by_path()

    def test_patterns_catch_application_names_and_ids(self):
        product = "Name" + "tag"
        for sample in (
            f"Prodigy{product}SourceBaseline",
            f"/root/{product.lower()}/build",
            "MeshRegistry::Ledger::clients",
            "MeshRegistry::Store::applicationID",
            "PRODIGY_MESH_APPLICATION(Hot, 2)",
            "uint64_t coldDeploymentID = 0;",
            "App6's routable prefix",
            "pairs with Telnyx",
            "a Radar member",
        ):
            self.assertTrue(line_findings(sample, False), sample)
        for sample in (
            "app60016-api-public",
            "MeshRegistry::DNS::resolver",
            "PRODIGY_MESH_APPLICATION(FixtureStore, 2)",
            "the hot path stays warm; a cold start",
            "pulse width",
        ):
            self.assertFalse(line_findings(sample, False), sample)
        self.assertTrue(FIXED_APPLICATION_ID.search("container->applicationID != 11 ||"))
        self.assertTrue(FIXED_APPLICATION_ID.search("extractApplicationID(value.probeDeploymentID) == 11"))
        self.assertFalse(FIXED_APPLICATION_ID.search("applicationID == 0"))

    def test_no_file_names_an_application(self):
        unlisted = [hit for path, hits in sorted(self.findings.items()) if path not in ALLOWED for hit in hits]
        self.assertEqual(unlisted, [], "\n".join(unlisted))

    def test_operator_file_does_not_grow(self):
        grown = [f"{path}: {len(hits)} > {ALLOWED[path]}\n  " + "\n  ".join(hits)
                 for path, hits in sorted(self.findings.items())
                 if path in ALLOWED and len(hits) > ALLOWED[path]]
        self.assertEqual(grown, [], "\n".join(grown))


if __name__ == "__main__":
    unittest.main()
