#!/usr/bin/env python3
# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# Nothing has shipped, so each wire and startup form has exactly one version:
# WIRE_V3, protocol 6, fixture corpus 8, C ABI 12, startup PRDPAR04/PRDPBF04 and
# one tag for every other PRD* payload. A reader that accepts a second tag, a
# minimum or "supported" version range, or an ABI comparison other than exact
# equality would bring back a transitional format.

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SDK = ROOT / "prodigy" / "sdk"

CURRENT = {"series": "WIRE_V3", "protocol": 6, "corpus": 8, "manifest": 2, "abi": 12, "sdk": "2.0.0"}

# Every Prodigy source that writes or reads a PRD-tagged payload outside tests.
PRODUCTION = [
   ROOT / "prodigy" / "wire.h",
   ROOT / "prodigy" / "pairing.wire.h",
   ROOT / "prodigy" / "neuron.hub.h",
   ROOT / "prodigy" / "ingress.validation.h",
   SDK / "c" / "prodigy_neuron_hub.c",
   SDK / "c" / "prodigy_neuron_hub.h",
   SDK / "cpp" / "neuron_hub.h",
   SDK / "go" / "neuron_hub.go",
   SDK / "python" / "neuron_hub.py",
   SDK / "rust" / "neuron_hub.rs",
   SDK / "typescript" / "neuron_hub.ts",
]

# A string, byte-string or character-array spelling of an eight-byte tag.
QUOTED_TAG = re.compile(r'"(PRD[A-Z]{3})([0-9]{2})"')
CHAR_TAG = re.compile(r"'P',\s*'R',\s*'D',\s*'([A-Z])',\s*'([A-Z])',\s*'([A-Z])',\s*'([0-9])',\s*'([0-9])'")
RETIRED_FAMILIES = {"PRDACK"}
RANGE_NAME = re.compile(r"\b(?:MIN(?:IMUM)?|OLDEST|SUPPORTED|LEGACY|PREVIOUS)_?(?:WIRE|PROTOCOL|ABI|CORPUS)|"
                        r"\b(?:min|minimum|oldest|supported|legacy|previous)(?:Wire|Protocol|Abi|ABI|Corpus)")


def production_text(path):
   text = path.read_text(encoding="utf-8")
   # The Rust SDK keeps its tests in the same file.
   if path.suffix == ".rs" and "#[cfg(test)]" in text:
      text = text[:text.index("#[cfg(test)]")]
   return "\n".join(line for line in text.splitlines()
                    if not line.lstrip().startswith(("//", "#", "*", "/*")) or line.lstrip().startswith("#define"))


def tags(text):
   found = {(family, version) for family, version in QUOTED_TAG.findall(text)}
   found |= {("PRD" + a + b + c, d + e) for a, b, c, d, e in CHAR_TAG.findall(text)}
   return found


class WireSingleVersionContract(unittest.TestCase):
   def test_tag_patterns(self):
      self.assertEqual(tags('x = b"PRDPAR04"'), {("PRDPAR", "04")})
      self.assertEqual(tags("{'P', 'R', 'D', 'C', 'A', 'C', '0', '1'}"), {("PRDCAC", "01")})
      self.assertTrue(RANGE_NAME.search("constexpr uint32_t MIN_WIRE_PROTOCOL = 4;"))
      self.assertTrue(RANGE_NAME.search("const minProtocolVersion = 4"))
      self.assertFalse(RANGE_NAME.search("WIRE_PROTOCOL_VERSION = 5"))

   def test_every_payload_family_has_one_tag(self):
      versions = {}
      for path in PRODUCTION:
         for family, version in tags(production_text(path)):
            versions.setdefault(family, set()).add(version)
            self.assertNotIn(family, RETIRED_FAMILIES, f"{path.relative_to(ROOT)} still spells {family}{version}")
      self.assertEqual(versions.get("PRDPAR"), {"04"})
      self.assertEqual(versions.get("PRDPBF"), {"04"})
      for family, seen in sorted(versions.items()):
         self.assertEqual(len(seen), 1, f"{family} has more than one accepted tag: {sorted(seen)}")

   def test_versioning_is_single_valued(self):
      versioning = json.loads((SDK / "versioning.json").read_text(encoding="utf-8"))
      self.assertEqual(versioning["sdkVersion"], CURRENT["sdk"])
      self.assertEqual(versioning["fixtureManifestVersion"], CURRENT["manifest"])
      self.assertEqual(versioning["wireSeries"], CURRENT["series"])
      self.assertEqual(versioning["wireProtocolVersion"], CURRENT["protocol"])
      self.assertEqual(versioning["fixtureCorpusVersion"], CURRENT["corpus"])
      self.assertEqual(versioning["containerParametersMagic"], "PRDPAR04")
      header = (SDK / "c" / "prodigy_neuron_hub.h").read_text(encoding="utf-8")
      self.assertIn(f'#define PRODIGY_NEURON_HUB_WIRE_SERIES "{CURRENT["series"]}"', header)
      self.assertIn(f"#define PRODIGY_NEURON_HUB_WIRE_PROTOCOL_VERSION {CURRENT['protocol']}u", header)
      self.assertIn(f"#define PRODIGY_NEURON_HUB_ABI_VERSION {CURRENT['abi']}u", header)
      for path in PRODUCTION:
         text = production_text(path)
         self.assertEqual(set(re.findall(r"WIRE_V[0-9]+", text)) - {CURRENT["series"]}, set(),
                          f"{path.relative_to(ROOT)} names a second wire series")
         self.assertIsNone(RANGE_NAME.search(text), f"{path.relative_to(ROOT)} declares a version range")

   def test_c_abi_is_exact(self):
      source = (SDK / "c" / "prodigy_neuron_hub.c").read_text(encoding="utf-8")
      checks = re.findall(r"abi_version\s*(==|!=|<=|>=|<|>)\s*PRODIGY_NEURON_HUB_ABI_VERSION", source)
      self.assertTrue(checks)
      self.assertEqual(set(checks), {"!="}, "the C hub must refuse every ABI but its own")

   def test_startup_reader_has_two_current_forms(self):
      wire = (ROOT / "prodigy" / "wire.h").read_text(encoding="utf-8")
      reader = wire[wire.index("static bool deserializeStartupContainerParameters"):]
      reader = reader[:reader.index("\n}\n")]
      self.assertEqual(re.findall(r"return (\w+)\(", reader),
                       ["deserializeContainerParameters", "deserializeFullContainerParameters"])


if __name__ == "__main__":
   unittest.main()
