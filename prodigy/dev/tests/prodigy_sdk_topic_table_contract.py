#!/usr/bin/env python3
"""The Rust SDK's container topic table must match the C++ SDK's, value by value,
and every SDK's service-role enum must carry the same five wire values.

Both hubs decode the same wire numbers. A Rust variant that names a different
topic than the C++ enum at the same number (27 once decoded as a
source-baseline command while Prodigy sends `statefulStoreSourceCut` on it)
silently routes a frame to the wrong handler. Every number Rust decodes must
carry the C++ name, and every non-reserved C++ topic must be decodable in Rust.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
CPP_HUB = ROOT / "prodigy/sdk/cpp/neuron_hub.h"
RUST_HUB = ROOT / "prodigy/sdk/rust/neuron_hub.rs"
ENTRY = re.compile(r'^\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(\d+)\s*,')
ARM = re.compile(r'^\s*(\d+)\s*=>\s*Ok\(Self::([A-Za-z0-9]+)\)')


def enum_body(text, opening):
    start = text.index(opening)
    end = text.index("}", text.index("{", start))
    return text[start:end].splitlines()


def entries(lines):
    table = {}
    for line in lines:
        match = ENTRY.match(line)
        if match:
            table[int(match.group(2))] = match.group(1)
    return table


def normalized(name):
    return name.lower()


class SdkTopicTableContract(unittest.TestCase):

    def setUp(self):
        self.cpp = entries(enum_body(CPP_HUB.read_text(), "enum class ContainerTopic"))
        rust_text = RUST_HUB.read_text()
        self.rust = entries(enum_body(rust_text, "pub enum ContainerTopic"))
        decoder = rust_text[rust_text.index("fn from_u16"):]
        decoder = decoder[:decoder.index("_ => Err")]
        self.decoded = {}
        for line in decoder.splitlines():
            match = ARM.match(line)
            if match:
                self.decoded[int(match.group(1))] = match.group(2)

    def test_tables_parsed(self):
        self.assertGreater(len(self.cpp), 20)
        self.assertGreater(len(self.rust), 15)

    def test_readiness_topics_match_interface_table(self):
        interfaces = (ROOT / "prodigy/sdk/INTERFACES.md").read_text().splitlines()
        for value, name in ((6, "healthy"), (14, "runtimeReady")):
            self.assertEqual(self.cpp[value], name)
            self.assertTrue(any(line.startswith(f"- `{value}`: `{name}`") for line in interfaces),
                            f"INTERFACES.md missing topic {value} ({name})")

    def test_readiness_frame_builders(self):
        # The fixture corpus covers healthy, but has no runtimeReady fixture.
        # Check the outbound builders, not the inbound no-op branches.
        builders = {
            "c/prodigy_neuron_hub.c": (
                "prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, NULL, 0, frame)",
                "prodigy_encode_resize_adoption_declaration(declaration, &payload)",
                "prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_HEALTHY, payload.data, payload.size, frame)"),
            "cpp/neuron_hub.h": (
                "buildMessageFrame(output, ContainerTopic::runtimeReady, nullptr, 0)",
                "buildResizeAdoptionDeclarationPayload(payload, declaration)",
                "buildMessageFrame(output, ContainerTopic::healthy, payload)"),
            "rust/neuron_hub.rs": (
                "build_message_frame(ContainerTopic::RuntimeReady, &[])",
                "build_message_frame(ContainerTopic::Healthy, &declaration.encode_payload()?)"),
            "go/neuron_hub.go": (
                "BuildMessageFrame(ContainerTopicRuntimeReady, nil)",
                "payload, err := EncodeResizeAdoptionDeclaration(declaration)",
                "BuildMessageFrame(ContainerTopicHealthy, payload)"),
            "python/neuron_hub.py": (
                "build_message_frame(ContainerTopic.RUNTIME_READY)",
                "build_message_frame(ContainerTopic.HEALTHY, encode_resize_adoption_declaration(declaration))"),
            "typescript/neuron_hub.ts": (
                "buildMessageFrame(ContainerTopic.RuntimeReady)",
                "buildMessageFrame(ContainerTopic.Healthy, encodeResizeAdoptionDeclaration(declaration))"),
        }
        for path, calls in builders.items():
            with self.subTest(path=path):
                source = "".join((ROOT / "prodigy/sdk" / path).read_text().split())
                for call in calls:
                    self.assertTrue("".join(call.split()) in source, f"{path} missing {call}")

    def test_stateful_store_wire_slots(self):
        # Cross-language agreement alone would miss a coordinated renumbering.
        self.assertEqual(self.cpp[26], "statefulStoreSourceBaseline")
        self.assertEqual(self.cpp[27], "statefulStoreSourceCut")
        self.assertEqual(self.cpp[28], "statefulStoreProofRecovery")

    def test_every_rust_topic_names_the_cpp_topic(self):
        mismatches = [f"{value}: rust {name} cpp {self.cpp.get(value)}"
                      for value, name in sorted(self.rust.items())
                      if normalized(name) != normalized(self.cpp.get(value, ""))]
        self.assertEqual(mismatches, [])

    def test_every_live_cpp_topic_is_decodable_in_rust(self):
        missing = [f"{value}: {name}" for value, name in sorted(self.cpp.items())
                   if not name.startswith("reserved") and value not in self.rust]
        self.assertEqual(missing, [])

    def test_reserved_cpp_slots_stay_undecodable_in_rust(self):
        decoded = [f"{value}: {self.decoded[value]}" for value, name in sorted(self.cpp.items())
                   if name.startswith("reserved") and value in self.decoded]
        self.assertEqual(decoded, [])

    def test_rust_decoder_matches_its_enum(self):
        self.assertEqual(self.decoded, self.rust)


ROLE_VALUES = {"clients": 1, "siblings": 2, "cousins": 3, "seeding": 4, "sharding": 5}
ROLE_ENTRY = re.compile(r'^\s*(?:PRODIGY_SERVICE_ROLE_|ServiceRole)?([A-Za-z]+)\s*(?:ServiceRole\s*)?[=:]\s*(\d+)\s*,?\s*$')


def role_table(path, opening, closing):
    text = (ROOT / path).read_text()
    start = text.index(opening)
    body = text[start:text.index(closing, start + len(opening))]
    table = {}
    for line in body.splitlines():
        match = ROLE_ENTRY.match(line)
        if match:
            table[match.group(1).lower()] = int(match.group(2))
    return table


class SdkServiceRoleContract(unittest.TestCase):
    """Every SDK names the five roles with the same wire values."""

    SOURCES = {
        "c": ("prodigy/sdk/c/prodigy_neuron_hub.h", "PRODIGY_SERVICE_ROLE_CLIENTS", "}"),
        "cpp": ("prodigy/sdk/cpp/prodigy_service_role.h", "enum class ServiceRole", "}"),
        "rust": ("prodigy/sdk/rust/neuron_hub.rs", "pub enum ServiceRole", "}"),
        "go": ("prodigy/sdk/go/neuron_hub.go", "ServiceRoleClients", ")"),
        "python": ("prodigy/sdk/python/neuron_hub.py", "class ServiceRole(IntEnum)", "\n\n\n"),
        "typescript": ("prodigy/sdk/typescript/neuron_hub.ts", "export const ServiceRole", "}"),
    }

    def test_every_sdk_has_the_same_five_roles(self):
        for language, (path, opening, closing) in self.SOURCES.items():
            with self.subTest(language=language):
                self.assertEqual(role_table(path, opening, closing), ROLE_VALUES)


if __name__ == "__main__":
    unittest.main()
