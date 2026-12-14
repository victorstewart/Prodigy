#!/usr/bin/env python3
"""Fails when a Prodigy unit can fall through an unknown test selector.

Every unit under prodigy/dev/tests that reads PRODIGY_TEST_ONLY, a
PRODIGY_*_ONLY flag or its own *_ONLY value variable must call
prodigyTestSelectorsKnown (tests/test_selector.h) as the first statement of
main. The selectors listed in that call must equal the selectors the source
compares against, and every selector that CMakeLists.txt passes to a unit must
be one that unit knows. Each such unit must also be registered for its
unknown-selector refusal test (tests/prodigy_test_selector_refusal.sh).

Usage: prodigy_test_selector_contract.py <prodigy root> [--print <unit.cpp>]
"""

import pathlib
import re
import sys

VALUE_COMPARE = re.compile(
    r'strcmp\(\s*(?:only|selector|testOnly|(?:std::|::)?getenv\("PRODIGY_TEST_ONLY"\))\s*,\s*"([^"]+)"\s*\)')
DAEMON_CASE = re.compile(r'\brun\("([^"]+)"')
FLAG_READ = re.compile(r'getenv\("(PRODIGY_\w+_ONLY)"\)')
CALL = re.compile(r'prodigyTestSelectorsKnown\((.*?)\)\s*==\s*false', re.S)
MAIN = re.compile(r'\bint main\([^)]*\)\s*\{\s*(.*?);', re.S)
REGISTERED = re.compile(r'PRODIGY_TEST_ONLY=([A-Za-z0-9_.${}-]+)\s+(?:\$<TARGET_FILE:(\w+)>|\$\{CMAKE_BINARY_DIR\}/(\w+))')


def expected(source):
   flags = set(FLAG_READ.findall(source))
   variable = "PRODIGY_TEST_ONLY"
   values = set(VALUE_COMPARE.findall(source))
   if "PRODIGY_MOTHERSHIP_DAEMON_UNIT_ONLY" in flags:
      variable = "PRODIGY_MOTHERSHIP_DAEMON_UNIT_ONLY"
      values = set(DAEMON_CASE.findall(source))
   flags.discard(variable)
   flags.discard("PRODIGY_TEST_ONLY")
   return variable, values, flags


def reads_selector(source):
   return "PRODIGY_TEST_ONLY" in source or FLAG_READ.search(source) is not None


def declared(source):
   match = CALL.search(source)
   if match is None:
      return None
   literals = re.findall(r'"([^"]*)"', match.group(1))
   body = match.group(1)
   flag_part = body[body.find("}") + 1:]
   flags = set(re.findall(r'"([^"]*)"', flag_part))
   return literals[0], set(literals[1:]) - flags, flags


def main():
   root = pathlib.Path(sys.argv[1])
   tests = root / "prodigy" / "dev" / "tests"
   if len(sys.argv) == 4 and sys.argv[2] == "--print":
      variable, values, flags = expected((tests / sys.argv[3]).read_text())
      print(f'  if (prodigyTestSelectorsKnown("{variable}", {{' + ", ".join(f'"{v}"' for v in sorted(values)) + "}"
            + (", {" + ", ".join(f'"{f}"' for f in sorted(flags)) + "}" if flags else "") + ") == false) return 2;")
      return 0

   failures = []
   known_by_target = {}
   for path in sorted(tests.glob("*.cpp")):
      source = path.read_text()
      if not reads_selector(source) or "int main(" not in source:
         continue
      variable, values, flags = expected(source)
      known_by_target[path.stem] = values
      found = declared(source)
      if found is None:
         failures.append(f"{path.name} reads a test selector but never calls prodigyTestSelectorsKnown")
         continue
      first = MAIN.search(source)
      if first is None or "prodigyTestSelectorsKnown" not in first.group(1):
         failures.append(f"{path.name}: prodigyTestSelectorsKnown must be the first statement of main")
      if found[0] != variable:
         failures.append(f"{path.name}: checks {found[0]} but reads {variable}")
      if found[1] != values:
         failures.append(f"{path.name}: selector list differs from the source: missing {sorted(values - found[1])}, "
                         f"stale {sorted(found[1] - values)}")
      if found[2] != flags:
         failures.append(f"{path.name}: flag list differs from the source: missing {sorted(flags - found[2])}, "
                         f"stale {sorted(found[2] - flags)}")

   cmake = (root / "prodigy" / "dev" / "CMakeLists.txt").read_text()
   for selector, target_a, target_b in REGISTERED.findall(cmake):
      target = target_a or target_b
      if "$" in selector or target not in known_by_target:
         continue
      if selector not in known_by_target[target]:
         failures.append(f"CMakeLists.txt passes PRODIGY_TEST_ONLY={selector} to {target}, which does not know it")

   loop = re.search(r'foreach\(prodigy_selector_unit IN ITEMS(.*?)\)', cmake, re.S)
   registered_units = set(loop.group(1).split()) if loop else set()
   for target in sorted(set(known_by_target) - registered_units):
      failures.append(f"{target} has selectors but no {target}_unknown_selector refusal test in CMakeLists.txt")

   if failures:
      print("test selector contract failed:\n  " + "\n  ".join(failures))
      return 1
   print(f"test selector contract passed ({len(known_by_target)} units with selectors)")
   return 0


if __name__ == "__main__":
   sys.exit(main())
