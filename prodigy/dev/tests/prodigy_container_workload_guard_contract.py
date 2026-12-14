#!/usr/bin/env python3
"""Fails when an executable that a test packages into a container carries the
test PID namespace guard (tests/test_pid_namespace_guard.c).

Prodigy can run a container's application as root and as pid 1 of the
container's PID namespace. The guard refuses exactly that, so a workload that
carries it exits 2 before serving and its deployment never becomes healthy.

Usage: prodigy_container_workload_guard_contract.py <dev CMakeLists.txt>
       <tests directory> <guarded target>...

An executable counts as packaged when:
  - an add_custom_command that runs Discombobulator or prepares an app context
    (--binary/--context) names it through $<TARGET_FILE...:target> or DEPENDS;
  - an add_test runs a script that builds an app with Discombobulator and passes
    the executable's build path or $<TARGET_FILE:target> as an argument.
"""

import re
import sys
from pathlib import Path


def balanced_calls(text, command):
   """Yields the argument text of every `command(...)` call."""
   pattern = re.compile(r"\b" + re.escape(command) + r"\s*\(", re.IGNORECASE)
   for match in pattern.finditer(text):
      depth = 1
      index = match.end()
      while index < len(text) and depth:
         if text[index] == "(":
            depth += 1
         elif text[index] == ")":
            depth -= 1
         index += 1
      yield text[match.end():index - 1]


def packages_apps(script):
   try:
      body = script.read_text(errors="replace")
   except OSError:
      return False
   return "discombobulator" in body.lower() or "--kind app" in body


def main():
   if len(sys.argv) < 3:
      print(__doc__, file=sys.stderr)
      return 2
   cmake_file = Path(sys.argv[1])
   tests_dir = Path(sys.argv[2])
   guarded = set(sys.argv[3:])
   text = cmake_file.read_text()
   # Drop comments so a mention in prose is not a use.
   text = re.sub(r"#[^\n]*", "", text)

   names = r"[A-Za-z0-9_]+"
   packaged = {}

   for body in balanced_calls(text, "add_custom_command"):
      lowered = body.lower()
      if "discombobulator" not in lowered and "--binary" not in body and "--context" not in body:
         continue
      for target in re.findall(r"\$<TARGET_FILE(?:_DIR)?:(" + names + r")>", body):
         packaged.setdefault(target, "an app-packaging custom command")
      depends = re.search(r"\bDEPENDS\b(.*?)(?:\b(?:COMMENT|WORKING_DIRECTORY|VERBATIM|BYPRODUCTS|OUTPUT)\b|$)", body, re.S)
      if depends:
         for token in depends.group(1).split():
            packaged.setdefault(token, "an app-packaging custom command's DEPENDS")

   for body in balanced_calls(text, "add_test"):
      scripts = re.findall(r"\$\{CMAKE_CURRENT_SOURCE_DIR\}/tests/([A-Za-z0-9_.-]+\.(?:sh|py))", body)
      if not any(packages_apps(tests_dir / script) for script in scripts):
         continue
      label = "the app-packaging test script " + ", ".join(scripts)
      for target in re.findall(r"\$\{CMAKE_BINARY_DIR\}/(" + names + r")\b", body):
         packaged.setdefault(target, label)
      for target in re.findall(r"\$<TARGET_FILE:(" + names + r")>", body):
         packaged.setdefault(target, label)

   violations = sorted(target for target in packaged if target in guarded)
   for target in violations:
      print(f"FAIL: {target} is packaged into a container by {packaged[target]} but carries the test PID "
            f"namespace guard; add it to PRODIGY_CONTAINER_WORKLOAD_TARGETS", file=sys.stderr)
   if violations:
      return 1
   print(f"PASS: none of {len(guarded)} guarded executables is packaged into a container "
         f"({len(packaged)} packaged names checked)")
   return 0


if __name__ == "__main__":
   sys.exit(main())
