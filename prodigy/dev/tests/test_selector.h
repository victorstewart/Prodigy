#pragma once

// Test selectors: PRODIGY_TEST_ONLY=<name> (or a unit's own value variable)
// runs one named slice of a unit, and PRODIGY_TEST_<NAME>_ONLY=1 flags select
// a slice by presence. A selector the unit does not know used to fall through
// to the full suite, so a stale binary or a typo ran every test, including the
// ones that launch containers. Each unit that reads a selector calls this first
// in main, before it touches anything: a set but unknown selector, or a
// PRODIGY_*_ONLY flag the unit does not read, refuses the run and lists the
// valid selectors. An empty value means no selector, as it always has.
// prodigy_test_selector_contract.py keeps each list equal to the selectors the
// unit's source compares against.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string_view>

extern char **environ;

[[nodiscard]] static inline bool prodigyTestSelectorsKnown(const char *valueVariable,
                                                           std::initializer_list<std::string_view> values,
                                                           std::initializer_list<std::string_view> flags = {})
{
   auto listValid = [&]() -> void {
      std::fprintf(stderr, "Valid %s values:", valueVariable);
      for (std::string_view value : values) std::fprintf(stderr, " %.*s", int(value.size()), value.data());
      std::fprintf(stderr, "\n");
      if (flags.size() > 0)
      {
         std::fprintf(stderr, "Valid selector flags:");
         for (std::string_view flag : flags) std::fprintf(stderr, " %.*s", int(flag.size()), flag.data());
         std::fprintf(stderr, "\n");
      }
   };

   bool known = true;
   if (const char *selected = std::getenv(valueVariable); selected != nullptr && selected[0] != '\0')
   {
      bool matched = false;
      for (std::string_view value : values) matched = matched || value == selected;
      if (matched == false)
      {
         std::fprintf(stderr, "REFUSED: unknown test selector %s=%s; no test ran.\n", valueVariable, selected);
         known = false;
      }
   }

   for (char **entry = environ; entry != nullptr && *entry != nullptr; ++entry)
   {
      const std::string_view assignment = *entry;
      const std::string_view name = assignment.substr(0, assignment.find('='));
      if (name.starts_with("PRODIGY_") == false || name.ends_with("_ONLY") == false || name == valueVariable) continue;
      bool matched = false;
      for (std::string_view flag : flags) matched = matched || flag == name;
      if (matched == false)
      {
         std::fprintf(stderr, "REFUSED: unknown test selector flag %.*s; no test ran.\n", int(name.size()), name.data());
         known = false;
      }
   }

   if (known == false) listValid();
   return known;
}
