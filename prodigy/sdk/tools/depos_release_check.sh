# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# The C and C++ package configs tell an SDK user to `cargo install` the Depos
# version this release was built from. Refuse a release whose Depos version is
# not on crates.io yet: its users could not install it.
require_published_depos_version()
{
   local version="$1"

   if [[ -z "${version}" ]]
   then
      printf 'release refused: the SDK build named no Depos version\n' >&2
      return 1
   fi
   if ! cargo info --quiet "depos@${version}" >/dev/null 2>&1
   then
      printf 'release refused: depos %s is not on crates.io; publish Depos %s first, then cut the SDK release\n' \
         "${version}" "${version}" >&2
      return 1
   fi
}
