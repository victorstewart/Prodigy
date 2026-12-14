#pragma once

// A Prodigy container keeps its crash report and boot stage at the root of its
// own filesystem (/crashreport.txt, /bootstage.txt), where the Neuron collects
// them. The same names written by any other process land on the host's real
// root. The container child records the identity of "/" right after
// pivot_root in PRODIGY_INTERNAL_CONTAINER_ROOT_ID; a process writes those
// root files only while its "/" is still that recorded root. A process that
// Prodigy did not start inside a container (a daemon or a unit test on the
// host) has no record and is refused.
//
// The variable is internal to Prodigy's own hub and test code, not part of the
// SDK contract. Its value is "<st_dev>:<st_ino>" of the container's "/" as the
// container itself sees it: exactly what stat("/") returns inside the
// container, so it tells a workload nothing about the host it could not
// already read.
//
// Plain C so that the C test guard linked into every test executable can share
// this check.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define PRODIGY_CONTAINER_ROOT_ENVIRONMENT "PRODIGY_INTERNAL_CONTAINER_ROOT_ID"

static inline int prodigyFormatContainerRootIdentity(char *buffer, size_t capacity)
{
   struct stat root;
   if (stat("/", &root) != 0)
   {
      return 0;
   }

   int written = snprintf(buffer, capacity, "%llu:%llu", (unsigned long long)root.st_dev, (unsigned long long)root.st_ino);
   return written > 0 && (size_t)written < capacity;
}

static inline int prodigyProcessIsInsideItsContainerRoot(void)
{
   const char *recorded = getenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT);
   if (recorded == NULL || recorded[0] == '\0')
   {
      return 0;
   }

   char current[64];
   return prodigyFormatContainerRootIdentity(current, sizeof(current)) && strcmp(current, recorded) == 0;
}
