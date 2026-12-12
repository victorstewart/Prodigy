#pragma once

#include <prodigy/brain/machine.h>

// The scalar test capacities already include the operator's reserve. Feed
// the live profile a net artifact grant and a separate mounted data volume.
static void seedPlacementInventory(Machine& machine, uint32_t artifacts, uint32_t data)
{
  machine.hardware.inventoryComplete = true;
  machine.hardware.cpu.logicalCores = std::max(1, machine.nLogicalCores_available);
  machine.hardware.memory.totalMB = std::max(1, machine.memoryMB_available);
  MachineDiskHardwareProfile disk = {};
  disk.model.assign(prodigyContainerArtifactPoolModel);
  disk.mountPath.assign("/containers"_ctv);
  disk.sizeMB = artifacts;
  machine.hardware.disks.push_back(disk);
  disk.model.assign(prodigyContainerStorageFilesystemModel);
  disk.mountPath.assign("/srv/data"_ctv);
  disk.sizeMB = data;
  machine.hardware.disks.push_back(disk);
  machine.refreshStorageCapacity();
}
