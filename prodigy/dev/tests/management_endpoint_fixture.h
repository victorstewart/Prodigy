#pragma once

#include <prodigy/types.h>

// The Mothership management endpoint is part of the v38 tail of the master authority
// runtime state. Its two secrets move to a trailing sidecar field.
static MothershipManagementEndpointConfig managementEndpointFixture(void)
{
  MothershipManagementEndpointConfig config = {};
  config.address[0] = 0x20;
  config.address[1] = 0x01;
  config.address[15] = 0x42;
  config.port = 8443;
  config.clusterStaticPrivateKey.fill(0xA5);
  config.mothershipStaticPublicKey.fill(0x5C);
  config.psk.fill(0x3E);
  return config;
}
