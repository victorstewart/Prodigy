#include <arpa/inet.h>

#pragma once

class MeshNode {
public:

  int32_t remainingSubscriberCapacity; // prediction based on subscriber count and normalized stress
  uint16_t applicationID; // to provide cross application exclusion when needed

  bytell_hash_subset<uint64_t, MeshNode *> subscribedTo;
  bytell_hash_subset<uint64_t, MeshNode *> advertisingTo;

  bytell_hash_map<uint64_t, Subscription> subscriptions;
  bytell_hash_map<uint64_t, Advertisement> advertisements;

  uint128_t meshAddress; // container-network IPv6, used for all subscriptions and advertisements

  static uint128_t addressForFragment(const struct container_network_subnet6_prefix& subnet, uint8_t datacenterFragment, uint32_t machineFragment, uint8_t containerFragment)
  {
    // Assemble IPv6 address bytes: 11-byte container-network prefix, 1-byte datacenter fragment,
    // 3-byte machine fragment, 1-byte container fragment.
    uint128_t address = 0;
    uint8_t *p = reinterpret_cast<uint8_t *>(&address);
    memcpy(p + 0, subnet.value, 11);
    p[11] = datacenterFragment;
    p[12] = static_cast<uint8_t>((machineFragment >> 16) & 0xFF);
    p[13] = static_cast<uint8_t>((machineFragment >> 8) & 0xFF);
    p[14] = static_cast<uint8_t>(machineFragment & 0xFF);
    p[15] = containerFragment;
    return address;
  }

  void setMeshAddress(const struct container_network_subnet6_prefix& subnet, uint8_t datacenterFragment,
                      uint32_t machineFragment, uint8_t containerFragment) {
    meshAddress = addressForFragment(subnet,datacenterFragment,machineFragment,containerFragment);
  }

  virtual uint128_t pairingAddress(void) const
  {
    return meshAddress;
  }

  virtual bool readyForPairingNotifications(void) const
  {
    return true;
  }

  virtual bool readyForSubscriptionPairingNotifications(void) const
  {
    return readyForPairingNotifications();
  }

  virtual uint64_t pairingDeploymentID(void) const
  {
    return 0;
  }

  virtual const void *pairingMachineIdentity(void) const
  {
    return nullptr;
  }

  virtual bool excludesPairingWith(const MeshNode *peer) const
  {
    (void)peer;
    return false;
  }

  // A subscription can restrict a single service without excluding other
  // edges to the same advertiser.
  virtual bool permitsSubscriptionPairing(const MeshNode *, uint64_t) const { return true; }

  // True while this node declares `service` but may not advertise it at all
  // (a single-holder member demoted for a lost control stream).
  virtual bool advertisementGated(uint64_t service) const
  {
    (void)service;
    return false;
  }

  // True when this advertiser may not be paired with `subscriber`: a member
  // of a single-holder deployment that is not its shard group's durable
  // holder is never paired with a subscriber of another application.
  virtual bool advertisementGatedTo(const MeshNode *subscriber) const
  {
    (void)subscriber;
    return false;
  }


  virtual void advertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID, bool activate) = 0; // sent to advertiser
  virtual void subscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID, bool activate) = 0; // sent to subscriber
  virtual void replayAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID)
  {
    advertisementPairing(secret, address, service, applicationID, true);
  }
  virtual void replaySubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID)
  {
    subscriptionPairing(secret, address, service, port, applicationID, true);
  }

  // This node's own shard group as its peers are told it, or NoShardGroup for
  // a stateless node.
  virtual uint32_t pairingShardGroup(void) const
  {
    return ProdigySDK::NoShardGroup;
  }

  // An advertiser's notice also names the subscriber's own shard group, so the
  // mesh passes the subscriber node where it has it.  The node is visible to
  // the advertisementPairing callbacks for the duration of the call.
  const MeshNode *pairingSubscriber = nullptr;

  void advertisementPairingFor(const MeshNode *subscriber, uint128_t secret, uint128_t address, uint64_t service, bool activate)
  {
    const MeshNode *outer = pairingSubscriber;
    pairingSubscriber = subscriber;
    advertisementPairing(secret, address, service, subscriber->applicationID, activate);
    pairingSubscriber = outer;
  }
  void replayAdvertisementPairingFor(const MeshNode *subscriber, uint128_t secret, uint128_t address, uint64_t service)
  {
    const MeshNode *outer = pairingSubscriber;
    pairingSubscriber = subscriber;
    replayAdvertisementPairing(secret, address, service, subscriber->applicationID);
    pairingSubscriber = outer;
  }

};
