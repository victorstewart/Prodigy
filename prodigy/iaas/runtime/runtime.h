#pragma once

#include <atomic>
#include <memory>
#include <functional>
#include <services/debug.h>

#include <prodigy/bootstrap.config.h>
#include <prodigy/iaas/aws/aws.h>
#include <prodigy/iaas/azure/azure.h>
#include <prodigy/iaas/bootstrap/bootstrap.h>
#include <prodigy/iaas/dev/dev.h>
#include <prodigy/iaas/gcp/gcp.h>
#include <prodigy/iaas/vultr/vultr.h>
#include <prodigy/persistent.state.h>
#include <prodigy/artifact.io.h>
#include <prodigy/persistent.writer.h>

static inline std::unique_ptr<BrainIaaS> prodigyCreateProviderBrainIaaS(
    const ProdigyRuntimeEnvironmentConfig& config,
    ProdigyProviderServices services)
{
  std::unique_ptr<BrainIaaS> provider;
  switch (config.kind)
  {
    case ProdigyEnvironmentKind::dev:
      {
        provider = std::make_unique<DevBrainIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::gcp:
      {
        provider = std::make_unique<GcpBrainIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::aws:
      {
        provider = std::make_unique<AwsBrainIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::azure:
      {
        provider = std::make_unique<AzureBrainIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::vultr:
      {
        provider = std::make_unique<VultrBrainIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::unknown:
    default:
      {
        break;
      }
  }

  if (provider)
  {
    provider->configureProviderServices(services);
  }
  return provider;
}

static inline std::unique_ptr<NeuronIaaS> prodigyCreateProviderNeuronIaaS(
    const ProdigyRuntimeEnvironmentConfig& config,
    ProdigyProviderServices services)
{
  std::unique_ptr<NeuronIaaS> provider;
  switch (config.kind)
  {
    case ProdigyEnvironmentKind::dev:
      {
        provider = std::make_unique<DevNeuronIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::gcp:
      {
        provider = std::make_unique<GcpNeuronIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::aws:
      {
        provider = std::make_unique<AwsNeuronIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::azure:
      {
        provider = std::make_unique<AzureNeuronIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::vultr:
      {
        provider = std::make_unique<VultrNeuronIaaS>();
        break;
      }
    case ProdigyEnvironmentKind::unknown:
    default:
      {
        break;
      }
  }

  if (provider)
  {
    provider->configureProviderServices(services);
  }
  return provider;
}

class RuntimeAwareBrainIaaS : public BrainIaaS {
private:

  ProdigyBootstrapConfig bootstrapConfig;
  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
  ProdigyRuntimeEnvironmentConfig pendingRuntimeEnvironment;
  ProdigyPersistentBootState persistentBootState = {};
  ProdigyPersistentStateStore *stateStore = nullptr;
  using AsyncBootStatePersistence = std::function<bool(ProdigyPersistentBootState, uint64_t, std::function<void(bool)>)>;
  AsyncBootStatePersistence asyncBootStatePersistence = {};
  BootstrapBrainIaaS bootstrapDelegate;
  std::unique_ptr<BrainIaaS> providerDelegate;
  uint64_t inventoryGeneration = 0;
  bool inventoryRefreshDeclined = false;

  void advanceInventoryGeneration()
  {
    // A replacement wrapper may reuse the same address. Never recycle a stamp.
    static std::atomic<uint64_t> next{1};
    uint64_t value = next.load(std::memory_order_relaxed);
    while (value && !next.compare_exchange_weak(value, value + 1, std::memory_order_relaxed)) {}
    inventoryGeneration = value;
  }

  uint32_t activeDelegatedOperations = 0;
  bool providerReconfigurationPending = false;
  bool elasticAddressOperationBatchActive = false;
  bool elasticAddressReleaseFenceActive = false;
  bool providerReconfigurationFenceActive = false;

  BrainIaaS *activeDelegate(void)
  {
    return providerDelegate ? providerDelegate.get() : static_cast<BrainIaaS *>(&bootstrapDelegate);
  }

  const BrainIaaS *activeDelegate(void) const
  {
    return providerDelegate ? providerDelegate.get() : static_cast<const BrainIaaS *>(&bootstrapDelegate);
  }

  void applyRuntimeEnvironment(void)
  {
    inventoryGeneration = 0;
    providerDelegate = prodigyCreateProviderBrainIaaS(runtimeEnvironment, providerServices);
    if (providerDelegate)
    {
      providerDelegate->configureRuntimeEnvironment(runtimeEnvironment);
    }
    advanceInventoryGeneration();
    providerReconfigurationPending = false;
  }

  void applyPendingRuntimeEnvironment(BrainIaaS *completedDelegate)
  {
    if (completedDelegate != nullptr && providerReconfigurationPending &&
        activeDelegatedOperations == 0 &&
        elasticAddressOperationBatchActive == false && elasticAddressReleaseFenceActive == false &&
        providerReconfigurationFenceActive == false &&
        completedDelegate == providerDelegate.get() &&
        completedDelegate->hasActiveControlOperations() == false)
    {
      prodigyOwnRuntimeEnvironmentConfig(pendingRuntimeEnvironment, runtimeEnvironment);
      pendingRuntimeEnvironment = {};
      applyRuntimeEnvironment();
      persistBootState();
    }
  }

  void finishDelegatedOperation(BrainIaaS *completedDelegate, bool applyPending)
  {
    if (activeDelegatedOperations == 0)
    {
      std::abort();
    }
    --activeDelegatedOperations;
    if (applyPending)
    {
      applyPendingRuntimeEnvironment(completedDelegate);
    }
  }

  class DelegatedOperation final
  {
  private:

    RuntimeAwareBrainIaaS *owner;
    BrainIaaS *delegate;

  public:

    DelegatedOperation(RuntimeAwareBrainIaaS& requestedOwner, BrainIaaS *requestedDelegate)
        : owner(&requestedOwner),
          delegate(requestedDelegate)
    {
      ++owner->activeDelegatedOperations;
    }

    ~DelegatedOperation()
    {
      if (owner)
      {
        owner->finishDelegatedOperation(delegate, false);
      }
    }

    void complete(void)
    {
      if (owner)
      {
        RuntimeAwareBrainIaaS *completedOwner = owner;
        owner = nullptr;
        completedOwner->finishDelegatedOperation(delegate, true);
      }
    }

    DelegatedOperation(const DelegatedOperation&) = delete;
    DelegatedOperation& operator=(const DelegatedOperation&) = delete;
  };

  void persistBootState(void)
  {
    persistentBootState.bootstrapConfig = bootstrapConfig;
    prodigyOwnRuntimeEnvironmentConfig(runtimeEnvironment, persistentBootState.runtimeEnvironment);

    if (asyncBootStatePersistence)
    {
      const uint64_t retainedBytes = ProdigyPersistentStateWriter::retainedBytesFor(persistentBootState);
      if (!retainedBytes || !asyncBootStatePersistence(persistentBootState, retainedBytes, [](bool durable) {
            if (!durable) basics_log("RuntimeAwareBrainIaaS async boot-state persist failed\n");
          })) basics_log("RuntimeAwareBrainIaaS async boot-state admission failed\n");
      return;
    }

    if (stateStore == nullptr) return;

    String failure;
    if (stateStore->saveBootState(persistentBootState, &failure) == false)
    {
      basics_log("RuntimeAwareBrainIaaS boot-state persist failed: %s\n", failure.c_str());
    }
  }

public:

  void setAsyncBootStatePersistence(AsyncBootStatePersistence persistence)
  {
    asyncBootStatePersistence = std::move(persistence);
  }

#ifdef PRODIGY_RUNTIME_PERSISTENCE_UNIT
  void installProviderDelegateForTest(std::unique_ptr<BrainIaaS> delegate)
  {
    advanceInventoryGeneration();
    providerDelegate = std::move(delegate);
  }

  bool providerReconfigurationPendingForTest(void) const
  {
    return providerReconfigurationPending;
  }
#endif

  RuntimeAwareBrainIaaS(ProdigyPersistentStateStore *store,
                        const ProdigyBootstrapConfig& bootstrap,
                        const ProdigyPersistentBootState& bootState,
                        ProdigyProviderServices requestedProviderServices)
      : bootstrapConfig(bootstrap),
        stateStore(store),
        bootstrapDelegate(bootstrap)
  {
    providerServices = requestedProviderServices;
    persistentBootState = bootState;
    prodigyOwnRuntimeEnvironmentConfig(bootState.runtimeEnvironment, runtimeEnvironment);
    prodigyStripManagedCloudBootstrapCredentials(runtimeEnvironment);
    prodigyApplyInternalRuntimeEnvironmentDefaults(runtimeEnvironment);
    applyRuntimeEnvironment();
    persistBootState();
  }

  void configureBootstrapTopology(const ProdigyBootstrapConfig& bootstrap)
  {
    if (!providerDelegate) advanceInventoryGeneration();
    bootstrapConfig = bootstrap;
    bootstrapDelegate = BootstrapBrainIaaS(bootstrapConfig);
    persistBootState();
  }

  MachineInventoryBinding machineInventoryBinding() const override
  {
    if (providerDelegate && (providerReconfigurationPending || inventoryRefreshDeclined)) return {};
    return {inventoryGeneration, inventoryGeneration != 0 && providerDelegate != nullptr};
  }

  void boot(void) override
  {
    activeDelegate()->boot();
  }

  bool beginElasticAddressOperationBatch(void) override
  {
    if (elasticAddressOperationBatchActive)
    {
      return false;
    }
    elasticAddressOperationBatchActive = true;
    return true;
  }

  void endElasticAddressOperationBatch(void) override
  {
    if (elasticAddressOperationBatchActive == false)
    {
      return;
    }
    elasticAddressOperationBatchActive = false;
    applyPendingRuntimeEnvironment(providerDelegate.get());
  }

  void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config) override
  {
    if (elasticAddressReleaseFenceActive || providerReconfigurationFenceActive)
    {
      // Releasing a fence cannot attest a configuration we never applied.
      inventoryRefreshDeclined = true;
      return;
    }
    inventoryRefreshDeclined = false;
    ProdigyRuntimeEnvironmentConfig requestedEnvironment;
    prodigyOwnRuntimeEnvironmentConfig(config, requestedEnvironment);
    prodigyStripManagedCloudBootstrapCredentials(requestedEnvironment);
    prodigyApplyInternalRuntimeEnvironmentDefaults(requestedEnvironment);
    if (providerDelegate &&
        (activeDelegatedOperations > 0 || providerDelegate->hasActiveControlOperations() ||
         elasticAddressOperationBatchActive))
    {
      prodigyOwnRuntimeEnvironmentConfig(requestedEnvironment, pendingRuntimeEnvironment);
      providerReconfigurationPending = true;
      return;
    }
    prodigyOwnRuntimeEnvironmentConfig(requestedEnvironment, runtimeEnvironment);
    applyRuntimeEnvironment();
    persistBootState();
  }

  bool setElasticAddressReleaseFenceActive(bool active) override
  {
    if (active && providerDelegate == nullptr)
    {
      return false;
    }
    elasticAddressReleaseFenceActive = active;
    if (active == false)
    {
      applyPendingRuntimeEnvironment(providerDelegate.get());
    }
    return true;
  }

  bool setProviderReconfigurationFenceActive(bool active) override
  {
    providerReconfigurationFenceActive = active;
    if (active == false)
    {
      applyPendingRuntimeEnvironment(providerDelegate.get());
    }
    return true;
  }

  void spinMachines(CoroutineStack *coro, MachineLifetime lifetime, const MachineConfig& config, uint32_t count, bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (coro == nullptr)
    {
      delegate->spinMachines(coro, lifetime, config, count, newMachines, error);
      operation.complete();
      co_return;
    }
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->spinMachines(coro, lifetime, config, count, newMachines, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void spinMachinesForCall(BrainIaaSProvisioningCall& call, CoroutineStack *coro, MachineLifetime lifetime,
                           const MachineConfig& config, uint32_t count, bool isBrain,
                           bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (coro == nullptr)
    {
      delegate->spinMachinesForCall(call, coro, lifetime, config, count, isBrain, newMachines, error);
      operation.complete();
      co_return;
    }
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->spinMachinesForCall(call, coro, lifetime, config, count, isBrain, newMachines, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void configureBootstrapSSHAccess(const String& user, const Vault::SSHKeyPackage& keyPackage, const Vault::SSHKeyPackage& hostKeyPackage, const String& privateKeyPath) override
  {
    persistentBootState.bootstrapSshUser.assign(user);
    persistentBootState.bootstrapSshKeyPackage = keyPackage;
    persistentBootState.bootstrapSshHostKeyPackage = hostKeyPackage;
    persistentBootState.bootstrapSshPrivateKeyPath.assign(privateKeyPath);
    activeDelegate()->configureBootstrapSSHAccess(user, keyPackage, hostKeyPackage, privateKeyPath);
    persistBootState();
  }

  bool supportsDurableProvisioningRetryIdentity(void) const override
  {
    return activeDelegate()->supportsDurableProvisioningRetryIdentity();
  }

  bool supportsIncrementalProvisioningCallbacks() const override
  {
    return providerDelegate ? providerDelegate->supportsIncrementalProvisioningCallbacks() : bootstrapDelegate.supportsIncrementalProvisioningCallbacks();
  }

  bool supportsTransactionalElasticAddresses(void) const override
  {
    return providerDelegate && providerDelegate->supportsTransactionalElasticAddresses();
  }

  bool validateProviderElasticAddressPlan(const ProviderElasticAddressPlan& plan,
                                          const ProviderElasticAddressRequest& request,
                                          uint128_t transactionNonce) const override
  {
    return providerDelegate &&
           providerDelegate->validateProviderElasticAddressPlan(plan, request, transactionNonce);
  }

  void getAccountAllocations(CoroutineStack *coro, std::vector<AccountAllocation>& allocations, String& failure) override
  {
    allocations.clear();
    failure.assign("account allocation inventory incomplete"_ctv);
    const auto binding = machineInventoryBinding();
    if (!coro || !binding.cloud || !binding.generation) co_return;

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    std::vector<AccountAllocation> staged;
    String listingFailure = failure;
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->getAccountAllocations(coro, staged, listingFailure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    // Completion can apply a queued provider change and destroy the delegate.
    operation.complete();
    if (binding != machineInventoryBinding())
    {
      failure.assign("account allocation inventory scope changed"_ctv);
      co_return;
    }
    if (!listingFailure.empty())
    {
      failure = std::move(listingFailure);
      co_return;
    }
    allocations = std::move(staged);
    failure.clear();
  }

  void observePurchase(CoroutineStack *coro, const ProdigyPurchaseAttempt& attempt,
                       std::vector<AccountAllocation>& observed, String& failure) override
  {
    observed.clear();
    failure.reset();
    failure.assign("purchase observation incomplete"_ctv);
    const auto binding = machineInventoryBinding();
    if (!coro || !binding.cloud || !binding.generation) co_return;

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    std::vector<AccountAllocation> staged;
    String observationFailure = failure;
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->observePurchase(coro, attempt, staged, observationFailure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
    if (binding != machineInventoryBinding())
    {
      failure.assign("purchase observation scope changed"_ctv);
      co_return;
    }
    if (!observationFailure.empty())
    {
      failure = std::move(observationFailure);
      co_return;
    }
    if (staged.empty()) co_return;
    observed = std::move(staged);
    failure.clear();
  }

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (coro == nullptr)
    {
      delegate->getMachines(coro, metro, machines, failure);
      operation.complete();
      co_return;
    }
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->getMachines(coro, metro, machines, failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) override
  {
    bootstrapDelegate.getBrains(coro, selfUUID, selfIsBrain, brains, failure);
  }

  bool resolveLocalBrainPeerAddress(IPAddress& address, String& addressText) const override
  {
    return bootstrapDelegate.resolveLocalBrainPeerAddress(address, addressText);
  }

  bool bgpEnabledForEnvironment(void) const override
  {
    if (runtimeEnvironment.bgp.configured())
    {
      return runtimeEnvironment.bgp.config.enabled;
    }

    return providerDelegate ? providerDelegate->bgpEnabledForEnvironment() : false;
  }

  void inferMachineSchemaCpuCapability(CoroutineStack *coro, const MachineConfig& config, MachineSchemaCpuCapability& capability, String& error) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (coro == nullptr)
    {
      delegate->inferMachineSchemaCpuCapability(coro, config, capability, error);
      operation.complete();
      co_return;
    }
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->inferMachineSchemaCpuCapability(coro, config, capability, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  bool supportsAuthoritativeMachineSchemaCpuCapabilityInference(void) const override
  {
    return providerDelegate ? providerDelegate->supportsAuthoritativeMachineSchemaCpuCapabilityInference() : bootstrapDelegate.supportsAuthoritativeMachineSchemaCpuCapabilityInference();
  }

  void preflightClusterCreate(CoroutineStack *coro, const BrainIaaSClusterCreatePreflight& preflight, String& error) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (coro == nullptr)
    {
      delegate->preflightClusterCreate(coro, preflight, error);
      operation.complete();
      co_return;
    }
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->preflightClusterCreate(coro, preflight, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    if (coro == nullptr)
    {
      failure.assign("provider hard reboot coroutine required"_ctv);
      co_return;
    }
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->hardRebootMachine(coro, cloudID, failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void reportHardwareFailure(uint128_t uuid, const String& report) override
  {
    activeDelegate()->reportHardwareFailure(uuid, report);
  }

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) override
  {
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->checkForSpotTerminations(coro, decommissionedIDs);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    if (coro == nullptr)
    {
      failure.assign("provider machine destroy coroutine required"_ctv);
      co_return;
    }
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->destroyMachine(coro, cloudID, failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error) override
  {
    if (coro == nullptr)
    {
      destroyed = 0;
      error.assign("provider cluster destroy coroutine required"_ctv);
      co_return;
    }
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->destroyClusterMachines(coro, clusterUUID, destroyed, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void ensureProdigyMachineTags(CoroutineStack *coro,
                                const String& clusterUUID,
                                const String& cloudID,
                                String& error) override
  {
    if (coro == nullptr)
    {
      error.assign("provider machine tags coroutine required"_ctv);
      co_return;
    }
    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->ensureProdigyMachineTags(coro, clusterUUID, cloudID, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void prepareProviderElasticAddress(CoroutineStack *coro,
                                     const ProviderElasticAddressRequest& request,
                                     uint128_t transactionNonce,
                                     ProviderElasticAddressPlan& plan,
                                     String& error) override
  {
    if (coro == nullptr)
    {
      plan = {};
      error.assign("provider elastic address prepare coroutine required"_ctv);
      co_return;
    }

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->prepareProviderElasticAddress(coro, request, transactionNonce, plan, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void applyProviderElasticAddress(CoroutineStack *coro,
                                   const ProviderElasticAddressPlan& plan,
                                   ProviderElasticAddressAssignment& assignment,
                                   String& error) override
  {
    if (coro == nullptr)
    {
      assignment = {};
      error.assign("provider elastic address apply coroutine required"_ctv);
      co_return;
    }

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->applyProviderElasticAddress(coro, plan, assignment, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void compensateProviderElasticAddress(CoroutineStack *coro,
                                        const ProviderElasticAddressPlan& plan,
                                        String& error) override
  {
    if (coro == nullptr)
    {
      error.assign("provider elastic address compensation coroutine required"_ctv);
      co_return;
    }

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->compensateProviderElasticAddress(coro, plan, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  void releaseProviderElasticAddress(CoroutineStack *coro,
                                     const ProviderElasticAddressRelease& release,
                                     String& error) override
  {
    if (coro == nullptr)
    {
      error.assign("provider elastic address release coroutine required"_ctv);
      co_return;
    }

    BrainIaaS *delegate = activeDelegate();
    DelegatedOperation operation(*this, delegate);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          delegate->releaseProviderElasticAddress(coro, release, error);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    operation.complete();
  }

  uint32_t supportedMachineKindsMask() const override
  {
    return providerDelegate ? providerDelegate->supportedMachineKindsMask() : bootstrapDelegate.supportedMachineKindsMask();
  }

  bool supportsAutoProvision() const override
  {
    return providerDelegate ? providerDelegate->supportsAutoProvision() : bootstrapDelegate.supportsAutoProvision();
  }
};

class RuntimeAwareNeuronIaaS : public NeuronIaaS {
private:

  ProdigyBootstrapConfig bootstrapConfig;
  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
  ProdigyPersistentBootState persistentBootState = {};
  ProdigyPersistentStateStore *stateStore = nullptr;
  using AsyncBootStatePersistence = std::function<bool(ProdigyPersistentBootState, uint64_t, std::function<void(bool)>)>;
  AsyncBootStatePersistence asyncBootStatePersistence = {};
  uint128_t persistentLocalNodeUUID = 0;
  BootstrapNeuronIaaS bootstrapDelegate;
  std::unique_ptr<NeuronIaaS> providerDelegate;

  NeuronIaaS *activeDelegate(void)
  {
    return providerDelegate ? providerDelegate.get() : static_cast<NeuronIaaS *>(&bootstrapDelegate);
  }

  uint128_t resolvePersistentLocalNodeUUID(void)
  {
    if (asyncBootStatePersistence) return persistentLocalNodeUUID;
    if (stateStore == nullptr)
    {
      return 0;
    }

    ProdigyPersistentLocalBrainState localState = {};
    String loadFailure = {};
    if (stateStore->loadLocalBrainState(localState, &loadFailure))
    {
      if (localState.uuid != 0)
      {
        persistentLocalNodeUUID = localState.uuid;
        return persistentLocalNodeUUID;
      }
    }
    else if (loadFailure.size() > 0 && loadFailure != "record not found"_ctv)
    {
      basics_log("RuntimeAwareNeuronIaaS local-state load failed: %s\n", loadFailure.c_str());
    }

    if (bootstrapConfig.nodeRole != ProdigyBootstrapNodeRole::brain)
    {
      return 0;
    }

    uint128_t uuid = 0;
    String failure;
    if (stateStore->loadOrCreateLocalBrainUUID(uuid, &failure) == false)
    {
      basics_log("RuntimeAwareNeuronIaaS local-brain-uuid persist failed: %s\n", failure.c_str());
      return 0;
    }

    persistentLocalNodeUUID = uuid;
    return persistentLocalNodeUUID;
  }

  void persistBootState(void)
  {
    persistentBootState.bootstrapConfig = bootstrapConfig;
    prodigyOwnRuntimeEnvironmentConfig(runtimeEnvironment, persistentBootState.runtimeEnvironment);

    if (asyncBootStatePersistence)
    {
      const uint64_t retainedBytes = ProdigyPersistentStateWriter::retainedBytesFor(persistentBootState);
      if (!retainedBytes || !asyncBootStatePersistence(persistentBootState, retainedBytes, [](bool durable) {
            if (!durable) basics_log("RuntimeAwareNeuronIaaS async boot-state persist failed\n");
          })) basics_log("RuntimeAwareNeuronIaaS async boot-state admission failed\n");
      return;
    }

    if (stateStore == nullptr) return;

    String failure;
    if (stateStore->saveBootState(persistentBootState, &failure) == false)
    {
      basics_log("RuntimeAwareNeuronIaaS boot-state persist failed: %s\n", failure.c_str());
    }
  }

public:

  void setAsyncBootStatePersistence(AsyncBootStatePersistence persistence)
  {
    asyncBootStatePersistence = std::move(persistence);
  }

  RuntimeAwareNeuronIaaS(ProdigyPersistentStateStore *store,
                         const ProdigyBootstrapConfig& bootstrap,
                         const ProdigyPersistentBootState& bootState,
                         ProdigyProviderServices requestedProviderServices)
      : bootstrapConfig(bootstrap),
        stateStore(store),
        bootstrapDelegate(bootstrap)
  {
    providerServices = requestedProviderServices;
    persistentBootState = bootState;
    prodigyOwnRuntimeEnvironmentConfig(bootState.runtimeEnvironment, runtimeEnvironment);
    prodigyStripManagedCloudBootstrapCredentials(runtimeEnvironment);
    prodigyApplyInternalRuntimeEnvironmentDefaults(runtimeEnvironment);
    providerDelegate = prodigyCreateProviderNeuronIaaS(runtimeEnvironment, providerServices);
    if (providerDelegate)
    {
      providerDelegate->configureRuntimeEnvironment(runtimeEnvironment);
    }
    // This is the last startup-only read/create before live persistence is
    // injected. Later gatherSelfData uses the cached identity exclusively.
    persistentLocalNodeUUID = resolvePersistentLocalNodeUUID();
    persistBootState();
  }

  void configureBootstrapTopology(const ProdigyBootstrapConfig& bootstrap)
  {
    bootstrapConfig = bootstrap;
    bootstrapDelegate = BootstrapNeuronIaaS(bootstrapConfig);
    persistBootState();
  }

  void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config) override
  {
    prodigyOwnRuntimeEnvironmentConfig(config, runtimeEnvironment);
    prodigyStripManagedCloudBootstrapCredentials(runtimeEnvironment);
    prodigyApplyInternalRuntimeEnvironmentDefaults(runtimeEnvironment);
    providerDelegate = prodigyCreateProviderNeuronIaaS(runtimeEnvironment, providerServices);
    if (providerDelegate)
    {
      providerDelegate->configureRuntimeEnvironment(runtimeEnvironment);
    }
    persistBootState();
  }

  void gatherSelfData(CoroutineStack *coro, uint128_t& uuid, String& metro, bool& isBrain, EthDevice& eth, IPAddress& private4) override
  {
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          activeDelegate()->gatherSelfData(coro, uuid, metro, isBrain, eth, private4);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    if (uint128_t persistentUUID = resolvePersistentLocalNodeUUID(); persistentUUID != 0)
    {
      uuid = persistentUUID;
    }
    isBrain = (bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain);
  }

  NeuronBGPConfigurationRetry gatherBGPConfig(
      NeuronBGPConfig& config, EthDevice& eth, const IPAddress& private4) override
  {
    if (prodigyResolveRuntimeEnvironmentBGPOverride(runtimeEnvironment, private4, config))
    {
      return NeuronBGPConfigurationRetry::none;
    }

    return activeDelegate()->gatherBGPConfig(config, eth, private4);
  }

  ProdigyHostTask<bool> refreshBGPConfiguration(CoroutineStack *coro) override
  {
    if (runtimeEnvironment.bgp.configured())
    {
      co_return true;
    }

    co_return co_await activeDelegate()->refreshBGPConfiguration(coro);
  }

  void setLocalContainerPrefixes(const Vector<IPPrefix>& prefixes) override
  {
    activeDelegate()->setLocalContainerPrefixes(prefixes);
  }

};
