#include <memory>

#include <networking/includes.h>
#include <prodigy/dns/resolver.service.h>
#include <prodigy/neuron.hub.h>

namespace ProdigyDns
{

class Application final : public NeuronHubDispatch
{
private:

   std::unique_ptr<NeuronHub> neuron;
   std::unique_ptr<Service> service;

   // Each subscriber is told to the resolver as a pairing of its own
   // ("DNS", clients) service; the token is the Aegis service binding.
   static bool resolverPairing(const ProdigyPairingFrame& pairing, uint64_t service)
   {
      return pairing.secret != 0 && pairing.address != 0 && pairing.pairingToken == service &&
             pairing.role == prodigyPairingServiceRole(service) &&
             pairing.serviceShardGroup == prodigyPairingServiceShardGroup(service);
   }

   bool loadInitialPairings(void)
   {
      for (const ProdigyPairingFrame& pairing : neuron->parameters.advertisementPairings)
      {
         if (resolverPairing(pairing, MeshRegistry::DNS::resolver) == false)
         {
            return false;
         }
         service->pairing(pairing.secret, pairing.pairingToken, true);
      }
      return true;
   }

public:

   bool prepare(int argc, char *argv[])
   {
      Ring::createRing(128, 256, 1536, 256, -1, -1, 0);

      neuron = std::make_unique<NeuronHub>(this);
      neuron->fillFromMainArgs(argc, argv);
      neuron->afterRing();

      RuntimeConfig config;
      if (configure(neuron->parameters, config) == false)
      {
         return false;
      }

      service = std::make_unique<Service>(std::move(config));
      if (loadInitialPairings() == false || service->start() == false)
      {
         return false;
      }

      neuron->signalReady();
      neuron->signalRuntimeReady();
      return true;
   }

   void run(void)
   {
      Ring::start();
   }

   void beginShutdown(void) override
   {
      if (service)
      {
         service->shutdown();
      }
   }

   void advertisementPairing(const ProdigyPairingFrame& pairing) override
   {
      if (service == nullptr || pairing.address == 0 || resolverPairing(pairing, MeshRegistry::DNS::resolver) == false)
      {
         return;
      }
      service->pairing(pairing.secret, pairing.pairingToken, pairing.activate);
   }

   void credentialsRefresh(const CredentialDelta&) override
   {
      if (service)
      {
         service->shutdown();
      }
      Ring::shuttingDown = true;
   }
};

} // namespace ProdigyDns

int main(int argc, char *argv[])
{
   ProdigyDns::Application application;
   if (application.prepare(argc, argv) == false)
   {
      return 1;
   }
   application.run();
   return 0;
}
