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

   bool loadInitialPairings(void)
   {
      for (const ProdigyPairingFrame& pairing : neuron->parameters.advertisementPairings)
      {
         if (!pairing.activate || !service->advertisementPairing(pairing))
         {
            return false;
         }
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
      if (service)
      {
         (void)service->advertisementPairing(pairing);
      }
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
