#pragma once

#include <prodigy/container.store.root.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>

// A unit test never touches the host's /containers.  Its main() calls
// ContainerStoreTestRoot::install() before anything reaches the container
// store: the process-wide containers, app and system roots move to a fresh
// mkdtemp directory (laid out like /containers), and the Neuron's runtime
// parent (/run in production) moves to a private tmpfs directory on /dev/shm;
// both are removed when the process exits.  A fixture that launches, fails or destroys a container
// first calls ContainerStoreTestRoot::requireIsolated(), which refuses to go
// on while any root still resolves to the host's /containers.
class ContainerStoreTestRoot {
public:

  static bool install(void)
  {
    if (base().empty() == false) return true;
    const char *tmp = std::getenv("TMPDIR");
    std::string pattern = (tmp && tmp[0]) ? tmp : "/tmp";
    pattern.append("/prodigy-container-store-XXXXXX");
    char *created = ::mkdtemp(pattern.data());
    if (created == nullptr)
    {
      std::fprintf(stderr, "container store test root: mkdtemp failed\n");
      return false;
    }
    base().assign(created);
    owner() = ::getpid();
    std::error_code error = {};
    std::filesystem::create_directories(std::filesystem::path(base()) / "store", error);
    if (error)
    {
      std::fprintf(stderr, "container store test root: cannot create %s/store\n", base().c_str());
      remove();
      return false;
    }
    ContainerStoreRoot::set(String(base().c_str()), String((base() + "/store").c_str()),
                            String((base() + "/system-store").c_str()));
    // The Neuron requires its runtime parent to be a tmpfs (production: /run).
    // A private directory on /dev/shm stands in, so tests never create
    // /run/prodigy on the host.
    std::string runtimePattern = "/dev/shm/prodigy-unit-run-XXXXXX";
    char *runtimeCreated = ::mkdtemp(runtimePattern.data());
    if (runtimeCreated == nullptr)
    {
      std::fprintf(stderr, "container store test root: mkdtemp of the runtime parent failed\n");
      remove();
      return false;
    }
    runtime().assign(runtimeCreated);
    ContainerStoreRoot::setRuntimeParent(String(runtime().c_str()));
    std::atexit(remove);
    return true;
  }

  // Fails closed: true only while no process-wide root is, or lies below,
  // the host's /containers.  Prints why it refused.
  static bool requireIsolated(const char *fixture)
  {
    const String productionRoot = String(ContainerStoreRoot::productionContainers);
    const std::string production(reinterpret_cast<const char *>(productionRoot.data()), productionRoot.size());
    for (const String *root : {&ContainerStoreRoot::containers(), &ContainerStoreRoot::app(), &ContainerStoreRoot::system()})
    {
      std::error_code error = {};
      const std::string text(reinterpret_cast<const char *>(root->data()), root->size());
      const std::string resolved = std::filesystem::weakly_canonical(std::filesystem::path(text), error).lexically_normal().string();
      const std::string checked = error ? std::filesystem::path(text).lexically_normal().string() : resolved;
      if (checked == production || checked == production + "/" || checked.rfind(production + "/", 0) == 0)
      {
        std::fprintf(stderr, "%s refused: container root %s resolves to the host's %s\n", fixture, text.c_str(), production.c_str());
        return false;
      }
    }
    if (ContainerStoreRoot::runtimeParent() == String(ContainerStoreRoot::productionRuntimeParent))
    {
      std::fprintf(stderr, "%s refused: the Neuron runtime parent is the host's /run\n", fixture);
      return false;
    }
    return true;
  }

  // The private directory that holds this process's app and system stores.
  static const std::string& path(void)
  {
    return base();
  }

private:

  static std::string& base(void)
  {
    static std::string value = {};
    return value;
  }

  static std::string& runtime(void)
  {
    static std::string value = {};
    return value;
  }

  static pid_t& owner(void)
  {
    static pid_t value = 0;
    return value;
  }

  // A forked child that exits must not remove its parent's store.
  static void remove(void)
  {
    if (base().empty() || owner() != ::getpid()) return;
    // The roots keep naming the removed private directories: a late worker
    // or static destructor then fails on a missing path instead of reaching
    // the host's /containers or /run.
    std::error_code error = {};
    std::filesystem::remove_all(std::filesystem::path(base()), error);
    base().clear();
    if (runtime().empty() == false)
    {
      std::filesystem::remove_all(std::filesystem::path(runtime()), error);
      runtime().clear();
    }
  }
};

// Points the process-wide roots at another directory for one scope, then
// restores the roots it replaced.  Use only while no store work is in flight.
class ScopedContainerStoreRoot {
public:

  explicit ScopedContainerStoreRoot(const String& appRoot)
  {
    previousApp.assign(ContainerStoreRoot::app());
    previousSystem.assign(ContainerStoreRoot::system());
    ContainerStoreRoot::set(absolute(appRoot), previousSystem);
  }

  ScopedContainerStoreRoot(const String& appRoot, const String& systemRoot)
  {
    previousApp.assign(ContainerStoreRoot::app());
    previousSystem.assign(ContainerStoreRoot::system());
    ContainerStoreRoot::set(absolute(appRoot), absolute(systemRoot));
  }

  ~ScopedContainerStoreRoot()
  {
    ContainerStoreRoot::set(previousApp, previousSystem);
  }

  ScopedContainerStoreRoot(const ScopedContainerStoreRoot&) = delete;
  ScopedContainerStoreRoot& operator=(const ScopedContainerStoreRoot&) = delete;

private:

  // Fixtures often name a directory relative to the working directory; the
  // process-wide roots are always absolute.
  static String absolute(const String& root)
  {
    const std::string text(reinterpret_cast<const char *>(root.data()), root.size());
    std::error_code error = {};
    const std::filesystem::path resolved = std::filesystem::absolute(std::filesystem::path(text), error);
    String path = {};
    path.assign(error ? text.c_str() : resolved.c_str());
    return path;
  }

  String previousApp = {};
  String previousSystem = {};
};

// Points only the containers root at a fixture directory for one scope, for
// fixtures that lay out their own /containers tree, then restores it.
class ScopedContainersRoot {
public:

  explicit ScopedContainersRoot(const String& root)
  {
    previous.assign(ContainerStoreRoot::containers());
    ContainerStoreRoot::set(root, ContainerStoreRoot::app(), ContainerStoreRoot::system());
  }

  ~ScopedContainersRoot()
  {
    ContainerStoreRoot::set(previous, ContainerStoreRoot::app(), ContainerStoreRoot::system());
  }

  ScopedContainersRoot(const ScopedContainersRoot&) = delete;
  ScopedContainersRoot& operator=(const ScopedContainersRoot&) = delete;

private:

  String previous = {};
};
