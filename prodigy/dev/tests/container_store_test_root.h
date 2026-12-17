#pragma once

#include <prodigy/container.store.root.h>
#include <prodigy/dev/tests/test_host_path_guard.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>

// Declares to the root guard (test_pid_namespace_guard.c) that this unit moves
// the container store and the Neuron runtime parent off the host before use.
extern "C" __attribute__((weak, used)) const int prodigyTestRedirectsContainersRoot = 1;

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
    if (base().empty() == false) return requireIsolated("existing container store test root");
    const char *tmp = std::getenv("TMPDIR");
    std::error_code error;
    const auto scratch = std::filesystem::absolute((tmp && tmp[0]) ? tmp : "/tmp", error);
    if (error || !prodigyTestPrivateScratchParent(scratch.lexically_normal())) return false;
    const auto parent = std::filesystem::canonical(scratch, error);
    if (error || !prodigyTestPrivateScratchParent(parent))
    {
      std::fprintf(stderr, "REFUSED: cannot isolate container store under TMPDIR\n");
      return false;
    }
    std::string pattern = parent.string();
    pattern.append("/prodigy-container-store-XXXXXX");
    char *created = ::mkdtemp(pattern.data());
    if (created == nullptr)
    {
      std::fprintf(stderr, "container store test root: mkdtemp failed\n");
      return false;
    }
    base().assign(created);
    owner() = ::getpid();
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
    return requireIsolated("container store test root");
  }

  // Check scoped overrides too. A failed resolution cannot prove isolation.
  static bool requireIsolated(const char *fixture)
  {
    for (const String *root : {&ContainerStoreRoot::containers(), &ContainerStoreRoot::app(),
                               &ContainerStoreRoot::system(), &ContainerStoreRoot::runtimeParent()})
    {
      std::error_code error;
      const std::string text(reinterpret_cast<const char *>(root->data()), root->size());
      const auto resolved = std::filesystem::weakly_canonical(text, error);
      if (error || !prodigyTestPrivateScratchParent(std::filesystem::path(text).lexically_normal()) ||
          !prodigyTestPrivateScratchParent(resolved))
      {
        std::fprintf(stderr, "%s refused: cannot prove private root for %s\n", fixture, text.c_str());
        return false;
      }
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
