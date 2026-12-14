#pragma once

#include <networking/includes.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// The one definition of where container state lives on a machine: the
// containers root (/containers), the app store (/containers/store), the
// system store (/containers/system-store) and the parent of the Neuron's
// runtime state (/run).  Every product path the Neuron
// derives below the containers root comes from this class; no other product
// file names these directories.
//
// The process-wide roots default to the production layout and production never
// changes them.  A unit test's main() points them at a private mkdtemp
// directory before anything touches the store, so tests never reach the
// host's /containers.  Set them only while no store work is in flight: worker
// threads read them without synchronization.
//
// This class is also the single owner of which names and paths below the
// containers root are valid.  A path is derived only from a valid entry name,
// and a tree is removed only when it lies strictly beneath a root and is not
// one of the shared parent directories, so a nameless container can never
// resolve to, or remove, /containers or /containers/storage.
class ContainerStoreRoot {
public:

  // A machine's production layout.  Remote install and removal scripts
  // describe a target machine with these, never with this process's roots.
  static constexpr auto productionContainers = "/containers"_ctv;
  static constexpr auto productionApp = "/containers/store"_ctv;
  static constexpr auto productionSystem = "/containers/system-store"_ctv;
  // The verified tmpfs that holds Neuron-private runtime state: each
  // container's runtime directory (prodigy/containers/<uuid>, with its
  // neuron.soc) and the ingress admission records (prodigy/ingress-admission).
  static constexpr auto productionRuntimeParent = "/run"_ctv;
  static constexpr auto productionCgroupRoot = "/sys/fs/cgroup/containers.slice"_ctv;

  static const String& cgroupRoot(void)
  {
    return processCgroupRoot;
  }

  static void setCgroupRoot(const String& root)
  {
    String next = owned(root);
    requireAbsolute(next);
    processCgroupRoot.assign(next);
  }

  static const String& containers(void)
  {
    return processContainers;
  }

  static const String& app(void)
  {
    return processApp;
  }

  static const String& runtimeParent(void)
  {
    return processRuntimeParent;
  }

  // "<runtime parent>/prodigy/<relative>".
  static String runtimePath(const char *relative)
  {
    String path = {};
    path.assign(processRuntimeParent);
    path.append("/prodigy/"_ctv);
    path.append(relative, strlen(relative));
    return path;
  }

  static const String& system(void)
  {
    return processSystem;
  }

  // "<containers root>" alone, or "<containers root>/<relative>" for one of
  // its fixed children ("storage", ".storage-provenance", ...).  Never pass a
  // container name here: names go through containersEntry().
  static String containersPath(const char *relative = "")
  {
    String path = {};
    path.assign(processContainers);
    if (relative[0] != '\0')
    {
      if (path.size() == 0 || path[path.size() - 1] != '/') path.append('/');
      path.append(relative, strlen(relative));
    }
    return path;
  }

  // Returns "<app root>/<name>" for an entry directly in the app store.
  static String appEntry(const String& name)
  {
    String path = {};
    path.assign(processApp);
    if (path.size() == 0 || path[path.size() - 1] != '/')
    {
      path.append('/');
    }
    path.append(name);
    return path;
  }

  // A name that may become one path component below a root: not empty, not
  // "." or "..", and without '/' or NUL.
  static bool validEntryName(const String& name)
  {
    if (name.size() == 0 || (name.size() == 1 && name[0] == '.') ||
        (name.size() == 2 && name[0] == '.' && name[1] == '.'))
    {
      return false;
    }
    for (uint64_t index = 0; index < name.size(); ++index)
    {
      if (name[index] == '/' || name[index] == '\0') return false;
    }
    return true;
  }

  // Builds "<containers root>/<name><suffix>" into path.  Refuses, logs and
  // clears path when name is not a valid entry name.
  static bool containersEntry(const String& name, String& path, const char *purpose, const char *suffix = "")
  {
    return entryBelow(containersPath(), name, path, purpose, suffix);
  }

  // Builds "<containers root>/storage/<name><suffix>" the same way.
  static bool storageEntry(const String& name, String& path, const char *purpose, const char *suffix = "")
  {
    return entryBelow(containersPath("storage"), name, path, purpose, suffix);
  }

  // The check at the point of removal, independent of how the path was
  // built: after normalising repeated and trailing slashes, the path has no
  // "." or ".." component, lies strictly beneath the containers, app or
  // system root, and is none of the shared parents (a root itself, or
  // storage, .storage-handoffs or .storage-provenance below /containers).
  // Refuses and logs otherwise.
  static bool removable(const String& path, const char *purpose)
  {
    std::string normalized;
    bool valid = normalize(path, normalized);
    if (valid)
    {
      std::string containersRoot;
      std::string appRoot;
      std::string systemRoot;
      valid = normalize(processContainers, containersRoot) && normalize(processApp, appRoot) &&
              normalize(processSystem, systemRoot) &&
              (strictlyBeneath(normalized, containersRoot) || strictlyBeneath(normalized, appRoot) ||
               strictlyBeneath(normalized, systemRoot));
      for (const std::string& parent : {appRoot, systemRoot, containersRoot + "/storage",
                                        containersRoot + "/.storage-handoffs", containersRoot + "/.storage-provenance"})
      {
        valid = valid && normalized != parent;
      }
    }
    if (valid == false)
    {
      std::fprintf(stderr, "container store refused %s: [%.*s] is not a removable tree below the container roots\n",
                   purpose, int(path.size()), reinterpret_cast<const char *>(path.data()));
    }
    return valid;
  }

  // Fails closed: an empty or relative root would resolve store paths outside
  // any store, so the process aborts rather than run with one.
  static void set(const String& appRoot, const String& systemRoot)
  {
    set(processContainers, appRoot, systemRoot);
  }

  static void set(const String& containersRoot, const String& appRoot, const String& systemRoot)
  {
    // Copy first: any argument may be one of the current roots.
    String nextContainers = {};
    nextContainers.assign(containersRoot);
    String nextApp = {};
    nextApp.assign(appRoot);
    String nextSystem = {};
    nextSystem.assign(systemRoot);
    requireAbsolute(nextContainers);
    requireAbsolute(nextApp);
    requireAbsolute(nextSystem);
    processContainers.assign(nextContainers);
    processApp.assign(nextApp);
    processSystem.assign(nextSystem);
    if (processContainers != nextContainers || processApp != nextApp || processSystem != nextSystem)
    {
      std::abort();
    }
  }

  // Fails closed like set(): the parent must be absolute.
  static void setRuntimeParent(const String& parent)
  {
    String next = {};
    next.assign(parent);
    requireAbsolute(next);
    processRuntimeParent.assign(next);
  }

  static void restoreProduction(void)
  {
    set(String(productionContainers), String(productionApp), String(productionSystem));
    setRuntimeParent(String(productionRuntimeParent));
    setCgroupRoot(String(productionCgroupRoot));
  }

private:

  static void requireAbsolute(String& root)
  {
    if (root.size() < 2 || root[0] != '/')
    {
      std::abort();
    }
  }

  static bool entryBelow(const String& parent, const String& name, String& path, const char *purpose, const char *suffix)
  {
    path.clear();
    if (validEntryName(name) == false)
    {
      std::fprintf(stderr, "container store refused %s: invalid container name [%.*s]\n", purpose,
                   int(name.size()), reinterpret_cast<const char *>(name.data()));
      return false;
    }
    path.assign(parent);
    if (path.size() == 0 || path[path.size() - 1] != '/') path.append('/');
    path.append(name);
    path.append(suffix, strlen(suffix));
    return true;
  }

  // Collapses repeated slashes and drops a trailing one.  Fails on a relative
  // path, the filesystem root, or any "." or ".." component.
  static bool normalize(const String& path, std::string& normalized)
  {
    normalized.clear();
    const std::string text(reinterpret_cast<const char *>(path.data()), path.size());
    if (text.empty() || text[0] != '/' || text.find('\0') != std::string::npos) return false;
    size_t at = 0;
    while (at < text.size())
    {
      while (at < text.size() && text[at] == '/') ++at;
      if (at == text.size()) break;
      size_t end = text.find('/', at);
      if (end == std::string::npos) end = text.size();
      const std::string component = text.substr(at, end - at);
      if (component == "." || component == "..") return false;
      normalized.push_back('/');
      normalized.append(component);
      at = end;
    }
    return normalized.empty() == false;
  }

  static bool strictlyBeneath(const std::string& path, const std::string& root)
  {
    return path.size() > root.size() + 1 && path.compare(0, root.size(), root) == 0 && path[root.size()] == '/';
  }

  // Owned copies: a String built directly from a `_ctv` is a read-only view
  // that a later assign() cannot overwrite.
  static String owned(const String& view)
  {
    String copy = {};
    copy.assign(view);
    return copy;
  }

  static inline String processContainers = owned(String(productionContainers));
  static inline String processApp = owned(String(productionApp));
  static inline String processSystem = owned(String(productionSystem));
  static inline String processRuntimeParent = owned(String(productionRuntimeParent));
  static inline String processCgroupRoot = owned(String(productionCgroupRoot));
};
