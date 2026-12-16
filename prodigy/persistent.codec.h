#pragma once

#include <type_traits>
#include <services/bitsery.h>

template <typename T>
struct ProdigyPersistentSerializerIsWriter
    : std::bool_constant<[] constexpr {
        if constexpr (requires { T::isProdigyPersistentWriter; }) return T::isProdigyPersistentWriter;
        return false;
      }()> {
};

template <typename OutputAdapter, typename Context>
struct ProdigyPersistentSerializerIsWriter<bitsery::Serializer<OutputAdapter, Context>> : std::true_type {
};

// Replays the persistent Bitsery schema without producing I/O.  Unlike a
// normal String copy, borrowed text fields become heap-owned before a Request
// can outlive the Ring callback that supplied it. Already-owned storage moves
// with the Request and needs no second copy. This deliberately follows
// the serialization schema rather than maintaining a second field list.
class ProdigyOwningSchemaVisitor {
  bool valid = true;
  struct Adapter {
    bool isCompletedSuccessfully() const { return true; }
    bitsery::ReaderError error() const { return bitsery::ReaderError::NoError; }
    void error(bitsery::ReaderError) {}
  } adapterValue;

  void own(String& value)
  {
    if (!valid || value.size() == 0 || value.ownsMemory()) return;
    String copied(const_cast<uint8_t *>(value.data()), value.size(), Copy::yes, value.size());
    if (copied.size() != value.size()) { valid = false; return; }
    value = std::move(copied);
  }

  template <typename T>
  void visit(T& value)
  {
    if constexpr (std::is_same_v<std::remove_cvref_t<T>, String>) own(value);
    else if constexpr (requires { serialize(*this, value); }) serialize(*this, value);
  }

public:
  static constexpr bool isProdigyPersistentWriter = true;
  bool ok() const { return valid; }
  Adapter& adapter() { return adapterValue; }
  const Adapter& adapter() const { return adapterValue; }
  template <typename T> void value1b(T&) {}
  template <typename T> void value2b(T&) {}
  template <typename T> void value4b(T&) {}
  template <typename T> void value8b(T&) {}
  template <typename T> void value16b(T&) {}
  template <typename T> void text1b(T& value, uint64_t) { own(value); }
  template <typename T> void text2b(T& value, uint64_t) { own(value); }
  template <typename T> void text4b(T& value, uint64_t) { own(value); }
  template <typename T> void object(T& value) { visit(value); }
  // Frozen captures already own all fields before the worker can see them.
  template <typename Samples, typename Capture> void frozenMetricSamples(Samples&, const Capture&) {}
  template <typename States> void frozenServingStates(const States&) {}
  template <typename Bundle> void frozenUpdateBundle(const Bundle& bytes) { valid &= bytes.owned(); }
  template <typename T> void detachPersistentValue(T& value) { visit(value); }
  template <typename Map> void detachPersistentMap(Map& values)
  {
    Map detached = {};
    detached.reserve(values.size());
    for (const auto& item : values)
    {
      auto key = item.first;
      auto value = item.second;
      visit(key);
      visit(value);
      detached.insert_or_assign(std::move(key), std::move(value));
    }
    values = std::move(detached);
  }
  template <typename T> void container(T& values, uint64_t)
  {
    for (auto& value : values) visit(value);
  }
  template <typename T> void container1b(T& values, uint64_t) { container(values, 0); }
  template <typename T> void container2b(T& values, uint64_t) { container(values, 0); }
  template <typename T> void container4b(T& values, uint64_t) { container(values, 0); }
  template <typename T> void container8b(T& values, uint64_t) { container(values, 0); }
  template <typename T> void container16b(T& values, uint64_t) { container(values, 0); }
  template <typename T, typename Fn>
  void container(T& values, uint64_t, Fn&& entry)
  {
    for (auto& value : values) entry(*this, value);
  }
  template <typename Map, typename Extension, typename Fn>
  void ext(Map& values, Extension, Fn&& entry)
  {
    if constexpr (requires (typename Map::value_type item) { item.first; item.second; })
    {
      // Map keys are intentionally exposed as const. Rebuild the map with
      // detached mutable copies instead of casting away that invariant.
      Map detached = values;
      detached.clear();
      for (const auto& item : values)
      {
        std::remove_cvref_t<decltype(item.first)> key = item.first;
        std::remove_cvref_t<decltype(item.second)> value = item.second;
        entry(*this, key, value);
        detached.insert_or_assign(std::move(key), std::move(value));
      }
      values = std::move(detached);
    }
    else
    {
      for (auto& item : values)
      {
        if constexpr (requires { entry(*this, item); }) entry(*this, item);
      }
    }
  }
  template <typename T, typename Extension>
  void ext(T&, Extension) {}
};
