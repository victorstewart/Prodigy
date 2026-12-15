#pragma once

#include <optional>
#include <utility>

enum class StatisticType : uint16_t {

  single,
  average,
  sampled // Only emit the last measurement taken since the previous consumption.
};

class Statistics {
private:

  friend class NeuronHub;

  class Statistic {
  public:

    virtual ~Statistic() = default;
    virtual void takeMeasurement(uint64_t measurement) = 0;
    virtual std::optional<uint64_t> consumeMeasurement(void) = 0;

    // Older NeuronHub writers emit every installed key and require an integer.
    uint64_t consume(void)
    {
      return consumeMeasurement().value_or(0);
    }
  };

  class Single : public Statistic {
  public:

    uint64_t value {0};

    void takeMeasurement(uint64_t measurement)
    {
      value = measurement;
    }

    std::optional<uint64_t> consumeMeasurement(void)
    {
      uint64_t copy = value;
      value = 0;
      return copy;
    }
  };

  class Sampled : public Statistic {
  public:

    std::optional<uint64_t> value;

    void takeMeasurement(uint64_t measurement) override
    {
      value = measurement;
    }

    std::optional<uint64_t> consumeMeasurement(void) override
    {
      return std::exchange(value, std::nullopt);
    }
  };

  class Average : public Statistic {
  public:

    uint32_t atLeastN; // at least these many measurements to calculate anything
    uint64_t total {0};
    uint32_t nMeasurements {0};

    void takeMeasurement(uint64_t value)
    {
      total += value;
      nMeasurements += 1;
    }

    std::optional<uint64_t> consumeMeasurement(void) // we can configure this to calculate metrics besdies averages in the future
    {
      uint64_t avg = 0;

      // we don't want a couple measurments to spark chaos
      // also unless we're heavily loaded this is irrelevant anyway
      if (nMeasurements > atLeastN)
      {
        avg = total / nMeasurements;
      }

      total = 0;
      nMeasurements = 0;

      return avg;
    }

    Average(uint32_t _atLeastN)
        : atLeastN(_atLeastN),
          total(0),
          nMeasurements(0)
    {}
  };

  bytell_hash_map<uint64_t, Statistic *> stats;

  void writeStatistics(String& buffer)
  {
    uint32_t headerOffset = Message::appendHeader(buffer, ContainerTopic::statistics);

    consumeEach([&](uint64_t key, uint64_t value) {
      Message::append(buffer, key);
      Message::append(buffer, value);
    });

    Message::finish(buffer, headerOffset);
  }

public:

  template <typename Visitor>
  void consumeEach(Visitor&& visitor)
  {
    for (const auto& [key, stat] : stats)
    {
      if (!stat)
      {
        continue;
      }
      if (auto value = stat->consumeMeasurement())
      {
        visitor(key, *value);
      }
    }
  }

  template <StatisticType type, typename... Args>
  void installMetric(uint64_t key, Args&&...args)
  {
    Statistic *stat = nullptr;

    if constexpr (type == StatisticType::single)
    {
      stat = new Single(); // args
    }
    else if constexpr (type == StatisticType::average)
    {
      stat = new Average(std::forward<Args>(args)...);
    }
    else if constexpr (type == StatisticType::sampled)
    {
      stat = new Sampled();
    }
    else
    {
      return;
    }

    stats.insert_or_assign(key, stat);
  }

  void collectMeasurement(uint64_t key, uint64_t value)
  {
    auto it = stats.find(key);
    if (it == stats.end() || it->second == nullptr)
    {
      return;
    }
    it->second->takeMeasurement(value);
  }

  ~Statistics()
  {
    for (auto& kv : stats)
    {
      delete kv.second;
    }
    stats.clear();
  }
};
