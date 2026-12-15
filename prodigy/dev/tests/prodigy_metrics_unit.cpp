#include <prodigy/brain/metric.checkpoint.h>
#include <prodigy/persistent.state.h>
#include <prodigy/overload.metrics.h>
#include <services/debug.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

static bool approximatelyEqual(double lhs, double rhs, double epsilon = 1e-6)
{
  return std::fabs(lhs - rhs) <= epsilon;
}

static double interpolatePercentile(Vector<float> samples, double percentile)
{
  if (samples.size() == 0)
  {
    return 0;
  }
  if (samples.size() == 1)
  {
    return samples[0];
  }

  std::sort(samples.begin(), samples.end());

  const double position = percentile * double(samples.size() - 1);
  const uint32_t lowerIndex = uint32_t(position);
  const uint32_t upperIndex = (lowerIndex + 1 < samples.size()) ? (lowerIndex + 1) : lowerIndex;
  const double fraction = position - double(lowerIndex);

  const double lowerValue = samples[lowerIndex];
  const double upperValue = samples[upperIndex];
  return lowerValue + ((upperValue - lowerValue) * fraction);
}

static void makeDeterministicSamples(Vector<float>& out, uint32_t count, uint64_t seed)
{
  out.clear();
  out.reserve(count);

  uint64_t state = seed;
  for (uint32_t i = 0; i < count; ++i)
  {
    state = (state * 6'364'136'223'846'793'005ULL) + 1'442'695'040'888'963'407ULL;
    const uint32_t high = uint32_t(state >> 32);
    const double normalized = double(high) / double(0xFFFFFFFFu);
    const float jitter = float((int64_t(i % 37) - 18) * 0.03125);
    out.push_back(float((normalized * 2000.0) - 1000.0) + jitter);
  }
}

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static void testMeasuredTimeExports(TestSuite& suite)
{
  MetricsStore store, restored;
  auto report = [&](int64_t ms, int allocated) {
    store.record(1, 2, ProdigyMetrics::kvStorageAllocatedBytesKey(), ms, allocated);
    store.record(1, 2, ProdigyMetrics::kvStorageGrantBytesKey(), ms, 100);
    store.record(1, 2, ProdigyMetrics::kvStorageWriteReserveBytesKey(), ms, 0);
  };
  auto pressure = [](const MetricsStore& source) {
    return source.storagePressure(1, {{2, 0}}, 1, 100000, 4999, 2999, 50);
  };
  Vector<ProdigyMetricSample> samples;
  ProdigyMetricCheckpointReplay replay;
  ProdigyMetricCheckpointCursors cursors;
  auto checkpoint = [&](bool base, size_t keep, size_t appended) {
    ProdigyMetricCheckpointFrame frame;
    ProdigyMetricCheckpointCursors next;
    bool changed = false;
    if (!prodigyBuildMetricCheckpoint(*store.captureSnapshot(), base ? nullptr : &cursors, frame, next, changed) ||
        !changed || !replay.apply(frame, base)) return false;
    cursors.swap(next);
    replay.exportSamples(samples);
    restored.importSamples(samples);
    for (const auto& row : frame.rows)
      if (row.keep != keep || row.appended.size() != appended) return false;
    return frame.rows.size() == 3;
  };

  report(98000, 100);
  report(99000, 0);
  suite.expect(checkpoint(true, 0, 2), "metric_measured_ordered_base");
  report(90000, 100); // Delayed pre-resize report after a fresh zero.
  auto samePressure = [&] {
    auto p = pressure(restored);
    return p.complete && p.weightedPct == 50 && p.fullestPct == 50;
  };
  store.exportSamples(samples);
  restored.importSamples(samples);
  suite.expect(pressure(store).fullestPct == 50 && samePressure(), "metric_measured_peer_export");
  store.captureSnapshot()->exportSamples(samples);
  restored.importSamples(samples);
  suite.expect(samePressure(), "metric_measured_frozen_export");
  suite.expect(checkpoint(false, 0, 3) && samePressure(), "metric_measured_late_delta_reorders_row");
  suite.expect(checkpoint(true, 0, 3) && samePressure(), "metric_measured_late_base");
  report(100000, 0);
  suite.expect(checkpoint(false, 3, 1), "metric_measured_ordered_append_after_reorder");
  // The sorted row starts at 90000, but trimming the arrival ring removes 98000.
  store.trimRetention(100000, 1000);
  suite.expect(checkpoint(false, 0, 3) && samples.front().ms == 90000 && pressure(restored).fullestPct == 0,
               "metric_measured_reordered_trim_does_not_keep_wrong_suffix");
  store.trimRetention(100000, 500);
  suite.expect(checkpoint(false, 0, 1), "metric_measured_trim_past_reorder");
  report(101000, 40);
  suite.expect(checkpoint(false, 1, 1), "metric_measured_resume_ordered_delta");
  report(99999, 100);
  suite.expect(checkpoint(false, 0, 3) && pressure(restored).complete &&
                   pressure(restored).weightedPct == 50, "metric_measured_future_does_not_hide_due_sample");
}

static void testStoragePressure(TestSuite& suite)
{
  MetricsStore store;
  const uint64_t allocated = ProdigyMetrics::kvStorageAllocatedBytesKey();
  const uint64_t grant = ProdigyMetrics::kvStorageGrantBytesKey();
  const uint64_t reserve = ProdigyMetrics::kvStorageWriteReserveBytesKey();
  suite.expect(allocated == 0x16d6954d6a2c74d1ULL && grant == 0xba8a4327f7fce54cULL &&
                   reserve == 0xb259cdeb227257dfULL &&
                   ProdigyMetrics::kvStorageUsablePressurePctKey() == ProdigyMetrics::metricKeyForName("kv.storageUsablePressurePct"),
               "storage_pressure_metric_names_match_the_sender");
  const Vector<MetricsStore::StorageMember> members = {{11, 0}, {12, 0}, {13, 0}, {21, 1}};
  auto report = [&](uint128_t uuid, int64_t ms, double used, double limit = 110, double reserved = 10) {
    store.record(7, uuid, allocated, ms, used);
    store.record(7, uuid, grant, ms, limit);
    store.record(7, uuid, reserve, ms, reserved);
  };
  auto pressure = [&](double percentile = 50, int64_t window = 500) {
    return store.storagePressure(7, members, 2, 1000, window, 99, percentile);
  };

  report(99, 1000, 100); // no longer serving
  report(13, 900, 99);   // exactly one period old
  report(11, 1001, 99);  // future, before late arrivals
  store.record(7, 11, allocated, 950, 100);
  store.record(7, 11, grant, 950, 110);
  store.record(7, 11, reserve, 951, 10);
  store.record(8, 11, reserve, 950, 10);
  suite.expect(!pressure().hasFresh, "storage_pressure_requires_one_uuid_time_and_deployment_for_all_bytes");

  report(11, 901, 90);
  auto partial = pressure();
  suite.expect(partial.hasFresh && !partial.complete && !partial.allGroups && partial.fullestPct == 90,
               "storage_pressure_missing_group_preserves_fullest_guard");
  report(21, 1000, 0, 350, 50);
  partial = pressure();
  suite.expect(partial.allGroups && !partial.complete && partial.weightedPct == 22.5 && partial.fullestPct == 90,
               "storage_pressure_zero_is_measured_and_stale_replica_excluded");
  report(12, 990, 160, 240, 40); // 80 percent on 200 usable bytes
  report(13, 1000, 0);
  auto full = pressure();
  suite.expect(full.complete && full.allGroups && full.weightedPct == 22.5 && full.fullestPct == 90,
               "storage_pressure_weights_only_the_fullest_replica_once_per_group");

  store.clear();
  report(11, 500, 30);
  report(11, 999, 120, 220, 20);
  report(11, 999, 120, 220, 20); // identical replay contributes once
  report(21, 1000, 20);
  auto sustained = pressure();
  suite.expect(sustained.fullestPct == 45 && approximatelyEqual(sustained.weightedPct, 110.0 / 3) &&
                   pressure(100).fullestPct == 60 && pressure(50, 499).fullestPct == 60,
               "storage_pressure_uses_member_percentile_and_latest_usable_weight");
  report(11, 1000, 201, 220, 20);
  auto exhausted = pressure();
  suite.expect(exhausted.fullestPct == 100 && approximatelyEqual(exhausted.weightedPct, 140.0 / 3),
               "storage_pressure_no_headroom_triggers_guard_before_sustained_growth");

  store.clear();
  report(11, 1000, 0, 10, 10);
  report(21, 1000, 0, 9, 10);
  auto noCapacity = pressure();
  suite.expect(noCapacity.hasFresh && noCapacity.allGroups && noCapacity.fullestPct == 100 &&
                   noCapacity.weightedPct == 100, "storage_pressure_reserve_saturates_without_underflow");
  store.record(7, 11, allocated, 1000, 99);
  store.record(7, 21, grant, 1000, 100);
  suite.expect(!pressure().hasFresh, "storage_pressure_conflicting_duplicate_is_not_a_measurement");
}

int main(void)
{
  TestSuite suite;
  testMeasuredTimeExports(suite);
  testStoragePressure(suite);

  MetricsStore store;

  const uint64_t deploymentID = 11;
  const uint64_t metricKey = 0xAA55;
  const uint128_t containerA = uint128_t(0x1001);
  const uint128_t containerB = uint128_t(0x1002);

  {
    Vector<float> out;
    store.collectValues(deploymentID, nullptr, metricKey, 10'000, 5000, true, out);
    suite.expect(out.size() == 0, "empty_collect_fleet");
  }

  // Insert base samples for two containers.
  store.record(deploymentID, containerA, metricKey, 1000, 10.0);
  store.record(deploymentID, containerA, metricKey, 2000, 20.0);
  store.record(deploymentID, containerB, metricKey, 2500, 30.0);
  store.record(deploymentID, containerB, metricKey, 3000, 40.0);

  {
    Vector<float> out;
    store.collectValues(deploymentID, nullptr, metricKey, 3000, 2000, true, out); // cutoff = 1'000
    suite.expect(out.size() == 4, "fleet_collect_count");
  }

  {
    Vector<float> out;
    store.collectValues(deploymentID, &containerA, metricKey, 3000, 2000, false, out); // cutoff = 1'000
    suite.expect(out.size() == 2, "container_collect_count");
    suite.expect(approximatelyEqual(out[0], 10.0) && approximatelyEqual(out[1], 20.0), "container_collect_values");
  }

  {
    Vector<float> out;
    store.collectValues(deploymentID, nullptr, metricKey, 3000, 500, true, out); // cutoff = 2'500
    suite.expect(out.size() == 2, "lookback_cutoff_count");
    suite.expect(approximatelyEqual(out[0], 30.0) && approximatelyEqual(out[1], 40.0), "lookback_cutoff_boundary_inclusive");
  }

  {
    MetricsStore monotonicStore;
    monotonicStore.record(deploymentID, containerA, metricKey, 10'000, 1.0);
    monotonicStore.record(deploymentID, containerA, metricKey, 9000, 2.0); // out-of-order timestamp
    Vector<float> out;
    monotonicStore.collectValues(deploymentID, &containerA, metricKey, 10'000, 100, false, out); // cutoff = 9'900
    suite.expect(out.size() == 2, "monotonic_timestamp_clamp");
  }

  {
    MetricsStore measured;
    measured.record(deploymentID, containerA, metricKey, 1000, 1.0);
    measured.record(deploymentID, containerA, metricKey, 2000, 2.0);
    measured.record(deploymentID, containerA, metricKey, 2001, 3.0);
    Vector<float> out;
    measured.collectValues(deploymentID, nullptr, metricKey, 2000, 1000, true, out, true);
    suite.expect(out.size() == 2 && out[0] == 1 && out[1] == 2, "measured_ordered_inclusive_bounds");
    measured.collectValues(deploymentID, &containerA, metricKey, 999, 100, false, out, true);
    suite.expect(out.empty(), "measured_future_only_has_no_value");

    // Both arrivals follow a future point. The stale one must stay out and
    // the one exactly at the query time must still count.
    measured.record(deploymentID, containerB, metricKey, 999, 4.0);
    measured.record(deploymentID, containerB, metricKey, 2000, 5.0);
    measured.collectValues(deploymentID, nullptr, metricKey, 2000, 1000, true, out, true);
    suite.expect(out.size() == 3 && out[0] == 1 && out[1] == 2 && out[2] == 5, "measured_fleet_uses_original_times");
    measured.collectValues(deploymentID, nullptr, metricKey, 2001, 1000, true, out, true);
    suite.expect(out.size() == 3 && out[0] == 2 && out[1] == 3 && out[2] == 5, "measured_future_admitted_when_due");
    measured.collectValues(deploymentID, nullptr, metricKey, 2000, 1000, true, out);
    suite.expect(out.size() == 5, "ordinary_fleet_preserves_timestamp_clamp");
  }

  {
    MetricsStore measured;
    for (uint32_t i = 0; i < 1024; ++i)
      measured.record(deploymentID, containerA, metricKey, 2001, 1.0);
    measured.record(deploymentID, containerA, metricKey, 1999, 2.0);
    measured.record(deploymentID, containerA, metricKey, 2000, 3.0);
    Vector<float> out;
    measured.collectValues(deploymentID, &containerA, metricKey, 2000, 1, false, out, true);
    suite.expect(out.size() == 2 && out[0] == 2 && out[1] == 3, "measured_late_members_after_future_block");
  }

  {
    MetricsStore growthStore;
    for (uint32_t i = 0; i < 8192; ++i)
    {
      growthStore.record(deploymentID, containerA, metricKey, int64_t(i + 1), double(i));
    }

    Vector<float> out;
    growthStore.collectValues(deploymentID, nullptr, metricKey, 8192, 8192, true, out);
    suite.expect(out.size() == 8192, "ring_growth_preserves_all_samples");
    suite.expect(approximatelyEqual(out.front(), 0.0) && approximatelyEqual(out.back(), 8'191.0), "ring_growth_value_order");
  }

  {
    MetricsStore trimStore;
    for (uint32_t i = 0; i < 100; ++i)
    {
      trimStore.record(deploymentID, containerA, metricKey, int64_t(i * 100), double(i));
    }

    trimStore.trimRetention(9900, 2000); // cutoff = 7'900

    Vector<float> out;
    trimStore.collectValues(deploymentID, nullptr, metricKey, 9900, 10'000, true, out);
    suite.expect(out.size() == 21, "retention_trim_count");
    suite.expect(approximatelyEqual(out.front(), 79.0) && approximatelyEqual(out.back(), 99.0), "retention_trim_values");
  }

  {
    MetricsStore wrapStore;
    for (uint32_t i = 0; i < 20'000; ++i)
    {
      const int64_t nowMs = int64_t(i + 1);
      wrapStore.record(deploymentID, containerA, metricKey, nowMs, double(i % 100));
      if ((i % 64) == 0)
      {
        wrapStore.trimRetention(nowMs, 2048);
      }
    }

    Vector<float> out;
    wrapStore.collectValues(deploymentID, nullptr, metricKey, 20'000, 2048, true, out);
    suite.expect(out.size() > 0 && out.size() <= (2048 + 64), "wraparound_collect_respects_window");
  }

  {
    Vector<float> out;
    store.collectValues(deploymentID, nullptr, metricKey, 3000, 2000, true, out);
    const double p9137 = interpolatePercentile(out, 0.9137);
    const double p50 = interpolatePercentile(out, 0.50);
    suite.expect(approximatelyEqual(p9137, 37.411, 1e-3), "arbitrary_percentile_91_37");
    suite.expect(approximatelyEqual(p50, 25.0, 1e-6), "median_percentile_50");
  }

  {
    Vector<float> samples;
    makeDeterministicSamples(samples, 4096, 0xBADC0FFEEULL);

    const double percentiles[] = {
        0.001,
        0.0175,
        0.1375,
        0.333333,
        0.5,
        0.9137,
        0.950001,
        0.999};

    for (uint32_t i = 0; i < uint32_t(sizeof(percentiles) / sizeof(percentiles[0])); ++i)
    {
      const double p = percentiles[i];

      Vector<float> expectedSamples = samples;
      const double expected = interpolatePercentile(expectedSamples, p);

      Vector<float> scalarSamples = samples;
      const double scalar = metricsPercentileSelectScalar(scalarSamples, p);

      Vector<float> dispatchSamples = samples;
      const double dispatch = metricsPercentileSelect(dispatchSamples, p);

      char scalarName[96];
      char dispatchName[96];
      std::snprintf(scalarName, sizeof(scalarName), "percentile_scalar_ab_%u", i);
      std::snprintf(dispatchName, sizeof(dispatchName), "percentile_dispatch_ab_%u", i);
      suite.expect(approximatelyEqual(scalar, expected, 1e-4), scalarName);
      suite.expect(approximatelyEqual(dispatch, expected, 1e-4), dispatchName);

#if defined(__x86_64__) || defined(__i386__)
      if (metricsCpuSupportsAVX512F())
      {
        Vector<float> avxSamples = samples;
        const double avx = metricsPercentileSelectAVX512Kernel(avxSamples, p);
        char avxName[96];
        std::snprintf(avxName, sizeof(avxName), "percentile_avx512_ab_%u", i);
        suite.expect(approximatelyEqual(avx, expected, 1e-4), avxName);
      }
#endif
    }
  }

  {
    Vector<float> repeated;
    repeated.reserve(2048);
    for (uint32_t i = 0; i < 2048; ++i)
    {
      repeated.push_back(float(i % 16));
    }

    Vector<float> expectedSamples = repeated;
    const double expected = interpolatePercentile(expectedSamples, 0.9255);
    Vector<float> scalarSamples = repeated;
    Vector<float> dispatchSamples = repeated;
    const double scalar = metricsPercentileSelectScalar(scalarSamples, 0.9255);
    const double dispatch = metricsPercentileSelect(dispatchSamples, 0.9255);
    suite.expect(approximatelyEqual(scalar, expected, 1e-6), "percentile_repeated_scalar");
    suite.expect(approximatelyEqual(dispatch, expected, 1e-6), "percentile_repeated_dispatch");
  }

  {
    float src[1024];
    float dst[1024];
    for (uint32_t i = 0; i < 1024; ++i)
    {
      src[i] = float(i) * 0.25f;
      dst[i] = 0.0f;
    }
    metricsCopyFloat(src, dst, 1024);
    suite.expect(std::memcmp(src, dst, sizeof(src)) == 0, "simd_copy_matches_memcpy");
  }

  {
    MetricsStore multiMetricStore;
    const uint64_t metricA = 100;
    const uint64_t metricB = 101;

    for (uint32_t i = 0; i < 500; ++i)
    {
      multiMetricStore.record(deploymentID, containerA, metricA, int64_t(i + 1), double(i));
      multiMetricStore.record(deploymentID, containerA, metricB, int64_t(i + 1), double(500 - i));
    }

    Vector<float> outA;
    Vector<float> outB;
    multiMetricStore.collectValues(deploymentID, nullptr, metricA, 500, 250, true, outA);
    multiMetricStore.collectValues(deploymentID, nullptr, metricB, 500, 250, true, outB);

    suite.expect(outA.size() == 251 && outB.size() == 251, "multi_metric_group_window_count");
    suite.expect(approximatelyEqual(outA.front(), 249.0) && approximatelyEqual(outB.front(), 251.0), "multi_metric_group_window_values");
  }

  {
    ProdigyPersistentBrainSnapshot snapshot = {};
    constexpr uint32_t sampleCount = 70'000;
    snapshot.metricSamples.reserve(sampleCount);

    for (uint32_t index = 0; index < sampleCount; ++index)
    {
      ProdigyMetricSample sample = {};
      sample.ms = 1'800'000'000'000 + int64_t(index);
      sample.deploymentID = deploymentID;
      sample.containerUUID = containerA + index;
      sample.metricKey = metricKey;
      sample.value = float(index % 4096);
      snapshot.metricSamples.push_back(sample);
    }

    String serialized = {};
    BitseryEngine::serialize(serialized, snapshot);

    ProdigyPersistentBrainSnapshot decoded = {};
    const bool deserialized = BitseryEngine::deserializeSafe(serialized, decoded);
    suite.expect(deserialized, "metric_snapshot_above_uint16_deserializes");
    suite.expect(decoded.metricSamples.size() == sampleCount, "metric_snapshot_above_uint16_count");
    suite.expect(
        decoded.metricSamples.size() == sampleCount && decoded.metricSamples.front() == snapshot.metricSamples.front() && decoded.metricSamples.back() == snapshot.metricSamples.back(),
        "metric_snapshot_above_uint16_edges");
  }

  {
    MetricsStore snapshotStore;
    const uint64_t snapshotDeployment = 0x5501;
    const uint128_t snapshotContainer = uint128_t(0x5502);
    const uint64_t snapshotMetric = 0x5503;
    for (uint32_t index = 0; index < 1'500; ++index)
      snapshotStore.record(snapshotDeployment, snapshotContainer, snapshotMetric, index, double(index));
    Vector<ProdigyMetricSample> legacy;
    snapshotStore.exportSamples(legacy);
    const auto frozen = snapshotStore.captureSnapshot();
    Vector<ProdigyMetricSample> captured;
    frozen->exportSamples(captured);
    bool exactLegacyOrder = captured.size() == legacy.size();
    for (size_t index = 0; exactLegacyOrder && index < captured.size(); ++index)
      exactLegacyOrder = captured[index] == legacy[index];
    suite.expect(frozen->sampleCount() == 1'500 && frozen->retainedBytes() >= 1'500 * (sizeof(int64_t) + sizeof(float)) &&
                     exactLegacyOrder,
                 "metric_snapshot_exports_exact_legacy_flat_order_with_cached_accounting");

    for (uint32_t index = 0; index < 2'000; ++index)
      snapshotStore.record(snapshotDeployment, snapshotContainer, snapshotMetric, 2'000 + index, double(2'000 + index));
    snapshotStore.trimRetention(3'999, 100);
    snapshotStore.clear();
    Vector<ProdigyMetricSample> afterMutation;
    frozen->exportSamples(afterMutation);
    suite.expect(afterMutation.size() == 1'500 && afterMutation.front().value == 0.0f &&
                     afterMutation.back().value == 1'499.0f,
                 "metric_snapshot_survives_append_growth_trim_and_store_clear");

    MetricsStore concurrentStore;
    for (uint32_t index = 0; index < 1'500; ++index)
      concurrentStore.record(snapshotDeployment, snapshotContainer, snapshotMetric, index, double(index));
    const auto concurrentFrozen = concurrentStore.captureSnapshot();
    std::atomic<bool> readerSucceeded = true;
    std::thread reader([&] {
      for (uint32_t attempt = 0; attempt < 64; ++attempt)
      {
        Vector<ProdigyMetricSample> workerExport;
        concurrentFrozen->exportSamples(workerExport);
        if (workerExport.size() != 1'500 || workerExport.front().value != 0.0f || workerExport.back().value != 1'499.0f)
          readerSucceeded.store(false);
      }
    });
    for (uint32_t index = 0; index < 2'000; ++index)
      concurrentStore.record(snapshotDeployment, snapshotContainer, snapshotMetric, 2'000 + index, double(index));
    concurrentStore.trimRetention(3'999, 100);
    concurrentStore.clear();
    reader.join();
    suite.expect(readerSucceeded.load(), "metric_snapshot_worker_export_is_immutable_during_append_trim_and_store_clear");
  }

  {
    MetricRing wrapped;
    for (uint32_t i = 0; i < 1024; ++i) wrapped.push(i, float(i));
    wrapped.trimOlderThan(700);
    for (uint32_t i = 1024; i < 1724; ++i) wrapped.push(i, float(i));
    const auto frozen = wrapped.captureFrozen();
    // Growth starts with a full ring whose first/last logical chunks share
    // one physical block. Re-mapping must retain both halves before append.
    for (uint32_t i = 1724; i < 5000; ++i) wrapped.push(i, float(i));
    uint32_t expected = 700;
    bool correct = frozen->sampleCount() == 1024;
    frozen->forEachSample([&](int64_t ms, float value) {
      correct = correct && ms == expected && value == float(expected);
      ++expected;
    });
    correct = correct && expected == 1724;
    expected = 700;
    wrapped.forEachSample([&](int64_t ms, float value) {
      correct = correct && ms == expected && value == float(expected);
      ++expected;
    });
    suite.expect(correct && expected == 5000, "metric_snapshot_wrap_growth_retains_both_halves_and_live_order");
  }

  {
    MetricsStore performanceStore;
    constexpr uint32_t performanceSeries = 128;
    constexpr uint32_t samplesPerSeries = 12'500;
    for (uint32_t sample = 0; sample < samplesPerSeries; ++sample)
      for (uint32_t seriesIndex = 0; seriesIndex < performanceSeries; ++seriesIndex)
        performanceStore.record(0x6601, uint128_t(0x6602 + seriesIndex), 0x6603,
                                int64_t(sample), double(sample + seriesIndex));
    std::vector<uint64_t> captureSamples = {};
    std::vector<std::shared_ptr<const MetricsStore::Snapshot>> captures = {};
    captures.reserve(30);
    for (uint32_t iteration = 0; iteration < 30; ++iteration)
    {
      const auto started = std::chrono::steady_clock::now();
      captures.push_back(performanceStore.captureSnapshot());
      performanceStore.record(0x6601, uint128_t(0x6602), 0x6603,
                              samplesPerSeries + iteration, double(iteration));
      captureSamples.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - started).count()));
    }
    std::vector<uint64_t> sortedCaptureSamples = captureSamples;
    std::sort(sortedCaptureSamples.begin(), sortedCaptureSamples.end());
    const uint64_t captureP95 = sortedCaptureSamples[(sortedCaptureSamples.size() * 95) / 100];
    bool capturesImmutable = true;
    for (size_t index = 0; index < captures.size(); ++index)
      capturesImmutable = capturesImmutable && captures[index] &&
          captures[index]->sampleCount() == size_t(performanceSeries) * samplesPerSeries + index;
    std::fprintf(stderr, "METRIC_SNAPSHOT_CAPTURE_RAW_US=");
    for (uint64_t sample : captureSamples) std::fprintf(stderr, "%llu,", static_cast<unsigned long long>(sample));
    std::fprintf(stderr, " P95_US=%llu\n", static_cast<unsigned long long>(captureP95));
    suite.expect(capturesImmutable && captureP95 < 10'000,
                 "metric_snapshot_1_6m_samples_thirty_capture_append_p95_under_10ms");
  }

  {
    // Snapshots arrive grouped per container. Replaying them in that order
    // must not stamp an older container's history with a newer timestamp in
    // the fleet ring, or lookback windows would include stale samples.
    Vector<ProdigyMetricSample> snapshot;
    auto add = [&](uint128_t container, int64_t ms, float value) {
      ProdigyMetricSample sample = {};
      sample.ms = ms;
      sample.deploymentID = deploymentID;
      sample.containerUUID = container;
      sample.metricKey = metricKey;
      sample.value = value;
      snapshot.push_back(sample);
    };
    add(containerA, 1'000, 1.0f);
    add(containerA, 9'000, 9.0f);
    add(containerB, 2'000, 2.0f);

    MetricsStore restored;
    restored.importSamples(snapshot);
    Vector<float> recent;
    restored.collectValues(deploymentID, nullptr, metricKey, 10'000, 2'000, true, recent); // cutoff = 8'000
    suite.expect(recent.size() == 1 && recent[0] == 9.0f, "import_samples_preserves_fleet_timestamps_across_containers");
    Vector<float> containerBRecent;
    restored.collectValues(deploymentID, &containerB, metricKey, 10'000, 2'000, false, containerBRecent);
    suite.expect(containerBRecent.size() == 0, "import_samples_preserves_container_timestamps");
  }

  {
    // observeQueueWait records only the queue-wait histogram: no zero-duration
    // handler sample may be invented alongside it.
    ProdigyOverloadMetrics overload;
    Vector<ProdigyOverloadMetrics::MetricPoint> points;
    overload.flush(points);
    suite.expect(points.size() == 0, "overload_empty_flush_emits_nothing");

    overload.observeQueueWait(12'000'000); // 12 ms -> 12000 us -> bucket 14
    overload.observeQueueWait(1);          // 1 ns -> 1 us -> bucket 1
    overload.flush(points);
    suite.expect(points.size() == 64, "overload_queue_wait_flush_emits_both_dimensions");

    uint64_t queueWaitTotal = 0;
    uint64_t handlerTotal = 0;
    bool queueWaitBucketsMatch = true;
    for (uint32_t index = 0; index < 32; index++)
    {
      String queueName;
      queueName.assign("runtime.ingress.queue_wait_us.fine.bucket.");
      std::string indexText = std::to_string(index);
      queueName.append(indexText.data(), indexText.size());
      String handlerName;
      handlerName.assign("runtime.ingress.handler_us.fine.bucket.");
      handlerName.append(indexText.data(), indexText.size());
      const uint64_t queueKey = ProdigyMetrics::metricKeyForName(queueName);
      const uint64_t handlerKey = ProdigyMetrics::metricKeyForName(handlerName);
      for (const auto& point : points)
      {
        if (point.key == queueKey)
        {
          queueWaitTotal += point.value;
          uint64_t expected = (index == 14 || index == 1) ? 1 : 0;
          if (point.value != expected)
          {
            queueWaitBucketsMatch = false;
          }
        }
        else if (point.key == handlerKey)
        {
          handlerTotal += point.value;
        }
      }
    }
    suite.expect(queueWaitTotal == 2 && queueWaitBucketsMatch, "overload_observe_queue_wait_fills_only_queue_wait_buckets");
    suite.expect(handlerTotal == 0, "overload_observe_queue_wait_leaves_handler_buckets_empty");

    overload.observe(3'000, 5'000);
    overload.flush(points);
    uint64_t handlerAfterObserve = 0;
    for (uint32_t index = 0; index < 32; index++)
    {
      String handlerName;
      handlerName.assign("runtime.ingress.handler_us.fine.bucket.");
      std::string indexText = std::to_string(index);
      handlerName.append(indexText.data(), indexText.size());
      const uint64_t handlerKey = ProdigyMetrics::metricKeyForName(handlerName);
      for (const auto& point : points)
      {
        if (point.key == handlerKey)
        {
          handlerAfterObserve += point.value;
        }
      }
    }
    suite.expect(handlerAfterObserve == 1, "overload_observe_still_records_handler_sample");
  }

  if (suite.failed != 0)
  {
    basics_log("METRICS_UNIT_FAIL failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("METRICS_UNIT_PASS\n");
  return EXIT_SUCCESS;
}
