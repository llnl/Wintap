using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using gov.llnl.wintap.core.shared;

namespace gov.llnl.wintap.core.infrastructure
{
    /// <summary>
    /// Bounded, opt-in Linux eBPF poller and callback timing summaries.
    /// Measurements use fixed histograms and never perform per-event I/O.
    /// </summary>
    internal static class LinuxSensorDiagnostics
    {
        private static readonly long[] BoundsMs = { 0, 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 5000 };
        private static readonly ConcurrentDictionary<string, SensorCounters> Sensors = new(StringComparer.Ordinal);
        private static readonly bool Enabled = IsEnabled();
        private static long _nextReport = Stopwatch.GetTimestamp() + Stopwatch.Frequency * 60;

        internal static long CallbackStarted(string sensor)
        {
            if (!Enabled) return 0;
            SensorCounters counters = Get(sensor);
            Interlocked.Increment(ref counters.Callbacks);
            return Stopwatch.GetTimestamp();
        }

        internal static long PollStarted() => Enabled ? Stopwatch.GetTimestamp() : 0;

        internal static void CallbackFinished(string sensor, long started)
        {
            if (!Enabled || started == 0) return;
            Record(Get(sensor).CallbackTicks, Stopwatch.GetTimestamp() - started);
            TryReport();
        }

        internal static void PollCompleted(string sensor, long elapsedTicks, int result)
        {
            if (!Enabled || elapsedTicks == 0) return;
            SensorCounters counters = Get(sensor);
            Interlocked.Increment(ref counters.Polls);
            if (result < 0 && result != -4) Interlocked.Increment(ref counters.PollErrors);
            Record(counters.PollTicks, elapsedTicks);
            TryReport();
        }

        internal static void KernelEventReachedCallback(string sensor, ulong kernelMonotonicNs,
            long monotonicToRealtimeOffsetNs)
        {
            if (!Enabled || kernelMonotonicNs == 0 || kernelMonotonicNs > long.MaxValue) return;
            try
            {
                long realtimeNs = checked((long)kernelMonotonicNs + monotonicToRealtimeOffsetNs);
                long occurrenceFileTime = DateTime.UnixEpoch.AddTicks(realtimeNs / 100).ToFileTimeUtc();
                long callbackFileTime = DateTime.UtcNow.ToFileTimeUtc();
                long elapsedMs = Math.Max(0, (callbackFileTime - occurrenceFileTime) / TimeSpan.TicksPerMillisecond);
                RecordMilliseconds(Get(sensor).KernelToCallbackMs, elapsedMs);
            }
            catch { }
        }

        internal static void ReportFinal()
        {
            if (Enabled) Report("final");
        }

        internal static int BucketIndex(long milliseconds)
        {
            int bucket = 0;
            while (bucket < BoundsMs.Length && milliseconds > BoundsMs[bucket]) bucket++;
            return bucket;
        }

        internal static string BucketLabelForMilliseconds(long milliseconds)
        {
            int bucket = BucketIndex(milliseconds);
            return bucket >= BoundsMs.Length ? $">{BoundsMs[^1]}" : $"<={BoundsMs[bucket]}";
        }

        private static SensorCounters Get(string sensor) => Sensors.GetOrAdd(sensor, _ => new SensorCounters(BoundsMs.Length + 1));

        private static bool IsEnabled()
        {
            string value = Environment.GetEnvironmentVariable("WINTAP_DUCKDB_DIAGNOSTICS");
            return string.Equals(value, "1", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsEnabledForTesting() => IsEnabled();

        private static void Record(long[] histogram, long ticks)
        {
            long milliseconds = Math.Max(0, ticks * 1000 / Stopwatch.Frequency);
            RecordMilliseconds(histogram, milliseconds);
        }

        private static void RecordMilliseconds(long[] histogram, long milliseconds)
        {
            Interlocked.Increment(ref histogram[BucketIndex(milliseconds)]);
        }

        private static void TryReport()
        {
            long now = Stopwatch.GetTimestamp();
            long due = Interlocked.Read(ref _nextReport);
            if (now < due || Interlocked.CompareExchange(ref _nextReport, now + Stopwatch.Frequency * 60, due) != due) return;
            Report("last~60s");
        }

        private static void Report(string period)
        {
            try
            {
                var parts = Sensors.OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .Select(pair => pair.Key + "=" + pair.Value.TakeSummary()).Where(value => value.Length > 0).ToArray();
                if (parts.Length > 0)
                    WintapLogger.Log.Append($"Linux eBPF poller timing ({period}; kernel lag uses bpf monotonic→UTC offset, wall-clock sensitive): {string.Join("; ", parts)}", LogLevel.Info);
                    EventChannel.ReportLookupSnapshotCounters();
            }
            catch { }
        }

        private sealed class SensorCounters
        {
            internal readonly long[] CallbackTicks, PollTicks, KernelToCallbackMs;
            internal long Callbacks, Polls, PollErrors;

            internal SensorCounters(int histogramSize)
            {
                CallbackTicks = new long[histogramSize];
                PollTicks = new long[histogramSize];
                KernelToCallbackMs = new long[histogramSize];
            }

            internal string TakeSummary()
            {
                long callbacks = Interlocked.Exchange(ref Callbacks, 0);
                long polls = Interlocked.Exchange(ref Polls, 0);
                long errors = Interlocked.Exchange(ref PollErrors, 0);
                string callback = Format("callback", CallbackTicks);
                string poll = Format("poll", PollTicks);
                string kernelLag = Format("kernel_to_callback", KernelToCallbackMs);
                if (callbacks == 0 && polls == 0 && errors == 0 && callback.Length == 0 && kernelLag.Length == 0) return string.Empty;
                return $"callbacks={callbacks},{callback} polls={polls},errors={errors},{poll} {kernelLag}";
            }

            private static string Format(string name, long[] histogram)
            {
                long[] counts = new long[histogram.Length];
                for (int i = 0; i < histogram.Length; i++) counts[i] = Interlocked.Exchange(ref histogram[i], 0);
                long total = counts.Sum();
                if (total == 0) return string.Empty;
                return $"{name}_p50_ms={Quantile(counts, total, .50)},p95_ms={Quantile(counts, total, .95)},p99_ms={Quantile(counts, total, .99)},max_bucket_ms={BucketLabel(Array.FindLastIndex(counts, value => value > 0))},n={total}";
            }

            private static string Quantile(long[] counts, long total, double quantile)
            {
                long target = (long)Math.Ceiling(total * quantile), seen = 0;
                for (int i = 0; i < counts.Length; i++)
                {
                    seen += counts[i];
                    if (seen >= target) return BucketLabel(i);
                }
                return "overflow";
            }

            private static string BucketLabel(int index) => index < 0 ? "none" :
                index >= BoundsMs.Length ? $">{BoundsMs[^1]}" : $"<={BoundsMs[index]}";
        }
    }
}
