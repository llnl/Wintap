using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;

namespace gov.llnl.wintap.core.infrastructure
{
    internal enum DuckDbOperation
    {
        RawSensorCopy,
        ResolverReadAttributedPath,
        ResolverResolveAtTime,
        ResolverRegistryTeardown,
        ResolverProcessExists,
        ResolverRegisterProcess,
        ResolverUpsertProcessStart,
        ResolverGetPidHash,
        ResolverGetAllProcesses,
        ResolverDbLockWait,
        ResolverDbLockHold,
        ResolverProcfsFallback,
        ResolverSqlResolveAtTime,
        ResolverSqlRegisterProcess,
        ResolverSqlGetPidHash,
        ResolverSqlOther,
        ResolverClosedSnapshotHit,
        ResolverClosedSqlHit,
        ResolverSnapshotQualifiedMiss,
        ResolverRegisterFork,
        ResolverRegisterExec,
        ResolverRegisterRefresh,
        ResolverRegisterStop,
        Count
    }

    /// <summary>
    /// Low-overhead, opt-in aggregate timing for the DuckDB call paths involved in
    /// ETL materialization and process resolution. No SQL or query parameters are logged.
    /// Enable with WINTAP_DUCKDB_DIAGNOSTICS=1; summaries are emitted at most once a minute.
    /// </summary>
    internal static class DuckDbOperationMetrics
    {
        private const long ReportIntervalSeconds = 60;
        private static readonly long[] HistogramBoundsMs = { 0, 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 5000 };
        private static readonly bool Enabled = IsEnabled();
        private static readonly Counter[] Counters = CreateCounters();
        private static long _nextReportTimestamp = Stopwatch.GetTimestamp() +
            Stopwatch.Frequency * ReportIntervalSeconds;

        internal static OperationTimer Start(DuckDbOperation operation, bool reportWhenStopped = true)
        {
            return Enabled
                ? new OperationTimer((int)operation + 1, Stopwatch.GetTimestamp(), reportWhenStopped)
                : default;
        }

        private static bool IsEnabled()
        {
            string value = Environment.GetEnvironmentVariable("WINTAP_DUCKDB_DIAGNOSTICS");
            return string.Equals(value, "1", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
        }

        private static Counter[] CreateCounters()
        {
            var counters = new Counter[(int)DuckDbOperation.Count];
            for (int i = 0; i < counters.Length; i++)
            {
                counters[i] = new Counter();
            }
            return counters;
        }

        private static void Record(int operation, long elapsedTicks, bool report)
        {
            Counter counter = Counters[operation];
            Interlocked.Increment(ref counter.Calls);
            Interlocked.Add(ref counter.ElapsedTicks, elapsedTicks);

            long previousMax = Interlocked.Read(ref counter.MaxTicks);
            while (elapsedTicks > previousMax)
            {
                long observed = Interlocked.CompareExchange(ref counter.MaxTicks, elapsedTicks, previousMax);
                if (observed == previousMax)
                {
                    break;
                }
                previousMax = observed;
            }

            long elapsedMs = Math.Max(0, elapsedTicks * 1000 / Stopwatch.Frequency);
            int bucket = 0;
            while (bucket < HistogramBoundsMs.Length && elapsedMs > HistogramBoundsMs[bucket]) bucket++;
            Interlocked.Increment(ref counter.Histogram[bucket]);

            if (report)
            {
                TryReport();
            }
        }

        private static void RecordFailure(int operation)
        {
            Interlocked.Increment(ref Counters[operation].Failures);
        }

        private static void TryReport()
        {
            long now = Stopwatch.GetTimestamp();
            long due = Interlocked.Read(ref _nextReportTimestamp);
            if (now < due || Interlocked.CompareExchange(
                    ref _nextReportTimestamp,
                    now + Stopwatch.Frequency * ReportIntervalSeconds,
                    due) != due)
            {
                return;
            }

            try
            {
                var summary = new StringBuilder("DuckDB operation timing (last ~60s): ");
                bool hasSamples = false;
                for (int i = 0; i < Counters.Length; i++)
                {
                    Counter counter = Counters[i];
                    long calls = Interlocked.Exchange(ref counter.Calls, 0);
                    long elapsedTicks = Interlocked.Exchange(ref counter.ElapsedTicks, 0);
                    long maxTicks = Interlocked.Exchange(ref counter.MaxTicks, 0);
                    long failures = Interlocked.Exchange(ref counter.Failures, 0);
                    long[] histogram = new long[counter.Histogram.Length];
                    long samples = 0;
                    for (int bucket = 0; bucket < histogram.Length; bucket++)
                    {
                        histogram[bucket] = Interlocked.Exchange(ref counter.Histogram[bucket], 0);
                        samples += histogram[bucket];
                    }
                    if (calls == 0 && failures == 0)
                    {
                        continue;
                    }

                    if (hasSamples)
                    {
                        summary.Append("; ");
                    }
                    hasSamples = true;
                    double totalMs = ToMilliseconds(elapsedTicks);
                    double averageMs = calls == 0 ? 0 : totalMs / calls;
                    summary.Append(OperationName((DuckDbOperation)i))
                        .Append(" calls=").Append(calls)
                        .Append(" total_ms=").Append(totalMs.ToString("F1", CultureInfo.InvariantCulture))
                        .Append(" avg_ms=").Append(averageMs.ToString("F3", CultureInfo.InvariantCulture))
                        .Append(" max_ms=").Append(ToMilliseconds(maxTicks).ToString("F1", CultureInfo.InvariantCulture))
                        .Append(" p50_bucket_ms=").Append(QuantileBucket(histogram, samples, .50))
                        .Append(" p95_bucket_ms=").Append(QuantileBucket(histogram, samples, .95))
                        .Append(" p99_bucket_ms=").Append(QuantileBucket(histogram, samples, .99))
                        .Append(" failures=").Append(failures);
                }

                if (hasSamples)
                {
                    WintapLogger.Log.Append(summary.ToString(), LogLevel.Info);
                }
            }
            catch
            {
                // Diagnostics must never interfere with normal DuckDB operations.
            }
        }

        private static double ToMilliseconds(long stopwatchTicks)
        {
            return stopwatchTicks * 1000.0 / Stopwatch.Frequency;
        }

        private static string QuantileBucket(long[] histogram, long samples, double quantile)
        {
            if (samples == 0) return "none";
            long target = (long)Math.Ceiling(samples * quantile), seen = 0;
            for (int i = 0; i < histogram.Length; i++)
            {
                seen += histogram[i];
                if (seen >= target)
                    return i >= HistogramBoundsMs.Length ? $">{HistogramBoundsMs[^1]}" : $"<={HistogramBoundsMs[i]}";
            }
            return "none";
        }

        private static string OperationName(DuckDbOperation operation)
        {
            switch (operation)
            {
                case DuckDbOperation.RawSensorCopy: return "etl.raw_sensor_copy";
                case DuckDbOperation.ResolverReadAttributedPath: return "resolver.attributed_path";
                case DuckDbOperation.ResolverResolveAtTime: return "resolver.resolve_at_time";
                case DuckDbOperation.ResolverRegistryTeardown: return "resolver.registry_teardown";
                case DuckDbOperation.ResolverProcessExists: return "resolver.process_exists";
                case DuckDbOperation.ResolverRegisterProcess: return "resolver.register_process";
                case DuckDbOperation.ResolverUpsertProcessStart: return "resolver.upsert_process_start";
                case DuckDbOperation.ResolverGetPidHash: return "resolver.get_pid_hash";
                case DuckDbOperation.ResolverGetAllProcesses: return "resolver.get_all_processes";
                case DuckDbOperation.ResolverDbLockWait: return "resolver.db_lock_wait";
                case DuckDbOperation.ResolverDbLockHold: return "resolver.db_lock_hold";
                case DuckDbOperation.ResolverProcfsFallback: return "resolver.procfs_fallback";
                case DuckDbOperation.ResolverSqlResolveAtTime: return "resolver.sql_resolve_at_time";
                case DuckDbOperation.ResolverSqlRegisterProcess: return "resolver.sql_register_process";
                case DuckDbOperation.ResolverSqlGetPidHash: return "resolver.sql_get_pid_hash";
                case DuckDbOperation.ResolverSqlOther: return "resolver.sql_other";
                case DuckDbOperation.ResolverClosedSnapshotHit: return "resolver.closed_snapshot_hit";
                case DuckDbOperation.ResolverClosedSqlHit: return "resolver.closed_sql_hit";
                case DuckDbOperation.ResolverSnapshotQualifiedMiss: return "resolver.snapshot_qualified_miss";
                case DuckDbOperation.ResolverRegisterFork: return "resolver.register_fork";
                case DuckDbOperation.ResolverRegisterExec: return "resolver.register_exec";
                case DuckDbOperation.ResolverRegisterRefresh: return "resolver.register_refresh";
                case DuckDbOperation.ResolverRegisterStop: return "resolver.register_stop";
                default: return "unknown";
            }
        }

        private sealed class Counter
        {
            internal readonly long[] Histogram = new long[HistogramBoundsMs.Length + 1];
            internal long Calls;
            internal long ElapsedTicks;
            internal long MaxTicks;
            internal long Failures;
        }

        internal readonly struct OperationTimer : IDisposable
        {
            private readonly int _operation;
            private readonly long _startedAt;
            private readonly bool _reportWhenStopped;

            internal OperationTimer(int operation, long startedAt, bool reportWhenStopped)
            {
                _operation = operation;
                _startedAt = startedAt;
                _reportWhenStopped = reportWhenStopped;
            }

            internal void MarkFailed()
            {
                if (_operation > 0)
                {
                    RecordFailure(_operation - 1);
                }
            }

            public void Dispose()
            {
                if (_operation > 0)
                {
                    long ended = Stopwatch.GetTimestamp();
                    if ((_operation - 1) == (int)DuckDbOperation.ResolverSqlResolveAtTime ||
                        (_operation - 1) == (int)DuckDbOperation.ResolverSqlRegisterProcess ||
                        (_operation - 1) == (int)DuckDbOperation.ResolverSqlOther)
                        ResolverBurstDiagnostics.Sql(((DuckDbOperation)(_operation - 1)).ToString(), _startedAt, ended);
                    Record(_operation - 1, ended - _startedAt, _reportWhenStopped);
                }
            }

            internal void Stop()
            {
                Dispose();
            }
        }
    }
}
