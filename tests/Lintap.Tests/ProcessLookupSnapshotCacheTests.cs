using System;
using gov.llnl.wintap.core.infrastructure;
using Xunit;

namespace Lintap.Tests
{
    public class ProcessLookupSnapshotCacheTests
    {
        private static readonly DateTime Start = new(2026, 11, 28, 0, 0, 0, DateTimeKind.Utc);
        private static ProcessRecord Row(string hash, int from, int through) => new()
        {
            ProcessId = 42, PidHash = hash, CreateTime = Start.AddSeconds(from), ExitTime = Start.AddSeconds(through)
        };

        [Fact, Trait("Category", "lmb-01")]
        public void DisabledCacheNeverReusesPositiveOrNegativeEvidence()
        {
            var cache = new ProcessLookupSnapshotCache(0, () => 0);
            cache.Set(42, new[] { Row("birth", 0, 1) }, DateTime.MinValue);
            Assert.False(cache.TryGet(42, Start, out _));
            cache.Set(42, Array.Empty<ProcessRecord>(), DateTime.MinValue);
            Assert.False(cache.TryGet(42, Start, out _));
            cache.TakeCounters(out var hits, out _, out _, out var entries);
            Assert.Equal(0, hits); Assert.Equal(0, entries);
        }

        [Fact, Trait("Category", "lmb-01")]
        public void ReusedPidSelectsEachLifetimeAndKeepsGapAsMiss()
        {
            var cache = new ProcessLookupSnapshotCache(2, () => 0);
            cache.Set(42, new[] { Row("new", 2, 3), Row("old", 0, 1) }, DateTime.MinValue);
            Assert.True(cache.TryGet(42, Start, out var old)); Assert.Equal("old", old.PidHash);
            Assert.True(cache.TryGet(42, Start.AddSeconds(3), out var fresh)); Assert.Equal("new", fresh.PidHash);
            Assert.True(cache.TryGet(42, Start.AddSeconds(1.5), out var gap)); Assert.Null(gap);
            Assert.True(cache.TryGet(42, Start.AddTicks(-1), out var before)); Assert.Null(before);
        }

        [Fact, Trait("Category", "lmb-01")]
        public void NegativeSnapshotExpiresAndLifecycleInvalidationIsImmediate()
        {
            long now = 0;
            var cache = new ProcessLookupSnapshotCache(2, () => now);
            cache.Set(42, Array.Empty<ProcessRecord>(), DateTime.MinValue);
            Assert.True(cache.TryGet(42, Start, out var absent)); Assert.Null(absent);
            now = 100; Assert.False(cache.TryGet(42, Start, out _));
            cache.Set(42, new[] { Row("birth", 0, 1) }, DateTime.MinValue);
            cache.Remove(42); Assert.False(cache.TryGet(42, Start, out _));
        }

        [Fact, Trait("Category", "lmb-01")]
        public void CapacityTruncationAndClearNeverSupplyUncoveredEvidence()
        {
            var cache = new ProcessLookupSnapshotCache(1, () => 0);
            cache.Set(42, new[] { Row("birth", 0, 1) }, Start);
            Assert.False(cache.TryGet(42, Start.AddTicks(-1), out _));
            cache.Set(43, Array.Empty<ProcessRecord>(), DateTime.MinValue);
            Assert.False(cache.TryGet(42, Start, out _));
            cache.TakeCounters(out _, out _, out var evictions, out var entries);
            Assert.Equal(1, evictions); Assert.Equal(1, entries);
            cache.Clear(); Assert.False(cache.TryGet(43, Start, out _));
        }
    }
}
