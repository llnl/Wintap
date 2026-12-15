using System;
using System.Diagnostics;
using DuckDB.NET.Data;
using gov.llnl.wintap.collect.models;
using gov.llnl.wintap.core.infrastructure;
using gov.llnl.wintap.core.shared;
using gov.llnl.wintap.platform.linux.collect;
using Xunit;

namespace Wintap.Tests
{
    public class LiveFallbackCompatibilityTests
    {
        private static DuckDBConnection Store()
        {
            var db = new DuckDBConnection("DataSource=:memory:");
            db.Open(); ProcessResolver.EnsureEventStoreTables(db); return db;
        }

        [Theory]
        [InlineData(-1, false)]
        [InlineData(0, true)]
        [InlineData(1, true)]
        public void ActualLiveFallbackUsesInclusiveCollectorFiletimeBoundary(long offsetTicks, bool compatible)
        {
            using var process = Process.GetCurrentProcess();
            DateTime start = ProcReader.ReadProcessInfo((uint)process.Id).StartTimeUtc;
            Assert.NotEqual(default, start);
            using var db = Store();
            var resolver = new ProcessResolver(db, 16, registrationLogSink: (_, _) => { });
            DateTime time = start.AddTicks(offsetTicks);
            string expected = compatible ? ProcessIdentity.Compute(Environment.MachineName, process.Id, start.ToFileTimeUtc()) : null;
            Assert.Equal(expected, resolver.GetPidHash(process.Id, time));
            Assert.Equal(expected, resolver.GetPidHash(process.Id, time.ToLocalTime()));
            var message = new WintapMessage(time, process.Id, WintapMessage.MessageTypeEnum.File);
            string sentinel = ProcessIdentity.Compute(Environment.MachineName, -1, 0);
            Assert.Equal(expected, EventOwnerSelection.ApplyFallback(resolver, message, time, () => sentinel));
            Assert.Equal(expected ?? sentinel, message.PidHash);
            Assert.Equal("Unknown", message.ProcessName);
            Assert.False(resolver.TryResolveCurrentProcessAtTime(process.Id, time, out _));
        }

        [Fact]
        public void HistoricalClosedLifetimeWinsOverCurrentLivePidOnColdAndWarmLookup()
        {
            using var process = Process.GetCurrentProcess();
            DateTime current = ProcReader.ReadProcessInfo((uint)process.Id).StartTimeUtc;
            DateTime oldStart = current.AddSeconds(-2), oldEnd = current.AddSeconds(-1);
            using var db = Store();
            using (var command = db.CreateCommand())
            {
                command.CommandText = "INSERT INTO process VALUES ('synthetic-old', '', $pid, 1, 'synthetic-old', '', '', $start, $end, 0, 'real_time', '', '', '')";
                command.Parameters.Add(new DuckDBParameter("pid", process.Id));
                command.Parameters.Add(new DuckDBParameter("start", oldStart));
                command.Parameters.Add(new DuckDBParameter("end", oldEnd));
                command.ExecuteNonQuery();
            }
            var resolver = new ProcessResolver(db, 16, registrationLogSink: (_, _) => { });
            Assert.Equal("synthetic-old", resolver.GetPidHash(process.Id, oldStart.AddMilliseconds(100)));
            Assert.Equal("synthetic-old", resolver.GetPidHash(process.Id, oldStart.AddMilliseconds(100)));
            Assert.Null(resolver.GetPidHash(process.Id, oldEnd.AddMilliseconds(100)));
            Assert.Equal(ProcessIdentity.Compute(Environment.MachineName, process.Id, current.ToFileTimeUtc()),
                resolver.GetPidHash(process.Id, current));
        }

        [Fact]
        public void UnavailableLiveStartRemainsUnresolved()
        {
            using var db = Store();
            var resolver = new ProcessResolver(db, 16, registrationLogSink: (_, _) => { });
            Assert.Null(resolver.GetPidHash(2000000042, DateTime.UtcNow));
        }
    }
}
