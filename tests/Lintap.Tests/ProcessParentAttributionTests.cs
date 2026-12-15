using System;
using System.Collections.Generic;
using DuckDB.NET.Data;
using gov.llnl.wintap.collect.models;
using gov.llnl.wintap.core.infrastructure;
using gov.llnl.wintap.core.shared.helpers;
using gov.llnl.wintap.platform.linux.collect;
using Xunit;

namespace Lintap.Tests
{
    [Trait("TestKind", "contract"), Trait("Execution", "synthetic")]
    public class ProcessParentAttributionTests
    {
        private static readonly DateTime Birth = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private static readonly string Unknown = new ProcessHash().GenPidHash(-1, 0);

        private static WintapMessage Message(int pid, int parent, string hash, bool stop = false)
            => new(Birth.AddSeconds(stop ? 2 : 0), pid, WintapMessage.MessageTypeEnum.Process)
            {
                PidHash = hash, ProcessName = "synthetic-child",
                ActivityType = stop ? WintapMessage.ActivityTypeEnum.Stop : WintapMessage.ActivityTypeEnum.Start,
                Process = new WintapMessage.ProcessObject
                { PID = pid, ParentPID = parent, Name = "synthetic-child", ParentPidHash = Unknown }
            };

        private sealed class Fixture : IDisposable
        {
            internal readonly DuckDBConnection Connection = new("DataSource=:memory:");
            internal readonly ProcessResolver Resolver;
            internal Fixture()
            {
                Connection.Open();
                using var command = Connection.CreateCommand();
                command.CommandText = @"CREATE TABLE process (
                    pid_hash VARCHAR PRIMARY KEY, parent_pid_hash VARCHAR, process_id INTEGER,
                    parent_process_id INTEGER, process_name VARCHAR, image_path VARCHAR,
                    command_line VARCHAR, create_time TIMESTAMP, exit_time TIMESTAMP,
                    exit_code BIGINT, source VARCHAR, user_name VARCHAR, md5_hash VARCHAR, sha2_hash VARCHAR)";
                command.ExecuteNonQuery();
                Resolver = new ProcessResolver(Connection, 16, registrationLogSink: (_, _) => { });
            }
            public void Dispose() => Connection.Dispose();
        }

        [Fact]
        public void LateParentRetryPreservesTimesRegistersImmediatelyAndRepairsStoredLineage()
        {
            using var fixture = new Fixture();
            long now = 0;
            var child = Message(420002, 420001, "child");
            long eventTime = child.EventTime, receiveTime = child.ReceiveTime;
            var emitted = new List<WintapMessage>();
            AttributionRetryQueue queue = null;
            queue = new AttributionRetryQueue((message, attempt) =>
            {
                if (!ProcessParentAttribution.TryApply(message, fixture.Resolver, Unknown) &&
                    queue.TrySchedule(message, attempt)) return;
                fixture.Resolver.TryRepairParentLinkage(message.PidHash,
                    message.Process.ParentPID, message.Process.ParentPidHash);
                emitted.Add(message);
            }, clock: () => now, startTimer: false, processParentsOnly: true);
            Assert.False(ProcessParentAttribution.TryApply(child, fixture.Resolver, Unknown));
            fixture.Resolver.RegisterProcess(child);
            Assert.NotNull(fixture.Resolver.ResolveProcessAtTime(child.PID, Birth));
            Assert.True(queue.TrySchedule(child, 0));
            now = 1000; queue.Pump(); Assert.Empty(emitted);
            var parent = Message(420001, 1, "parent");
            parent.EventTime = Birth.AddSeconds(-1).ToFileTimeUtc();
            fixture.Resolver.RegisterProcess(parent);
            now = 2000; queue.Pump(); queue.Shutdown();
            Assert.Same(child, Assert.Single(emitted));
            Assert.Equal("parent", child.Process.ParentPidHash);
            Assert.Equal("parent", fixture.Resolver.ResolveProcessAtTime(child.PID, Birth).ParentPidHash);
            Assert.Equal(eventTime, child.EventTime); Assert.Equal(receiveTime, child.ReceiveTime);
        }

        [Fact]
        public void StopUsesExactChildLineageEvenAfterParentExited()
        {
            using var fixture = new Fixture();
            var child = Message(420002, 420001, "child");
            child.Process.ParentPidHash = "parent";
            fixture.Resolver.RegisterProcess(child);
            var stop = Message(420002, 420001, "child", stop: true);
            Assert.True(ProcessParentAttribution.TryApply(stop, fixture.Resolver, Unknown));
            Assert.Equal("parent", stop.Process.ParentPidHash);
            var reused = Message(420002, 420001, "other-lifetime", stop: true);
            Assert.False(ProcessParentAttribution.TryApply(reused, fixture.Resolver, Unknown));
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        public void UnresolvedStopOrRefreshDoesNotClobberKnownParent(bool stopFirst, bool refresh)
        {
            using var fixture = new Fixture();
            var child = Message(420002, 420001, "child");
            child.Process.ParentPidHash = "parent";
            var unresolved = Message(420002, 420001, "child", stop: !refresh);
            if (refresh) unresolved.ActivityType = WintapMessage.ActivityTypeEnum.Refresh;
            if (stopFirst) fixture.Resolver.RegisterProcess(unresolved);
            fixture.Resolver.RegisterProcess(child);
            if (!stopFirst) fixture.Resolver.RegisterProcess(unresolved);
            var stored = fixture.Resolver.ResolveProcessAtTime(child.PID, Birth);
            Assert.Equal("parent", stored.ParentPidHash);
            Assert.Equal(420001, stored.ParentProcessId);
            if (!refresh) Assert.Equal(Birth.AddSeconds(2), stored.ExitTime);
        }

        [Fact]
        public void ParentStatusWithoutBirthDoesNotFabricateChildTimeIdentity()
        {
            using var fixture = new Fixture();
            var child = Message(420002, 420001, "child");
            child.Process.ParentPidHash = null;
            ProcessSensorHelper.EnrichParentProcess(child, new ProcessHash(), _ =>
                new ProcReader.ProcessInfo { Exists = true, Name = "synthetic-parent" });
            Assert.True(string.IsNullOrEmpty(child.Process.ParentPidHash));
            Assert.False(ProcessParentAttribution.TryApply(child, fixture.Resolver, Unknown));
            var parent = Message(420001, 1, "parent");
            parent.EventTime = Birth.AddSeconds(-1).ToFileTimeUtc();
            fixture.Resolver.RegisterProcess(parent);
            Assert.True(ProcessParentAttribution.TryApply(child, fixture.Resolver, Unknown));
            Assert.Equal("parent", child.Process.ParentPidHash);
        }

        [Fact]
        public void ParentQueueIsBoundedAndDrainsOnceOnShutdown()
        {
            int emitted = 0;
            AttributionRetryQueue queue = null;
            queue = new AttributionRetryQueue((message, attempt) =>
            {
                Assert.False(queue.TrySchedule(message, attempt)); emitted++;
            }, capacity: 1, startTimer: false, processParentsOnly: true);
            Assert.True(queue.TrySchedule(Message(420002, 420001, "child"), 0));
            Assert.False(queue.TrySchedule(Message(420003, 420001, "other"), 0));
            queue.Shutdown(); queue.Shutdown();
            Assert.Equal(1, emitted);
            Assert.Throws<ArgumentException>(() => AttributionRetryQueue.ParseStreams("Process"));
        }
    }
}
