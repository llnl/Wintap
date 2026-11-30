using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using DuckDB.NET.Data;
using gov.llnl.wintap.collect.models;
using gov.llnl.wintap.core.infrastructure;
using gov.llnl.wintap.core.shared;
using Xunit;

namespace Wintap.Tests
{
    public class UnknownOwnerTimingContractTests
    {
        private static readonly DateTime Birth = new(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);
        private sealed class Fixture : IDisposable
        {
            internal readonly DuckDBConnection Db = new("DataSource=:memory:");
            internal readonly ProcessResolver Resolver;
            internal readonly AttributionRetryQueue Queue;
            internal readonly List<(WintapMessage Message, string Hash, string Name, int Attempt)> Output = new();
            internal readonly List<(string Stage, int Attempt, int Pending)> Stages = new();
            internal long Now;
            internal Action<WintapMessage, int> AfterOwnerMiss;
            internal Action BeforeFallback;
            internal int InFlight;
            internal readonly string Unknown = ProcessIdentity.Compute(Environment.MachineName, -1, 0);

            internal Fixture(int capacity = 1)
            {
                Db.Open();
                ProcessResolver.EnsureEventStoreTables(Db);
                Resolver = new ProcessResolver(Db, 16, enableMaintenance: false, registrationLogSink: (_, _) => { });
                Queue = new AttributionRetryQueue((m, attempt) =>
                {
                    Interlocked.Increment(ref InFlight);
                    try { Send(m, attempt); }
                    finally { Interlocked.Decrement(ref InFlight); }
                }, capacity: capacity, clock: () => Interlocked.Read(ref Now), startTimer: false,
                    enabledStreams: "File", observer: (_, stage, attempt, pending) => Stages.Add((stage, attempt, pending)));
            }

            // The production owner selection, identity application, queue and fallback are real.
            // Only transport after the decision is replaced by an immutable output receipt.
            internal void Send(WintapMessage message, int attempt = 0)
            {
                DateTime time = DateTime.FromFileTimeUtc(message.EventTime);
                var owner = EventOwnerSelection.ResolveOwner(Resolver, message, time, false, out _);
                if (!ProcessAttribution.TryApply(message, owner))
                {
                    AfterOwnerMiss?.Invoke(message, attempt);
                    if (Queue.TrySchedule(message, attempt)) return;
                    BeforeFallback?.Invoke();
                    EventOwnerSelection.ApplyFallback(Resolver, message, time, () => Unknown);
                }
                Output.Add((message, message.PidHash, message.ProcessName, attempt));
            }

            internal WintapMessage File(int pid = 2000000042) => new(Birth.AddMilliseconds(100), pid, WintapMessage.MessageTypeEnum.File)
            {
                PidHash = "", ProcessName = "", ActivityType = WintapMessage.ActivityTypeEnum.Write,
                File = new WintapMessage.FileActivityObject { Path = "/synthetic/payload" }
            };

            internal string Register(int pid = 2000000042)
            {
                string hash = ProcessIdentity.Compute(Environment.MachineName, pid, Birth.ToFileTimeUtc());
                Resolver.RegisterProcess(new WintapMessage(Birth, pid, WintapMessage.MessageTypeEnum.Process)
                {
                    PidHash = hash, ActivityType = WintapMessage.ActivityTypeEnum.Start,
                    Process = new WintapMessage.ProcessObject { PID = pid, Name = "synthetic-child", ParentPID = 1 }
                });
                return hash;
            }

            internal long Rows()
            {
                using var command = Db.CreateCommand();
                command.CommandText = "SELECT COUNT(*) FROM process";
                return Convert.ToInt64(command.ExecuteScalar());
            }
            internal AttributionRetryQueue.Diagnostics Counts => Assert.Single(Queue.SnapshotDiagnostics());
            public void Dispose() { Queue.Shutdown(); Db.Dispose(); }
        }

        [Fact]
        public void AvailableAdmissionResolvesAfterDurableRegistrationAtOriginalEventTime()
        {
            using var f = new Fixture();
            var message = f.File();
            long eventTime = message.EventTime, receiveTime = message.ReceiveTime;
            f.Send(message);
            Assert.Empty(f.Output); Assert.Equal(1, f.Counts.Pending); Assert.Equal(0, f.Rows());
            f.Now = 999; f.Queue.Pump(); Assert.Empty(f.Output);
            string hash = f.Register(); Assert.Equal(1, f.Rows());
            f.Now = 1000; f.Queue.Pump(); f.Queue.Pump();
            var receipt = Assert.Single(f.Output);
            Assert.Equal(hash, receipt.Hash); Assert.Equal("synthetic-child", receipt.Name); Assert.Equal(1, receipt.Attempt);
            Assert.Equal(eventTime, message.EventTime); Assert.Equal(receiveTime, message.ReceiveTime);
            Assert.Equal(0, f.Counts.CapacityRefused); Assert.Equal(0, f.Counts.Pending);
        }

        [Fact]
        public void FirstAdmissionOverflowEmitsUnknownAndLaterRegistrationDoesNotRepairReceipt()
        {
            using var f = new Fixture();
            f.Send(f.File(2000000043));
            var refused = f.File(); f.Send(refused);
            var receipt = Assert.Single(f.Output);
            Assert.Equal(f.Unknown, receipt.Hash); Assert.Equal("Unknown", receipt.Name); Assert.Equal(0, receipt.Attempt);
            Assert.Equal(1, f.Counts.CapacityRefused); Assert.Equal(0, f.Counts.Exhausted);
            string hash = f.Register();
            Assert.Equal(hash, f.Resolver.GetPidHash(2000000042, Birth.AddMilliseconds(100)));
            Assert.Equal(f.Unknown, refused.PidHash); Assert.Equal(f.Unknown, receipt.Hash);
            Assert.Single(f.Output); Assert.Equal(1, f.Counts.Pending);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task DequeuedRetryCanLoseReadmissionToCompetingArrival(bool competitor)
        {
            using var f = new Fixture();
            using var paused = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            var original = f.File(); f.Send(original);
            long eventTime = original.EventTime, receiveTime = original.ReceiveTime;
            f.AfterOwnerMiss = (m, attempt) =>
            {
                if (m == original && attempt == 1)
                {
                    paused.Set();
                    if (!resume.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("synthetic barrier");
                }
            };
            f.Now = 1000;
            var pump = Task.Run(f.Queue.Pump);
            try
            {
                Assert.True(paused.Wait(TimeSpan.FromSeconds(10)));
                Assert.Equal(0, f.Counts.Pending); Assert.Equal(1, Volatile.Read(ref f.InFlight));
                f.Queue.Pump(); // A second pump must not invoke overlapping callbacks.
                if (competitor) f.Send(f.File(2000000043));
                Assert.Equal(competitor ? 1 : 0, f.Counts.Pending);
                Assert.Equal(1, Volatile.Read(ref f.InFlight));
            }
            finally { resume.Set(); }
            await pump.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, f.InFlight); Assert.Equal(1, f.Counts.Pending);
            Assert.Equal(0, f.Counts.Exhausted); Assert.Equal(0, f.Counts.CallbackErrors);
            if (competitor)
            {
                var receipt = Assert.Single(f.Output);
                Assert.Same(original, receipt.Message); Assert.Equal(1, receipt.Attempt);
                Assert.Equal(f.Unknown, receipt.Hash); Assert.Equal(1, f.Counts.CapacityRefused);
                Assert.Contains(f.Stages, s => s.Stage == "retry-capacity-refused" && s.Attempt == 1 && s.Pending == 1);
            }
            else
            {
                Assert.Empty(f.Output); Assert.Equal(0, f.Counts.CapacityRefused);
                f.Now = 1999; f.Queue.Pump(); Assert.Empty(f.Output);
                string hash = f.Register(); f.Now = 2000; f.Queue.Pump();
                var receipt = Assert.Single(f.Output);
                Assert.Equal(2, receipt.Attempt); Assert.Equal(hash, receipt.Hash);
            }
            Assert.Equal(eventTime, original.EventTime); Assert.Equal(receiveTime, original.ReceiveTime);
        }

        [Fact]
        public void RegistrationBetweenOwnerMissAndHashFallbackReturnsRealHashWithUnknownName()
        {
            using var f = new Fixture(capacity: 0);
            string hash = null;
            f.BeforeFallback = () => { Assert.Equal(0, f.Rows()); hash = f.Register(); Assert.Equal(1, f.Rows()); };
            f.Send(f.File());
            var receipt = Assert.Single(f.Output);
            Assert.Equal(hash, receipt.Hash); Assert.NotEqual(f.Unknown, receipt.Hash);
            Assert.Equal("Unknown", receipt.Name); Assert.Equal(0, receipt.Attempt);
            Assert.Equal(1, f.Counts.CapacityRefused); Assert.Equal(0, f.Counts.Exhausted);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void MissingDurableOwnerLiveFallbackRejectsPredatingBirthWithoutPublishingRow(bool eventPredatesLiveBirth)
        {
            using var f = new Fixture(capacity: 0);
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            DateTime start = gov.llnl.wintap.platform.linux.collect.ProcReader.ReadProcessInfo((uint)process.Id).StartTimeUtc;
            var message = f.File(process.Id);
            message.EventTime = start.AddMilliseconds(eventPredatesLiveBirth ? -100 : 100).ToFileTimeUtc();
            Assert.Null(EventOwnerSelection.ResolveOwner(f.Resolver, message,
                DateTime.FromFileTimeUtc(message.EventTime), false, out _));
            f.Send(message);
            var receipt = Assert.Single(f.Output);
            Assert.Equal(eventPredatesLiveBirth ? f.Unknown :
                ProcessIdentity.Compute(Environment.MachineName, process.Id, start.ToFileTimeUtc()), receipt.Hash);
            Assert.Equal("Unknown", receipt.Name); Assert.Equal(0, f.Rows());
            Assert.False(f.Resolver.TryResolveCurrentProcessAtTime(process.Id, start.AddMilliseconds(100), out _));
        }

        [Fact]
        public void FailedBirthPersistenceDoesNotPublishActiveIdentity()
        {
            using var f = new Fixture();
            using (var command = f.Db.CreateCommand())
            {
                // A constraint failure exercises real RegisterProcess error handling.
                command.CommandText = "DROP TABLE process; CREATE TABLE process (pid_hash VARCHAR PRIMARY KEY, parent_pid_hash VARCHAR, " +
                    "process_id INTEGER CHECK (process_id < 0), parent_process_id INTEGER, process_name VARCHAR, image_path VARCHAR, " +
                    "command_line VARCHAR, create_time TIMESTAMP, exit_time TIMESTAMP, exit_code INTEGER, source VARCHAR, " +
                    "user_name VARCHAR, md5_hash VARCHAR, sha2_hash VARCHAR)";
                command.ExecuteNonQuery();
            }
            f.Register();
            Assert.Equal(0, f.Rows());
            Assert.False(f.Resolver.TryResolveCurrentProcessAtTime(2000000042, Birth.AddMilliseconds(100), out _));
            Assert.Null(f.Resolver.GetPidHash(2000000042, Birth.AddMilliseconds(100)));
            f.Send(f.File()); f.Queue.Shutdown();
            Assert.Equal(f.Unknown, Assert.Single(f.Output).Hash);
            Assert.Equal(1, f.Counts.StoppedRefused); Assert.Equal(0, f.Counts.Exhausted);
        }

        [Fact]
        public void ServiceDelayExtendsTenAttemptsBeyondTenSecondsWithoutChangingDuePolicy()
        {
            long now = 0; int emissions = 0; AttributionRetryQueue queue = null;
            queue = new AttributionRetryQueue((message, attempt) =>
            {
                now += 500; // Inject callback service time, never sleep.
                if (!queue.TrySchedule(message, attempt)) emissions++;
            }, clock: () => now, startTimer: false, enabledStreams: "File");
            var message = new WintapMessage(Birth, 42, WintapMessage.MessageTypeEnum.File);
            Assert.True(queue.TrySchedule(message, 0));
            for (int attempt = 1; attempt <= 10; attempt++)
            {
                now += 999; queue.Pump(); Assert.Equal(attempt - 1, Assert.Single(queue.SnapshotDiagnostics()).Invoked);
                now++; queue.Pump();
            }
            Assert.Equal(15000, now); Assert.Equal(1, emissions);
            Assert.Equal(10, Assert.Single(queue.SnapshotDiagnostics()).Invoked);
            queue.Shutdown();
        }
    }
}
