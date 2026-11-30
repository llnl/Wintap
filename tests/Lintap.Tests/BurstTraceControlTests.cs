using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using gov.llnl.wintap.collect.models;
using gov.llnl.wintap.core.infrastructure;
using Xunit;

namespace Wintap.Tests
{
    public class BurstTraceControlTests
    {
        private sealed class FailingOutput : MemoryStream
        {
            public override System.Threading.Tasks.ValueTask WriteAsync(ReadOnlyMemory<byte> bytes,
                CancellationToken token = default) => throw new IOException("synthetic failure");
        }

        private sealed class SlowOutput : MemoryStream
        {
            internal readonly System.Threading.Tasks.TaskCompletionSource Release = new();
            public override async System.Threading.Tasks.ValueTask WriteAsync(ReadOnlyMemory<byte> bytes,
                CancellationToken token = default)
            {
                await Release.Task;
                await base.WriteAsync(bytes, token);
            }
        }

        private static WintapMessage Payload() => new WintapMessage(DateTime.UtcNow, 42, WintapMessage.MessageTypeEnum.File)
        { File = new WintapMessage.FileActivityObject { Path = "/synthetic/payload-0" } };

        [Fact]
        public void CompactMetadataSurvivesBulkOverflowAndSlotSizeIsMeasured()
        {
            var output = new MemoryStream();
            var trace = new BoundedAttributionTrace(output, maxRecords: 1, compact: true);
            trace.Record(Payload(), "owner-miss");
            trace.Record(Payload(), "owner-miss");
            trace.SetArmed(false);
            trace.RecordBoundary("trace-window-disarmed", "fixture");
            trace.RecordBoundary("shutdown", "fixture");
            Assert.True(trace.Close(TimeSpan.FromSeconds(5)));
            Assert.Equal(3, trace.Snapshot().Written);
            Assert.Equal(1, trace.Snapshot().Refused);
            Assert.Contains("trace-window-disarmed", Encoding.UTF8.GetString(output.ToArray()));
            Assert.InRange(trace.SlotStorageBytes, 1, 32768);
            Console.WriteLine($"compact_slot_storage_bytes={trace.SlotStorageBytes}; metadata_slots=256");
        }

        [Fact]
        public void CompactFailedFlushAccountsForEveryUnwrittenSlot()
        {
            var trace = new BoundedAttributionTrace(new FailingOutput(), maxRecords: 10, compact: true);
            for (int i = 0; i < 4; i++) trace.Record(Payload(), "owner-miss");
            trace.RecordBoundary("shutdown", "fixture");
            Assert.True(trace.Close(TimeSpan.FromSeconds(5)));
            var counts = trace.Snapshot();
            Assert.Equal(1, counts.Errors);
            Assert.Equal(5, counts.Accepted);
            Assert.Equal(5, counts.DiscardedOnError);
            Assert.Equal(0, counts.Written);
        }

        [Fact]
        public void CompactSlowFlushTimeoutThenCompletionHasSingleWriterOwnership()
        {
            var output = new SlowOutput();
            var trace = new BoundedAttributionTrace(output, maxRecords: 10, compact: true);
            trace.Record(Payload(), "owner-miss");
            Assert.False(trace.Close(TimeSpan.Zero));
            Assert.True(trace.Snapshot().Closed);
            trace.Record(Payload(), "late");
            output.Release.TrySetResult();
            Assert.True(trace.Close(TimeSpan.FromSeconds(5)));
            Assert.Equal(1, trace.Snapshot().Written);
            Assert.Equal(1, trace.Snapshot().Refused);
            Assert.Equal(0, trace.Snapshot().Errors);
        }

        [Fact]
        public void CompactFreezeRacingWritersReconcilesAcceptedAndWritten()
        {
            var trace = new BoundedAttributionTrace(new MemoryStream(), maxRecords: 1000, compact: true);
            using var started = new ManualResetEventSlim();
            var writers = System.Threading.Tasks.Task.Run(() =>
            {
                started.Set();
                System.Threading.Tasks.Parallel.For(0, 2000, _ => trace.Record(Payload(), "owner-miss"));
            });
            started.Wait();
            Assert.True(trace.Close(TimeSpan.FromSeconds(5)));
            Assert.True(writers.Wait(TimeSpan.FromSeconds(5)));
            var counts = trace.Snapshot();
            Assert.Equal(counts.Accepted, counts.Written);
            Assert.Equal(2000, counts.Accepted + counts.Refused);
            Assert.Equal(0, counts.Errors);
        }

        [Fact]
        public void CompactConcurrentCaptureFreezesWithoutIoAndReportsOverflow()
        {
            var output = new MemoryStream();
            var trace = new BoundedAttributionTrace(output, maxRecords: 128, compact: true);
            var message = new WintapMessage(DateTime.UtcNow, 42, WintapMessage.MessageTypeEnum.File)
            { File = new WintapMessage.FileActivityObject { Path = "/synthetic/payload-0" } };
            System.Threading.Tasks.Parallel.For(0, 200, i => trace.Record(message, "retry-admitted", i));
            Assert.Equal(0, output.Length);
            Assert.Equal(128, trace.Snapshot().Accepted);
            Assert.Equal(72, trace.Snapshot().Refused);
            message.PidHash = "synthetic-final";
            trace.SetArmed(false);
            trace.Record(message, "disarmed");
            Assert.True(trace.Close(TimeSpan.FromSeconds(5)));
            Assert.Equal(128, trace.Snapshot().Written);
            string[] lines = Encoding.UTF8.GetString(output.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            using var first = System.Text.Json.JsonDocument.Parse(lines[0]);
            long id = first.RootElement.GetProperty("EventId").GetInt64();
            foreach (string line in lines[..^1])
            {
                using var row = System.Text.Json.JsonDocument.Parse(line);
                Assert.Equal(id, row.RootElement.GetProperty("EventId").GetInt64());
                Assert.Equal(System.Text.Json.JsonValueKind.Null, row.RootElement.GetProperty("PidHash").ValueKind);
            }
            Assert.Equal(0, trace.Snapshot().Errors);
        }

        [Fact]
        public void UnixControlArmsBoundedMessagesAndRetainsMetadata()
        {
            string path = Path.Combine(Path.GetTempPath(), "burst-" + Guid.NewGuid() + ".sock");
            try
            {
                var output = new MemoryStream();
                var trace = new BoundedAttributionTrace(output, controlPath: path);
                var message = new WintapMessage(DateTime.UtcNow, 42, WintapMessage.MessageTypeEnum.File)
                { File = new WintapMessage.FileActivityObject { Path = "/synthetic/payload" } };
                trace.Record(message, "before-arm");
                using var sender = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
                sender.SendTo(new byte[] { 1 }, new UnixDomainSocketEndPoint(path));
                Assert.True(SpinWait.SpinUntil(() => trace.Snapshot().Accepted >= 1, TimeSpan.FromSeconds(2)));
                trace.Record(message, "owner-miss");
                message.PidHash = "synthetic-hash";
                trace.Record(message, "owner-resolved", 1);
                sender.SendTo(new byte[] { 0 }, new UnixDomainSocketEndPoint(path));
                Assert.True(SpinWait.SpinUntil(() => trace.Snapshot().Accepted >= 4, TimeSpan.FromSeconds(2)));
                trace.Record(message, "after-disarm");
                trace.RecordBoundary("shutdown", "fixture");
                Assert.True(trace.Close(TimeSpan.FromSeconds(2)));
                Assert.Equal(5, trace.Snapshot().Written);
                Assert.Equal(2, trace.Snapshot().ScopedOut);
                Assert.Equal(0, trace.Snapshot().Refused);
                string text = Encoding.UTF8.GetString(output.ToArray());
                Assert.DoesNotContain("before-arm", text);
                Assert.DoesNotContain("after-disarm", text);
                Assert.Contains("owner-miss", text);
                Assert.Contains("owner-resolved", text);
                Assert.Contains("summary", text);
            }
            finally { if (File.Exists(path)) File.Delete(path); }
        }
    }
}
