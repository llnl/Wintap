using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Text.Json;

namespace gov.llnl.wintap.core.infrastructure
{
    // Opt-in private bounded timing; no SQL parameters or telemetry changes.
    internal static class ResolverBurstDiagnostics
    {
        private static long accepted, refused, errors;
        private static readonly string path = OperatingSystem.IsLinux()
            ? Environment.GetEnvironmentVariable("WINTAP_EXPERIMENT_RESOLVER_BURST_PATH") : null;
        private static readonly Channel<object> queue = string.IsNullOrEmpty(path) ? null :
            Channel.CreateBounded<object>(new BoundedChannelOptions(8192) { SingleReader = true });
        private static readonly Task writer = queue == null ? null : Task.Run(async () =>
        {
            try
            {
                using var output = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read));
                await foreach (var row in queue.Reader.ReadAllAsync())
                    await output.WriteLineAsync(JsonSerializer.Serialize(row));
                await output.WriteLineAsync(JsonSerializer.Serialize(new { Kind = "summary", accepted, refused,
                    errors, Frequency = Stopwatch.Frequency }));
            }
            catch { Interlocked.Increment(ref errors); }
        });
        [ThreadStatic] private static string owner;
        internal static Scope Request(object gate, [CallerMemberName] string caller = null, int pid = 0)
            => queue == null || Monitor.IsEntered(gate) || !File.Exists(path + ".armed")
                ? null : new Scope(caller, pid);
        internal sealed class Scope : IDisposable
        {
            private readonly string caller;
            private readonly long requested;
            private readonly int pid;
            private long acquired;
            internal Scope(string caller, int pid)
            { this.caller = caller; this.pid = pid; requested = Stopwatch.GetTimestamp(); acquired = 0; }
            internal void Acquired()
            { if (caller != null) { acquired = Stopwatch.GetTimestamp(); owner = caller; } }
            public void Dispose()
            {
                if (caller == null) return;
                Record(new { Kind = "lock", Caller = caller, Requested = requested, Acquired = acquired,
                    Ended = Stopwatch.GetTimestamp(), Pid = pid, Thread = Environment.CurrentManagedThreadId });
                owner = null;
            }
        }
        internal static void Sql(string operation, long start, long end)
        {
            if (owner != null) Record(new { Kind = "sql", Caller = owner, Operation = operation,
                Started = start, Ended = end, Thread = Environment.CurrentManagedThreadId });
        }
        private static void Record(object row)
        {
            if (Interlocked.Increment(ref accepted) > 50000 || !queue.Writer.TryWrite(row))
            { Interlocked.Decrement(ref accepted); Interlocked.Increment(ref refused); }
        }
        internal static void Close()
        {
            if (queue == null) return;
            queue.Writer.TryComplete();
            try { writer.Wait(TimeSpan.FromSeconds(2)); } catch { }
        }
    }
}
