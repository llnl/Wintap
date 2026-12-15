using System;
using System.Collections.Generic;

namespace gov.llnl.wintap.core.infrastructure
{
    // Coalesce durable reads, not telemetry. Every lookup still selects its own
    // containing lifetime. Mutations invalidate the PID before/after persistence.
    internal sealed class ProcessLookupSnapshotCache
    {
        internal const int LifetimesPerPid = 16;
        private sealed record Snapshot(int Pid, ProcessRecord[] Rows, DateTime CoveredFrom, long Expires);
        private readonly int capacity;
        private readonly Func<long> clock;
        private readonly object gate = new();
        private readonly Dictionary<int, LinkedListNode<Snapshot>> index = new();
        private readonly LinkedList<Snapshot> lru = new();
        private long hits, misses, evictions;

        internal ProcessLookupSnapshotCache(int capacity, Func<long> clock = null)
        {
            this.capacity = Math.Max(0, capacity);
            this.clock = clock ?? (() => Environment.TickCount64);
        }

        internal bool TryGet(int pid, DateTime time, out ProcessRecord record)
        {
            record = null;
            lock (gate)
            {
                if (!index.TryGetValue(pid, out var node) || node.Value.Expires <= clock() ||
                    time.ToUniversalTime() < node.Value.CoveredFrom)
                {
                    misses++;
                    return false;
                }
                lru.Remove(node);
                lru.AddLast(node);
                hits++;
                foreach (var row in node.Value.Rows)
                {
                    if (row.CreateTime <= time.ToUniversalTime() &&
                        (!row.ExitTime.HasValue || row.ExitTime.Value >= time.ToUniversalTime()))
                    {
                        record = row;
                        return true;
                    }
                }
                return true; // Qualified miss, not a fabricated identity.
            }
        }

        internal void Set(int pid, ProcessRecord[] rows, DateTime coveredFrom)
        {
            if (capacity == 0 || rows.Length > LifetimesPerPid) return;
            lock (gate)
            {
                RemoveLocked(pid);
                while (index.Count >= capacity)
                {
                    RemoveLocked(lru.First.Value.Pid);
                    evictions++;
                }
                // Even a positive snapshot can answer misses; keep all snapshots
                // short-lived to bound stale evidence from maintenance/external SQL.
                var node = lru.AddLast(new Snapshot(pid, rows, coveredFrom, clock() + 100));
                index.Add(pid, node);
            }
        }

        internal void Remove(int pid) { lock (gate) RemoveLocked(pid); }
        private void RemoveLocked(int pid)
        {
            if (!index.Remove(pid, out var node)) return;
            lru.Remove(node);
        }
        internal void Clear() { lock (gate) { index.Clear(); lru.Clear(); } }
        internal void TakeCounters(out long hitCount, out long missCount, out long evictionCount, out int entries)
        {
            lock (gate)
            {
                hitCount = hits; missCount = misses; evictionCount = evictions; entries = index.Count;
                hits = misses = evictions = 0;
            }
        }
    }
}
