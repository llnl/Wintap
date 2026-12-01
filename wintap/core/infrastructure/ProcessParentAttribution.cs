using System;
using gov.llnl.wintap.collect.models;

namespace gov.llnl.wintap.core.infrastructure
{
    internal static class ProcessParentAttribution
    {
        internal static bool IsKnown(string hash, string unknownHash)
            => !string.IsNullOrWhiteSpace(hash) && hash != unknownHash;

        // Resolution is independent of log suppression. A previous sentinel is
        // unresolved evidence, not a reason to skip a later lookup.
        internal static bool TryApply(WintapMessage message, IProcessResolver resolver,
            string unknownHash)
        {
            var process = message.Process;
            if (process == null || process.ParentPID <= 0) return true;
            if (IsKnown(process.ParentPidHash, unknownHash)) return true;
            if (process.ParentPID == message.PID)
            {
                process.ParentPidHash = message.PidHash;
                process.ParentProcessName = message.ProcessName;
                return true;
            }

            DateTime eventTime = DateTime.FromFileTimeUtc(message.EventTime);
            // Stop may follow the parent's exit. The child's own stored lineage
            // is still valid, but must belong to this exact child lifetime.
            var child = resolver.ResolveProcessAtTime(message.PID, eventTime);
            if (child?.PidHash == message.PidHash && child.ParentProcessId == process.ParentPID &&
                IsKnown(child.ParentPidHash, unknownHash))
            {
                process.ParentPidHash = child.ParentPidHash;
                process.ParentProcessName = "Unknown";
                return true;
            }

            var parent = resolver.ResolveProcessAtTime(process.ParentPID, eventTime);
            if (parent != null && IsKnown(parent.PidHash, unknownHash))
            {
                process.ParentPidHash = parent.PidHash;
                process.ParentProcessName = parent.ProcessName;
                return true;
            }
            string fallback = resolver.GetPidHash(process.ParentPID, eventTime);
            if (!IsKnown(fallback, unknownHash)) return false;
            process.ParentPidHash = fallback;
            process.ParentProcessName = "Unknown";
            return true;
        }
    }
}
