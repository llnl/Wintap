# lmb-13 — ten-operation baseline return

Ten bounded file/network/child CALDERA operations, one continuous frozen-alpha
collector/agent, process-only independent trace and interhost pcap. Completed in
26m30.49s; completion-to-next-creation gaps 155.49–158.53s. Execution 10/10 operations,
30/30 steps. Unique command process lifetimes 110/110 Start/Stop/hash and parent
PID/hash checks; normalize parent TID to TGID using CLONE_THREAD.

Payload Writes 0/10 at correct path under any owner, five same-shell pipe Writes;
other marker-path activity consistent. All ten curl tuples have Connect/Send/Recv/
Disconnect and correct PID/hash, round ten name inherited dash despite curl Exec
Starts. Eleven observed payload-bearing IPv4 TCP conversations represented, agent
Disconnect included. Tuple presence is not byte/packet conservation.

Aggregate File capacity refusals 1,556, scheduled/invoked 8,754, exhaustion/pending
zero; periodic no-path Writes total 102; max logged file callback latency 702.708ms.
No reported kernel ring failures/file queue drops. No event-specific stage diagnosis.
FD samples 387 throughout, RSS non-monotonic; complete serializer/ETL shutdown,
stop 4.26s. Test agent absent, sensor/pidstat inactive, environment byte-restored.
Quality-contract suite 22/22. Private evidence retained outside repository.

Collector SHA-256 b35e79d3d95a77dbb11041c18c0e6e5dc3015dc18cf01b77fc8d93d19c18abe5.
No repair or patched retest performed. Tactical fixes authorized, but FD/dup-only
recovery risks false identities; later-name overwrite risks pre-exec semantics.
Next: bounded general operation-time file identity repair and deterministic
fork/exec/network/stop metadata interleavings. Preserve baseline and unrelated work.
Detailed sanitized report: Wintap-Analytics wiki/work/implement-sensor-fixes-and-cleanup-test-code/ten-operation-consistency.md.
