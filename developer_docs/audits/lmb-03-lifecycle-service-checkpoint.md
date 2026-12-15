# lmb-03 audit — design/attribution checkpoint active

Start 2026-11-29 19:00:28 UTC, max checkpoint 20:30:28 UTC inside original outer
deadline. Instruction prepared before opt-in diagnostic edits. No behavior-changing
service/cache/batching implementation, defaults, commit/push or deployment.

First diagnostic native suite 249/249 passes, zero skips/failures, Release isolated
publish succeeds. Managed b3042fd9e3a57969b95bc06697e5559130abf68a85a65963133ae91152874462;
workload 0649ca7131ec9eadf57014473bebd376176385933b968d04541a079cf969a102.
Fixed 35 batches/672 pairs, one worker, normal ETL, readiness/barrier, no pre-stop
wait. Shutdown 6.60 s; workload/collector exit zero, no force. Checked TCP owners
672/672/all payload activities present. Start/Stop receipt maxima 3.539/3.552 s.

Burst-window private timing: 9,366 accepted, zero refusals/errors. Instrumented
outermost acquisitions only, excluding reentrant acquisitions. First four seconds
measured lifecycle hold 2.895 s versus hash/snapshot read hold 0.651 s. Individual
wait maxima <=58.03 ms; these do not measure earlier ring/callback queue delay.
Full armed interval fork/Start/Stop/Refresh hold 1.424/1.249/0.932/0.401 s;
registration SQL nested within hold. Caller subset/background demand prevents a
rigorous controlled-burst capacity conclusion yet.

Second and final diagnostic adds direct ResolveProcessAtTime timing and registration
PID tagging; suite/publish/capture pending. Different diagnostic hashes/coverage are
explicit. Current draft return in analytics wiki maps ownership, alternatives and
failure/order contract; final instruction selection awaits controlled attribution.

Second/final diagnostic native suite 249/249, publish passes. Managed SHA-256
c8a52872ce5ae6d14f0cab40dc486a4b7f218a535d02b2253ce87a987008099e;
workload unchanged. Timing 11,915 records, zero refusals/errors. Controlled fork/Stop
hold 0.846/0.381 s; other lifecycle 2.063 s, measured reads 1.762 s in armed interval.
Second reproduces eight missing TCP owners, eight Writes/four Deletes (batch 19),
file/TCP refusals 46/83, no exhaustion. Receipt max 3.004/3.051 s; shutdown 6.75 s,
no force. Actual burst 194.09 pairs/s. Per-event callback/commit/fate trace absent;
owner versus retry and complete SQL/maintenance attribution remain unknown.

Return proposes fork-specific equivalent check/insert statement reduction, not
priority service or batching. Instruction draft in analytics wiki ready for review;
provider feasibility/semantics, focused race/failure tests, opt-in rollback and
new budget require approval. Two-cell limit reached; no behavior implementation.
