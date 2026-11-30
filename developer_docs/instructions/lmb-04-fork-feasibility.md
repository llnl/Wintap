# lmb-04 — revised fork-only feasibility trial

Human says read designer update and proceed, 2026-11-29. Start 19:27:47 UTC;
hard deadline original 23:28:46 UTC, no reset/extension. Designer review in analytics
`lifecycle-checkpoint-review.md` supplies equivalence/measurement gates.

First test pinned provider in file-backed DB: one returned row for insertion, none
for conflict, repeated calls, full reader completion/disposal before successful
return, committed second-connection visibility and reopen. Measure complete command
construction/binding/execution/consumption/disposal separately for inserts/duplicates;
estimate net work using measured fork mix, not statement counts alone. Reject if
semantics unsuitable or net savings negligible. Preserve public-path metadata,
late fork/exec/Refresh/Stop, pending Stop, parent/PID reuse and failed-write behavior.

Correct observer end timestamp inside lock finally, enqueue outside, verify overlap;
identical observer on compared artifacts, trace-disabled check for transferable
performance. Prior scope totals are not corrected occupancy. Native tests/publish
required for candidate. Linux-only opt-in fork change, default/Windows unchanged;
no new cache, queue, batching, priority or dependency change. Repeated fixed bursts
only after feasibility; preserve all failures, stop on regression, reserve shutdown/
readback before deadline. Local optimization is not burst qualification. No new
commit/push, defaults, package/service replacement or deployment.
