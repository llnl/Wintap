# lmb-05 audit — operation-aware localization active

Start 2026-11-29 19:59:42 UTC; readiness 20:44:42; final 21:59:42 (earlier original
outer deadline retained). Instruction before edits; diagnostic/readback changes only.
Resolver behavior unchanged, flawed hold observer disabled.

Six Python fixtures pass (five initially on native Linux, aggregate link extension
also passes locally). Native suite/publish/control gate succeeds; actual suite count
to read from log. Unix datagram controls bounded in-memory burst state; no event-level
filesystem checks. Setup/shutdown metadata retained, message/projection/row receipts
scoped. Actual mutation success/failure markers distinguish register-return limits.

Control 35 batches/672 pairs, one worker, normal ETL, readiness/barrier, zero wait.
Managed 5273a25eaaf0a84e59116b1cf9642106efd59100a9d080809d5323143dd97a37;
workload 04aca59b065531d83388fc1cec9cf40f5449b965b78e2005a397942074ca9fa2.
Actual burst 199.58 pairs/s. Missing seven Writes/four Deletes (batch 19) and two
TCP owners (670/672). File/TCP refusals 40/22, exhaustion zero, pending zero at stop.
Receipt Start/Stop maxima 3.632/3.204 s; shutdown 5.34 s, no force, both exits zero.
No trace in control; last observed stages cannot be assigned. Readback now catches
operation gaps despite other path activity. Second/final traced cell running with
same artifact/workload; no third run, increased load or repair authorized.

Final native suite 252/252, six Python fixtures pass natively. Same artifact/workload
traced cell completes 35 batches/672 pairs at burst 198.95 pairs/s. Checked file
activities/TCP owner presence complete; refusals/exhaustion zero. Start receipt p99/
max 2.966/3.086 s, Stop 3.137/3.147 s; shutdown 6.01 s, both exits zero, no force.
Trace 162,387 accepted/written, 93,641,794 bytes before summary; all failure/refusal/
truncation/discard counters zero, closed summary, arm/disarm observed. 619,782 scoped
out intentional observations. All armed traffic: 2,507 unknown-to-resolved managed
chains (1,232 File/1,275 TCP); not controlled-only conservation. No mutation failures.

Outcome blocked: only failing cell has trace disabled. Cannot assign last positive
stage to its seven Write/four Delete/two TCP gaps or select a behavior repair.
Observer/scheduling effects versus ordinary variability unresolved. Two-cell cap
reached; no third capture/repair. Analytics return records synthetic gap table and
next diagnostic design boundary; earliest/low-perturbation observation needs review.
Preserve evidence and tooling; no commit/push/default/package/deployment.
