# lmb-06 — ordered observer-sensitivity diagnostics

Human proceed and updated designer direction, 2026-11-29. Actual start 20:20:41 UTC;
target approximately 22:20 UTC, useful extension approximately one hour with reason
and revised estimate. Prior exact outer cutoff superseded by human clarification.
Reserve safe stop/readback throughout. No broad architecture or behavior repair.

First freeze retained lmb-05 artifact/workload and run trace on then off in fresh
isolated roots, one worker, fixed 35 batches/672 pairs, normal ETL/readiness/barrier,
zero wait, identical resource sampling. Stop repeating and analyze any traced failure.
Reconcile parsed receipt counts/sequence semantics against summary before completeness;
distinguish unknown sentinel from wrong real identity and actual retry outcomes.

If needed, scoped smaller observer only: declared compact preallocated records/total
byte/correlation bounds, cheap disabled/out-of-scope path, stable managed identity,
no retained mutable/native payloads, no synchronous JSON/event I/O, explicit overflow,
arm/freeze/flush ownership and focused concurrency/bounds/stop tests. At most one new
matched pair after validation. Four additional cells maximum, not unlimited repeats.

Return ordered table, observer costs/limits, operation stages and one justified
boundary or precise non-reproduction. Keep synchronous persistence and current
production behavior; no queues/cache/batching/dependency/default changes, commit,
push, installed package/service replacement or deployment.

## Conditional smaller observer declaration

Compact opt-in: 32,768 preallocated value slots; 32 MiB output cap and conservative
1 GiB retained-memory ceiling (32 KiB/slot including <=16 strings capped at 512
characters and weak identity metadata). This is a conservative bound, not measured
resident usage. Record capacity bounds identity admissions; no mutable/native payload
objects stored as frozen evidence. Snapshot strings/numbers only, no per-record JSON
or I/O until Close quiesces admission. Shared gate remains for accepted snapshots;
disabled/file-scope/nonloopback checks happen ahead of it. Loopback tuple scope is
broader than controlled ports; lifecycle markers include background processes.
File scope restricts captured workload prefix plus payload files, not oracle files.

Arm/disarm is sampled before and again inside admission gate; racing in-flight
records may be scoped out, effective boundary receipts remain explicit. Close takes
admission gate, closes admission, completes empty channel, releases control socket,
signals frozen-buffer writer; no overwrites, overflow refused and invalidates health.
Flush after collector shutdown, not during burst; output failure/timeout incomplete.
Focused concurrent/retry identity/overflow/immutable snapshot/no-early-I/O test plus
native Unix arm-state and retained Python fixtures required before new pair.
