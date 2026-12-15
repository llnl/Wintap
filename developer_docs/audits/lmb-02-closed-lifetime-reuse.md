# lmb-02 audit — active bounded window

Window 2026-11-29 17:28:46–23:28:46 UTC, first decision before 18:13:46.
Contract: corresponding instruction and analytics feature handoff. No commit/push,
default, package/service replacement or deployment authorization.

Instrumentation-only baseline: native Linux 249/249 passes; Release self-contained
publish succeeds. Fixed 35 batches/672 pairs, original 16/128/every-20/three-second
pattern, one DuckDB resolver worker, opt-in readiness/barrier, normal ETL, tracing
off, zero post-workload wait. Artifact SHA-256
5619d845803e94f1dc5e96e725918c657a942884fd251dff3a3f8d099fc4e4ac.
Workload SHA-256 fa7775abd5a398f6512d61f4c2745cd5e5e6fee4a17487629b78f84c1102f4bb.
672 lifecycle/TCP owners and 2,688 file owner/path pairs present; three Writes and
three Deletes absent in batch 19. Start/Stop maximum receipt 3.696/3.353 s; file
refusals 20, no exhaustion; TCP refusals/exhaustion zero; shutdown 4.15 s.

Two reported intervals: closed SQL hits 1,940 versus snapshot hits 34; qualified
misses 13,874; identity SQL 8.378 s versus registration SQL 13.490 s. Nested lock
totals are not exact physical occupancy. Decision: reuse opportunity exists, but
registration remains material; implement one bounded candidate without worker tuning.

Candidate seeds actual persisted closed intervals/full metadata after Stop or
pending-exit application. Linux-only persisted-evidence invalidation on PID mutation,
parent-link repair, maintenance and Clear; unrelated pending exit evidence survives.
Reuse requires event-time containment and excludes overlapping newer stored births.
No new cache capacity, negative fallback caching, retry change or async persistence.
Captured boot metadata and fixed batch runner support matched portable readback.

First suite 246/252 exposed six regressions in pending-evidence preservation and
cache-path/counter expectations; second suite 252/252 passes. Added two focused
PID-reuse/eviction cases and final invalidation edits; full tests/publish/comparison
pending. Failed evidence retained privately. Retain/reject decision outstanding.

v3 full suite 252/254 exposed retention-history preservation and earlier-hit counter
expectation failures; no capture launched. Internal stored-reuse provenance now
separates candidate entries from legacy retention/pending-exit evidence. Maintenance
invalidates only new entries; hash fast-path requires qualified provenance. v4
253/254 leaves only the matching miss-counter expectation; corrected to account for
the earlier reuse without relaxing identity checks. v5 suite/publish/capture pending.

v5 254/254 passes, Release publish succeeds. Frozen managed SHA-256
a0bff29a4cdcddd6ce55780ca06d33c44aaba828d9ebcdf7a8368130b8487dfd.
First candidate 672-pair burst: checked lifecycle/TCP owners all present, all 2,688
payload paths have every supported activity; zero retry refusals/exhaustion. Start/
Stop max receipt 4.040/3.850 s versus baseline 3.696/3.353 s; shutdown 5.93 s.
Actual burst arrival 200.52 versus 184.38 pairs/s, so offered load is not identical.
Complete-log diagnostic summary totals: identity SQL 5.876 versus 7.925 s; registration
15.365 versus 13.652 s; other SQL 5.355 versus 0.728 s. Different background counts
and nested scopes limit causal accounting; added population reads cost more than
read SQL savings. Initial two-interval timing totals are superseded by full-log
extraction. Repeat both frozen artifacts before retention decision; no longer soak.

Repeat rejects candidate: baseline all 672 TCP owners/all payload activities, zero
refusals; candidate 666 TCP owners, 15 absent Writes/14 Deletes in burst 19, file/TCP
refusals 93/76 (exhaustion zero). Start/Stop receipt max 4.147/3.666 versus baseline
3.772/3.278 s; shutdown 6.52 versus 5.94 s. Actual burst candidate 195.48 versus
baseline 199.34 pairs/s. Identity SQL 5.574 versus 7.252 s; registration 13.985 versus
13.196 s; other SQL 5.039 versus 0.738 s. Added population work exceeds savings;
background counts/nested timings preclude exclusive causal attribution.

Decision: reject and withdraw reuse code/cache helpers/candidate-only tests after
preserving full diff/source privately, along with all captures and frozen candidate
artifact. Retain diagnostics, fixed-count runner and captured-boot readback. Prior
lmb-01 behavior preserved. Post-withdrawal suite/publish pending. No second repair
or longer soak; next step is reviewed lifecycle-isolation/ordered-persistence design,
not implementation authorization. Original qualification remains open.

Closeout 18:18:35 UTC, about 50 minutes into six-hour maximum: post-withdrawal native
suite 249/249, zero failures/skips, self-contained publish succeeds. Managed SHA-256
returns exactly to instrumented baseline 5619d845803e94f1dc5e96e725918c657a942884fd251dff3a3f8d099fc4e4ac.
No collector remains running. Active code retains diagnostics/tooling only; candidate
tests/source and all four captures preserved privately. Native restore added empty
linux-arm64 lockfile target metadata, not a dependency upgrade. Stop early on decisive
rejection; no second speculative repair, commit, push or deployment.
