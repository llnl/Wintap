# lmb-01 audit — in progress

Implemented bounded Linux durable identity lookup snapshots: 2,048 PID entries,
16 latest lifetimes per entry, 100 ms TTL, event-time containment and mutation/
maintenance invalidation. Truncated-history queries fall back to the original
durable lookup. Registration/persistence/retries/native shutdown remain synchronous
and unchanged. Four new tests cover cache reuse, miss expiration, bounds and resolver
birth/Stop/Clear invalidation. Native Linux test project passes 230/230 (no skips).
Self-contained Release linux-arm64 publish passes with existing warnings.

Commands: `dotnet test tests/Lintap.Tests/Lintap.Tests.csproj --artifacts-path
<native-build-root>` and `dotnet publish wintap/Lintap.csproj -c Release -r
linux-arm64 --self-contained true --artifacts-path <native-build-root> -o
<isolated-publish-root>`. `git diff --check` passes.

Initial smoke launcher failed before workload generation on executable permission;
explicit Python invocation corrected it. Fresh 180-second smoke completed 1,056
acknowledged pairs; independent PID/birth readback passed every child Start/Stop,
parent-record and Start-lineage assertion. Start receipt-delay p50/p95/max:
0.344/3.370/4.508 seconds; Stop: 0.402/3.413/4.259 seconds. Collector status zero,
stop-to-exit 5.04 seconds. Host tool timeout did not stop VM-side execution; recovered
completed manifest independently. 20-minute original-load process+network capture
completed with snapshot diagnostics. Broader performance/full-data gates remain pending;
no deployment, commit or acceptance claim.

## 20-minute process+network result

7,392 pairs / 343 batches / 1,203.43 seconds, workload/collector status zero.
Independent readback passes all 7,392 child Start/Stop/parent-record/Start-lineage
assertions. Start receipt delay p50/p95/max 0.370/4.093/5.689 seconds; Stop
0.420/4.128/5.194 seconds. Stop-to-exit 3.46 seconds. TCP retries 51,526
scheduled/invoked, zero refused/exhausted, zero pending. TCP output represents
7,378 expected owners out of 7,392; exact exchange/byte completeness unproven.
Steady-window read SQL 48,573 calls / 81.06 seconds versus baseline 417,305 /
664.26 seconds; reported lock hold ratio median 26.6% versus 98.3%. Nested scopes
and completion-window sampling limit occupancy interpretation. Candidate retained
for all-three comparison, completed below. Strict latency/accounting/full-data gates
remain open. Truncation and disabled-cache regressions added after the published
build now pass; full Linux tests 232/232, zero skips/failures.

## 20-minute all-three result

7,376 pairs / 342 batches / 1,203.00 seconds; workload/collector status zero,
no forced stop. Every expected child Start/Stop/parent-record/Start-lineage presence
assertion passes. Start receipt delay p50/p95/p99/max 0.411/4.970/5.923/6.702 seconds;
Stop 0.450/4.725/5.300/5.863 seconds. Stop-to-exit 8.58 seconds versus baseline
8m29s. Steady-window identity-read SQL 78,853 calls / 118.91 seconds versus baseline
686,156 / 728.02 seconds; reported median resolver hold ratio 34.1% versus 98.1%.
Aggregate/nested-scope caveats remain. Maintenance 18–101 ms. File/TCP/parent
retries 39,466/61,945/4,784 scheduled and invoked, zero refused/exhausted/errors,
zero pending. Serializers complete with zero remaining/drops/Parquet failures.

TCP presence: 7,330/7,376 expected owners. File: 7,304/7,376 owners and
29,210/29,504 exact owner/path pairs. FileOps auxiliary hooks remain partial.
Presence is not byte/operation conservation; missing ownership is not classified.
Versioned readback now includes domain presence/p99 and explicitly documents its
current-boot dependency. Retain candidate as a measured severe-backlog improvement,
not full acceptance; residual tails, domain gaps, resource plateau, aged state,
stop-under-load and upstream staged accounting remain. No commit/push/deployment.

## Residual-gap diagnostic controls — 2026-11-29

Five-minute original launch: 1,840 lifecycle presence checks pass, 69 file owner/path
pairs and two TCP owners absent. Trace saturates after about 61 s; both absent TCP
owners have owner-resolved/Esper-call/return before TCP callback initialization and
ETL readiness. Launcher now gates workload on explicit ETL readiness and Network
capability, without changing the measured managed artifact.

Readiness control: 1,824 lifecycle checks and 7,296 file owner/path pairs pass;
16 absent TCP owners are exactly the final batch. Same-artifact readiness-plus-
15-second pre-stop context-expiration control: all 1,824 lifecycle/TCP-owner and
7,296 file owner/path presence checks pass. Stop-to-exit 5.60 s excludes added wait.
Start p50/p95/p99/max 0.383/4.375/4.936/5.213 s; Stop 0.443/4.343/4.608/4.727 s.
This supports startup-readiness and unexpired TCP context-window explanations for
these diagnostic gaps, not a shutdown fix or classification of every earlier gap.
Trace budgets still saturate early. Full operation/byte semantics, strict tails,
resource plateau, aged state and staged shutdown accounting remain open. Versioned
trace readback and resource sampling retain private aggregate evidence. No commit,
push, managed repair or deployment from these controls.

## Existing opt-in readiness/shutdown-barrier verification

Linked existing shared readiness/barrier suites into Linux test project: 249/249
pass, no skips/failures. Native publish succeeds and matches retained DLL hash.
Short 20-second no-pre-stop-wait cell passes 96 lifecycle/TCP owners and 384 file
owner/path pairs. Full trace 97,168 records, zero refusals/errors; readiness precedes
collector start, stop/retry flush precedes clock advancement, 146 TCP projection
rows emitted during advance, all nine callback sets join at zero active callbacks
before serializer/ETL drain. Stop-to-exit 5.67 seconds.

20-minute tracing-off opt-in all-three cell: 7,392 lifecycle/TCP owners and 29,568
file owner/path pairs all represented, zero pre-stop wait, status zero, shutdown
6.68 seconds, ETL complete. Start p50/p95/p99/max 0.440/4.830/6.641/10.918 seconds;
Stop 0.499/5.079/8.586/11.974 seconds. File/TCP capacity refusals 27/8; zero
exhaustion/errors/pending. RSS windows rise after startup rather than plateau.
Any-operation file path presence does not close Delete/byte/EventCount semantics.
Retain opt-in measured result, not default promotion or full acceptance; strict
tails, refusals, resources, kernel/operation accounting and stop-under-load remain.
No commit/push/deployment.

## Fresh-state burst envelope fails twice — 2026-11-29

Two 120-second unchanged-rate all-three cells each pass 672 lifecycle checks but
reproduce severe successor-batch backlog after first 128-pair burst. First: Stop
max 31.08 s, TCP 413/672 owners, file 2,108/2,688 owner/path pairs. Pressure repeat:
Start max 36.27 s, TCP 396/672 owners, file 1,826/2,688 pairs; file/TCP capacity
refusals 9,221/1,655, exhausted 1,853/864. Shutdown 26.59 s. VM busy mean 27.94%,
collector approximately one core, zero reported steal/memory pressure; I/O pressure
present. Second interval resolver hold 55.49 s, wait 238.30 s, identity SQL 24.16 s,
registration SQL 21.37 s. Aged state is not required; snapshot reuse does not ensure
original burst support. Stop unchanged soaks; review mutation-safe closed-lifetime
reuse and lifecycle competition before any structural persistence tradeoff.
Source defaults and bounds unchanged; no acceptance/deployment/commit claim.

## One-worker resolver profiling control — 2026-11-29

Existing worker-limit flag set to one; same binary, 120-second workload pattern,
opt-in readiness/barrier, no pre-stop wait, tracing off. Completed 656 pairs versus
672 in preceding fresh cells: counts are not perfectly matched. Lifecycle checks
all pass; TCP owners 627/656, file owner/path pairs 2,606/2,624. Start/Stop maxima
16.30/16.52 s, shutdown 6.88 s. All absent payload activities localize to burst 19:
64 Writes, 61 Deletes, with successor tail recovery by batch 24. File/TCP refusals
530/283; exhausted 0/89. Second interval hold 40.16 s, identity SQL 12.80 s,
registration SQL 20.51 s. Improvement supports worker-configuration sensitivity,
not sufficient original-burst support or exclusive causality. Defaults unchanged.
Review qualified-negative hash fallback lock amplification and mutation-safe closed-
lifetime reuse before next edit; preserve synchronous durable registration and
parent/lifetime rules. No automatic default promotion, commit/push/deployment.
