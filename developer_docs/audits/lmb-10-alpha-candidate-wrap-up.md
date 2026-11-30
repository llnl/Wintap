# lmb-10 — alpha candidate wrap-up audit

Human direction and scoped instruction: `developer_docs/instructions/lmb-10-alpha-candidate-wrap-up.md`;
shared return: `../Wintap-Analytics/wiki/work/implement-sensor-fixes-and-cleanup-test-code/alpha-candidate-return.md`.
Start 2026-11-30 02:36:04 UTC. No commit/push/real alpha deployment.

## Narrow production change

GetPidHash final live branch checks live start FILETIME <= UTC reference FILETIME.
No tolerance/rounding/clock changes; historical exit/cache/durable/pruned precedence
unchanged. Unknown fallback helper retains prior assignments and lazy sentinel.
Native tests cover one tick before/equal/after collector `/proc` start, UTC/local
reference conversion, actual owner fallback, no active publication, cold/warm closed
historical lifetime on a current live PID, gap rejection and unavailable live PID.
Updated predating-live-birth contract fixture now expects explicit unknown sentinel.
Captured sentinel causality is not established; admission lease repair is deferred.
Shared Windows uses the same guard after native StartTime conversion but Windows
runtime/package acceptance remains pending.

## Evidence and exact candidate

Working-tree and frozen-source native Lintap.Tests each pass 271/271. Frozen run
7.54 s, no failures/skips. Python unittest mixed-tool discovery 10/10. Ubuntu 24.04
arm64 kernel 6.8.0-151-generic, .NET 10.0.402, Go 1.27.3. Native eBPF/self-contained
Release/MCP/static pidstat/staged package/mandatory ldd checks pass. Existing warnings
and optional diagnostic-provider unresolved library remain. Initial build required
git provenance metadata in frozen sources; packaging retried with existing publish,
no source/dependency edits. Frozen manifest rehash: zero source mismatches.

Wintap base 8f2519386c0e97248f6345fad3887ff3ba31dc02 plus preserved private dirty
source manifest (742 files), unchanged packaging base
108a0cabeed5c46614a6be8bee5ed57375cb3c33 (99 files). Excluded unrelated untracked
packaging helper. Eleven tracked modified paths and eleven untracked candidate paths
were inventoried without discarding work. Private source archive includes selected
untracked files and patches, no .git/captures.

- .deb: dfd3e2f1dd1ccea95d960ed8c6ec2fc4b68ed6abc4c59ba838460144a9fa8506
- Lintap.dll: b35e79d3d95a77dbb11041c18c0e6e5dc3015dc18cf01b77fc8d93d19c18abe5
- source archive: e976f6e38d59c51464ea472cc23d191d1cb89dde11aa33c4e7bf3cd97f479392
- source manifest: d682da5555a30b07ff1380b3be4f374c83583590a72678466eb38ae3d0ed04dd
- payload manifest: 194bc1361758500f6e3f50b79abeac4d16d4fb0a8cfa276de8e9cb5e1a2d410c

Experimental full/compact attribution and flawed resolver observers are off in
package environment; payload execution strips inherited Wintap variables. Existing
aggregate diagnostics may be enabled. Upload adapters off, no endpoint selected.

## Acceptance boundary and environment side effect

No designated existing disposable full-OS installation target identified. No dpkg
installation, systemd integration or pidstat service acceptance claimed. Extracted
payload runs with fresh private data/runtime roots and restart preservation checks;
results in shared return. First smoke harness required an opt-in experimental ETL
readiness marker while all experimental flags were off. Readiness timed out despite
running capabilities/finalized output; clean shutdown retained. Follow-up gate is
capabilities plus actual output, not a claim of explicit startup readiness.

One follow-up workload invocation returned zero, collector exit zero, clean stop
4.02 seconds, prior six finalized files and agent state byte-preserved. Further restart
was background tool-timeout interrupted; exact candidate-only SIGTERM sent, final
log clean shutdown and zero candidate processes confirmed. DuckDB CLI readback:
2,072 process/20,556 file/99 TCP rows across 18 finalized files, zero inspected unknown
sentinel/name rows. Independent controlled readback failed 0/32 child Start/Stop/
lineage; sample PID absent. Possible prior-log readiness race is not proven causality.
No successful controlled workload acceptance claimed; no additional investigation.
Full disposable install/current-run readiness/controlled oracle gate remains open.

Inventory invocation of preinstalled lxc launcher unexpectedly installed LXD snap.
No LXD init/launch or further use; this was not an authorized prerequisite change.
Do not remove it or repurpose VMs without human direction. Existing services,
configuration and historical captures were not replaced.

Release/restoration/observation plan and exact remaining platform/install gates are
in the shared return. Original burst qualification remains open; stop at handoff.
