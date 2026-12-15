# lmb-11 — CALDERA graph/missing-telemetry audit

Human authorized extra testing, then explicitly designated lab VMs disposable and
allowed old Lintap removal/data deletion. Isolated frozen payload and installed exact
alpha .deb each run five successful CALDERA steps. User clarified purpose: find
telemetry that should be present and give best evidence-backed cause, not just graph.

Both independent process traces: 18/18 Start/Stop same identity, 18/18 TGID parent
PID/hash edges. Initial five apparent edge errors corrected TID→TGID CLONE_THREAD
normalization; no sensor edge defect. Isolated five threads have no false lifecycle.
Existing CALDERA six regressions and SmokeTests quality 22 controls pass. Quality
initial import-path failure corrected without source change.

Installed package has missing payload Write under all owners; controlled shell instead
has 43-byte pipe Write, matching expected payload bytes. Reads/Open/Close and renamed
Delete present, curl endpoint four rows/one owner present. Isolated payload Write
present. Moderate-confidence FD redirection race: kernel regular-FD write emits FD/
inode/dev; callback path cache/live proc lookup can see restored stdout pipe and does
not follow dup events or validate inode/dev against target. Process-only strace does
not prove actual dup ordering. No queue/exhaustion/drop causal attribution claimed;
installed interval counters unavailable and restart replaced earlier runtime log.
Rename/mkdir absent hooks are capability gaps; aggregation/entry bytes not conservation.

Exact binary b35e79d3d95a77dbb11041c18c0e6e5dc3015dc18cf01b77fc8d93d19c18abe5;
package dfd3e2f1dd1ccea95d960ed8c6ec2fc4b68ed6abc4c59ba838460144a9fa8506.
Installed apt/systemd sensor+pidstat acceptance, stop 2.48 seconds, restart/stop,
nine prior finalized files and agent state byte-preserved. Services final inactive.
Shared default roots were host mounts: authorized cleanup partially executed then
stopped at busy mount; fresh VM-local roots used, no full preservation/deletion claim.
Isolated exit zero/no force/3.77-second stop. Agents stopped, CALDERA server remains.
No source repair, automatic commit/push or real-system deployment.

Full sanitized return and evidence limitations:
`../Wintap-Analytics/wiki/work/implement-sensor-fixes-and-cleanup-test-code/caldera-graph-coverage-return.md`.
Private raw reports/traces/topology/receipts stay outside wiki. Future scoped file
open/dup/write/close evidence capture proposed only, not launched or implemented.
