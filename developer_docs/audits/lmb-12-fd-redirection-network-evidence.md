# lmb-12 — repeated approved evidence, no sensor repair

Exact alpha retained. Annotated CALDERA syscall trace: successful 43-byte payload Write,
then saved stdout pipe restored; same-shell/size Write delivered at that same pipe.
Initial descendant-trace 12 immediate+6 250-ms-held cases all successful, no expected
Writes; confounded trace feedback load, callback max 1.71s, 19 Write no-path counts,
5025 File retry capacity refusals. No per-case causal mapping claimed.
Shell-only trace control: six immediate correct Writes absent, six two-second-held
correct Writes present; all successful syscall Writes and shell lifecycles captured,
zero File retry capacity refusals/exhaustion. Periodic FileOps counts unavailable.
General descriptor/object lifetime defect strongly supported; exact internal branch
untraced, hold also postpones exit.

Packet oracle: 99 captured (93 IPv4 TCP, six ARP); two TCP payload tuples both have
correct owner/identity rows, total 15 rows/31 emitted events. Sampling/entry requested
lengths not packet/byte conservation. Sandcat Disconnect absent after process Stop,
pcap tail ~36ms after death, no FIN and 106 filter-received/99 captured; close cause
unknown, low-confidence timing/lifetime hypothesis. UDP/IPv6/server sensor unqualified.
Sensor/pidstat inactive, agent absent, original env restored, stops 3.45s and 4.22s.
Quality controls 22/22; private raw pcap/traces/evidence retained, no commit/push.

Human subsequently requested general design direction and impact SWAG only. Proposed
operation-time object identity, bounded validated path evidence, explicit unresolved
retention; dup tracking alone insufficient. Conditional 0/6→6/6 reproducer recovery,
no fleet-wide percentage, rough 5–10 engineering days excluding review/schema expansion.
Implementation/schema not approved. Canonical direction/evidence:
`../Wintap-Analytics/wiki/work/implement-sensor-fixes-and-cleanup-test-code/fd-lifetime-design-direction.md`
and `fd-redirection-network-evidence.md`; P1 intake `wiki/todo/linux-file-fd-redirection-path-lifetime.md`.
