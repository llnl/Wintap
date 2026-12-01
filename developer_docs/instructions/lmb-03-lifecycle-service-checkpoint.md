# lmb-03 — structural design and targeted attribution only

Authorized by designer-reviewed analytics handoff and next-phase-lifecycle-service-design
on 2026-11-29. Start 19:00:28 UTC, checkpoint deadline 20:30:28 UTC; original outer
deadline 23:28:46 UTC is unchanged. No behavior-changing implementation authorized.

Map caller demand and ordering from current source/retained evidence. Add only bounded,
opt-in burst-window diagnostics if necessary: outermost resolver lock wait/hold,
registration/SQL timing and existing event-stage trace. At most two fixed 35-batch
diagnostic bursts; preserve restored baseline, one worker, normal ETL, readiness/
barrier, zero post-workload wait, captured boot evidence and independent readback.
No native pointer retention, queue/retry enlargement, cache variant, worker change,
dependency upgrade, speculative identity visibility or asynchronous persistence.

Return measured cost budget, stage/ownership diagram, ordering/failure contract,
alternatives and smallest implementation instruction draft in analytics wiki, ready
for review or explicitly blocked. Native tests/publish for diagnostics; preserve
private evidence and sanitized summaries. No commit/push/defaults/package/deployment.
