# lmb-09 — deterministic timing contract return

Start 2026-11-29 23:18:47 UTC; approximate 60–90-minute target, early decisive return
without extension. Actual queue/injected clock/no timer/barriers plus real DuckDB
resolver/owner selection/application/fallback. Extracted same fallback assignments
into EventOwnerSelection helper called by EventChannel, preserving lazy sentinel.
Fixture mirrors decision orchestration; does not call complete static Send or ETL.
Output receipts are immutable test decisions, not actual Parquet.

Native suite 266/266, zero failures/skips; nine new focused cases. First arrival full
falls back at attempt 0; dequeued callback loses re-admission at attempt 1 when new
arrival fills pending slot. Capacity one admits pending one plus in-flight one.
No competitor requeues due 2000, registration before callback resolves correctly.
Registration between miss and fallback produces real hash/Unknown name. Live-start
fallback can return current birth hash even for an event predating birth; separate
correctness concern, not captured sentinel cause. Failed CHECK birth publishes no
durable/active identity; shutdown gives stopped refusal, not normal exhaustion.
Injected callback service extends ten attempts to 15000 ms. Original times unchanged.

Exploratory gates 4/7 and 7/8 retained privately: test PID existed; live hash expected
using .NET rather than collector boot/tick start mapping. Corrected fixture inputs,
not collector policy. Existing lifecycle/PID-reuse/callback-failure/shutdown tests pass.
No proof of exact per-event captured admission path or all lifecycle concurrency.

Proposal only: admission lease counts pending+in-flight, requeue transfers same lease,
newcomers cannot evict; release on terminal/error, shutdown cleanup bounded and tested.
Does not cure first overflow/lifetime-invalid fallback/slow registration. No queue
behavior implementation, observer expansion, live capture, publish, commit or deployment.
Analytics return has state table, commands, evidence distinctions and review boundary.
