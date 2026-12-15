# lmb-04 feasibility return — no collector candidate

Human-authorized trial starts 2026-11-29 19:27:47 UTC within original 23:28:46 UTC
deadline. File-backed pinned-provider RETURNING check passes: one row inserted,
none on conflict, results exhausted/disposed before second-connection visibility
and clean reopen. This is not crash/power-loss proof or public resolver equivalence.

Proxy schema: RETURNING slower on both inserts and duplicates. Production-shaped
parameterized insert compared with actual UpsertProcessStart fork branch, three
rounds each with reversed order, two suite executions. Insert mean old/new about
3.976/3.092 ms first, 3.856/3.013 ms repeat; duplicates 0.502/1.756 ms first,
0.441/1.560 ms repeat. No performance assertions in tests.

Diagnostic fork mix inferred 354 inserted/180 duplicate among 534 calls, conditional
on one existence scope per call and one mutation scope per insert; not independent
outcome counters. At that mix estimated net saving 0.164/0.181 ms per call, about
0.088/0.097 s total. Gains are small, mix-sensitive and not public-path equivalence
or burst predictions. Duplicate path worsens substantially.

Decision: stop/defer collector implementation at negligible-net-benefit gate.
Native full suite 251/251, zero skips/failures (249 baseline + two feasibility cases).
No production fork change, opt-in candidate, new publish/capture, observer correction
or longer qualification. Prior observer occupancy limitation remains explicit;
must fix lock-local completion and validate matched overhead before future use.
Preserve feasibility source/logs. Await designer next scope; no new cache, batching,
priority, dependency change, commit/push or deployment.
