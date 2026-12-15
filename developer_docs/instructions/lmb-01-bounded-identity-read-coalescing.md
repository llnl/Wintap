# lmb-01 — Bounded Linux identity-read coalescing

Architect authorization: conversation 2026-11-28, approval to implement option 1
and test on the authorized development VM. No commit, push, installed package or
service replacement, or target work is authorized.

Implement one candidate against the retained dirty instrumented baseline: bound
durable identity lookup snapshots by PID and lifetime count; select each event's
containing birth independently; bound miss reuse to 100 ms; invalidate on lifecycle
mutations and maintenance. Preserve direct full-history reads, synchronous process
registration, parent rules, event payloads/timestamps, retry bounds and native stop
safety. Restrict production caching to Linux. Test reuse, misses, expiration,
invalidation, truncation, bounds and shared resolver regressions. Run a native Linux
build/test, smoke and original-load 20-minute process+network comparison; retain raw
evidence privately and report partial gates honestly. This unit does not authorize
structural asynchronous persistence or a coverage-reducing bypass.
