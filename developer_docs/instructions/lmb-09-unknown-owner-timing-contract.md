# lmb-09 — deterministic retry/fallback contract investigation

Human proceed/designer direction 2026-11-29; start 23:18:47 UTC, approximate
60–90-minute target with useful extension. Read unknown-owner-timing review/handoff.
Retain collection behavior; deterministic injected clock/no timer/barriers using
actual queue/resolver/EventChannel seams. Test available admission with registration,
first admission overflow/irreversible fallback, dequeued retry losing re-admission
to newcomer, no competitor, registration between owner/hash lookup, actual sentinel
versus real hash/Unknown name. Reuse lifecycle/failure/shutdown tests, state limits.

Return state table, commands/results, reproduced versus captured causality and one
smallest admission-ownership proposal; do not implement behavior repair. No broad
observer/runtime recorder, live capture, dependency/default change, commit/push or
deployment. Preserve original timestamps, persistence-before-publication, PID reuse,
private evidence and unrelated changes. Persistent records use synthetic identifiers.
