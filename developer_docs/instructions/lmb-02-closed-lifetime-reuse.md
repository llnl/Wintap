# lmb-02 — Six-hour bounded synchronous repair window

Human authorization: proceed with designer-reviewed handoff on 2026-11-29.
Authoritative contract: `wiki/work/implement-sensor-fixes-and-cleanup-test-code/dev_handoff.md`
in the analytics repository, six-hour execution section.

Window starts 2026-11-29 17:28:46 UTC; deadline 23:28:46 UTC; first decision
18:13:46 UTC. Failures do not restart the clock. Private manifest retains exact
timing and evidence; wiki summaries must exclude actual host/account/IP identifiers.

First measure repeated closed-lifetime reads using a fixed-batch original-pattern
burst baseline. Prefer reusing the existing bounded historical identity cache after
successful durable Stop, with actual stored interval and caller-policy-preserving
identity/hash lookup. Define mutation/retention/Clear invalidation. Do not publish
unmatched or failed persistence evidence; preserve synchronous registration,
parent semantics, payload/timestamps/deadlines and existing cache/retry bounds.

At 45 minutes choose the measured opportunity or return a structural recommendation.
One source-repair iteration only; no speculative negative fallback cache add-on,
asynchronous persistence, queue enlargement or bundled worker tuning. Fixed worker/
readiness/barrier configuration across baseline/candidate. Native Linux regressions,
focused race/failure tests and publish required. Burst failure blocks longer
qualification; reserve shutdown/readback time. Finish sanitized verification,
implementation checklist, log and audit within six hours. No new commit/push,
package/service change, default promotion or deployment authorization.
