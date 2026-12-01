# lmb-07 — offline observer readiness

Updated designer direction and human proceed, 2026-11-29. Start 22:27:56 UTC,
target 60–90 minutes; useful extension needs reason/estimate. No live captures until
readiness return reviewed. No collector repair or production semantics change.

Replay both complete retained traces with online-valid path/endpoint scope, preserve
unknown owners, first producer, owner transitions/retry outcomes, successful mutation
and output links. Collapse repeated attempts into bounded counters; no future hash/PID
oracle required. Quantify selected records/bytes/identities/headroom and exclusions.
Reserve control metadata independent of bulk; quantify slot/string/identity storage
as derived accounting, not falsely enforced memory budget. Test metadata after bulk
overflow, failed/slow flush, Close timeout, concurrent freeze and synthetic last-stage
chains. Return replay table, tested diff and proposed matched pair, not launch it.
Keep opt-in diagnostics, retry limits/persistence unchanged; no commit/push/deployment.
