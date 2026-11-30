# lmb-12 — approved repeated FD-redirection evidence and interhost network audit

Human approved suggested narrow file open/dup/write/close test, multiple iterations
if needed, and asked whether all interhost RAW_PROCESS_CONN_INCR activity was captured.
Use installed exact alpha on disposable lab VM with fresh VM-local roots. Retain
selected strace syscall arguments/FD annotations and controlled payload bytes/paths,
immediate vs brief redirected-FD hold controls. Repeat bounded 12+6 file cases, plus
existing five-step CALDERA suite. Packet capture restricted to the two lab hosts;
compare independent TCP tuples during exact capture window to raw conn increment
output, including unknown/wrong owners, distinguish sampled bytes/rows from packets.
Existing aggregate diagnostics enabled; no production code instrumentation/repair,
no broad sensor tracing or unrelated traffic/deployment. Preserve current evidence,
restore packaged env after test; stop agent/sensor/pidstat/capture cleanly. Record
actual causal evidence vs remaining inference, both-host sensor coverage limitations.
