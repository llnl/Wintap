#!/usr/bin/env python3
"""Versioned Linux mixed-sensor attribution workload and independent oracle.

This tool generates a deterministic rate pattern and records identity/lifetime,
file payload, and acknowledged loopback TCP expectations. It does not start or
stop Wintap; launch the collector separately with isolated roots and normal ETL.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
import socket
import sys

VERSION = "linux-mixed-sensor-soak-v2"


def proc_start_ticks(pid: int) -> int:
    stat = Path(f"/proc/{pid}/stat").read_text()
    fields = stat[stat.rfind(")") + 1 :].split()
    return int(fields[19])


def process_identity(pid: int) -> dict:
    start = proc_start_ticks(pid)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = None
    return {"pid": pid, "start_ticks": start, "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
            "exe": exe, "observed_monotonic_ns": time.monotonic_ns()}


def tcp_exchange(payload: bytes) -> dict:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received: list[bytes] = []
    errors: list[str] = []

    def accept_once() -> None:
        try:
            conn, _ = listener.accept()
            with conn:
                chunks = []
                while chunk := conn.recv(4096):
                    chunks.append(chunk)
                received.extend(chunks)
                conn.sendall(hashlib.sha256(b"".join(chunks)).hexdigest().encode("ascii"))
        except Exception as exc:  # retained in manifest; never hidden by wait()
            errors.append(type(exc).__name__ + ": " + str(exc))

    import threading
    worker = threading.Thread(target=accept_once)
    worker.start()
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", port))
    client.sendall(payload)
    client.shutdown(socket.SHUT_WR)
    ack = client.recv(128).decode("ascii")
    client.close()
    worker.join(timeout=10)
    listener.close()
    if worker.is_alive():
        errors.append("accept worker timeout")
    digest = hashlib.sha256(payload).hexdigest()
    if ack != digest or b"".join(received) != payload or errors:
        raise RuntimeError(f"TCP acknowledgement/content mismatch: errors={errors}")
    return {"port": port, "payload_bytes": len(payload), "payload_sha256": digest,
            "ack_sha256": ack, "listener_pid": os.getpid(), "client_pid": os.getpid(),
            "client_identity": process_identity(os.getpid()), "ack_monotonic_ns": time.monotonic_ns()}


def child(root: Path, cohort: str, index: int, hold_s: float, tcp: bool,
          parent_identity: dict, parent_waits: bool) -> None:
    label = f"lmix_{cohort}"[:15]
    ctypes.CDLL(None).prctl(15, label.encode(), 0, 0, 0)
    pid = os.getpid()
    identity = process_identity(pid)
    created = time.monotonic_ns()
    payload_dir = root / f"child-{pid}"
    payload_dir.mkdir()
    content = hashlib.sha256(f"{cohort}:{index}:{identity['start_ticks']}".encode()).digest()
    file_records = []
    for operation in range(4):
        path = payload_dir / f"payload-{operation}.bin"
        path.write_bytes(content * 128)
        actual = path.read_bytes()
        file_records.append({"path": str(path), "bytes": len(actual), "sha256": hashlib.sha256(actual).hexdigest()})
        path.unlink()
    exec_result = subprocess.run(["/bin/true"], check=False, close_fds=True)
    network = tcp_exchange(content * 128) if tcp else None
    time.sleep(hold_s)
    before_exit = time.monotonic_ns()
    record = {"identity": identity, "parent_at_fork": parent_identity,
              "parent_at_exit": process_identity(os.getppid()), "parent_waits": parent_waits, "cohort": cohort,
              "child_index": index, "created_monotonic_ns": created, "before_exit_monotonic_ns": before_exit,
              "hold_seconds": hold_s, "files": file_records,
              "exec": {"argv": ["/bin/true"], "returncode": exec_result.returncode,
                       "ack_monotonic_ns": time.monotonic_ns()}, "tcp": network}
    (root / f"child-{pid}.json").write_text(json.dumps(record, sort_keys=True))
    os._exit(0)


def run_batch(root: Path, pairs: int, batch_index: int, pair_offset: int, tcp: bool) -> dict:
    run_dir = root / f"batch-{batch_index:05d}"
    run_dir.mkdir()
    requested = time.monotonic_ns()
    workers = []
    for index in range(pairs):
        pair_dir = run_dir / f"pair-{index:04d}"
        pair_dir.mkdir()
        pair_id = pair_offset + index
        parent_waits = pair_id % 4 != 3
        cohort = "long" if pair_id % 10 == 0 else "fast"
        read_fd, write_fd = os.pipe()
        parent_pid = os.fork()
        if parent_pid == 0:
            os.close(read_fd)
            parent_identity = process_identity(os.getpid())
            child_pid = os.fork()
            if child_pid == 0:
                try:
                    os.close(write_fd)
                    if not parent_waits:
                        time.sleep(0.03)
                    child(pair_dir, cohort, pair_id, 0.04 if cohort == "fast" else 0.4,
                          tcp, parent_identity, parent_waits)
                except BaseException:
                    os._exit(1)
            try:
                os.write(write_fd, str(child_pid).encode("ascii"))
                os.close(write_fd)
                (pair_dir / "parent.json").write_text(json.dumps({"identity": parent_identity,
                    "waits_for_child": parent_waits, "fork_monotonic_ns": time.monotonic_ns()}, sort_keys=True))
                if parent_waits:
                    _, status = os.waitpid(child_pid, 0)
                    (pair_dir / "parent-wait.json").write_text(json.dumps({"wait_status": status}))
                    if status != 0:
                        os._exit(1)
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(write_fd)
        child_pid_bytes = os.read(read_fd, 32)
        os.close(read_fd)
        if not child_pid_bytes:
            raise RuntimeError(f"pair parent failed before reporting child pid: {parent_pid}")
        workers.append((index, pair_dir, parent_pid, int(child_pid_bytes.decode("ascii")), parent_waits))
    statuses = []
    expected = []
    for index, pair_dir, parent_pid, child_pid, parent_waits in workers:
        _, parent_status = os.waitpid(parent_pid, 0)
        try:
            _, child_status = os.waitpid(child_pid, 0)
        except ChildProcessError:
            child_status = json.loads((pair_dir / "parent-wait.json").read_text())["wait_status"]
        parent_path, child_path = pair_dir / "parent.json", pair_dir / f"child-{child_pid}.json"
        if parent_status != 0 or child_status != 0 or not parent_path.exists() or not child_path.exists():
            raise RuntimeError(f"pair failure: parent_status={parent_status}, child_status={child_status}, parent={parent_pid}, child={child_pid}")
        expected.append({"parent": json.loads(parent_path.read_text()), "child": json.loads(child_path.read_text()),
                         "parent_wait_status": parent_status, "child_wait_status": child_status,
                         "parent_waits": parent_waits})
        statuses.extend([parent_status, child_status])
    # Reap any exits-first child adopted by this subreaper before accepting the
    # batch as complete. Per-child workload acknowledgments remain authoritative.
    while True:
        try:
            pid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            break
        statuses.append(status)
        if status != 0:
            raise RuntimeError(f"adopted workload child failed: pid={pid},status={status}")
    waits = sum(item["parent_waits"] for item in expected)
    record = {"batch": batch_index, "requested_pairs": pairs, "expected_pairs": len(expected),
              "parent_wait_pairs": waits, "parent_exits_first_pairs": len(expected) - waits,
              "start_monotonic_ns": requested, "end_monotonic_ns": time.monotonic_ns(),
              "wait_status_nonzero": sum(status != 0 for status in statuses),
              "pairs": expected}
    (run_dir / "expected.json").write_text(json.dumps(record, indent=2, sort_keys=True))
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--duration-seconds", type=int, default=1200)
    parser.add_argument("--batch-count", type=int,
                        help="Fixed-count comparison; replaces duration cutoff without changing batch pattern")
    parser.add_argument("--interval-seconds", type=float, default=3)
    parser.add_argument("--pairs-per-batch", type=int, default=16)
    parser.add_argument("--burst-every", type=int, default=20)
    parser.add_argument("--burst-pairs", type=int, default=128)
    parser.add_argument("--tcp", action=argparse.BooleanOptionalAction, default=True,
                        help="include acknowledged loopback TCP exchanges (default: enabled)")
    args = parser.parse_args()
    if args.batch_count is not None and args.batch_count < 1:
        parser.error("batch count must be positive")
    if not sys.platform.startswith("linux"):
        parser.error("the workload requires Linux fork and /proc semantics")
    if args.duration_seconds < 1 or args.interval_seconds < 0 or args.pairs_per_batch < 1 or args.burst_every < 1:
        parser.error("duration/pairs/burst cadence must be positive and interval nonnegative")
    if args.output.exists():
        parser.error("refusing to overwrite workload evidence")
    args.output.mkdir(parents=True)
    # Reap both parent-waits and parent-exits-first descendants while retaining
    # kernel-observed parent exit order. Ordinary child wait alone would leave
    # orphaned children unacknowledged.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        parser.error("failed to enable child subreaper for complete workload acknowledgments")
    git_revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    status = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], text=True)
    diff_hash = hashlib.sha256()
    diff_hash.update(status.encode())
    for line in status.splitlines():
        path = line[3:]
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        candidate = Path(path)
        if candidate.is_file():
            diff_hash.update(path.encode())
            diff_hash.update(candidate.read_bytes())
    workload_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    run_id = str(uuid.uuid4())
    host = {"hostname": os.uname().nodename, "kernel": os.uname().release, "architecture": os.uname().machine,
             "pid": os.getpid(), "start": process_identity(os.getpid()), "python": sys.version}
    host['boot'] = {
        'id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'epoch_seconds': int(next(x.split()[1] for x in Path('/proc/stat').read_text().splitlines()
                                  if x.startswith('btime '))),
        'clock_ticks_per_second': os.sysconf('SC_CLK_TCK'),
        'sample_utc_ns': time.time_ns(), 'sample_monotonic_ns': time.monotonic_ns()}
    manifest = {"version": VERSION, "run_id": run_id, "host": host,
                "source": {"git_revision": git_revision, "dirty_status": status,
                           "dirty_tree_content_sha256": diff_hash.hexdigest(),
                           "workload_sha256": workload_hash},
                "requested": {"duration_seconds": args.duration_seconds, "batch_count": args.batch_count,
                               "interval_seconds": args.interval_seconds,
                              "pairs_per_batch": args.pairs_per_batch, "burst_every": args.burst_every,
                              "burst_pairs": args.burst_pairs, "tcp_acknowledged": args.tcp},
                "start_utc_ns": time.time_ns(), "start_monotonic_ns": time.monotonic_ns(),
                "actual_pairs": 0, "batches": []}
    manifest_path = args.output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
    deadline = time.monotonic() + args.duration_seconds
    batch_index = 0
    try:
        while (batch_index < args.batch_count if args.batch_count is not None else time.monotonic() < deadline):
            count = args.burst_pairs if (batch_index + 1) % args.burst_every == 0 else args.pairs_per_batch
            trace_control = os.environ.get('WINTAP_EXPERIMENT_TRACE_CONTROL_PATH')
            if trace_control and batch_index in (19, 23):
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as control:
                    control.sendto(bytes([1 if batch_index == 19 else 0]), trace_control)
            diagnostic_path = os.environ.get('WINTAP_EXPERIMENT_RESOLVER_BURST_PATH')
            if diagnostic_path and batch_index == 19:
                Path(diagnostic_path + '.armed').touch()
            if diagnostic_path and batch_index == 23:
                Path(diagnostic_path + '.armed').unlink(missing_ok=True)
            batch = run_batch(args.output, count, batch_index, manifest["actual_pairs"], args.tcp)
            batch["rate_pairs_per_second"] = count / max((batch["end_monotonic_ns"] - batch["start_monotonic_ns"]) / 1e9, 1e-9)
            manifest["batches"].append({k: v for k, v in batch.items() if k != "pairs"})
            manifest["actual_pairs"] += batch["expected_pairs"]
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
            batch_index += 1
            time.sleep(args.interval_seconds)
    except BaseException as exc:
        manifest["workload_error"] = type(exc).__name__ + ": " + str(exc)
        raise
    finally:
        manifest["end_utc_ns"] = time.time_ns()
        manifest["end_monotonic_ns"] = time.monotonic_ns()
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print(json.dumps({"run_id": run_id, "batches": len(manifest["batches"]),
                      "actual_pairs": manifest["actual_pairs"], "output": str(args.output)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
