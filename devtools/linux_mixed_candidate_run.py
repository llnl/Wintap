#!/usr/bin/env python3
"""Isolated native-VM candidate smoke/soak; never replaces an installed service."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import threading


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--root', required=True)
    p.add_argument('--publish', required=True)
    p.add_argument('--config', required=True)
    p.add_argument('--duration', type=int, default=1200)
    p.add_argument('--batch-count', type=int, help='Fixed-count burst comparison instead of duration cutoff')
    p.add_argument('--trace', action='store_true', help='Bounded diagnostic trace; not an acceptance run')
    p.add_argument('--post-workload-seconds', type=float, default=0,
                   help='Diagnostic context-window wait; not shutdown-drain qualification')
    a = p.parse_args()
    if a.batch_count is not None and a.batch_count < 1:
        p.error('--batch-count must be positive')
    if not 0 <= a.post_workload_seconds <= 30:
        p.error('--post-workload-seconds must be between 0 and 30')
    root = Path(a.root)
    root.mkdir(exist_ok=False)
    cfg = json.loads(Path(a.config).read_text())
    cfg.update(DataRoot=str(root / 'data'), RuntimeRoot=str(root / 'runtime'))
    (root / 'ETLConfig.json').write_text(json.dumps(cfg, indent=2))
    publish = Path(a.publish)
    shutil.copy2(root / 'ETLConfig.json', publish / 'ETLConfig.json')
    env = dict(os.environ, WINTAP_DATA_ROOT=str(root / 'data'),
               WINTAP_RUNTIME_ROOT=str(root / 'runtime'),
               WINTAP_DUCKDB_DIAGNOSTICS='1', WINTAP_LINUX_SENSOR_DIAGNOSTICS='1',
               WINTAP_DISABLE_MCP='1', WINTAP_DISABLE_DUCKDB_UI='1')
    if a.trace:
        env.update(WINTAP_EXPERIMENT_ATTRIBUTION_TRACE_PATH=str(root / 'attribution.jsonl'),
                   WINTAP_EXPERIMENT_TRACE_BUDGET='delivery',
                    WINTAP_EXPERIMENT_TRACE_FILE_PREFIX=str(root / 'workload/run'))
        env['WINTAP_EXPERIMENT_TRACE_CONTROL_PATH'] = str(root / 'trace-control.sock')
        if env.get('WINTAP_EXPERIMENT_TRACE_COMPACT') == '1':
            env['WINTAP_EXPERIMENT_TRACE_BUDGET'] = 'compact'
    source = Path(__file__).resolve().parent / 'linux_mixed_sensor_soak.py'
    manifest = {'duration': a.duration, 'batch_count': a.batch_count,
                'environment': {k: v for k, v in env.items() if k.startswith('WINTAP_')},
                'binary_sha256': hashlib.sha256((publish / 'Lintap.dll').read_bytes()).hexdigest(),
                'workload_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                'tracers': {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (publish / 'tracers').glob('*.o')}}
    (root / 'candidate-manifest.json').write_text(json.dumps(manifest, indent=2))
    with (root / 'console.log').open('w') as output:
        collector = subprocess.Popen([str(publish / 'Lintap')], cwd=publish, env=env, stdout=output, stderr=output)
        (root / 'collector.pid').write_text(str(collector.pid))
        sample_stop = threading.Event()
        def sample_resources():
            with (root / 'resources.jsonl').open('w') as samples:
                while not sample_stop.is_set():
                    try:
                        proc = Path('/proc') / str(collector.pid)
                        status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines() if ':' in line)
                        system = {}
                        for name, location in [('cpu', '/proc/stat'), ('load', '/proc/loadavg'),
                                               ('disk', '/proc/diskstats'), ('cpu_pressure', '/proc/pressure/cpu'),
                                               ('io_pressure', '/proc/pressure/io'), ('memory_pressure', '/proc/pressure/memory')]:
                            try:
                                system[name] = Path(location).read_text()
                            except OSError:
                                system[name] = None
                        samples.write(json.dumps({'monotonic_ns': time.monotonic_ns(),
                            'rss_kb': int(status['VmRSS'].split()[0]), 'threads': int(status['Threads']),
                            'stat': (proc / 'stat').read_text(), 'io': (proc / 'io').read_text(),
                            'system': system}) + '\n')
                        samples.flush()
                    except (OSError, KeyError):
                        break
                    sample_stop.wait(2)
        sampler = threading.Thread(target=sample_resources, daemon=True)
        sampler.start()
        try:
            log = root / 'runtime/Logs/Lintap.log'
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if collector.poll() is not None:
                    raise RuntimeError('collector exited before workload')
                text = log.read_text(errors='replace') if log.exists() else ''
                ready = ('ETL queries and callbacks ready before collector startup' in text or
                         '"Stage":"etl-callbacks-ready"' in
                         ((root / 'attribution.jsonl').read_text(errors='replace')
                          if a.trace and (root / 'attribution.jsonl').exists() else ''))
                if ready and 'SENSOR_CAPABILITIES' in text and '"sensor":"Network"' in text:
                    manifest['workload_gate'] = 'network-capability-and-etl-ready'
                    break
                time.sleep(1)
            else:
                raise RuntimeError('capability startup deadline exceeded')
            workload = subprocess.run([sys.executable, str(source), '--output', str(root / 'workload/run'),
                                       '--duration-seconds', str(a.duration), '--pairs-per-batch', '16',
                                       '--burst-pairs', '128', '--burst-every', '20', '--interval-seconds', '3'] +
                                       (['--batch-count', str(a.batch_count)] if a.batch_count is not None else []),
                                       cwd=source.parent.parent, env=env, capture_output=True, text=True)
            (root / 'workload-console.log').write_text(workload.stdout + workload.stderr)
            manifest['workload_status'] = workload.returncode
            manifest['post_workload_seconds'] = a.post_workload_seconds
            if a.post_workload_seconds:
                time.sleep(a.post_workload_seconds)
        finally:
            stopped = time.monotonic()
            collector.send_signal(signal.SIGTERM)
            try:
                manifest['collector_status'] = collector.wait(timeout=900)
                manifest['forced_stop'] = False
            except subprocess.TimeoutExpired:
                collector.kill()
                manifest['collector_status'] = collector.wait()
                manifest['forced_stop'] = True
            manifest['shutdown_seconds'] = time.monotonic() - stopped
            sample_stop.set()
            sampler.join(timeout=3)
            (root / 'candidate-manifest.json').write_text(json.dumps(manifest, indent=2))
    print(json.dumps({k: v for k, v in manifest.items() if k not in ('environment', 'tracers')}), flush=True)


if __name__ == '__main__':
    main()
