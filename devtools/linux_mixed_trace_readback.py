#!/usr/bin/env python3
"""Aggregate residual-gap stage evidence; trace absence never proves kernel loss."""
import argparse
import collections
import glob
import hashlib
import json
from pathlib import Path
import duckdb


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root')
    args = parser.parse_args()
    root = Path(args.root)
    manifest = json.loads((root / 'workload/run/manifest.json').read_text())
    pairs = []
    for path in (root / 'workload/run').glob('batch-*/expected.json'):
        pairs.extend(json.loads(path.read_text())['pairs'])
    boot = int(next(x.split()[1] for x in Path('/proc/stat').read_text().splitlines() if x.startswith('btime ')))
    host = manifest['host']['hostname'].upper()
    def identity(info):
        ft = (boot + 11644473600) * 10000000 + info['start_ticks'] * 10000000 // info['clock_ticks_per_second']
        raw = hashlib.md5(f"Process_ID`llnl`{ft}`{host}`{info['pid']}`".encode()).hexdigest().upper()
        return hashlib.md5(f'N`Process`{raw}`'.encode()).hexdigest().upper()
    owners = {(p['child']['identity']['pid'], identity(p['child']['identity'])) for p in pairs}
    paths = {(p['child']['identity']['pid'], identity(p['child']['identity']), f['path'])
             for p in pairs for f in p['child']['files']}
    conn = duckdb.connect()
    file_rows = conn.execute('SELECT PID,PidHash,File_Path FROM read_parquet(?,union_by_name=true)',
        [glob.glob(str(root / 'data/raw_sensor/raw_process_file/**/*.parquet'), recursive=True)]).fetchall()
    missing_paths = paths - set(file_rows)
    tcp_rows = conn.execute("SELECT PID,PidHash FROM read_parquet(?,union_by_name=true) WHERE lower(Protocol)='tcp'",
        [glob.glob(str(root / 'data/raw_sensor/raw_process_conn_incr/**/*.parquet'), recursive=True)]).fetchall()
    missing_tcp = owners - set(tcp_rows)
    path_stages = collections.defaultdict(set)
    tcp_stages = collections.defaultdict(set)
    counts = collections.Counter()
    summary = None
    first = last = None
    with (root / 'attribution.jsonl').open() as trace:
        for line in trace:
            receipt = json.loads(line)
            if receipt.get('Kind') == 'summary':
                summary = receipt
                continue
            stage = receipt.get('Stage', '?')
            counts[stage] += 1
            ticks = receipt.get('MonotonicTicks')
            if ticks is not None:
                first = ticks if first is None else min(first, ticks)
                last = ticks if last is None else max(last, ticks)
            owner = (receipt.get('Pid'), receipt.get('PidHash'))
            path = receipt.get('Path')
            if path:
                for key in [(owner[0], owner[1], path)]:
                    if key in missing_paths:
                        path_stages[key].add(stage)
            if owner in missing_tcp and receipt.get('Stream') == 'TcpConnection':
                tcp_stages[owner].add(stage)
    def signatures(missing, evidence):
        return dict(collections.Counter('|'.join(sorted(evidence.get(key, set()))) or 'no-qualified-receipt'
                                        for key in missing))
    resources = [json.loads(x) for x in (root / 'resources.jsonl').read_text().splitlines()]
    resource_windows = []
    if resources:
        t0 = resources[0]['monotonic_ns']
        for start in range(0, 360, 60):
            window = [x for x in resources if start <= (x['monotonic_ns'] - t0)/1e9 < start+60]
            if window:
                resource_windows.append({'from_s': start, 'samples': len(window),
                    'rss_min_kb': min(x['rss_kb'] for x in window), 'rss_max_kb': max(x['rss_kb'] for x in window),
                    'threads_max': max(x['threads'] for x in window)})
    result = {'pairs': len(pairs), 'missing_owner_paths': len(missing_paths),
        'missing_tcp_owners': len(missing_tcp), 'trace_summary': summary, 'stage_counts': dict(counts),
        'missing_file_stage_signatures': signatures(missing_paths, path_stages),
        'missing_tcp_stage_signatures': signatures(missing_tcp, tcp_stages),
        'trace_span_s': (last-first)/summary['StopwatchFrequency'] if summary and first is not None else None,
        'resource_windows': resource_windows,
        'limitations': ['Trace stages start after some producer enrichment; no kernel fate proof.',
            'Trace refusals/budget exhaustion invalidate inference from absent receipts.',
            'Qualified stage presence is owner/path evidence, not a unique-event conservation proof.',
            'Run on the capture VM before reboot; current boot epoch is used.']}
    (root / 'independent-trace-readback.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
