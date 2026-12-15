#!/usr/bin/env python3
"""Independent PID/birth/lineage Parquet readback for the v2 mixed workload."""
import argparse
import collections
import glob
import hashlib
import json
import os
from pathlib import Path
import duckdb


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root')
    args = parser.parse_args()
    root = Path(args.root)
    workload = root / 'workload/run'
    manifest = json.loads((workload / 'manifest.json').read_text())
    pairs = []
    for path in workload.glob('batch-*/expected.json'):
        pairs.extend(json.loads(path.read_text())['pairs'])
    host = manifest['host']['hostname'].upper()
    captured_boot = manifest['host'].get('boot')
    if not captured_boot or 'epoch_seconds' not in captured_boot or 'clock_ticks_per_second' not in captured_boot:
        raise ValueError('Captured boot epoch/tick rate required; legacy captures need explicit evidence migration')
    boot = captured_boot['epoch_seconds']

    def identity(info):
        if info['clock_ticks_per_second'] != captured_boot['clock_ticks_per_second']:
            raise ValueError('Oracle tick rate differs from captured boot metadata')
        ft = (boot + 11644473600) * 10000000 + info['start_ticks'] * 10000000 // info['clock_ticks_per_second']
        raw = hashlib.md5(f"Process_ID`llnl`{ft}`{host}`{info['pid']}`".encode()).hexdigest().upper()
        return hashlib.md5(f'N`Process`{raw}`'.encode()).hexdigest().upper()

    connection = duckdb.connect()
    files = glob.glob(str(root / 'data/raw_sensor/raw_process/**/*.parquet'), recursive=True)
    rows = connection.execute('SELECT PID,PidHash,ParentPid,ParentPidHash,ActivityType,ObservationTimeFileTimeUtc,ReceiveTime FROM read_parquet(?,union_by_name=true)', [files]).fetchall()
    by_pid = collections.defaultdict(list)
    for row in rows:
        by_pid[row[0]].append(row)
    stats = collections.defaultdict(collections.Counter)
    delays = {'Start': [], 'Stop': []}
    for pair in pairs:
        parent, child = pair['parent']['identity'], pair['child']['identity']
        ph, ch = identity(parent), identity(child)
        prs = [x for x in by_pid[parent['pid']] if x[1] == ph and x[4] in ('Start', 'Refresh')]
        starts = [x for x in by_pid[child['pid']] if x[1] == ch and x[4] == 'Start']
        stops = [x for x in by_pid[child['pid']] if x[1] == ch and x[4] == 'Stop']
        stat = stats['wait' if pair['parent_waits'] else 'exit_first']
        lineage = any(x[2] == parent['pid'] and x[3] == ph for x in starts)
        for key, value in {'pairs': 1, 'parent': bool(prs), 'start': bool(starts), 'stop': bool(stops),
                           'parent_pid': any(x[2] == parent['pid'] for x in starts),
                           'parent_hash': lineage, 'full': bool(prs and starts and stops and lineage)}.items():
            stat[key] += value
        for activity, matches in [('Start', starts), ('Stop', stops)]:
            delays[activity].extend((x[6] - x[5]) / 10000 for x in matches if x[5] and x[6] and x[6] >= x[5])
    result = {'oracle_pairs': len(pairs), 'manifest_pairs': manifest['actual_pairs'],
              'workload_error': manifest.get('workload_error'), 'process': dict(stats), 'latency_ms': {}}
    for activity, values in delays.items():
        values.sort()
        result['latency_ms'][activity] = {'n': len(values), **({
            'p50': values[int(.5 * (len(values)-1))], 'p95': values[int(.95 * (len(values)-1))],
            'p99': values[int(.99 * (len(values)-1))],
            'max': values[-1]} if values else {})}
    expected = {(p['child']['identity']['pid'], identity(p['child']['identity'])) for p in pairs}
    ports = {p['child']['tcp']['port'] for p in pairs}
    files = glob.glob(str(root / 'data/raw_sensor/raw_process_conn_incr/**/*.parquet'), recursive=True)
    if files:
        tcp = connection.execute("SELECT PID,PidHash,LocalPort,RemotePort FROM read_parquet(?,union_by_name=true) WHERE lower(Protocol)='tcp'", [files]).fetchall()
        controlled = [x for x in tcp if (x[0], x[1]) in expected]
        seen_ports = {x[2] for x in tcp} | {x[3] for x in tcp}
        result['tcp_presence_only'] = {'rows': len(tcp), 'controlled_rows': len(controlled),
            'owners': len({(x[0], x[1]) for x in controlled}), 'expected_owners': len(expected),
            'unfiltered_ports': len(ports & seen_ports), 'expected_unique_ports': len(ports)}
    files = glob.glob(str(root / 'data/raw_sensor/raw_process_file/**/*.parquet'), recursive=True)
    if files:
        rows = connection.execute('SELECT PID,PidHash,File_Path,ActivityType,BytesRequested,EventCount FROM read_parquet(?,union_by_name=true)', [files]).fetchall()
        controlled = [x for x in rows if (x[0], x[1]) in expected]
        seen_paths = {(x[0], x[1], x[2]) for x in controlled}
        expected_paths = {(p['child']['identity']['pid'], identity(p['child']['identity']), f['path'])
                          for p in pairs for f in p['child']['files']}
        result['file_presence_only'] = {'rows': len(rows), 'controlled_rows': len(controlled),
            'owners': len({(x[0], x[1]) for x in controlled}), 'expected_owners': len(expected),
            'exact_owner_paths': len(seen_paths & expected_paths), 'expected_owner_paths': len(expected_paths),
            'activities': dict(collections.Counter(x[3] for x in controlled))}
    result['limitations'] = [
        'Birth conversion uses captured boot epoch and validated oracle tick rate.',
        'Lifecycle checks establish presence, not exactly-once or all fork/exec/Stop lineage.',
        'File/TCP presence does not establish operation, connection or byte conservation.']
    (root / 'independent-process-readback.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
