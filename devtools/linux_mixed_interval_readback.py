#!/usr/bin/env python3
"""Retained-capture burst tails and supported payload-operation reconciliation."""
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
    captured_boot = manifest['host'].get('boot')
    if not captured_boot or 'epoch_seconds' not in captured_boot or 'clock_ticks_per_second' not in captured_boot:
        raise ValueError('Captured boot epoch/tick rate required; legacy captures need explicit evidence migration')
    boot = captured_boot['epoch_seconds']
    host = manifest['host']['hostname'].upper()
    def identity(info):
        if info['clock_ticks_per_second'] != captured_boot['clock_ticks_per_second']:
            raise ValueError('Oracle tick rate differs from captured boot metadata')
        ft = (boot + 11644473600) * 10000000 + info['start_ticks'] * 10000000 // info['clock_ticks_per_second']
        h = hashlib.md5(f"Process_ID`llnl`{ft}`{host}`{info['pid']}`".encode()).hexdigest().upper()
        return hashlib.md5(f'N`Process`{h}`'.encode()).hexdigest().upper()
    expected = {}
    owner_batch = {}
    for path in (root / 'workload/run').glob('batch-*/expected.json'):
        batch = int(path.parent.name.split('-')[1])
        for pair in json.loads(path.read_text())['pairs']:
            owner = (pair['child']['identity']['pid'], identity(pair['child']['identity']))
            owner_batch[owner] = batch
            for f in pair['child']['files']:
                expected[(*owner, f['path'])] = f['bytes']
    conn = duckdb.connect()
    rows = conn.execute('SELECT PID,PidHash,File_Path,ActivityType,EventCount,BytesRequested FROM read_parquet(?,union_by_name=true)',
        [glob.glob(str(root / 'data/raw_sensor/raw_process_file/**/*.parquet'), recursive=True)]).fetchall()
    totals = collections.defaultdict(lambda: collections.Counter())
    for pid, h, path, activity, count, size in rows:
        key = (pid, h, path)
        if key in expected:
            totals[(key, activity)]['events'] += count or 0
            totals[(key, activity)]['bytes'] += size or 0
            totals[(key, activity)]['rows'] += 1
    operations = {}
    for activity in ('Open', 'Write', 'Read', 'Close', 'Delete'):
        missing = [key for key in expected if not totals[(key, activity)]['rows']]
        operations[activity] = {'expected_paths': len(expected), 'present_paths': len(expected)-len(missing),
            'missing_by_batch': dict(collections.Counter(owner_batch[key[:2]] for key in missing)),
            'event_count': sum(totals[(key, activity)]['events'] for key in expected),
            'requested_bytes': sum(totals[(key, activity)]['bytes'] for key in expected)}
        if activity in ('Read', 'Write'):
            operations[activity]['payload_bytes'] = sum(expected.values())
            operations[activity]['paths_with_requested_byte_mismatch'] = sum(
                totals[(key, activity)]['bytes'] != size for key, size in expected.items())
    process = conn.execute('SELECT PID,PidHash,ActivityType,ObservationTimeFileTimeUtc,ReceiveTime FROM read_parquet(?,union_by_name=true)',
        [glob.glob(str(root / 'data/raw_sensor/raw_process/**/*.parquet'), recursive=True)]).fetchall()
    delays = collections.defaultdict(list)
    for pid, h, activity, occurrence, receipt in process:
        batch = owner_batch.get((pid, h))
        if batch is not None and activity in ('Start', 'Stop') and occurrence and receipt >= occurrence:
            delays[(batch, activity)].append((receipt-occurrence)/10000000)
    top = sorted([{'batch': batch, 'activity': activity, 'n': len(values), 'max_s': max(values),
                   'over_5s': sum(x > 5 for x in values)} for (batch, activity), values in delays.items()],
                 key=lambda x: x['max_s'], reverse=True)[:12]
    result = {'pairs': len(owner_batch), 'payload_paths': len(expected), 'operations': operations,
        'largest_expected_tail_batches': top, 'limitations': [
            'Requested-at-entry bytes are not successful-transfer byte conservation.',
            'Read may include EOF or additional requests; event-count equality is not assumed.',
            'Missing activity is not classified as kernel, managed or projection loss.',
            'Birth conversion uses captured boot epoch and validated oracle tick rate.']}
    (root / 'independent-interval-readback.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
