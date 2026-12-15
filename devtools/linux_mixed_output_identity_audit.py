#!/usr/bin/env python3
"""Private identity-independent raw-output audit. Never modifies original telemetry."""
import argparse
import collections
import json
import hashlib
import datetime
from pathlib import Path
from linux_mixed_trace_readback import expected_operations, file_gaps, parquet_rows


def filetime(value):
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    return int(value * 10000 + 116444736000000000) if value < 100000000000000 else int(value)


def compatible(row, gap, network=False):
    first = filetime(row.get('FirstSeenMs' if network else 'FirstSeen'))
    last = filetime(row.get('LastSeenMs' if network else 'LastSeen'))
    if first is None or last is None or last < first:
        return None
    return first <= gap['end'] and last >= gap['start']


def unknown_hash(host):
    raw = hashlib.md5(f'Process_ID`llnl`0`{host.upper()}`-1`'.encode()).hexdigest().upper()
    return hashlib.md5(f'N`Process`{raw}`'.encode()).hexdigest().upper()


def classify(gap, rows, network=False, sentinel=None):
    if not rows:
        return 'no-matching-output'
    qualified = [r for r in rows if compatible(r, gap, network) is True]
    if not qualified:
        return 'clock-unknown' if any(compatible(r, gap, network) is None for r in rows) else 'time-mismatch'
    if network and len({r.get('ConnId') for r in qualified}) != 1:
        return 'ambiguous-connection'
    states = set()
    for row in qualified:
        owner = row.get('PidHash')
        if owner in (None, '', 'unknown', 'UNKNOWN', 'fixmepid') or (sentinel is not None and owner == sentinel):
            states.add('explicit-unknown-owner')
        elif row.get('PID') == gap['pid'] and owner == gap['hash']:
            states.add('correct-identity-output')
        else:
            states.add('different-real-owner' if row.get('PID') == gap['pid'] else 'pid-mismatch')
    return next(iter(states)) if len(states) == 1 else 'ambiguous-owner-output'


def audit(root, publish=None):
    manifest = json.loads((root/'workload/run/manifest.json').read_text())
    candidate = json.loads((root/'candidate-manifest.json').read_text())
    pairs = [p for f in sorted((root/'workload/run').glob('batch-*/expected.json'))
             for p in json.loads(f.read_text())['pairs']]
    if len(pairs) != manifest['actual_pairs']:
        raise ValueError('Manifest/expected pair mismatch')
    if candidate['workload_sha256'] != manifest['source']['workload_sha256']:
        raise ValueError('Workload hash mismatch')
    artifact_verified = None
    if publish is not None:
        artifact_verified = hashlib.sha256((publish/'Lintap.dll').read_bytes()).hexdigest() == candidate['binary_sha256']
        if not artifact_verified:
            raise ValueError('Retained binary hash mismatch')
    expected, lifetimes = expected_operations(manifest, pairs)
    sentinel = unknown_hash(manifest['host']['hostname'])
    files = parquet_rows(root, 'raw_process_file')
    tcp = parquet_rows(root, 'raw_process_conn_incr')
    process = parquet_rows(root, 'raw_process')
    gaps = [g for g in file_gaps(expected, files) if g['activity'] in ('Write', 'Delete')]
    for gap in expected:
        if gap['stream'] == 'TcpConnection' and not any(r.get('PID') == gap['pid'] and
                r.get('PidHash') == gap['hash'] and str(r.get('Protocol')).lower() == 'tcp' and
                gap['port'] in (r.get('SourcePort'), r.get('DestinationPort')) for r in tcp):
            gaps.append(gap)
    results = []
    import duckdb
    databases = list((root/'runtime/event_store').glob('*.duckdb'))
    db = duckdb.connect(str(databases[0]), read_only=True) if len(databases) == 1 else None
    try:
        for number, gap in enumerate(gaps, 1):
            network = gap['stream'] == 'TcpConnection'
            if network:
                # Recorded workload is local client/listener in one child; ephemeral client port absent.
                matches = [r for r in tcp if str(r.get('Protocol')).lower() == 'tcp' and
                           gap['port'] in (r.get('SourcePort'), r.get('DestinationPort')) and
                           r.get('SourceIpAddressString') in ('127.0.0.1', '::1') and
                           r.get('DestinationIpAddressString') in ('127.0.0.1', '::1')]
            else:
                matches = [r for r in files if r.get('File_Path') == gap['path'] and r.get('ActivityType') == gap['activity']]
            lifecycle = [r for r in process if r.get('PID') == gap['pid'] and r.get('PidHash') == gap['hash']]
            durable = []
            observed_durable = []
            parent_rows = []
            if db:
                query = db.execute('SELECT * FROM process WHERE pid_hash=?', [gap['hash']])
                names = [d[0] for d in query.description]
                durable = [dict(zip(names, values)) for values in query.fetchall()]
                for owner in {r.get('PidHash') for r in matches if r.get('PidHash')}:
                    query = db.execute('SELECT * FROM process WHERE pid_hash=?', [owner])
                    observed_durable.extend(dict(zip(names, values)) for values in query.fetchall())
                for parent in {r.get('parent_pid_hash') for r in durable if r.get('parent_pid_hash')}:
                    query = db.execute('SELECT * FROM process WHERE pid_hash=?', [parent])
                    parent_rows.extend(dict(zip(names, values)) for values in query.fetchall())
            classification = classify(gap, matches, network, sentinel)
            if network and matches:
                # tcp.epl projects receiveTime; it cannot test kernel-event lifetime overlap.
                classification = 'ambiguous-connection-with-unknown-output' if all(
                    r.get('PidHash') == sentinel for r in matches) else 'ambiguous-connection'
            results.append(dict(label=f'G{number:02d}', expected=gap, classification=classification,
                                candidate_rows=matches, compatible_rows=sum(compatible(r,gap,network) is True for r in matches),
                                time_basis='managed-receive-time' if network else 'producer-event-time',
                                oracle_absent=True,
                                birth_matches_durable=bool(durable) and all(r['create_time'] ==
                                    datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=gap['start']//10)
                                    for r in durable),
                                compatible_expected_lifetimes=sum(l['pid'] == gap['pid'] and
                                    any(compatible(r,l,network) is True for r in matches) for l in lifetimes),
                                parent_rows=parent_rows,
                                observed_owner_durable=observed_durable,
                                lifecycle=lifecycle, durable=durable))
    finally:
        if db:
            db.close()
    result = dict(pairs=len(pairs), binary_sha256=candidate['binary_sha256'],
                  workload_sha256=candidate['workload_sha256'], gaps=results,
                  prerequisites=dict(captured_boot_id_present=bool(manifest['host']['boot'].get('id')),
                                     captured_clock_mapping=True, expected_pair_count_matches=True,
                                     workload_hash_matches=True, retained_binary_hash_matches=artifact_verified),
                  classifications=dict(collections.Counter(g['classification'] for g in results)),
                  limitations=['Final durable state is not earlier identity availability.',
                               'TCP recorded listener port and loopback endpoints lack ephemeral client port.',
                               'TCP first/last fields project managed receiveTime, not eventTime.',
                               'Interval overlap is compatibility, not unique-event correspondence.',
                               'Absent raw output does not locate kernel/managed/projection loss.'])
    (root/'identity-independent-output-audit.json').write_text(json.dumps(result, indent=2, default=str))
    print(json.dumps({k:v for k,v in result.items() if k!='gaps'}))
    for g in results:
        print(json.dumps(dict(label=g['label'], activity=g['expected']['activity'], stream=g['expected']['stream'],
                             classification=g['classification'], candidates=len(g['candidate_rows']),
                             compatible=g['compatible_rows'], lifecycle_activities=dict(collections.Counter(r['ActivityType'] for r in g['lifecycle'])),
                             durable_rows=len(g['durable']), durable_closed=all(r.get('exit_time') is not None for r in g['durable']))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--publish', type=Path)
    args = parser.parse_args()
    audit(args.root, args.publish)
