#!/usr/bin/env python3
"""Operation-aware private evidence. Absence is never a kernel-loss proof."""
import argparse
import collections
import glob
import hashlib
import json
from pathlib import Path

ACTIVITIES = ('Open', 'Write', 'Read', 'Close', 'Delete')


def expected_operations(manifest, pairs):
    boot = manifest['host'].get('boot')
    required = ('epoch_seconds', 'clock_ticks_per_second', 'sample_utc_ns', 'sample_monotonic_ns')
    if not boot or any(k not in boot for k in required) or boot['clock_ticks_per_second'] <= 0:
        raise ValueError('Captured boot epoch, tick rate and clock mapping required; no live-boot fallback')
    host = manifest['host']['hostname'].upper()
    def mapped(ns):
        return (ns - boot['sample_monotonic_ns'] + boot['sample_utc_ns']) // 100 + 116444736000000000
    result = []
    lifetimes = []
    for pair in pairs:
        child = pair['child']
        info = child['identity']
        if info['clock_ticks_per_second'] != boot['clock_ticks_per_second']:
            raise ValueError('Oracle tick rate differs from captured boot metadata')
        birth = (boot['epoch_seconds'] + 11644473600) * 10000000 + info['start_ticks'] * 10000000 // info['clock_ticks_per_second']
        raw = hashlib.md5(f"Process_ID`llnl`{birth}`{host}`{info['pid']}`".encode()).hexdigest().upper()
        owner_hash = hashlib.md5(f'N`Process`{raw}`'.encode()).hexdigest().upper()
        # One captured clock tick of rounding allowance; not a hash/lifetime override.
        life = dict(pid=info['pid'], hash=owner_hash, start=birth,
                    end=mapped(child['before_exit_monotonic_ns']) + 10000000 // boot['clock_ticks_per_second'])
        lifetimes.append(life)
        for file in child['files']:
            for activity in ACTIVITIES:
                result.append(dict(life, stream='File', path=file['path'], activity=activity))
        if child.get('tcp'):
            result.append(dict(life, stream='TcpConnection', path=None, activity=None,
                               port=child['tcp']['port']))
    return result, lifetimes


def file_gaps(expected, rows):
    present = {(r['PID'], r['PidHash'], r['File_Path'], r['ActivityType']) for r in rows}
    return [g for g in expected if g['stream'] == 'File' and
            (g['pid'], g['hash'], g['path'], g['activity']) not in present]


def trace_health(rows):
    summaries = [r for r in rows if r.get('Kind') == 'summary']
    issues = []
    if len(summaries) != 1:
        issues.append('missing-or-multiple-summary')
    summary = summaries[-1] if summaries else None
    if summary:
        counts = summary.get('Counts', {})
        receipts = [r for r in rows if r.get('Kind') != 'summary']
        if len(receipts) != counts.get('Written'):
            issues.append('parsed-count-differs-from-written')
        sequences = [r.get('Sequence') for r in receipts]
        if any(not isinstance(s, int) for s in sequences) or len(set(sequences)) != len(sequences):
            issues.append('missing-or-duplicate-sequence')
        elif sequences != sorted(sequences):
            issues.append('out-of-order-sequence')
        elif counts.get('Refused') == 0 and counts.get('ByteRefused') == 0 and sequences != list(range(1, len(receipts) + 1)):
            # Under the shared admission gate, successful records advance sequence once;
            # queue/byte refusal can leave holes, but is already incomplete evidence.
            issues.append('unexplained-sequence-gap')
        for field in ('Refused', 'ByteRefused', 'Errors', 'DiscardedOnError', 'Truncated'):
            if field not in counts or counts[field] != 0:
                issues.append(field + '-nonzero-or-unknown')
        if not counts.get('Closed') or counts.get('Accepted') != counts.get('Written'):
            issues.append('unclosed-or-unwritten')
        if summary.get('BurstScoped') and not any(r.get('Stage') == 'trace-window-armed' for r in rows):
            issues.append('arm-unobserved')
        if summary.get('BurstScoped') and not any(r.get('Stage') == 'trace-window-disarmed' for r in rows):
            issues.append('disarm-unobserved')
    return dict(complete=not issues, issues=issues, summary=summary)


def event_time(row):
    # Raw messages are FileTime; projected aggregates may use epoch milliseconds.
    value = row.get('EventTime') or row.get('FirstSeenEventTime')
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    return int(value * 10000 + 116444736000000000) if value < 100000000000000 else int(value)


def stream_name(value):
    return {'PROCESS_FILE': 'File', 'PROCESS_CONN_INCR': 'TcpConnection'}.get(value, value)


def correlate(gap, rows, lifetimes, health):
    def candidate(row):
        if row.get('Pid') != gap['pid'] or stream_name(row.get('Stream')) != gap['stream']:
            return False
        if gap['stream'] == 'File':
            if row.get('Path') != gap['path'] or row.get('Activity') != gap['activity']:
                return False
        elif gap['port'] not in (row.get('SourcePort'), row.get('DestinationPort')):
            return False
        t = event_time(row)
        return t is not None and gap['start'] <= t <= gap['end']
    seeds = [r for r in rows if candidate(r)]
    ids = {r['EventId'] for r in seeds if r.get('EventId') is not None}
    # Same managed object only; do not merge row/projection IDs with message IDs.
    chain = [r for r in rows if r.get('EventId') in ids] if ids else []
    aggregate = [r for r in seeds if 'EventId' not in r]
    row_ids = {r['RowId'] for r in aggregate if r.get('RowId') is not None}
    projection_ids = {r['ProjectionId'] for r in rows if r.get('RowId') in row_ids and r.get('ProjectionId') is not None}
    linked = [r for r in rows if r.get('ProjectionId') in projection_ids and r not in aggregate]
    evidence = sorted(chain + aggregate + linked, key=lambda r: r.get('Sequence', 0))
    issues = list(health['issues'])
    if any(len([l for l in lifetimes if l['pid'] == gap['pid'] and
                l['start'] <= event_time(r) <= l['end']]) != 1 for r in seeds):
        issues.append('ambiguous-lifetime')
    sentinels = {'', 'unknown', 'UNKNOWN', 'fixmepid'}
    hashes = sorted({r['PidHash'] for r in evidence if r.get('PidHash') not in sentinels and r.get('PidHash')})
    conflicting = [h for h in hashes if h != gap['hash']]
    if conflicting:
        issues.append('conflicting-observed-identity')
    if len(ids) > 1:
        issues.append('multiple-managed-events-not-one-to-one')
    if (health.get('summary') or {}).get('BurstScoped'):
        arm = [r.get('UtcFiletime') for r in rows if r.get('Stage') == 'trace-window-armed']
        disarm = [r.get('UtcFiletime') for r in rows if r.get('Stage') == 'trace-window-disarmed']
        if not arm or not disarm or gap['start'] < min(arm) or gap['end'] > max(disarm):
            issues.append('lifetime-not-fully-inside-trace-window')
    return dict(expected=gap, event_ids=sorted(ids), observed_hashes=hashes,
                unresolved_receipts=sum(r.get('PidHash') is None or r.get('PidHash') in sentinels for r in evidence),
                first_stage=evidence[0].get('Stage') if evidence else None,
                last_stage=evidence[-1].get('Stage') if evidence else None,
                stages=sorted({r.get('Stage', '?') for r in evidence}),
                retry=[dict(event_id=r.get('EventId'), stage=r.get('Stage'), attempt=r.get('Attempt'))
                       for r in chain if 'retry' in r.get('Stage', '')],
                evidence=evidence, issues=issues,
                classification='positive-stage-evidence' if evidence else 'pre-observer-or-unknown',
                caveat='EventId follows managed messages only; aggregate rows require qualified key/time evidence.')


def parquet_rows(root, folder):
    import duckdb
    files = glob.glob(str(root / 'data/raw_sensor' / folder / '**/*.parquet'), recursive=True)
    if not files:
        return []
    with duckdb.connect() as conn:
        query = conn.execute('SELECT * FROM read_parquet(?,union_by_name=true)', [files])
        names = [d[0] for d in query.description]
        return [dict(zip(names, values)) for values in query.fetchall()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    root = parser.parse_args().root
    manifest = json.loads((root / 'workload/run/manifest.json').read_text())
    pairs = [pair for path in sorted((root / 'workload/run').glob('batch-*/expected.json'))
             for pair in json.loads(path.read_text())['pairs']]
    expected, lifetimes = expected_operations(manifest, pairs)
    files = parquet_rows(root, 'raw_process_file')
    gaps = file_gaps(expected, files)
    tcp = parquet_rows(root, 'raw_process_conn_incr')
    for g in expected:
        if g['stream'] != 'TcpConnection':
            continue
        owner = [r for r in tcp if r.get('PID') == g['pid'] and r.get('PidHash') == g['hash']
                 and str(r.get('Protocol', '')).lower() == 'tcp']
        endpoint = [r for r in owner if g['port'] in (r.get('SourcePort'), r.get('DestinationPort'))]
        if not endpoint:
            gaps.append(dict(g, gap_kind='owner-absent' if not owner else 'endpoint-evidence-absent'))
    trace = root / 'attribution.jsonl'
    rows = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
    health = trace_health(rows)
    evidence = [correlate(g, rows, lifetimes, health) for g in gaps]
    registrations = [r for r in rows if r.get('Stream') == 'Process' and any(
        r.get('Pid') == l['pid'] and r.get('PidHash') == l['hash'] for l in lifetimes)]
    result = dict(pairs=len(pairs), missing_operations=len(gaps), trace_health=health,
                  gap_counts=dict(collections.Counter(g.get('gap_kind', g['activity']) for g in gaps)),
                  gaps=evidence, relevant_registration_receipts=registrations,
                  stage_counts=dict(collections.Counter(r.get('Stage', '?') for r in rows if 'Stage' in r)),
                  limitations=['No kernel fate proof; producer receipts follow some enrichment.',
                               'Message, projection and aggregate IDs are not universal conservation IDs.',
                               'TCP port presence is not full endpoint/time/byte conservation.',
                               'Trace window boundaries and incomplete evidence limit absence interpretation.',
                               'Registration completion markers are statement success, not power-loss durability.'])
    (root / 'independent-trace-readback.json').write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k not in ('gaps', 'relevant_registration_receipts')}, indent=2))


if __name__ == '__main__':
    main()
