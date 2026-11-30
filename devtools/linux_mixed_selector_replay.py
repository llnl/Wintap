#!/usr/bin/env python3
"""Offline online-valid selection experiment; never claims runtime overhead."""
import argparse
import collections
import json
from pathlib import Path
from linux_mixed_trace_readback import trace_health

STAGES = {'file-producer-prepared', 'network-producer-prepared', 'file-aggregate-summary',
          'file-sender-admitted', 'file-sender-capacity-refused', 'file-sender-closed-refused',
          'owner-miss', 'owner-resolved', 'owner-fallback', 'retry-admitted',
          'retry-capacity-refused', 'retry-stopped-refused', 'retry-exhausted',
          'esper-return', 'tcp-esper-call', 'birth-mutation-completed',
          'stop-mutation-completed', 'stop-mutation-failed', 'birth-registration-failed',
          'birth-upsert-skipped', 'stop-pending', 'tcp-projection-row-ready',
          'tcp-projection-error', 'serializer-accepted', 'parquet-finalized'}


class Selector:
    """Bounded first-transition receipts; no final-hash/PID oracle or future pass."""
    def __init__(self, prefix, capacity=32768, identities=8192, metadata=256):
        self.prefix = prefix.rstrip('/') + '/'
        self.capacity, self.identity_limit, self.metadata_limit = capacity, identities, metadata
        self.selected, self.controls, self.keys = [], [], set()
        self.ids = set()
        self.collapsed = collections.Counter()
        self.excluded = collections.Counter()
        self.refused = collections.Counter()

    def feed(self, row):
        if row.get('Kind') == 'summary':
            return
        if not any(k in row for k in ('EventId', 'RowId', 'ProjectionId')):
            if len(self.controls) < self.metadata_limit:
                self.controls.append(dict(row))
            else:
                self.refused['metadata'] += 1
            return
        path = row.get('Path')
        stream = row.get('Stream')
        if stream in ('File', 'PROCESS_FILE'):
            scoped = isinstance(path, str) and path.startswith(self.prefix) and '/payload-' in path
        elif stream in ('TcpConnection', 'PROCESS_CONN_INCR'):
            scoped = any(row.get(k) in ('127.0.0.1', '::1') for k in ('SourceAddress', 'DestinationAddress'))
        else:
            scoped = stream in ('Process', 'PROCESS')
        if not scoped or row.get('Stage') not in STAGES:
            self.excluded['scope' if not scoped else 'stage'] += 1
            return
        namespace = next((k for k in ('EventId', 'ProjectionId', 'RowId') if row.get(k) is not None), None)
        identity = (namespace, row.get(namespace))
        # Empty/sentinel owner states collapse together; real identity transitions remain.
        owner = row.get('PidHash')
        if owner in (None, '', 'unknown', 'UNKNOWN', 'fixmepid'):
            owner = None
        key = (*identity, row.get('Stage'), owner)
        if key in self.keys:
            self.collapsed[row['Stage']] += 1
            return
        if identity not in self.ids and len(self.ids) >= self.identity_limit:
            self.refused['identity'] += 1
            return
        if len(self.selected) >= self.capacity:
            self.refused['record'] += 1
            return
        self.ids.add(identity)
        self.keys.add(key)
        self.selected.append(dict(row))

    def result(self):
        rows = self.selected + self.controls
        return dict(records=len(self.selected), metadata=len(self.controls), identities=len(self.ids),
                    encoded_bytes=sum(len((json.dumps(r, separators=(',', ':'))+'\n').encode()) for r in rows),
                    capacity=self.capacity, metadata_capacity=self.metadata_limit,
                    identity_capacity=self.identity_limit, record_headroom=self.capacity-len(self.selected),
                    identity_headroom=self.identity_limit-len(self.ids), metadata_headroom=self.metadata_limit-len(self.controls),
                    collapsed=dict(self.collapsed), excluded=dict(self.excluded), refused=dict(self.refused),
                    by_stage=dict(collections.Counter(r.get('Stage') for r in rows)),
                    complete_selection=not self.refused,
                    caveats=['Retained passing traces only; not missing kernel/producer coverage.',
                             'Loopback and all process lifecycle scope include background traffic.',
                             'First per object/stage/identity; repeated attempts counted, not conserved.',
                             'Python replay objects are not measured C# runtime memory or overhead.'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('roots', nargs='+', type=Path)
    args = parser.parse_args()
    for root in args.roots:
        rows = [json.loads(line) for line in (root/'attribution.jsonl').read_text().splitlines()]
        health = trace_health(rows)
        if not health['complete']:
            raise ValueError('Source trace incomplete: ' + str(health['issues']))
        selector = Selector(str(root/'workload/run'))
        for row in rows:
            selector.feed(row)
        result = selector.result()
        result['source_records'] = health['summary']['Counts']['Written']
        (root/'offline-selector-budget.json').write_text(json.dumps(result, indent=2))
        print(json.dumps(result))


if __name__ == '__main__':
    main()
