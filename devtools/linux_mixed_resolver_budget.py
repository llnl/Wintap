#!/usr/bin/env python3
"""Private bounded resolver diagnostic cost summary; no qualification assertion."""
import argparse
import collections
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in (args.root / 'resolver-burst.jsonl').read_text().splitlines()]
    summary = next(row for row in rows if row.get('Kind') == 'summary')
    frequency = summary['Frequency']
    locks = [r for r in rows if r.get('Kind') == 'lock' and r['Acquired'] > 0]
    if not locks:
        raise ValueError('No acquired outermost scopes; no cost inference possible')
    origin = min(r['Requested'] for r in locks)
    def ms(ticks):
        return ticks * 1000 / frequency
    def stats(values):
        values = sorted(values)
        return {'n': len(values), 'total_ms': sum(values), 'max_ms': max(values),
                'p99_ms': values[min(len(values)-1, int(len(values)*.99))]}
    callers = {}
    for caller in sorted({r['Caller'] for r in locks}):
        subset = [r for r in locks if r['Caller'] == caller]
        callers[caller] = {'wait': stats([ms(r['Acquired']-r['Requested']) for r in subset]),
                           'hold': stats([ms(r['Ended']-r['Acquired']) for r in subset])}
    windows = collections.defaultdict(lambda: collections.Counter())
    for r in locks:
        # Clip physical interval into one-second windows; no nested acquisition counted.
        start = (r['Acquired']-origin)/frequency
        end = (r['Ended']-origin)/frequency
        for second in range(int(start), int(end)+1):
            windows[second][r['Caller']] += max(0, min(end,second+1)-max(start,second))*1000
    sql = collections.defaultdict(list)
    for r in rows:
        if r.get('Kind') == 'sql':
            sql[(r['Caller'], r['Operation'])].append(ms(r['Ended']-r['Started']))
    result = {'trace_summary': summary, 'callers': callers,
              'one_second_hold_ms': dict(windows),
              'sql': {caller+'/'+operation: stats(values) for (caller,operation),values in sql.items()},
              'limitations': ['Instrumented caller subset, not complete resolver occupancy.',
                              'Lock interval includes observer/scheduler overhead; SQL durations nested inside hold.',
                              'Occurrence/callback/publication and kernel loss not proved by these scopes.']}
    (args.root / 'resolver-budget.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
