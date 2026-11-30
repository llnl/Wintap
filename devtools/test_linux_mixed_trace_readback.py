import unittest
from linux_mixed_trace_readback import file_gaps, correlate, trace_health, expected_operations


class OperationTraceFixtures(unittest.TestCase):
    def gap(self, activity='Write'):
        return dict(pid=42, hash='expected', start=116444736000000100,
                    end=116444736000000900, stream='File', path='/synthetic/payload', activity=activity)

    def receipt(self, stage, hash=None, event_id=7, activity='Write', time=116444736000000200):
        return dict(Pid=42, PidHash=hash, EventId=event_id, EventTime=time,
                    Stream='File', Path='/synthetic/payload', Activity=activity, Stage=stage, Sequence=event_id)

    def test_open_close_do_not_hide_write_delete(self):
        expected = [self.gap(a) for a in ('Open', 'Close', 'Write', 'Delete')]
        rows = [dict(PID=42, PidHash='expected', File_Path='/synthetic/payload', ActivityType=a)
                for a in ('Open', 'Close')]
        gaps = file_gaps(expected, rows)
        self.assertEqual(['Write', 'Delete'], [g['activity'] for g in gaps])
        receipts = [self.receipt('owner-miss'), self.receipt('retry-capacity-refused', activity='Delete')]
        for g in gaps:
            self.assertTrue(correlate(g, receipts, [g], dict(issues=[]))['evidence'])

    def test_unknown_admitted_then_resolved_chain(self):
        rows = [self.receipt('owner-miss', 'unknown'), self.receipt('retry-admitted'),
                self.receipt('owner-resolved', 'expected')]
        result = correlate(self.gap(), rows, [self.gap()], dict(issues=[]))
        self.assertEqual([7], result['event_ids'])
        self.assertEqual(3, len(result['evidence']))
        self.assertEqual(['expected'], result['observed_hashes'])

    def test_reused_pid_excludes_other_lifetime_and_flags_conflict(self):
        rows = [self.receipt('owner-resolved', 'wrong'), self.receipt('owner-miss', event_id=8,
                time=116444736000001500)]
        other = dict(self.gap(), start=116444736000001000, end=116444736000002000)
        result = correlate(self.gap(), rows, [self.gap(), other], dict(issues=[]))
        self.assertEqual([7], result['event_ids'])
        self.assertIn('conflicting-observed-identity', result['issues'])
        overlap = correlate(self.gap(), rows, [self.gap(), self.gap()], dict(issues=[]))
        self.assertIn('ambiguous-lifetime', overlap['issues'])

    def test_missing_summary_and_output_errors_are_incomplete(self):
        self.assertFalse(trace_health([])['complete'])
        counts = dict(Refused=0, ByteRefused=0, Errors=0, DiscardedOnError=0,
                      Truncated=0, Closed=True, Accepted=2, Written=2)
        receipts = [dict(Sequence=1), dict(Sequence=2)]
        self.assertTrue(trace_health(receipts + [dict(Kind='summary', Counts=counts)])['complete'])
        for field in ('Refused', 'ByteRefused', 'Errors', 'DiscardedOnError', 'Truncated'):
            self.assertFalse(trace_health([dict(Kind='summary', Counts=dict(counts, **{field: 1}))])['complete'])
        self.assertFalse(trace_health([dict(Sequence=1), dict(Kind='summary', Counts=counts)])['complete'])
        self.assertFalse(trace_health([dict(Sequence=1), dict(Sequence=3), dict(Kind='summary', Counts=counts)])['complete'])
        self.assertFalse(trace_health([dict(Sequence=1), dict(Sequence=1), dict(Kind='summary', Counts=counts)])['complete'])

    def test_aggregate_links_projection_without_merging_event_ids(self):
        row = self.receipt('serializer-output', 'expected')
        row.pop('EventId')
        row.update(RowId=9, Stream='PROCESS_FILE')
        projection = dict(ProjectionId=10, RowId=9, Stage='projection-row-ready', Sequence=20)
        result = correlate(self.gap(), [row, projection], [self.gap()], dict(issues=[]))
        self.assertEqual([], result['event_ids'])
        self.assertIn('projection-row-ready', result['stages'])

    def test_captured_boot_only_and_tick_validation(self):
        host = dict(hostname='synthetic', boot=dict(epoch_seconds=1, clock_ticks_per_second=100,
                    sample_utc_ns=1000000000, sample_monotonic_ns=100))
        child = dict(identity=dict(pid=42, start_ticks=0, clock_ticks_per_second=100),
                     before_exit_monotonic_ns=200, files=[dict(path='/synthetic/payload')])
        expected, _ = expected_operations(dict(host=host), [dict(child=child)])
        self.assertEqual(5, len(expected))
        with self.assertRaises(ValueError):
            expected_operations(dict(host=dict(hostname='synthetic')), [])
        child['identity']['clock_ticks_per_second'] = 10
        with self.assertRaises(ValueError):
            expected_operations(dict(host=host), [dict(child=child)])


if __name__ == '__main__':
    unittest.main()
