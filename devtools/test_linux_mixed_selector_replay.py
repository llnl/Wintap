import unittest
from linux_mixed_selector_replay import Selector


class SelectorFixtures(unittest.TestCase):
    def row(self, stage, identity=1):
        return dict(EventId=identity, Stream='File', Path='/synthetic/run/payload-0',
                    Stage=stage, PidHash='unknown', Sequence=identity)

    def test_known_last_stage_and_repeated_admissions(self):
        for end in ('retry-capacity-refused', 'owner-fallback', 'esper-return'):
            selector = Selector('/synthetic/run')
            for stage in ('file-producer-prepared', 'owner-miss', end):
                selector.feed(self.row(stage))
            selector.feed(self.row('owner-miss'))
            self.assertEqual(end, selector.selected[-1]['Stage'])
            self.assertEqual(1, selector.collapsed['owner-miss'])
            self.assertNotIn('parquet-finalized', selector.result()['by_stage'])
            self.assertTrue(selector.result()['complete_selection'])

    def test_metadata_survives_bulk_and_identity_overflow(self):
        selector = Selector('/synthetic/run', capacity=1, identities=1, metadata=2)
        selector.feed(self.row('file-producer-prepared'))
        selector.feed(self.row('owner-miss', 2))
        selector.feed(dict(Stage='trace-window-disarmed', Sequence=3))
        selector.feed(dict(Stage='shutdown', Sequence=4))
        selector.feed(dict(Stage='extra', Sequence=5))
        self.assertEqual(2, len(selector.controls))
        self.assertEqual(1, selector.refused['metadata'])
        self.assertFalse(selector.result()['complete_selection'])


if __name__ == '__main__':
    unittest.main()
