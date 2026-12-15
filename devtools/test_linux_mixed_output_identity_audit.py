import unittest
from linux_mixed_output_identity_audit import classify, unknown_hash


class IdentityAuditFixtures(unittest.TestCase):
    def test_unknown_wrong_and_absent_file_output(self):
        gap = dict(pid=42, hash='synthetic', start=116444736000000100, end=116444736000000900)
        row = dict(PID=42, PidHash='unknown', FirstSeen=116444736000000200, LastSeen=116444736000000300)
        self.assertEqual('explicit-unknown-owner', classify(gap, [row]))
        self.assertEqual('different-real-owner', classify(gap, [dict(row, PidHash='other')]))
        self.assertEqual('no-matching-output', classify(gap, []))
        self.assertEqual('correct-identity-output', classify(gap, [dict(row, PidHash='synthetic')]))
        sentinel = unknown_hash('synthetic-host')
        self.assertEqual('explicit-unknown-owner', classify(gap, [dict(row, PidHash=sentinel)], sentinel=sentinel))
        self.assertEqual('different-real-owner', classify(gap, [dict(row, PidHash=sentinel)]))

    def test_network_ambiguity_and_unknown_clock(self):
        gap = dict(pid=42, hash='synthetic', start=116444736000000100, end=116444736000000900)
        row = dict(PID=42, PidHash='synthetic', FirstSeenMs=116444736000000200,
                   LastSeenMs=116444736000000300, ConnId='one')
        self.assertEqual('ambiguous-connection', classify(gap, [row, dict(row, ConnId='two')], True))
        self.assertEqual('clock-unknown', classify(gap, [dict(row, FirstSeenMs=None)], True))


if __name__ == '__main__':
    unittest.main()
