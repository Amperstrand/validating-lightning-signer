import unittest

from recovery_test_utils import (
    confirmed_htlc_txids,
    prepared_htlc_txids,
    recover_after_htlc_expiry,
)


class RecoveryPassTests(unittest.TestCase):
    def test_only_broadcast_or_already_known_txids_count(self):
        txid_a = 'a' * 64
        txid_b = 'b' * 64
        contents = '\n'.join([
            f'INFO broadcast HTLC recovery transaction 0 for channel chan: {txid_a}',
            f'ERROR failed to broadcast HTLC recovery transaction 1 for channel chan '
            f'(txid {txid_b}): transaction already in block chain',
            f'ERROR failed to broadcast HTLC recovery transaction 2 for channel chan '
            f'(txid {"c" * 64}): insufficient fee',
            f'INFO prepared 3 HTLC recovery transaction(s) for channel chan; txids='
            f'[{txid_a}, {txid_b}, {"c" * 64}]',
        ])
        self.assertEqual(confirmed_htlc_txids(contents), {txid_a, txid_b})
        self.assertEqual(prepared_htlc_txids(contents), {txid_a, txid_b, 'c' * 64})

    def simulate(self, txid_sets):
        events = []
        txid_sets = iter(txid_sets)

        def mine(blocks):
            events.append(('mine', blocks))

        def recover(pass_number):
            events.append(('recover', pass_number))
            return next(txid_sets)

        recover_after_htlc_expiry(mine, recover, expected_tx_count=3)
        return events

    def test_staggered_expiries_get_another_sweep_pass(self):
        # The same txids appearing in multiple passes count only once.
        self.assertEqual(self.simulate([
            ({'a'}, {'a'}),
            ({'b', 'c'}, {'b', 'c'}),
            ({'a', 'b', 'c'}, {'a', 'b', 'c'}),
        ]), [
            ('mine', 150), ('recover', 2),
            ('mine', 150), ('recover', 3),
            ('mine', 150), ('recover', 4),
        ])

    def test_simultaneous_expiries_keep_three_total_passes(self):
        self.assertEqual(self.simulate([
            ({'a', 'b', 'c'}, {'a', 'b', 'c'}),
            ({'a', 'b', 'c'}, {'a', 'b', 'c'}),
        ]), [
            ('mine', 150), ('recover', 2),
            ('mine', 150), ('recover', 3),
        ])

    def test_missing_htlcs_fail_with_diagnostics(self):
        with self.assertRaisesRegex(AssertionError, 'minimum_expected_txids=3'):
            recover_after_htlc_expiry(
                lambda _: None, lambda _: ({'a'}, {'a'}), 3, max_passes=2
            )

    def test_prepared_without_broadcast_does_not_count(self):
        # Recovery may prepare a transaction but fail to broadcast it; the
        # callback reports only successful/known txids, so it cannot complete.
        with self.assertRaises(AssertionError):
            recover_after_htlc_expiry(
                lambda _: None, lambda _: ({'a'}, set()), 1, max_passes=1
            )


if __name__ == '__main__':
    unittest.main()
