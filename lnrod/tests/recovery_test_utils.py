import re


_BROADCAST_RE = re.compile(
    r'broadcast HTLC recovery transaction \d+ for channel .*: ([0-9a-f]{64})$',
    re.MULTILINE,
)
_ALREADY_KNOWN_RE = re.compile(
    r'failed to broadcast HTLC recovery transaction .* \(txid ([0-9a-f]{64})\): '
    r'.*(?:already in block chain|already in mempool|txn-already-known|already known)',
    re.MULTILINE,
)
_PREPARED_TXIDS_RE = re.compile(r'prepared \d+ HTLC recovery transaction\(s\).*?txids=\[([^]]*)\]')
_TXID_RE = re.compile(r'[0-9a-f]{64}')


def confirmed_htlc_txids(log_contents):
    """Return txids successfully broadcast or rejected as already known."""
    return set(_BROADCAST_RE.findall(log_contents)) | set(_ALREADY_KNOWN_RE.findall(log_contents))


def prepared_htlc_txids(log_contents):
    """Return candidate timeout txids constructed by recovery."""
    candidates = set()
    for match in _PREPARED_TXIDS_RE.finditer(log_contents):
        candidates.update(_TXID_RE.findall(match.group(1)))
    return candidates


def recover_after_htlc_expiry(mine, recover, expected_tx_count, max_passes=10,
                              initially_prepared_txids=None,
                              initially_confirmed_txids=None):
    """Broadcast every held HTLC timeout before maturing and sweeping outputs.

    recover(pass_number) returns (prepared txids, confirmed txids) for that
    pass. Completion requires every expected txid to be confirmed; prepared
    txids do not count as confirmed.
    Ten 150-block batches cover LDK's default 1008-block total CLTV limit.
    The final batch covers the fixture's 144-block to_self_delay.
    """
    expected_txids = set(initially_prepared_txids or ())
    confirmed_txids = set(initially_confirmed_txids or ())
    for pass_number in range(2, max_passes + 2):
        mine(150)
        prepared_txids, pass_confirmed_txids = recover(pass_number)
        expected_txids.update(prepared_txids)
        confirmed_txids.update(pass_confirmed_txids)
        if len(expected_txids) >= expected_tx_count and expected_txids <= confirmed_txids:
            # Even the last timeout transaction now gets its full CSV delay.
            mine(150)
            recover(pass_number + 1)
            return
    raise AssertionError(
        f'HTLC recovery incomplete after {max_passes} passes: '
        f'expected_txids={sorted(expected_txids)}, '
        f'not_broadcast_or_onchain={sorted(expected_txids - confirmed_txids)}, '
        f'minimum_expected_txids={expected_tx_count}'
    )
