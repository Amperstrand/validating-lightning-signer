//! Checked-in libFuzzer seed definitions for channel targets.

use crate::channel::Action;

/// Enforcing-mode channel seeds, written to `seeds/channel_enforcing/<name>` by `gen_corpus`.
pub fn enforcing_channel_seeds() -> Vec<(&'static str, Vec<Action>)> {
    vec![
        ("empty", vec![]),
        (
            "validate_revoke_cycle",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::ValidateHolder(),
                Action::Revoke,
            ],
        ),
        (
            "received_htlc",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                Action::ValidateHolder(),
                Action::Revoke,
            ],
        ),
        (
            "fulfill_received_htlc",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                Action::ValidateHolder(),
                Action::FulfillHtlc(0, false),
                Action::ValidateHolder(),
                Action::Revoke,
            ],
        ),
        (
            "fulfill_offered_htlc",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                Action::ValidateHolder(),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::Revoke,
                Action::FulfillHtlc(0, true),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::Revoke,
            ],
        ),
        (
            "offered_and_received_htlcs",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                Action::AddHtlc { cltv_expiry: 30, is_offered: false },
                Action::ValidateHolder(),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::Revoke,
            ],
        ),
        (
            "reject_initial_htlc",
            vec![Action::AddHtlc { cltv_expiry: 20, is_offered: false }, Action::ValidateHolder()],
        ),
        (
            "counterparty_revoke_cycle",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
            ],
        ),
        (
            "counterparty_cycle_with_htlcs",
            vec![
                Action::ValidateHolder(),
                Action::Revoke,
                Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                Action::AddHtlc { cltv_expiry: 30, is_offered: false },
                Action::ValidateHolder(),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::Revoke,
                Action::FulfillHtlc(0, false),
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::Revoke,
            ],
        ),
        ("counterparty_revoke_unsigned", vec![Action::ValidateCounterpartyRevocation()]),
        (
            "bad_revoke_future",
            vec![Action::ValidateHolder(), Action::Revoke, Action::BadRevokeFuture(1)],
        ),
        (
            "bad_counterparty_revocation_future",
            vec![
                Action::SignCounterparty(),
                Action::ValidateCounterpartyRevocation(),
                Action::BadValidateCounterpartyRevocationFuture(1),
            ],
        ),
        (
            "revoke_old_bug_regression",
            vec![
                Action::Revoke,
                Action::Revoke,
                Action::Revoke,
                Action::ValidateHolder(),
                Action::RevokeOld(2),
                Action::Revoke,
            ],
        ),
    ]
}
