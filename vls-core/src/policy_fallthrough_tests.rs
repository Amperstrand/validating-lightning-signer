//! Rails for policy checks whose guard protects later code.
//!
//! `policy_err!` returns the error only while the tag is *enforced*. A filter
//! that demotes the tag to a warning — `VLS_PERMISSIVE=1` demotes every tag, a
//! filter rule can demote one — makes the macro log and continue. Every site
//! where the code after the guard relies on the guard having returned is then
//! a fall-through hazard: an underflow panic, an index out of bounds, an
//! `unwrap()` on the `None` the guard just reported. The signer process dies,
//! and with it every node it serves.
//!
//! Found on the permissive arm of the CLN parity campaign (2026-12-23):
//! `validate_payment_cltv` subtracted `incoming_cltv - outgoing_cltv` after the
//! guard for exactly `incoming_cltv <= outgoing_cltv` had been demoted
//! (`attempt to subtract with overflow`); the signer died and the node it
//! served went silent.
//!
//! Each rail has both sides:
//! - **must-refuse**: with the tag enforced the call returns the typed policy
//!   error (unchanged behaviour).
//! - **must-not-panic**: with the tag demoted the call returns — `Ok` where a
//!   plausible result exists, or an error that no filter can demote where none
//!   does.
//!
//! The host-triggerable panics in the mutual-close decoder are railed in
//! `sign_mutual_close_tests` (same shape, no filter needed).

use crate::policy::error::{policy_error, ValidationErrorKind};
use crate::policy::filter::{FilterRule, PolicyFilter};
use crate::policy::simple_validator::{SimpleValidator, TestSimpleValidatorBuilder};
use crate::policy::validator::{EnforcementState, Validator};
use crate::util::test_utils::*;
use bitcoin::bip32::DerivationPath;
use bitcoin::{Address, Network, ScriptBuf};
use lightning::ln::chan_utils::ClosingTransaction;
use vls_common::to_derivation_path;

use crate::channel::ChannelSetup;
use crate::node::Node;
use crate::tx::tx::CommitmentInfo2;

/// The inverted pair observed live: incoming CLTV below outgoing CLTV.
const INCOMING_CLTV: u32 = 115;
const OUTGOING_CLTV: u32 = 221;

fn demoting_validator(filter: PolicyFilter) -> SimpleValidator {
    TestSimpleValidatorBuilder::new().cltv_delta(40).filter(filter).build()
}

/// One filter rule demoting a single tag, the way a deployment's policy
/// filter carries it.
fn one_rule(tag: &str) -> PolicyFilter {
    PolicyFilter { rules: vec![FilterRule::new_warn(tag)] }
}

// ---------------------------------------------------------------------------
// validate_payment_cltv
// ---------------------------------------------------------------------------

#[test]
fn rail_payment_cltv_inverted_refuses_when_enforced() {
    let validator = TestSimpleValidatorBuilder::new().cltv_delta(40).build();
    assert_policy_err!(
        validator.validate_payment_cltv(INCOMING_CLTV, OUTGOING_CLTV),
        "policy-routing-cltv-delta",
        "validate_payment_cltv: incoming CLTV 115 must be greater than outgoing CLTV 221"
    );
    // the delta check still refuses in the same way
    assert_policy_err!(
        validator.validate_payment_cltv(1000, 990),
        "policy-routing-cltv-delta",
        "validate_payment_cltv: CLTV delta 10 is less than minimum 40"
    );
    // and a valid pair passes
    assert!(validator.validate_payment_cltv(1000, 960).is_ok());
}

#[test]
fn rail_payment_cltv_inverted_does_not_panic_when_every_tag_is_demoted() {
    // VLS_PERMISSIVE=1
    let validator = demoting_validator(PolicyFilter::new_permissive());
    let res = validator.validate_payment_cltv(INCOMING_CLTV, OUTGOING_CLTV);
    assert!(res.is_ok(), "a demoted policy is a warning, got {:?}", res.err());

    // equal CLTVs are the other edge of the same guard
    let res = validator.validate_payment_cltv(500, 500);
    assert!(res.is_ok(), "a demoted policy is a warning, got {:?}", res.err());

    // a valid pair is unaffected by the filter
    assert!(validator.validate_payment_cltv(1000, 960).is_ok());
}

#[test]
fn rail_payment_cltv_inverted_does_not_panic_when_only_this_tag_is_demoted() {
    let validator = demoting_validator(one_rule("policy-routing-cltv-delta"));
    let res = validator.validate_payment_cltv(INCOMING_CLTV, OUTGOING_CLTV);
    assert!(res.is_ok(), "a demoted policy is a warning, got {:?}", res.err());

    // the same filter leaves other tags enforced: an uninvoiced send is
    // still refused (policy-routing-balanced / require_invoices)
    let res = validator.validate_payment_balance(0, 1000, None);
    assert!(res.is_err(), "other tags are still enforced by a one-rule filter");
}

// ---------------------------------------------------------------------------
// get_current_holder_commitment_info — the close path without a validated
// holder commitment (the splice-era shape)
// ---------------------------------------------------------------------------

#[test]
fn rail_close_without_a_validated_holder_commitment_refuses_in_every_mode() {
    // the splice-era shape: the numbering carried over (next is 1) but no
    // holder commitment of the era was ever validated
    let mut estate = EnforcementState::new(0);
    estate.next_holder_commit_num = 1;
    assert!(estate.current_holder_commit_info.is_none());

    for (name, validator) in [
        ("enforced", TestSimpleValidatorBuilder::new().build()),
        ("demoted", demoting_validator(PolicyFilter::new_permissive())),
        ("one rule", demoting_validator(one_rule("policy-holder-commitment-missing"))),
    ] {
        // there is no commitment to return: refused, and no filter demotes it
        let mut estate_n = estate.clone();
        let res = validator.get_current_holder_commitment_info(&mut estate_n, 0);
        let err = res.expect_err(&format!("{name}: no commitment to return"));
        assert_eq!(err.tag, "policy-holder-commitment-missing", "{name}");
        assert!(matches!(err.kind, ValidationErrorKind::Policy(_)), "{name}: {:?}", err.kind);

        // a number out of sync with the state is refused as before; with every
        // tag demoted the surviving refusal is the non-demotable one
        let mut estate_n = estate.clone();
        let res = validator.get_current_holder_commitment_info(&mut estate_n, 7);
        let err = res.expect_err(&format!("{name}: out-of-sync number"));
        let expected_tag =
            if name == "demoted" { "policy-holder-commitment-missing" } else { "policy-other" };
        assert_eq!(err.tag, expected_tag, "{name}");
    }
}

#[test]
fn rail_close_with_a_validated_holder_commitment_is_unchanged() {
    let mut estate = EnforcementState::new(0);
    let info = make_test_commitment_info();
    estate.current_holder_commit_info = Some(info.clone());
    estate.next_holder_commit_num = 1;

    for validator in [
        TestSimpleValidatorBuilder::new().build(),
        demoting_validator(PolicyFilter::new_permissive()),
    ] {
        let mut estate_n = estate.clone();
        let got = validator
            .get_current_holder_commitment_info(&mut estate_n, 0)
            .expect("the current commitment");
        assert_eq!(got.to_broadcaster_value_sat, info.to_broadcaster_value_sat);
    }
}

// ---------------------------------------------------------------------------
// decode_and_validate_mutual_close_tx — host-triggerable, no filter needed
// ---------------------------------------------------------------------------

fn closing_tx_with_outputs(n: usize) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: (0..n)
            .map(|_| bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::new(),
            })
            .collect(),
    }
}

fn assert_format_refusal(
    res: Result<
        lightning::ln::chan_utils::ClosingTransaction,
        crate::policy::error::ValidationError,
    >,
    needle: &str,
) {
    let err = match res {
        Ok(_) => panic!("expected a transaction format refusal containing {:?}", needle),
        Err(e) => e,
    };
    assert!(
        matches!(err.kind, ValidationErrorKind::TransactionFormat(ref m) if m.contains(needle)),
        "expected a transaction format refusal containing {:?}, got {:?}",
        needle,
        err.kind
    );
}

#[test]
fn rail_mutual_close_decoder_refuses_malformed_shapes_and_never_panics() {
    let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
    let setup = make_test_channel_setup();
    // commitment infos are present, so the decoder gets past the "missing"
    // checks and into the output-pairing logic, in every mode
    let mut estate = EnforcementState::new(0);
    estate.current_holder_commit_info = Some(make_test_commitment_info());
    estate.current_counterparty_commit_info = Some(make_test_commitment_info());
    let master = bitcoin::bip32::DerivationPath::master();

    for (name, validator) in [
        ("enforced", TestSimpleValidatorBuilder::new().build()),
        ("demoted", demoting_validator(PolicyFilter::new_permissive())),
    ] {
        // zero outputs: the pairing logic indexed tx.output[1]
        assert_format_refusal(
            validator.decode_and_validate_mutual_close_tx(
                &*node,
                &setup,
                &estate,
                &closing_tx_with_outputs(0),
                &[],
            ),
            "invalid number of outputs: 0",
        );

        // three outputs
        assert_format_refusal(
            validator.decode_and_validate_mutual_close_tx(
                &*node,
                &setup,
                &estate,
                &closing_tx_with_outputs(3),
                &[master.clone(), master.clone(), master.clone()],
            ),
            "invalid number of outputs: 3",
        );

        // a path count that does not match the outputs: was an assert_eq!
        assert_format_refusal(
            validator.decode_and_validate_mutual_close_tx(
                &*node,
                &setup,
                &estate,
                &closing_tx_with_outputs(1),
                &[],
            ),
            "wallet path count 0 does not match tx output count 1",
        );
        let _ = name; // both modes take the same path: the format error is not filterable
    }
}

// ---------------------------------------------------------------------------
// a mutual close that is not the recomposition — a refusal no filter demotes
// ---------------------------------------------------------------------------

/// A valid close for the fixture channel, built the way `sign_mutual_close_tests`
/// builds it: the holder is the funder with 2 000 000 sat, the counterparty holds
/// 1 000 000, a 2 000 sat fee. → (the transaction, the wallet paths).
fn valid_closing_tx(
    node: &Node,
    setup: &ChannelSetup,
    holder_wallet_path_hint: &DerivationPath,
) -> (bitcoin::Transaction, Vec<DerivationPath>) {
    let holder_script = Address::p2wpkh(
        &node.get_wallet_pubkey(holder_wallet_path_hint).unwrap(),
        Network::Testnet,
    )
    .script_pubkey();
    let counterparty_script =
        ScriptBuf::from_hex("0014be56df7de366ad8ee9ccdad54e9a9993e99ef565").expect("script_pubkey");
    let closing_tx = ClosingTransaction::new(
        1_998_000,
        1_000_000,
        holder_script,
        counterparty_script,
        setup.funding_outpoint,
    );
    (
        closing_tx.trust().built_transaction().clone(),
        vec![DerivationPath::master(), holder_wallet_path_hint.clone()],
    )
}

#[test]
fn rail_mutual_close_that_is_not_the_recomposition_refuses_in_every_mode() {
    // Found on the permissive arm of the CLN qualification (2026-12-26): CLN's
    // `option_simple_close` hands the signer a closing transaction that is not the
    // recomposition of the validated parts. With `policy-onchain-format-standard`
    // demoted the decoder logged the mismatch and carried on, phase 2 signed the
    // recomposition it had built, the host rejected a signature over a transaction
    // its peer had not signed, and retried forever — the node hung for the whole
    // per-test bound.
    //
    // This is the fall-through hazard of a different kind: nothing panics, but
    // the result is unusable by construction. A commitment or an HTLC transaction
    // can always be replaced by the signer's own validated version; a mutual close
    // cannot — the peer has already signed one exact transaction. Signing anything
    // else is never a demotable policy: refuse, on every arm.
    let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
    let setup = make_test_channel_setup(); // is_outbound: the holder is the funder
    let holder_wallet_path_hint = to_derivation_path(&[7u32]);
    let mut estate = EnforcementState::new(0);
    estate.current_holder_commit_info = Some(CommitmentInfo2 {
        is_counterparty_broadcaster: false,
        to_countersigner_value_sat: 1_000_000,
        to_broadcaster_value_sat: 1_998_000,
        offered_htlcs: vec![],
        received_htlcs: vec![],
        feerate_per_kw: 7500,
    });
    estate.current_counterparty_commit_info = Some(CommitmentInfo2 {
        is_counterparty_broadcaster: true,
        to_countersigner_value_sat: 1_998_000,
        to_broadcaster_value_sat: 1_000_000,
        offered_htlcs: vec![],
        received_htlcs: vec![],
        feerate_per_kw: 7500,
    });
    let (tx, wallet_paths) = valid_closing_tx(&node, &setup, &holder_wallet_path_hint);

    // The host's transaction with one field the recomposition does not carry. Simple
    // close negotiates a lock time; the legacy close fixes it at zero.
    let mut foreign = tx.clone();
    foreign.lock_time = bitcoin::absolute::LockTime::from_height(700_000).expect("a height");

    for (name, validator) in [
        ("enforced", TestSimpleValidatorBuilder::new().build()),
        ("demoted", demoting_validator(PolicyFilter::new_permissive())),
        ("one rule", demoting_validator(one_rule("policy-onchain-format-standard"))),
    ] {
        // precondition: the close itself is accepted, so the refusal below is about
        // the recomposition and nothing else
        validator
            .decode_and_validate_mutual_close_tx(&*node, &setup, &estate, &tx, &wallet_paths)
            .unwrap_or_else(|e| panic!("{name}: the valid close is refused: {:?}", e));

        // must-refuse, in every mode
        let res = validator.decode_and_validate_mutual_close_tx(
            &*node,
            &setup,
            &estate,
            &foreign,
            &wallet_paths,
        );
        let err = match res {
            Ok(_) => panic!("{name}: a signature over a recomposition is unusable - refuse"),
            Err(e) => e,
        };
        assert_eq!(err.tag, "policy-onchain-format-standard", "{name}");
        assert!(
            matches!(err.kind, ValidationErrorKind::Policy(ref m) if m.contains("recomposed tx mismatch")),
            "{name}: {:?}",
            err.kind
        );
    }
}
