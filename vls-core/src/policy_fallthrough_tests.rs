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
