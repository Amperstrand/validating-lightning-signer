use arbitrary::{Arbitrary, Unstructured};
use bitcoin::secp256k1;
use lightning::ln::chan_utils::build_commitment_secret;
use lightning::types::payment::PaymentHash;
use lightning_signer::bitcoin;
use lightning_signer::channel::ChannelId;
use lightning_signer::lightning;
use lightning_signer::node::Node;
use lightning_signer::policy::filter::PolicyFilter;
use lightning_signer::policy::simple_validator::{
    make_simple_policy, OptionizedSimplePolicy, SimplePolicy, SimpleValidatorFactory,
};
use lightning_signer::tx::tx::{CommitmentInfo2, HTLCInfo2};
use lightning_signer::util::status::{Code, Status};
use lightning_signer::util::test_utils::{
    init_channel, init_node, make_test_channel_setup, TEST_NODE_CONFIG, TEST_SEED,
};
use lightning_signer::util::INITIAL_COMMITMENT_NUMBER;
use secp256k1::ecdsa::Signature;
use std::str::FromStr;
use std::sync::Arc;

use crate::encoding::{encode_int_in_range, push_variant};

/// Per-direction in-flight HTLC cap for this harness.
///
/// `lightning::ln::chan_utils::max_htlcs` returns 483 for non-zero-fee channels and is documented
/// as the maximum in each direction. BOLT 2 caps `max_accepted_htlcs` at 483 per party so both
/// sides can sit at the cap; BOLT 5 sizes one penalty transaction for 483 in each direction
/// (966 combined). This setup uses `CommitmentType::StaticRemoteKey`. Offered and received HTLCs
/// are limited separately. LDK 0.2 replaced the old `MAX_HTLCS` constant with `max_htlcs`; the
/// arbitrary bound still needs a constant.
const MAX_HTLCS: u16 = 483;

/// Satoshi value of one harness HTLC.
const HTLC_VALUE_SAT: u64 = 2_000;

/// Policy enforcement mode for the fuzz harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyMode {
    /// Policy violations are demoted to warnings (existing `channel` fuzz target).
    Permissive,
    /// Policy violations return errors (production-style behavior).
    Enforcing,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Arbitrary)]
pub enum Action {
    AddHtlc {
        cltv_expiry: u8,
        is_offered: bool,
    },
    FulfillHtlc(
        #[arbitrary(with = |u: &mut Unstructured| u.int_in_range(0..=MAX_HTLCS))] u16,
        bool,
    ),

    ValidateHolder(),
    Revoke,
    RevokeOld(u8),

    SignCounterparty(),
    ValidateCounterpartyRevocation(),
    ValidateOldCounterpartyRevocation(u8),

    // Actions expected to error
    BadRevokeFuture(u8),
    BadValidateCounterpartyRevocationFuture(u8),
}

/// Result of running the harness under enforcing policy.
#[derive(Debug, Clone)]
pub enum RunOutcome {
    /// Every action completed successfully.
    Completed,
    /// A policy violation was rejected (expected for some fuzz inputs).
    ///
    /// This includes temporary policy errors. `vls-core` reports those as
    /// [`Code::Temporary`] with the inner message, not the `"temporary policy failure:"` prefix.
    ExpectedPolicyError,
    /// An error that should not occur on valid inputs (fuzz target should treat as a crash).
    Unexpected(Status),
}

impl PartialEq for RunOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Completed, Self::Completed) => true,
            (Self::ExpectedPolicyError, Self::ExpectedPolicyError) => true,
            (Self::Unexpected(a), Self::Unexpected(b)) =>
                a.code() == b.code() && a.message() == b.message(),
            _ => false,
        }
    }
}

/// Decode libFuzzer input bytes into actions (same format as the `channel` targets).
pub fn decode_fuzz_actions(bytes: &[u8]) -> Option<Vec<Action>> {
    let unstructured = Unstructured::new(bytes);
    Vec::<Action>::arbitrary_take_rest(unstructured).ok()
}

const ACTION_VARIANT_COUNT: u64 = 10;

fn push_bool(bytes: &mut Vec<u8>, value: bool) {
    bytes.push(u8::from(value));
}

fn push_u8(bytes: &mut Vec<u8>, value: u8) {
    bytes.push(value);
}

pub(crate) fn encode_action(action: &Action) -> Vec<u8> {
    let mut bytes = Vec::new();
    let variant = |bytes: &mut Vec<u8>, index| push_variant(bytes, index, ACTION_VARIANT_COUNT);
    match action {
        Action::AddHtlc { cltv_expiry, is_offered } => {
            variant(&mut bytes, 0);
            push_u8(&mut bytes, *cltv_expiry);
            push_bool(&mut bytes, *is_offered);
        }
        Action::FulfillHtlc(index, is_offered) => {
            variant(&mut bytes, 1);
            bytes.extend(encode_int_in_range(*index, MAX_HTLCS));
            push_bool(&mut bytes, *is_offered);
        }
        Action::ValidateHolder() => {
            variant(&mut bytes, 2);
        }
        Action::Revoke => {
            variant(&mut bytes, 3);
        }
        Action::RevokeOld(value) => {
            variant(&mut bytes, 4);
            push_u8(&mut bytes, *value);
        }
        Action::SignCounterparty() => {
            variant(&mut bytes, 5);
        }
        Action::ValidateCounterpartyRevocation() => {
            variant(&mut bytes, 6);
        }
        Action::ValidateOldCounterpartyRevocation(value) => {
            variant(&mut bytes, 7);
            push_u8(&mut bytes, *value);
        }
        Action::BadRevokeFuture(value) => {
            variant(&mut bytes, 8);
            push_u8(&mut bytes, *value);
        }
        Action::BadValidateCounterpartyRevocationFuture(value) => {
            variant(&mut bytes, 9);
            push_u8(&mut bytes, *value);
        }
    }
    bytes
}

/// Encode actions into libFuzzer input bytes (inverse of [`decode_fuzz_actions`]).
pub fn encode_fuzz_actions(actions: &[Action]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for action in actions {
        push_bool(&mut bytes, true);
        bytes.extend(encode_action(action));
    }
    bytes
}

#[derive(Debug)]
pub struct ChannelFuzz {
    holder_commitment_number: u64,
    cp_commitment_number: u64,

    // the counterparty tx is just the mirror image of this one
    holder_tx: CommitmentInfo2,
    fee: u64,
    hash_counter: u64,
    node: Arc<Node>,
    channel_id: ChannelId,
    is_current_validated: bool,
    policy_mode: PolicyMode,
    min_cltv_delay: u32,
    max_cltv_delay: u32,

    dummy_sig: Signature,
    // Permissive mode uses a fixed counterparty point and secret; enforcing mode derives them
    // from `cp_commitment_seed`, because policy checks that each revealed secret matches the
    // point that commitment was signed with, and that successive secrets chain.
    dummy_point: secp256k1::PublicKey,
    dummy_secret: secp256k1::SecretKey,
    cp_commitment_seed: [u8; 32],
}

impl ChannelFuzz {
    /// Create a harness with permissive policy (default for the existing fuzz target).
    pub fn new() -> Self {
        Self::with_policy(PolicyMode::Permissive)
    }

    /// Create a harness with the given policy mode.
    pub fn with_policy(mode: PolicyMode) -> Self {
        let policy = make_policy(mode);
        let (min_cltv_delay, max_cltv_delay) = (policy.min_delay as u32, policy.max_delay as u32);
        let (node, channel_id) = init(mode, policy);
        let (to_broadcaster_value_sat, to_countersigner_value_sat) =
            initial_holder_tx_balances(mode);
        let mut fuzz = Self::assemble(
            mode,
            node,
            channel_id,
            to_broadcaster_value_sat,
            to_countersigner_value_sat,
            min_cltv_delay,
            max_cltv_delay,
        );
        if mode == PolicyMode::Enforcing {
            // Counterparty commitment 0 is signed during funding in a real node. Without it,
            // enforcing policy rejects every later counterparty commitment and revocation.
            fuzz.sign_counterparty(0).expect("sign initial counterparty commitment");
        }
        fuzz
    }

    /// Attach an enforcing harness to a channel that setup has already made ready.
    ///
    /// Signs counterparty commitment 0, matching [`Self::with_policy`] in enforcing mode.
    /// The node keeps whatever validator the caller installed.
    pub(crate) fn from_ready(
        node: Arc<Node>,
        channel_id: ChannelId,
        to_broadcaster_value_sat: u64,
        to_countersigner_value_sat: u64,
    ) -> Result<Self, Status> {
        let policy = make_policy(PolicyMode::Enforcing);
        let mut fuzz = Self::assemble(
            PolicyMode::Enforcing,
            node,
            channel_id,
            to_broadcaster_value_sat,
            to_countersigner_value_sat,
            policy.min_delay as u32,
            policy.max_delay as u32,
        );
        fuzz.sign_counterparty(0)?;
        Ok(fuzz)
    }

    fn assemble(
        mode: PolicyMode,
        node: Arc<Node>,
        channel_id: ChannelId,
        to_broadcaster_value_sat: u64,
        to_countersigner_value_sat: u64,
        min_cltv_delay: u32,
        max_cltv_delay: u32,
    ) -> Self {
        let dummy_secret = secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
        let dummy_point = secp256k1::PublicKey::from_str(
            "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
        )
        .unwrap();
        let dummy_sig = Signature::from_compact(&[0; 64]).unwrap();
        Self {
            holder_commitment_number: 0,
            cp_commitment_number: 0,
            holder_tx: CommitmentInfo2 {
                is_counterparty_broadcaster: false,
                feerate_per_kw: 2000,
                to_broadcaster_value_sat,
                to_countersigner_value_sat,
                offered_htlcs: vec![],
                received_htlcs: vec![],
            },
            fee: 10000,
            hash_counter: 0,
            node,
            channel_id,
            is_current_validated: false,
            policy_mode: mode,
            min_cltv_delay,
            max_cltv_delay,
            dummy_sig,
            dummy_point,
            dummy_secret,
            cp_commitment_seed: [2; 32],
        }
    }

    /// Counterparty balance in the harness oracle, in satoshis.
    ///
    /// This is the value stored on the commitment, before the holder-side fee is subtracted
    /// inside validate and sign.
    pub(crate) fn counterparty_value_sat(&self) -> u64 {
        self.holder_tx.to_countersigner_value_sat
    }

    /// Run actions under permissive policy.
    ///
    /// The permissive filter demotes policy failures to warnings and then continues, so a
    /// bad action may return `Ok`. That is not a crash for this target. A policy [`Status`]
    /// from a bad action is also non-fatal. Any other error fails the run.
    pub fn run(&mut self, data: Vec<Action>) -> Result<(), Status> {
        for action in data {
            #[cfg(feature = "debug")]
            println!("{:?}", action);
            let bad = is_bad_action(&action);
            match self.apply_action(action) {
                Ok(()) => {}
                Err(status) if bad && is_expected_policy_status(&status) => {}
                Err(status) => return Err(status),
            }
        }
        Ok(())
    }

    /// Run actions under enforcing semantics: stop on the first error and classify it.
    ///
    /// Successful completion and expected policy errors are non-crashing outcomes for the
    /// fuzz target. A bad action that is accepted, and any non-policy error, are
    /// [`RunOutcome::Unexpected`].
    pub fn run_enforcing(&mut self, data: Vec<Action>) -> RunOutcome {
        for action in data {
            #[cfg(feature = "debug")]
            println!("{:?}", action);
            let bad = is_bad_action(&action);
            match self.apply_action(action) {
                Ok(()) if bad => {
                    return RunOutcome::Unexpected(Status::internal(
                        "bad action succeeded when policy error was expected",
                    ));
                }
                Ok(()) => {}
                Err(status) => return classify_enforcing_error(status),
            }
        }
        RunOutcome::Completed
    }

    pub(crate) fn apply_action(&mut self, action: Action) -> Result<(), Status> {
        match action {
            Action::ValidateHolder() => {
                self.validate_current_holder()?;
                self.is_current_validated = true;
            }
            Action::Revoke => {
                if !self.is_current_validated {
                    self.validate_current_holder()?;
                    self.is_current_validated = true;
                }
                self.revoke_previous(self.holder_commitment_number)?;
                self.holder_commitment_number += 1;
                self.is_current_validated = false;
            }
            Action::AddHtlc { cltv_expiry, is_offered } => {
                // if we already validated, we have to move state forward before adding an HTLC
                if self.is_current_validated {
                    self.revoke_previous(self.holder_commitment_number)?;
                    self.holder_commitment_number += 1;
                    self.is_current_validated = false;
                }
                self.hash_counter += 1;
                let mut payment_hash = [0; 32];
                payment_hash[0..8].copy_from_slice(&self.hash_counter.to_be_bytes());
                let payment_hash = PaymentHash(payment_hash);
                let cltv_expiry = self.htlc_cltv_expiry(cltv_expiry);

                if is_offered {
                    if self.holder_tx.offered_htlcs.len() >= MAX_HTLCS as usize {
                        return Ok(());
                    }
                    // `validate_current_holder` and `sign_counterparty` subtract `self.fee`
                    // from this balance with unchecked `u64` math. Leaving at least `self.fee`
                    // after the HTLC keeps both subtractions in range.
                    if self.holder_tx.to_broadcaster_value_sat < self.fee + HTLC_VALUE_SAT {
                        return Ok(());
                    }
                    if self.policy_mode == PolicyMode::Enforcing {
                        // Enforcing policy rejects outgoing funds that are neither invoiced
                        // nor routed. Any node id works as the keysend payee.
                        // Filling the invoice table is a harness limit, same as `MAX_HTLCS`:
                        // skip the add instead of failing the fuzz run.
                        match self.node.add_keysend(
                            self.dummy_point,
                            payment_hash,
                            HTLC_VALUE_SAT * 1000,
                        ) {
                            Ok(_) => {}
                            Err(status) if status.message().starts_with("too many invoices") => {
                                return Ok(());
                            }
                            Err(status) => return Err(status),
                        }
                    }
                    self.holder_tx.to_broadcaster_value_sat -= HTLC_VALUE_SAT;
                    self.holder_tx.offered_htlcs.push(HTLCInfo2 {
                        value_sat: HTLC_VALUE_SAT,
                        payment_hash,
                        cltv_expiry,
                    });
                } else if self.holder_tx.to_countersigner_value_sat >= HTLC_VALUE_SAT {
                    if self.holder_tx.received_htlcs.len() >= MAX_HTLCS as usize {
                        return Ok(());
                    }
                    self.holder_tx.to_countersigner_value_sat -= HTLC_VALUE_SAT;
                    self.holder_tx.received_htlcs.push(HTLCInfo2 {
                        value_sat: HTLC_VALUE_SAT,
                        payment_hash,
                        cltv_expiry,
                    });
                }
            }
            Action::FulfillHtlc(htlc_idx, is_offered) => {
                if !self.is_current_validated {
                    self.validate_current_holder()?;
                    self.is_current_validated = true;
                }
                if is_offered {
                    if self.holder_tx.offered_htlcs.is_empty() {
                        return Ok(());
                    }
                    let idx = htlc_idx as usize % self.holder_tx.offered_htlcs.len();
                    let htlc = self.holder_tx.offered_htlcs.remove(idx);
                    self.holder_tx.to_countersigner_value_sat += htlc.value_sat;
                } else {
                    if self.holder_tx.received_htlcs.is_empty() {
                        return Ok(());
                    }
                    let idx = htlc_idx as usize % self.holder_tx.received_htlcs.len();
                    let htlc = self.holder_tx.received_htlcs.remove(idx);
                    self.holder_tx.to_broadcaster_value_sat += htlc.value_sat;
                }
            }
            Action::RevokeOld(count) => {
                if count >= 1 && self.holder_commitment_number > count as u64 {
                    self.revoke_previous(self.holder_commitment_number - count as u64)?;
                }
            }
            Action::BadRevokeFuture(count) =>
                if count > 0 {
                    self.revoke_previous(self.holder_commitment_number + count as u64)?;
                },
            Action::SignCounterparty() => {
                self.sign_counterparty(self.cp_commitment_number + 1)?;
            }
            Action::ValidateCounterpartyRevocation() => {
                self.validate_cp_revocation(self.cp_commitment_number)?;
                self.cp_commitment_number += 1;
            }
            Action::ValidateOldCounterpartyRevocation(count) => {
                if count >= 1 && self.cp_commitment_number > count as u64 {
                    self.validate_cp_revocation(self.cp_commitment_number - count as u64)?;
                }
            }
            Action::BadValidateCounterpartyRevocationFuture(count) =>
                if count > 0 {
                    self.validate_cp_revocation(self.cp_commitment_number + count as u64)?;
                },
        }
        Ok(())
    }

    fn cp_per_commitment_secret(&self, commitment_number: u64) -> secp256k1::SecretKey {
        match self.policy_mode {
            PolicyMode::Permissive => self.dummy_secret,
            PolicyMode::Enforcing => {
                let secret = build_commitment_secret(
                    &self.cp_commitment_seed,
                    INITIAL_COMMITMENT_NUMBER - commitment_number,
                );
                secp256k1::SecretKey::from_slice(&secret).expect("valid commitment secret")
            }
        }
    }

    fn cp_per_commitment_point(&self, commitment_number: u64) -> secp256k1::PublicKey {
        match self.policy_mode {
            PolicyMode::Permissive => self.dummy_point,
            PolicyMode::Enforcing => secp256k1::PublicKey::from_secret_key(
                &secp256k1::Secp256k1::signing_only(),
                &self.cp_per_commitment_secret(commitment_number),
            ),
        }
    }

    fn validate_cp_revocation(&mut self, commitment_number: u64) -> Result<(), Status> {
        let secret = self.cp_per_commitment_secret(commitment_number);
        self.node.with_channel(&self.channel_id, |chan| {
            chan.validate_counterparty_revocation(commitment_number, &secret)
        })?;
        Ok(())
    }

    fn revoke_previous(&mut self, commitment_number: u64) -> Result<(), Status> {
        self.node.with_channel(&self.channel_id, |chan| {
            chan.revoke_previous_holder_commitment(commitment_number)?;
            Ok(())
        })?;
        Ok(())
    }

    fn validate_current_holder(&mut self) -> Result<(), Status> {
        self.node.with_channel(&self.channel_id, |chan| {
            let tx = &self.holder_tx;
            let htlc_sigs = (0..tx.offered_htlcs.len() + tx.received_htlcs.len())
                .map(|_| self.dummy_sig.clone())
                .collect::<Vec<_>>();
            chan.validate_holder_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                self.holder_commitment_number,
                tx.feerate_per_kw,
                tx.to_broadcaster_value_sat - self.fee,
                tx.to_countersigner_value_sat,
                tx.offered_htlcs.clone(),
                tx.received_htlcs.clone(),
                &self.dummy_sig,
                &htlc_sigs,
            )
        })
    }

    fn sign_counterparty(&mut self, commitment_number: u64) -> Result<(), Status> {
        let remote_per_commitment_point = self.cp_per_commitment_point(commitment_number);
        self.node.with_channel(&self.channel_id, |chan| {
            let tx = &self.holder_tx;
            // The balance arguments are per party, not per role, so they are not swapped.
            // The HTLC lists are per role: the counterparty broadcasts, so it offers what the
            // holder receives.
            chan.sign_counterparty_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                &remote_per_commitment_point,
                commitment_number,
                tx.feerate_per_kw,
                tx.to_broadcaster_value_sat - self.fee,
                tx.to_countersigner_value_sat,
                tx.received_htlcs.clone(),
                tx.offered_htlcs.clone(),
            )?;
            Ok(())
        })
    }

    /// Map fuzz input to a CLTV expiry that satisfies policy when enforcing.
    fn htlc_cltv_expiry(&self, cltv_expiry: u8) -> u32 {
        if self.policy_mode == PolicyMode::Permissive {
            return cltv_expiry as u32;
        }
        let height = self.node.get_tracker().height();
        (cltv_expiry as u32).clamp(height + self.min_cltv_delay, height + self.max_cltv_delay)
    }
}

pub(crate) fn is_bad_action(action: &Action) -> bool {
    matches!(
        action,
        Action::BadRevokeFuture(count) if *count > 0
    ) || matches!(
        action,
        Action::BadValidateCounterpartyRevocationFuture(count) if *count > 0
    )
}

fn classify_enforcing_error(status: Status) -> RunOutcome {
    if is_expected_policy_status(&status) {
        RunOutcome::ExpectedPolicyError
    } else {
        RunOutcome::Unexpected(status)
    }
}

/// Policy statuses as `vls-core` builds them.
///
/// `ValidationErrorKind::Policy` becomes [`Code::FailedPrecondition`] whose message contains
/// `"policy failure:"`. `ValidationErrorKind::TemporaryPolicy` becomes [`Code::Temporary`]
/// with the inner message only: the `"temporary policy failure:"` prefix is not stored on
/// the [`Status`]. [`Code::Temporary`] is not used for anything else.
///
/// Other codes, including [`Code::InvalidArgument`] and non-policy failed-precondition
/// messages (`"transaction format:"`, `"script format:"`, …), are not expected fuzz noise.
pub(crate) fn is_expected_policy_status(status: &Status) -> bool {
    match status.code() {
        Code::FailedPrecondition => status.message().contains("policy failure:"),
        Code::Temporary => true,
        _ => false,
    }
}

fn make_channel_setup(mode: PolicyMode) -> lightning_signer::channel::ChannelSetup {
    let mut setup = make_test_channel_setup();
    if mode == PolicyMode::Enforcing {
        // Fund the counterparty side so received HTLCs can be exercised after commit 0.
        setup.push_value_msat = ENFORCING_PUSH_SAT * 1000;
    }
    setup
}

/// Channel value used by the test channel setup and this harness.
pub(crate) const CHANNEL_VALUE_SAT: u64 = 3_000_000;

/// Counterparty balance at open, enough for 50 concurrent 2_000 sat received HTLCs.
pub(crate) const ENFORCING_PUSH_SAT: u64 = 100_000;

/// Initial holder commitment balances in the harness oracle (sat, before fee deduction in validate).
fn initial_holder_tx_balances(mode: PolicyMode) -> (u64, u64) {
    match mode {
        PolicyMode::Permissive => (CHANNEL_VALUE_SAT, 0),
        PolicyMode::Enforcing => (CHANNEL_VALUE_SAT - ENFORCING_PUSH_SAT, ENFORCING_PUSH_SAT),
    }
}

pub(crate) fn make_policy(mode: PolicyMode) -> SimplePolicy {
    let mut policy = make_simple_policy(bitcoin::Network::Testnet, OptionizedSimplePolicy::new());
    if mode == PolicyMode::Permissive {
        policy.filter = PolicyFilter::new_permissive();
    }
    policy
}

fn init(mode: PolicyMode, policy: SimplePolicy) -> (Arc<Node>, ChannelId) {
    let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
    node.set_validator_factory(Arc::new(SimpleValidatorFactory::new_with_policy(policy)));
    let channel_id = init_channel(make_channel_setup(mode), node.clone());
    (node, channel_id)
}

// these need `RUSTFLAGS=--cfg=fuzzing cargo test` to work
#[cfg(test)]
mod tests {
    use super::*;

    fn revoke_old_bug_actions() -> Vec<Action> {
        vec![
            Action::Revoke,
            Action::Revoke,
            Action::Revoke,
            Action::ValidateHolder(),
            Action::RevokeOld(2),
            Action::Revoke,
        ]
    }

    mod permissive {
        use super::*;

        #[test]
        fn test_run() {
            let mut channel_fuzz = ChannelFuzz::new();
            channel_fuzz
                .run(vec![
                    Action::AddHtlc { cltv_expiry: 10, is_offered: true },
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                ])
                .unwrap();
            assert_eq!(channel_fuzz.holder_commitment_number, 1);
            assert_eq!(channel_fuzz.cp_commitment_number, 1);
        }

        #[test]
        fn test_reproduce_revoke_old_bug() {
            let mut channel_fuzz = ChannelFuzz::new();
            channel_fuzz.run(revoke_old_bug_actions()).unwrap();
        }

        #[test]
        fn test_bad_validate_counterparty_revocation_future_does_not_fail_run() {
            // Permissive policy may accept this or return a policy status. Either way the
            // permissive target keeps going; only a non-policy error fails the run.
            let mut channel_fuzz = ChannelFuzz::new();
            channel_fuzz
                .run(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::BadValidateCounterpartyRevocationFuture(1),
                ])
                .expect("permissive bad action must not fail the run");
        }

        #[test]
        fn test_bad_revoke_future_does_not_fail_run() {
            // Under the permissive filter this often returns Ok: policy_err! does not return,
            // and the secret is released. That success is non-fatal for this target.
            let mut channel_fuzz = ChannelFuzz::new();
            channel_fuzz
                .run(vec![Action::ValidateHolder(), Action::Revoke, Action::BadRevokeFuture(1)])
                .expect("permissive bad action must not fail the run");
        }

        #[test]
        fn test_offered_htlc_keeps_balance_above_fee() {
            let mut channel_fuzz = ChannelFuzz::new();
            channel_fuzz.holder_tx.to_broadcaster_value_sat = channel_fuzz.fee + HTLC_VALUE_SAT;
            channel_fuzz
                .apply_action(Action::AddHtlc { cltv_expiry: 10, is_offered: true })
                .unwrap();
            assert_eq!(channel_fuzz.holder_tx.to_broadcaster_value_sat, channel_fuzz.fee);
            assert_eq!(channel_fuzz.holder_tx.offered_htlcs.len(), 1);
            // Another add would make `to_broadcaster_value_sat - fee` underflow.
            channel_fuzz
                .apply_action(Action::AddHtlc { cltv_expiry: 10, is_offered: true })
                .unwrap();
            assert_eq!(channel_fuzz.holder_tx.offered_htlcs.len(), 1);
            assert_eq!(channel_fuzz.holder_tx.to_broadcaster_value_sat, channel_fuzz.fee);
            channel_fuzz.apply_action(Action::ValidateHolder()).unwrap();
        }
    }

    mod enforcing {
        use super::*;
        use std::fs;
        use std::path::Path;

        #[test]
        fn test_checked_in_seeds_match_encoder() {
            use crate::seeds::enforcing_channel_seeds;

            let seeds_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/channel_enforcing");
            let seeds = enforcing_channel_seeds();
            // CI copies every file in the directory, so undeclared leftovers would be fuzzed too.
            let mut on_disk: Vec<String> = fs::read_dir(&seeds_dir)
                .expect("read seeds dir")
                .map(|entry| entry.expect("seed entry").file_name().into_string().unwrap())
                .collect();
            on_disk.sort();
            let mut declared: Vec<String> =
                seeds.iter().map(|(name, _)| name.to_string()).collect();
            declared.sort();
            assert_eq!(on_disk, declared, "seed files differ from `enforcing_channel_seeds`");
            for (name, _) in seeds {
                let path = seeds_dir.join(name);
                let bytes = fs::read(&path).unwrap_or_else(|err| {
                    panic!("seed {name} at {} missing: {err}", path.display())
                });
                let decoded = decode_fuzz_actions(&bytes)
                    .unwrap_or_else(|| panic!("seed {name} at {} did not decode", path.display()));
                let reencoded = encode_fuzz_actions(&decoded);
                assert_eq!(
                    reencoded, bytes,
                    "seed {name} is stale; run `cargo run --bin gen_corpus`"
                );
            }
        }

        #[test]
        fn test_classify_enforcing_error() {
            assert_eq!(
                classify_enforcing_error(Status::failed_precondition(
                    "policy failure: validate_holder_commitment_tx: channel is closing",
                )),
                RunOutcome::ExpectedPolicyError,
            );
            // TemporaryPolicy is stored without the "temporary policy failure:" prefix.
            assert_eq!(
                classify_enforcing_error(Status::temporary(
                    "ensure_funding_buried_and_unspent: tried commitment 1 when funding is not buried",
                )),
                RunOutcome::ExpectedPolicyError,
            );
            assert_eq!(
                classify_enforcing_error(Status::invalid_argument("channel not ready")),
                RunOutcome::Unexpected(Status::invalid_argument("channel not ready")),
            );
            assert_eq!(
                classify_enforcing_error(Status::failed_precondition(
                    "transaction format: decode_commitment_tx: bad commitment version: 3",
                )),
                RunOutcome::Unexpected(Status::failed_precondition(
                    "transaction format: decode_commitment_tx: bad commitment version: 3",
                )),
            );
            assert_eq!(
                classify_enforcing_error(Status::internal(
                    "bad action succeeded when policy error was expected",
                )),
                RunOutcome::Unexpected(Status::internal(
                    "bad action succeeded when policy error was expected",
                )),
            );
        }

        #[test]
        fn test_fuzz_input_roundtrip() {
            let sequences = [
                vec![],
                vec![Action::ValidateHolder(), Action::Revoke],
                vec![Action::FulfillHtlc(0, false)],
                vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                    Action::ValidateHolder(),
                    Action::FulfillHtlc(0, false),
                    Action::ValidateHolder(),
                    Action::Revoke,
                ],
            ];
            for actions in sequences {
                let bytes = encode_fuzz_actions(&actions);
                let decoded = decode_fuzz_actions(&bytes).expect("decode");
                assert_eq!(decoded, actions, "bytes={bytes:?}");
            }
        }

        #[test]
        fn test_init() {
            let channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert!(!channel_fuzz.channel_id.as_slice().is_empty());
        }

        #[test]
        fn test_empty_commitment_cycle_happy_path() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::ValidateHolder(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_commitment_number, 2);
        }

        #[test]
        fn test_happy_path_with_received_htlc() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                    Action::ValidateHolder(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_commitment_number, 2);
            assert_eq!(channel_fuzz.holder_tx.received_htlcs.len(), 1);
        }

        #[test]
        fn test_fulfill_received_htlc_happy_path() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                    Action::ValidateHolder(),
                    Action::FulfillHtlc(0, false),
                    Action::ValidateHolder(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert!(channel_fuzz.holder_tx.received_htlcs.is_empty());
            assert_eq!(channel_fuzz.holder_commitment_number, 2);
        }

        #[test]
        fn test_offered_htlc_happy_path() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                    Action::ValidateHolder(),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.offered_htlcs.len(), 1);
        }

        #[test]
        fn test_fulfill_offered_htlc_happy_path() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            let countersigner_before = channel_fuzz.holder_tx.to_countersigner_value_sat;
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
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
                ]),
                RunOutcome::Completed,
            );
            assert!(channel_fuzz.holder_tx.offered_htlcs.is_empty());
            assert_eq!(
                channel_fuzz.holder_tx.to_countersigner_value_sat,
                countersigner_before + 2_000
            );
        }

        #[test]
        fn test_offered_and_received_htlcs_together() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                    Action::AddHtlc { cltv_expiry: 30, is_offered: false },
                    Action::AddHtlc { cltv_expiry: 40, is_offered: true },
                    Action::ValidateHolder(),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                    Action::FulfillHtlc(1, true),
                    Action::FulfillHtlc(0, false),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.offered_htlcs.len(), 1);
            assert!(channel_fuzz.holder_tx.received_htlcs.is_empty());
        }

        #[test]
        fn test_rejects_unregistered_offered_htlc() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![Action::ValidateHolder(), Action::Revoke]),
                RunOutcome::Completed,
            );
            // Bypass AddHtlc so no keysend is registered for this hash.
            channel_fuzz.holder_tx.to_broadcaster_value_sat -= 2_000;
            channel_fuzz.holder_tx.offered_htlcs.push(HTLCInfo2 {
                value_sat: 2_000,
                payment_hash: PaymentHash([0xee; 32]),
                cltv_expiry: channel_fuzz.htlc_cltv_expiry(20),
            });
            assert_eq!(
                channel_fuzz.run_enforcing(vec![Action::ValidateHolder()]),
                RunOutcome::ExpectedPolicyError,
            );
        }

        #[test]
        fn test_offered_htlc_skips_when_balance_cannot_cover_fee() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            channel_fuzz.holder_tx.to_broadcaster_value_sat = channel_fuzz.fee + HTLC_VALUE_SAT - 1;
            let balance = channel_fuzz.holder_tx.to_broadcaster_value_sat;
            assert_eq!(
                channel_fuzz
                    .run_enforcing(vec![Action::AddHtlc { cltv_expiry: 10, is_offered: true }]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.to_broadcaster_value_sat, balance);
            assert!(channel_fuzz.holder_tx.offered_htlcs.is_empty());
        }

        #[test]
        fn test_offered_htlc_invoice_cap_does_not_fail_run() {
            use lightning_signer::node::Node;
            use lightning_signer::policy::MAX_INVOICES;

            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            let balance = channel_fuzz.holder_tx.to_broadcaster_value_sat;
            {
                let mut state = channel_fuzz.node.get_state();
                for i in 0..MAX_INVOICES {
                    let mut hash = [0u8; 32];
                    hash[8..16].copy_from_slice(&(i as u64).to_be_bytes());
                    let payment_hash = PaymentHash(hash);
                    let (payment_state, _) = Node::payment_state_from_keysend(
                        channel_fuzz.dummy_point,
                        payment_hash,
                        HTLC_VALUE_SAT * 1000,
                        std::time::Duration::from_secs(0),
                    )
                    .unwrap();
                    state.invoices.insert(payment_hash, payment_state);
                }
            }
            assert_eq!(
                channel_fuzz
                    .run_enforcing(vec![Action::AddHtlc { cltv_expiry: 10, is_offered: true }]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.to_broadcaster_value_sat, balance);
            assert!(channel_fuzz.holder_tx.offered_htlcs.is_empty());
        }

        #[test]
        fn test_clamps_low_cltv() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 0, is_offered: false },
                    Action::ValidateHolder(),
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.received_htlcs.len(), 1);
            let height = channel_fuzz.node.get_tracker().height();
            let min_cltv = height + channel_fuzz.min_cltv_delay;
            assert_eq!(channel_fuzz.holder_tx.received_htlcs[0].cltv_expiry, min_cltv);
        }

        #[test]
        fn test_rejects_initial_commitment_with_htlc() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                    Action::ValidateHolder(),
                ]),
                RunOutcome::ExpectedPolicyError,
            );
        }

        #[test]
        fn test_counterparty_commitment_cycle_happy_path() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.cp_commitment_number, 2);
        }

        #[test]
        fn test_counterparty_cycle_with_received_htlcs() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                    Action::AddHtlc { cltv_expiry: 30, is_offered: false },
                    Action::AddHtlc { cltv_expiry: 40, is_offered: false },
                    Action::ValidateHolder(),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                    Action::FulfillHtlc(1, false),
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                ]),
                RunOutcome::Completed,
            );
            assert_eq!(channel_fuzz.holder_tx.received_htlcs.len(), 2);
            assert_eq!(channel_fuzz.holder_commitment_number, 3);
            assert_eq!(channel_fuzz.cp_commitment_number, 2);
        }

        #[test]
        fn test_counterparty_revocation_requires_next_commitment_signed() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![Action::ValidateCounterpartyRevocation()]),
                RunOutcome::ExpectedPolicyError,
            );
            assert_eq!(channel_fuzz.cp_commitment_number, 0);
        }

        #[test]
        fn test_old_counterparty_revocation_retry() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::SignCounterparty(),
                    Action::ValidateCounterpartyRevocation(),
                    Action::ValidateOldCounterpartyRevocation(1),
                ]),
                RunOutcome::Completed,
            );
        }

        #[test]
        fn test_bad_revoke_future_returns_policy_error() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::BadRevokeFuture(1),
                ]),
                RunOutcome::ExpectedPolicyError,
            );
        }

        #[test]
        fn test_bad_validate_counterparty_revocation_future_returns_policy_error() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::BadValidateCounterpartyRevocationFuture(1),
                ]),
                RunOutcome::ExpectedPolicyError,
            );
        }

        #[test]
        fn test_stops_on_first_error() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            assert_eq!(
                channel_fuzz.run_enforcing(vec![
                    Action::ValidateHolder(),
                    Action::Revoke,
                    Action::ValidateCounterpartyRevocation(),
                    Action::Revoke,
                ]),
                RunOutcome::ExpectedPolicyError,
            );
            assert_eq!(channel_fuzz.holder_commitment_number, 1);
        }

        #[test]
        fn test_reproduce_revoke_old_bug() {
            let mut channel_fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
            // Regression for !686: must not crash (Unexpected) under enforcing policy.
            assert_eq!(channel_fuzz.run_enforcing(revoke_old_bug_actions()), RunOutcome::Completed,);
        }
    }
}
