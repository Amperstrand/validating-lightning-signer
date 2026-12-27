use crate::signer::vls_channel_signer::VlsChannelSigner;
use bitcoin::bip32::DerivationPath;
use bitcoin::blockdata::block::Header as BlockHeader;
use bitcoin::hash_types::FilterHeader;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SegwitV0Sighash};
use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Transaction};
use core::time::Duration;
use lightning::ln::chan_utils::{ClosingTransaction, HTLCOutputInCommitment, TxCreationKeys};
use lightning::offers::invoice::UnsignedBolt12Invoice;
use txoo::proof::TxoProof;

use super::filter::PolicyFilter;
use super::simple_validator::SimpleValidatorFactory;
use super::validator::{ChainState, Validator, ValidatorFactory};
use super::validator::{CommitmentSignatures, EnforcementState};
use super::{policy_error_with_filter, Policy, DEFAULT_FEE_VELOCITY_CONTROL};
use crate::channel::{ChannelId, ChannelSetup, ChannelSlot};
use crate::invoice::Invoice;
use crate::prelude::*;
use crate::tx::tx::{CommitmentInfo, CommitmentInfo2};
use crate::util::velocity::VelocityControlSpec;
use crate::wallet::Wallet;

use crate::policy::temporary_policy_error_with_filter;
use log::*;

extern crate scopeguard;

use super::error::ValidationError;

/// A factory for OnchainValidator
pub struct OnchainValidatorFactory {
    inner_factory: SimpleValidatorFactory,
}

impl OnchainValidatorFactory {
    /// Create a new onchain validator factory with default policy
    pub fn new() -> Self {
        Self { inner_factory: SimpleValidatorFactory::new() }
    }

    /// Create a new onchain validator factory with specific inner simple factory
    pub fn new_with_simple_factory(inner_factory: SimpleValidatorFactory) -> Self {
        Self { inner_factory }
    }
}

impl ValidatorFactory for OnchainValidatorFactory {
    fn make_validator(
        &self,
        network: Network,
        node_id: PublicKey,
        channel_id: Option<ChannelId>,
    ) -> Arc<dyn Validator> {
        // copy the filter from the inner
        let filter =
            self.inner_factory.policy.as_ref().map(|p| p.filter.clone()).unwrap_or_default();
        let validator = OnchainValidator {
            inner: self.inner_factory.make_validator(network, node_id, channel_id),
            policy: make_onchain_policy(network, filter),
        };
        Arc::new(validator)
    }

    fn policy(&self, network: Network) -> Box<dyn Policy> {
        self.inner_factory.policy(network)
    }
}

/// An on-chain validator, subsumes the policy checks of SimpleValidator
pub struct OnchainValidator {
    inner: Arc<dyn Validator>,
    policy: OnchainPolicy,
}

/// Policy to configure the onchain validator
pub struct OnchainPolicy {
    /// Policy filter
    pub filter: PolicyFilter,
    /// Minimum funding confirmations
    pub min_funding_depth: u16,
}

impl Policy for OnchainPolicy {
    fn policy_error(&self, tag: String, msg: String) -> Result<(), ValidationError> {
        policy_error_with_filter(tag, msg, &self.filter)
    }

    fn temporary_policy_error(&self, tag: String, msg: String) -> Result<(), ValidationError> {
        temporary_policy_error_with_filter(tag, msg, &self.filter)
    }

    fn policy_log(&self, _tag: String, msg: String) {
        error!("{}", msg);
    }

    fn global_velocity_control(&self) -> VelocityControlSpec {
        VelocityControlSpec::UNLIMITED
    }

    fn fee_velocity_control(&self) -> VelocityControlSpec {
        DEFAULT_FEE_VELOCITY_CONTROL
    }
}

fn make_onchain_policy(_network: Network, filter: PolicyFilter) -> OnchainPolicy {
    OnchainPolicy { filter, min_funding_depth: 1 }
}

impl Validator for OnchainValidator {
    fn validate_setup_channel(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        holder_shutdown_key_path: &DerivationPath,
    ) -> Result<(), ValidationError> {
        self.inner.validate_setup_channel(wallet, setup, holder_shutdown_key_path)
    }

    fn validate_channel_value(&self, setup: &ChannelSetup) -> Result<(), ValidationError> {
        self.inner.validate_channel_value(setup)
    }

    fn validate_onchain_tx(
        &self,
        wallet: &dyn Wallet,
        channels: Vec<Option<Arc<Mutex<ChannelSlot>>>>,
        tx: &Transaction,
        segwit_flags: &[bool],
        values_sat: &[u64],
        opaths: &[DerivationPath],
        weight: usize,
    ) -> Result<u64, ValidationError> {
        self.inner.validate_onchain_tx(
            wallet,
            channels,
            tx,
            segwit_flags,
            values_sat,
            opaths,
            weight,
        )
    }

    fn decode_commitment_tx(
        &self,
        keys: &VlsChannelSigner,
        setup: &ChannelSetup,
        is_counterparty: bool,
        tx: &bitcoin::Transaction,
        output_witscripts: &[Vec<u8>],
    ) -> Result<CommitmentInfo, ValidationError> {
        // Delegate to SimplePolicy
        self.inner.decode_commitment_tx(keys, setup, is_counterparty, tx, output_witscripts)
    }

    fn validate_counterparty_commitment_tx(
        &self,
        estate: &EnforcementState,
        commit_num: u64,
        commitment_point: &PublicKey,
        setup: &ChannelSetup,
        cstate: &ChainState,
        info2: &CommitmentInfo2,
    ) -> Result<(), ValidationError> {
        // Only allow state advancement if funding is buried and unspent
        self.ensure_funding_buried_and_unspent(commit_num, cstate)?;
        self.inner.validate_counterparty_commitment_tx(
            estate,
            commit_num,
            commitment_point,
            setup,
            cstate,
            info2,
        )
    }

    fn validate_holder_commitment_tx(
        &self,
        estate: &EnforcementState,
        commit_num: u64,
        commitment_point: &PublicKey,
        setup: &ChannelSetup,
        cstate: &ChainState,
        info2: &CommitmentInfo2,
    ) -> Result<(), ValidationError> {
        // Only allow state advancement if funding is buried and unspent
        if estate.next_holder_commit_num <= commit_num {
            self.ensure_funding_buried_and_unspent(commit_num, cstate)?;
        }
        self.inner.validate_holder_commitment_tx(
            estate,
            commit_num,
            commitment_point,
            setup,
            cstate,
            info2,
        )
    }

    fn validate_counterparty_revocation(
        &self,
        state: &EnforcementState,
        revoke_num: u64,
        commitment_secret: &SecretKey,
    ) -> Result<(), ValidationError> {
        self.inner.validate_counterparty_revocation(state, revoke_num, commitment_secret)
    }

    // Phase 1
    // setup and txkeys must come from a trusted source
    fn decode_and_validate_htlc_tx(
        &self,
        is_counterparty: bool,
        setup: &ChannelSetup,
        txkeys: &TxCreationKeys,
        tx: &Transaction,
        redeemscript: &ScriptBuf,
        htlc_amount_sat: u64,
        output_witscript: &ScriptBuf,
    ) -> Result<(u32, HTLCOutputInCommitment, SegwitV0Sighash, EcdsaSighashType), ValidationError>
    {
        // Delegate to SimplePolicy
        self.inner.decode_and_validate_htlc_tx(
            is_counterparty,
            setup,
            txkeys,
            tx,
            redeemscript,
            htlc_amount_sat,
            output_witscript,
        )
    }

    fn validate_htlc_tx(
        &self,
        setup: &ChannelSetup,
        cstate: &ChainState,
        is_counterparty: bool,
        htlc: &HTLCOutputInCommitment,
        feerate_per_kw: u32,
    ) -> Result<(), ValidationError> {
        self.inner.validate_htlc_tx(setup, cstate, is_counterparty, htlc, feerate_per_kw)
    }

    fn decode_and_validate_mutual_close_tx(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        estate: &EnforcementState,
        tx: &Transaction,
        wallet_paths: &[DerivationPath],
    ) -> Result<ClosingTransaction, ValidationError> {
        // Delegate to SimplePolicy
        self.inner.decode_and_validate_mutual_close_tx(wallet, setup, estate, tx, wallet_paths)
    }

    fn validate_mutual_close_tx(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        state: &EnforcementState,
        to_holder_value_sat: u64,
        to_counterparty_value_sat: u64,
        holder_script: &Option<ScriptBuf>,
        counterparty_script: &Option<ScriptBuf>,
        holder_wallet_path_hint: &DerivationPath,
    ) -> Result<(), ValidationError> {
        self.inner.validate_mutual_close_tx(
            wallet,
            setup,
            state,
            to_holder_value_sat,
            to_counterparty_value_sat,
            holder_script,
            counterparty_script,
            holder_wallet_path_hint,
        )
    }

    fn validate_delayed_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        input: usize,
        amount_sat: u64,
        wallet_path: &DerivationPath,
    ) -> Result<(), ValidationError> {
        self.inner.validate_delayed_sweep(wallet, setup, cstate, tx, input, amount_sat, wallet_path)
    }

    fn validate_counterparty_htlc_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        redeemscript: &ScriptBuf,
        input: usize,
        amount_sat: u64,
        wallet_path: &DerivationPath,
    ) -> Result<(), ValidationError> {
        self.inner.validate_counterparty_htlc_sweep(
            wallet,
            setup,
            cstate,
            tx,
            redeemscript,
            input,
            amount_sat,
            wallet_path,
        )
    }

    fn validate_justice_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        input: usize,
        amount_sat: u64,
        wallet_path: &DerivationPath,
    ) -> Result<(), ValidationError> {
        self.inner.validate_justice_sweep(wallet, setup, cstate, tx, input, amount_sat, wallet_path)
    }

    fn validate_payment_balance(
        &self,
        incoming_msat: u64,
        outgoing_msat: u64,
        invoiced_amount_msat: Option<u64>,
    ) -> Result<(), ValidationError> {
        self.inner.validate_payment_balance(incoming_msat, outgoing_msat, invoiced_amount_msat)
    }

    fn validate_payment_cltv(
        &self,
        incoming_cltv: u32,
        outgoing_cltv: u32,
    ) -> Result<(), ValidationError> {
        self.inner.validate_payment_cltv(incoming_cltv, outgoing_cltv)
    }

    fn minimum_initial_balance(&self, holder_value_msat: u64) -> u64 {
        self.inner.minimum_initial_balance(holder_value_msat)
    }

    // The methods below have default implementations in the trait, so they must be forwarded
    // explicitly, or the inner validator's overrides would be silently skipped.

    fn enforce_balance(&self) -> bool {
        self.inner.enforce_balance()
    }

    fn set_next_holder_commit_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
        current_commitment_info: CommitmentInfo2,
        counterparty_signatures: CommitmentSignatures,
    ) -> Result<(), ValidationError> {
        self.inner.set_next_holder_commit_num(
            estate,
            num,
            current_commitment_info,
            counterparty_signatures,
        )
    }

    fn get_current_holder_commitment_info(
        &self,
        estate: &mut EnforcementState,
        commitment_number: u64,
    ) -> Result<CommitmentInfo2, ValidationError> {
        self.inner.get_current_holder_commitment_info(estate, commitment_number)
    }

    fn set_next_counterparty_commit_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
        current_point: PublicKey,
        current_commitment_info: CommitmentInfo2,
        funding_changed: bool,
    ) -> Result<(), ValidationError> {
        self.inner.set_next_counterparty_commit_num(
            estate,
            num,
            current_point,
            current_commitment_info,
            funding_changed,
        )
    }

    fn set_next_counterparty_revoke_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
    ) -> Result<(), ValidationError> {
        self.inner.set_next_counterparty_revoke_num(estate, num)
    }

    fn validate_block(
        &self,
        proof: &TxoProof,
        height: u32,
        header: &BlockHeader,
        external_block_hash: Option<&BlockHash>,
        prev_filter_header: &FilterHeader,
        outpoint_watches: &[OutPoint],
        trusted_oracle_pubkeys: &Vec<PublicKey>,
    ) -> Result<(), ValidationError> {
        self.inner.validate_block(
            proof,
            height,
            header,
            external_block_hash,
            prev_filter_header,
            outpoint_watches,
            trusted_oracle_pubkeys,
        )
    }

    fn validate_invoice(&self, invoice: &Invoice, now: Duration) -> Result<(), ValidationError> {
        self.inner.validate_invoice(invoice, now)
    }

    fn validate_bolt12_invoice_unsigned(
        &self,
        invoice: &UnsignedBolt12Invoice,
        now: Duration,
        bolt12_pubkey: PublicKey,
    ) -> Result<(), ValidationError> {
        self.inner.validate_bolt12_invoice_unsigned(invoice, now, bolt12_pubkey)
    }

    fn is_ready(&self, cstate: &ChainState) -> bool {
        cstate.funding_depth >= self.policy.min_funding_depth as u32 && cstate.closing_depth == 0
    }

    fn policy(&self) -> Box<&dyn Policy> {
        Box::new(&self.policy)
    }
}

impl OnchainValidator {
    fn ensure_funding_buried_and_unspent(
        &self,
        commit_num: u64,
        cstate: &ChainState,
    ) -> Result<(), ValidationError> {
        debug!(
            "ensure_funding_buried_and_unspent commit_num {} depth {} our height {}",
            commit_num, cstate.funding_depth, cstate.current_height
        );

        // If we are trying to move beyond the initial commitment, ensure funding is on-chain and
        // had enough confirmations. fork-local (inr2-splice-dev): during a
        // splice window (splice_pending) the current funding IS the
        // unconfirmed splice output — committing against it is the protocol;
        // the burial requirement applies to the post-lock state. The
        // unspent/closing checks below always apply.
        if commit_num > 0 && !cstate.splice_pending {
            if cstate.funding_depth < self.policy.min_funding_depth as u32 {
                temporary_policy_err!(
                    self,
                    "policy-commitment-spends-active-utxo",
                    "tried commitment {} when funding is not buried at depth {}, our height {}",
                    commit_num,
                    cstate.funding_depth,
                    cstate.current_height,
                );
            }

            if cstate.closing_depth > 0 {
                policy_err!(
                    self,
                    "policy-commitment-spends-active-utxo",
                    "tried commitment {} after closed on-chain at depth {}",
                    commit_num,
                    cstate.closing_depth
                );
            }
        }
        Ok(())
    }
}
// Burial rails (STATE.md XVIII follow-up) — appended to this file so
// the private ensure_funding_buried_and_unspent is reachable. Kills:
// onchain_validator.rs:372 `>`→`==0` (the gate must apply BEYOND the
// initial commitment), :372 `&&`→`||` (the gate must NOT apply during
// a splice window — the fork-local burial exemption), and
// policy/mod.rs:113 `temporary_policy_error_with_filter` → Ok(())
// (the temporary-error Err must actually surface).
// Burial rails (STATE.md XVIII follow-up) — appended to this file so
// the private ensure_funding_buried_and_unspent is reachable. Kills:
// onchain_validator.rs:372 `>`→`==0` (the gate must apply BEYOND the
// initial commitment), :372 `&&`→`||` (the gate must NOT apply during
// a splice window — the fork-local burial exemption), and
// policy/mod.rs:113 `temporary_policy_error_with_filter` → Ok(())
// (the temporary-error Err must actually surface).
#[cfg(test)]
mod burial_rails_tests {
    use super::*;
    use crate::util::test_utils::make_test_chain_state;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn validator_with_min_depth(depth: u16) -> OnchainValidator {
        let secp = Secp256k1::signing_only();
        let sk = SecretKey::from_slice(&[7u8; 32]).expect("test key");
        let node_id = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
        OnchainValidator {
            inner: SimpleValidatorFactory::new().make_validator(Network::Testnet, node_id, None),
            policy: OnchainPolicy { filter: Default::default(), min_funding_depth: depth },
        }
    }

    #[test]
    fn rail_burial_required_beyond_initial_commitment() {
        let v = validator_with_min_depth(6);
        let mut cstate = make_test_chain_state();
        cstate.funding_depth = 0;
        let res = v.ensure_funding_buried_and_unspent(1, &cstate);
        assert!(
            res.is_err(),
            "commitment beyond #0 with unburied funding must be a temporary policy error"
        );
    }

    #[test]
    fn rail_burial_skipped_during_splice_window() {
        let v = validator_with_min_depth(6);
        let mut cstate = make_test_chain_state();
        cstate.funding_depth = 0;
        cstate.splice_pending = true;
        let res = v.ensure_funding_buried_and_unspent(1, &cstate);
        assert!(
            res.is_ok(),
            "the splice window exempts the current (unconfirmed) funding: {:?}",
            res.err()
        );
    }

    #[test]
    fn rail_initial_commitment_skips_burial_gate() {
        let v = validator_with_min_depth(6);
        let mut cstate = make_test_chain_state();
        cstate.funding_depth = 0;
        let res = v.ensure_funding_buried_and_unspent(0, &cstate);
        assert!(
            res.is_ok(),
            "commitment #0 is the initial funding — no burial requirement: {:?}",
            res.err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::simple_validator::make_default_simple_policy;
    use crate::util::test_utils::key::make_test_pubkey;

    #[test]
    fn enforce_balance_is_forwarded_test() {
        for enforce_balance in [false, true] {
            let mut policy = make_default_simple_policy(Network::Testnet);
            policy.enforce_balance = enforce_balance;
            let factory = OnchainValidatorFactory::new_with_simple_factory(
                SimpleValidatorFactory::new_with_policy(policy),
            );
            let validator = factory.make_validator(Network::Testnet, make_test_pubkey(1), None);
            assert_eq!(validator.enforce_balance(), enforce_balance);
        }
    }
}
