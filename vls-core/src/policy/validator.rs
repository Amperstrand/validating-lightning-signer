extern crate scopeguard;

use core::cmp::{max, min};
use core::fmt::{self, Debug, Formatter};

use crate::signer::vls_channel_signer::VlsChannelSigner;
use crate::util::status::Status;
use bitcoin::bip32::DerivationPath;

use bitcoin::blockdata::block::Header as BlockHeader;
use bitcoin::blockdata::script::ScriptBuf;
use bitcoin::hash_types::FilterHeader;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SegwitV0Sighash};
use bitcoin::{BlockHash, Network, OutPoint, Transaction};
use core::time::Duration;
use lightning::ln::chan_utils::{ClosingTransaction, HTLCOutputInCommitment, TxCreationKeys};
use lightning::offers::invoice::UnsignedBolt12Invoice;

use lightning::types::payment::PaymentHash;
use log::{debug, error, info, warn};
use serde_derive::{Deserialize, Serialize};
use serde_with::{serde_as, Bytes, IfIsHumanReadable};
use txoo::proof::{TxoProof, VerifyError};

use crate::channel::{ChannelBalance, ChannelId, ChannelSetup, ChannelSlot};
use crate::invoice::{Invoice, InvoiceAttributes};
use crate::policy::error::policy_error;
use crate::policy::{Policy, MAX_CLOCK_SKEW, MIN_INVOICE_EXPIRY};
#[cfg(feature = "timeless_workaround")]
use crate::policy::{INVOICE_AHEAD_TOLERANCE, INVOICE_BEHIND_TOLERANCE};
use crate::prelude::*;
use crate::tx::tx::{CommitmentInfo, CommitmentInfo2, HTLCInfo2, PreimageMap};
use crate::util::debug_utils::DebugBytes;
use crate::wallet::Wallet;

use super::error::ValidationError;

/// A policy checker
///
/// Called by Node / Channel as needed.
pub trait Validator {
    /// Validate ready channel parameters.
    /// The holder_shutdown_key_path should be an empty vector if the
    /// setup.holder_shutdown_script is not set or the address is in
    /// the allowlist.
    fn validate_setup_channel(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        holder_shutdown_key_path: &DerivationPath,
    ) -> Result<(), ValidationError>;

    /// Validate channel value after it is late-filled
    fn validate_channel_value(&self, setup: &ChannelSetup) -> Result<(), ValidationError>;

    /// Validate an onchain transaction (funding tx, simple sweeps).
    /// This transaction may fund multiple channels at the same time.
    ///
    /// `segwit_flags` must be validated by the caller by checking
    /// the input transactions.
    ///
    /// * `channels` the funded channel for each funding output, or
    ///   None for change outputs
    /// * `segwit_flags` - whether the corresponding input tx is segwit
    /// * `values_sat` - the amount in satoshi per input
    /// * `opaths` - derivation path per output.  Empty for non-wallet/non-xpub-whitelist
    ///   outputs.
    /// * `weight_lower_bound` - lower bound of tx size, for feerate checking
    ///
    /// Returns the total "non-beneficial value" (i.e. fees) in satoshi
    fn validate_onchain_tx(
        &self,
        wallet: &dyn Wallet,
        channels: Vec<Option<Arc<Mutex<ChannelSlot>>>>,
        tx: &Transaction,
        segwit_flags: &[bool],
        values_sat: &[u64],
        opaths: &[DerivationPath],
        weight_lower_bound: usize,
    ) -> Result<u64, ValidationError>;

    /// Phase 1 CommitmentInfo
    fn decode_commitment_tx(
        &self,
        keys: &VlsChannelSigner,
        setup: &ChannelSetup,
        is_counterparty: bool,
        tx: &Transaction,
        output_witscripts: &[Vec<u8>],
    ) -> Result<CommitmentInfo, ValidationError>;

    /// Validate a counterparty commitment
    fn validate_counterparty_commitment_tx(
        &self,
        estate: &EnforcementState,
        commit_num: u64,
        commitment_point: &PublicKey,
        setup: &ChannelSetup,
        cstate: &ChainState,
        info2: &CommitmentInfo2,
    ) -> Result<(), ValidationError>;

    /// Validate a holder commitment
    fn validate_holder_commitment_tx(
        &self,
        estate: &EnforcementState,
        commit_num: u64,
        commitment_point: &PublicKey,
        setup: &ChannelSetup,
        cstate: &ChainState,
        info2: &CommitmentInfo2,
    ) -> Result<(), ValidationError>;

    /// Check a counterparty's revocation of an old state.
    /// This also makes a note that the counterparty has committed to their
    /// current commitment transaction.
    fn validate_counterparty_revocation(
        &self,
        state: &EnforcementState,
        revoke_num: u64,
        commitment_secret: &SecretKey,
    ) -> Result<(), ValidationError>;

    /// Phase 1 decoding of 2nd level HTLC tx and validation by recomposition
    fn decode_and_validate_htlc_tx(
        &self,
        is_counterparty: bool,
        setup: &ChannelSetup,
        txkeys: &TxCreationKeys,
        tx: &Transaction,
        redeemscript: &ScriptBuf,
        htlc_amount_sat: u64,
        output_witscript: &ScriptBuf,
    ) -> Result<(u32, HTLCOutputInCommitment, SegwitV0Sighash, EcdsaSighashType), ValidationError>;

    /// Phase 2 validation of 2nd level HTLC tx
    fn validate_htlc_tx(
        &self,
        setup: &ChannelSetup,
        cstate: &ChainState,
        is_counterparty: bool,
        htlc: &HTLCOutputInCommitment,
        feerate_per_kw: u32,
    ) -> Result<(), ValidationError>;

    /// Phase 1 decoding and recomposition of mutual_close
    fn decode_and_validate_mutual_close_tx(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        state: &EnforcementState,
        tx: &Transaction,
        opaths: &[DerivationPath],
    ) -> Result<ClosingTransaction, ValidationError>;

    /// Phase 2 Validatation of mutual_close
    fn validate_mutual_close_tx(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        state: &EnforcementState,
        to_holder_value_sat: u64,
        to_counterparty_value_sat: u64,
        holder_shutdown_script: &Option<ScriptBuf>,
        counterparty_shutdown_script: &Option<ScriptBuf>,
        holder_wallet_path_hint: &DerivationPath,
    ) -> Result<(), ValidationError>;

    /// Validation of delayed sweep transaction
    fn validate_delayed_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        input: usize,
        amount_sat: u64,
        key_path: &DerivationPath,
    ) -> Result<(), ValidationError>;

    /// Validation of counterparty htlc sweep transaction (first level
    /// commitment htlc outputs)
    fn validate_counterparty_htlc_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        redeemscript: &ScriptBuf,
        input: usize,
        amount_sat: u64,
        key_path: &DerivationPath,
    ) -> Result<(), ValidationError>;

    /// Validation of justice sweep transaction
    fn validate_justice_sweep(
        &self,
        wallet: &dyn Wallet,
        setup: &ChannelSetup,
        cstate: &ChainState,
        tx: &Transaction,
        input: usize,
        amount_sat: u64,
        key_path: &DerivationPath,
    ) -> Result<(), ValidationError>;

    /// Validation of the payment state for a payment hash.
    /// This could include a payment routed through us, or a payment we
    /// are making, or both.  If we are not making a payment, then the incoming
    /// must be greater or equal to the outgoing.  Otherwise, the incoming
    /// minus outgoing should be enough to pay for the invoice and routing fees,
    /// but no larger.
    fn validate_payment_balance(
        &self,
        incoming_msat: u64,
        outgoing_msat: u64,
        invoiced_amount_msat: Option<u64>,
    ) -> Result<(), ValidationError>;

    /// Validate CLTV delta for routed payment.
    /// Ensures that the difference between incoming and outgoing CLTV expiry
    /// is sufficient to safely claim the incoming HTLC after the outgoing expires.
    fn validate_payment_cltv(
        &self,
        incoming_cltv: u32,
        outgoing_cltv: u32,
    ) -> Result<(), ValidationError> {
        if incoming_cltv <= outgoing_cltv {
            policy_err!(
                self,
                "policy-routing-cltv-delta",
                "incoming CLTV {} must be greater than outgoing CLTV {}",
                incoming_cltv,
                outgoing_cltv
            );
        }

        Ok(())
    }

    /// Whether the policy specifies that holder balance should be tracked and
    /// enforced.
    fn enforce_balance(&self) -> bool {
        false
    }

    /// The minimum initial commitment transaction balance to us, given
    /// the funding amount.
    /// The result is in satoshi.
    fn minimum_initial_balance(&self, holder_value_msat: u64) -> u64;

    /// Channel ready for normal operation, funding is buried and not closing
    fn is_ready(&self, cstate: &ChainState) -> bool;

    /// The associated policy
    fn policy(&self) -> Box<&dyn Policy>;

    /// Set next holder commitment number
    fn set_next_holder_commit_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
        current_commitment_info: CommitmentInfo2,
        counterparty_signatures: CommitmentSignatures,
    ) -> Result<(), ValidationError> {
        let current = estate.next_holder_commit_num;
        if num != current && num != current + 1 {
            // the tag is non-obvious, but jumping to an incorrect commitment number can mean that signing and revocation are out of sync
            policy_err!(
                self,
                "policy-revoke-new-commitment-signed",
                "invalid progression: {} to {}",
                current,
                num
            );
        }
        estate.set_next_holder_commit_num(num, current_commitment_info, counterparty_signatures);
        Ok(())
    }

    /// Get the current commitment info
    fn get_current_holder_commitment_info(
        &self,
        estate: &mut EnforcementState,
        commitment_number: u64,
    ) -> Result<CommitmentInfo2, ValidationError> {
        // Make sure they are asking for the correct commitment (in sync).
        if commitment_number + 1 != estate.next_holder_commit_num {
            policy_err!(
                self,
                "policy-other",
                "invalid next holder commitment number: {} != {}",
                commitment_number + 1,
                estate.next_holder_commit_num
            );
        }
        // A splice-era state can reach the close path before any holder
        // commitment of the new era was validated (an aborted splice swaps
        // the era setup while the numbering carries over). Refuse loudly
        // instead of crashing the signer process — the panic killed vlsd
        // and wedged the node teardown for 19 minutes (strict
        // abort_after_sigs run 2026-09-28; decode:
        // /root/splice-ec7-evidence-2026-09-30/DECODE-EC7.md).
        if estate.current_holder_commit_info.is_none() {
            policy_err!(
                self,
                "policy-holder-commitment-missing",
                "no validated holder commitment for close number {} (splice era without a validated holder commitment?)",
                commitment_number
            );
            // `policy_err!` does not return when a filter demotes this policy to a
            // warning, but there is still no validated commitment to return.
            // Refuse with an error that no filter can demote, instead of
            // unwrapping None (which killed the signer process).
            return Err(policy_error(
                "policy-holder-commitment-missing",
                format!("no validated holder commitment for close number {}", commitment_number),
            ));
        }
        let commitment_info = estate.current_holder_commit_info.as_ref().unwrap().clone();
        Ok(commitment_info)
    }

    /// Set next counterparty commitment number, assuming prior validation by
    /// `validate_counterparty_commitment_tx`
    fn set_next_counterparty_commit_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
        current_point: PublicKey,
        current_commitment_info: CommitmentInfo2,
        funding_changed: bool,
    ) -> Result<(), ValidationError> {
        if num == 0 {
            policy_err!(self, "policy-other", "can't set next to 0");
        }

        // The initial commitment is special, it can advance even though next_revoke is 0.
        // A funding change (BOLTs #1160 splice semantics: the first
        // commitment_signed after a splice re-uses the pre-splice
        // number) starts a new numbering epoch — the new funding's
        // first commitment is num==1-shaped for this gate, evaluated
        // against the channel-global revoke counter.
        let delta = if num == 1 || funding_changed { 1 } else { 2 };

        // Ensure that next_commit is ok relative to next_revoke
        if num < estate.next_counterparty_revoke_num + delta {
            policy_err!(
                self,
                "policy-commitment-previous-revoked",
                "{} too small relative to next_counterparty_revoke_num {}",
                num,
                estate.next_counterparty_revoke_num
            );
        }

        let current = estate.next_counterparty_commit_num;
        if num != current && num != current + 1 {
            policy_err!(
                self,
                "policy-commitment-previous-revoked",
                "invalid progression: {} to {}",
                current,
                num
            );
        }

        estate.set_next_counterparty_commit_num(
            num,
            current_point,
            current_commitment_info.clone(),
        );
        // The first commitment of a new funding re-uses the previous number
        // (BOLTs #1160 splice semantics), so the setter above sees no
        // progression and stores nothing - while the retiring funding's copy
        // was already moved to the justice snapshot at the splice swap. A
        // counterparty commitment we have just validated and signed is the
        // counterparty's live state: record it as current. Without this the
        // slot stayed empty until the counterparty advanced, and a mutual
        // close in between was refused ("current_counterparty_commit_info
        // missing" - CLN parked-then-splice-signed, 2026-12-23/25). An
        // identical retry on the same funding (funding_changed false) keeps
        // the upstream behaviour.
        if funding_changed {
            estate.current_counterparty_point = Some(current_point);
            estate.current_counterparty_commit_info = Some(current_commitment_info);
        }
        Ok(())
    }

    /// Set next counterparty revoked commitment number
    fn set_next_counterparty_revoke_num(
        &self,
        estate: &mut EnforcementState,
        num: u64,
    ) -> Result<(), ValidationError> {
        if num == 0 {
            policy_err!(self, "policy-other", "can't set next to 0");
        }

        // Ensure that next_revoke is ok relative to next_commit.
        if num + 2 < estate.next_counterparty_commit_num {
            policy_err!(
                self,
                "policy-commitment-previous-revoked",
                "{} too small relative to next_counterparty_commit_num {}",
                num,
                estate.next_counterparty_commit_num
            );
        }
        if num + 1 > estate.next_counterparty_commit_num {
            policy_err!(
                self,
                "policy-commitment-previous-revoked",
                "{} too large relative to next_counterparty_commit_num {}",
                num,
                estate.next_counterparty_commit_num
            );
        }

        let current = estate.next_counterparty_revoke_num;
        if num != current && num != current + 1 {
            policy_err!(
                self,
                "policy-commitment-previous-revoked",
                "invalid progression: {} to {}",
                current,
                num
            );
        }

        estate.set_next_counterparty_revoke_num(num);
        debug!("next_counterparty_revoke_num {} -> {}", current, num);
        Ok(())
    }

    /// Validate a block and a TXOO proof for spent/unspent watched outputs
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
        validate_block(
            self,
            proof,
            height,
            header,
            external_block_hash,
            prev_filter_header,
            outpoint_watches,
            trusted_oracle_pubkeys,
        )
    }

    /// Validate an invoice
    fn validate_invoice(&self, invoice: &Invoice, now: Duration) -> Result<(), ValidationError> {
        #[cfg(not(feature = "timeless_workaround"))]
        let (behind_tolerance, ahead_tolerance) = (Duration::from_secs(0), Duration::from_secs(0));
        #[cfg(feature = "timeless_workaround")]
        let (behind_tolerance, ahead_tolerance) =
            (INVOICE_BEHIND_TOLERANCE, INVOICE_AHEAD_TOLERANCE);

        // invoice must not have been created in the future
        if now + MAX_CLOCK_SKEW + behind_tolerance < invoice.duration_since_epoch() {
            policy_err!(
                self,
                "policy-invoice-not-expired",
                "invoice is not yet valid ({} + {} (skew) + {} (tolerance) < {})",
                now.as_secs(),
                MAX_CLOCK_SKEW.as_secs(),
                behind_tolerance.as_secs(),
                invoice.duration_since_epoch().as_secs()
            );
        }

        // new invoices must not expire too soon
        if now + MIN_INVOICE_EXPIRY
            > (invoice.duration_since_epoch() + invoice.expiry_duration())
                + MAX_CLOCK_SKEW
                + ahead_tolerance
        {
            policy_err!(
                self,
                "policy-invoice-not-expired",
                "invoice is expired ({} + {} (buffer) > {} + {} (skew) + {} (tolerance))",
                now.as_secs(),
                MIN_INVOICE_EXPIRY.as_secs(),
                (invoice.duration_since_epoch() + invoice.expiry_duration()).as_secs(),
                MAX_CLOCK_SKEW.as_secs(),
                ahead_tolerance.as_secs()
            );
        }

        Ok(())
    }

    /// Validate an unsigned BOLT-12 invoice before signing it.
    fn validate_bolt12_invoice_unsigned(
        &self,
        invoice: &UnsignedBolt12Invoice,
        now: Duration,
        bolt12_pubkey: PublicKey,
    ) -> Result<(), ValidationError> {
        if invoice.signing_pubkey() != bolt12_pubkey {
            policy_err!(
                self,
                "policy-bolt12-signing-pubkey",
                "invoice signing pubkey {} does not match node bolt12 pubkey {}",
                invoice.signing_pubkey(),
                bolt12_pubkey
            );
        }

        #[cfg(not(feature = "timeless_workaround"))]
        let (behind_tolerance, ahead_tolerance) = (Duration::from_secs(0), Duration::from_secs(0));
        #[cfg(feature = "timeless_workaround")]
        let (behind_tolerance, ahead_tolerance) =
            (INVOICE_BEHIND_TOLERANCE, INVOICE_AHEAD_TOLERANCE);

        // invoice must not have been created in the future
        if now + MAX_CLOCK_SKEW + behind_tolerance < invoice.created_at() {
            policy_err!(
                self,
                "policy-bolt12-invoice-validity",
                "invoice is not yet valid ({} + {} (skew) + {} (tolerance) < {})",
                now.as_secs(),
                MAX_CLOCK_SKEW.as_secs(),
                behind_tolerance.as_secs(),
                invoice.created_at().as_secs()
            );
        }

        // new invoices must not expire too soon
        if now + MIN_INVOICE_EXPIRY
            > (invoice.created_at() + invoice.relative_expiry()) + MAX_CLOCK_SKEW + ahead_tolerance
        {
            policy_err!(
                self,
                "policy-bolt12-invoice-validity",
                "invoice is expired ({} + {} (buffer) > {} + {} (skew) + {} (tolerance))",
                now.as_secs(),
                MIN_INVOICE_EXPIRY.as_secs(),
                (invoice.created_at() + invoice.relative_expiry()).as_secs(),
                MAX_CLOCK_SKEW.as_secs(),
                ahead_tolerance.as_secs()
            );
        }

        Ok(())
    }
}

/// Validate a block and a TXOO proof for spent/unspent watched outputs
#[inline]
pub fn validate_block<T: Validator + ?Sized>(
    self_: &T,
    proof: &TxoProof,
    height: u32,
    header: &BlockHeader,
    external_block_hash: Option<&BlockHash>,
    prev_filter_header: &FilterHeader,
    outpoint_watches: &[OutPoint],
    trusted_oracle_pubkeys: &Vec<PublicKey>,
) -> Result<(), ValidationError> {
    let secp = Secp256k1::new();
    let result = proof.verify(
        height,
        header,
        external_block_hash,
        prev_filter_header,
        outpoint_watches,
        &secp,
    );
    match result {
        Ok(()) => {}
        Err(VerifyError::InvalidAttestation) => {
            for (pubkey, attestation) in &proof.attestations {
                error!(
                    "invalid attestation for oracle {} at height {} block hash {} - {:?}",
                    pubkey,
                    height,
                    header.block_hash(),
                    &attestation.attestation
                );
            }
            policy_err!(self_, "policy-chain-validated", "invalid attestation");
        }
        Err(_) => {
            policy_err!(self_, "policy-chain-validated", "invalid proof {:?}", result);
        }
    }

    let required_majority = (trusted_oracle_pubkeys.len() + 1) / 2;
    let key_matches = trusted_oracle_pubkeys
        .iter()
        .filter(|&trusted_key| {
            proof.attestations.iter().find(|(a, _)| *a == *trusted_key).is_some()
        })
        .count();
    if key_matches < required_majority {
        policy_err!(self_, "policy-chain-validated", "attestation from trusted oracles not found");
    }

    Ok(())
}

/// Blockchain state used by the validator
#[derive(Debug)]
pub struct ChainState {
    /// The current blockchain height
    pub current_height: u32,
    /// Zero or the number of confirmation of the funding tx
    pub funding_depth: u32,
    /// Zero or the number of confirmation of a double-spend of the funding tx
    pub funding_double_spent_depth: u32,
    /// Zero or the number of confirmations of a closing tx
    pub closing_depth: u32,
    /// fork-local (inr2-splice-dev): a splice is in flight — the current
    /// funding is the not-yet-confirmed splice output, which the protocol
    /// legitimately commits against (the safety is the commitment chain +
    /// the splice tx's own confirmation; the burial requirement applies to
    /// the post-lock state). See onchain_validator's
    /// ensure_funding_buried_and_unspent.
    pub splice_pending: bool,
}

/// A factory for validators
pub trait ValidatorFactory: Send + Sync {
    /// Construct a validator
    fn make_validator(
        &self,
        network: Network,
        node_id: PublicKey,
        channel_id: Option<ChannelId>,
    ) -> Arc<dyn Validator>;

    /// Get the policy
    fn policy(&self, network: Network) -> Box<dyn Policy>;
}

/// Signatures for a commitment transaction
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommitmentSignatures(pub Signature, pub Vec<Signature>);

/// Copied from LDK because we need to serialize it.
///
/// Stores revocation secrets from counterparty commitments.
/// The vector is kept sorted in descending order by commitment index
/// by the `provide_secret` function. This sorted invariant is required
/// for member functions to work correctly.
///
/// Equality comparison ignores only trailing zero-secret padding entries.
/// Non-trailing zero entries are considered invalid and will cause
/// inequality. Full `(secret, index)` tuples are compared.
#[serde_as]
#[derive(Clone, Serialize, Deserialize)]
pub struct CounterpartyCommitmentSecrets {
    #[serde_as(as = "IfIsHumanReadable<_, Vec<(Bytes, _)>>")]
    pub(crate) old_secrets: Vec<([u8; 32], u64)>,
}

impl Debug for CounterpartyCommitmentSecrets {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("CounterpartyCommitmentSecrets")
            .field("old_secrets", &DebugOldSecrets(&self.old_secrets))
            .finish()
    }
}

impl PartialEq for CounterpartyCommitmentSecrets {
    fn eq(&self, other: &Self) -> bool {
        match (trim_trailing_zeros(&self.old_secrets), trim_trailing_zeros(&other.old_secrets)) {
            (Some(self_trimmed), Some(other_trimmed)) => self_trimmed == other_trimmed,
            _ => false,
        }
    }
}

fn trim_trailing_zeros(secrets: &[([u8; 32], u64)]) -> Option<&[([u8; 32], u64)]> {
    let non_zero_len = secrets.iter().take_while(|(secret, _)| !is_zero_secret(secret)).count();

    if secrets[non_zero_len..].iter().all(|(secret, _)| is_zero_secret(secret)) {
        Some(&secrets[..non_zero_len])
    } else {
        None
    }
}

fn is_zero_secret(secret: &[u8; 32]) -> bool {
    secret.iter().all(|&b| b == 0)
}

struct DebugOldSecrets<'a>(pub &'a Vec<([u8; 32], u64)>);
impl<'a> core::fmt::Debug for DebugOldSecrets<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        f.debug_list().entries(self.0.iter().map(|os| DebugOldSecret(os))).finish()
    }
}

struct DebugOldSecret<'a>(pub &'a ([u8; 32], u64));
impl<'a> core::fmt::Debug for DebugOldSecret<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        f.debug_tuple("OldSecret").field(&DebugBytes(&self.0 .0)).field(&self.0 .1).finish()
    }
}

impl CounterpartyCommitmentSecrets {
    /// Creates a new empty `CounterpartyCommitmentSecrets` structure.
    pub fn new() -> Self {
        let old_secrets = Vec::new();
        Self { old_secrets }
    }

    #[inline]
    fn place_secret(idx: u64) -> u8 {
        for i in 0..48 {
            if idx & (1 << i) == (1 << i) {
                return i;
            }
        }
        48
    }

    /// Returns the minimum index of all stored secrets. Note that indexes start
    /// at 1 << 48 and get decremented by one for each new secret.
    pub fn get_min_seen_secret(&self) -> u64 {
        let mut min = 1 << 48;
        for &(_, idx) in self.old_secrets.iter() {
            if idx < min {
                min = idx;
            }
        }
        min
    }

    #[inline]
    fn derive_secret(secret: [u8; 32], bits: u8, idx: u64) -> [u8; 32] {
        let mut res: [u8; 32] = secret;
        for i in 0..bits {
            let bitpos = bits - 1 - i;
            if idx & (1 << bitpos) == (1 << bitpos) {
                res[(bitpos / 8) as usize] ^= 1 << (bitpos & 7);
                res = Sha256::hash(&res).to_byte_array();
            }
        }
        res
    }

    /// Inserts the `secret` at `idx`. Returns `Ok(())` if the secret
    /// was generated in accordance with BOLT 3 and is consistent with previous secrets.
    pub fn provide_secret(&mut self, idx: u64, secret: [u8; 32]) -> Result<(), ()> {
        let pos = Self::place_secret(idx);
        if pos as usize > self.old_secrets.len() {
            return Err(());
        }
        for i in 0..pos {
            let (old_secret, old_idx) = self.old_secrets[i as usize];
            if Self::derive_secret(secret, pos, old_idx) != old_secret {
                return Err(());
            }
        }
        if self.get_min_seen_secret() <= idx {
            return Ok(());
        }
        if (pos as usize) < self.old_secrets.len() {
            self.old_secrets[pos as usize] = (secret, idx);
        } else {
            self.old_secrets.push((secret, idx));
        }
        Ok(())
    }

    /// Returns the secret at `idx`.
    /// Returns `None` if `idx` is < [`CounterpartyCommitmentSecrets::get_min_seen_secret`].
    pub fn get_secret(&self, idx: u64) -> Option<[u8; 32]> {
        for i in 0..self.old_secrets.len() {
            if (idx & (!((1 << i) - 1))) == self.old_secrets[i].1 {
                return Some(Self::derive_secret(self.old_secrets[i].0, i as u8, idx));
            }
        }
        assert!(idx < self.get_min_seen_secret());
        None
    }
}

/// Channel enforcement and validation state.
///
/// Tracks commitment transactions on both sides, revocation points,
/// and whether the channel is closed. Used to enforce policy rules
/// and prevent invalid state transitions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnforcementState {
    /// Next commitment number expected from counterparty
    pub next_holder_commit_num: u64, // set by validate_holder_commitment_tx
    /// Next commitment number we will sign
    pub next_counterparty_commit_num: u64, // set by sign_counterparty_commitment_tx
    /// Next commitment number counterparty should revoke
    pub next_counterparty_revoke_num: u64, // set by validate_counterparty_revocation

    /// Current counterparty revocation point
    pub current_counterparty_point: Option<PublicKey>, // set by sign_counterparty_commitment_tx (next_counterparty_commit_num - 1)
    /// Previous counterparty revocation point
    pub previous_counterparty_point: Option<PublicKey>, // set by sign_counterparty_commitment_tx (next_counterparty_commit_num - 2)

    /// Current holder commitment transaction info
    pub current_holder_commit_info: Option<CommitmentInfo2>, // set by validate_holder_commitment_tx
    /// Counterparty signatures on holder's commitment
    pub current_counterparty_signatures: Option<CommitmentSignatures>,

    /// Next holder commitment with signatures
    pub next_holder_commit_info: Option<(CommitmentInfo2, CommitmentSignatures)>,

    /// Current counterparty commitment transaction info
    pub current_counterparty_commit_info: Option<CommitmentInfo2>, // set by sign_counterparty_commitment_tx
    /// Previous counterparty commitment transaction info
    pub previous_counterparty_commit_info: Option<CommitmentInfo2>, // set by sign_counterparty_commitment_tx

    /// Whether the channel has been closed
    pub channel_closed: bool,
    /// Initial value to holder in satoshis
    pub initial_holder_value: u64,

    /// Counterparty revocation secrets.
    /// This is an Option for backwards compatibility with old databases.
    pub counterparty_secrets: Option<CounterpartyCommitmentSecrets>,

    /// The funding the stored HOLDER commitment info belongs to —
    /// same-number commitments for a DIFFERENT funding are the legal
    /// splice re-sign (BOLTs #1160 L1847: the splice commitment_signed
    /// uses the same commitment_number), not retries. Per-side: the
    /// holder and counterparty stores advance at different times during
    /// a splice, and one side's tag must not arm the other's guard.
    #[serde(default)]
    pub holder_commitment_funding: Option<OutPoint>,
    /// R10.4/F1 justice snapshot: the previous funding's commitment
    /// state at the splice swap. Preserved until the funding retires
    /// (funding_locked — by then the splice tx has spent it, so stale
    /// old-funding commitments are double-spents). The channel-scoped
    /// fields are rebuilt by the new funding's flow; without this
    /// snapshot the old funding's close inputs would be lost.
    #[serde(default)]
    pub prev_funding_commitment: Option<PrevFundingCommitment>,
    /// The funding the stored COUNTERPARTY commitment info belongs to.
    #[serde(default)]
    pub counterparty_commitment_funding: Option<OutPoint>,
}

/// The retiring funding's commitment state, snapshotted at a splice
/// swap for the justice window (R10.4/F1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PrevFundingCommitment {
    /// The funding this record belongs to
    pub outpoint: OutPoint,
    /// The current holder commitment info on that funding
    pub current_holder_info: Option<CommitmentInfo2>,
    /// Counterparty signatures on that holder commitment
    pub current_holder_signatures: Option<CommitmentSignatures>,
    /// The pending-next holder commitment, if any, on that funding
    pub next_holder_info: Option<(CommitmentInfo2, CommitmentSignatures)>,
    /// The current COUNTERPARTY commitment info on that funding — moved
    /// too, else its funding-1-scale totals trip the funding-2 view's
    /// claimable check (the splice_rbf rejection, decoded from the
    /// 889324+330 outputs vs the 894199 funding)
    pub current_counterparty_info: Option<CommitmentInfo2>,
    /// The retiring funding's push_value_msat: the fundee's entitlement
    /// floor at the era transition when no commitment was exchanged on
    /// the retiring funding yet (a channel spliced immediately after
    /// opening carries its push into the new era; the commitment infos
    /// above are None there, so the policy's carried-balance term reads
    /// this instead).
    #[serde(default)]
    pub retiring_push_value_msat: u64,
}

impl EnforcementState {
    /// Era-aware resolution of the stored HOLDER commitment info for a
    /// given funding view. During a splice window the channel-level
    /// fields belong to the CURRENT funding's era and the retiring
    /// funding's info lives in the snapshot — resolving by raw field
    /// mixes eras (the disconnect_sig decode: a re-signed new-funding
    /// commitment flipped the channel fields, then the old-funding
    /// straggler validated new-era totals against the 1M view and
    /// underflowed; the retry rails' raw expect PANICKED on the moved
    /// info). Returns the channel-level info when its tag matches (or
    /// is unset), the snapshot's copy when the view IS the retiring
    /// funding, None otherwise.
    pub fn holder_commit_info_for(&self, view_outpoint: &OutPoint) -> Option<&CommitmentInfo2> {
        if self.holder_commitment_funding.is_none_or(|f| f == *view_outpoint) {
            self.current_holder_commit_info.as_ref()
        } else if let Some(prev) = self.prev_funding_commitment.as_ref() {
            if prev.outpoint == *view_outpoint {
                prev.current_holder_info.as_ref()
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Era-aware resolution of the stored COUNTERPARTY commitment info
    /// (see [`Self::holder_commit_info_for`]).
    pub fn counterparty_commit_info_for(
        &self,
        view_outpoint: &OutPoint,
    ) -> Option<&CommitmentInfo2> {
        // The channel slot is the read for its era only while it is
        // POPULATED: snapshot_funding_for_splice takes it into the
        // per-funding record at a splice swap, leaving a stale tag —
        // a retiring-era retransmission must then read the snapshot.
        if self.counterparty_commitment_funding.is_none_or(|f| f == *view_outpoint)
            && self.current_counterparty_commit_info.is_some()
        {
            self.current_counterparty_commit_info.as_ref()
        } else if let Some(prev) = self.prev_funding_commitment.as_ref() {
            if prev.outpoint == *view_outpoint {
                prev.current_counterparty_info.as_ref()
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Create state for a new channel.
    ///
    /// `initial_holder_value` is in satoshi and represents the lowest value
    /// that we expect the initial commitment to send to us.
    pub fn new(initial_holder_value: u64) -> EnforcementState {
        EnforcementState {
            next_holder_commit_num: 0,
            next_counterparty_commit_num: 0,
            next_counterparty_revoke_num: 0,
            holder_commitment_funding: None,
            prev_funding_commitment: None,
            counterparty_commitment_funding: None,
            current_counterparty_point: None,
            previous_counterparty_point: None,
            current_holder_commit_info: None,
            current_counterparty_signatures: None,
            next_holder_commit_info: None,
            current_counterparty_commit_info: None,
            previous_counterparty_commit_info: None,
            channel_closed: false,
            initial_holder_value,
            counterparty_secrets: Some(CounterpartyCommitmentSecrets::new()),
        }
    }

    /// Returns the minimum amount to_holder from both commitments or
    /// None if the amounts are not within epsilon_sat.
    pub fn minimum_to_holder_value(&self, epsilon_sat: u64) -> Option<u64> {
        if let Some(hinfo) = &self.current_holder_commit_info {
            if let Some(cinfo) = &self.current_counterparty_commit_info {
                let hval = hinfo.to_broadcaster_value_sat;
                let cval = cinfo.to_countersigner_value_sat;
                debug!("min to_holder: hval={}, cval={}", hval, cval);
                if hval > cval {
                    if hval - cval <= epsilon_sat {
                        return Some(cval);
                    }
                } else
                /* cval >= hval */
                {
                    if cval - hval <= epsilon_sat {
                        return Some(hval);
                    }
                }
            }
        }
        None
    }

    /// Returns the minimum amount to_counterparty from both commitments or
    /// None if the amounts are not within epsilon_sat.
    pub fn minimum_to_counterparty_value(&self, epsilon_sat: u64) -> Option<u64> {
        if let Some(hinfo) = &self.current_holder_commit_info {
            if let Some(cinfo) = &self.current_counterparty_commit_info {
                let hval = hinfo.to_countersigner_value_sat;
                let cval = cinfo.to_broadcaster_value_sat;
                debug!("min to_cparty: hval={}, cval={}", hval, cval);
                if hval > cval {
                    if hval - cval <= epsilon_sat {
                        return Some(cval);
                    }
                } else
                /* cval >= hval */
                {
                    if cval - hval <= epsilon_sat {
                        return Some(hval);
                    }
                }
            }
        }
        None
    }

    /// Set next holder commitment number
    /// Policy enforcement must be performed by the caller
    pub fn set_next_holder_commit_num(
        &mut self,
        num: u64,
        current_commitment_info: CommitmentInfo2,
        counterparty_signatures: CommitmentSignatures,
    ) {
        let current = self.next_holder_commit_num;
        assert_eq!(num, current + 1);
        // TODO - should we enforce policy-v2-commitment-retry-same here?
        debug!("next_holder_commit_num {} -> {}", current, num);
        self.next_holder_commit_num = num;
        self.current_holder_commit_info = Some(current_commitment_info);
        self.current_counterparty_signatures = Some(counterparty_signatures);
    }

    /// Set next counterparty commitment number
    pub fn set_next_counterparty_commit_num(
        &mut self,
        num: u64,
        current_point: PublicKey,
        current_commitment_info: CommitmentInfo2,
    ) {
        assert!(num > 0);
        let current = self.next_counterparty_commit_num;

        if num == current + 1 {
            // normal progression, move current to previous
            self.previous_counterparty_point = self.current_counterparty_point;
            self.previous_counterparty_commit_info = self.current_counterparty_commit_info.take();
        } else if num > current + 1 || num < current {
            // we jumped ahead or back, clear out previous info
            self.previous_counterparty_point = None;
            self.previous_counterparty_commit_info = None;
        }

        if num >= current + 1 {
            // we progressed, set current
            self.current_counterparty_point = Some(current_point);
            self.current_counterparty_commit_info = Some(current_commitment_info);
        }

        self.next_counterparty_commit_num = num;
        debug!("next_counterparty_commit_num {} -> {} current {}", current, num, current_point);
    }

    /// Previous counterparty commitment point, or None if unknown
    pub fn get_previous_counterparty_point(&self, num: u64) -> Option<PublicKey> {
        if num + 1 == self.next_counterparty_commit_num {
            self.current_counterparty_point
        } else if num + 2 == self.next_counterparty_commit_num {
            self.previous_counterparty_point
        } else {
            None
        }
    }

    /// Previous counterparty commitment info
    pub fn get_previous_counterparty_commit_info(&self, num: u64) -> Option<CommitmentInfo2> {
        if num + 1 == self.next_counterparty_commit_num {
            self.current_counterparty_commit_info.clone()
        } else if num + 2 == self.next_counterparty_commit_num {
            self.previous_counterparty_commit_info.clone()
        } else {
            None
        }
    }

    /// Set next counterparty revoked commitment number
    pub fn set_next_counterparty_revoke_num(&mut self, num: u64) {
        assert_ne!(num, 0);
        let current = self.next_counterparty_revoke_num;

        // Remove any revoked commitment state.
        if num + 1 >= self.next_counterparty_commit_num {
            // We can't remove the previous_counterparty_point, needed for retries.
            self.previous_counterparty_commit_info = None;
        }

        self.next_counterparty_revoke_num = num;
        debug!("next_counterparty_revoke_num {} -> {}", current, num);
    }

    #[allow(missing_docs)]
    #[cfg(any(test, feature = "test_utils"))]
    pub fn set_next_holder_commit_num_for_testing(&mut self, num: u64) {
        debug!(
            "set_next_holder_commit_num_for_testing: {} -> {}",
            self.next_holder_commit_num, num
        );
        self.next_holder_commit_num = num;
    }

    #[allow(missing_docs)]
    #[cfg(any(test, feature = "test_utils"))]
    pub fn set_next_counterparty_commit_num_for_testing(
        &mut self,
        num: u64,
        current_point: PublicKey,
    ) {
        debug!(
            "set_next_counterparty_commit_num_for_testing: {} -> {}",
            self.next_counterparty_commit_num, num
        );
        self.previous_counterparty_point = self.current_counterparty_point;
        self.current_counterparty_point = Some(current_point);
        self.next_counterparty_commit_num = num;
    }

    /// Snapshot the channel-scoped commitment state for the retiring
    /// funding at a splice swap (R10.4/F1): moves the current and
    /// pending holder commitment info into the per-funding record so
    /// the new funding's flow can rebuild the channel-scoped fields
    /// without destroying the old funding's close inputs.
    pub fn snapshot_funding_for_splice(&mut self, outpoint: OutPoint, retiring_push_value_msat: u64) {
        info!("snapshot_funding_for_splice: {}", outpoint);
        self.prev_funding_commitment = Some(PrevFundingCommitment {
            outpoint,
            current_holder_info: self.current_holder_commit_info.take(),
            current_holder_signatures: self.current_counterparty_signatures.take(),
            next_holder_info: self.next_holder_commit_info.take(),
            current_counterparty_info: self.current_counterparty_commit_info.take(),
            retiring_push_value_msat,
        });
    }

    /// Retire the previous-funding record — called when the funding
    /// locks (the splice tx has spent the old funding; stale
    /// old-funding commitments are double-spents by then).
    pub fn retire_prev_funding(&mut self) {
        self.prev_funding_commitment = None;
    }

    #[allow(missing_docs)]
    #[cfg(any(test, feature = "test_utils"))]
    pub fn set_next_counterparty_revoke_num_for_testing(&mut self, num: u64) {
        debug!(
            "set_next_counterparty_revoke_num_for_testing: {} -> {}",
            self.next_counterparty_revoke_num, num
        );
        self.next_counterparty_revoke_num = num;
    }

    /// Summarize in-flight outgoing payments, possibly with new
    /// holder offered or counterparty received commitment tx.
    /// The amounts are in satoshi.
    /// HTLCs belonging to a payment are summed for each of the
    /// holder and counterparty txs. The greater value is taken as the actual
    /// in-flight value.
    pub fn payments_summary(
        &self,
        new_holder_tx: Option<&CommitmentInfo2>,
        new_counterparty_tx: Option<&CommitmentInfo2>,
    ) -> Map<PaymentHash, u64> {
        let holder_offered =
            new_holder_tx.or(self.current_holder_commit_info.as_ref()).map(|h| &h.offered_htlcs);
        let counterparty_received = new_counterparty_tx
            .or(self.current_counterparty_commit_info.as_ref())
            .map(|c| &c.received_htlcs);
        let holder_summary =
            holder_offered.map(|h| Self::summarize_payments(h)).unwrap_or_else(|| Map::new());
        let counterparty_summary = counterparty_received
            .map(|h| Self::summarize_payments(h))
            .unwrap_or_else(|| Map::new());
        // Union the two summaries
        let mut summary = holder_summary;
        for (k, v) in counterparty_summary {
            // Choose higher amount if already there, or insert if not
            summary.entry(k).and_modify(|e| *e = max(*e, v)).or_insert(v);
        }

        if let Some(holder_tx) = self.current_holder_commit_info.as_ref() {
            for h in holder_tx.offered_htlcs.iter() {
                summary.entry(h.payment_hash).or_insert(0);
            }
        }

        if let Some(counterparty_tx) = self.current_counterparty_commit_info.as_ref() {
            for h in counterparty_tx.received_htlcs.iter() {
                summary.entry(h.payment_hash).or_insert(0);
            }
        }
        summary
    }

    /// Summarize in-flight incoming payments, possibly with new
    /// holder offered or counterparty received commitment tx.
    /// The amounts are in satoshi.
    /// HTLCs belonging to a payment are summed for each of the
    /// holder and counterparty txs. The smaller value is taken as the actual
    /// in-flight value.
    //
    // The smaller value is taken because we should only consider an invoice paid
    // when both txs contain the payment.
    pub fn incoming_payments_summary(
        &self,
        new_holder_tx: Option<&CommitmentInfo2>,
        new_counterparty_tx: Option<&CommitmentInfo2>,
    ) -> Map<PaymentHash, u64> {
        let holder_received =
            new_holder_tx.or(self.current_holder_commit_info.as_ref()).map(|h| &h.received_htlcs);
        let counterparty_offered = new_counterparty_tx
            .or(self.current_counterparty_commit_info.as_ref())
            .map(|c| &c.offered_htlcs);
        let holder_summary =
            holder_received.map(|h| Self::summarize_payments(h)).unwrap_or_else(|| Map::new());
        let counterparty_summary =
            counterparty_offered.map(|h| Self::summarize_payments(h)).unwrap_or_else(|| Map::new());
        // Intersect the holder and counterparty summaries, because we don't
        // consider a payment until it is present in both commitment transactions.
        let mut summary = holder_summary;
        summary.retain(|k, _| counterparty_summary.contains_key(k));
        for (k, v) in counterparty_summary {
            // Choose lower amount
            summary.entry(k).and_modify(|e| *e = min(*e, v));
        }

        if let Some(holder_tx) = self.current_holder_commit_info.as_ref() {
            for h in holder_tx.received_htlcs.iter() {
                summary.entry(h.payment_hash).or_insert(0);
            }
        }

        if let Some(counterparty_tx) = self.current_counterparty_commit_info.as_ref() {
            for h in counterparty_tx.offered_htlcs.iter() {
                summary.entry(h.payment_hash).or_insert(0);
            }
        }
        summary
    }

    fn summarize_payments(htlcs: &[HTLCInfo2]) -> Map<PaymentHash, u64> {
        let mut summary = Map::new();
        for h in htlcs {
            // If there are multiple HTLCs for the same payment, sum them
            summary.entry(h.payment_hash).and_modify(|e| *e += h.value_sat).or_insert(h.value_sat);
        }
        summary
    }

    /// The claimable balance before and after a new commitment tx
    ///
    /// See [`CommitmentInfo2::claimable_balance`]
    pub fn claimable_balances<T: PreimageMap>(
        &self,
        preimage_map: &T,
        new_holder_tx: Option<&CommitmentInfo2>,
        new_counterparty_tx: Option<&CommitmentInfo2>,
        channel_setup: &ChannelSetup,
        prev_setup: Option<&ChannelSetup>,
    ) -> Result<BalanceDelta, Status> {
        fn flatten_or_err(o: Option<Option<u64>>) -> Result<Option<u64>, Status> {
            match o {
                Some(None) => {
                    Err(Status::invalid_argument("commitment totals exceed the funding value"))
                }
                other => Ok(other.flatten()),
            }
        }
        assert!(
            new_holder_tx.is_some() || new_counterparty_tx.is_some(),
            "must have at least one new tx"
        );
        assert!(
            new_holder_tx.is_none() || new_counterparty_tx.is_none(),
            "must have at most one new tx"
        );
        // During a splice window, value each CURRENT info against the
        // funding it was built for (the R30 rule — the disconnect_sig
        // underflow): the channel-scoped currents may be NEW-funding
        // scale while an OLD-funding straggler arrives (or vice versa,
        // the crash22 shape), and cross-funding valuation underflows
        // checked_sub. Three sources, in order:
        //  - an old-funding straggler's "before" is the OLD funding's
        //    own last state: the splice snapshot record;
        //  - channel-scoped currents tagged for the previous funding
        //    are valued against the previous funding;
        //  - anything else is valued against the new tx's view.
        let straggler_funding =
            prev_setup.filter(|p| p.funding_outpoint == channel_setup.funding_outpoint);
        let prev_value_sat = prev_setup.map(|p| p.channel_value_sat);
        let snap = self.prev_funding_commitment.as_ref();

        let cur_holder = match (&straggler_funding, snap) {
            (Some(_), Some(s)) => s.current_holder_info.clone(),
            _ => self.current_holder_commit_info.clone(),
        };
        let cur_counterparty = match (&straggler_funding, snap) {
            (Some(_), Some(s)) => s.current_counterparty_info.clone(),
            _ => self.current_counterparty_commit_info.clone(),
        };
        let cur_value_sat = if straggler_funding.is_some() {
            channel_setup.channel_value_sat
        } else {
            prev_value_sat.unwrap_or(channel_setup.channel_value_sat)
        };
        debug!(
            "claimable-diag: straggler={} snap_holder={} snap_cp={} cur_holder={} cur_cp={} cur_value={} view_value={} prev_value={:?}",
            straggler_funding.is_some(),
            snap.map(|s| s.current_holder_info.is_some()).unwrap_or(false),
            snap.map(|s| s.current_counterparty_info.is_some()).unwrap_or(false),
            cur_holder.is_some(),
            cur_counterparty.is_some(),
            cur_value_sat,
            channel_setup.channel_value_sat,
            prev_value_sat,
        );

        // Case B (the 33× live residual, Round 30): a NEW-funding
        // commitment re-validated while the channel currents are already
        // new-scale — valuing them against prev (1M) underflows. The
        // per-side funding tags record which funding each current info
        // was built for: tagged for the new tx's view → value against
        // the view; anything else → the previous funding (crash22/legacy).
        let cur_holder_value_sat = if self
            .holder_commitment_funding
            .is_some_and(|f| f == channel_setup.funding_outpoint)
        {
            channel_setup.channel_value_sat
        } else {
            prev_value_sat.unwrap_or(channel_setup.channel_value_sat)
        };
        let cur_counterparty_value_sat = if self
            .counterparty_commitment_funding
            .is_some_and(|f| f == channel_setup.funding_outpoint)
        {
            channel_setup.channel_value_sat
        } else {
            prev_value_sat.unwrap_or(channel_setup.channel_value_sat)
        };

        // Our balance in the holder commitment tx. On the straggler path
        // the snapshot may hold NEW-funding data (the live order: the
        // new-funding signs precede the swap, so the swap-time snapshot
        // captures already-rebuilt currents — diag2 req429: cur=1,095,120
        // against a 1M view); a cross-funding valuation underflows and
        // must mean "no usable before-state for this funding" (the
        // initial-value fallback), never a rejection.
        let cur_holder_bal = if straggler_funding.is_some() {
            cur_holder.as_ref().and_then(|tx| {
                tx.claimable_balance(preimage_map, channel_setup.is_outbound, cur_value_sat)
            })
        } else {
            // Cross-scale currents (the tag/currents interleave of the
            // resume dance — #106 residual): an underflow means the
            // currents belong to another era's scale — no usable
            // before-state for this funding, never a rejection (the
            // documented R30 doctrine, now applied to both cur sides).
            cur_holder.as_ref().and_then(|tx| {
                tx.claimable_balance(preimage_map, channel_setup.is_outbound, cur_holder_value_sat)
            })
        };
        // Our balance in the counterparty commitment tx
        let cur_cp_bal = if straggler_funding.is_some() {
            cur_counterparty.as_ref().and_then(|tx| {
                tx.claimable_balance(preimage_map, channel_setup.is_outbound, cur_value_sat)
            })
        } else {
            cur_counterparty.as_ref().and_then(|tx| {
                tx.claimable_balance(
                    preimage_map,
                    channel_setup.is_outbound,
                    cur_counterparty_value_sat,
                )
            })
        };
        // Our overall balance is the lower of the two
        let cur_bal_opt = min_opt(cur_holder_bal, cur_cp_bal);

        // Perform balance calculations given the new transaction.
        // The `.or` fallbacks are ERA-AWARE (the disconnect_sig decode's
        // last hole): when a straggler is being validated against the
        // retiring funding's view, the absent new-tx side must fall
        // back to the info OF THAT ERA (the snapshot's copy), not the
        // channel-level fields which may already hold the new funding's
        // scale — valuing those against the old view underflows
        // checked_sub (new-era 1,099,000 vs the 1,000,000 view).
        let new_holder_fallback = self.holder_commit_info_for(&channel_setup.funding_outpoint);
        let new_cp_fallback = self.counterparty_commit_info_for(&channel_setup.funding_outpoint);
        // An explicit new tx that overflows its view is a real violation
        // (hard error); a FALLBACK overflow is cross-scale stored state
        // (the #106 interleave) — absent, not rejected.
        let new_holder_bal = if new_holder_tx.is_some() {
            flatten_or_err(new_holder_tx.map(|tx| {
                tx.claimable_balance(
                    preimage_map,
                    channel_setup.is_outbound,
                    channel_setup.channel_value_sat,
                )
            }))?
        } else {
            new_holder_fallback.and_then(|tx| {
                tx.claimable_balance(
                    preimage_map,
                    channel_setup.is_outbound,
                    channel_setup.channel_value_sat,
                )
            })
        };
        let new_cp_bal = if new_counterparty_tx.is_some() {
            flatten_or_err(new_counterparty_tx.map(|tx| {
                tx.claimable_balance(
                    preimage_map,
                    channel_setup.is_outbound,
                    channel_setup.channel_value_sat,
                )
            }))?
        } else {
            new_cp_fallback.and_then(|tx| {
                tx.claimable_balance(
                    preimage_map,
                    channel_setup.is_outbound,
                    channel_setup.channel_value_sat,
                )
            })
        };
        let new_bal =
            min_opt(new_holder_bal, new_cp_bal).expect("already checked that we have a new tx");

        // If this is the first commitment, we will have no current balance.
        // We will use our funding amount, or zero if we are not the funder.
        let cur_bal = cur_bal_opt.unwrap_or_else(|| self.initial_holder_value);

        debug!(
            "balance {} -> {} --- cur h {} c {} new h {} c {}",
            cur_bal,
            new_bal,
            self.current_holder_commit_info.is_some(),
            self.current_counterparty_commit_info.is_some(),
            new_holder_tx.is_some(),
            new_counterparty_tx.is_some()
        );

        Ok(BalanceDelta(cur_bal, new_bal))
    }

    /// Return channel balances
    pub fn balance<T: PreimageMap + core::fmt::Debug>(
        &self,
        preimage_map: &T,
        channel_setup: &ChannelSetup,
        is_ready: bool,
    ) -> ChannelBalance {
        #[cfg(not(feature = "log_pretty_print"))]
        debug!("{:?}", preimage_map);
        #[cfg(feature = "log_pretty_print")]
        debug!("{:#?}", preimage_map);

        // If either of commitments is missing, return 0.
        if self.current_holder_commit_info.is_none()
            || self.current_counterparty_commit_info.is_none()
        {
            return ChannelBalance::zero();
        }

        let holder_info = self.current_holder_commit_info.as_ref().unwrap();
        let counterparty_info = self.current_counterparty_commit_info.as_ref().unwrap();

        // Our balance in the holder commitment tx. The informational
        // path reports 0 on a totals/funding mismatch rather than
        // failing (the validating path rejects via claimable_balances).
        let cur_holder_bal = holder_info
            .claimable_balance(
                preimage_map,
                channel_setup.is_outbound,
                channel_setup.channel_value_sat,
            )
            .unwrap_or_else(|| {
                warn!("claimable underflow in balance() (holder) — reporting 0");
                0
            });
        // Our balance in the counterparty commitment tx
        let cur_cp_bal = counterparty_info
            .claimable_balance(
                preimage_map,
                channel_setup.is_outbound,
                channel_setup.channel_value_sat,
            )
            .unwrap_or_else(|| {
                warn!("claimable underflow in balance() (counterparty) — reporting 0");
                0
            });
        // Our overall balance is the lower of the two.  Use the htlc values from the same.
        // TODO(514) - might be more correct to check the HTLC value for each payment hash, and do
        // Math.min on each one, then sum that.  If an htlc exists in one commitment but not the
        // other if we offered, then it would be -value, if we are receiving, it would be
        // 0. i.e. Math.min(0, value)
        let (cur_bal, received_htlc, offered_htlc, received_htlc_count, offered_htlc_count) =
            if cur_holder_bal < cur_cp_bal {
                let (received_htlc, offered_htlc, received_count, offered_count) =
                    holder_info.htlc_balance();
                (cur_holder_bal, received_htlc, offered_htlc, received_count, offered_count)
            } else {
                let (received_htlc, offered_htlc, received_count, offered_count) =
                    counterparty_info.htlc_balance();
                (cur_cp_bal, received_htlc, offered_htlc, received_count, offered_count)
            };

        let (claimable, sweeping) = if self.channel_closed { (0, cur_bal) } else { (cur_bal, 0) };
        let (stub_count, unconfirmed_count, channel_count, closing_count) = if self.channel_closed {
            (0, 0, 0, 1)
        } else if is_ready {
            (0, 0, 1, 0)
        } else {
            (0, 1, 0, 0)
        };
        let balance = ChannelBalance {
            claimable,
            received_htlc,
            offered_htlc,
            sweeping,
            stub_count,
            unconfirmed_count,
            channel_count,
            closing_count,
            received_htlc_count,
            offered_htlc_count,
        };
        balance
    }
}

/// Claimable balance before and after a new commitment tx, in satoshi
///
/// BalanceDelta(current_claimable_balance, new_claimable_balance)
pub struct BalanceDelta(pub u64, pub u64);

impl Default for BalanceDelta {
    fn default() -> Self {
        BalanceDelta(0, 0)
    }
}

// The minimum of two optional values.  If both are None, the result is None.
fn min_opt(a_opt: Option<u64>, b_opt: Option<u64>) -> Option<u64> {
    if let Some(a) = a_opt {
        if let Some(b) = b_opt {
            Some(a.min(b))
        } else {
            a_opt
        }
    } else {
        b_opt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::tx::{CommitmentInfo2, HTLCInfo2};
    use lightning::types::payment::PaymentHash;

    #[test]
    fn test_per_commitment_storage() {
        // Test bad idx
        let mut monitor = CounterpartyCommitmentSecrets::new();
        let secret: [u8; 32] =
            hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                .unwrap()
                .try_into()
                .unwrap();
        assert!(monitor.provide_secret(281474976710654, secret).is_err());

        // Test vectors from BOLT 3:
        let mut secrets: Vec<[u8; 32]> = Vec::new();
        let mut monitor;

        macro_rules! test_secrets {
            () => {
                let mut idx = 281474976710655;
                for secret in secrets.iter() {
                    assert_eq!(monitor.get_secret(idx).unwrap(), *secret);
                    idx -= 1;
                }
                assert_eq!(monitor.get_min_seen_secret(), idx + 1);
                assert!(monitor.get_secret(idx).is_none());
            };
        }

        {
            // insert_secret correct sequence
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c65716add7aa98ba7acb236352d665cab17345fe45b55fb879ff80e6bd0c41dd")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("969660042a28f32d9be17344e09374b379962d03db1574df5a8a5a47e19ce3f2")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710650, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("a5a64476122ca0925fb344bdc1854c1c0a59fc614298e50a33e331980a220f32")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710649, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("05cde6323d949933f7f7b78776bcc1ea6d9b31447732e3802e1f7ac44b650e17")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710648, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();
        }

        {
            // insert_secret #1 incorrect
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("02a40c85b6f28da08dfdbe0926c53fab2de6d28c10301f8f7c4073d5e42e3148")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710654, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #2 incorrect (#1 derived from incorrect)
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("02a40c85b6f28da08dfdbe0926c53fab2de6d28c10301f8f7c4073d5e42e3148")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("dddc3a8d14fddf2b68fa8c7fbad2748274937479dd0f8930d5ebb4ab6bd866a3")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710652, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #3 incorrect
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c51a18b13e8527e579ec56365482c62f180b7d5760b46e9477dae59e87ed423a")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710652, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #4 incorrect (1,2,3 derived from incorrect)
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("02a40c85b6f28da08dfdbe0926c53fab2de6d28c10301f8f7c4073d5e42e3148")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("dddc3a8d14fddf2b68fa8c7fbad2748274937479dd0f8930d5ebb4ab6bd866a3")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c51a18b13e8527e579ec56365482c62f180b7d5760b46e9477dae59e87ed423a")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("ba65d7b0ef55a3ba300d4e87af29868f394f8f138d78a7011669c79b37b936f4")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c65716add7aa98ba7acb236352d665cab17345fe45b55fb879ff80e6bd0c41dd")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("969660042a28f32d9be17344e09374b379962d03db1574df5a8a5a47e19ce3f2")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710650, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("a5a64476122ca0925fb344bdc1854c1c0a59fc614298e50a33e331980a220f32")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710649, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("05cde6323d949933f7f7b78776bcc1ea6d9b31447732e3802e1f7ac44b650e17")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710648, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #5 incorrect
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("631373ad5f9ef654bb3dade742d09504c567edd24320d2fcd68e3cc47e2ff6a6")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("969660042a28f32d9be17344e09374b379962d03db1574df5a8a5a47e19ce3f2")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710650, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #6 incorrect (5 derived from incorrect)
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("631373ad5f9ef654bb3dade742d09504c567edd24320d2fcd68e3cc47e2ff6a6")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("b7e76a83668bde38b373970155c868a653304308f9896692f904a23731224bb1")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710650, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("a5a64476122ca0925fb344bdc1854c1c0a59fc614298e50a33e331980a220f32")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710649, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("05cde6323d949933f7f7b78776bcc1ea6d9b31447732e3802e1f7ac44b650e17")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710648, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #7 incorrect
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c65716add7aa98ba7acb236352d665cab17345fe45b55fb879ff80e6bd0c41dd")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("969660042a28f32d9be17344e09374b379962d03db1574df5a8a5a47e19ce3f2")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710650, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("e7971de736e01da8ed58b94c2fc216cb1dca9e326f3a96e7194fe8ea8af6c0a3")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710649, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("05cde6323d949933f7f7b78776bcc1ea6d9b31447732e3802e1f7ac44b650e17")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710648, secrets.last().unwrap().clone())
                .is_err());
        }

        {
            // insert_secret #8 incorrect
            monitor = CounterpartyCommitmentSecrets::new();
            secrets.clear();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("7cc854b54e3e0dcdb010d7a3fee464a9687be6e8db3be6854c475621e007a5dc")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710655, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c7518c8ae4660ed02894df8976fa1a3659c1a8b4b5bec0c4b872abeba4cb8964")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710654, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("2273e227a5b7449b6e70f1fb4652864038b1cbf9cd7c043a7d6456b7fc275ad8")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710653, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("27cddaa5624534cb6cb9d7da077cf2b22ab21e9b506fd4998a51d54502e99116")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710652, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("c65716add7aa98ba7acb236352d665cab17345fe45b55fb879ff80e6bd0c41dd")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710651, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("969660042a28f32d9be17344e09374b379962d03db1574df5a8a5a47e19ce3f2")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710650, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("a5a64476122ca0925fb344bdc1854c1c0a59fc614298e50a33e331980a220f32")
                    .unwrap(),
            );
            monitor.provide_secret(281474976710649, secrets.last().unwrap().clone()).unwrap();
            test_secrets!();

            secrets.push([0; 32]);
            secrets.last_mut().unwrap()[0..32].clone_from_slice(
                &hex::decode("a7efbc61aac46d34f77778bac22c8a20c6a46ca460addc49009bda875ec88fa4")
                    .unwrap(),
            );
            assert!(monitor
                .provide_secret(281474976710648, secrets.last().unwrap().clone())
                .is_err());
        }
    }

    #[test]
    fn payments_summary_test() {
        let mut state = EnforcementState::new(1000000);

        // COUNTERPARTY
        let payment_hash = PaymentHash([3; 32]);
        let htlcs = vec![HTLCInfo2 { value_sat: 1000, payment_hash, cltv_expiry: 100 }];

        let cp_tx = make_tx(true, htlcs);

        // no payments yet
        assert!(state.payments_summary(None, None).is_empty());

        // pending add of outgoing HTLC
        let sum = state.payments_summary(None, Some(&cp_tx));
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // outgoing HTLC
        state.current_counterparty_commit_info = Some(cp_tx);
        let sum = state.payments_summary(None, None);
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // pending failed HTLC
        let cp_tx2 = make_tx(true, vec![]);
        let sum = state.payments_summary(None, Some(&cp_tx2));
        assert_eq!(sum.get(&payment_hash), Some(&0));

        state.current_counterparty_commit_info = Some(cp_tx2);
        let sum = state.payments_summary(None, None);
        assert_eq!(sum.get(&payment_hash), None);

        // HOLDER
        let payment_hash = PaymentHash([4; 32]);
        let htlcs = vec![HTLCInfo2 { value_sat: 1000, payment_hash, cltv_expiry: 100 }];
        let holder_tx = make_tx(false, htlcs);

        // no payments yet
        assert!(state.payments_summary(None, None).is_empty());

        // pending add of outgoing HTLC
        let sum = state.payments_summary(Some(&holder_tx), None);
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // outgoing HTLC
        state.current_holder_commit_info = Some(holder_tx);
        let sum = state.payments_summary(None, None);
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // pending failed HTLC
        let holder_tx2 = make_tx(false, vec![]);
        let sum = state.payments_summary(Some(&holder_tx2), None);
        assert_eq!(sum.get(&payment_hash), Some(&0));

        state.current_holder_commit_info = Some(holder_tx2);
        let sum = state.payments_summary(None, None);
        assert_eq!(sum.get(&payment_hash), None);
    }

    #[test]
    fn incoming_payments_summary_test() {
        let mut state = EnforcementState::new(1000000);

        let payment_hash = PaymentHash([3; 32]);
        let htlcs = vec![HTLCInfo2 { value_sat: 1000, payment_hash, cltv_expiry: 100 }];

        let cp_tx = make_tx(false, htlcs.clone());
        let holder_tx = make_tx(true, htlcs.clone());

        // no payments yet
        assert!(state.incoming_payments_summary(None, None).is_empty());

        // no payments with just one side
        assert!(state.incoming_payments_summary(Some(&holder_tx), None).is_empty());
        assert!(state.incoming_payments_summary(None, Some(&cp_tx)).is_empty());

        // pending add of outgoing HTLC
        let sum = state.incoming_payments_summary(Some(&holder_tx), Some(&cp_tx));
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // outgoing HTLC
        state.current_counterparty_commit_info = Some(cp_tx);
        state.current_holder_commit_info = Some(holder_tx);
        let sum = state.incoming_payments_summary(None, None);
        assert_eq!(sum.get(&payment_hash), Some(&1000));

        // pending failed HTLC
        let holder_tx2 = make_tx(true, vec![]);
        let cp_tx2 = make_tx(false, vec![]);

        let sum = state.incoming_payments_summary(None, Some(&cp_tx2));
        assert_eq!(sum.get(&payment_hash), Some(&0));

        let sum = state.incoming_payments_summary(Some(&holder_tx2), None);
        assert_eq!(sum.get(&payment_hash), Some(&0));
    }

    fn make_tx(is_received: bool, htlcs: Vec<HTLCInfo2>) -> CommitmentInfo2 {
        CommitmentInfo2::new(
            is_received,
            9000,
            10000,
            if is_received { vec![] } else { htlcs.clone() },
            if is_received { htlcs.clone() } else { vec![] },
            1000,
        )
    }

    #[test]
    fn test_counterparty_secrets_trailing_zero_padding() {
        // Trailing zero-secret entries are ignored during comparison
        let mut secrets1 = CounterpartyCommitmentSecrets::new();
        secrets1.old_secrets = vec![([1u8; 32], 200), ([2u8; 32], 100)];
        let mut secrets2 = CounterpartyCommitmentSecrets::new();
        secrets2.old_secrets =
            vec![([1u8; 32], 200), ([2u8; 32], 100), ([0u8; 32], 50), ([0u8; 32], 25)];

        assert_eq!(secrets1, secrets2);
    }

    #[test]
    fn test_counterparty_secrets_non_trailing_zero_invalid() {
        // A zero-secret entry in a non-trailing position is invalid
        let mut secrets1 = CounterpartyCommitmentSecrets::new();
        secrets1.old_secrets = vec![([1u8; 32], 200), ([2u8; 32], 100)];
        let mut secrets2 = CounterpartyCommitmentSecrets::new();
        secrets2.old_secrets = vec![([0u8; 32], 300), ([1u8; 32], 200), ([2u8; 32], 100)];

        assert_ne!(secrets1, secrets2);
    }

    #[test]
    fn test_counterparty_secrets_different_values() {
        let mut secrets1 = CounterpartyCommitmentSecrets::new();
        secrets1.old_secrets = vec![([1u8; 32], 200), ([2u8; 32], 100)];
        let mut secrets2 = CounterpartyCommitmentSecrets::new();
        secrets2.old_secrets = vec![([1u8; 32], 200), ([3u8; 32], 100)];

        assert_ne!(secrets1, secrets2);
    }

    #[test]
    fn test_counterparty_secrets_different_indices() {
        // Same secret bytes but different indices must not be equal
        let mut secrets1 = CounterpartyCommitmentSecrets::new();
        secrets1.old_secrets = vec![([1u8; 32], 200), ([2u8; 32], 100)];
        let mut secrets2 = CounterpartyCommitmentSecrets::new();
        secrets2.old_secrets = vec![([1u8; 32], 199), ([2u8; 32], 100)];

        assert_ne!(secrets1, secrets2);
    }
}
