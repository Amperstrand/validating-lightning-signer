use alloc::collections::VecDeque;
use core::borrow::Borrow;
use core::fmt::{self, Debug, Formatter};
use core::str::FromStr;
use core::time::Duration;

use scopeguard::defer;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::sha256d::Hash as Sha256dHash;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::key::UntweakedPublicKey;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, Signature};
use bitcoin::secp256k1::{schnorr, Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{secp256k1, Address, CompressedPublicKey, PrivateKey, ScriptBuf, Transaction, TxOut};
use bitcoin::{Network, OutPoint, Script};
use bitcoin_consensus_derive::{Decodable, Encodable};
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::ln::msgs::UnsignedGossipMessage;
use lightning::ln::script::ShutdownScript;
use lightning::offers::invoice::UnsignedBolt12Invoice;
use lightning::sign::{
    EntropySource, NodeSigner, Recipient, SignerProvider, SpendableOutputDescriptor,
};
use lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning::util::logger::Logger;
use lightning::util::ser::Writeable;
use lightning_invoice::{RawBolt11Invoice, SignedRawBolt11Invoice};
use serde::{Deserialize, Serialize};

#[allow(unused_imports)]
use log::*;

use serde_with::{serde_as, Bytes, IfIsHumanReadable};

use crate::chain::tracker::ChainTracker;
use crate::chain::tracker::Headers;
use crate::channel::{
    Channel, ChannelBalance, ChannelBase, ChannelCommitmentPointProvider, ChannelId, ChannelSetup,
    ChannelSlot, ChannelStub, SlotInfo,
};
use crate::invoice::{Invoice, InvoiceAttributes};
use crate::monitor::{ChainMonitor, ChainMonitorBase};
use crate::persist::model::NodeEntry;
use crate::persist::{Persist, SeedPersist};
use crate::policy::error::{policy_error, ValidationError};
use crate::policy::validator::{BalanceDelta, ValidatorFactory};
use crate::policy::validator::{EnforcementState, Validator};
use crate::policy::Policy;
#[cfg(feature = "timeless_workaround")]
use crate::policy::INVOICE_AHEAD_TOLERANCE;
use crate::policy_err;
use crate::prelude::*;
use crate::signer::derive::KeyDerivationStyle;
use crate::signer::my_keys_manager::MyKeysManager;
use crate::signer::StartingTimeFactory;
use crate::tx::tx::{CommitmentInfo2, PreimageMap};
use crate::txoo::get_latest_checkpoint;
use crate::util::clock::Clock;
use crate::util::crypto_utils::{
    ecdsa_sign, schnorr_signature_to_bitcoin_vec, signature_to_bitcoin_vec, taproot_sign,
};
use crate::util::debug_utils::{
    DebugBytes, DebugMapPaymentState, DebugMapPaymentSummary, DebugMapRoutedPayment,
};
use crate::util::ser_util::DurationHandler;
use crate::util::status::{failed_precondition, internal_error, invalid_argument, Status};
use crate::util::velocity::VelocityControl;
use crate::wallet::Wallet;
use vls_common::HexEncode;

// =============================================================================
// LOCK ORDERING
// =============================================================================
//
// Node has 4 mutex-protected fields. When acquiring multiple locks,
// always acquire in this order to prevent deadlocks:
//
//   1. tracker (ChainTracker)    - chain tip, block monitoring
//   2. channels (channel map)    - map of channel IDs to slots
//   3. channel_slot (per-channel) - individual channel data
//   4. state (NodeState)         - node-wide state, allowlist, payments
//
// Only *nested* acquisitions are constrained. Taking a lock, extracting what
// you need, and releasing it before acquiring the next one is always fine, and
// is preferred when possible.
//
// Methods that acquire multiple locks should reference this comment.
//
// State comes last because the signing path demands it: LDK calls into
// Node::with_channel, which locks a channel_slot and then calls channel
// methods that take node state (Channel::balance, htlcs_fulfilled, and many
// more in channel.rs). That slot -> state order is pervasive and cannot be
// reversed without restructuring most of channel.rs, so everything else
// conforms to it instead.
//
// The corollary is that methods running off the signing path must not hold
// state while reaching for a channel: channel_balance (admin RPC, heartbeat)
// and forget_channel both take state only after the slot guard is released.
// Holding state across a slot lock deadlocks against any concurrent signing
// operation - see test_channel_balance_vs_signing_ready.
// =============================================================================

/// Prune invoices expired more than this long ago
const INVOICE_PRUNE_TIME: Duration = Duration::from_secs(60 * 60 * 24);
/// Prune keysends expired more than this long ago
const KEYSEND_PRUNE_TIME: Duration = Duration::from_secs(0);

/// Number of blocks to wait before removing failed channel stubs
pub(crate) const CHANNEL_STUB_PRUNE_BLOCKS: u32 = 6;

/// Node configuration parameters.

#[derive(Copy, Clone, Debug)]
pub struct NodeConfig {
    /// The network type
    pub network: Network,
    /// The derivation style to use when deriving purpose-specific keys
    pub key_derivation_style: KeyDerivationStyle,
    /// Whether to use checkpoints for the tracker
    pub use_checkpoints: bool,
    /// Whether to allow deep reorgs
    ///
    /// This may be unsafe in the Lightning security model.
    pub allow_deep_reorgs: bool,
}

impl NodeConfig {
    /// Create a new node config with native key derivation
    pub fn new(network: Network) -> NodeConfig {
        let allow_deep_reorgs = if network == Network::Testnet { true } else { false };
        NodeConfig {
            network,
            key_derivation_style: KeyDerivationStyle::Native,
            use_checkpoints: true,
            allow_deep_reorgs,
        }
    }
}

/// Payment details and payment state
#[serde_as]
#[derive(Clone, Serialize, Deserialize)]
pub struct PaymentState {
    /// The hash of the invoice, as a unique ID
    #[serde_as(as = "IfIsHumanReadable<_, Bytes>")]
    pub invoice_hash: [u8; 32],
    /// Invoiced amount
    pub amount_msat: u64,
    /// Payee's public key, if known
    pub payee: PublicKey,
    /// Timestamp of the payment, as duration since the UNIX epoch
    #[serde_as(as = "IfIsHumanReadable<DurationHandler>")]
    pub duration_since_epoch: Duration,
    /// Expiry, as duration since the timestamp
    #[serde_as(as = "IfIsHumanReadable<DurationHandler>")]
    pub expiry_duration: Duration,
    /// Whether the invoice was fulfilled
    /// note: for issued invoices only
    pub is_fulfilled: bool,
    /// Payment type
    pub payment_type: PaymentType,
}

impl Debug for PaymentState {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("PaymentState")
            .field("invoice_hash", &DebugBytes(&self.invoice_hash))
            .field("amount_msat", &self.amount_msat)
            .field("payee", &self.payee)
            .field("duration_since_epoch", &self.duration_since_epoch)
            .field("expiry_duration", &self.expiry_duration)
            .field("is_fulfilled", &self.is_fulfilled)
            .field("payment_type", &self.payment_type)
            .finish()
    }
}

/// Outgoing payment type
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PaymentType {
    /// We are paying an invoice
    Invoice,
    /// We are sending via keysend
    Keysend,
}

/// Display as string for PaymentType
impl fmt::Display for PaymentType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Invoice => "invoice",
                Self::Keysend => "keysend",
            }
        )
    }
}

/// Keeps track of incoming and outgoing HTLCs for a routed payment
#[derive(Clone, Debug)]
pub struct RoutedPayment {
    /// Incoming payments per channel in satoshi
    pub incoming: OrderedMap<ChannelId, u64>,
    /// Outgoing payments per channel in satoshi
    pub outgoing: OrderedMap<ChannelId, u64>,
    /// Minimum incoming CLTV expiry (block height) across all channels
    pub incoming_cltv_min: Option<u32>,
    /// Maximum outgoing CLTV expiry (block height) across all channels
    pub outgoing_cltv_max: Option<u32>,
    /// The preimage for the hash, filled in on success
    pub preimage: Option<PaymentPreimage>,
}

impl RoutedPayment {
    /// Create an empty routed payment
    pub fn new() -> RoutedPayment {
        RoutedPayment {
            incoming: OrderedMap::new(),
            outgoing: OrderedMap::new(),
            incoming_cltv_min: None,
            outgoing_cltv_max: None,
            preimage: None,
        }
    }

    /// Whether we know the preimage, and therefore the incoming is claimable
    pub fn is_fulfilled(&self) -> bool {
        self.preimage.is_some()
    }

    /// Whether there is any incoming payment
    pub fn is_no_incoming(&self) -> bool {
        self.incoming.values().into_iter().sum::<u64>() == 0
    }

    /// Whether there is no outgoing payment
    pub fn is_no_outgoing(&self) -> bool {
        self.outgoing.values().into_iter().sum::<u64>() == 0
    }

    /// The total incoming and outgoing, if this channel updates to the specified values
    pub fn updated_incoming_outgoing(
        &self,
        channel_id: &ChannelId,
        incoming_amount_sat: u64,
        outgoing_amount_sat: u64,
    ) -> (u64, u64) {
        let incoming_sum = self.incoming.values().sum::<u64>() + incoming_amount_sat
            - *self.incoming.get(channel_id).unwrap_or(&0);
        let outgoing_sum = self.outgoing.values().sum::<u64>() + outgoing_amount_sat
            - *self.outgoing.get(channel_id).unwrap_or(&0);

        (incoming_sum, outgoing_sum)
    }

    /// The total incoming and outgoing, in satoshi
    pub fn incoming_outgoing(&self) -> (u64, u64) {
        (
            self.incoming.values().into_iter().sum::<u64>(),
            self.outgoing.values().into_iter().sum::<u64>(),
        )
    }

    /// Apply incoming and outgoing payment for a channel, in satoshi
    pub fn apply(
        &mut self,
        channel_id: &ChannelId,
        incoming_amount_sat: u64,
        outgoing_amount_sat: u64,
        incoming_cltv: Option<u32>,
        outgoing_cltv: Option<u32>,
    ) {
        self.incoming.insert(channel_id.clone(), incoming_amount_sat);
        self.outgoing.insert(channel_id.clone(), outgoing_amount_sat);

        self.incoming_cltv_min = merge_cltv(self.incoming_cltv_min, incoming_cltv, u32::min);
        self.outgoing_cltv_max = merge_cltv(self.outgoing_cltv_max, outgoing_cltv, u32::max);
    }

    /// Get CLTV bounds for validation
    /// Returns Some((incoming_min, outgoing_max)) if both bounds exist (routed payment)
    /// Returns None if either bound is missing (terminal or originating payment)
    pub fn get_cltv_bounds(&self) -> Option<(u32, u32)> {
        self.updated_cltv_bounds(None, None)
    }

    /// The CLTV bounds if HTLCs with these CLTVs were also applied,
    /// see [RoutedPayment::get_cltv_bounds]
    pub fn updated_cltv_bounds(
        &self,
        incoming_cltv: Option<u32>,
        outgoing_cltv: Option<u32>,
    ) -> Option<(u32, u32)> {
        let incoming_min = merge_cltv(self.incoming_cltv_min, incoming_cltv, u32::min);
        let outgoing_max = merge_cltv(self.outgoing_cltv_max, outgoing_cltv, u32::max);
        incoming_min.zip(outgoing_max)
    }
}

/// Merge a recorded CLTV bound with a new one, keeping the one `pick` chooses when both exist
fn merge_cltv(recorded: Option<u32>, new: Option<u32>, pick: fn(u32, u32) -> u32) -> Option<u32> {
    match (recorded, new) {
        (Some(a), Some(b)) => Some(pick(a, b)),
        (a, b) => a.or(b),
    }
}

/// The lowest incoming and highest outgoing CLTV expiry of the HTLCs for a payment hash in a
/// commitment
fn htlc_cltvs_for_hash(info: &CommitmentInfo2, hash: &PaymentHash) -> (Option<u32>, Option<u32>) {
    // For counterparty commitment: offered=incoming (counterparty offers to us),
    //                              received=outgoing (counterparty receives from us)
    // For holder commitment: offered=outgoing (we offer to counterparty),
    //                        received=incoming (we receive from counterparty)
    let (incoming_htlcs, outgoing_htlcs) = if info.is_counterparty_broadcaster {
        (&info.offered_htlcs, &info.received_htlcs)
    } else {
        (&info.received_htlcs, &info.offered_htlcs)
    };
    let incoming_cltv =
        incoming_htlcs.iter().filter(|h| h.payment_hash == *hash).map(|h| h.cltv_expiry).min();
    let outgoing_cltv =
        outgoing_htlcs.iter().filter(|h| h.payment_hash == *hash).map(|h| h.cltv_expiry).max();
    (incoming_cltv, outgoing_cltv)
}

/// Enforcement state for a node
pub struct NodeState {
    /// Added invoices for outgoing payments indexed by their payment hash
    pub invoices: Map<PaymentHash, PaymentState>,
    /// Issued invoices for incoming payments indexed by their payment hash
    pub issued_invoices: Map<PaymentHash, PaymentState>,
    /// Payment states.
    /// There is one entry for each invoice.  Entries also exist for HTLCs
    /// we route.
    pub payments: Map<PaymentHash, RoutedPayment>,
    /// Accumulator of excess payment amount in satoshi, for tracking certain
    /// payment corner cases.
    /// If this falls below zero, the attempted commit is failed.
    // TODO(519) fee accumulation adjustment
    // As we accumulate routing fees, this value grows without bounds.  We should
    // take accumulated fees out over time to keep this bounded.
    pub excess_amount: u64,
    /// Prefix for emitted logs lines
    pub log_prefix: String,
    /// Per node velocity control
    pub velocity_control: VelocityControl,
    /// Per node fee velocity control
    pub fee_velocity_control: VelocityControl,
    /// Last summary string
    pub last_summary: String,
    /// dbid high water mark
    pub dbid_high_water_mark: u64,
    /// Set of allowed addresses or scripts for the node
    pub allowlist: OrderedSet<Allowable>,
}

impl Debug for NodeState {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("NodeState")
            .field("invoices", &DebugMapPaymentState(&self.invoices))
            .field("issued_invoices", &DebugMapPaymentState(&self.issued_invoices))
            .field("payments", &DebugMapRoutedPayment(&self.payments))
            .field("excess_amount", &self.excess_amount)
            .field("log_prefix", &self.log_prefix)
            .field("velocity_control", &self.velocity_control)
            .field("last_summary", &self.last_summary)
            .field("dbid_high_water_mark", &self.dbid_high_water_mark)
            .finish()
    }
}

impl PreimageMap for NodeState {
    fn has_preimage(&self, hash: &PaymentHash) -> bool {
        self.payments.get(hash).map(|p| p.preimage.is_some()).unwrap_or(false)
    }
}

impl NodeState {
    /// Create a state
    pub fn new(
        velocity_control: VelocityControl,
        fee_velocity_control: VelocityControl,
        allowlist: Vec<Allowable>,
    ) -> Self {
        NodeState {
            invoices: Map::new(),
            issued_invoices: Map::new(),
            payments: Map::new(),
            excess_amount: 0,
            log_prefix: String::new(),
            velocity_control,
            fee_velocity_control,
            last_summary: String::new(),
            dbid_high_water_mark: 0,
            allowlist: allowlist.into_iter().collect(),
        }
    }

    /// Restore a state from persistence.
    ///
    /// Corrupted entries (keys of the wrong length) are REFUSED with an
    /// error, never a panic and never a silent fallback to an empty state
    /// (Q4, Ops #183).
    pub fn restore(
        invoices_v: Vec<(Vec<u8>, PaymentState)>,
        issued_invoices_v: Vec<(Vec<u8>, PaymentState)>,
        payments_v: Vec<(Vec<u8>, RoutedPayment)>,
        preimages: Vec<[u8; 32]>,
        excess_amount: u64,
        velocity_control: VelocityControl,
        fee_velocity_control: VelocityControl,
        dbid_high_water_mark: u64,
        allowlist: Vec<Allowable>,
    ) -> Result<Self, Status> {
        let to_hash32 = |k: Vec<u8>, what: &str| -> Result<PaymentHash, Status> {
            let bytes: [u8; 32] = k
                .try_into()
                .map_err(|_| {
                    invalid_argument(format!(
                        "{what} should have been persisted from 32 byte PaymentHash"
                    ))
                })?;
            Ok(PaymentHash(bytes))
        };
        let invoices = invoices_v
            .into_iter()
            .map(|(k, v)| Ok((to_hash32(k, "invoice keys")?, v.into())))
            .collect::<Result<Map<PaymentHash, PaymentState>, Status>>()?;
        let issued_invoices = issued_invoices_v
            .into_iter()
            .map(|(k, v)| Ok((to_hash32(k, "issued_invoices keys")?, v.into())))
            .collect::<Result<Map<PaymentHash, PaymentState>, Status>>()?;
        // The routed-payment ledger as persisted (Q4, Ops #183). Entries
        // written before the ledger was persisted carry no payments here;
        // their per-hash records are rebuilt from the channel state by
        // `Channel::restore_payments` after the node is constructed.
        let mut payments: Map<PaymentHash, RoutedPayment> = payments_v
            .into_iter()
            .map(|(k, v)| Ok((to_hash32(k, "payments keys")?, v)))
            .collect::<Result<Map<PaymentHash, RoutedPayment>, Status>>()?;
        for preimage in preimages {
            let hash = PaymentHash(Sha256Hash::hash(&preimage).to_byte_array());
            let entry = payments.entry(hash).or_insert_with(|| RoutedPayment::new());
            entry.preimage = Some(PaymentPreimage(preimage));
        }
        Ok(NodeState {
            invoices,
            issued_invoices,
            payments,
            excess_amount,
            log_prefix: String::new(),
            velocity_control,
            fee_velocity_control,
            last_summary: String::new(),
            dbid_high_water_mark,
            allowlist: allowlist.into_iter().collect(),
        })
    }

    fn with_log_prefix(
        self,
        velocity_control: VelocityControl,
        fee_velocity_control: VelocityControl,
        log_prefix: String,
    ) -> Self {
        NodeState {
            invoices: self.invoices,
            issued_invoices: self.issued_invoices,
            payments: self.payments,
            excess_amount: self.excess_amount,
            log_prefix,
            velocity_control,
            fee_velocity_control,
            last_summary: String::new(),
            dbid_high_water_mark: self.dbid_high_water_mark,
            allowlist: self.allowlist,
        }
    }

    /// Return a summary for debugging and whether it changed since last call
    pub fn summary(&mut self) -> (String, bool) {
        let summary = format!(
            "NodeState::summary {}: {} invoices, {} issued_invoices, {} payments, excess_amount {}, dbid_high_water_mark {}",
            self.log_prefix,
            self.invoices.len(),
            self.issued_invoices.len(),
            self.payments.len(),
            self.excess_amount,
            self.dbid_high_water_mark,
        );
        if self.last_summary != summary {
            self.last_summary = summary.clone();
            (summary, true)
        } else {
            (summary, false)
        }
    }

    #[cfg(test)]
    pub(crate) fn validate_and_apply_payments(
        &mut self,
        channel_id: &ChannelId,
        incoming_payment_summary: &Map<PaymentHash, u64>,
        outgoing_payment_summary: &Map<PaymentHash, u64>,
        balance_delta: &BalanceDelta,
        validator: Arc<dyn Validator>,
    ) -> Result<(), ValidationError> {
        self.validate_payments(
            channel_id,
            incoming_payment_summary,
            outgoing_payment_summary,
            balance_delta,
            validator.clone(),
            None,
        )?;
        self.apply_payments(
            channel_id,
            incoming_payment_summary,
            outgoing_payment_summary,
            balance_delta,
            validator.clone(),
            None,
        );
        Ok(())
    }
    /// Validate outgoing in-flight payment amounts as a result of a new commitment tx.
    ///
    /// The following policies are checked:
    /// - no overpayment for any invoice.
    /// - Sends without invoices (e.g. keysend) are only allowed if
    /// `policy.require_invoices` is false.
    ///
    /// The amounts are in satoshi.
    ///
    /// `commit_info` is the commitment being validated.  Its HTLCs are included in the CLTV
    /// delta check, so the commitment that introduces a bad delta is the one rejected.
    pub fn validate_payments(
        &self,
        channel_id: &ChannelId,
        incoming_payment_summary: &Map<PaymentHash, u64>,
        outgoing_payment_summary: &Map<PaymentHash, u64>,
        balance_delta: &BalanceDelta,
        validator: Arc<dyn Validator>,
        commit_info: Option<&CommitmentInfo2>,
    ) -> Result<(), ValidationError> {
        let mut debug_on_return = scoped_debug_return!(self);
        debug!(
            "{} validating payments on channel {} - in {:?} out {:?}",
            self.log_prefix,
            channel_id,
            &DebugMapPaymentSummary(&incoming_payment_summary),
            &DebugMapPaymentSummary(&outgoing_payment_summary)
        );

        let mut hashes: UnorderedSet<&PaymentHash> = UnorderedSet::new();
        hashes.extend(incoming_payment_summary.keys());
        hashes.extend(outgoing_payment_summary.keys());

        let mut unbalanced = Vec::new();

        // Preflight check
        for hash_r in hashes.iter() {
            let hash = **hash_r;
            let incoming_for_chan_sat =
                incoming_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
            let outgoing_for_chan_sat =
                outgoing_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
            let payment = self.payments.get(&hash);
            let (incoming_cltv, outgoing_cltv) =
                commit_info.map_or((None, None), |info| htlc_cltvs_for_hash(info, &hash));
            let cltv_bounds = match payment {
                Some(p) => p.updated_cltv_bounds(incoming_cltv, outgoing_cltv),
                None => incoming_cltv.zip(outgoing_cltv),
            };
            if let Some((incoming_cltv, outgoing_cltv)) = cltv_bounds {
                validator.validate_payment_cltv(incoming_cltv, outgoing_cltv)?;
            }
            let (incoming_sat, outgoing_sat) = if let Some(p) = payment {
                p.updated_incoming_outgoing(
                    channel_id,
                    incoming_for_chan_sat,
                    outgoing_for_chan_sat,
                )
            } else {
                (incoming_for_chan_sat, outgoing_for_chan_sat)
            };
            let invoiced_amount = self.invoices.get(&hash).map(|i| i.amount_msat);
            if let Err(err) = validator.validate_payment_balance(
                incoming_sat * 1000,
                outgoing_sat * 1000,
                invoiced_amount,
            ) {
                // TODO(331) workaround for an uninvoiced existing payment
                // is allowed to go out of balance because LDK does not
                // provide the preimage in time and removes the incoming HTLC first.
                // That only ever shrinks the incoming side, so the total outgoing
                // amount must not grow.  Any committed incoming HTLC creates the
                // payment entry, so without this a node could reuse that payment hash
                // to add unbounded outgoing HTLCs, on any channel (#589).
                let allow_existing_unbalanced = invoiced_amount.is_none()
                    && payment.is_some_and(|p| outgoing_sat <= p.incoming_outgoing().1);
                if allow_existing_unbalanced {
                    #[cfg(not(feature = "log_pretty_print"))]
                    warn!(
                        "unbalanced routed payment on channel {} for hash {:?} \
                         payment state {:?}: {:}",
                        channel_id,
                        DebugBytes(&hash.0),
                        payment,
                        err,
                    );
                    #[cfg(feature = "log_pretty_print")]
                    warn!(
                        "unbalanced routed payment on channel {} for hash {:?} \
                         payment state {:#?}: {:}",
                        channel_id,
                        DebugBytes(&hash.0),
                        payment,
                        err,
                    );
                } else {
                    #[cfg(not(feature = "log_pretty_print"))]
                    error!(
                        "unbalanced payment on channel {} for hash {:?} payment state {:?}: {:}",
                        channel_id,
                        DebugBytes(&hash.0),
                        payment,
                        err
                    );
                    #[cfg(feature = "log_pretty_print")]
                    error!(
                        "unbalanced payment on channel {} for hash {:?} payment state {:#?}: {:}",
                        channel_id,
                        DebugBytes(&hash.0),
                        payment,
                        err
                    );
                    unbalanced.push(hash);
                }
            }
        }

        if !unbalanced.is_empty() {
            policy_err!(
                validator,
                "policy-commitment-htlc-routing-balance",
                "unbalanced payments on channel {}: {:?}",
                channel_id,
                unbalanced.into_iter().map(|h| h.0.to_hex()).collect::<Vec<_>>()
            );
        }

        if validator.enforce_balance() {
            info!(
                "{} validate payments adjust excess {} +{} -{}",
                self.log_prefix, self.excess_amount, balance_delta.1, balance_delta.0
            );
            self.excess_amount
                .checked_add(balance_delta.1)
                .expect("NodeState.excess_amount + new claimable balance should fit in u64")
                .checked_sub(balance_delta.0)
                .ok_or_else(|| {
                    // policy-routing-deltas-only-htlc
                    policy_error(
                        "policy-routing-balanced",
                        format!(
                            "shortfall {} + {} - {}",
                            self.excess_amount, balance_delta.1, balance_delta.0
                        ),
                    )
                })?;
        }
        *debug_on_return = false;
        Ok(())
    }

    /// Apply outgoing in-flight payment amounts as a result of a new commitment tx.
    /// Must call [NodeState::validate_payments] first.
    pub fn apply_payments(
        &mut self,
        channel_id: &ChannelId,
        incoming_payment_summary: &Map<PaymentHash, u64>,
        outgoing_payment_summary: &Map<PaymentHash, u64>,
        balance_delta: &BalanceDelta,
        validator: Arc<dyn Validator>,
        commit_info: Option<&CommitmentInfo2>,
    ) {
        debug!("applying payments on channel {}", channel_id);

        let mut hashes: UnorderedSet<&PaymentHash> = UnorderedSet::new();
        hashes.extend(incoming_payment_summary.keys());
        hashes.extend(outgoing_payment_summary.keys());

        let mut fulfilled_issued_invoices = Vec::new();

        // Preflight check
        for hash_r in hashes.iter() {
            let hash = **hash_r;
            let payment = self.payments.entry(hash).or_insert_with(|| RoutedPayment::new());
            if let Some(issued) = self.issued_invoices.get(&hash) {
                if !payment.is_fulfilled() {
                    let incoming_for_chan_sat =
                        incoming_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
                    let outgoing_for_chan_sat =
                        outgoing_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
                    let (incoming_sat, outgoing_sat) = payment.updated_incoming_outgoing(
                        channel_id,
                        incoming_for_chan_sat,
                        outgoing_for_chan_sat,
                    );
                    if incoming_sat >= outgoing_sat + issued.amount_msat / 1000 {
                        fulfilled_issued_invoices.push(hash);
                    }
                }
            }
        }

        for hash in fulfilled_issued_invoices.iter() {
            if let Some(issued) = self.issued_invoices.get_mut(hash) {
                issued.is_fulfilled = true;
            }
        }

        if validator.enforce_balance() {
            info!(
                "{} apply payments adjust excess {} +{} -{}",
                self.log_prefix, self.excess_amount, balance_delta.1, balance_delta.0
            );
            let excess_amount = self
                .excess_amount
                .checked_add(balance_delta.1)
                .expect("NodeState::validate_payments ensured that NodeState.excess_amount + new claimable balance should fit in u64")
                .checked_sub(balance_delta.0)
                .expect("NodeState::validate_payments ensured that NodeState.excess_amount + new claimable balance covers current claimable balance");
            for hash in fulfilled_issued_invoices.iter() {
                debug!("mark issued invoice {} as fulfilled", hash.0.to_hex());
                let payment = self.payments.get_mut(&*hash).expect("apply_payments Preflight should have inserted every PaymentHash in fulfilled_issued_invoices in  NodeState.payments");
                // Mark as fulfilled by setting a dummy preimage.
                // This has the side-effect of the payment amount not being added
                // to the excess_amount, because we set the preimage after the balance
                // delta has already been calculated.
                payment.preimage = Some(PaymentPreimage([0; 32]));
            }
            self.excess_amount = excess_amount;
        }

        debug!(
            "applying incoming payments from channel {} - {:?}",
            channel_id, incoming_payment_summary
        );

        for hash_r in hashes.iter() {
            let hash = **hash_r;
            let incoming_sat = incoming_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
            let outgoing_sat = outgoing_payment_summary.get(&hash).map(|a| *a).unwrap_or(0);
            let payment = self.payments.get_mut(&hash).expect("apply_payments preflight should have inserted every PaymentHash from incoming_payment_summary/outgoing_payment_summary in NodeState.payments");

            let (incoming_cltv, outgoing_cltv) =
                commit_info.map_or((None, None), |info| htlc_cltvs_for_hash(info, &hash));

            payment.apply(channel_id, incoming_sat, outgoing_sat, incoming_cltv, outgoing_cltv);
        }

        trace_node_state!(self);
    }

    /// Fulfills an HTLC.
    /// Performs bookkeeping on any invoice or routed payment with this payment hash.
    /// Fails if `excess_amount` can't cover a routed payment's outgoing amount.
    pub fn htlc_fulfilled(
        &mut self,
        channel_id: &ChannelId,
        preimage: PaymentPreimage,
        validator: Arc<dyn Validator>,
    ) -> Result<bool, ValidationError> {
        let payment_hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
        let mut fulfilled = false;
        if let Some(payment) = self.payments.get_mut(&payment_hash) {
            // Getting an HTLC preimage moves HTLC values to the virtual balance of the recipient
            // on both input and output.
            // We gain the difference between the input and the output amounts,
            // so record that in the excess_amount register.
            // However, when we pay an invoice, the excess_amount is not
            // updated.
            if payment.preimage.is_some() {
                info!(
                    "{} duplicate preimage {} on channel {}",
                    self.log_prefix,
                    payment_hash.0.to_hex(),
                    channel_id
                );
            } else {
                let (incoming, outgoing) = payment.incoming_outgoing();
                if self.invoices.contains_key(&payment_hash) {
                    if incoming > 0 {
                        info!(
                            "{} preimage invoice+routing {} +{} -{} msat",
                            self.log_prefix,
                            payment_hash.0.to_hex(),
                            incoming,
                            outgoing
                        )
                    } else {
                        info!(
                            "{} preimage invoice {} -{} msat",
                            self.log_prefix,
                            payment_hash.0.to_hex(),
                            outgoing
                        )
                    }
                } else {
                    info!(
                        "{} preimage routing {} adjust excess {} +{} -{} msat",
                        self.log_prefix,
                        payment_hash.0.to_hex(),
                        self.excess_amount,
                        incoming,
                        outgoing
                    );
                    if validator.enforce_balance() {
                        self.excess_amount = self
                            .excess_amount
                            .checked_add(incoming)
                            .expect("NodeState.excess_amount + RoutedPayment incoming total should fit in u64")
                            .checked_sub(outgoing)
                            .ok_or_else(|| {
                                policy_error(
                                    "policy-routing-balanced",
                                    format!(
                                        "shortfall {} + {} - {}",
                                        self.excess_amount, incoming, outgoing
                                    ),
                                )
                            })?;
                    }
                }
                payment.preimage = Some(preimage);
                fulfilled = true;
            }
        }
        // Only after the shortfall check, so a failure leaves the invoice unfulfilled
        if let Some(issued) = self.issued_invoices.get_mut(&payment_hash) {
            if !issued.is_fulfilled {
                issued.is_fulfilled = true;
                fulfilled = true;
            }
        }
        Ok(fulfilled)
    }

    /// Fulfills HTLCs for a batch of preimages, see [NodeState::htlc_fulfilled].
    /// If any preimage fails, the whole batch is rolled back.
    pub fn htlcs_fulfilled(
        &mut self,
        channel_id: &ChannelId,
        preimages: Vec<PaymentPreimage>,
        validator: Arc<dyn Validator>,
    ) -> Result<bool, ValidationError> {
        // htlc_fulfilled only changes these fields, so saving them is enough to roll back
        let saved_excess_amount = self.excess_amount;
        let saved: Vec<_> = preimages
            .iter()
            .map(|preimage| {
                let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
                let issued = self.issued_invoices.get(&hash).map(|i| i.is_fulfilled);
                let payment = self.payments.get(&hash).map(|p| p.preimage);
                (hash, issued, payment)
            })
            .collect();
        let mut fulfilled = false;
        for preimage in preimages.into_iter() {
            match self.htlc_fulfilled(channel_id, preimage, Arc::clone(&validator)) {
                Ok(f) => fulfilled = f || fulfilled,
                Err(e) => {
                    for (hash, issued, payment) in saved.into_iter() {
                        if let Some(is_fulfilled) = issued {
                            self.issued_invoices
                                .get_mut(&hash)
                                .expect("htlc_fulfilled does not remove issued invoices")
                                .is_fulfilled = is_fulfilled;
                        }
                        if let Some(preimage) = payment {
                            self.payments
                                .get_mut(&hash)
                                .expect("htlc_fulfilled does not remove payments")
                                .preimage = preimage;
                        }
                    }
                    self.excess_amount = saved_excess_amount;
                    return Err(e);
                }
            }
        }
        Ok(fulfilled)
    }

    fn prune_time(pstate: &PaymentState) -> Duration {
        let mut prune = Duration::from_secs(0);
        prune += match pstate.payment_type {
            PaymentType::Invoice => INVOICE_PRUNE_TIME,
            PaymentType::Keysend => KEYSEND_PRUNE_TIME,
        };
        #[cfg(feature = "timeless_workaround")]
        {
            prune += INVOICE_AHEAD_TOLERANCE
        }
        prune
    }

    fn prune_issued_invoices(&mut self, now: Duration) -> bool {
        let mut modified = false;
        self.issued_invoices.retain(|hash, issued| {
            let keep =
                issued.duration_since_epoch + issued.expiry_duration + Self::prune_time(issued)
                    > now;
            if !keep {
                info!(
                    "pruning {} {:?} from issued_invoices",
                    issued.payment_type.to_string(),
                    DebugBytes(&hash.0)
                );
                modified = true;
            }
            keep
        });
        modified
    }

    fn prune_invoices(&mut self, now: Duration) -> bool {
        let invoices = &mut self.invoices;
        let payments = &mut self.payments;
        let prune: UnorderedSet<_> = invoices
            .iter_mut()
            .filter_map(|(hash, payment_state)| {
                let payments =
                    payments.get(hash).unwrap_or_else(|| {
                        // we create a payment struct for each invoice
                        panic!(
                            "missing payments struct for {}",
                            payment_state.payment_type.to_string(),
                        )
                    });
                if Self::is_invoice_prunable(now, hash, payment_state, payments) {
                    Some(*hash)
                } else {
                    None
                }
            })
            .collect();

        let mut modified = false;
        invoices.retain(|hash, state| {
            let keep = !prune.contains(hash);
            if !keep {
                info!(
                    "pruning {} {:?} from invoices",
                    state.payment_type.to_string(),
                    DebugBytes(&hash.0)
                );
                modified = true;
            }
            keep
        });
        payments.retain(|hash, _| {
            let keep = !prune.contains(hash);
            if !keep {
                info!(
                    "pruning {:?} from payments because invoice/keysend expired",
                    DebugBytes(&hash.0)
                );
                modified = true;
            }
            keep
        });
        modified
    }

    fn prune_forwarded_payments(&mut self) -> bool {
        let payments = &mut self.payments;
        let invoices = &self.invoices;
        let issued_invoices = &self.issued_invoices;
        let mut modified = false;
        payments.retain(|hash, payment| {
            let keep =
                !Self::is_forwarded_payment_prunable(hash, invoices, issued_invoices, payment);
            if !keep {
                info!("pruning {:?} from payments because forward has ended", DebugBytes(&hash.0));
                modified = true;
            }
            keep
        });
        modified
    }

    fn is_invoice_prunable(
        now: Duration,
        hash: &PaymentHash,
        state: &PaymentState,
        payment: &RoutedPayment,
    ) -> bool {
        let is_payment_complete = payment.is_fulfilled() || payment.is_no_outgoing();
        let is_past_prune_time =
            now > state.duration_since_epoch + state.expiry_duration + Self::prune_time(state);
        // warn if past prune time but incomplete
        if is_past_prune_time && !is_payment_complete {
            warn!(
                "{} {:?} is past prune time but there are still pending outgoing payments",
                state.payment_type.to_string(),
                DebugBytes(&hash.0)
            );
        }
        is_past_prune_time && is_payment_complete
    }

    fn is_forwarded_payment_prunable(
        hash: &PaymentHash,
        invoices: &Map<PaymentHash, PaymentState>,
        issued_invoices: &Map<PaymentHash, PaymentState>,
        payment: &RoutedPayment,
    ) -> bool {
        invoices.get(hash).is_none()
            && issued_invoices.get(hash).is_none()
            && payment.is_no_incoming()
            && payment.is_no_outgoing()
    }
}

/// Allowlist entry
#[derive(Eq, PartialEq, Hash, Clone, PartialOrd, Ord)]
pub enum Allowable {
    /// A layer-1 destination
    Script(ScriptBuf),
    /// A layer-1 xpub destination
    XPub(Xpub),
    /// A layer-2 payee (node_id)
    Payee(PublicKey),
}

/// Convert to String for a specified Bitcoin network type
pub trait ToStringForNetwork {
    /// Convert to String for a specified Bitcoin network type
    fn to_string(&self, network: Network) -> String;
}

impl ToStringForNetwork for Allowable {
    fn to_string(&self, network: Network) -> String {
        match self {
            Allowable::Script(script) => {
                let addr_res = Address::from_script(&script, network);
                addr_res
                    .map(|a| format!("address:{}", a.to_string()))
                    .unwrap_or_else(|_| format!("invalid_script:{}", script.to_hex_string()))
            }
            Allowable::Payee(pubkey) => format!("payee:{}", pubkey.to_string()),
            Allowable::XPub(xpub) => {
                format!("xpub:{}", xpub.to_string())
            }
        }
    }
}

impl Allowable {
    /// Convert from string, while checking that the network matches
    pub fn from_str(s: &str, network: Network) -> Result<Allowable, String> {
        let mut splits = s.splitn(2, ":");
        let prefix = splits.next().ok_or_else(|| "empty Allowable")?;
        if let Some(body) = splits.next() {
            if prefix == "address" {
                let address = Address::from_str(body)
                    .map_err(|_| s.to_string())?
                    .require_network(network)
                    .map_err(|_| format!("{}: expected network {}", s, network))?;
                Ok(Allowable::Script(address.script_pubkey()))
            } else if prefix == "payee" {
                let pubkey = PublicKey::from_str(body).map_err(|_| s.to_string())?;
                Ok(Allowable::Payee(pubkey))
            } else if prefix == "xpub" {
                let xpub = Xpub::from_str(body).map_err(|_| s.to_string())?;
                if xpub.network != network.into() {
                    return Err(format!("{}: expected network {}", s, network));
                }
                Ok(Allowable::XPub(xpub))
            } else {
                Err(s.to_string())
            }
        } else {
            let address = Address::from_str(prefix)
                .map_err(|_| s.to_string())?
                .require_network(network)
                .map_err(|_| format!("{}: expected network {}", s, network))?;
            Ok(Allowable::Script(address.script_pubkey()))
        }
    }

    /// Convert to a scriptpubkey
    /// Will error if this is a bare pubkey (Lightning payee)
    pub fn to_script(self) -> Result<ScriptBuf, ()> {
        match self {
            Allowable::Script(script) => Ok(script),
            _ => Err(()),
        }
    }
}

/// A signer heartbeat message.
///
/// This includes information that determines if we think our
/// view of the blockchain is stale or not.
#[derive(Debug, Encodable, Decodable)]
pub struct Heartbeat {
    /// the block hash of the blockchain tip
    pub chain_tip: bitcoin::BlockHash,
    /// the height of the blockchain tip
    pub chain_height: u32,
    /// the block timestamp of the tip of the blockchain
    pub chain_timestamp: u32,
    /// the current time
    pub current_timestamp: u32,
}

impl Heartbeat {
    /// Compute heartbeat hash
    pub fn sighash(&self) -> Message {
        let mut sha = Sha256Hash::engine();
        sha.input(b"vls");
        sha.input(b"heartbeat");
        sha.input(self.chain_tip.as_byte_array());
        sha.input(&self.chain_height.to_be_bytes());
        sha.input(&self.chain_timestamp.to_be_bytes());
        sha.input(&self.current_timestamp.to_be_bytes());
        let hash = Sha256Hash::from_engine(sha);
        Message::from_digest(hash.to_byte_array())
    }
}

/// A signed heartbeat message.
#[derive(Encodable, Decodable)]
pub struct SignedHeartbeat {
    /// the schnorr signature of the heartbeat
    pub signature: Vec<u8>,
    /// the heartbeat
    pub heartbeat: Heartbeat,
}

impl Debug for SignedHeartbeat {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("SignedHeartbeat")
            .field("signature", &DebugBytes(&self.signature))
            .field("heartbeat", &self.heartbeat)
            .finish()
    }
}

impl SignedHeartbeat {
    /// Get the hash of the heartbeat for signing
    pub fn sighash(&self) -> Message {
        self.heartbeat.sighash()
    }

    /// Verify the heartbeat signature
    pub fn verify(&self, pubkey: &PublicKey, secp: &Secp256k1<secp256k1::All>) -> bool {
        match schnorr::Signature::from_slice(&self.signature) {
            Ok(signature) => {
                let xpubkey = XOnlyPublicKey::from(pubkey.clone());
                secp.verify_schnorr(&signature, &self.sighash(), &xpubkey).is_ok()
            }
            Err(_) => false,
        }
    }
}

/// A signer for one Lightning node.
///
/// ```rust
/// use std::sync::Arc;
///
/// use lightning_signer::channel::{ChannelSlot, ChannelBase};
/// use lightning_signer::node::{Node, NodeConfig, NodeServices, SyncLogger};
/// use lightning_signer::persist::{DummyPersister, Persist};
/// use lightning_signer::policy::simple_validator::SimpleValidatorFactory;
/// use lightning_signer::signer::ClockStartingTimeFactory;
/// use lightning_signer::signer::derive::KeyDerivationStyle;
/// use lightning_signer::util::clock::StandardClock;
/// use lightning_signer::bitcoin;
/// use bitcoin::Network;
///
/// let persister: Arc<dyn Persist> = Arc::new(DummyPersister {});
/// let seed = [0; 32];
/// let config = NodeConfig {
///     network: Network::Testnet,
///     key_derivation_style: KeyDerivationStyle::Native,
///     use_checkpoints: true,
///     allow_deep_reorgs: true, // not for production
/// };
/// let validator_factory = Arc::new(SimpleValidatorFactory::new());
/// let starting_time_factory = ClockStartingTimeFactory::new();
/// let clock = Arc::new(StandardClock());
/// let services = NodeServices {
///     validator_factory,
///     starting_time_factory,
///     persister,
///     clock,
///     trusted_oracle_pubkeys: vec![],
/// };
/// let node = Arc::new(Node::new(config, &seed, vec![], services));
/// // TODO: persist the seed
/// let (channel_id, opt_stub) = node.new_channel_with_random_id(&node).expect("new channel");
/// assert!(opt_stub.is_some());
/// let channel_slot_mutex = node.get_channel(&channel_id).expect("get channel");
/// let channel_slot = channel_slot_mutex.lock().expect("lock");
/// match &*channel_slot {
///     ChannelSlot::Stub(stub) => {
///         // Do things with the stub, such as readying it or getting the points
///         let holder_basepoints = stub.get_channel_basepoints();
///     }
///     ChannelSlot::Ready(_) => panic!("expected a stub")
/// }
/// ```
pub struct Node {
    secp_ctx: Secp256k1<secp256k1::All>,
    pub(crate) node_config: NodeConfig,
    pub(crate) keys_manager: MyKeysManager,
    channels: Mutex<OrderedMap<ChannelId, Arc<Mutex<ChannelSlot>>>>,
    // This is Mutex because we want to be able to replace it on the fly
    pub(crate) validator_factory: Mutex<Arc<dyn ValidatorFactory>>,
    pub(crate) persister: Arc<dyn Persist>,
    pub(crate) clock: Arc<dyn Clock>,
    tracker: Mutex<ChainTracker<ChainMonitor>>,
    pub(crate) state: Mutex<NodeState>,
    node_id: PublicKey,
}

/// Various services the Node uses
#[derive(Clone)]
pub struct NodeServices {
    /// The validator factory
    pub validator_factory: Arc<dyn ValidatorFactory>,
    /// The starting time factory
    pub starting_time_factory: Arc<dyn StartingTimeFactory>,
    /// The persister
    pub persister: Arc<dyn Persist>,
    /// Clock source
    pub clock: Arc<dyn Clock>,
    /// public keys of trusted TXO oracle
    pub trusted_oracle_pubkeys: Vec<PublicKey>,
}

impl Wallet for Node {
    fn can_spend(
        &self,
        child_path: &DerivationPath,
        script_pubkey: &ScriptBuf,
    ) -> Result<bool, Status> {
        // If there is no path we can't spend it ...
        if child_path.len() == 0 {
            return Ok(false);
        }

        let pubkey = self.get_wallet_pubkey(child_path)?;

        // Lightning layer-1 wallets can spend native segwit or wrapped segwit addresses.
        // these can only fail with uncompressed keys, which we never generate
        let native_addr = Address::p2wpkh(&pubkey, self.network());
        let wrapped_addr = Address::p2shwpkh(&pubkey, self.network());
        let untweaked_pubkey = UntweakedPublicKey::from(pubkey.0);

        // FIXME(520) it is not recommended to use the same xpub for both schnorr and ECDSA
        let taproot_addr = Address::p2tr(&self.secp_ctx, untweaked_pubkey, None, self.network());

        Ok(*script_pubkey == native_addr.script_pubkey()
            || *script_pubkey == wrapped_addr.script_pubkey()
            || *script_pubkey == taproot_addr.script_pubkey())
    }

    fn get_native_address(&self, child_path: &DerivationPath) -> Result<Address, Status> {
        if child_path.len() == 0 {
            return Err(invalid_argument("empty child path"));
        }

        let pubkey = self.get_wallet_pubkey(child_path)?;
        // can only fail with uncompressed keys, which we never generate
        Ok(Address::p2wpkh(&pubkey, self.network()))
    }

    fn get_taproot_address(&self, child_path: &DerivationPath) -> Result<Address, Status> {
        if child_path.len() == 0 {
            return Err(invalid_argument("empty child path"));
        }

        let pubkey = self.get_wallet_pubkey(child_path)?;
        let untweaked_pubkey = UntweakedPublicKey::from(pubkey.0);
        Ok(Address::p2tr(&self.secp_ctx, untweaked_pubkey, None, self.network()))
    }

    fn get_wrapped_address(&self, child_path: &DerivationPath) -> Result<Address, Status> {
        if child_path.len() == 0 {
            return Err(invalid_argument("empty child path"));
        }

        let pubkey = self.get_wallet_pubkey(child_path)?;
        // can only fail with uncompressed keys, which we never generate
        Ok(Address::p2shwpkh(&pubkey, self.network()))
    }

    fn allowlist_contains_payee(&self, payee: PublicKey) -> bool {
        self.get_state().allowlist.contains(&Allowable::Payee(payee))
    }

    fn allowlist_contains(&self, script_pubkey: &ScriptBuf, path: &DerivationPath) -> bool {
        let state = self.get_state();
        if state.allowlist.contains(&Allowable::Script(script_pubkey.clone())) {
            return true;
        }

        if path.is_empty() {
            return false;
        }

        for a in state.allowlist.iter() {
            if let Allowable::XPub(xp) = a {
                // cannot fail because we did not generate hardened paths
                let pubkey =
                    CompressedPublicKey(xp.derive_pub(&Secp256k1::new(), path).unwrap().public_key);

                // this is infallible because the pubkey is compressed
                if *script_pubkey == Address::p2wpkh(&pubkey, self.network()).script_pubkey() {
                    return true;
                }

                if *script_pubkey == Address::p2pkh(&pubkey, self.network()).script_pubkey() {
                    return true;
                }

                // FIXME(520) it is not recommended to use the same xpub for both schnorr and ECDSA
                let untweaked_pubkey = UntweakedPublicKey::from(pubkey.0);
                if *script_pubkey
                    == Address::p2tr(&self.secp_ctx, untweaked_pubkey, None, self.network())
                        .script_pubkey()
                {
                    return true;
                }
            }
        }

        return false;
    }

    fn network(&self) -> Network {
        self.node_config.network
    }
}

impl Node {
    /// Create a node.
    ///
    /// NOTE: you must persist the node yourself if it is new.
    pub fn new(
        node_config: NodeConfig,
        seed: &[u8],
        allowlist: Vec<Allowable>,
        services: NodeServices,
    ) -> Node {
        let policy = services.validator_factory.policy(node_config.network);
        let global_velocity_control = Self::make_velocity_control(&policy);
        let fee_velocity_control = Self::make_fee_velocity_control(&policy);
        let state = NodeState::new(global_velocity_control, fee_velocity_control, allowlist);

        let (keys_manager, node_id) = Self::make_keys_manager(&node_config, seed, &services);
        let mut tracker = if node_config.use_checkpoints {
            ChainTracker::for_network(
                node_config.network,
                node_id.clone(),
                services.validator_factory.clone(),
                services.trusted_oracle_pubkeys.clone(),
            )
        } else {
            ChainTracker::from_genesis(
                node_config.network,
                node_id.clone(),
                services.validator_factory.clone(),
                services.trusted_oracle_pubkeys.clone(),
            )
        };
        tracker.set_allow_deep_reorgs(node_config.allow_deep_reorgs);

        Self::new_full(node_config, services, state, keys_manager, node_id, tracker)
    }

    /// Update the velocity controls with any spec changes from the policy
    pub fn update_velocity_controls(&self) {
        let policy = self.validator_factory().policy(self.network());
        let mut state = self.get_state();

        state.velocity_control.update_spec(&policy.global_velocity_control());
        state.fee_velocity_control.update_spec(&policy.fee_velocity_control());
        trace_node_state!(state);
    }

    pub(crate) fn get_node_secret(&self) -> SecretKey {
        self.keys_manager.get_node_secret()
    }

    /// Get an entropy source
    pub fn get_entropy_source(&self) -> &dyn EntropySource {
        &self.keys_manager
    }

    /// Clock
    pub fn get_clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// Restore a node.
    pub fn new_from_persistence(
        node_config: NodeConfig,
        expected_node_id: &PublicKey,
        seed: &[u8],
        services: NodeServices,
        state: NodeState,
    ) -> Result<Arc<Node>, Status> {
        let (keys_manager, node_id) = Self::make_keys_manager(&node_config, seed, &services);
        if node_id != *expected_node_id {
            return Err(invalid_argument(format!(
                "persisted node_id mismatch: expected {} got {}",
                expected_node_id, node_id
            )));
        }
        let (mut tracker, listener_entries) = services
            .persister
            .get_tracker(node_id.clone(), services.validator_factory.clone())
            .map_err(|e| {
                internal_error(format!(
                    "Persist::new_tracker/update_tracker should have stored a ChainTracker \
                     retrievable by Persist::get_tracker for every NodeId returned by \
                     Persist::get_nodes: {e}"
                ))
            })?;
        tracker.trusted_oracle_pubkeys = services.trusted_oracle_pubkeys.clone();

        tracker.set_allow_deep_reorgs(node_config.allow_deep_reorgs);

        let persister = services.persister.clone();

        let node =
            Arc::new(Self::new_full(node_config, services, state, keys_manager, node_id, tracker));
        let blockheight = node.get_tracker().height();

        let mut listeners = OrderedMap::from_iter(listener_entries.into_iter().map(|e| (e.0, e.1)));

        for (channel_id0, channel_entry) in persister
            .get_node_channels(&node_id)
            .map_err(|e| {
                internal_error(format!(
                    "Persist::new_channel/update_channel should have stored ChannelEntry values \
                     retrievable by Persist::get_node_channels: {e}"
                ))
            })?
        {
            let mut channels = node.channels.lock().unwrap();
            let channel_id = channel_entry.id;
            let enforcement_state = channel_entry.enforcement_state;

            info!(
                "  Restore channel {} outpoint {:?}",
                channel_id0,
                channel_entry.channel_setup.as_ref().map(|s| s.funding_outpoint)
            );
            let (keys, payment_key) = node.keys_manager.get_channel_keys_with_id(
                channel_id0.clone(),
                channel_entry.channel_value_satoshis,
            );
            let setup_opt = channel_entry.channel_setup;
            match setup_opt {
                None => {
                    let stub = ChannelStub {
                        node: Arc::downgrade(&node),
                        secp_ctx: Secp256k1::new(),
                        keys,
                        payment_key,
                        id0: channel_id0.clone(),
                        blockheight: channel_entry.blockheight.unwrap_or(blockheight),
                    };
                    let slot = Arc::new(Mutex::new(ChannelSlot::Stub(stub)));
                    channels.insert(channel_id0, Arc::clone(&slot));
                    channel_id.map(|id| channels.insert(id, Arc::clone(&slot)));
                }
                Some(setup) => {
                    let funding_outpoint = setup.funding_outpoint;
                    // Clone the matching monitor from the chaintracker's listeners.
                    // Tracker is persisted with node, so this should not fail.
                    let (tracker_state, tracker_slot) = listeners
                        .remove(&funding_outpoint)
                        .ok_or_else(|| {
                            internal_error(format!(
                                "tracker not found for point {}",
                                setup.funding_outpoint
                            ))
                        })?;
                    let monitor_base = ChainMonitorBase::new_from_persistence(
                        funding_outpoint.clone(),
                        tracker_state,
                        channel_id.as_ref().unwrap_or(&channel_id0),
                    );
                    let channel = Channel {
                        node: Arc::downgrade(&node),
                        secp_ctx: Secp256k1::new(),
                        keys,
                        payment_key,
                        enforcement_state,
                        setup,
                        id0: channel_id0.clone(),
                        id: channel_id.clone(),
                        monitor: monitor_base.clone(),
                        prev_setup: channel_entry.prev_setup,
                        prev_prev_setup: channel_entry.prev_prev_setup,
                        funding_locked: None,
                    };

                    channel.restore_payments();
                    #[cfg(feature = "splice_trace")]
                    if crate::trace::enabled() {
                        let chan_hex = hex::encode(channel_id0.as_slice());
                        if let Some(pp) = &channel.prev_prev_setup {
                            crate::trace::sink::label_for(&chan_hex, &pp.funding_outpoint);
                        }
                        if let Some(pv) = &channel.prev_setup {
                            crate::trace::sink::label_for(&chan_hex, &pv.funding_outpoint);
                        }
                        crate::trace::sink::label_for(&chan_hex, &channel.setup.funding_outpoint);
                        crate::trace::emit(
                            crate::trace::TraceEvent::vls(crate::trace::EventPayload::Restored {
                                detail: Some(serde_json::json!({
                                    "note": "funding_locked marker is not persisted; restored as None",
                                })),
                            })
                            .channel_hex(channel_id0.as_slice())
                            .after(Some(crate::trace::snapshot_channel(&channel))),
                        );
                    }
                    let slot = Arc::new(Mutex::new(ChannelSlot::Ready(channel)));
                    let provider = Box::new(ChannelCommitmentPointProvider::new(slot.clone()));
                    let monitor = monitor_base.as_monitor(provider);
                    node.get_tracker().restore_listener(funding_outpoint, monitor, tracker_slot);
                    channels.insert(channel_id0, Arc::clone(&slot));
                    channel_id.map(|id| channels.insert(id, Arc::clone(&slot)));
                }
            };
            node.keys_manager.increment_channel_id_child_index();
        }
        if !listeners.is_empty() {
            return Err(internal_error(format!(
                "some chain tracker listeners were not restored: {:?}",
                listeners
            )));
        }
        Ok(node)
    }

    fn new_full(
        node_config: NodeConfig,
        services: NodeServices,
        state: NodeState,
        keys_manager: MyKeysManager,
        node_id: PublicKey,
        tracker: ChainTracker<ChainMonitor>,
    ) -> Node {
        let secp_ctx = Secp256k1::new();
        let log_prefix = &node_id.to_string()[0..4];

        let persister = services.persister;
        let clock = services.clock;
        let validator_factory = services.validator_factory;
        let policy = validator_factory.policy(node_config.network);
        let global_velocity_control = Self::make_velocity_control(&policy);
        let fee_velocity_control = Self::make_fee_velocity_control(&policy);

        let state = Mutex::new(state.with_log_prefix(
            global_velocity_control,
            fee_velocity_control,
            log_prefix.to_string(),
        ));

        #[cfg(feature = "timeless_workaround")]
        {
            // WORKAROUND for #206, #339, #235 - If our implementation has no clock use the
            // latest BlockHeader timestamp.
            let old_now = clock.now();
            let new_now = tracker.tip_time();
            // Don't allow retrograde time updates ...
            if new_now > old_now {
                clock.set_workaround_time(new_now);
            }
        }

        Node {
            secp_ctx,
            node_config,
            keys_manager,
            channels: Mutex::new(OrderedMap::new()),
            validator_factory: Mutex::new(validator_factory),
            persister,
            clock,
            tracker: Mutex::new(tracker),
            state,
            node_id,
        }
    }

    /// Create a keys manager - useful for bootstrapping a node from persistence, so the
    /// persistence key can be derived.
    pub fn make_keys_manager(
        node_config: &NodeConfig,
        seed: &[u8],
        services: &NodeServices,
    ) -> (MyKeysManager, PublicKey) {
        let keys_manager = MyKeysManager::new(
            node_config.key_derivation_style,
            seed,
            node_config.network,
            services.starting_time_factory.borrow(),
        );
        // infallible with Recipient::Node
        let node_id = keys_manager.get_node_id(Recipient::Node).unwrap();
        (keys_manager, node_id)
    }

    /// persister
    pub fn get_persister(&self) -> Arc<dyn Persist> {
        Arc::clone(&self.persister)
    }

    /// onion reply secret
    pub fn get_onion_reply_secret(&self) -> [u8; 32] {
        self.keys_manager.get_onion_reply_secret()
    }

    /// BOLT 12 x-only pubkey
    pub fn get_bolt12_pubkey(&self) -> PublicKey {
        self.keys_manager.get_bolt12_pubkey()
    }

    /// persistence pubkey
    pub fn get_persistence_pubkey(&self) -> PublicKey {
        self.keys_manager.get_persistence_pubkey()
    }

    /// persistence shared secret
    pub fn get_persistence_shared_secret(&self, server_pubkey: &PublicKey) -> [u8; 32] {
        self.keys_manager.get_persistence_shared_secret(server_pubkey)
    }

    /// Persistence auth token
    pub fn get_persistence_auth_token(&self, server_pubkey: &PublicKey) -> [u8; 32] {
        self.keys_manager.get_persistence_auth_token(server_pubkey)
    }

    /// BOLT 12 sign
    pub fn sign_bolt12(
        &self,
        messagename: &[u8],
        fieldname: &[u8],
        merkleroot: &[u8; 32],
        publictweak_opt: Option<&[u8]>,
    ) -> Result<schnorr::Signature, Status> {
        self.keys_manager
            .sign_bolt12(messagename, fieldname, merkleroot, publictweak_opt)
            .map_err(|_| internal_error("signature operation failed"))
    }

    /// BOLT 12 sign
    pub fn sign_bolt12_2(
        &self,
        messagename: &[u8],
        fieldname: &[u8],
        merkleroot: &[u8; 32],
        info: &[u8],
        publictweak_opt: Option<&[u8]>,
    ) -> Result<schnorr::Signature, Status> {
        self.keys_manager
            .sign_bolt12_2(messagename, fieldname, merkleroot, info, publictweak_opt)
            .map_err(|_| internal_error("signature operation failed"))
    }

    /// derive secret
    pub fn derive_secret(&self, info: &[u8]) -> SecretKey {
        self.keys_manager.derive_secret(info)
    }

    /// Set the node's validator factory
    pub fn set_validator_factory(&self, validator_factory: Arc<dyn ValidatorFactory>) {
        let mut vfac = self.validator_factory();
        *vfac = validator_factory;
    }

    /// Persist everything.
    /// This is normally not needed, as the node will persist itself,
    /// but may be useful if switching to a new persister.
    pub fn persist_all(&self) {
        let persister = &self.persister;
        // Lock order: state is taken and released on its own, before the channels
        // and tracker locks, so it is never held across a channel_slot (see LOCK
        // ORDERING). Both state-derived writes are read from one critical section
        // so they stay consistent with each other.
        let wlvec: Vec<String> = {
            let state = self.get_state();
            persister.new_node(&self.get_id(), &self.node_config, &*state).unwrap();
            state.allowlist.iter().map(|a| a.to_string(self.network())).collect()
        };
        for channel in self.get_channels().values() {
            let channel = channel.lock().unwrap();
            match &*channel {
                ChannelSlot::Stub(_) => {}
                ChannelSlot::Ready(chan) => {
                    persister.update_channel(&self.get_id(), &chan).unwrap();
                }
            }
        }
        persister.update_tracker(&self.get_id(), &self.get_tracker()).unwrap();
        self.persister.update_node_allowlist(&self.get_id(), wlvec).unwrap();
    }

    /// Get the node ID, which is the same as the node public key
    pub fn get_id(&self) -> PublicKey {
        self.node_id
    }

    /// Persist the node state durably (Q4, Ops #183).
    ///
    /// The signing paths mutate `NodeState` (`apply_payments`, issued
    /// invoices) and must record it before the reply leaves — a signature
    /// must not leave for state the signer has not durably recorded. The
    /// write lands in the request's persister transaction and is flushed to
    /// the store before the reply is built (see the persistence inventory,
    /// test-artifacts/vls-qualification-20261226-q4).
    pub(crate) fn persist_state(&self, state: &NodeState) -> Result<(), Status> {
        self.persister
            .update_node(&self.get_id(), state)
            .map_err(|_| Status::internal("persist node state failed"))
    }

    /// Get suitable node identity string for logging
    pub fn log_prefix(&self) -> String {
        self.get_id().to_string()[0..4].to_string()
    }

    /// Lock and return the node state
    pub fn get_state(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap()
    }

    #[allow(dead_code)]
    pub(crate) fn get_secure_random_bytes(&self) -> [u8; 32] {
        self.keys_manager.get_secure_random_bytes()
    }

    /// Get secret key material as bytes for use in encrypting and decrypting inbound payment data.
    ///
    /// This method must return the same value each time it is called.
    pub fn get_inbound_payment_key_material(&self) -> ExpandedKey {
        self.keys_manager.get_expanded_key()
    }

    /// Get the 32-byte peer-storage encryption key derived from the seed. Used by
    /// LDK 0.2+ to encrypt our state backup sent to peers; the signer is the only
    /// component with the seed, so it's the source of truth for this key.
    pub fn get_peer_storage_key_bytes(&self) -> [u8; 32] {
        self.keys_manager.get_peer_storage_key().inner
    }

    /// Seed for LDK's inbound-payment `ExpandedKey`. Only the signer holds the seed, so it is
    /// the source of truth; shipped to a remote client in `HsmdInit2Reply`.
    pub fn get_inbound_payment_key_bytes(&self) -> [u8; 32] {
        self.keys_manager.get_inbound_payment_key_bytes()
    }

    /// Get the [Mutex] protected channel slot
    pub fn get_channel(&self, channel_id: &ChannelId) -> Result<Arc<Mutex<ChannelSlot>>, Status> {
        let mut guard = self.get_channels();
        let elem = guard.get_mut(channel_id);
        let slot_arc =
            elem.ok_or_else(|| invalid_argument(format!("no such channel: {}", &channel_id)))?;
        Ok(Arc::clone(slot_arc))
    }

    /// Execute a function with an existing channel.
    ///
    /// The channel may be a stub or a ready channel.
    /// An invalid_argument [Status] will be returned if the channel does not exist.
    pub fn with_channel_base<F: Sized, T>(&self, channel_id: &ChannelId, f: F) -> Result<T, Status>
    where
        F: Fn(&mut dyn ChannelBase) -> Result<T, Status>,
    {
        let slot_mutex = self.get_channel(channel_id)?;
        let mut slot = slot_mutex.lock().unwrap();
        let base = match &mut *slot {
            ChannelSlot::Stub(stub) => stub as &mut dyn ChannelBase,
            ChannelSlot::Ready(chan) => chan as &mut dyn ChannelBase,
        };
        f(base)
    }

    /// Execute a function with an existing configured channel.
    ///
    /// An invalid_argument [Status] will be returned if the channel does not exist.
    pub fn with_channel<F: Sized, T>(&self, channel_id: &ChannelId, f: F) -> Result<T, Status>
    where
        F: FnOnce(&mut Channel) -> Result<T, Status>,
    {
        let slot_arc = self.get_channel(channel_id)?;
        let mut slot = slot_arc.lock().unwrap();
        match &mut *slot {
            ChannelSlot::Stub(_) => {
                Err(invalid_argument(format!("channel not ready: {}", &channel_id)))
            }
            ChannelSlot::Ready(chan) => f(chan),
        }
    }

    /// Record a funding lock for the channel; a stub has no setup to
    /// confirm against yet (the initial lock is reiterated after setup).
    pub fn confirm_funding_lock(
        &self,
        channel_id: &ChannelId,
        outpoint: &OutPoint,
    ) -> Result<(), Status> {
        let slot_arc = self.get_channel(channel_id)?;
        let mut slot = slot_arc.lock().unwrap();
        match &mut *slot {
            ChannelSlot::Stub(_) => Ok(()),
            ChannelSlot::Ready(chan) => chan.confirm_funding_locked(outpoint),
        }
    }

    /// Get a channel given its funding outpoint, or None if no such channel exists.
    pub fn find_channel_with_funding_outpoint(
        &self,
        outpoint: &OutPoint,
    ) -> Option<Arc<Mutex<ChannelSlot>>> {
        let channels_lock = self.get_channels();
        find_channel_with_funding_outpoint(&channels_lock, outpoint)
    }

    /// Create a new channel, which starts out as a stub.
    ///
    /// Returns a generated channel ID and the stub.
    pub fn new_channel_with_random_id(
        &self,
        arc_self: &Arc<Node>,
    ) -> Result<(ChannelId, Option<ChannelSlot>), Status> {
        let channel_id = self.keys_manager.get_channel_id();
        self.find_or_create_channel(channel_id, arc_self)
    }

    /// Create a new channel from a seed identifier (aka a dbid) and
    /// a peer node id
    ///
    /// The seed id must never be reused as revocation secrets may
    /// be publicly known. Rather than store all historical ids,
    /// this method requires seed ids to increase monotonically,
    /// checked against a high-water mark which is set when
    /// forgetting channels.
    ///
    /// Setting the high-water mark on forgetting rather than creating
    /// channels allows for some slack in the system to accomodate reordered
    /// requests.
    ///
    /// If the seed id is not monotonic the method returns an error.
    /// Otherwise, it returns the new channel id and stub.
    pub fn new_channel(
        &self,
        dbid: u64,
        peer_id: &[u8; 33], // TODO figure out a more specific type
        arc_self: &Arc<Node>,
    ) -> Result<(ChannelId, Option<ChannelSlot>), Status> {
        if self.get_state().dbid_high_water_mark >= dbid {
            return Err(policy_error(
                "policy-channel-original-channel-id-reuse",
                format!("original channel id {} is potentially being reused", dbid),
            )
            .into());
        }

        let channel_id = ChannelId::new_from_peer_id_and_oid(peer_id, dbid);
        self.find_or_create_channel(channel_id, arc_self)
    }

    /// Create a new channel with a specified channel id.
    /// Only used for testing.
    #[cfg(any(test, feature = "test_utils"))]
    pub(crate) fn new_channel_with_id(
        &self,
        channel_id: ChannelId,
        arc_self: &Arc<Node>,
    ) -> Result<(ChannelId, Option<ChannelSlot>), Status> {
        self.find_or_create_channel(channel_id, arc_self)
    }

    fn find_or_create_channel(
        &self,
        channel_id: ChannelId,
        arc_self: &Arc<Node>,
    ) -> Result<(ChannelId, Option<ChannelSlot>), Status> {
        // Lock order: tracker -> channels (see LOCK ORDERING)
        let blockheight = arc_self.get_tracker().height();
        let mut channels = self.get_channels();

        // Is there an existing channel slot? This comes before the limit
        // check, because returning an existing slot does not add a channel.
        let maybe_slot = channels.get(&channel_id);
        if let Some(slot) = maybe_slot {
            let slot = slot.lock().unwrap().clone();
            return Ok((channel_id, Some(slot)));
        }

        let policy = self.policy();
        if channels.len() >= policy.max_channels() {
            // FIXME(3) we don't garbage collect channels
            return Err(failed_precondition(format!(
                "too many channels ({} >= {})",
                channels.len(),
                policy.max_channels()
            )));
        }

        let channel_value_sat = 0; // Placeholder value, not known yet.
        let (keys, payment_key) =
            self.keys_manager.get_channel_keys_with_id(channel_id.clone(), channel_value_sat);

        let stub = ChannelStub {
            node: Arc::downgrade(arc_self),
            secp_ctx: Secp256k1::new(),
            keys,
            payment_key,
            id0: channel_id.clone(),
            blockheight,
        };
        // TODO(507) this clone is expensive
        channels.insert(channel_id.clone(), Arc::new(Mutex::new(ChannelSlot::Stub(stub.clone()))));
        self.persister
            .new_channel(&self.get_id(), &stub)
            // Persist.new_channel should only fail if the channel was previously persisted.
            // So if it did fail, we have an internal error.
            .expect("Node restoration should have loaded every persisted ChannelId into Node.channels before Persist::new_channel was called");
        Ok((channel_id.clone(), Some(ChannelSlot::Stub(stub))))
    }

    /// Restore a node from a persisted [NodeEntry].
    ///
    /// You can get the [NodeEntry] from [Persist::get_nodes].
    ///
    /// The channels are also restored from the `persister`.
    // unit test coverage outside crate
    pub fn restore_node(
        node_id: &PublicKey,
        node_entry: NodeEntry,
        seed: &[u8],
        services: NodeServices,
    ) -> Result<Arc<Node>, Status> {
        let network = Network::from_str(node_entry.network.as_str()).map_err(|_| {
            invalid_argument(format!(
                "NodeEntry.network should have been persisted from a valid Network: {}",
                node_entry.network
            ))
        })?;
        let allow_deep_reorgs = if network == Network::Testnet { true } else { false };
        let key_derivation_style = KeyDerivationStyle::try_from(node_entry.key_derivation_style)
            .map_err(|_| {
                invalid_argument(format!(
                    "NodeEntry.key_derivation_style should have been persisted from valid \
                     KeyDerivationStyle: {}",
                    node_entry.key_derivation_style
                ))
            })?;
        let config =
            NodeConfig { network, key_derivation_style, use_checkpoints: true, allow_deep_reorgs };

        let persister = services.persister.clone();
        let allowlist: Vec<Allowable> = persister
            .get_node_allowlist(node_id)
            .map_err(|e| {
                internal_error(format!(
                    "Persist::update_node_allowlist should have stored an allowlist retrievable by \
                     Persist::get_node_allowlist for every NodeId returned by Persist::get_nodes: \
                     {e}"
                ))
            })?
            .iter()
            .map(|e| Allowable::from_str(e, network))
            .collect::<Result<_, _>>()
            .map_err(|_| {
                invalid_argument(
                    "Node::update_allowlist should have persisted each Allowable for \
                     NodeEntry.network",
                )
            })?;

        let mut state = node_entry.state;

        state.allowlist = allowlist.into_iter().collect();

        // create a payment state for each invoice state
        for h in state.invoices.keys() {
            state.payments.insert(*h, RoutedPayment::new());
        }

        let node = Node::new_from_persistence(config, node_id, seed, services, state)?;
        info!("Restore node {} on {}", node_id, config.network);
        if let Some((height, _hash, filter_header, header)) = get_latest_checkpoint(network) {
            let mut tracker = node.get_tracker();
            if tracker.height() == 0 {
                // Fast-forward the tracker to the checkpoint
                tracker.headers = VecDeque::new();
                tracker.tip = Headers(header, filter_header);
                tracker.height = height;
            }
        }

        node.maybe_sync_persister()?;
        Ok(node)
    }

    fn maybe_sync_persister(&self) -> Result<(), Status> {
        if self.persister.on_initial_restore() {
            // write everything to persister, to ensure that any composite
            // persister has all sub-persisters in sync
            //
            // Lock order: state is released before the tracker and channels locks,
            // so it is never held across a channel_slot (see LOCK ORDERING).
            let wlvec: Vec<String> = {
                let state = self.get_state();
                // do a new_node here, because update_node doesn't store the entry,
                // only the state
                self.persister
                    .new_node(&self.get_id(), &self.node_config, &*state)
                    .map_err(|_| internal_error("sync persist failed"))?;

                state.allowlist.iter().map(|a| a.to_string(self.network())).collect()
            };
            self.persister
                .update_node_allowlist(&self.get_id(), wlvec)
                .map_err(|_| internal_error("sync persist failed"))?;

            {
                let tracker = self.get_tracker();
                self.persister
                    .update_tracker(&self.get_id(), &tracker)
                    .map_err(|_| internal_error("tracker persist failed"))?;
            }
            let channels = self.get_channels();
            for (_, slot) in channels.iter() {
                let channel = slot.lock().unwrap();
                match &*channel {
                    ChannelSlot::Stub(_) => {}
                    ChannelSlot::Ready(c) => {
                        self.persister
                            .update_channel(&self.get_id(), c)
                            .map_err(|_| internal_error("sync persist failed"))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Restore all nodes from `persister`.
    ///
    /// The channels of each node are also restored.
    // unit test coverage outside crate
    pub fn restore_nodes(
        services: NodeServices,
        seed_persister: Arc<dyn SeedPersist>,
    ) -> Result<Map<PublicKey, Arc<Node>>, Status> {
        let mut nodes = Map::new();
        let persister = services.persister.clone();
        let mut seeds = OrderedSet::from_iter(seed_persister.list().into_iter());
        for (node_id, node_entry) in
            persister.get_nodes().expect("Persist::new_node should have stored NodeEntry and NodeState values retrievable by Persist::get_nodes")
        {
            let seed = seed_persister.get(&node_id.serialize().to_hex()).expect(
                format!("SeedPersist::put should have stored a seed retrievable by SeedPersist::get for NodeId {:?} returned by Persist::get_node", node_id).as_str(),
            );
            let node = Node::restore_node(&node_id, node_entry, &seed, services.clone())?;
            nodes.insert(node_id, node);
            seeds.remove(&node_id.serialize().to_hex());
        }
        if !seeds.is_empty() {
            warn!("some seeds had no persisted node state: {:?}", seeds);
        }
        Ok(nodes)
    }

    /// Setup a new channel, making it available for use.
    ///
    /// This populates fields that are known later in the channel creation flow,
    /// such as fields that are supplied by the counterparty and funding outpoint.
    ///
    /// * `channel_id0` - the original channel ID supplied to [`Node::new_channel`]
    /// * `opt_channel_id` - the permanent channel ID
    ///
    /// The channel is promoted from a [ChannelStub] to a [Channel].
    /// After this call, the channel may be referred to by either ID.
    pub fn setup_channel(
        &self,
        channel_id0: ChannelId,
        opt_channel_id: Option<ChannelId>,
        setup: ChannelSetup,
        holder_shutdown_key_path: &DerivationPath,
    ) -> Result<Channel, Status> {
        // Lock order: tracker -> channels -> channel_slot (see LOCK ORDERING)
        let mut tracker = self.get_tracker();
        let validator = self.validator_factory().make_validator(
            self.network(),
            self.get_id(),
            Some(channel_id0.clone()),
        );

        // If a permanent channel_id was provided use it, otherwise
        // continue with the initial channel_id0.
        let chan_id = opt_channel_id.as_ref().unwrap_or(&channel_id0);

        // Splice: CLN re-sends hsmd_setup_channel with post-splice
        // parameters after splice commitments are secured. Accept the new
        // setup for a Ready channel, keeping both funding outpoints watched.
        {
            let channels = self.get_channels();
            let arcobj = channels
                .get(&channel_id0)
                .ok_or_else(|| {
                    invalid_argument(format!("channel does not exist: {}", channel_id0))
                })?
                .clone();
            drop(channels);
            let mut slot = arcobj.lock().unwrap();
            if let ChannelSlot::Ready(c) = &mut *slot {
                if c.setup == setup {
                    return Ok(c.clone());
                }
                if !c.is_splice_compatible(&setup) {
                    #[cfg(feature = "splice_trace")]
                    if crate::trace::enabled() {
                        crate::trace::emit(
                            crate::trace::TraceEvent::vls(
                                crate::trace::EventPayload::SpliceSetup {
                                    from_outpoint: c.setup.funding_outpoint.to_string(),
                                    to_outpoint: setup.funding_outpoint.to_string(),
                                    value_sat: setup.channel_value_sat,
                                    push_msat: setup.push_value_msat,
                                    remote_funding_key: setup
                                        .counterparty_points
                                        .funding_pubkey
                                        .to_string(),
                                    prev_chain_depth: if c.prev_prev_setup.is_some() {
                                        2
                                    } else {
                                        1
                                    },
                                },
                            )
                            .channel_hex(channel_id0.as_slice())
                            .before(crate::trace::snap_opt(c))
                            .result(crate::trace::TraceResult {
                                status: "rejected".into(),
                                code: Some("InvalidArgument".into()),
                                message: Some("incompatible splice setup".into()),
                            }),
                        );
                    }
                    return Err(invalid_argument(format!(
                        "incompatible splice setup for channel {}",
                        channel_id0
                    )));
                }
                // balance-split rail (the stub path's underflow check,
                // which the splice transition must not skip): the push
                // cannot exceed the new funding value. CLN's splice
                // re-setup carries the FUNDEE-RELATIVE balance as
                // push_value (channeld.c relative_splice_balance_fundee),
                // which goes negative on splice-outs and arrives as a
                // wrapped near-u64::MAX u64 — stock hsmd ignores it, so
                // the convention survives. Wrapped values skip this
                // rail; the commitment validation checks the real split.
                let push_is_plain_msat = setup.push_value_msat <= i64::MAX as u64;
                if !push_is_plain_msat {
                    warn!(
                        "wrapped push_value_msat {} on splice re-setup of channel {:?}: \
                         the host lacks the sats-to-msat conversion (unfixed-host detector)",
                        setup.push_value_msat, c.id()
                    );
                }
                if push_is_plain_msat && setup.push_value_msat > setup.channel_value_sat * 1000 {
                    return Err(Status::invalid_argument(format!(
                        "beneficial channel value underflow: {} - {}",
                        setup.channel_value_sat * 1000,
                        setup.push_value_msat
                    )));
                }
                let old_funding_outpoint = c.setup.funding_outpoint;
                #[cfg(feature = "splice_trace")]
                let __trace_before = crate::trace::snap_opt(c);
                let mut spliced = c.clone();
                // R10.4/F1: snapshot the retiring funding's commitment
                // state BEFORE the new funding's flow rebuilds the
                // channel-scoped fields (the justice window)
                // BOLT #2: Uses the same `commitment_number` as the existing commitment transaction.
                // BOLT #2: MUST set `funding_txid` in each `commitment_signed` message to match the
                // BOLT #2: funding transaction spent by that commitment transaction.
                // REF VLS 4b9cffb:EnforcementStateWithFunding (2023 per-funding overlays)
                spliced.enforcement_state.snapshot_funding_for_splice(
                    old_funding_outpoint,
                    // the retiring setup is still in place here; its push
                    // is the fundee's entitlement floor for the new era
                    spliced.setup.push_value_msat,
                );
                // fork-local (inr2-splice-dev) RBF fix v2 (the TWO-DEEP prev
                // chain — supersedes the keep-oldest variant whose side effect
                // was L3: splice-1's view became unreachable and its
                // still-exchanged commitments underflowed against the
                // splice-2 fallback). The chain shift keeps ALL THREE RBF
                // window fundings reachable: prev_prev (the original — the
                // RBF splice's input), prev (the just-replaced — its
                // commitments), setup (the new). funding_locked clears both.
                // BOLT #2: MUST NOT forget the channel until any inputs to the negotiated tx
                // BOLT #2: have been spent.
                // BOLT #2: SHOULD forget the current negotiation and reset their state.
                // REF R8.3 supersession: unconfirmed candidate + next_setup replaced by the next splice
                spliced.prev_prev_setup = spliced.prev_setup.clone();
                spliced.prev_setup = Some(c.setup.clone());
                spliced.setup = setup.clone();
                spliced.monitor.replace_funding_outpoint(&setup.funding_outpoint);
                *c = spliced.clone();
                drop(slot);
                warn!(
                    "splice: channel {} setup updated, value {}",
                    channel_id0, setup.channel_value_sat
                );
                validator.validate_setup_channel(self, &setup, holder_shutdown_key_path)?;
                let provider = ChannelCommitmentPointProvider::new(arcobj.clone());
                tracker.remove_listener(&old_funding_outpoint);
                tracker.add_listener(
                    spliced.monitor.as_monitor(Box::new(provider)),
                    OrderedSet::from_iter(vec![setup.funding_outpoint.txid]),
                );
                self.persister
                    .update_tracker(&self.get_id(), &tracker)
                    .map_err(|_| internal_error("tracker persist failed"))?;
                self.persister
                    .update_channel(&self.get_id(), &spliced)
                    .map_err(|_| internal_error("persist failed"))?;
                #[cfg(feature = "splice_trace")]
                if crate::trace::enabled() {
                    {
                        let chan_hex = hex::encode(channel_id0.as_slice());
                        crate::trace::sink::label_for(&chan_hex, &old_funding_outpoint);
                        crate::trace::sink::label_for(&chan_hex, &setup.funding_outpoint);
                    }
                    crate::trace::emit(
                        crate::trace::TraceEvent::vls(crate::trace::EventPayload::SpliceSetup {
                            from_outpoint: old_funding_outpoint.to_string(),
                            to_outpoint: setup.funding_outpoint.to_string(),
                            value_sat: setup.channel_value_sat,
                            push_msat: setup.push_value_msat,
                            remote_funding_key: setup
                                .counterparty_points
                                .funding_pubkey
                                .to_string(),
                            prev_chain_depth: if spliced.prev_prev_setup.is_some() { 2 } else { 1 },
                        })
                        .channel_hex(channel_id0.as_slice())
                        .before(__trace_before)
                        .after(crate::trace::snap_opt(&spliced))
                        .result(crate::trace::TraceResult::ok()),
                    );
                    crate::trace::emit(
                        crate::trace::TraceEvent::vls(crate::trace::EventPayload::MonitorUpdate {
                            what: "tracker_listener_swap".into(),
                            detail: Some(serde_json::json!({
                                "removed": old_funding_outpoint.txid.to_string(),
                                "added": setup.funding_outpoint.txid.to_string(),
                            })),
                        })
                        .channel_hex(channel_id0.as_slice()),
                    );
                }
                return Ok(spliced);
            }
        }

        let chan = {
            let channels = self.get_channels();
            let arcobj = channels.get(&channel_id0).ok_or_else(|| {
                invalid_argument(format!("channel does not exist: {}", channel_id0))
            })?;
            let slot = arcobj.lock().unwrap();
            let stub: &ChannelStub = match &*slot {
                ChannelSlot::Stub(stub) => stub,
                ChannelSlot::Ready(c) => {
                    if c.setup != setup {
                        return Err(invalid_argument(format!(
                            "channel already ready with different setup: {}",
                            channel_id0
                        )));
                    }
                    return Ok(c.clone());
                }
            };
            let (keys, payment_key) = stub.channel_keys();
            let funding_outpoint = setup.funding_outpoint;
            let monitor = ChainMonitorBase::new(funding_outpoint, tracker.height(), chan_id);
            monitor.add_funding_outpoint(&funding_outpoint);
            let to_holder_msat = if setup.is_outbound {
                // This is also checked in the validator, but we have to check
                // here because we need it to create the validator
                (setup.channel_value_sat * 1000).checked_sub(setup.push_value_msat).ok_or_else(
                    || {
                        policy_error(
                            "policy-routing-balanced",
                            format!(
                                "beneficial channel value underflow: {} - {}",
                                setup.channel_value_sat * 1000,
                                setup.push_value_msat
                            ),
                        )
                    },
                )?
            } else {
                setup.push_value_msat
            };
            let initial_holder_value_sat = validator.minimum_initial_balance(to_holder_msat);
            let enforcement_state = EnforcementState::new(initial_holder_value_sat);
            Channel {
                node: Weak::clone(&stub.node),
                secp_ctx: stub.secp_ctx.clone(),
                keys,
                payment_key,
                enforcement_state,
                setup: setup.clone(),
                id0: channel_id0.clone(),
                id: opt_channel_id.clone(),
                monitor,
                prev_setup: None,
                prev_prev_setup: None,
                funding_locked: None,
            }
        };

        validator.validate_setup_channel(self, &setup, holder_shutdown_key_path)?;

        let mut channels = self.get_channels();

        // Wrap the ready channel with an arc so we can potentially
        // refer to it multiple times.
        // TODO(507) this clone is expensive
        let chan_arc = Arc::new(Mutex::new(ChannelSlot::Ready(chan.clone())));

        let commitment_point_provider = ChannelCommitmentPointProvider::new(chan_arc.clone());

        // Associate the new ready channel with the channel id.
        channels.insert(chan_id.clone(), chan_arc.clone());

        // If we are using a new permanent channel_id additionally
        // associate the channel with the original (initial)
        // channel_id as well.
        if channel_id0 != *chan_id {
            channels.insert(channel_id0, chan_arc.clone());
        }

        // Watch the funding outpoint, because we might not have any funding
        // inputs that are ours.
        // Note that the functional tests also have no inputs for the funder's tx
        // which might be a problem in the future with more validation.
        tracker.add_listener(
            chan.monitor.as_monitor(Box::new(commitment_point_provider)),
            OrderedSet::from_iter(vec![setup.funding_outpoint.txid]),
        );

        dbgvals!(&chan.setup);
        trace_enforcement_state!(&chan);
        self.persister
            .update_tracker(&self.get_id(), &tracker)
            .map_err(|_| internal_error("tracker persist failed"))?;
        self.persister
            .update_channel(&self.get_id(), &chan)
            .map_err(|_| internal_error("persist failed"))?;
        #[cfg(feature = "splice_trace")]
        if crate::trace::enabled() {
            crate::trace::sink::label_for(
                &hex::encode(chan.id0.as_slice()),
                &chan.setup.funding_outpoint,
            );
            crate::trace::emit(
                crate::trace::TraceEvent::vls(crate::trace::EventPayload::SetupChannel {
                    outpoint: chan.setup.funding_outpoint.to_string(),
                    value_sat: chan.setup.channel_value_sat,
                    push_msat: chan.setup.push_value_msat,
                    remote_funding_key: chan.setup.counterparty_points.funding_pubkey.to_string(),
                })
                .channel_hex(chan.id0.as_slice())
                .after(crate::trace::snap_opt(&chan))
                .result(crate::trace::TraceResult::ok()),
            );
        }

        Ok(chan)
    }

    /// Get a signed heartbeat message.
    /// The heartbeat is signed with the account master key.
    pub fn get_heartbeat(&self) -> SignedHeartbeat {
        // Lock order: state (released), then channels -> slot -> state via
        // channel_balance, then tracker -> channels (see LOCK ORDERING). Nothing
        // is nested across those steps, so no state/slot cycle can form here.
        // we get asked for a heartbeat on a regular basis, so use this
        // opportunity to prune invoices
        let mut state = self.get_state();
        let now = self.clock.now();
        let pruned1 = state.prune_invoices(now);
        let pruned2 = state.prune_issued_invoices(now);
        let pruned3 = state.prune_forwarded_payments();
        if pruned1 || pruned2 || pruned3 {
            trace_node_state!(state);
            self.persister
                .update_node(&self.get_id(), &state)
                .unwrap_or_else(|err| panic!("pruned node state persist failed: {:?}", err));
        }
        drop(state); // minimize lock time

        // channel_balance() takes channels -> slot -> state; call it before
        // acquiring the tracker so the tracker is not held across it.
        info!("current channel balance: {:?}", self.channel_balance());

        let mut tracker = self.get_tracker();

        // pruned channels are persisted inside
        self.prune_channels(&mut tracker);

        let tip = tracker.tip();
        let current_timestamp = self.clock.now().as_secs() as u32;
        let heartbeat = Heartbeat {
            chain_tip: tip.0.block_hash(),
            chain_height: tracker.height(),
            chain_timestamp: tip.0.time,
            current_timestamp,
        };
        let sig = self.keys_manager.sign_heartbeat(heartbeat.sighash());
        SignedHeartbeat { signature: sig[..].to_vec(), heartbeat }
    }

    // Check and sign an onchain transaction
    #[cfg(any(test, feature = "test_utils"))]
    pub(crate) fn check_and_sign_onchain_tx(
        &self,
        tx: &Transaction,
        segwit_flags: &[bool],
        ipaths: &[DerivationPath],
        prev_outs: &[TxOut],
        uniclosekeys: Vec<Option<(SecretKey, Vec<Vec<u8>>)>>,
        opaths: &[DerivationPath],
    ) -> Result<Vec<Vec<Vec<u8>>>, Status> {
        self.check_onchain_tx(tx, segwit_flags, prev_outs, &uniclosekeys, opaths)?;
        self.unchecked_sign_onchain_tx(tx, ipaths, prev_outs, uniclosekeys)
    }

    /// Sign an onchain transaction (funding tx or simple sweeps).
    ///
    /// `check_onchain_tx` must be called first to validate the transaction.
    /// The two are separate so that the caller can check for approval if
    /// there is an unknown destination.
    ///
    /// The transaction may fund multiple channels at once.
    ///
    /// Returns a witness stack for each input.  Inputs that are marked
    /// as [SpendType::Invalid] are not signed and get an empty witness stack.
    ///
    /// * `ipaths` - derivation path for the wallet key per input
    /// * `prev_outs` - the previous outputs used as inputs for this tx
    /// * `uniclosekeys` - an optional unilateral close key to use instead of the
    ///   wallet key.  Takes precedence over the `ipaths` entry.  This is used when
    ///   we are sweeping a unilateral close and funding a channel in a single tx.
    ///   The second item in the tuple is the witness stack suffix - zero or more
    ///   script parameters and the redeemscript.
    pub fn unchecked_sign_onchain_tx(
        &self,
        tx: &Transaction,
        ipaths: &[DerivationPath],
        prev_outs: &[TxOut],
        uniclosekeys: Vec<Option<(SecretKey, Vec<Vec<u8>>)>>,
    ) -> Result<Vec<Vec<Vec<u8>>>, Status> {
        // Funding transactions cannot be associated with just a single channel;
        // a single transaction may fund multiple channels

        let txid = tx.compute_txid();
        debug!("{}: txid: {}", short_function!(), txid);

        // Lock order: channels (released) -> tracker (see LOCK ORDERING)
        // Collect channel Arc refs, then release channels lock before acquiring tracker
        let channels: Vec<Option<Arc<Mutex<ChannelSlot>>>> = {
            let channels_lock = self.get_channels();
            (0..tx.output.len())
                .map(|ndx| {
                    let outpoint = OutPoint { txid, vout: ndx as u32 };
                    find_channel_with_funding_outpoint(&channels_lock, &outpoint)
                })
                .collect()
        }; // channels_lock released here

        let mut witvec: Vec<Vec<Vec<u8>>> = Vec::new();
        for (idx, uck) in uniclosekeys.into_iter().enumerate() {
            let spend_type = SpendType::from_script_pubkey(&prev_outs[idx].script_pubkey);
            // if we don't recognize the script, or we are not told what the derivation path is, don't try to sign
            if spend_type == SpendType::Invalid || (uck.is_none() && ipaths[idx].is_empty()) {
                // If we are signing a PSBT some of the inputs may be
                // marked as SpendType::Invalid (we skip these), push
                // an empty witness element instead.
                witvec.push(vec![]);
            } else {
                let value_sat = prev_outs[idx].value;
                let (privkey, mut witness) = match uck {
                    // There was a unilateral_close_key.
                    Some((key, stack)) => (PrivateKey::new(key, self.network()), stack),
                    // Derive the HD key.
                    None => {
                        let key = self.get_wallet_privkey(&ipaths[idx])?;
                        let redeemscript = PublicKey::from_secret_key(&self.secp_ctx, &key.inner)
                            .serialize()
                            .to_vec();
                        (key, vec![redeemscript])
                    }
                };
                let pubkey = CompressedPublicKey(privkey.public_key(&self.secp_ctx).inner);
                // the unwraps below are infallible, because sighash is always 32 bytes
                let sigvec = match spend_type {
                    SpendType::P2pkh => {
                        let expected_scriptpubkey =
                            Address::p2pkh(&pubkey, self.network()).script_pubkey();
                        assert_eq!(
                            prev_outs[idx].script_pubkey, expected_scriptpubkey,
                            "scriptpubkey mismatch on index {}",
                            idx
                        );
                        let script_code = Address::p2pkh(&pubkey, self.network()).script_pubkey();
                        let sighash = SighashCache::new(tx)
                            .legacy_signature_hash(idx, &script_code, 0x01)
                            .map_err(|_| internal_error("sighash failed"))?;
                        signature_to_bitcoin_vec(ecdsa_sign(
                            &self.secp_ctx,
                            &privkey,
                            sighash.into(),
                        ))
                    }
                    SpendType::P2wpkh => {
                        let expected_scriptpubkey =
                            Address::p2wpkh(&pubkey, self.network()).script_pubkey();
                        assert_eq!(
                            prev_outs[idx].script_pubkey, expected_scriptpubkey,
                            "scriptpubkey mismatch on index {}",
                            idx
                        );
                        // unwrap cannot fail
                        let sighash = SighashCache::new(tx)
                            .p2wpkh_signature_hash(
                                idx,
                                &expected_scriptpubkey,
                                value_sat,
                                EcdsaSighashType::All,
                            )
                            .unwrap();
                        signature_to_bitcoin_vec(ecdsa_sign(
                            &self.secp_ctx,
                            &privkey,
                            sighash.into(),
                        ))
                    }
                    SpendType::P2shP2wpkh => {
                        // compressed pubkeys cannot fail
                        let expected_scriptpubkey =
                            Address::p2shwpkh(&pubkey, self.network()).script_pubkey();
                        assert_eq!(
                            prev_outs[idx].script_pubkey, expected_scriptpubkey,
                            "scriptpubkey mismatch on index {}",
                            idx
                        );
                        let nested_script =
                            Address::p2wpkh(&pubkey, self.network()).script_pubkey();

                        // unwrap cannot fail
                        let sighash = SighashCache::new(tx)
                            .p2wpkh_signature_hash(
                                idx,
                                &nested_script,
                                value_sat,
                                EcdsaSighashType::All,
                            )
                            .unwrap();
                        signature_to_bitcoin_vec(ecdsa_sign(
                            &self.secp_ctx,
                            &privkey,
                            sighash.into(),
                        ))
                    }
                    SpendType::P2wsh => {
                        // TODO failfast here if the scriptpubkey doesn't match
                        let sighash = SighashCache::new(tx)
                            .p2wsh_signature_hash(
                                idx,
                                &ScriptBuf::from(witness[witness.len() - 1].clone()),
                                value_sat,
                                EcdsaSighashType::All,
                            )
                            .unwrap();
                        signature_to_bitcoin_vec(ecdsa_sign(
                            &self.secp_ctx,
                            &privkey,
                            sighash.into(),
                        ))
                    }
                    SpendType::P2tr => {
                        let wallet_addr = self.get_taproot_address(&ipaths[idx])?;
                        let script = &prev_outs[idx].script_pubkey;
                        let out_addr =
                            Address::from_script(&script, self.network()).map_err(|_| {
                                invalid_argument(format!(
                                    "script {} at output {} could not be converted to address",
                                    script, idx
                                ))
                            })?;
                        trace!(
                            "signing p2tr, idx {}, ipath {:?} out addr {:?}, wallet addr {} prev outs {:?}",
                            idx, ipaths[idx], out_addr, wallet_addr, prev_outs
                        );
                        if wallet_addr != out_addr {
                            return Err(invalid_argument(format!(
                                "wallet address @{:?} {} does not match output address {}",
                                ipaths[idx], wallet_addr, out_addr
                            )));
                        }
                        let prevouts = Prevouts::All(&prev_outs);
                        // unwrap cannot fail
                        let sighash = SighashCache::new(tx)
                            .taproot_signature_hash(
                                idx,
                                &prevouts,
                                None,
                                None,
                                TapSighashType::Default,
                            )
                            .unwrap();
                        let aux_rand = self.keys_manager.get_secure_random_bytes();
                        schnorr_signature_to_bitcoin_vec(taproot_sign(
                            &self.secp_ctx,
                            &privkey,
                            sighash,
                            &aux_rand,
                        ))
                    }
                    st => return Err(invalid_argument(format!("unsupported spend_type={:?}", st))),
                };
                // if taproot, clear out the witness, since taproot doesn't use a redeemscript for key path
                if spend_type == SpendType::P2tr {
                    witness.clear();
                }
                witness.insert(0, sigvec);

                witvec.push(witness);
            }
        }

        // The tracker may be updated for multiple channels.
        let mut tracker = self.get_tracker();

        // Re-acquire channels lock to serialize access to the slot-locking loop,
        // preventing deadlock when multiple threads lock overlapping channel slots.
        // TODO(511) consider sorting instead
        let _channels_lock = self.get_channels();
        for (vout, slot_opt) in channels.iter().enumerate() {
            if let Some(slot_mutex) = slot_opt {
                let slot = slot_mutex.lock().unwrap();
                match &*slot {
                    ChannelSlot::Stub(_) => panic!("this can't happen"),
                    ChannelSlot::Ready(chan) => {
                        let inputs =
                            OrderedSet::from_iter(tx.input.iter().map(|i| i.previous_output));
                        tracker.add_listener_watches(&chan.monitor.funding_outpoint, inputs);
                        chan.funding_signed(tx, vout as u32);
                        self.persister
                            .update_channel(&self.get_id(), &chan)
                            .map_err(|_| internal_error("persist failed"))?;
                    }
                }
            }
        }

        // the channels added some watches - persist
        self.persister
            .update_tracker(&self.get_id(), &tracker)
            .map_err(|_| internal_error("tracker persist failed"))?;

        Ok(witvec)
    }

    /// Check an onchain transaction (funding tx or simple sweeps).
    ///
    /// This is normally followed by a call to `unchecked_sign_onchain_tx`.
    ///
    /// If the result is ValidationError::UncheckedDestinations, the caller
    /// could still ask for manual approval and then sign the transaction.
    ///
    /// The transaction may fund multiple channels at once.
    ///
    /// * `input_txs` - previous tx for inputs when funding channel
    /// * `prev_outs` - the previous outputs used as inputs for this tx
    /// * `uniclosekeys` - an optional unilateral close key to use instead of the
    ///   wallet key.  Takes precedence over the `ipaths` entry.  This is used when
    ///   we are sweeping a unilateral close and funding a channel in a single tx.
    ///   The second item in the tuple is the witness stack suffix - zero or more
    ///   script parameters and the redeemscript.
    /// * `opaths` - derivation path per output.  Empty for non-wallet/non-xpub-whitelist
    ///   outputs.
    pub fn check_onchain_tx(
        &self,
        tx: &Transaction,
        segwit_flags: &[bool],
        prev_outs: &[TxOut],
        uniclosekeys: &[Option<(SecretKey, Vec<Vec<u8>>)>],
        opaths: &[DerivationPath],
    ) -> Result<(), ValidationError> {
        let channels_lock = self.get_channels();

        // Funding transactions cannot be associated with just a single channel;
        // a single transaction may fund multiple channels

        let txid = tx.compute_txid();
        debug!("{}: txid: {}", short_function!(), txid);

        let channels: Vec<Option<Arc<Mutex<ChannelSlot>>>> = (0..tx.output.len())
            .map(|ndx| {
                let outpoint = OutPoint { txid, vout: ndx as u32 };
                find_channel_with_funding_outpoint(&channels_lock, &outpoint)
            })
            .collect();

        let validator = self.validator();

        // Compute a lower bound for the tx weight for feerate checking.
        // TODO(dual-funding) - This estimate does not include witnesses for inputs we don't sign.
        let mut weight_lower_bound = tx.weight().to_wu() as usize;
        for (idx, uck) in uniclosekeys.iter().enumerate() {
            let spend_type = SpendType::from_script_pubkey(&prev_outs[idx].script_pubkey);
            if spend_type == SpendType::Invalid {
                weight_lower_bound += 0;
            } else {
                let wit_len = match uck {
                    // length-byte + witness-element
                    Some((_key, stack)) => stack.iter().map(|v| 1 + v.len()).sum(),
                    None => 33,
                };
                // witness-header + element-count + length + sig + len + redeemscript
                weight_lower_bound += 2 + 1 + 1 + 72 + 1 + wit_len;
            }
        }
        debug!("weight_lower_bound: {}", weight_lower_bound);

        let values_sat = prev_outs.iter().map(|o| o.value.to_sat()).collect::<Vec<_>>();
        let non_beneficial_sat = validator.validate_onchain_tx(
            self,
            channels,
            tx,
            segwit_flags,
            &values_sat,
            opaths,
            weight_lower_bound,
        )?;

        // be conservative about holding multiple locks, so we don't worry about order
        drop(channels_lock);

        let validator = self.validator();
        defer! { trace_node_state!(self.get_state()); }
        let mut state = self.get_state();
        let now = self.clock.now().as_secs();
        if !state.fee_velocity_control.insert(now, non_beneficial_sat * 1000) {
            policy_err!(
                validator,
                "policy-onchain-fee-range",
                "fee velocity would be exceeded {} + {} > {}",
                state.fee_velocity_control.velocity(),
                non_beneficial_sat * 1000,
                state.fee_velocity_control.limit
            );
        }

        Ok(())
    }

    fn validator(&self) -> Arc<dyn Validator> {
        self.validator_factory().make_validator(self.network(), self.get_id(), None)
    }

    pub(crate) fn get_wallet_privkey(
        &self,
        derivation_path: &DerivationPath,
    ) -> Result<PrivateKey, Status> {
        let key_path_len = self.node_config.key_derivation_style.get_key_path_len();
        if key_path_len.is_some() && derivation_path.len() != key_path_len.unwrap() {
            return Err(invalid_argument(format!(
                "get_wallet_key: bad child_path len : {}",
                derivation_path.len()
            )));
        }

        let xkey =
            self.get_account_extended_key().derive_priv(&self.secp_ctx, &derivation_path).unwrap();
        Ok(PrivateKey::new(xkey.private_key, self.network()))
    }

    pub(crate) fn get_wallet_pubkey(
        &self,
        child_path: &DerivationPath,
    ) -> Result<CompressedPublicKey, Status> {
        Ok(CompressedPublicKey(
            self.get_wallet_privkey(child_path)?.public_key(&self.secp_ctx).inner,
        ))
    }

    /// Check the submitted wallet pubkey
    pub fn check_wallet_pubkey(
        &self,
        child_path: &DerivationPath,
        pubkey: bitcoin::PublicKey,
    ) -> Result<bool, Status> {
        Ok(self.get_wallet_pubkey(child_path)?.0 == pubkey.inner)
    }

    /// Get shutdown_pubkey to use as PublicKey at channel closure
    // FIXME(75) - this method is deprecated
    pub fn get_ldk_shutdown_scriptpubkey(&self) -> ShutdownScript {
        self.keys_manager.get_shutdown_scriptpubkey().unwrap()
    }

    /// Get the layer-1 xprv
    pub fn get_account_extended_key(&self) -> &Xpriv {
        self.keys_manager.get_account_extended_key()
    }

    /// Get the layer-1 xpub
    pub fn get_account_extended_pubkey(&self) -> Xpub {
        let secp_ctx = Secp256k1::signing_only();
        Xpub::from_priv(&secp_ctx, &self.get_account_extended_key())
    }

    /// Sign a node announcement using the node key
    pub fn sign_node_announcement(&self, na: &[u8]) -> Result<Signature, Status> {
        self.do_sign_gossip_message(na)
    }

    /// Sign a channel update or announcement using the node key
    pub fn sign_channel_update(&self, cu: &[u8]) -> Result<Signature, Status> {
        self.do_sign_gossip_message(cu)
    }

    /// Sign gossip messages
    pub fn sign_gossip_message(&self, msg: &UnsignedGossipMessage) -> Result<Signature, Status> {
        let encoded = &msg.encode()[..];
        self.do_sign_gossip_message(encoded)
    }

    fn do_sign_gossip_message(&self, encoded: &[u8]) -> Result<Signature, Status> {
        let secp_ctx = Secp256k1::signing_only();
        let msg_hash = Sha256dHash::hash(encoded);
        let encmsg = Message::from_digest(msg_hash.to_byte_array());
        let sig = secp_ctx.sign_ecdsa(&encmsg, &self.get_node_secret());
        Ok(sig)
    }

    /// Sign a BOLT-11 invoice and start tracking incoming payment for its payment hash
    pub fn sign_bolt11_invoice(
        &self,
        invoice: RawBolt11Invoice,
    ) -> Result<RecoverableSignature, Status> {
        let signed_raw_invoice = self.do_sign_invoice(invoice)?;

        let sig = signed_raw_invoice.signature().0;
        let (hash, payment_state, invoice_hash) = Self::payment_state_from_invoice(
            &signed_raw_invoice.try_into().map_err(|e: Status| invalid_argument(e.to_string()))?,
        )?;
        info!(
            "{} signing an invoice {} -> {}",
            self.log_prefix(),
            hash.0.to_hex(),
            payment_state.amount_msat
        );

        defer! { trace_node_state!(self.get_state()); }
        let mut state = self.get_state();
        let policy = self.policy();
        if state.issued_invoices.len() >= policy.max_invoices() {
            return Err(failed_precondition(format!(
                "too many invoices {} (max {})",
                state.issued_invoices.len(),
                policy.max_invoices()
            )));
        }
        if let Some(payment_state) = state.issued_invoices.get(&hash) {
            return if payment_state.invoice_hash == invoice_hash {
                Ok(sig)
            } else {
                Err(failed_precondition(
                    "sign_invoice: already have a different invoice for same secret".to_string(),
                ))
            };
        }

        // We don't care about zero amount invoices, since they can be considered
        // already fullfilled, and we could give out the preimage for free without
        // any risk.  These are generated, for example, when the node is receiving
        // a keysend.
        if payment_state.amount_msat > 0 {
            state.issued_invoices.insert(hash, payment_state);
            // The signature for the invoice is about to leave: record the
            // issued-invoice state before the reply leaves (Q4, Ops #183 —
            // F-Q4-2; mirrors add_invoice's persist-before-return
            // convention).
            self.persist_state(&state)?;
        }

        Ok(sig)
    }

    /// Sign a BOLT-12 invoice after enforcing signer-side policy checks.
    ///
    /// Issued-invoice accounting intentionally mirrors BOLT-11: `max_invoices`
    /// is an absolute limit checked before duplicate lookup, and zero-amount
    /// invoices are signed but not tracked in `issued_invoices`.
    pub fn sign_bolt12_invoice(
        &self,
        invoice: &UnsignedBolt12Invoice,
    ) -> Result<schnorr::Signature, Status> {
        let validator = self.validator();
        let now = self.clock.now();
        validator.validate_bolt12_invoice_unsigned(invoice, now, self.get_bolt12_pubkey())?;

        let sig = self
            .keys_manager
            .sign_bolt12_invoice(invoice)
            .map_err(|_| internal_error("failed to sign bolt12 invoice"))?;

        let sig_copy = sig;
        let signed_invoice = invoice
            .clone()
            .sign(move |_message: &UnsignedBolt12Invoice| Ok(sig_copy))
            .map_err(|_| internal_error("failed to assemble signed bolt12 invoice"))?;
        let (payment_hash, payment_state, invoice_hash) =
            Self::payment_state_from_invoice(&Invoice::Bolt12(signed_invoice))?;

        defer! { trace_node_state!(self.get_state()); }
        let mut state = self.get_state();
        let policy = self.policy();
        if state.issued_invoices.len() >= policy.max_invoices() {
            return Err(failed_precondition(format!(
                "too many invoices {} (max {})",
                state.issued_invoices.len(),
                policy.max_invoices()
            )));
        }

        if let Some(existing_state) = state.issued_invoices.get(&payment_hash) {
            return if existing_state.invoice_hash == invoice_hash {
                Ok(sig)
            } else {
                Err(failed_precondition(
                    "sign_bolt12_invoice: already have a different invoice for same payment hash"
                        .to_string(),
                ))
            };
        }

        if payment_state.amount_msat > 0 {
            state.issued_invoices.insert(payment_hash, payment_state);
            // Mirror BOLT-11 (Q4, Ops #183 — F-Q4-2): record the issued
            // invoice before the signature reply leaves.
            self.persist_state(&state)?;
        }
        Ok(sig)
    }

    fn policy(&self) -> Box<dyn Policy> {
        self.validator_factory().policy(self.network())
    }

    pub(crate) fn validator_factory(&self) -> MutexGuard<'_, Arc<dyn ValidatorFactory>> {
        self.validator_factory.lock().unwrap()
    }

    // Sign a BOLT-11 invoice
    pub(crate) fn do_sign_invoice(
        &self,
        raw_invoice: RawBolt11Invoice,
    ) -> Result<SignedRawBolt11Invoice, Status> {
        let hash = raw_invoice.signable_hash();
        let secp_ctx = Secp256k1::signing_only();
        let message = Message::from_digest(hash);
        let sig = secp_ctx.sign_ecdsa_recoverable(&message, &self.get_node_secret());

        raw_invoice
            .sign::<_, ()>(|_| Ok(sig))
            .map_err(|()| internal_error("failed to sign invoice"))
    }

    /// Sign a message, with the specified tag. Notice that you most likely are looking for
    /// `sign_message` which adds the lightning message tag, so the signature cannot be reused for
    /// unintended use-cases. The `tag` specifies the domain in which the signature should be
    /// usable. It is up to the caller to ensure that tags are prefix-free.
    pub fn sign_tagged_message(&self, tag: &[u8], message: &[u8]) -> Result<Vec<u8>, Status> {
        let mut buffer = tag.to_vec().clone();
        buffer.extend(message);
        let secp_ctx = Secp256k1::signing_only();
        let hash = Sha256dHash::hash(&buffer);
        let encmsg = Message::from_digest(hash.to_byte_array());
        let sig = secp_ctx.sign_ecdsa_recoverable(&encmsg, &self.get_node_secret());
        let (rid, sig) = sig.serialize_compact();
        let mut res = sig.to_vec();
        res.push(rid.to_i32() as u8);
        Ok(res)
    }

    /// Sign a Lightning message
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, Status> {
        let tag: Vec<u8> = "Lightning Signed Message:".into();
        self.sign_tagged_message(&tag, message)
    }

    /// Lock and return all the channels this node knows about.
    pub fn get_channels(&self) -> MutexGuard<'_, OrderedMap<ChannelId, Arc<Mutex<ChannelSlot>>>> {
        self.channels.lock().unwrap()
    }

    /// Perform an ECDH operation between the node key and a public key
    /// This can be used for onion packet decoding
    pub fn ecdh(&self, other_key: &PublicKey) -> Vec<u8> {
        let our_key = self.keys_manager.get_node_secret();
        let ss = SharedSecret::new(&other_key, &our_key);
        ss.as_ref().to_vec()
    }

    /// See [`MyKeysManager::spend_spendable_outputs`].
    ///
    /// For LDK compatibility.
    pub fn spend_spendable_outputs(
        &self,
        descriptors: &[&SpendableOutputDescriptor],
        outputs: Vec<TxOut>,
        change_destination_script: ScriptBuf,
        feerate_sat_per_1000_weight: u32,
    ) -> Result<Transaction, ()> {
        self.keys_manager.spend_spendable_outputs(
            descriptors,
            outputs,
            change_destination_script,
            feerate_sat_per_1000_weight,
            &self.secp_ctx,
        )
    }

    /// Returns the node's current allowlist.
    pub fn allowlist(&self) -> Result<Vec<String>, Status> {
        let state = self.get_state();
        state
            .allowlist
            .iter()
            .map(|allowable| Ok(allowable.to_string(self.network())))
            .collect::<Result<Vec<String>, Status>>()
    }

    /// Returns the node's current allowlist.
    pub fn allowables(&self) -> Vec<Allowable> {
        self.get_state().allowlist.iter().cloned().collect()
    }

    /// Adds addresses to the node's current allowlist.
    pub fn add_allowlist(&self, adds: &[String]) -> Result<(), Status> {
        let mut state = self.get_state();
        for a in adds.iter() {
            let allowable = Allowable::from_str(a, self.node_config.network)
                .map_err(|e| invalid_argument(format!("could not parse {}", e)))?;
            state.allowlist.insert(allowable);
        }
        self.update_allowlist(&state)?;
        Ok(())
    }

    /// Replace the node's allowlist with the provided allowlist, and persist it.
    ///
    /// For an in-memory-only replacement, see
    /// [`Node::unsafe_nonpersisting_replace_allowlist`].
    pub fn set_allowlist(&self, list: &[String]) -> Result<(), Status> {
        let state = self.replace_allowlist(list)?;
        self.update_allowlist(&state)?;
        Ok(())
    }

    /// Replace the node's allowlist in memory only, leaving the persisted allowlist as it was.
    ///
    /// The change is lost on restart, and the in-memory and persisted allowlists differ until
    /// then.  Meant for one-off runs, such as recovery, that must not change stored signer state.
    pub fn unsafe_nonpersisting_replace_allowlist(&self, list: &[String]) -> Result<(), Status> {
        drop(self.replace_allowlist(list)?);
        Ok(())
    }

    fn replace_allowlist(&self, list: &[String]) -> Result<MutexGuard<'_, NodeState>, Status> {
        let mut state = self.get_state();
        state.allowlist.clear();
        for a in list.iter() {
            let allowable = Allowable::from_str(a, self.node_config.network)
                .map_err(|e| invalid_argument(format!("could not parse {}", e)))?;
            state.allowlist.insert(allowable);
        }
        Ok(state)
    }

    fn update_allowlist(&self, state: &MutexGuard<NodeState>) -> Result<(), Status> {
        let wlvec = state.allowlist.iter().map(|a| a.to_string(self.network())).collect();
        self.persister
            .update_node_allowlist(&self.get_id(), wlvec)
            .map_err(|_| internal_error("persist failed"))
    }

    /// Removes addresses from the node's current allowlist.
    pub fn remove_allowlist(&self, removes: &[String]) -> Result<(), Status> {
        let mut state = self.get_state();
        for r in removes.iter() {
            let allowable = Allowable::from_str(r, self.node_config.network)
                .map_err(|e| invalid_argument(format!("could not parse {}", e)))?;
            state.allowlist.remove(&allowable);
        }
        self.update_allowlist(&state)?;
        Ok(())
    }

    /// Chain tracker with lock
    pub fn get_tracker(&self) -> MutexGuard<'_, ChainTracker<ChainMonitor>> {
        self.tracker.lock().unwrap()
    }

    /// Height of chain
    pub fn get_chain_height(&self) -> u32 {
        self.get_tracker().height()
    }

    // Process payment preimages for offered HTLCs.
    // Any invoice with a payment hash that matches a preimage is marked
    // as paid, so that the offered HTLC can be removed and our balance
    // adjusted downwards.
    pub(crate) fn htlcs_fulfilled(
        &self,
        channel_id: &ChannelId,
        preimages: Vec<PaymentPreimage>,
        validator: Arc<dyn Validator>,
    ) -> Result<(), ValidationError> {
        let mut state = self.get_state();
        let fulfilled = state.htlcs_fulfilled(channel_id, preimages, validator)?;
        if fulfilled {
            trace_node_state!(state);
        }
        Ok(())
    }

    /// Add an invoice.
    /// Used by the signer to map HTLCs to destination payees, so that payee
    /// public keys can be allowlisted for policy control. Returns true
    /// if the invoice was added, false otherwise.
    pub fn add_invoice(&self, invoice: Invoice) -> Result<bool, Status> {
        let validator = self.validator();
        let now = self.clock.now();

        validator.validate_invoice(&invoice, now)?;

        let (hash, payment_state, invoice_hash) = Self::payment_state_from_invoice(&invoice)?;

        info!(
            "{} adding invoice {} -> {}",
            self.log_prefix(),
            hash.0.to_hex(),
            payment_state.amount_msat
        );
        defer! { trace_node_state!(self.get_state()); }
        let mut state = self.get_state();
        let policy = self.policy();
        if state.invoices.len() >= policy.max_invoices() {
            return Err(failed_precondition(format!(
                "too many invoices ({} >= {})",
                state.invoices.len(),
                policy.max_invoices()
            )));
        }
        if let Some(payment_state) = state.invoices.get(&hash) {
            return if payment_state.invoice_hash == invoice_hash {
                Ok(true)
            } else {
                Err(failed_precondition(
                    "add_invoice: already have a different invoice for same payment_hash",
                ))
            };
        }
        if !state.velocity_control.insert(now.as_secs(), payment_state.amount_msat) {
            warn!(
                "policy-commitment-payment-velocity velocity would be exceeded - += {} = {} > {}",
                payment_state.amount_msat,
                state.velocity_control.velocity(),
                state.velocity_control.limit
            );
            return Ok(false);
        }
        state.invoices.insert(hash, payment_state);
        state.payments.entry(hash).or_insert_with(RoutedPayment::new);
        self.persister.update_node(&self.get_id(), &*state).expect("NodeState with PaymentState for PaymentType::Invoice should have been persisted before Node::add_invoice returned");

        Ok(true)
    }

    /// Add a keysend payment.
    ///
    /// Returns true if the keysend was added, false otherwise.
    ///
    /// The payee is currently not validated.
    pub fn add_keysend(
        &self,
        payee: PublicKey,
        payment_hash: PaymentHash,
        amount_msat: u64,
    ) -> Result<bool, Status> {
        let (payment_state, invoice_hash) =
            Node::payment_state_from_keysend(payee, payment_hash, amount_msat, self.clock.now())?;

        info!(
            "{} adding keysend {} -> {}",
            self.log_prefix(),
            payment_hash.0.to_hex(),
            payment_state.amount_msat
        );
        defer! { trace_node_state!(self.get_state()); }
        let mut state = self.get_state();
        let policy = self.policy();
        if state.invoices.len() >= policy.max_invoices() {
            return Err(failed_precondition(format!(
                "too many invoices ({} >= {})",
                state.invoices.len(),
                policy.max_invoices()
            )));
        }

        if let Some(payment_state) = state.invoices.get(&payment_hash) {
            return if payment_state.invoice_hash == invoice_hash {
                Ok(true)
            } else {
                Err(failed_precondition(
                    "add_keysend: already have a different keysend for same payment_hash",
                ))
            };
        }
        let now = self.clock.now().as_secs();
        if !state.velocity_control.insert(now, payment_state.amount_msat) {
            warn!(
                "policy-commitment-payment-velocity velocity would be exceeded - += {} = {} > {}",
                payment_state.amount_msat,
                state.velocity_control.velocity(),
                state.velocity_control.limit
            );
            return Ok(false);
        }
        state.invoices.insert(payment_hash, payment_state);
        state.payments.entry(payment_hash).or_insert_with(RoutedPayment::new);
        self.persister.update_node(&self.get_id(), &*state).expect("NodeState with PaymentState for PaymentType::Keysend should have been persisted before Node::add_keysend returned");

        Ok(true)
    }

    /// Check to see if a payment has already been added
    pub fn has_payment(&self, hash: &PaymentHash, invoice_hash: &[u8; 32]) -> Result<bool, Status> {
        let mut state = self.get_state();
        let retval = if let Some(payment_state) = state.invoices.get(&*hash) {
            if payment_state.invoice_hash == *invoice_hash {
                Ok(true)
            } else {
                trace_node_state!(state);
                Err(failed_precondition(
                    "has_payment: already have a different invoice for same secret",
                ))
            }
        } else {
            Ok(false) // not found
        };
        debug!("{} has_payment {} {:?}", self.log_prefix(), hash.0.to_hex(), retval,);
        retval
    }

    /// Create a tracking state for the invoice
    ///
    /// Returns the payment hash, payment state, and the hash of the raw invoice that was signed.
    pub fn payment_state_from_invoice(
        invoice: &Invoice,
    ) -> Result<(PaymentHash, PaymentState, [u8; 32]), Status> {
        let payment_hash = invoice.payment_hash();
        let invoice_hash = invoice.invoice_hash();
        let payment_state = PaymentState {
            invoice_hash,
            amount_msat: invoice.amount_milli_satoshis(),
            payee: invoice.payee_pub_key(),
            duration_since_epoch: invoice.duration_since_epoch(),
            expiry_duration: invoice.expiry_duration(),
            is_fulfilled: false,
            payment_type: PaymentType::Invoice,
        };
        Ok((payment_hash, payment_state, invoice_hash))
    }

    /// Create tracking state for an ad-hoc payment (keysend).
    /// The payee is not validated yet.
    ///
    /// Returns the invoice state
    pub fn payment_state_from_keysend(
        payee: PublicKey,
        payment_hash: PaymentHash,
        amount_msat: u64,
        now: Duration,
    ) -> Result<(PaymentState, [u8; 32]), Status> {
        // TODO(281) validate the payee by generating the preimage ourselves and wrapping the inner layer
        // of the onion
        // TODO(281) once we validate the payee, check if payee public key is in allowlist
        let invoice_hash = payment_hash.0;
        let payment_state = PaymentState {
            invoice_hash,
            amount_msat,
            payee,
            duration_since_epoch: now,                // FIXME(329)
            expiry_duration: Duration::from_secs(60), // FIXME(329)
            is_fulfilled: false,
            payment_type: PaymentType::Keysend,
        };
        Ok((payment_state, invoice_hash))
    }

    fn make_velocity_control(policy: &Box<dyn Policy>) -> VelocityControl {
        let velocity_control_spec = policy.global_velocity_control();
        VelocityControl::new(velocity_control_spec)
    }

    fn make_fee_velocity_control(policy: &Box<dyn Policy>) -> VelocityControl {
        let velocity_control_spec = policy.fee_velocity_control();
        VelocityControl::new(velocity_control_spec)
    }

    /// The node tells us that it is forgetting a channel.
    pub fn forget_channel(&self, channel_id: &ChannelId) -> Result<(), Status> {
        // Lock order: channels -> channel_slot -> state (see LOCK ORDERING)
        let mut stub_found = false;
        let mut channels = self.get_channels();
        let found = channels.get(channel_id);
        if let Some(slot) = found {
            {
                let channel = slot.lock().unwrap();
                match &*channel {
                    ChannelSlot::Stub(_) => {
                        info!("forget_channel stub {}", channel_id);
                        // We can't update the channels map here as it's immutably borrowed
                        // so we set a flag to remove it after the borrow is released.
                        stub_found = true;
                    }
                    ChannelSlot::Ready(chan) => {
                        info!("forget_channel {}", channel_id);
                        chan.forget()?;
                    }
                };
            } // release the slot before taking node state

            // Potentially update the high water mark. This is the only place the high
            // water mark could be updated, so any changes to the node state since
            // acquiring the channels lock are irrelevant, and taking state after the
            // slot guard is dropped loses nothing.
            let mut node_state: MutexGuard<'_, NodeState> = self.get_state();
            if channel_id.oid() > node_state.dbid_high_water_mark {
                node_state.dbid_high_water_mark = channel_id.oid();
                self.persister
                    .update_node(&self.get_id(), &node_state)
                    .unwrap_or_else(|err| panic!("could not update node state: {:?}", err));
            }
        } else {
            debug!("forget_channel didn't find {}", channel_id);
        }
        if stub_found {
            channels.remove(&channel_id).unwrap();
            self.persister.delete_channel(&self.get_id(), &channel_id).unwrap_or_else(|err| {
                panic!("could not delete channel {}: {:?}", &channel_id, err)
            });
        }
        return Ok(());
    }

    // Lock order: caller holds tracker, this acquires channels (see LOCK ORDERING)
    fn prune_channels(&self, tracker: &mut ChainTracker<ChainMonitor>) {
        // Prune stubs/channels which are no longer needed in memory.
        let mut channels = self.get_channels();

        // unfortunately `btree_drain_filter` is unstable
        // Gather a list of all channels to prune
        let keys_to_remove: Vec<_> = channels
            .iter()
            .filter_map(|(key, slot_arc)| {
                let slot = slot_arc.lock().unwrap();
                match &*slot {
                    ChannelSlot::Ready(chan) => {
                        if chan.monitor.is_done() {
                            Some(key.clone()) // clone the channel_id0 for removal
                        } else {
                            None
                        }
                    }
                    ChannelSlot::Stub(stub) => {
                        // Stubs are priomordial channel placeholders. As soon as a commitment can
                        // be formed (and is subject to BOLT-2's 2016 block hold time) they are
                        // converted to channels.  Stubs are left behind when a channel open fails
                        // before a funding tx and commitment can be established.  LDK removes these
                        // after a few minutes.
                        let stub_prune_time = match self.network() {
                            // In the regtest network (CI) flurries of blocks are created;
                            // this is not realistic in the other networks.
                            Network::Regtest => CHANNEL_STUB_PRUNE_BLOCKS + 100,
                            _ => CHANNEL_STUB_PRUNE_BLOCKS,
                        };
                        if tracker.height().saturating_sub(stub.blockheight) > stub_prune_time {
                            Some(key.clone()) // clone the channel_id0 for removal
                        } else {
                            None
                        }
                    }
                }
            })
            .collect();

        // Prune the channels
        let mut tracker_modified = false;
        for key in keys_to_remove {
            // checked presence above
            let slot = channels.remove(&key).unwrap();
            match &*slot.lock().unwrap() {
                ChannelSlot::Ready(chan) => {
                    info!("pruning channel {} because is_done", &key);
                    tracker.remove_listener(&chan.monitor.funding_outpoint);
                    tracker_modified = true;
                }
                ChannelSlot::Stub(_stub) => {
                    info!("pruning channel stub {}", &key);
                }
            };
            self.persister
                .delete_channel(&self.get_id(), &key)
                .unwrap_or_else(|err| panic!("could not delete channel {}: {:?}", &key, err));
        }
        if tracker_modified {
            self.persister
                .update_tracker(&self.get_id(), &tracker)
                .unwrap_or_else(|err| panic!("could not update tracker: {:?}", err));
        }
    }

    /// Log channel information
    pub fn chaninfo(&self) -> Vec<SlotInfo> {
        // Gather the entries
        self.get_channels()
            .iter()
            .map(|(_, slot_arc)| slot_arc.lock().unwrap().chaninfo())
            .collect()
    }
}

/// Trait to monitor read-only features of Node
pub trait NodeMonitor {
    ///Get the balance
    fn channel_balance(&self) -> ChannelBalance;
}

impl NodeMonitor for Node {
    fn channel_balance(&self) -> ChannelBalance {
        let mut sum = ChannelBalance::zero();
        // Lock order: channels (released) -> channel_slot -> state (see LOCK
        // ORDERING). chan.balance() takes state under the slot, so state must
        // not be held here. Snapshot the slots so the channels lock is not held
        // while locking them either; this runs off the signing path (admin RPC,
        // heartbeat) and must not block it.
        let slot_arcs: Vec<Arc<Mutex<ChannelSlot>>> =
            self.get_channels().values().cloned().collect();
        for slot_arc in slot_arcs {
            let slot = slot_arc.lock().unwrap();
            let balance = match &*slot {
                ChannelSlot::Ready(chan) => chan.balance(),
                ChannelSlot::Stub(_stub) => ChannelBalance::stub(),
            };
            sum.accumulate(&balance);
        }
        sum
    }
}

fn find_channel_with_funding_outpoint(
    channels_lock: &MutexGuard<OrderedMap<ChannelId, Arc<Mutex<ChannelSlot>>>>,
    outpoint: &OutPoint,
) -> Option<Arc<Mutex<ChannelSlot>>> {
    for (_, slot_arc) in channels_lock.iter() {
        let slot = slot_arc.lock().unwrap();
        match &*slot {
            ChannelSlot::Ready(chan) => {
                if chan.setup.funding_outpoint == *outpoint {
                    return Some(Arc::clone(slot_arc));
                }
            }
            ChannelSlot::Stub(_stub) => {
                // ignore stubs ...
            }
        }
    }
    None
}

impl Debug for Node {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("node")
    }
}

/// The type of address, for layer-1 input signing
#[derive(PartialEq, Clone, Copy, Debug)]
#[repr(i32)]
pub enum SpendType {
    /// To be signed by someone else
    Invalid = 0,
    /// Pay to public key hash
    P2pkh = 1,
    /// Pay to witness public key hash
    P2wpkh = 3,
    /// Pay to p2sh wrapped p2wpkh
    P2shP2wpkh = 4,
    /// Pay to witness script hash
    P2wsh = 5,
    /// Pay to taproot script
    P2tr = 6,
}

impl TryFrom<i32> for SpendType {
    type Error = ();

    fn try_from(i: i32) -> Result<Self, Self::Error> {
        let res = match i {
            x if x == SpendType::Invalid as i32 => SpendType::Invalid,
            x if x == SpendType::P2pkh as i32 => SpendType::P2pkh,
            x if x == SpendType::P2wpkh as i32 => SpendType::P2wpkh,
            x if x == SpendType::P2shP2wpkh as i32 => SpendType::P2shP2wpkh,
            x if x == SpendType::P2wsh as i32 => SpendType::P2wsh,
            x if x == SpendType::P2tr as i32 => SpendType::P2tr,
            _ => return Err(()),
        };
        Ok(res)
    }
}

impl SpendType {
    /// Return the SpendType of a script pubkey
    pub fn from_script_pubkey(script: &Script) -> Self {
        if script.is_p2pkh() {
            SpendType::P2pkh
        } else if script.is_p2sh() {
            SpendType::P2shP2wpkh
        } else if script.is_p2wpkh() {
            SpendType::P2wpkh
        } else if script.is_p2wsh() {
            SpendType::P2wsh
        } else if script.is_p2tr() {
            SpendType::P2tr
        } else {
            SpendType::Invalid
        }
    }
}

/// Marker trait for LDK compatible logger
pub trait SyncLogger: Logger + SendSync {}

#[cfg(test)]
mod tests {
    use bitcoin::consensus::deserialize;
    use bitcoin::hashes::sha256d::Hash as Sha256dHash;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::transaction::Version;
    use bitcoin::{secp256k1, BlockHash, Sequence, TxIn, Witness};
    use bitcoin::{Address, Amount, OutPoint};
    use lightning::ln::chan_utils;
    use lightning::ln::chan_utils::derive_private_key;
    use lightning::ln::channel_keys::{DelayedPaymentKey, RevocationKey};
    use lightning_invoice::PaymentSecret;
    use lightning_invoice::{Currency, InvoiceBuilder};
    use serde_bolt::to_vec;
    use std::time::{SystemTime, UNIX_EPOCH};
    use test_log::test;
    use vls_common::to_derivation_path;

    use crate::channel::{ChannelBase, CommitmentType};
    use crate::policy::filter::{FilterRule, PolicyFilter};
    use crate::policy::simple_validator::{
        make_default_simple_policy, SimpleValidatorFactory, TestSimpleValidatorBuilder,
    };
    use crate::util::clock::{ManualClock, StandardClock};
    use crate::util::test_utils::htlc::{
        make_commit_info_with_htlcs, make_counterparty_commit_info_with_htlcs, make_htlc,
    };
    use crate::util::test_utils::invoice::{
        make_test_bolt12_invoice, make_test_unsigned_bolt12_invoice_with_params,
    };
    use crate::util::test_utils::key::make_test_pubkey;
    use bitcoin::hashes::sha256::Hash as Sha256Hash;
    use lightning::offers::offer::Quantity;

    use crate::tx::tx::ANCHOR_SAT;
    use crate::util::status::{internal_error, invalid_argument, Code, Status};
    use crate::util::test_utils::*;
    use crate::util::velocity::{VelocityControlIntervalType, VelocityControlSpec};
    use crate::CommitmentPointProvider;

    use core::sync::atomic::AtomicUsize;
    use core::sync::atomic::Ordering::Relaxed;

    use super::*;

    #[test]
    fn channel_debug_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let _status: Result<(), Status> = node.with_channel(&channel_id, |chan| {
            assert_eq!(format!("{:?}", chan), "channel");
            Ok(())
        });
    }

    #[test]
    fn node_debug_test() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        assert_eq!(format!("{:?}", node), "node");
    }

    #[test]
    fn node_invalid_argument_test() {
        let err = invalid_argument("testing invalid_argument");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert_eq!(err.message(), "testing invalid_argument");
    }

    #[test]
    fn node_internal_error_test() {
        let err = internal_error("testing internal_error");
        assert_eq!(err.code(), Code::Internal);
        assert_eq!(err.message(), "testing internal_error");
    }

    #[test]
    fn new_channel_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);

        let (channel_id, _) = node.new_channel_with_random_id(&node).unwrap();
        assert!(node.get_channel(&channel_id).is_ok());
    }

    #[test]
    fn new_channel_with_dbid_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let dbid: u64 = 1234;
        let peer_id: [u8; 33] = [0; 33];

        let (channel_id, _) = node.new_channel(dbid, &peer_id, &node).unwrap();
        assert!(node.get_channel(&channel_id).is_ok());
    }

    #[test]
    fn new_channel_with_dbid_should_fail_for_forgotten_channel_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let dbid = 1234;
        let peer_id: [u8; 33] = [0; 33];

        let (channel_id, _) = node.new_channel(dbid, &peer_id, &node).unwrap();
        let _ = node.forget_channel(&channel_id);

        let res = node.new_channel(dbid, &peer_id, &node);
        assert!(res.is_err());
        let error_msg = res.unwrap_err().to_string();
        assert!(error_msg
            .contains("policy failure: original channel id 1234 is potentially being reused"));
    }

    #[test]
    fn new_channel_with_dbid_should_fail_for_dbid_below_previously_forgotten_dbid_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let dbid = 1234;
        let peer_id: [u8; 33] = [0; 33];

        let (channel_id, _) = node.new_channel(dbid, &peer_id, &node).unwrap();
        let _ = node.forget_channel(&channel_id);

        let res = node.new_channel(dbid - 1, &peer_id, &node);
        assert!(res.is_err());
        let error_msg = res.unwrap_err().to_string();
        assert!(error_msg
            .contains("policy failure: original channel id 1233 is potentially being reused"));
    }

    #[test]
    fn new_channel_with_dbid_should_work_for_dbid_below_highest_but_above_last_forgotten_test() {
        let node: Arc<Node> = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let dbid_1 = 1000;
        let dbid_2 = 1001;
        let dbid_3 = 1002;
        let peer_id: [u8; 33] = [0; 33];

        let (channel_id_1, _) = node.new_channel(dbid_1, &peer_id, &node).unwrap();
        let _ = node.new_channel(dbid_3, &peer_id, &node);
        let _ = node.forget_channel(&channel_id_1);

        let res = node.new_channel(dbid_2, &peer_id, &node);
        assert!(res.is_ok());
    }

    #[test]
    fn forget_channel_should_remove_stubs_from_the_channels_map_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (channel_id, _) = node.new_channel_with_random_id(&node).unwrap();
        let _ = node.forget_channel(&channel_id);

        let channels = node.get_channels();
        assert!(channels.get(&channel_id).is_none());
    }

    // #598 setup: node enforces balance
    fn revoke_test_nodes() -> (Arc<Node>, Arc<Node>) {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let node1 = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        node.set_validator_factory(Arc::new(SimpleValidatorFactory::new_with_policy(policy)));
        (node, node1)
    }

    // node pays a 20_000 sat invoice from node1
    fn add_revoke_test_invoice(node: &Node, node1: &Node, x: u8) -> (PaymentPreimage, PaymentHash) {
        let preimage = PaymentPreimage([x; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let raw = build_test_invoice_with_time_and_amount("invoice", &hash, now, 20_000_000);
        node.add_invoice(sign_invoice(node1, raw)).unwrap();
        (preimage, hash)
    }

    fn revoke_test_channels(node: &Arc<Node>, node1: &Arc<Node>) -> (Channel, Channel) {
        let (id, _) = node.new_channel_with_random_id(node).unwrap();
        let (id1, _) = node1.new_channel_with_random_id(node1).unwrap();
        let points = node.get_channel(&id).unwrap().lock().unwrap().get_channel_basepoints();
        let points1 = node1.get_channel(&id1).unwrap().lock().unwrap().get_channel_basepoints();
        let path = DerivationPath::master();
        let setup = make_test_channel_setup_with_points(true, points1);
        let mut chan = node.setup_channel(id, None, setup, &path).unwrap();
        let setup1 = make_test_channel_setup_with_points(false, points);
        let mut chan1 = node1.setup_channel(id1, None, setup1, &path).unwrap();
        next_state(&mut chan, &mut chan1, 0, 2_999_000, 0, vec![], vec![]);
        (chan, chan1)
    }

    // Validate holder commitment 1 with an offered HTLC that is not yet in
    // the counterparty commitment.
    fn validate_with_offered_htlc(chan: &mut Channel, chan1: &mut Channel, hash: PaymentHash) {
        let offered = vec![make_htlc(hash, 20_000, 1000)];
        let point = chan.get_per_commitment_point(1).unwrap();
        let (sig, htlc_sigs) = chan1
            .sign_counterparty_commitment_tx_phase2(
                chan1.setup.funding_outpoint,
                &point,
                1,
                0,
                0,
                2_979_000,
                offered.clone(),
                vec![],
            )
            .unwrap();
        chan.validate_holder_commitment_tx_phase2(
            chan.setup.funding_outpoint,
            1,
            0,
            2_979_000,
            0,
            offered,
            vec![],
            &sig,
            &htlc_sigs,
        )
        .unwrap();
    }

    #[test]
    fn revoke_holder_after_preimage_test() {
        let (node, node1) = revoke_test_nodes();
        let (preimage, hash) = add_revoke_test_invoice(&node, &node1, 7);
        let (mut chan, mut chan1) = revoke_test_channels(&node, &node1);
        validate_with_offered_htlc(&mut chan, &mut chan1, hash);
        chan.htlcs_fulfilled(vec![preimage]).unwrap();

        let res = chan.revoke_previous_holder_commitment(1);
        assert_eq!(res.unwrap_err().message(), "policy failure: shortfall 0 + 2980000 - 3000000");
        assert!(chan.enforcement_state.next_holder_commit_info.is_some());
        assert_eq!(chan.enforcement_state.next_holder_commit_num, 1);
    }

    #[test]
    fn revoke_holder_same_invoice_two_channels_test() {
        let (node, node1) = revoke_test_nodes();
        let (_, hash) = add_revoke_test_invoice(&node, &node1, 7);
        let (mut chan_a, mut chan_a1) = revoke_test_channels(&node, &node1);
        let (mut chan_b, mut chan_b1) = revoke_test_channels(&node, &node1);
        validate_with_offered_htlc(&mut chan_a, &mut chan_a1, hash);
        validate_with_offered_htlc(&mut chan_b, &mut chan_b1, hash);

        assert!(chan_a.revoke_previous_holder_commitment(1).is_ok());
        let err = chan_b.revoke_previous_holder_commitment(1).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(
            err.message(),
            format!(
                "policy failure: validate_payments: unbalanced payments on channel {}: [\"{}\"]",
                chan_b.id0,
                hash.0.to_hex()
            )
        );
        assert!(chan_b.enforcement_state.next_holder_commit_info.is_some());
        assert_eq!(node.get_state().payments[&hash].incoming_outgoing(), (0, 20_000));
    }

    #[test]
    fn revoke_holder_shared_excess_two_channels_test() {
        let (node, node1) = revoke_test_nodes();
        let (preimage_a, hash_a) = add_revoke_test_invoice(&node, &node1, 7);
        let (preimage_b, hash_b) = add_revoke_test_invoice(&node, &node1, 8);
        let (mut chan_a, mut chan_a1) = revoke_test_channels(&node, &node1);
        let (mut chan_b, mut chan_b1) = revoke_test_channels(&node, &node1);
        // With the preimages known, each payment lowers our balance by 20_000,
        // which only one of them can take from the excess.
        node.get_state().excess_amount = 20_000;
        chan_a.htlcs_fulfilled(vec![preimage_a, preimage_b]).unwrap();
        validate_with_offered_htlc(&mut chan_a, &mut chan_a1, hash_a);
        validate_with_offered_htlc(&mut chan_b, &mut chan_b1, hash_b);

        assert!(chan_a.revoke_previous_holder_commitment(1).is_ok());
        let err = chan_b.revoke_previous_holder_commitment(1).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(err.message(), "policy failure: shortfall 0 + 2980000 - 3000000");
        assert!(chan_b.enforcement_state.next_holder_commit_info.is_some());
        assert_eq!(node.get_state().excess_amount, 0);
    }

    #[test]
    fn commitment_point_provider_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let node1 = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let (channel_id, _) = node.new_channel_with_random_id(&node).unwrap();
        let (channel_id1, _) = node1.new_channel_with_random_id(&node1).unwrap();
        let points =
            node.get_channel(&channel_id).unwrap().lock().unwrap().get_channel_basepoints();
        let points1 =
            node1.get_channel(&channel_id1).unwrap().lock().unwrap().get_channel_basepoints();
        let holder_shutdown_key_path = DerivationPath::master();

        // note that these channels are clones of the ones in the node, so the ones in the nodes
        // will not be updated in this test
        let mut channel = node
            .setup_channel(
                channel_id.clone(),
                None,
                make_test_channel_setup_with_points(true, points1),
                &holder_shutdown_key_path,
            )
            .expect("setup_channel");
        let mut channel1 = node1
            .setup_channel(
                channel_id1.clone(),
                None,
                make_test_channel_setup_with_points(false, points),
                &holder_shutdown_key_path,
            )
            .expect("setup_channel 1");
        let commit_num = 0;
        next_state(&mut channel, &mut channel1, commit_num, 2_999_000, 0, vec![], vec![]);

        let holder_point = channel.get_per_commitment_point(0).unwrap();
        let cp_point = channel.get_counterparty_commitment_point(0).unwrap();

        let channel_slot = Arc::new(Mutex::new(ChannelSlot::Ready(channel)));
        let commitment_point_provider = ChannelCommitmentPointProvider::new(channel_slot);

        assert_eq!(commitment_point_provider.get_holder_commitment_point(0), holder_point);
        assert_eq!(
            commitment_point_provider.get_counterparty_commitment_point(0).unwrap(),
            cp_point
        );
    }

    #[test]
    fn bad_channel_lookup_test() -> Result<(), ()> {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let channel_id = ChannelId::new(&hex_decode(TEST_CHANNEL_ID[0]).unwrap());
        assert!(node.get_channel(&channel_id).is_err());
        Ok(())
    }

    #[test]
    fn keysend_test() {
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let payee_node_id = payee_node.node_id.clone();
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let hash = PaymentHash([2; 32]);
        assert!(node.add_keysend(payee_node_id.clone(), hash, 1234).unwrap());
        assert!(node.add_keysend(payee_node.node_id.clone(), hash, 1234).unwrap());
        let (_, invoice_hash) =
            Node::payment_state_from_keysend(payee_node_id, hash, 1234, node.clock.now()).unwrap();
        assert!(node.has_payment(&hash, &invoice_hash).unwrap());
        assert!(!node.has_payment(&PaymentHash([5; 32]), &invoice_hash).unwrap());
    }

    #[test]
    fn uninvoiced_routed_payment_balance_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let channel_id2 = ChannelId::new(&hex_decode(TEST_CHANNEL_ID[1]).unwrap());
        let policy = make_default_simple_policy(Network::Testnet);
        let validator = SimpleValidatorFactory::new_with_policy(policy).make_validator(
            Network::Testnet,
            node.get_id(),
            None,
        );
        let hash = PaymentHash([1; 32]);
        let amount = |a| -> Map<PaymentHash, u64> { vec![(hash, a)].into_iter().collect() };
        let mut state = node.get_state();
        let mut update = |channel_id: &ChannelId, incoming, outgoing| {
            state.validate_and_apply_payments(
                channel_id,
                &amount(incoming),
                &amount(outgoing),
                &Default::default(),
                validator.clone(),
            )
        };

        assert_validation_ok!(update(&channel_id, 100, 0));
        assert_validation_ok!(update(&channel_id2, 0, 90));

        // an existing payment must not let outgoing grow past incoming
        let result = update(&channel_id2, 0, 101);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");

        // TODO(331) LDK can remove the incoming HTLC before it provides the preimage
        assert_validation_ok!(update(&channel_id, 0, 0));
        assert_validation_ok!(update(&channel_id2, 0, 90));

        // but nothing can be added while unbalanced
        let result = update(&channel_id2, 0, 91);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");

        // shrinking outgoing while unbalanced is accepted
        assert_validation_ok!(update(&channel_id2, 0, 40));

        // and it can't grow back afterwards
        let result = update(&channel_id2, 0, 90);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");
    }

    #[test]
    fn uninvoiced_routed_payment_other_channel_test() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let channel_in = ChannelId::new(&[1; 32]);
        let channel_out1 = ChannelId::new(&[2; 32]);
        let channel_out2 = ChannelId::new(&[3; 32]);
        let policy = make_default_simple_policy(Network::Testnet);
        let validator = SimpleValidatorFactory::new_with_policy(policy).make_validator(
            Network::Testnet,
            node.get_id(),
            None,
        );
        let hash = PaymentHash([1; 32]);
        let amount = |a| -> Map<PaymentHash, u64> { vec![(hash, a)].into_iter().collect() };
        let mut state = node.get_state();
        let mut update = |channel_id: &ChannelId, incoming, outgoing| {
            state.validate_and_apply_payments(
                channel_id,
                &amount(incoming),
                &amount(outgoing),
                &Default::default(),
                validator.clone(),
            )
        };

        assert_validation_ok!(update(&channel_in, 100, 0));
        assert_validation_ok!(update(&channel_out1, 0, 90));

        // a second outgoing channel can't push the total past the incoming amount
        let result = update(&channel_out2, 0, 11);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");
        assert_validation_ok!(update(&channel_out2, 0, 10));

        // the incoming HTLC goes away first (TODO(331)), leaving the payment unbalanced
        assert_validation_ok!(update(&channel_in, 0, 0));
        assert_validation_ok!(update(&channel_out1, 0, 90));
        assert_validation_ok!(update(&channel_out2, 0, 10));

        // a different channel can't add outgoing to the unbalanced payment either
        let channel_out3 = ChannelId::new(&[4; 32]);
        let result = update(&channel_out3, 0, 1);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");
        let result = update(&channel_out2, 0, 11);
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");
    }

    #[test]
    fn invoice_test() {
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let hash = PaymentHash([2; 32]);
        // TODO check currency matches
        let invoice1 = make_test_invoice(&payee_node, "invoice1", hash);
        let invoice2 = make_test_invoice(&payee_node, "invoice2", hash);
        assert_eq!(node.add_invoice(invoice1.clone()).expect("add invoice"), true);
        assert_eq!(node.add_invoice(invoice1.clone()).expect("add invoice"), true);
        node.add_invoice(invoice2.clone())
            .expect_err("add a different invoice with same payment hash");

        let mut state = node.get_state();
        let hash1 = PaymentHash([1; 32]);
        let channel_id2 = ChannelId::new(&hex_decode(TEST_CHANNEL_ID[1]).unwrap());

        // Create a strict invoice validator
        let strict_policy = make_default_simple_policy(Network::Testnet);
        let max_fee = strict_policy.max_routing_fee_msat / 1000;
        let strict_validator = SimpleValidatorFactory::new_with_policy(strict_policy)
            .make_validator(Network::Testnet, node.get_id(), None);

        // Create a lenient invoice validator
        let mut lenient_policy = make_default_simple_policy(Network::Testnet);
        let lenient_filter = PolicyFilter {
            rules: vec![FilterRule::new_warn("policy-commitment-htlc-routing-balance")],
        };
        lenient_policy.filter.merge(lenient_filter);
        let lenient_validator = SimpleValidatorFactory::new_with_policy(lenient_policy)
            .make_validator(Network::Testnet, node.get_id(), None);

        // Now there's an invoice
        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        state
            .validate_and_apply_payments(
                &channel_id2,
                &Map::new(),
                &vec![(hash, 99)].into_iter().collect(),
                &Default::default(),
                strict_validator.clone(),
            )
            .expect("channel1");

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash, max_fee + 2)].into_iter().collect(),
            &Default::default(),
            strict_validator.clone(),
        );
        assert_eq!(result, Err(policy_error("policy-commitment-htlc-routing-balance", "validate_payments: unbalanced payments on channel 0100000000000000000000000000000000000000000000000000000000000000: [\"0202020202020202020202020202020202020202020202020202020202020202\"]")));

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // we should decrease the `max_fee` value otherwise we overpay in fee percentage
        // in this case we take the 5% of the max_fee
        let percentage_max_fee = (max_fee * 5) / 100;
        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash, percentage_max_fee)].into_iter().collect(),
            &Default::default(),
            strict_validator.clone(),
        );
        assert_validation_ok!(result);

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // hash1 has no invoice, fails with strict validator
        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash1, 5)].into_iter().collect(),
            &Default::default(),
            strict_validator.clone(),
        );
        assert_policy_err!(result, "policy-commitment-htlc-routing-balance", "validate_payments: unbalanced payments on channel 0100000000000000000000000000000000000000000000000000000000000000: [\"0101010101010101010101010101010101010101010101010101010101010101\"]");

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // hash1 has no invoice, ok with lenient validator
        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash1, 5)].into_iter().collect(),
            &Default::default(),
            lenient_validator.clone(),
        );
        assert_validation_ok!(result);

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 2 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // hash1 has no invoice, outgoing can't grow even though the payment exists
        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash1, 6)].into_iter().collect(),
            &Default::default(),
            strict_validator.clone(),
        );
        assert_eq!(result.unwrap_err().tag, "policy-commitment-htlc-routing-balance");

        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 2 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // pretend this payment failed and went away
        let result = state.validate_and_apply_payments(
            &channel_id,
            &Map::new(),
            &vec![(hash1, 0)].into_iter().collect(),
            &Default::default(),
            strict_validator.clone(),
        );
        assert_validation_ok!(result);

        // payment is still there
        assert_eq!(state.payments.len(), 2);
        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 2 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));

        // have to drop the state over the heartbeat because deadlock
        drop(state);

        // heartbeat triggers pruning
        let _ = node.get_heartbeat();

        let mut state = node.get_state();

        // payment is pruned
        assert_eq!(state.payments.len(), 1);
        assert_eq!(state.summary(), ("NodeState::summary 022d: 1 invoices, 0 issued_invoices, 1 payments, excess_amount 0, dbid_high_water_mark 0".to_string(), false));
    }

    fn make_test_invoice(
        payee_node: &Node,
        description: &str,
        payment_hash: PaymentHash,
    ) -> Invoice {
        sign_invoice(payee_node, build_test_invoice(description, &payment_hash))
    }

    fn sign_invoice(payee_node: &Node, raw_invoice: RawBolt11Invoice) -> Invoice {
        payee_node.do_sign_invoice(raw_invoice).unwrap().try_into().unwrap()
    }

    fn build_test_invoice(description: &str, payment_hash: &PaymentHash) -> RawBolt11Invoice {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time");
        build_test_invoice_with_time(description, payment_hash, now)
    }

    fn build_test_invoice_with_time(
        description: &str,
        payment_hash: &PaymentHash,
        now: Duration,
    ) -> RawBolt11Invoice {
        let amount = 100_000;
        build_test_invoice_with_time_and_amount(description, payment_hash, now, amount)
    }

    fn build_test_invoice_with_time_and_amount(
        description: &str,
        payment_hash: &PaymentHash,
        now: Duration,
        amount: u64,
    ) -> RawBolt11Invoice {
        InvoiceBuilder::new(Currency::Bitcoin)
            .duration_since_epoch(now)
            .amount_milli_satoshis(amount)
            .payment_hash(Sha256Hash::from_slice(&payment_hash.0).unwrap())
            .payment_secret(PaymentSecret([0; 32]))
            .description(description.to_string())
            .build_raw()
            .expect("build")
    }

    #[test]
    fn with_channel_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let channel_id = ChannelId::new(&hex_decode(TEST_CHANNEL_ID[0]).unwrap());
        node.new_channel_with_id(channel_id.clone(), &node).expect("new_channel");
        assert!(node
            .with_channel(&channel_id, |_channel| {
                panic!("should not be called");
                #[allow(unreachable_code)]
                Ok(())
            })
            .is_err());
        assert!(node.with_channel_base(&channel_id, |_channel| { Ok(()) }).is_ok());
    }

    #[test]
    fn too_many_channels_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        for _ in 0..node.policy().max_channels() {
            node.new_channel_with_random_id(&node).expect("new_channel");
        }
        assert!(node.new_channel_with_random_id(&node).is_err());
    }

    #[test]
    fn existing_channel_at_max_channels_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let peer_id = [2u8; 33];
        let cap = node.policy().max_channels() as u64;
        for dbid in 1..=cap {
            node.new_channel(dbid, &peer_id, &node).expect("new_channel");
        }
        // a new channel is correctly refused
        assert!(node.new_channel(cap + 1, &peer_id, &node).is_err());
        // but asking again for one we already hold must succeed
        node.new_channel(1, &peer_id, &node).expect("existing channel");
    }

    #[test]
    fn percentage_fee_exceeded_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let policy = make_default_simple_policy(Network::Testnet);
        let validator = SimpleValidatorFactory::new_with_policy(policy).make_validator(
            Network::Testnet,
            node.get_id(),
            None,
        );

        // We are paying an invoice of 10 msat and the outcome of this payment is 20 msat.
        // This mean that the route fee 10 msat of routing fee. So this violate the policy
        // regarding the max routing feee percentage.
        let result = validator.validate_payment_balance(0, 20, Some(10));

        // we are overpaying in percentage fee
        assert_eq!(
            result,
            Err(policy_error(
                "policy-htlc-fee-range",
                "validate_payment_balance: fee_percentage > max_feerate_percentage: 100% > 10%"
            )),
            "{:?}",
            result
        );
    }

    #[test]
    fn too_many_invoices_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);

        for i in 0..node.policy().max_invoices() {
            let mut hash = [1u8; 32];
            hash[0..8].copy_from_slice(&i.to_be_bytes());
            let invoice =
                make_test_invoice(&payee_node, &format!("invoice {}", i), PaymentHash(hash));
            assert_eq!(node.add_invoice(invoice).expect("add invoice"), true);
        }

        let invoice = make_test_invoice(&payee_node, "invoice", PaymentHash([2u8; 32]));
        node.add_invoice(invoice).expect_err("expected too many invoices");
    }

    #[test]
    fn prune_invoice_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let invoice = make_test_invoice(&node, "invoice", PaymentHash([0; 32]));
        node.add_invoice(invoice.clone()).unwrap();
        let mut state = node.get_state();
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        println!("now: {:?}", node.clock.now());
        println!("invoice time: {:?}", invoice.duration_since_epoch());
        state.prune_invoices(node.clock.now());
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        state.prune_invoices(node.clock.now() + Duration::from_secs(3600 * 23));
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        state.prune_invoices(node.clock.now() + Duration::from_secs(3600 * 25));
        assert_eq!(state.invoices.len(), 0);
        assert_eq!(state.payments.len(), 0);
    }

    #[test]
    fn prune_invoice_incomplete_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let invoice = make_test_invoice(&node, "invoice", PaymentHash([0; 32]));
        node.add_invoice(invoice.clone()).unwrap();
        let mut state = node.get_state();
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        let chan_id = ChannelId::new(&[0; 32]);
        state.payments.get_mut(&PaymentHash([0; 32])).unwrap().outgoing.insert(chan_id, 100);
        state.prune_invoices(node.clock.now());
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        state.prune_invoices(node.clock.now() + Duration::from_secs(3600 * 25));
        assert_eq!(state.invoices.len(), 1);
        assert_eq!(state.payments.len(), 1);
        state.payments.get_mut(&PaymentHash([0; 32])).unwrap().preimage =
            Some(PaymentPreimage([0; 32]));
        state.prune_invoices(node.clock.now() + Duration::from_secs(3600 * 25));
        assert_eq!(state.invoices.len(), 0);
        assert_eq!(state.payments.len(), 0);
    }

    #[test]
    fn prune_issued_invoice_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let raw_invoice = build_test_invoice("invoice", &PaymentHash([0; 32]));
        node.sign_bolt11_invoice(raw_invoice).unwrap();
        let mut state = node.get_state();
        assert_eq!(state.issued_invoices.len(), 1);
        state.prune_issued_invoices(node.clock.now());
        assert_eq!(state.issued_invoices.len(), 1);
        state.prune_issued_invoices(node.clock.now() + Duration::from_secs(3600 * 23));
        assert_eq!(state.issued_invoices.len(), 1);
        state.prune_issued_invoices(node.clock.now() + Duration::from_secs(3600 * 25));
        assert_eq!(state.issued_invoices.len(), 0);
    }

    #[test]
    fn drop_zero_amount_issued_invoice_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let raw_invoice = build_test_invoice_with_time_and_amount(
            "invoice",
            &PaymentHash([0; 32]),
            SystemTime::now().duration_since(UNIX_EPOCH).expect("time"),
            0,
        );
        node.sign_bolt11_invoice(raw_invoice).unwrap();
        let state = node.get_state();
        assert_eq!(state.issued_invoices.len(), 0);
    }

    #[test]
    fn add_expired_invoice_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);

        let future =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("time") + Duration::from_secs(3600);
        let invoice = sign_invoice(
            &*node,
            build_test_invoice_with_time("invoice", &PaymentHash([0; 32]), future),
        );
        assert!(node
            .add_invoice(invoice)
            .unwrap_err()
            .message()
            .starts_with("policy failure: validate_invoice: invoice is not yet valid"));

        let past =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("time") - Duration::from_secs(7200);
        let invoice = sign_invoice(
            &*node,
            build_test_invoice_with_time("invoice", &PaymentHash([0; 32]), past),
        );
        assert!(node
            .add_invoice(invoice)
            .unwrap_err()
            .message()
            .starts_with("policy failure: validate_invoice: invoice is expired"));
    }

    #[test]
    fn too_many_issued_invoices_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);

        for i in 0..node.policy().max_invoices() {
            let mut hash = [1u8; 32];
            hash[0..8].copy_from_slice(&i.to_be_bytes());
            let raw_invoice = build_test_invoice("invoice", &PaymentHash(hash));
            node.sign_bolt11_invoice(raw_invoice).unwrap();
        }

        let raw_invoice = build_test_invoice("invoice", &PaymentHash([2u8; 32]));
        node.sign_bolt11_invoice(raw_invoice).expect_err("expected too many issued invoics");
    }

    #[test]
    fn sign_bolt12_invoice_rejects_future_timestamp_test() {
        let now = Duration::from_secs(10_000);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        let node = init_node_with_policy_and_clock(
            TEST_NODE_CONFIG,
            TEST_SEED[0],
            make_default_simple_policy(Network::Testnet),
            clock,
        );
        let invoice = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([21; 32]),
            Some(2_000),
            None,
            None,
            Quantity::One,
            now + Duration::from_secs(61),
            None,
            Some(Network::Testnet),
        );

        assert!(node
            .sign_bolt12_invoice(&invoice)
            .unwrap_err()
            .message()
            .contains("not yet valid"));
    }

    #[test]
    fn sign_bolt12_invoice_rejects_expired_test() {
        let now = Duration::from_secs(10_000);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        let node = init_node_with_policy_and_clock(
            TEST_NODE_CONFIG,
            TEST_SEED[0],
            make_default_simple_policy(Network::Testnet),
            clock,
        );
        let invoice = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([22; 32]),
            Some(2_000),
            None,
            None,
            Quantity::One,
            now - Duration::from_secs(7_201),
            None,
            Some(Network::Testnet),
        );

        assert!(node.sign_bolt12_invoice(&invoice).unwrap_err().message().contains("expired"));
    }

    #[test]
    fn sign_bolt12_invoice_tracks_issued_invoices_test() {
        let now = Duration::from_secs(10_000);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.max_invoices = 1;
        let node = init_node_with_policy_and_clock(TEST_NODE_CONFIG, TEST_SEED[0], policy, clock);

        let invoice1 = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([28; 32]),
            Some(2_000),
            None,
            None,
            Quantity::One,
            now,
            None,
            Some(Network::Testnet),
        );
        node.sign_bolt12_invoice(&invoice1).unwrap();
        assert!(node.sign_bolt12_invoice(&invoice1).is_err());
        assert_eq!(node.get_state().issued_invoices.len(), 1);

        let invoice2 = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([29; 32]),
            Some(2_000),
            None,
            None,
            Quantity::One,
            now,
            None,
            Some(Network::Testnet),
        );
        assert!(node.sign_bolt12_invoice(&invoice2).is_err());
    }

    #[test]
    fn sign_bolt12_invoice_drops_zero_amount_issued_invoice_test() {
        let now = Duration::from_secs(10_000);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.max_invoices = 1;
        let node = init_node_with_policy_and_clock(TEST_NODE_CONFIG, TEST_SEED[0], policy, clock);

        // LDK 0.2 drops a zero offer amount to `None`, so the invoice request would otherwise
        // fail to build with `MissingAmount`. Supply the zero amount on the request instead to
        // construct the zero-amount invoice this test needs.
        let zero_amount_invoice = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([30; 32]),
            Some(0),
            Some(0),
            None,
            Quantity::One,
            now,
            None,
            Some(Network::Testnet),
        );
        node.sign_bolt12_invoice(&zero_amount_invoice).unwrap();
        assert_eq!(node.get_state().issued_invoices.len(), 0);

        let invoice = make_test_unsigned_bolt12_invoice_with_params(
            node.get_bolt12_pubkey(),
            PaymentHash([31; 32]),
            Some(2_000),
            None,
            None,
            Quantity::One,
            now,
            None,
            Some(Network::Testnet),
        );
        node.sign_bolt12_invoice(&invoice).unwrap();
        assert_eq!(node.get_state().issued_invoices.len(), 1);
    }

    #[test]
    fn fulfill_test() {
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        // TODO check currency matches
        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let invoice = make_test_invoice(&payee_node, "invoice", hash);

        assert_eq!(node.add_invoice(invoice).expect("add invoice"), true);

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);
        node.set_validator_factory(Arc::new(factory));

        {
            let mut state = node.get_state();
            assert_status_ok!(state.validate_and_apply_payments(
                &channel_id,
                &Map::new(),
                &vec![(hash, 110)].into_iter().collect(),
                &Default::default(),
                invoice_validator.clone()
            ));
        }
        node.with_channel(&channel_id, |chan| {
            chan.htlcs_fulfilled(vec![preimage])?;
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn fulfill_bolt12_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        // TODO check currency matches
        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let invoice = make_test_bolt12_invoice("This is the invoice description", hash);

        assert_eq!(invoice.description(), Some("This is the invoice description".to_string()));

        assert_eq!(node.add_invoice(invoice).expect("add invoice"), true);

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);
        node.set_validator_factory(Arc::new(factory));

        {
            let mut state = node.get_state();
            assert_status_ok!(state.validate_and_apply_payments(
                &channel_id,
                &Map::new(),
                &vec![(hash, 110)].into_iter().collect(),
                &Default::default(),
                invoice_validator.clone()
            ));
        }
        node.with_channel(&channel_id, |chan| {
            chan.htlcs_fulfilled(vec![preimage])?;
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn overpay_test() {
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let invoice = make_test_invoice(&payee_node, "invoice", hash);

        assert_eq!(node.add_invoice(invoice).expect("add invoice"), true);

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let max_fee = policy.max_routing_fee_msat / 1000;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);
        node.set_validator_factory(Arc::new(factory));

        {
            let mut state = node.get_state();
            assert_eq!(
                state.validate_and_apply_payments(
                    &channel_id,
                    &Map::new(),
                    &vec![(hash, 100 + max_fee + 1)].into_iter().collect(),
                    &Default::default(),
                    invoice_validator.clone()
                ),
                Err(policy_error("policy-commitment-htlc-routing-balance", "validate_payments: unbalanced payments on channel 0100000000000000000000000000000000000000000000000000000000000000: [\"66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925\"]"))
            );
        }
    }

    #[test]
    fn htlc_fail_test() {
        let payee_node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        // another channel ID
        let channel_id2 = ChannelId::new(&[1; 32]);

        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let invoice = make_test_invoice(&payee_node, "invoice", hash);

        assert_eq!(node.add_invoice(invoice).expect("add invoice"), true);

        let policy = make_default_simple_policy(Network::Testnet);
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);
        node.set_validator_factory(Arc::new(factory));

        let empty = Map::new();
        {
            let mut state = node.get_state();
            state
                .validate_and_apply_payments(
                    &channel_id,
                    &empty,
                    &vec![(hash, 90)].into_iter().collect(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .unwrap();
            // payment summarizer now generates a zero for failed HTLCs
            state
                .validate_and_apply_payments(
                    &channel_id,
                    &empty,
                    &vec![(hash, 0)].into_iter().collect(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .unwrap();
            state
                .validate_and_apply_payments(
                    &channel_id2,
                    &empty,
                    &vec![(hash, 90)].into_iter().collect(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .unwrap();
        }
    }

    // policy-routing-deltas-only-htlc
    #[test]
    fn shortfall_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);
        node.set_validator_factory(Arc::new(factory));

        {
            let mut state = node.get_state();
            assert_eq!(
                state.validate_and_apply_payments(
                    &channel_id,
                    &Map::new(),
                    &Map::new(),
                    &BalanceDelta(0, 0),
                    invoice_validator.clone()
                ),
                Ok(())
            );
            assert_eq!(
                state.validate_and_apply_payments(
                    &channel_id,
                    &Map::new(),
                    &Map::new(),
                    &BalanceDelta(1, 0),
                    invoice_validator.clone()
                ),
                Err(policy_error("policy-routing-balanced", "shortfall 0 + 0 - 1"))
            );
        }
    }

    #[test]
    fn sign_invoice_no_amount_test() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
        let raw_invoice = InvoiceBuilder::new(Currency::Bitcoin)
            .duration_since_epoch(Duration::from_secs(123456789))
            .payment_hash(Sha256Hash::from_slice(&hash.0).unwrap())
            .payment_secret(PaymentSecret([0; 32]))
            .description("".to_string())
            .build_raw()
            .expect("build");

        // This records the issued invoice
        node.sign_bolt11_invoice(raw_invoice).unwrap();
    }

    #[test]
    fn incoming_payment_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        // TODO check currency matches
        let preimage = PaymentPreimage([0; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let raw_invoice = build_test_invoice("invoice", &hash);
        // This records the issued invoice
        node.sign_bolt11_invoice(raw_invoice).unwrap();

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);

        {
            let mut state = node.get_state();
            assert!(!state.issued_invoices.get(&hash).unwrap().is_fulfilled);
            // Underpaid
            state
                .validate_and_apply_payments(
                    &channel_id,
                    &vec![(hash, 99)].into_iter().collect(),
                    &Map::new(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .expect("ok");
            assert!(!state.payments.get(&hash).unwrap().is_fulfilled());
            assert!(!state.issued_invoices.get(&hash).unwrap().is_fulfilled);
            // Paid
            state
                .validate_and_apply_payments(
                    &channel_id,
                    &vec![(hash, 100)].into_iter().collect(),
                    &Map::new(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .expect("ok");
            assert!(state.payments.get(&hash).unwrap().is_fulfilled());
            assert!(state.issued_invoices.get(&hash).unwrap().is_fulfilled);
            // Already paid
            state
                .validate_and_apply_payments(
                    &channel_id,
                    &vec![(hash, 100)].into_iter().collect(),
                    &Map::new(),
                    &Default::default(),
                    invoice_validator.clone(),
                )
                .expect("ok");
            assert!(state.payments.get(&hash).unwrap().is_fulfilled());
            assert!(state.issued_invoices.get(&hash).unwrap().is_fulfilled);
        }
    }

    #[test]
    fn issued_invoice_fulfilled_on_preimage_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let preimage = PaymentPreimage([1; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        let raw_invoice = build_test_invoice("invoice", &hash);
        node.sign_bolt11_invoice(raw_invoice).unwrap();

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let invoice_validator = factory.make_validator(Network::Testnet, node.get_id(), None);

        {
            let mut state = node.get_state();
            assert!(!state.issued_invoices.get(&hash).unwrap().is_fulfilled);
            state.htlc_fulfilled(&channel_id, preimage, invoice_validator.clone()).unwrap();
            assert!(state.issued_invoices.get(&hash).unwrap().is_fulfilled);
        }
    }

    #[test]
    fn routed_preimage_shortfall_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let preimage = PaymentPreimage([2; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());

        // also an issued invoice, which must stay unfulfilled when the check fails
        node.sign_bolt11_invoice(build_test_invoice("invoice", &hash)).unwrap();

        // demoting the tag to a warning must not skip the check
        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        policy.filter =
            PolicyFilter { rules: vec![FilterRule::new_warn("policy-routing-balanced")] };
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let validator = factory.make_validator(Network::Testnet, node.get_id(), None);

        let mut state = node.get_state();
        let mut payment = RoutedPayment::new();
        payment.apply(&channel_id, 0, 100, None, None);
        state.payments.insert(hash, payment);

        // excess_amount can't cover the outgoing amount
        state.excess_amount = 99;
        assert_eq!(
            state.htlc_fulfilled(&channel_id, preimage, validator.clone()),
            Err(policy_error("policy-routing-balanced", "shortfall 99 + 0 - 100"))
        );
        assert_eq!(state.excess_amount, 99);
        assert!(!state.payments.get(&hash).unwrap().is_fulfilled());
        assert!(!state.issued_invoices.get(&hash).unwrap().is_fulfilled);

        // excess_amount covers the outgoing amount
        state.excess_amount = 150;
        assert_eq!(state.htlc_fulfilled(&channel_id, preimage, validator.clone()), Ok(true));
        assert_eq!(state.excess_amount, 50);
        assert!(state.payments.get(&hash).unwrap().is_fulfilled());
        assert!(state.issued_invoices.get(&hash).unwrap().is_fulfilled);
    }

    #[test]
    fn routed_preimage_batch_rollback_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let preimage1 = PaymentPreimage([3; 32]);
        let hash1 = PaymentHash(Sha256Hash::hash(&preimage1.0).to_byte_array());
        let preimage2 = PaymentPreimage([4; 32]);
        let hash2 = PaymentHash(Sha256Hash::hash(&preimage2.0).to_byte_array());

        node.sign_bolt11_invoice(build_test_invoice("invoice", &hash1)).unwrap();

        let mut policy = make_default_simple_policy(Network::Testnet);
        policy.enforce_balance = true;
        let factory = SimpleValidatorFactory::new_with_policy(policy);
        let validator = factory.make_validator(Network::Testnet, node.get_id(), None);

        let mut state = node.get_state();
        let mut payment1 = RoutedPayment::new();
        payment1.apply(&channel_id, 0, 100, None, None);
        state.payments.insert(hash1, payment1);
        let mut payment2 = RoutedPayment::new();
        payment2.apply(&channel_id, 0, 100, None, None);
        state.payments.insert(hash2, payment2);

        // the first preimage is covered, the second is not
        state.excess_amount = 150;
        assert_eq!(
            state.htlcs_fulfilled(&channel_id, vec![preimage1, preimage2], validator.clone()),
            Err(policy_error("policy-routing-balanced", "shortfall 50 + 0 - 100"))
        );

        // the first preimage was rolled back too
        assert_eq!(state.excess_amount, 150);
        assert!(!state.payments.get(&hash1).unwrap().is_fulfilled());
        assert!(!state.issued_invoices.get(&hash1).unwrap().is_fulfilled);
        assert!(!state.payments.get(&hash2).unwrap().is_fulfilled());

        // a retry with enough excess applies the whole batch
        state.excess_amount = 200;
        assert_eq!(
            state.htlcs_fulfilled(&channel_id, vec![preimage1, preimage2], validator.clone()),
            Ok(true)
        );
        assert_eq!(state.excess_amount, 0);
        assert!(state.payments.get(&hash1).unwrap().is_fulfilled());
        assert!(state.issued_invoices.get(&hash1).unwrap().is_fulfilled);
        assert!(state.payments.get(&hash2).unwrap().is_fulfilled());
    }

    #[test]
    fn get_per_commitment_point_and_secret_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let commit_num = 23;

        let (point, secret) = node
            .with_channel(&channel_id, |chan| {
                // The channel next_holder_commit_num must be 2 past the
                // requested commit_num for get_per_commitment_secret.
                chan.enforcement_state.set_next_holder_commit_num_for_testing(commit_num + 2);
                let point = chan.get_per_commitment_point(commit_num)?;
                let secret = chan.get_per_commitment_secret(commit_num)?;

                assert_eq!(chan.get_per_commitment_secret_or_none(commit_num), Some(secret));
                assert_eq!(chan.get_per_commitment_secret_or_none(commit_num + 1), None);

                Ok((point, secret))
            })
            .expect("point");

        let derived_point = PublicKey::from_secret_key(&Secp256k1::new(), &secret);

        assert_eq!(point, derived_point);
    }

    #[test]
    fn get_check_future_secret_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let n: u64 = 10;

        let suggested = SecretKey::from_slice(
            hex_decode("2f87fef68f2bafdb3c6425921894af44da9a984075c70c7ba31ccd551b3585db")
                .unwrap()
                .as_slice(),
        )
        .unwrap();

        let correct = node
            .with_channel_base(&channel_id, |base| base.check_future_secret(n, &suggested))
            .unwrap();
        assert_eq!(correct, true);

        let notcorrect = node
            .with_channel_base(&channel_id, |base| base.check_future_secret(n + 1, &suggested))
            .unwrap();
        assert_eq!(notcorrect, false);
    }

    #[test]
    fn sign_channel_announcement_with_funding_key_test() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let ann = hex_decode("0123456789abcdef").unwrap();
        let bsig = node
            .with_channel(&channel_id, |chan| {
                Ok(chan.sign_channel_announcement_with_funding_key(&ann))
            })
            .unwrap();

        let ca_hash = Sha256dHash::hash(&ann);
        let encmsg = Message::from_digest(ca_hash.to_byte_array());
        let secp_ctx = Secp256k1::new();
        node.with_channel(&channel_id, |chan| {
            let funding_pubkey =
                PublicKey::from_secret_key(&secp_ctx, &chan.keys.funding_key(None));
            Ok(secp_ctx.verify_ecdsa(&encmsg, &bsig, &funding_pubkey).expect("verify bsig"))
        })
        .unwrap();
    }

    #[test]
    fn sign_node_announcement_test() -> Result<(), ()> {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let ann = hex_decode("000302aaa25e445fef0265b6ab5ec860cd257865d61ef0bbf5b3339c36cbda8b26b74e7f1dca490b65180265b64c4f554450484f544f2d2e302d3139392d67613237336639642d6d6f646465640000").unwrap();
        let sigvec = node.sign_node_announcement(&ann).unwrap().serialize_der().to_vec();
        assert_eq!(sigvec, hex_decode("30450221008ef1109b95f127a7deec63b190b72180f0c2692984eaf501c44b6bfc5c4e915502207a6fa2f250c5327694967be95ff42a94a9c3d00b7fa0fbf7daa854ceb872e439").unwrap());
        Ok(())
    }

    #[test]
    fn sign_channel_update_test() -> Result<(), ()> {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let cu = hex_decode("06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f00006700000100015e42ddc6010000060000000000000000000000010000000a000000003b023380").unwrap();
        let sigvec = node.sign_channel_update(&cu).unwrap().serialize_der().to_vec();
        assert_eq!(sigvec, hex_decode("3045022100be9840696c868b161aaa997f9fa91a899e921ea06c8083b2e1ea32b8b511948d0220352eec7a74554f97c2aed26950b8538ca7d7d7568b42fd8c6f195bd749763fa5").unwrap());
        Ok(())
    }

    #[test]
    fn sign_invoice_test() -> Result<(), ()> {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let human_readable_part = String::from("lnbcrt1230n");
        let data_part = hex_decode("010f0418090a010101141917110f01040e050f06100003021e1b0e13161c150301011415060204130c0018190d07070a18070a1c1101111e111f130306000d00120c11121706181b120d051807081a0b0f0d18060004120e140018000105100114000b130b01110c001a05041a181716020007130c091d11170d10100d0b1a1b00030e05190208171e16080d00121a00110719021005000405001000").unwrap().check_base32().unwrap();
        let raw_invoice = RawBolt11Invoice::from_raw(&human_readable_part, &data_part).unwrap();
        let (rid, rsig) = node.sign_bolt11_invoice(raw_invoice).unwrap().serialize_compact();
        assert_eq!(rsig.to_vec(), hex_decode("739ffb91aa7c0b3d3c92de1600f7a9afccedc5597977095228232ee4458685531516451b84deb35efad27a311ea99175d10c6cdb458cd27ce2ed104eb6cf8064").unwrap());
        assert_eq!(rid.to_i32(), 0);
        Ok(())
    }

    #[test]
    fn sign_invoice_with_overhang_test() -> Result<(), ()> {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let human_readable_part = String::from("lnbcrt2m");
        let data_part = hex_decode("010f0a001d051e0101140c0c000006140009160c09051a0d1a190708020d17141106171f0f07131616111f1910070b0d0e150c0c0c0d010d1a01181c15100d010009181a06101a0a0309181b040a111a0a06111705100c0b18091909030e151b14060004120e14001800010510011419080f1307000a0a0517021c171410101a1e101605050a08180d0d110e13150409051d02091d181502020f050e1a1f161a09130005000405001000").unwrap().check_base32().unwrap();
        // The data_part is 170 bytes.
        // overhang = (data_part.len() * 5) % 8 = 2
        // looking for a verified invoice where overhang is in 1..3
        let raw_invoice = RawBolt11Invoice::from_raw(&human_readable_part, &data_part).unwrap();
        let (rid, rsig) = node.sign_bolt11_invoice(raw_invoice).unwrap().serialize_compact();
        assert_eq!(rsig.to_vec(), hex_decode("f278cdba3fd4a37abf982cee5a66f52e142090631ef57763226f1232eead78b43da7962fcfe29ffae9bd918c588df71d6d7b92a4787de72801594b22f0e7e62a").unwrap());
        assert_eq!(rid.to_i32(), 0);
        Ok(())
    }

    #[test]
    fn ecdh_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let pointvec =
            hex_decode("0330febba06ba074378dec994669cf5ebf6b15e24a04ec190fb93a9482e841a0ca")
                .unwrap();
        let other_key = PublicKey::from_slice(pointvec.as_slice()).unwrap();

        let ssvec = node.ecdh(&other_key);
        assert_eq!(
            ssvec,
            hex_decode("48db1582f4b42a0068b5727fd37090a65fbf1f9bd842f4393afc2e794719ae47").unwrap()
        );
    }

    #[test]
    fn spend_anchor_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let node1 = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let (channel_id, _) = node.new_channel_with_random_id(&node).unwrap();
        let (channel_id1, _) = node1.new_channel_with_random_id(&node1).unwrap();
        let points =
            node.get_channel(&channel_id).unwrap().lock().unwrap().get_channel_basepoints();
        let points1 =
            node1.get_channel(&channel_id1).unwrap().lock().unwrap().get_channel_basepoints();
        let holder_shutdown_key_path = DerivationPath::master();

        // note that these channels are clones of the ones in the node, so the ones in the nodes
        // will not be updated in this test
        let mut channel = node
            .setup_channel(
                channel_id.clone(),
                None,
                make_test_channel_setup_with_points(true, points1),
                &holder_shutdown_key_path,
            )
            .expect("setup_channel");
        let mut channel1 = node1
            .setup_channel(
                channel_id1.clone(),
                None,
                make_test_channel_setup_with_points(false, points),
                &holder_shutdown_key_path,
            )
            .expect("setup_channel 1");
        let commit_num = 0;
        next_state(&mut channel, &mut channel1, commit_num, 2_999_000, 0, vec![], vec![]);

        let txs = channel.sign_holder_commitment_tx_for_recovery(&[], None).unwrap();
        let holder_tx = txs.0;
        // find anchor output by value
        let idx =
            holder_tx.output.iter().position(|o| o.value == ANCHOR_SAT).expect("anchor output");
        // spend the anchor
        let mut spend_tx = Transaction {
            version: Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: holder_tx.compute_txid(), vout: idx as u32 },
                sequence: Sequence::MAX,
                witness: Witness::new(),
                script_sig: ScriptBuf::new(),
            }],
            output: vec![TxOut { value: ANCHOR_SAT, script_pubkey: ScriptBuf::new() }],
        };
        // sign the spend
        let sig = channel.sign_holder_anchor_input(&spend_tx, idx).unwrap();
        let anchor_redeemscript = channel.get_keyed_anchor_redeemscript();
        let witness = vec![signature_to_bitcoin_vec(sig), anchor_redeemscript.to_bytes()];
        spend_tx.input[0].witness = Witness::from_slice(&witness);
        // verify the transaction
        spend_tx
            .verify(|point| Some(holder_tx.output[point.vout as usize].clone()))
            .expect("verify");
    }

    #[test]
    fn get_unilateral_close_key_anchors_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (channel_id, chan) = node.new_channel_with_random_id(&node).unwrap();

        let mut setup = make_test_channel_setup();
        setup.commitment_type = CommitmentType::AnchorsZeroFeeHtlc;

        node.setup_channel(channel_id.clone(), None, setup, &DerivationPath::master())
            .expect("ready channel");

        let uck = node
            .with_channel(&channel_id, |chan| chan.get_unilateral_close_key(&None, &None))
            .unwrap();
        let keys = &chan.as_ref().unwrap().unwrap_stub().keys;
        let secp_ctx = Secp256k1::new();
        let pubkey = keys.pubkeys(&secp_ctx).payment_point;
        let redeem_script = chan_utils::get_to_countersigner_keyed_anchor_redeemscript(&pubkey);

        assert_eq!(
            uck,
            (
                SecretKey::from_slice(
                    &hex_decode("e6eb522940c9d1dcffc82f4eaff5b81ad318bdaa952061fa73fd6f717f73e160")
                        .unwrap()[..]
                )
                .unwrap(),
                vec![redeem_script.to_bytes()]
            )
        );
    }

    #[test]
    fn get_unilateral_close_key_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[0]);
        let (channel_id, chan) = node.new_channel_with_random_id(&node).unwrap();

        node.setup_channel(
            channel_id.clone(),
            None,
            make_test_channel_setup(),
            &DerivationPath::master(),
        )
        .expect("ready channel");

        let uck = node
            .with_channel(&channel_id, |chan| chan.get_unilateral_close_key(&None, &None))
            .unwrap();
        let keys = &chan.as_ref().unwrap().unwrap_stub().keys;
        let secp_ctx = Secp256k1::new();
        let key = keys.pubkeys(&secp_ctx).payment_point;

        assert_eq!(
            uck,
            (
                SecretKey::from_slice(
                    &hex_decode("e6eb522940c9d1dcffc82f4eaff5b81ad318bdaa952061fa73fd6f717f73e160")
                        .unwrap()[..]
                )
                .unwrap(),
                vec![key.serialize().to_vec()]
            )
        );

        let secp_ctx = Secp256k1::new();
        let revocation_secret = SecretKey::from_slice(
            hex_decode("0101010101010101010101010101010101010101010101010101010101010101")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let revocation_point = PublicKey::from_secret_key(&secp_ctx, &revocation_secret);
        let revocation_point = RevocationKey(revocation_point);
        let commitment_secret = SecretKey::from_slice(
            hex_decode("0101010101010101010101010101010101010101010101010101010101010102")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let commitment_point = PublicKey::from_secret_key(&secp_ctx, &commitment_secret);
        let uck = node
            .with_channel(&channel_id, |chan| {
                chan.get_unilateral_close_key(&Some(commitment_point), &Some(revocation_point))
            })
            .unwrap();

        let seckey =
            derive_private_key(&secp_ctx, &commitment_point, &keys.delayed_payment_base_key);
        let pubkey = PublicKey::from_secret_key(&secp_ctx, &seckey);

        let redeem_script = chan_utils::get_revokeable_redeemscript(
            &revocation_point,
            7,
            &DelayedPaymentKey(pubkey),
        );

        assert_eq!(
            uck,
            (
                SecretKey::from_slice(
                    &hex_decode("fd5f03ea7b42be9a045097dfa1ef007a430f576302c76e6e6265812f1d1ce18f")
                        .unwrap()[..]
                )
                .unwrap(),
                vec![vec![], redeem_script.to_bytes()]
            )
        );
    }

    #[test]
    fn get_account_ext_pub_key_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let xpub = node.get_account_extended_pubkey();
        assert_eq!(format!("{}", xpub), "tpubDAu312RD7nE6R9qyB4xJk9QAMyi3ppq3UJ4MMUGpB9frr6eNDd8FJVPw27zTVvWAfYFVUtJamgfh5ZLwT23EcymYgLx7MHsU8zZxc9L3GKk");
    }

    #[test]
    fn check_wallet_pubkey_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        assert_eq!(
            node.check_wallet_pubkey(
                &to_derivation_path(&[1u32]),
                bitcoin::PublicKey::from_slice(
                    hex_decode(
                        "0330febba06ba074378dec994669cf5ebf6b15e24a04ec190fb93a9482e841a0ca"
                    )
                    .unwrap()
                    .as_slice()
                )
                .unwrap()
            )
            .unwrap(),
            false,
        );
        assert_eq!(
            node.check_wallet_pubkey(
                &to_derivation_path(&[1u32]),
                bitcoin::PublicKey::from_slice(
                    hex_decode(
                        "0207ec2b35534712d86ae030dd9bfaec08e2ddea1ec1cecffb9725ed7acb12ab66"
                    )
                    .unwrap()
                    .as_slice()
                )
                .unwrap()
            )
            .unwrap(),
            true,
        );
    }

    #[test]
    fn sign_bolt12_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        node.sign_bolt12("name".as_bytes(), "field".as_bytes(), &[0; 32], None).unwrap();
    }

    #[test]
    fn sign_message_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let message = String::from("Testing 1 2 3").into_bytes();
        let mut rsigvec = node.sign_message(&message).unwrap();
        let rid = rsigvec.pop().unwrap() as i32;
        let rsig =
            RecoverableSignature::from_compact(&rsigvec[..], RecoveryId::from_i32(rid).unwrap())
                .unwrap();
        let secp_ctx = secp256k1::Secp256k1::new();
        let mut buffer = String::from("Lightning Signed Message:").into_bytes();
        buffer.extend(message);
        let hash = Sha256dHash::hash(&buffer);
        let encmsg = Message::from_digest(hash.to_byte_array());
        let sig = Signature::from_compact(&rsig.to_standard().serialize_compact()).unwrap();
        let pubkey = secp_ctx.recover_ecdsa(&encmsg, &rsig).unwrap();
        assert!(secp_ctx.verify_ecdsa(&encmsg, &sig, &pubkey).is_ok());
        assert_eq!(pubkey.serialize().to_vec(), node.get_id().serialize().to_vec());
    }

    #[test]
    fn peer_storage_key_bytes_test() {
        use lightning::sign::NodeSigner;
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let bytes = node.get_peer_storage_key_bytes();
        // The signer is the source of truth; this is shipped to the client in HsmdInit2Reply.
        assert_eq!(bytes, node.keys_manager.get_peer_storage_key().inner);
        // A real derived key is not a constant.
        assert_ne!(bytes, [0u8; 32]);
        assert_ne!(bytes, [1u8; 32]);
    }

    #[test]
    fn inbound_payment_key_bytes_test() {
        use lightning::ln::inbound_payment::ExpandedKey;
        use lightning::sign::NodeSigner;
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let bytes = node.get_inbound_payment_key_bytes();
        // The signer is the source of truth; this seed ships to the client in HsmdInit2Reply,
        // where `ExpandedKey::new(bytes)` must reconstruct the signer's own expanded key.
        assert_eq!(ExpandedKey::new(bytes), node.keys_manager.get_expanded_key());
        // A real derived key is not a constant.
        assert_ne!(bytes, [0u8; 32]);
        assert_ne!(bytes, [1u8; 32]);
    }

    // TODO move this elsewhere
    #[test]
    fn transaction_verify_test() {
        // a random recent segwit transaction from blockchain using both old and segwit inputs
        let spending: Transaction = deserialize(hex_decode("020000000001031cfbc8f54fbfa4a33a30068841371f80dbfe166211242213188428f437445c91000000006a47304402206fbcec8d2d2e740d824d3d36cc345b37d9f65d665a99f5bd5c9e8d42270a03a8022013959632492332200c2908459547bf8dbf97c65ab1a28dec377d6f1d41d3d63e012103d7279dfb90ce17fe139ba60a7c41ddf605b25e1c07a4ddcb9dfef4e7d6710f48feffffff476222484f5e35b3f0e43f65fc76e21d8be7818dd6a989c160b1e5039b7835fc00000000171600140914414d3c94af70ac7e25407b0689e0baa10c77feffffffa83d954a62568bbc99cc644c62eb7383d7c2a2563041a0aeb891a6a4055895570000000017160014795d04cc2d4f31480d9a3710993fbd80d04301dffeffffff06fef72f000000000017a91476fd7035cd26f1a32a5ab979e056713aac25796887a5000f00000000001976a914b8332d502a529571c6af4be66399cd33379071c588ac3fda0500000000001976a914fc1d692f8de10ae33295f090bea5fe49527d975c88ac522e1b00000000001976a914808406b54d1044c429ac54c0e189b0d8061667e088ac6eb68501000000001976a914dfab6085f3a8fb3e6710206a5a959313c5618f4d88acbba20000000000001976a914eb3026552d7e3f3073457d0bee5d4757de48160d88ac0002483045022100bee24b63212939d33d513e767bc79300051f7a0d433c3fcf1e0e3bf03b9eb1d70220588dc45a9ce3a939103b4459ce47500b64e23ab118dfc03c9caa7d6bfc32b9c601210354fd80328da0f9ae6eef2b3a81f74f9a6f66761fadf96f1d1d22b1fd6845876402483045022100e29c7e3a5efc10da6269e5fc20b6a1cb8beb92130cc52c67e46ef40aaa5cac5f0220644dd1b049727d991aece98a105563416e10a5ac4221abac7d16931842d5c322012103960b87412d6e169f30e12106bdf70122aabb9eb61f455518322a18b920a4dfa887d30700")
            .unwrap().as_slice()).unwrap();
        let spent1: Transaction = deserialize(hex_decode("020000000001040aacd2c49f5f3c0968cfa8caf9d5761436d95385252e3abb4de8f5dcf8a582f20000000017160014bcadb2baea98af0d9a902e53a7e9adff43b191e9feffffff96cd3c93cac3db114aafe753122bd7d1afa5aa4155ae04b3256344ecca69d72001000000171600141d9984579ceb5c67ebfbfb47124f056662fe7adbfeffffffc878dd74d3a44072eae6178bb94b9253177db1a5aaa6d068eb0e4db7631762e20000000017160014df2a48cdc53dae1aba7aa71cb1f9de089d75aac3feffffffe49f99275bc8363f5f593f4eec371c51f62c34ff11cc6d8d778787d340d6896c0100000017160014229b3b297a0587e03375ab4174ef56eeb0968735feffffff03360d0f00000000001976a9149f44b06f6ee92ddbc4686f71afe528c09727a5c788ac24281b00000000001976a9140277b4f68ff20307a2a9f9b4487a38b501eb955888ac227c0000000000001976a9148020cd422f55eef8747a9d418f5441030f7c9c7788ac0247304402204aa3bd9682f9a8e101505f6358aacd1749ecf53a62b8370b97d59243b3d6984f02200384ad449870b0e6e89c92505880411285ecd41cf11e7439b973f13bad97e53901210205b392ffcb83124b1c7ce6dd594688198ef600d34500a7f3552d67947bbe392802473044022033dfd8d190a4ae36b9f60999b217c775b96eb10dee3a1ff50fb6a75325719106022005872e4e36d194e49ced2ebcf8bb9d843d842e7b7e0eb042f4028396088d292f012103c9d7cbf369410b090480de2aa15c6c73d91b9ffa7d88b90724614b70be41e98e0247304402207d952de9e59e4684efed069797e3e2d993e9f98ec8a9ccd599de43005fe3f713022076d190cc93d9513fc061b1ba565afac574e02027c9efbfa1d7b71ab8dbb21e0501210313ad44bc030cc6cb111798c2bf3d2139418d751c1e79ec4e837ce360cc03b97a024730440220029e75edb5e9413eb98d684d62a077b17fa5b7cc19349c1e8cc6c4733b7b7452022048d4b9cae594f03741029ff841e35996ef233701c1ea9aa55c301362ea2e2f68012103590657108a72feb8dc1dec022cf6a230bb23dc7aaa52f4032384853b9f8388baf9d20700")
            .unwrap().as_slice()).unwrap();
        let spent2: Transaction = deserialize(hex_decode("0200000000010166c3d39490dc827a2594c7b17b7d37445e1f4b372179649cd2ce4475e3641bbb0100000017160014e69aa750e9bff1aca1e32e57328b641b611fc817fdffffff01e87c5d010000000017a914f3890da1b99e44cd3d52f7bcea6a1351658ea7be87024830450221009eb97597953dc288de30060ba02d4e91b2bde1af2ecf679c7f5ab5989549aa8002202a98f8c3bd1a5a31c0d72950dd6e2e3870c6c5819a6c3db740e91ebbbc5ef4800121023f3d3b8e74b807e32217dea2c75c8d0bd46b8665b3a2d9b3cb310959de52a09bc9d20700")
            .unwrap().as_slice()).unwrap();
        let spent3: Transaction = deserialize(hex_decode("01000000027a1120a30cef95422638e8dab9dedf720ec614b1b21e451a4957a5969afb869d000000006a47304402200ecc318a829a6cad4aa9db152adbf09b0cd2de36f47b53f5dade3bc7ef086ca702205722cda7404edd6012eedd79b2d6f24c0a0c657df1a442d0a2166614fb164a4701210372f4b97b34e9c408741cd1fc97bcc7ffdda6941213ccfde1cb4075c0f17aab06ffffffffc23b43e5a18e5a66087c0d5e64d58e8e21fcf83ce3f5e4f7ecb902b0e80a7fb6010000006b483045022100f10076a0ea4b4cf8816ed27a1065883efca230933bf2ff81d5db6258691ff75202206b001ef87624e76244377f57f0c84bc5127d0dd3f6e0ef28b276f176badb223a01210309a3a61776afd39de4ed29b622cd399d99ecd942909c36a8696cfd22fc5b5a1affffffff0200127a000000000017a914f895e1dd9b29cb228e9b06a15204e3b57feaf7cc8769311d09000000001976a9144d00da12aaa51849d2583ae64525d4a06cd70fde88ac00000000")
            .unwrap().as_slice()).unwrap();

        println!("{:?}", &spending.compute_txid());
        println!("{:?}", &spent1.compute_txid());
        println!("{:?}", &spent2.compute_txid());
        println!("{:?}", &spent3.compute_txid());
        println!("{:?}", &spent1.output[0].script_pubkey);
        println!("{:?}", &spent2.output[0].script_pubkey);
        println!("{:?}", &spent3.output[0].script_pubkey);

        let mut spent = Map::new();
        spent.insert(spent1.compute_txid(), spent1);
        spent.insert(spent2.compute_txid(), spent2);
        spent.insert(spent3.compute_txid(), spent3);
        spending
            .verify(|point: &OutPoint| {
                if let Some(tx) = spent.remove(&point.txid) {
                    return tx.output.get(point.vout as usize).cloned();
                }
                None
            })
            .unwrap();
    }

    // TODO move this elsewhere
    #[test]
    fn bip143_p2wpkh_test() {
        let tx: Transaction = deserialize(hex_decode("0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")
            .unwrap().as_slice()).unwrap();
        let secp_ctx = Secp256k1::signing_only();
        let priv2 = SecretKey::from_slice(
            hex_decode("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let pub2 = bitcoin::PublicKey::from_slice(
            &PublicKey::from_secret_key(&secp_ctx, &priv2).serialize(),
        )
        .unwrap();

        let script_code =
            Address::p2wpkh(&CompressedPublicKey(pub2.inner), Network::Testnet).script_pubkey();
        let value = 600_000_000;

        let sighash = &SighashCache::new(&tx)
            .p2wpkh_signature_hash(1, &script_code, Amount::from_sat(value), EcdsaSighashType::All)
            .unwrap()[..];
        assert_eq!(
            hex_encode(sighash),
            "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
        );
    }

    fn vecs_match<T: PartialEq + Ord>(mut a: Vec<T>, mut b: Vec<T>) -> bool {
        a.sort();
        b.sort();
        let matching = a.iter().zip(b.iter()).filter(|&(a, b)| a == b).count();
        matching == a.len() && matching == b.len()
    }

    #[test]
    fn allowlist_test() {
        assert!(Allowable::from_str(
            "address:mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB",
            Network::Bitcoin
        )
        .is_err());

        assert!(Allowable::from_str("xpub:tpubDEQBfiy13hMZzGT4NWqNnaSWwVqYQ58kuu2pDYjkrf8F6DLKAprm8c65Pyh7PrzodXHtJuEXFu5yf6JbvYaL8rz7v28zapwbuzZzr7z4UvR", Network::Bitcoin).is_err());
        assert!(Allowable::from_str("xxx:mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB", Network::Regtest)
            .is_err());
        let a = Allowable::from_str("address:mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB", Network::Testnet)
            .unwrap();
        assert_eq!(a.to_script().unwrap().to_string(), "OP_DUP OP_HASH160 OP_PUSHBYTES_20 9f9a7abd600c0caa03983a77c8c3df8e062cb2fa OP_EQUALVERIFY OP_CHECKSIG");
        let x = Allowable::from_str("xpub:tpubDEQBfiy13hMZzGT4NWqNnaSWwVqYQ58kuu2pDYjkrf8F6DLKAprm8c65Pyh7PrzodXHtJuEXFu5yf6JbvYaL8rz7v28zapwbuzZzr7z4UvR", Network::Testnet).unwrap();
        assert!(x.to_script().is_err());
    }

    #[test]
    fn node_wallet_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let derivation_path = to_derivation_path(&[0u32]);
        let a = node.get_native_address(&derivation_path).unwrap();
        assert_eq!(a.to_string(), "tb1qr8j660jqglj0x2axua26u0qcyuxhanycx4sr49");
        assert!(node.can_spend(&derivation_path, &a.script_pubkey()).unwrap());
        assert!(!node.can_spend(&to_derivation_path(&[1u32]), &a.script_pubkey()).unwrap());
        #[allow(deprecated)]
        let a = node.get_wrapped_address(&derivation_path).unwrap();
        assert_eq!(a.to_string(), "2NBaG2jeH1ahh6cMcYBF1RAcZRZsTPqLNLZ");
    }

    #[test]
    fn node_allowlist_contains_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let payee_sec = SecretKey::from_slice(&[42; 32]).unwrap();
        let payee_pub = PublicKey::from_secret_key(&Secp256k1::new(), &payee_sec);
        let xpub_str = "tpubDEQBfiy13hMZzGT4NWqNnaSWwVqYQ58kuu2pDYjkrf8F6DLKAprm8c65Pyh7PrzodXHtJuEXFu5yf6JbvYaL8rz7v28zapwbuzZzr7z4UvR";
        // let xpub = Xpub::from_str(xpub_str).unwrap();
        // println!("XXX {}", Address::p2wpkh(&xpub.derive_pub(&Secp256k1::new(), &[ChildNumber::from_normal_idx(2).unwrap()]).unwrap().to_pub(), Network::Testnet).unwrap());
        // xpub is "abandon* about" external account 0
        node.add_allowlist(&[
            "address:mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB".to_string(),
            format!("xpub:{}", xpub_str),
            format!("payee:{}", payee_pub.to_string()),
        ])
        .unwrap();
        // check if second child matches the xpub in the allowlist
        let script2 = Address::from_str("mnTkxhNkgx7TsZrEdRcPti564yQTzynGJp")
            .unwrap()
            .require_network(Network::Testnet)
            .unwrap()
            .script_pubkey();
        let derivation_path = to_derivation_path(&[2u32]);
        assert!(node.allowlist_contains(&script2, &derivation_path));
        // check if third child matches the xpub in the allowlist with wrong index
        let script2 = Address::from_str("mpW3iVi2Td1vqDK8Nfie29ddZXf9spmZkX")
            .unwrap()
            .require_network(Network::Testnet)
            .unwrap()
            .script_pubkey();
        assert!(!node.allowlist_contains(&script2, &derivation_path));
        let p2wpkh_script = Address::from_str("tb1qfshzhu5qdyz94r4kylyrnlerq6mnhw3sjz7w8p")
            .unwrap()
            .require_network(Network::Testnet)
            .unwrap()
            .script_pubkey();
        assert!(node.allowlist_contains(&p2wpkh_script, &derivation_path));
    }

    #[test]
    fn node_allowlist_test() {
        fn prefix(a: &String) -> String {
            format!("address:{}", a)
        }

        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);

        // initial allowlist should be empty
        assert!(node.allowlist().expect("allowlist").len() == 0);

        // can insert some entries
        let adds0: Vec<String> = vec![
            "mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB",
            "2N6i2gfgTonx88yvYm32PRhnHxqxtEfocbt",
            "tb1qhetd7l0rv6kca6wvmt25ax5ej05eaat9q29z7z",
            "tb1qycu764qwuvhn7u0enpg0x8gwumyuw565f3mspnn58rsgar5hkjmqtjegrh",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let prefixed_adds: Vec<String> = adds0.iter().cloned().map(|s| prefix(&s)).collect();
        assert_status_ok!(node.add_allowlist(&adds0));

        // now allowlist should have the added entries
        assert!(vecs_match(node.allowlist().expect("allowlist").clone(), prefixed_adds.clone()));

        // adding duplicates shouldn't change the node allowlist
        assert_status_ok!(node.add_allowlist(&adds0));
        assert!(vecs_match(node.allowlist().expect("allowlist").clone(), prefixed_adds.clone()));

        // can remove some elements from the allowlist
        let removes0 = vec![adds0[0].clone(), adds0[3].clone()];
        assert_status_ok!(node.remove_allowlist(&removes0));
        assert!(vecs_match(
            node.allowlist().expect("allowlist").clone(),
            vec![prefix(&adds0[1]), prefix(&adds0[2])]
        ));

        // set should replace the elements
        assert_status_ok!(node.set_allowlist(&removes0));
        assert!(vecs_match(
            node.allowlist().expect("allowlist").clone(),
            removes0.iter().map(|e| prefix(e)).collect()
        ));

        // can't add bogus addresses
        assert_invalid_argument_err!(
            node.add_allowlist(&vec!["1234567890".to_string()]),
            "could not parse 1234567890"
        );

        // can't add w/ wrong network
        assert_invalid_argument_err!(
            node.add_allowlist(&vec!["1287uUybCYgf7Tb76qnfPf8E1ohCgSZATp".to_string()]),
            "could not parse 1287uUybCYgf7Tb76qnfPf8E1ohCgSZATp: expected network testnet"
        );

        // can't remove w/ wrong network
        assert_invalid_argument_err!(
            node.remove_allowlist(&vec!["1287uUybCYgf7Tb76qnfPf8E1ohCgSZATp".to_string()]),
            "could not parse 1287uUybCYgf7Tb76qnfPf8E1ohCgSZATp: expected network testnet"
        );
    }

    #[test]
    fn node_heartbeat_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        let heartbeat = node.get_heartbeat();
        let secp = Secp256k1::new();
        assert!(heartbeat.verify(&node.get_account_extended_pubkey().public_key, &secp));
    }

    #[test]
    fn heartbeat_sighash_test() {
        let heartbeat = Heartbeat {
            chain_tip: BlockHash::from_byte_array([0x11; 32]),
            chain_height: 0x12345678,
            chain_timestamp: 0x9abcdef0,
            current_timestamp: 0xcafebabe,
        };
        assert_eq!(
            hex::encode(heartbeat.sighash().as_ref()),
            "bd57eb2bd6eabc85ac72c04e27163db9c9ee0282a8dfab8fc1fa8c84dcf7756e"
        );
    }

    #[test]
    fn cln_node_param_compatibility() {
        // This test compares to known values generated by CLN's native hsmd
        let node = init_node(
            NodeConfig::new(Network::Regtest),
            "6c696768746e696e672d31000000000000000000000000000000000000000000",
        );
        assert_eq!(
            hex::encode(node.get_id().serialize()),
            "0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518"
        );
        assert_eq!(
            node.get_account_extended_pubkey().to_string(),
            "tpubDBrTnjDZwRM6jznHEmo1sYqJWU9so1HRsGEWWjMKLRhVLtuCKYKaHPE3NzqFY3ZdTd64t65T8YrXZZ8Ugwkb7oNzQVBtokaAvtC8Km6EM2G");
        assert_eq!(
            hex::encode(node.get_bolt12_pubkey().serialize()),
            "02e25c37f1af7cb00984e594eae0f4d1d03537ffe202b7a6b2ebc1e5fcf1dfd9f4"
        );
        assert_eq!(
            hex::encode(node.get_onion_reply_secret()),
            "cfd1fb341180bf3fa2f624ed7d4a809aedf388e3ba363c589faf341018cb83e1"
        );
    }

    #[test]
    fn serialize_heartbeat_test() {
        let hb = SignedHeartbeat {
            signature: vec![1, 2, 3, 4],
            heartbeat: Heartbeat {
                chain_tip: BlockHash::all_zeros(),
                chain_height: 0,
                chain_timestamp: 0,
                current_timestamp: 0,
            },
        };
        let mut ser_hb = to_vec(&hb).expect("heartbeat");
        let de_hb: SignedHeartbeat = serde_bolt::from_vec(&mut ser_hb).expect("bad heartbeat");
        assert_eq!(format!("{:?}", hb), format!("{:?}", de_hb));
    }

    #[test]
    fn update_velocity_spec_test() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        {
            let mut state = node.get_state();
            state.velocity_control.insert(0, 1);
            assert_eq!(state.velocity_control.velocity(), 1);
        }

        // this should not change anything, since the specs didn't change
        node.update_velocity_controls();

        {
            let state = node.get_state();
            assert_eq!(state.velocity_control.velocity(), 1);
            assert!(state.velocity_control.is_unlimited());
        }

        let mut validator_factory = SimpleValidatorFactory::new();
        let mut policy = make_default_simple_policy(Network::Testnet);
        let spec = VelocityControlSpec {
            limit_msat: 100,
            interval_type: VelocityControlIntervalType::Hourly,
        };
        policy.global_velocity_control = spec.clone();
        validator_factory.policy = Some(policy);

        node.set_validator_factory(Arc::new(validator_factory));
        node.update_velocity_controls();

        {
            let state = node.get_state();
            assert_eq!(state.velocity_control.velocity(), 0);
            assert!(!state.velocity_control.is_unlimited());
            assert!(state.velocity_control.spec_matches(&spec));
        }
    }

    #[test]
    fn prune_failed_stubs() {
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);

        // Create a channel stub
        let (channel_id, _) = node.new_channel_with_random_id(&node).unwrap();
        assert!(node.get_channel(&channel_id).is_ok());

        // Do a heartbeat
        let heartbeat = node.get_heartbeat();
        let secp = Secp256k1::new();
        assert!(heartbeat.verify(&node.get_account_extended_pubkey().public_key, &secp));

        // Channel stub is still there
        assert!(node.get_channel(&channel_id).is_ok());

        // Pretend some blocks have gone by
        assert_eq!(node.get_tracker().height(), 0);
        node.get_tracker().height = 20;

        // Do a heartbeat
        let heartbeat = node.get_heartbeat();
        let secp = Secp256k1::new();
        assert!(heartbeat.verify(&node.get_account_extended_pubkey().public_key, &secp));

        // Channel stub is no longer there
        assert!(node.get_channel(&channel_id).is_err());
    }

    #[test]
    fn test_apply_payments_cltv_min() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let mut state = node.get_state();
        let validator = Arc::new(
            TestSimpleValidatorBuilder::new()
                .cltv_delta(40)
                .enforce_balance(true)
                .node_id(make_test_pubkey(0x42))
                .build(),
        );
        let hash1 = PaymentHash(Sha256Hash::hash(&[1u8; 32]).to_byte_array());
        let commit_info1 = make_commit_info_with_htlcs(
            // offered (outgoing)
            vec![make_htlc(hash1, 70_000, 1000)],
            // received (incoming)
            vec![make_htlc(hash1, 50_000, 1200), make_htlc(hash1, 30_000, 1050)],
        );

        state.apply_payments(
            &channel_id,
            &vec![(hash1, 80)].into_iter().collect(),
            &vec![(hash1, 70)].into_iter().collect(),
            &Default::default(),
            validator,
            Some(&commit_info1),
        );

        let payment1 = state.payments.get(&hash1).unwrap();
        assert_eq!(payment1.incoming_cltv_min, Some(1050));
        assert_eq!(payment1.outgoing_cltv_max, Some(1000));
    }

    #[test]
    fn test_apply_payments_cltv_counterparty_commitment() {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let mut state = node.get_state();
        let validator = Arc::new(
            TestSimpleValidatorBuilder::new()
                .cltv_delta(40)
                .enforce_balance(true)
                .node_id(make_test_pubkey(0x42))
                .build(),
        );
        let hash1 = PaymentHash(Sha256Hash::hash(&[1u8; 32]).to_byte_array());

        let commit_info1 = make_counterparty_commit_info_with_htlcs(
            vec![make_htlc(hash1, 50_000, 1200), make_htlc(hash1, 30_000, 1050)],
            vec![make_htlc(hash1, 70_000, 1000)],
        );

        state.apply_payments(
            &channel_id,
            &vec![(hash1, 80)].into_iter().collect(),
            &vec![(hash1, 70)].into_iter().collect(),
            &Default::default(),
            validator,
            Some(&commit_info1),
        );

        let payment1 = state.payments.get(&hash1).unwrap();
        assert_eq!(payment1.incoming_cltv_min, Some(1050));
        assert_eq!(payment1.outgoing_cltv_max, Some(1000));
    }

    #[test]
    fn test_multi_channel_multi_payment_sufficient_cltv() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let mut state = node.get_state();
        let hash1 = PaymentHash(Sha256Hash::hash(&[1u8; 32]).to_byte_array());
        let hash2 = PaymentHash(Sha256Hash::hash(&[2u8; 32]).to_byte_array());
        let hash3 = PaymentHash(Sha256Hash::hash(&[3u8; 32]).to_byte_array());
        let validator = Arc::new(
            TestSimpleValidatorBuilder::new()
                .cltv_delta(40)
                .enforce_balance(true)
                .node_id(make_test_pubkey(0x42))
                .build(),
        );

        let channel_id1 = ChannelId::new(&[1; 32]);
        let channel_id2 = ChannelId::new(&[2; 32]);
        let channel_id3 = ChannelId::new(&[3; 32]);

        // delta=50
        let mut payment1 = RoutedPayment::new();
        payment1.apply(&channel_id1, 50, 0, Some(1050), None);
        payment1.apply(&channel_id2, 30, 70, Some(1100), Some(1000));
        state.payments.insert(hash1, payment1);

        // delta=50
        let mut payment2 = RoutedPayment::new();
        payment2.apply(&channel_id1, 100, 0, Some(1100), None);
        payment2.apply(&channel_id2, 50, 80, Some(1200), Some(1050));
        payment2.apply(&channel_id3, 0, 60, None, Some(1040));
        state.payments.insert(hash2, payment2);

        // delta=50
        let mut payment3 = RoutedPayment::new();
        payment3.apply(&channel_id1, 60, 55, Some(1300), Some(1250));
        state.payments.insert(hash3, payment3);

        let result = state.validate_payments(
            &channel_id1,
            &vec![(hash1, 50), (hash2, 100), (hash3, 60)].into_iter().collect(),
            &vec![(hash1, 0), (hash2, 0), (hash3, 55)].into_iter().collect(),
            &Default::default(),
            validator,
            None,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_multi_channel_multi_payment_one_insufficient_cltv() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());

        let hash1 = PaymentHash(Sha256Hash::hash(&[1u8; 32]).to_byte_array());
        let hash2 = PaymentHash(Sha256Hash::hash(&[2u8; 32]).to_byte_array());
        let hash3 = PaymentHash(Sha256Hash::hash(&[3u8; 32]).to_byte_array());

        let validator = Arc::new(
            TestSimpleValidatorBuilder::new()
                .cltv_delta(40)
                .enforce_balance(true)
                .node_id(make_test_pubkey(0x42))
                .build(),
        );

        let channel_id1 = ChannelId::new(&[1; 32]);
        let channel_id2 = ChannelId::new(&[2; 32]);

        let mut state = node.get_state();

        // Payment 1: delta=50 (valid)
        let mut payment1 = RoutedPayment::new();
        payment1.apply(&channel_id1, 50, 0, Some(1200), None);
        payment1.apply(&channel_id2, 30, 70, Some(1050), Some(1000));
        state.payments.insert(hash1, payment1);

        // Payment 2: delta=20 (invalid)
        let mut payment2 = RoutedPayment::new();
        payment2.apply(&channel_id1, 100, 80, Some(1100), Some(1000));
        payment2.apply(&channel_id2, 50, 60, Some(1020), Some(990));
        state.payments.insert(hash2, payment2);

        // Payment 3: delta=50 (valid)
        let mut payment3 = RoutedPayment::new();
        payment3.apply(&channel_id1, 60, 55, Some(1300), Some(1250));
        state.payments.insert(hash3, payment3);

        let result = state.validate_payments(
            &channel_id1,
            &vec![(hash1, 50), (hash2, 100), (hash3, 60)].into_iter().collect(),
            &vec![(hash1, 0), (hash2, 80), (hash3, 55)].into_iter().collect(),
            &Default::default(),
            validator.clone(),
            None,
        );

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.tag, "policy-routing-cltv-delta");
        assert!(
            err.to_string().contains("CLTV delta 20 is less than minimum 40"),
            "Error should mention delta=20 < minimum=40"
        );
    }

    #[test]
    fn test_routed_payment_updated_cltv_bounds() {
        let channel_id = ChannelId::new(&[1; 32]);

        // no bounds until both an incoming and an outgoing CLTV are known
        let empty = RoutedPayment::new();
        assert_eq!(empty.get_cltv_bounds(), None);
        assert_eq!(empty.updated_cltv_bounds(Some(100), None), None);
        assert_eq!(empty.updated_cltv_bounds(None, Some(80)), None);
        assert_eq!(empty.updated_cltv_bounds(Some(100), Some(80)), Some((100, 80)));

        let mut payment = RoutedPayment::new();
        payment.apply(&channel_id, 50, 40, Some(100), Some(80));
        assert_eq!(payment.get_cltv_bounds(), Some((100, 80)));

        // the lowest incoming and the highest outgoing win
        assert_eq!(payment.updated_cltv_bounds(Some(90), Some(85)), Some((90, 85)));
        assert_eq!(payment.updated_cltv_bounds(Some(120), Some(70)), Some((100, 80)));
        assert_eq!(payment.updated_cltv_bounds(None, Some(95)), Some((100, 95)));
        assert_eq!(payment.updated_cltv_bounds(Some(95), None), Some((95, 80)));

        // the candidate is not stored
        assert_eq!(payment.get_cltv_bounds(), Some((100, 80)));
    }

    // The commitment that introduces a bad CLTV delta must be the one rejected (#590)
    #[test]
    fn test_validate_payments_checks_candidate_commitment_cltv() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let validator = Arc::new(
            TestSimpleValidatorBuilder::new().cltv_delta(6).node_id(make_test_pubkey(0x42)).build(),
        );
        let channel_a = ChannelId::new(&[1; 32]);
        let channel_b = ChannelId::new(&[2; 32]);
        let hash = PaymentHash(Sha256Hash::hash(&[1u8; 32]).to_byte_array());

        let mut state = node.get_state();
        // incoming HTLC on channel A, already applied
        let mut payment = RoutedPayment::new();
        payment.apply(&channel_a, 50, 0, Some(100), None);
        state.payments.insert(hash, payment);

        let incoming = Map::new();
        let outgoing: Map<PaymentHash, u64> = vec![(hash, 40)].into_iter().collect();

        // counterparty commitment on channel B adds an outgoing HTLC with delta 0
        let bad = make_counterparty_commit_info_with_htlcs(vec![], vec![make_htlc(hash, 40, 100)]);
        let result = state.validate_payments(
            &channel_b,
            &incoming,
            &outgoing,
            &Default::default(),
            validator.clone(),
            Some(&bad),
        );
        assert_eq!(result.unwrap_err().tag, "policy-routing-cltv-delta");

        // the same HTLC with a sufficient delta passes
        let good = make_counterparty_commit_info_with_htlcs(vec![], vec![make_htlc(hash, 40, 90)]);
        assert!(state
            .validate_payments(
                &channel_b,
                &incoming,
                &outgoing,
                &Default::default(),
                validator.clone(),
                Some(&good),
            )
            .is_ok());

        // a payment with no entry yet, whose incoming and outgoing HTLCs arrive in one commitment
        let new_hash = PaymentHash(Sha256Hash::hash(&[2u8; 32]).to_byte_array());
        let both = make_commit_info_with_htlcs(
            vec![make_htlc(new_hash, 40, 98)],
            vec![make_htlc(new_hash, 50, 100)],
        );
        let result = state.validate_payments(
            &channel_b,
            &vec![(new_hash, 50)].into_iter().collect(),
            &vec![(new_hash, 40)].into_iter().collect(),
            &Default::default(),
            validator,
            Some(&both),
        );
        assert_eq!(result.unwrap_err().tag, "policy-routing-cltv-delta");
    }

    #[test]
    fn test_multi_payment_originating_and_terminal_no_cltv_validation() {
        let (node, _channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let validator = Arc::new(
            TestSimpleValidatorBuilder::new()
                .cltv_delta(40)
                .enforce_balance(true)
                .node_id(make_test_pubkey(0x42))
                .build(),
        );

        let channel_id = ChannelId::new(&[1; 32]);
        let mut state = node.get_state();

        // only incoming (multiple HTLCs)
        let terminal_hash1 = PaymentHash(Sha256Hash::hash(&[10u8; 32]).to_byte_array());
        let mut terminal1 = RoutedPayment::new();
        terminal1.apply(&channel_id, 100, 0, Some(1000), None);
        terminal1.apply(&channel_id, 50, 0, Some(1100), None);
        terminal1.apply(&channel_id, 75, 0, Some(1050), None);
        state.payments.insert(terminal_hash1, terminal1);

        // only outgoing (multiple HTLCs)
        let orig_hash1 = PaymentHash(Sha256Hash::hash(&[30u8; 32]).to_byte_array());
        let mut orig1 = RoutedPayment::new();
        orig1.apply(&channel_id, 0, 60, None, Some(950));
        orig1.apply(&channel_id, 0, 40, None, Some(1000));
        orig1.apply(&channel_id, 0, 50, None, Some(980));
        state.payments.insert(orig_hash1, orig1);

        let terminal1 = state.payments.get(&terminal_hash1).unwrap();
        assert_eq!(terminal1.incoming_cltv_min, Some(1000));
        assert_eq!(terminal1.outgoing_cltv_max, None);
        assert!(terminal1.get_cltv_bounds().is_none());

        let orig1 = state.payments.get(&orig_hash1).unwrap();
        assert_eq!(orig1.incoming_cltv_min, None);
        assert_eq!(orig1.outgoing_cltv_max, Some(1000));
        assert!(orig1.get_cltv_bounds().is_none());

        let result = state.validate_payments(
            &channel_id,
            &vec![(terminal_hash1, 225)].into_iter().collect(),
            &vec![(orig_hash1, 50)].into_iter().collect(),
            &Default::default(),
            validator.clone(),
            None,
        );

        assert!(result.is_ok());
    }

    /// A Persist that counts the writes we care about, so a test can assert that
    /// a bulk-persist method actually wrote something. Everything else mirrors
    /// DummyPersister.
    struct RecordingPersister {
        initial_restore: bool,
        new_node: AtomicUsize,
        update_channel: AtomicUsize,
        update_tracker: AtomicUsize,
        update_node_allowlist: AtomicUsize,
    }

    impl RecordingPersister {
        fn new(initial_restore: bool) -> Self {
            Self {
                initial_restore,
                new_node: AtomicUsize::new(0),
                update_channel: AtomicUsize::new(0),
                update_tracker: AtomicUsize::new(0),
                update_node_allowlist: AtomicUsize::new(0),
            }
        }

        /// Forget writes made while building the node under test.
        fn reset(&self) {
            self.new_node.store(0, Relaxed);
            self.update_channel.store(0, Relaxed);
            self.update_tracker.store(0, Relaxed);
            self.update_node_allowlist.store(0, Relaxed);
        }

        fn counts(&self) -> (usize, usize, usize, usize) {
            (
                self.new_node.load(Relaxed),
                self.update_channel.load(Relaxed),
                self.update_tracker.load(Relaxed),
                self.update_node_allowlist.load(Relaxed),
            )
        }
    }

    impl SendSync for RecordingPersister {}

    #[allow(unused_variables)]
    impl Persist for RecordingPersister {
        fn new_node(
            &self,
            node_id: &PublicKey,
            config: &NodeConfig,
            state: &NodeState,
        ) -> Result<(), crate::persist::Error> {
            self.new_node.fetch_add(1, Relaxed);
            Ok(())
        }

        fn update_node(
            &self,
            node_id: &PublicKey,
            state: &NodeState,
        ) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn delete_node(&self, node_id: &PublicKey) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn new_channel(
            &self,
            node_id: &PublicKey,
            stub: &ChannelStub,
        ) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn delete_channel(
            &self,
            node_id: &PublicKey,
            channel_id: &ChannelId,
        ) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn new_tracker(
            &self,
            node_id: &PublicKey,
            tracker: &ChainTracker<ChainMonitor>,
        ) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn update_tracker(
            &self,
            node_id: &PublicKey,
            tracker: &ChainTracker<ChainMonitor>,
        ) -> Result<(), crate::persist::Error> {
            self.update_tracker.fetch_add(1, Relaxed);
            Ok(())
        }

        fn get_tracker(
            &self,
            node_id: PublicKey,
            validator_factory: Arc<dyn ValidatorFactory>,
        ) -> Result<
            (ChainTracker<ChainMonitor>, Vec<crate::persist::ChainTrackerListenerEntry>),
            crate::persist::Error,
        > {
            Err(crate::persist::Error::Internal("get_tracker unimplemented".to_string()))
        }

        fn update_channel(
            &self,
            node_id: &PublicKey,
            channel: &Channel,
        ) -> Result<(), crate::persist::Error> {
            self.update_channel.fetch_add(1, Relaxed);
            Ok(())
        }

        fn get_channel(
            &self,
            node_id: &PublicKey,
            channel_id: &ChannelId,
        ) -> Result<crate::persist::model::ChannelEntry, crate::persist::Error> {
            Err(crate::persist::Error::Internal("get_channel unimplemented".to_string()))
        }

        fn get_node_channels(
            &self,
            node_id: &PublicKey,
        ) -> Result<Vec<(ChannelId, crate::persist::model::ChannelEntry)>, crate::persist::Error>
        {
            Ok(Vec::new())
        }

        fn update_node_allowlist(
            &self,
            node_id: &PublicKey,
            allowlist: Vec<String>,
        ) -> Result<(), crate::persist::Error> {
            self.update_node_allowlist.fetch_add(1, Relaxed);
            Ok(())
        }

        fn get_node_allowlist(
            &self,
            node_id: &PublicKey,
        ) -> Result<Vec<String>, crate::persist::Error> {
            Ok(Vec::new())
        }

        fn get_nodes(
            &self,
        ) -> Result<Vec<(PublicKey, crate::persist::model::NodeEntry)>, crate::persist::Error>
        {
            Ok(Vec::new())
        }

        fn clear_database(&self) -> Result<(), crate::persist::Error> {
            Ok(())
        }

        fn on_initial_restore(&self) -> bool {
            self.initial_restore
        }

        fn signer_id(&self) -> [u8; 16] {
            [0; 16]
        }
    }

    fn make_node_with_persister(persister: Arc<RecordingPersister>) -> Arc<Node> {
        let services = NodeServices {
            validator_factory: Arc::new(SimpleValidatorFactory::new()),
            starting_time_factory: make_genesis_starting_time_factory(TEST_NODE_CONFIG.network),
            persister,
            clock: Arc::new(StandardClock()),
            trusted_oracle_pubkeys: vec![],
        };
        init_node_with_services(TEST_NODE_CONFIG, TEST_SEED[1], services)
    }

    #[test]
    fn test_persist_all_writes_node_channels_tracker_and_allowlist() {
        let persister = Arc::new(RecordingPersister::new(false));
        let node = make_node_with_persister(persister.clone());
        // a Ready channel, so persist_all reaches update_channel; stubs are skipped
        init_channel(make_test_channel_setup(), node.clone());

        persister.reset();
        node.persist_all();

        let (new_node, update_channel, update_tracker, allowlist) = persister.counts();
        assert!(new_node > 0, "persist_all did not write the node entry");
        assert!(update_channel > 0, "persist_all did not write the ready channel");
        assert!(update_tracker > 0, "persist_all did not write the tracker");
        assert!(allowlist > 0, "persist_all did not write the allowlist");
    }

    #[test]
    fn test_maybe_sync_persister_writes_when_restoring() {
        let persister = Arc::new(RecordingPersister::new(true));
        let node = make_node_with_persister(persister.clone());
        init_channel(make_test_channel_setup(), node.clone());

        persister.reset();
        node.maybe_sync_persister().expect("sync persist");

        let (new_node, update_channel, update_tracker, allowlist) = persister.counts();
        assert!(new_node > 0, "maybe_sync_persister did not write the node entry");
        assert!(update_channel > 0, "maybe_sync_persister did not write the ready channel");
        assert!(update_tracker > 0, "maybe_sync_persister did not write the tracker");
        assert!(allowlist > 0, "maybe_sync_persister did not write the allowlist");
    }

    #[test]
    fn test_nonpersisting_replace_allowlist_does_not_persist() {
        let persister = Arc::new(RecordingPersister::new(false));
        let node = make_node_with_persister(persister.clone());
        let stored = "tb1qhetd7l0rv6kca6wvmt25ax5ej05eaat9q29z7z".to_string();
        let replacement = "mv4rnyY3Su5gjcDNzbMLKBQkBicCtHUtFB".to_string();
        assert_status_ok!(node.set_allowlist(&[stored.clone()]));

        persister.reset();
        assert_status_ok!(node.unsafe_nonpersisting_replace_allowlist(&[replacement.clone()]));

        assert_eq!(node.allowlist().expect("allowlist"), vec![format!("address:{}", replacement)]);
        assert_eq!(persister.counts(), (0, 0, 0, 0));

        // set_allowlist still persists
        assert_status_ok!(node.set_allowlist(&[replacement.clone()]));
        assert_eq!(persister.counts(), (0, 0, 0, 1));
    }

    #[test]
    fn test_maybe_sync_persister_is_a_noop_when_not_restoring() {
        let persister = Arc::new(RecordingPersister::new(false));
        let node = make_node_with_persister(persister.clone());
        init_channel(make_test_channel_setup(), node.clone());

        persister.reset();
        node.maybe_sync_persister().expect("sync persist");

        assert_eq!(persister.counts(), (0, 0, 0, 0));
    }
}
